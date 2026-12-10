// Policy file: simple "key = value" lines. Default is DENY. Unknown keys are
// errors (fail closed) so a typo can never silently weaken the policy.
#pragma once
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>
#include "util.hpp"

namespace aw {

struct Policy {
  bool enforce = true;                      // false = monitor mode (log only)
  std::vector<std::string> allow;           // "host" or "*.suffix"
  std::set<int> ports{80, 443};
  std::set<std::string> allow_private;      // hosts allowed to resolve to private IPs
  std::set<std::string> deny_methods;       // plain-HTTP verbs to block
  std::set<std::string> deny_tools;         // MCP tool names (exact, or "prefix*")
  std::set<std::string> approval_tools;     // MCP tool names requiring human approval
  bool inspect_https = false;              // verify the TLS SNI matches the CONNECT host

  static bool valid_pattern(const std::string& p) {
    if (p.empty() || p.back() == '.') return false;
    const std::string body = (p.rfind("*.", 0) == 0) ? p.substr(2) : p;
    if (body.empty() || body.find('*') != std::string::npos) return false;
    return !normalize_host(body).empty();
  }

  // Parses policy text. `label` only names the source in error messages, which
  // lets a policy embedded in a signed bundle be validated exactly like a file
  // on disk (same fail-closed rules, no bypass for bundled input).
  static Policy parse(const std::string& text, const std::string& label) {
    std::istringstream in(text);
    Policy pol;
    bool ports_seen = false;
    std::string line;
    int n = 0;
    auto fail = [&](const std::string& why) {
      return std::runtime_error(label + ":" + std::to_string(n) + ": " + why);
    };
    while (std::getline(in, line)) {
      ++n;
      const size_t hash = line.find('#');
      if (hash != std::string::npos) line.erase(hash);
      line = trim(line);
      if (line.empty()) continue;
      const size_t eq = line.find('=');
      if (eq == std::string::npos) throw fail("expected 'key = value'");
      const std::string key = to_lower(trim(line.substr(0, eq)));
      std::string val = trim(line.substr(eq + 1));
      if (val.empty()) throw fail("empty value for '" + key + "'");
      if (key == "mode") {
        val = to_lower(val);
        if (val == "enforce") pol.enforce = true;
        else if (val == "monitor") pol.enforce = false;
        else throw fail("mode must be 'enforce' or 'monitor'");
      } else if (key == "allow") {
        val = to_lower(val);
        if (!valid_pattern(val)) throw fail("bad host pattern '" + val + "' (use name or *.name)");
        pol.allow.push_back(val);
      } else if (key == "allow_ports") {
        const int p = parse_port(val);
        if (p < 0) throw fail("bad port '" + val + "'");
        if (!ports_seen) {
          pol.ports.clear();
          ports_seen = true;
        }
        pol.ports.insert(p);
      } else if (key == "allow_private") {
        const std::string h = normalize_host(val);
        if (h.empty()) throw fail("bad host '" + val + "'");
        pol.allow_private.insert(h);
      } else if (key == "approval_tool") {
        const std::string name = val.back() == '*' ? val.substr(0, val.size() - 1) : val;
        if (name.empty() || name.size() > 64) throw fail("bad tool name '" + val + "'");
        for (char c : name) {
          const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
          if (!ok) throw fail("bad tool name '" + val + "'");
        }
        pol.approval_tools.insert(val);
      } else if (key == "deny_tool") {
        // MCP tool names. "*" only as the final character, matching a prefix; an
        // exact name is safer and is what the docs recommend.
        const std::string name = val.back() == '*' ? val.substr(0, val.size() - 1) : val;
        if (name.empty() || name.size() > 64) throw fail("bad tool name '" + val + "'");
        for (char c : name) {
          const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
          if (!ok) throw fail("bad tool name '" + val + "' (use [A-Za-z0-9_.-] and an optional trailing *)");
        }
        pol.deny_tools.insert(val);
      } else if (key == "inspect_https") {
        val = to_lower(val);
        if (val == "true" || val == "yes" || val == "1") pol.inspect_https = true;
        else if (val == "false" || val == "no" || val == "0") pol.inspect_https = false;
        else throw fail("inspect_https must be true or false");
      } else if (key == "deny_method") {
        std::string m;
        for (char c : val) m.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c);
        for (char c : m)
          if (c < 'A' || c > 'Z') throw fail("bad method '" + val + "'");
        pol.deny_methods.insert(m);
      } else {
        throw fail("unknown key '" + key + "'");
      }
    }
    return pol;
  }

  static Policy load(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open policy file: " + path);
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return parse(text, path);
  }

  bool host_allowed(const std::string& host) const {
    for (const auto& p : allow) {
      if (p.rfind("*.", 0) == 0) {
        const std::string suffix = p.substr(1);  // ".example.com"
        if (host.size() > suffix.size() &&
            host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0)
          return true;
      } else if (host == p) {
        return true;
      }
    }
    return false;
  }

  bool port_allowed(int port) const { return ports.count(port) > 0; }
  bool private_ok(const std::string& host) const { return allow_private.count(host) > 0; }

  // Exact match, or a rule ending in '*' matching that prefix. This is name
  // filtering only: a tool that can be reached under a second name is not
  // covered, which is why the policy verdict is logged as "enforced" only for
  // what the proxy actually saw and dropped.
  bool tool_requires_approval(const std::string& name) const {
    if (approval_tools.count(name)) return true;
    for (const auto& rule : approval_tools)
      if (!rule.empty() && rule.back() == '*' &&
          name.compare(0, rule.size() - 1, rule, 0, rule.size() - 1) == 0)
        return true;
    return false;
  }
  bool tool_denied(const std::string& name) const {
    if (deny_tools.count(name)) return true;
    for (const auto& rule : deny_tools)
      if (!rule.empty() && rule.back() == '*' &&
          name.compare(0, rule.size() - 1, rule, 0, rule.size() - 1) == 0)
        return true;
    return false;
  }
};

}  // namespace aw
