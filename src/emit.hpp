// The emit API: let an agent (through the SDKs) or a script add its own events
// to the same hash chain as everything else.
//
//   echo '{"type":"tool.call","decision":"allow","reason":"looked up the docs",
//          "data":{"tool":"search","hits":3}}' | agentweir emit --log LOG
//
// Honesty is the point: an emitted record is the agent's own claim, so it is
// always written with layer "emit" and confidence "best_effort", whatever the
// payload asks for. Self-reported events cannot forge network records, cannot
// choose their own sequence number, hash or session, and cannot claim a policy
// verdict the proxy did not make. Those fields are refused rather than ignored,
// so a typo or an attempt at forgery is visible.
#pragma once
#include <cstddef>
#include <set>
#include <string>
#include <utility>
#include <vector>
#include "audit.hpp"
#include "json.hpp"
#include "util.hpp"

namespace aw {

struct EmitInput {
  std::string type, decision = "observed", reason, rule, data;
};

inline const std::set<std::string>& emit_types() {
  // Deliberately no net.* types: network facts come from the proxy, not from the
  // program being observed.
  static const std::set<std::string> t = {
      "tool.call",  "tool.result", "file.read",  "file.write", "file.delete",
      "proc.exec",  "proc.exit",   "resource.read", "note",    "human.review",
  };
  return t;
}

inline bool parse_emit(const std::string& text, EmitInput& out, std::string& err) {
  Json v;
  if (!json_parse(text, v, err, 64u << 10)) {
    err = "invalid JSON: " + err;
    return false;
  }
  if (v.type != Json::Obj) {
    err = "the payload must be a JSON object";
    return false;
  }
  static const std::set<std::string> forbidden = {"v",   "seq",     "id",    "hash",
                                                  "prev", "ts",     "session", "agent",
                                                  "confidence", "layer"};
  static const std::set<std::string> allowed = {"type", "decision", "reason", "rule", "data"};
  for (const auto& kv : v.obj) {
    if (forbidden.count(kv.first)) {
      err = "the payload may not set \"" + kv.first +
            "\": the log owns that field, and a self-reported event cannot fill it in";
      return false;
    }
    if (!allowed.count(kv.first)) {
      err = "unknown field \"" + kv.first + "\" (allowed: type, decision, reason, rule, data)";
      return false;
    }
  }

  const std::string* type = v.str_field("type");
  if (!type) {
    err = "the payload needs a string \"type\"";
    return false;
  }
  if (!emit_types().count(*type)) {
    err = "\"" + *type + "\" is not an emittable event type (allowed: tool.call, tool.result, "
          "file.read, file.write, file.delete, proc.exec, proc.exit, resource.read, note, human.review)";
    return false;
  }
  out.type = *type;

  if (const Json* d = v.get("decision")) {
    if (d->type != Json::Str) {
      err = "\"decision\" must be a string";
      return false;
    }
    static const std::set<std::string> decisions = {"allow", "deny", "error", "observed",
                                                    "monitor_would_deny"};
    if (!decisions.count(d->str)) {
      err = "\"decision\" must be one of allow, deny, error, observed, monitor_would_deny";
      return false;
    }
    out.decision = d->str;
  }
  if (const Json* r = v.get("reason")) {
    if (r->type != Json::Str) {
      err = "\"reason\" must be a string";
      return false;
    }
    if (r->str.size() > 2000) {
      err = "\"reason\" is longer than 2000 characters";
      return false;
    }
    out.reason = r->str;
  }
  if (const Json* r = v.get("rule")) {
    if (r->type != Json::Str || r->str.size() > 64) {
      err = "\"rule\" must be a string of at most 64 characters";
      return false;
    }
    for (char c : r->str) {
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == ':';
      if (!ok) {
        err = "\"rule\" may only contain [A-Za-z0-9_.:-]";
        return false;
      }
    }
    out.rule = r->str;
  }

  if (const Json* d = v.get("data")) {
    if (d->type != Json::Obj) {
      err = "\"data\" must be a flat JSON object (string, number or boolean values)";
      return false;
    }
    if (d->obj.size() > 32) {
      err = "\"data\" has more than 32 fields";
      return false;
    }
    std::vector<std::string> parts;
    for (const auto& kv : d->obj) {
      if (kv.first.size() > 64) {
        err = "\"data\" field names must be at most 64 characters";
        return false;
      }
      if (!utf8_valid(kv.first)) {
        err = "\"data\" field name is not valid UTF-8";
        return false;
      }
      std::string value;
      if (kv.second.type == Json::Str) {
        if (kv.second.str.size() > 2000) {
          err = "\"data." + kv.first + "\" is longer than 2000 characters";
          return false;
        }
        if (!utf8_valid(kv.second.str)) {
          err = "\"data." + kv.first + "\" is not valid UTF-8";
          return false;
        }
        value = json_escape(kv.second.str, std::string::npos);
        parts.push_back("\"" + json_escape(kv.first, std::string::npos) + "\":\"" + value + "\"");
      } else if (kv.second.type == Json::Num) {
        parts.push_back("\"" + json_escape(kv.first, std::string::npos) + "\":" + kv.second.str);
      } else if (kv.second.type == Json::Bool) {
        parts.push_back("\"" + json_escape(kv.first, std::string::npos) + "\":" +
                        (kv.second.b ? "true" : "false"));
      } else {
        // Nested objects and arrays are refused, not flattened: a nested value
        // could smuggle a second record past a reader that scans for "type".
        err = "\"data." + kv.first + "\" must be a string, number or boolean";
        return false;
      }
    }
    out.data = "{" + join(parts, ",") + "}";
    if (out.data.size() > 4096) {
      err = "\"data\" is larger than 4096 bytes once encoded";
      return false;
    }
  }
  return true;
}

}  // namespace aw
