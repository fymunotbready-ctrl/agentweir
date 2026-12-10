// agentweir - egress firewall + audit log for AI agents (Layer 1 + 3 prototype).
//
//   agentweir run    --policy FILE [--log FILE] [--watch DIR] [--confine] -- COMMAND [ARGS...]
//   agentweir proxy  --policy FILE [--log FILE] [--listen HOST:PORT]
//   agentweir mcp-proxy [--policy FILE] [--log FILE] -- MCP-SERVER [ARGS...]
//   agentweir emit   --log FILE  (JSON event on stdin)
//   agentweir check  --policy FILE HOST:PORT [METHOD]
//   agentweir gate   LOG --policy FILE|BUNDLE [--pub KEYFILE] [--require-signed] [--summary FILE]
//   agentweir verify LOGFILE [--key FILE]
//   agentweir checkpoint LOGFILE [--key FILE]
//   agentweir selftest
//
// HONEST LIMITATION: by default this works by pointing the agent at a local
// proxy through environment variables. A program that ignores proxy settings,
// or opens raw sockets, is NOT restricted. `run --confine` (Linux) changes
// that for the network only: the command runs in its own network namespace,
// where the kernel gives it no route except a loopback relay to this proxy. It
// is still not a filesystem or process sandbox; see README.md.
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <thread>
#include <utility>
#include <vector>
#include "audit.hpp"
#include "confine.hpp"
#include "emit.hpp"
#include "fs.hpp"
#include "json.hpp"
#include "mcp.hpp"
#include "net.hpp"
#include "policy.hpp"
#include "seatbelt.hpp"
#if defined(__linux__) && __has_include(<linux/landlock.h>)
#include <linux/landlock.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <fcntl.h>
#endif
#include "sha256.hpp"
#include "verify_bundle_py.hpp"
#include "verify_bundle_js.hpp"
#include "ed25519.hpp"
#include "util.hpp"

using namespace aw;

// Set by the build (see Makefile). The release workflow passes the git tag, so a
// binary can no longer claim a version that does not match the release it shipped in.
#ifndef AGENTWEIR_VERSION
#define AGENTWEIR_VERSION "0.0.0-dev"
#endif
static const char* const kVersion = AGENTWEIR_VERSION;

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_child = 0;
static std::atomic<bool> g_child_exited{false};

static void on_signal(int sig) {
  g_stop = 1;
  if (g_child > 0) kill(static_cast<pid_t>(g_child), sig);
}

struct Server {
  Policy policy;
  AuditLog* log = nullptr;
  std::string session, agent;
  std::atomic<uint64_t> next_id{0};
  std::atomic<int> active{0};
};

// A per-process id so events from one run can be grouped in a report. It is not
// a secret and carries no information about the machine.
static std::string new_session_id() {
  char b[48];
  std::snprintf(b, sizeof b, "sess_%08x%04x", static_cast<unsigned>(time(nullptr)),
                static_cast<unsigned>(getpid() & 0xffff));
  return b;
}

// A JSON string value for an event's `data` object. Values pass through the
// secret filter and are escaped here, so nothing the observed program controls
// can add structure to a record.
static std::string q(const std::string& s, size_t max = 400) {
  return "\"" + json_escape(redact_secrets(s), max) + "\"";
}

static void record_capture_error(const char* what, const std::exception& e) {
  std::fprintf(stderr, "agentweir: could not record %s: %s\n", what, e.what());
}

static const int kMaxConnections = 1024;
static const int kIdleMs = 120000;

struct Request {
  std::string method, target, version;
  std::vector<std::pair<std::string, std::string>> headers;
};

static bool parse_request(const std::string& head, Request& req) {
  const size_t eol = head.find("\r\n");
  if (eol == std::string::npos) return false;
  const std::string first = head.substr(0, eol);
  const size_t s1 = first.find(' ');
  const size_t s2 = first.rfind(' ');
  if (s1 == std::string::npos || s2 == s1) return false;
  req.method = first.substr(0, s1);
  req.target = first.substr(s1 + 1, s2 - s1 - 1);
  req.version = first.substr(s2 + 1);
  if (req.method.empty() || req.target.empty() || req.target.find(' ') != std::string::npos) return false;
  if (req.version.rfind("HTTP/1.", 0) != 0) return false;
  for (char c : req.method)
    if (c < 'A' || c > 'Z') return false;
  size_t pos = eol + 2;
  while (pos < head.size()) {
    const size_t e = head.find("\r\n", pos);
    if (e == std::string::npos || e == pos) break;
    const std::string line = head.substr(pos, e - pos);
    pos = e + 2;
    const size_t c = line.find(':');
    if (c == std::string::npos || c == 0) return false;  // also rejects obsolete line folding
    const std::string name = line.substr(0, c);
    for (char ch : name)
      if (ch == ' ' || ch == '\t') return false;
    req.headers.emplace_back(name, trim(line.substr(c + 1)));
  }
  return true;
}

// default_port < 0 means the port is mandatory (CONNECT).
static bool split_host_port(const std::string& auth, std::string& host, int& port, int default_port) {
  if (auth.empty() || auth.find('@') != std::string::npos || auth.find('[') != std::string::npos)
    return false;  // user-info and IPv6 literals are not supported
  const size_t c = auth.rfind(':');
  const std::string h = (c == std::string::npos) ? auth : auth.substr(0, c);
  host = normalize_host(h);
  if (host.empty()) return false;
  if (c == std::string::npos) {
    if (default_port < 0) return false;
    port = default_port;
    return true;
  }
  port = parse_port(auth.substr(c + 1));
  return port > 0;
}

static bool violates_policy(const Policy& pol, const std::string& host, int port,
                            const std::string& method, bool is_connect, std::string& reason) {
  if (!pol.host_allowed(host)) {
    reason = "host not in allowlist";
    return true;
  }
  if (!pol.port_allowed(port)) {
    reason = "port " + std::to_string(port) + " not allowed";
    return true;
  }
  if (!is_connect && pol.deny_methods.count(method)) {
    reason = "method " + method + " denied by policy";
    return true;
  }
  return false;
}

static void reply(int fd, int code, const char* text, const std::string& msg) {
  const std::string body = "agentweir: " + msg + "\n";
  send_all(fd, "HTTP/1.1 " + std::to_string(code) + " " + text +
                   "\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) +
                   "\r\nConnection: close\r\n\r\n" + body);
}

// Extracts the server name from a TLS ClientHello. Returns empty when the bytes
// are not a ClientHello or no SNI extension is present. This is host metadata
// only; the encrypted payload is never read.
static std::string extract_sni(const std::string& data) {
  if (data.size() < 5 || static_cast<unsigned char>(data[0]) != 0x16) return "";
  size_t p = 5;  // skip record header (type, version, length)
  if (p >= data.size()) return "";
  // handshake header
  if (static_cast<unsigned char>(data[p]) != 0x01) return "";  // ClientHello
  p += 4;  // type + 3-byte length
  if (p + 2 > data.size()) return "";
  p += 2;  // client version
  p += 32;  // random
  if (p >= data.size()) return "";
  // session id
  if (p + 1 > data.size()) return "";
  size_t sid = static_cast<unsigned char>(data[p]);
  p += 1 + sid;
  if (p + 2 > data.size()) return "";
  // cipher suites
  uint16_t cslen = (static_cast<unsigned char>(data[p]) << 8) | static_cast<unsigned char>(data[p + 1]);
  p += 2 + cslen;
  if (p + 1 > data.size()) return "";
  // compression methods
  size_t cmlen = static_cast<unsigned char>(data[p]);
  p += 1 + cmlen;
  if (p + 2 > data.size()) return "";
  // extensions
  uint16_t extlen = (static_cast<unsigned char>(data[p]) << 8) | static_cast<unsigned char>(data[p + 1]);
  p += 2;
  size_t end = p + extlen;
  if (end > data.size()) end = data.size();
  while (p + 4 <= end) {
    uint16_t type = (static_cast<unsigned char>(data[p]) << 8) | static_cast<unsigned char>(data[p + 1]);
    uint16_t len = (static_cast<unsigned char>(data[p + 2]) << 8) | static_cast<unsigned char>(data[p + 3]);
    p += 4;
    if (type == 0x0000) {  // server_name
      if (p + 2 > end) return "";
      // server name list length
      p += 2;
      while (p + 3 <= end) {
        unsigned char nametype = static_cast<unsigned char>(data[p]);
        uint16_t namelen = (static_cast<unsigned char>(data[p + 1]) << 8) | static_cast<unsigned char>(data[p + 2]);
        p += 3;
        if (nametype == 0 && p + namelen <= end) {
          return data.substr(p, namelen);
        }
        p += namelen;
      }
      return "";
    }
    p += len;
  }
  return "";
}

static void handle(Server& S, Fd client, uint64_t id) {
  const timeval rcv = {10, 0}, snd = {30, 0};
  setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &rcv, sizeof rcv);
  setsockopt(client.get(), SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof snd);

  auto rec = [&](const char* type, const char* decision, const std::string& method,
                 const std::string& host, int port, const std::string& reason, uint64_t up = 0,
                 uint64_t down = 0) {
    Event e;
    e.type = type;
    e.layer = "net";
    // enforced: the proxy refused it. observed: we saw it but could not block it.
    e.confidence = S.policy.enforce ? "enforced" : "observed";
    e.decision = decision;
    e.session = S.session;
    e.agent = S.agent;
    e.conn = id;
    e.method = method;
    e.host = host;
    e.port = port;
    e.reason = reason;
    e.up = up;
    e.down = down;
    S.log->record(e);
    if (std::strcmp(type, "net.connect") == 0 && std::strcmp(decision, "allow") != 0) {
      const std::string who = host.empty() ? "(malformed request)" : host + ":" + std::to_string(port);
      const char* label = std::strcmp(decision, "deny") == 0 ? "BLOCKED"
                          : std::strcmp(decision, "error") == 0 ? "ERROR" : "WOULD BLOCK";
      const std::string msg = std::string("agentweir: ") + label + " " + who + " - " +
                              json_escape(reason, 120) + "\n";
      std::fputs(msg.c_str(), stderr);
    }
  };
  auto bad = [&](int code, const char* text, const std::string& why) {
    rec("net.connect", "deny", "", "", 0, why);
    reply(client.get(), code, text, why);
  };

  std::string head, rest;
  const int rc = read_head(client.get(), head, rest, 16384);
  if (rc == -2) return bad(431, "Request Header Fields Too Large", "request headers too large");
  if (rc != 0) return;

  Request rq;
  if (!parse_request(head, rq)) return bad(400, "Bad Request", "malformed request");

  const bool is_connect = rq.method == "CONNECT";
  std::string host, path;
  int port = 0;
  if (is_connect) {
    if (!split_host_port(rq.target, host, port, -1)) return bad(400, "Bad Request", "invalid CONNECT target");
  } else {
    static const std::set<std::string> known = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"};
    if (!known.count(rq.method)) return bad(405, "Method Not Allowed", "method not supported");
    const std::string lt = to_lower(rq.target);
    if (lt.rfind("https://", 0) == 0) return bad(400, "Bad Request", "use CONNECT for https");
    if (lt.rfind("http://", 0) != 0) return bad(400, "Bad Request", "proxy requests need an absolute http:// URL");
    const std::string after = rq.target.substr(7);
    const size_t slash = after.find_first_of("/?#");
    const std::string auth = after.substr(0, slash);
    path = (slash == std::string::npos) ? "/" : after.substr(slash);
    if (path[0] != '/') path = "/" + path;
    if (!split_host_port(auth, host, port, 80)) return bad(400, "Bad Request", "invalid host in URL");
  }

  std::string reason;
  const bool violates = violates_policy(S.policy, host, port, rq.method, is_connect, reason);
  if (violates && S.policy.enforce) {
    rec("net.connect", "deny", rq.method, host, port, reason);
    return reply(client.get(), 403, "Forbidden", "blocked by policy: " + reason);
  }

  ConnectResult cr = connect_host(host, port, S.policy.enforce && !S.policy.private_ok(host), 8000);
  if (cr.blocked) {
    rec("net.connect", "deny", rq.method, host, port, cr.error);
    return reply(client.get(), 403, "Forbidden", "blocked by policy: " + cr.error);
  }
  if (!cr.fd.ok()) {
    rec("net.connect", "error", rq.method, host, port, cr.error);
    return reply(client.get(), 502, "Bad Gateway", cr.error);
  }
  const char* dec = "allow";
  if (violates) {
    dec = "monitor_would_deny";
    rec("net.connect", dec, rq.method, host, port, reason);
  } else if (cr.saw_private && !S.policy.private_ok(host)) {
    dec = "monitor_would_deny";
    rec("net.connect", dec, rq.method, host, port, "host resolves to a private or internal address");
  } else {
    rec("net.connect", dec, rq.method, host, port, "allowlisted");
  }

  Fd upstream = std::move(cr.fd);
  const timeval usnd = {30, 0};
  setsockopt(upstream.get(), SOL_SOCKET, SO_SNDTIMEO, &usnd, sizeof usnd);

  uint64_t up = 0, down = 0;
  std::string sni;
  if (is_connect) {
    if (!send_all(client.get(), "HTTP/1.1 200 Connection Established\r\n\r\n")) return;
    // Peek at the first TLS bytes so the SNI can be recorded (and, when
    // inspect_https is set, checked against the host the client asked for).
    // Wait for the first bytes (up to 2s), then drain anything already
    // buffered with a short timeout so we do not stall on a client that has
    // sent its whole ClientHello in one packet.
    timeval tv = {2, 0};
    setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    char buf[16384];
    std::string first;
    const ssize_t n0 = ::recv(client.get(), buf, sizeof buf, 0);
    if (n0 > 0) first.append(buf, static_cast<size_t>(n0));
    timeval tv2 = {0, 50000};
    setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof tv2);
    for (int i = 0; i < 4 && first.size() < 4096; ++i) {
      const ssize_t n = ::recv(client.get(), buf, sizeof buf, 0);
      if (n <= 0) break;
      first.append(buf, static_cast<size_t>(n));
    }
    sni = extract_sni(first);
    if (!sni.empty()) {
      const std::string sni_host = normalize_host(sni);
      Event te;
      te.type = "net.tls";
      te.layer = "net";
      te.confidence = S.policy.enforce ? "enforced" : "observed";
      te.decision = "allow";
      te.session = S.session;
      te.agent = S.agent;
      te.conn = id;
      te.method = "CONNECT";
      te.host = sni_host.empty() ? sni : sni_host;
      te.port = port;
      te.reason = "TLS SNI observed";
      try { S.log->record(te); } catch (...) {}
      if (S.policy.inspect_https && !sni_host.empty() && sni_host != host) {
        Event be;
        be.type = "net.connect";
        be.layer = "net";
        be.confidence = S.policy.enforce ? "enforced" : "observed";
        // Monitor mode observes only: record a would-deny and keep the tunnel open.
        be.decision = S.policy.enforce ? "deny" : "monitor_would_deny";
        be.session = S.session;
        be.agent = S.agent;
        be.conn = id;
        be.method = "CONNECT";
        be.host = host;
        be.port = port;
        be.reason = "TLS SNI '" + sni_host + "' does not match CONNECT host '" + host + "'";
        try { S.log->record(be); } catch (...) {}
        dec = "monitor_would_deny";
        if (S.policy.enforce) {
          ::shutdown(client.get(), SHUT_RDWR);
          return;
        }
      }
    }
    // Restore the client receive timeout that the SNI peek shortened.
    timeval rcv0 = {10, 0};
    setsockopt(client.get(), SOL_SOCKET, SO_RCVTIMEO, &rcv0, sizeof rcv0);
    if (!first.empty()) {
      if (!send_all(upstream.get(), first)) return;
      up += first.size();
    }
  } else {
    // Rebuild the request: the Host header always matches the host we vetted, so a
    // client cannot say "allowed.com" in the URL and "evil.com" in Host.
    std::string out = rq.method + " " + path + " HTTP/1.1\r\nHost: " + host +
                      (port != 80 ? ":" + std::to_string(port) : "") + "\r\n";
    for (const auto& h : rq.headers) {
      const std::string n = to_lower(h.first);
      if (n == "host" || n == "proxy-connection" || n == "proxy-authorization" || n == "connection" ||
          n == "keep-alive" || n == "upgrade")
        continue;
      out += h.first + ": " + h.second + "\r\n";
    }
    out += "Connection: close\r\n\r\n";
    if (!send_all(upstream.get(), out)) return;
  }
  if (!rest.empty()) {
    if (!send_all(upstream.get(), rest)) return;
    up += rest.size();
  }
  relay(client.get(), upstream.get(), kIdleMs, up, down);
  rec("net.close", dec, rq.method, host, port, "closed", up, down);
}

static Fd make_listener(const std::string& host, int port, int& bound, std::string& err) {
  Fd fd(::socket(AF_INET, SOCK_STREAM, 0));
  if (!fd.ok()) {
    err = std::strerror(errno);
    return Fd();
  }
  const int one = 1;
  setsockopt(fd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  sockaddr_in a;
  std::memset(&a, 0, sizeof a);
  a.sin_family = AF_INET;
  a.sin_port = htons(static_cast<uint16_t>(port));
  if (inet_pton(AF_INET, host.c_str(), &a.sin_addr) != 1) {
    err = "listen address must be an IPv4 address like 127.0.0.1";
    return Fd();
  }
  if (::bind(fd.get(), reinterpret_cast<sockaddr*>(&a), sizeof a) != 0 || ::listen(fd.get(), 1024) != 0) {
    err = std::strerror(errno);
    return Fd();
  }
  socklen_t len = sizeof a;
  getsockname(fd.get(), reinterpret_cast<sockaddr*>(&a), &len);
  bound = ntohs(a.sin_port);
  return fd;
}

static void accept_loop(Server& S, int lfd, std::atomic<bool>& stop) {
  while (!stop && !g_stop) {
    pollfd p = {lfd, POLLIN, 0};
    if (poll(&p, 1, 200) <= 0) continue;
    Fd c(::accept(lfd, nullptr, nullptr));
    if (!c.ok()) continue;
    if (S.active >= kMaxConnections) {
      reply(c.get(), 503, "Service Unavailable", "too many connections");
      continue;
    }
    ++S.active;
    const uint64_t id = ++S.next_id;
    try {
      std::thread([&S, id](Fd cl) {
        try {
          handle(S, std::move(cl), id);
        } catch (const std::exception& e) {
          // Never swallow this silently: a failure here means a connection was
          // dropped and its event was not recorded, and the user has to know.
          std::fprintf(stderr, "agentweir: connection %llu failed: %s\n",
                       static_cast<unsigned long long>(id), e.what());
        } catch (...) {
          std::fprintf(stderr, "agentweir: connection %llu failed (unknown error)\n",
                       static_cast<unsigned long long>(id));
        }
        --S.active;
      }, std::move(c)).detach();
    } catch (...) {
      --S.active;
    }
  }
}

struct Opts {
  std::string policy, log = "agentweir-audit.jsonl", listen = "127.0.0.1:8899";
  std::string session, agent = "unknown", watch;
  size_t rotate_bytes = 64u << 20;
  int keep = 5;
  bool confine = false;  // run only: kernel-enforced network namespace
  std::vector<std::string> rest;
};

static bool parse_opts(int argc, char** argv, int start, bool cmd_mode, Opts& o, std::string& err) {
  for (int i = start; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--") {
      for (++i; i < argc; ++i) o.rest.push_back(argv[i]);
      return true;
    }
    if (a == "--confine") {
      o.confine = true;
      continue;
    }
    if (a == "--policy" || a == "--log" || a == "--listen" || a == "--session" ||
        a == "--agent" || a == "--rotate-bytes" || a == "--keep" || a == "--watch") {
      if (i + 1 >= argc) {
        err = "missing value for " + a;
        return false;
      }
      const std::string v = argv[++i];
      if (a == "--policy") o.policy = v;
      else if (a == "--log") o.log = v;
      else if (a == "--listen") o.listen = v;
      else if (a == "--session") o.session = v;
      else if (a == "--agent") o.agent = v;
      else if (a == "--watch") o.watch = v;
      else if (a == "--rotate-bytes") {
        char* end = nullptr;
        const unsigned long long n = std::strtoull(v.c_str(), &end, 10);
        if (!end || *end || n > (1ull << 32)) {
          err = "bad --rotate-bytes value (bytes, 0 disables rotation)";
          return false;
        }
        o.rotate_bytes = static_cast<size_t>(n);
      } else {
        const int k = parse_port(v == "0" ? "1" : v);
        if (k < 0) {
          err = "bad --keep value";
          return false;
        }
        o.keep = k;
      }
    } else if (!a.empty() && a[0] == '-') {
      err = "unknown option " + a;
      return false;
    } else {
      o.rest.push_back(a);
      if (cmd_mode) {
        for (++i; i < argc; ++i) o.rest.push_back(argv[i]);
        return true;
      }
    }
  }
  return true;
}

static int usage() {
  std::cerr << "agentweir - egress firewall and audit log for AI agents\n\n"
               "  agentweir run    --policy FILE [--log FILE] [--watch DIR] [--confine] -- CMD...\n"
               "  agentweir proxy  --policy FILE [--log FILE] [--listen 127.0.0.1:8899]\n"
               "  agentweir mcp-proxy [--policy FILE] [--log FILE] -- MCP-SERVER [ARGS...]\n"
               "  agentweir emit   --log FILE              (JSON event on stdin)\n"
               "  agentweir check  --policy FILE HOST:PORT [METHOD]\n"
               "  agentweir verify LOGFILE [--key FILE]   chain, rotation and checkpoint\n"
               "  agentweir checkpoint LOGFILE [--key FILE]  sign the chain as it is now\n"
               "  agentweir redact [--check]           filter secrets from stdin\n"
               "  agentweir report LOGFILE            what the program connected to\n"
               "  agentweir hall   LOGFILE [--follow] [--interval MS]  scan, or follow as a daemon\n"
               "  agentweir push   --log FILE [--api URL] [--token T] [--name N] [--agent A] [--org ID]\n"
               "  agentweir pull   --session ID [--api URL] [--token T] [--out FILE]\n"
               "  agentweir suggest LOGFILE           draft a policy from what was observed\n"
               "  agentweir questionnaire LOGFILE     draft a security questionnaire from observed behavior\n"
               "  agentweir init [FILE] [--template NAME]  starter policy (default policy.conf)\n"
               "  agentweir policy check FILE          validate a policy\n"
               "  agentweir policy explain FILE        plain-English summary\n"
               "  agentweir policy keygen [--out FILE] create an ed25519 signing key\n"
               "  agentweir policy sign FILE [--key KEYFILE] [--out BUNDLE]\n"
               "  agentweir policy verify BUNDLE --pub KEYFILE\n"
               "  agentweir policy diff OLD NEW        semantic changes (exit 1 if any)\n"
               "  agentweir licence keygen [--out FILE] create an ed25519 licence key\n"
               "  agentweir licence issue --key KEYFILE --to NAME --expires YYYY-MM-DD [--out FILE]\n"
               "                  issue an offline licence line\n"
               "  agentweir licence verify FILE [--pub KEYFILE] [--at YYYY-MM-DD]\n"
               "                  signature, edit and expiry check, with no server\n"
               "  agentweir gate LOG --policy FILE|BUNDLE [--pub KEYFILE] [--require-signed]\n"
               "                  [--summary FILE]  CI check: log vs policy\n"
               "  agentweir timeline LOG [--json] [--session ID]  ordered steps + causal edges\n"
               "  agentweir demo                      bundled harmless demo agent\n"
               "  agentweir audit LOGFILE             readable audit log + chain check\n"
               "  agentweir evidence LOGFILE --out report.html [--bundle FILE.zip]\n"
                               "  agentweir export LOGFILE --from DATE --to DATE [--out report.html] [--bundle FILE.zip]\n"
                "                  retention/date-range export pack (immutable bundle)\n"
                "  agentweir retain LOGFILE --before DATE [--out FILE] [--dry-run]\n"
                "                  prune records older than DATE; the trimmed chain still verifies\n"
               "  agentweir fleet SOURCE... [--key FILE] [--out report.html]\n"
               "                  one row per log or evidence bundle: does each one verify?\n"
               "  agentweir confine-profile [--proxy 127.0.0.1:8899]\n"
               "                  print the macOS seatbelt profile `run --confine` applies\n"
               "  agentweir selftest\n"
               "  agentweir version\n"
               "\n"
               "Logging options (run/proxy/mcp-proxy/emit):\n"
               "  --session ID --agent NAME --rotate-bytes N --keep N\n"
               "Capture: run --watch DIR records file creates, edits and deletions there.\n"
               "Kernel confinement: run --confine (Linux) puts the command in its own network\n"
               "namespace where the only route is a loopback relay to the proxy. On Linux 5.13+\n"
               "it also applies a best-effort Landlock policy that allows writes only in the\n"
               "current directory, /tmp and /dev (reads and execution work everywhere);\n"
               "a kernel without Landlock leaves the command running with network confinement\n"
               "only. On macOS it applies a seatbelt profile that allows outbound only to\n"
               "the proxy port; that path is experimental and not yet tested on real hardware.\n";
  return 2;
}

// Reads an optional "--key FILE" from the arguments after a log path.
static bool parse_key_arg(int argc, char** argv, int start, std::string& key, std::string& err) {
  for (int i = start; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--key") {
      if (i + 1 >= argc) {
        err = "missing value for --key";
        return false;
      }
      key = argv[++i];
    } else {
      err = "unknown option " + a;
      return false;
    }
  }
  return true;
}

// Prints the macOS seatbelt profile that `run --confine` applies. It is plain
// text so it can be reviewed and diffed on any OS, and the same function writes
// the file the Mac uses, so what you read is what the kernel gets.
static int cmd_confine_profile(int argc, char** argv) {
  std::string listen = "127.0.0.1:8899";
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--proxy") {
      if (i + 1 >= argc) {
        std::cerr << "error: missing value for --proxy\n";
        return 2;
      }
      listen = argv[++i];
    } else {
      std::cerr << "error: unknown option " << a << "\n";
      return 2;
    }
  }
  const size_t c = listen.rfind(':');
  if (c == std::string::npos || listen.substr(0, c) != "127.0.0.1") {
    std::cerr << "error: --proxy must look like 127.0.0.1:8899 (the proxy is local)\n";
    return 2;
  }
  const int port = parse_port(listen.substr(c + 1));
  if (port < 1) {
    std::cerr << "error: --proxy has no valid port\n";
    return 2;
  }
  const std::string text = seatbelt_profile_text(port);
  if (text.empty()) {
    std::cerr << "error: cannot build a seatbelt profile for port " << port << "\n";
    return 2;
  }
  std::cout << text;
  return 0;
}

static int cmd_selftest() {
  struct V { std::string in, out; };
  const std::vector<V> v = {
      {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
      {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
      {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
       "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"},
      {std::string(1000000, 'a'), "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"}};
  int bad = 0;
  for (const auto& t : v) {
    const bool ok = Sha256::of(t.in) == t.out;
    std::cout << (ok ? "PASS" : "FAIL") << " sha256 vector (" << t.in.size() << " bytes)\n";
    if (!ok) ++bad;
  }
  // Ed25519 (RFC 8032 section 7.1), the signature used by policy bundles. A
  // wrong signature, or an edited one, must never verify.
  struct EV { const char* sk; const char* pk; const char* msg; const char* sig; };
  const std::vector<EV> evs = {
      {"9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
       "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
       "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
       "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"},
      {"4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
       "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
       "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
       "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"},
      {"c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
       "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
       "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
       "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"},
  };
  auto unhex = [](const std::string& h) {
    std::string out;
    auto v = [](char c) { return c <= '9' ? c - '0' : (c | 32) - 'a' + 10; };
    for (size_t i = 0; i + 1 < h.size(); i += 2)
      out.push_back(static_cast<char>((v(h[i]) << 4) | v(h[i + 1])));
    return out;
  };
  for (size_t i = 0; i < evs.size(); ++i) {
    const std::string seed = unhex(evs[i].sk), pk = unhex(evs[i].pk);
    const std::string msg = unhex(evs[i].msg), want = unhex(evs[i].sig);
    unsigned char sk[64], sig[64];
    aw::ed25519::keypair_from_seed(sk, reinterpret_cast<const unsigned char*>(seed.data()));
    const bool pk_ok = std::string(reinterpret_cast<const char*>(sk) + 32, 32) == pk;
    aw::ed25519::sign_detached(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), sk);
    const bool sig_ok = std::string(reinterpret_cast<const char*>(sig), 64) == want;
    const bool verify_ok = aw::ed25519::verify_detached(
        reinterpret_cast<const unsigned char*>(want.data()),
        reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
        reinterpret_cast<const unsigned char*>(pk.data()));
    std::string tampered = want;
    tampered[0] = static_cast<char>(tampered[0] ^ 1);
    const bool tamper_ok = !aw::ed25519::verify_detached(
        reinterpret_cast<const unsigned char*>(tampered.data()),
        reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
        reinterpret_cast<const unsigned char*>(pk.data()));
    const bool good = pk_ok && sig_ok && verify_ok && tamper_ok;
    std::cout << (good ? "PASS" : "FAIL") << " ed25519 rfc8032 vector " << (i + 1) << "\n";
    if (!good) ++bad;
  }
  return bad ? 1 : 0;
}

static int cmd_verify(const std::string& path, const std::string& key_path) {
  std::string key, kerr;
  if (!key_path.empty()) {
    key = read_key_file(key_path, kerr);
    if (key.empty()) {
      std::cout << "FAILED: " << kerr << "\n";
      return 1;
    }
  }
  std::string err, last;
  uint64_t count = 0, seq = 0;
  if (!AuditLog::verify_locked(path, err, count, last, seq)) {
    std::cout << "FAILED: " << err << "\n";
    return 1;
  }
  std::ifstream cp(checkpoint_path(path));
  if (cp) {
    std::string cerr2;
    if (!check_checkpoint(path, key, cerr2)) {
      std::cout << "FAILED: checkpoint: " << cerr2 << "\n";
      return 1;
    }
    std::cout << "OK: " << count << " records across " << AuditLog::segments(path).size()
              << " file(s), chain valid, checkpoint matches, last hash " << last << "\n";
    return 0;
  }
  std::cout << "OK: " << count << " records across " << AuditLog::segments(path).size()
            << " file(s), chain valid, last hash " << last << "\n";
  if (count > 0)
    std::cout << "note: there is no checkpoint next to this log, so cutting off the newest "
                 "records would not be detected (see `agentweir checkpoint`)\n";
  return 0;
}

static int cmd_checkpoint(const std::string& path, const std::string& key_path) {
  std::string key, err;
  if (!key_path.empty()) {
    key = read_key_file(key_path, err);
    if (key.empty()) {
      std::cerr << "error: " << err << "\n";
      return 1;
    }
  }
  if (!write_checkpoint(path, key, err)) {
    std::cerr << "error: " << err << "\n";
    return 1;
  }
  std::cout << "wrote " << checkpoint_path(path)
            << (key.empty() ? " (unsigned: detects truncation only, not a forged checkpoint)"
                            : " (signed with the key file)")
            << "\n";
  return 0;
}

static int cmd_redact(bool check_only) {
  std::string in((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
  if (check_only) {
    // Used by the tests and by scripts that want to refuse secret-shaped input.
    const bool found = contains_secret_shape(in);
    std::cout << (found ? "SECRET-SHAPED TEXT FOUND\n" : "no secret-shaped text found\n");
    return found ? 1 : 0;
  }
  std::cout << redact_secrets(in);
  return 0;
}

static std::string field_str(const std::string& line, const std::string& key) {
  const std::string tag = "\"" + key + "\":\"";
  size_t p = line.find(tag);
  if (p == std::string::npos) return "";
  p += tag.size();
  std::string out;
  while (p < line.size() && line[p] != '"') {
    if (line[p] == '\\' && p + 1 < line.size()) {
      out.push_back(line[p + 1]);
      p += 2;
    } else {
      out.push_back(line[p++]);
    }
  }
  return out;
}

static long field_num(const std::string& line, const std::string& key) {
  const std::string tag = "\"" + key + "\":";
  const size_t p = line.find(tag);
  return p == std::string::npos ? 0 : std::strtol(line.c_str() + p + tag.size(), nullptr, 10);
}

// Both report and suggest only read logs whose hash chain verifies.
static bool load_verified(const std::string& path, std::vector<std::string>& lines) {
  std::string err, last;
  uint64_t count = 0, seq = 0;
  if (!AuditLog::verify_locked(path, err, count, last, seq)) {
    std::cerr << "error: log failed verification: " << err << "\n";
    return false;
  }
  // Rotation means the chain can span several files; read them oldest first.
  for (const std::string& seg : AuditLog::segments(path)) {
    std::ifstream in(seg);
    std::string line;
    while (std::getline(in, line)) lines.push_back(line);
  }
  return true;
}

static int cmd_report(const std::string& path) {
  std::vector<std::string> lines;
  if (!load_verified(path, lines)) return 1;
  struct C { long allow = 0, deny = 0, would = 0, err = 0; };
  std::map<std::string, C> m;
  for (const auto& l : lines) {
    if (field_str(l, "type") != "net.connect") continue;
    const std::string host = field_str(l, "host"), d = field_str(l, "decision");
    const std::string key = host.empty() ? "(malformed request)" : host + ":" + std::to_string(field_num(l, "port"));
    C& c = m[key];
    if (d == "allow") ++c.allow;
    else if (d == "deny") ++c.deny;
    else if (d == "monitor_would_deny") ++c.would;
    else ++c.err;
  }
  std::printf("%-38s %8s %8s %12s %7s\n", "HOST:PORT", "ALLOWED", "BLOCKED", "WOULD-BLOCK", "ERRORS");
  for (const auto& kv : m)
    std::printf("%-38s %8ld %8ld %12ld %7ld\n", kv.first.c_str(), kv.second.allow, kv.second.deny,
                kv.second.would, kv.second.err);

  // Human-readable summary beyond hosts.
  long records = 0, proc_exec = 0, file_write = 0, file_delete = 0, tool_call = 0,
       tool_deny = 0, emit = 0, net_block = 0, large = 0;
  for (const auto& l : lines) {
    ++records;
    const std::string t = field_str(l, "type");
    if (t == "proc.exec") ++proc_exec;
    else if (t == "file.write") ++file_write;
    else if (t == "file.delete") ++file_delete;
    else if (t == "tool.call") {
      ++tool_call;
      if (field_str(l, "decision") == "deny") ++tool_deny;
    }
    if (field_str(l, "layer") == "emit") ++emit;
    if (t == "net.connect" && field_str(l, "decision") == "deny") ++net_block;
    if (l.find("\"large\":true") != std::string::npos) ++large;
  }
  std::printf("\nSummary: %ld records\n", records);
  std::printf("  proc.exec: %ld   file.write: %ld   file.delete: %ld\n", proc_exec, file_write, file_delete);
  std::printf("  tool.call: %ld (denied: %ld)   emitted(best_effort): %ld\n", tool_call, tool_deny, emit);
  std::printf("  network blocked: %ld   large files: %ld\n", net_block, large);
  return 0;
}

static int cmd_hall(const std::string& path) {
  std::vector<std::string> lines;
  if (!load_verified(path, lines)) return 1;
  int flags = 0;
  std::printf("Hall monitor report for %s\n", path.c_str());
  std::printf("----------------------------------------\n");
  long net_block = 0, tool_deny = 0, file_delete = 0, emit = 0, large = 0;
  for (const auto& l : lines) {
    const std::string t = field_str(l, "type");
    const std::string d = field_str(l, "decision");
    if (t == "net.connect" && d == "deny") ++net_block;
    if (t == "tool.call" && d == "deny") ++tool_deny;
    if (t == "file.delete") ++file_delete;
    if (field_str(l, "layer") == "emit") ++emit;
    if (l.find("\"large\":true") != std::string::npos) ++large;
  }
  auto flag = [&](const char* msg, long n) {
    if (n > 0) { std::printf("FLAG: %s (%ld)\n", msg, n); ++flags; }
    else std::printf("ok:   %s (0)\n", msg);
  };
  flag("blocked network connections", net_block);
  flag("denied tool calls", tool_deny);
  flag("file deletions", file_delete);
  flag("agent self-reported (best_effort) records", emit);
  flag("large files (>8MiB, size only)", large);
  std::printf("\nTotal flags: %d\n", flags);
  return flags > 0 ? 1 : 0;
}

static int cmd_hall_follow(const std::string& path, int interval_ms) {
  struct sigaction sa;
  std::memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;
  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  std::fprintf(stderr, "agentweir: hall daemon watching %s (Ctrl-C to stop)\n", path.c_str());
  long offset = 0;
  struct stat st0;
  if (::stat(path.c_str(), &st0) == 0) offset = st0.st_size;  // start at tail
  std::string leftover;
  while (!g_stop) {
    struct stat st;
    if (::stat(path.c_str(), &st) != 0) {
      usleep(static_cast<useconds_t>(interval_ms) * 1000);
      continue;
    }
    if (st.st_size < offset) {
      offset = 0;
      leftover.clear();
    }
    if (st.st_size > offset) {
      std::ifstream in(path.c_str(), std::ios::binary);
      in.seekg(offset);
      std::string chunk((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
      offset += static_cast<long>(chunk.size());
      leftover += chunk;
      size_t pos = 0;
      while ((pos = leftover.find('\n')) != std::string::npos) {
        std::string line = leftover.substr(0, pos);
        leftover.erase(0, pos + 1);
        if (line.empty()) continue;
        const std::string t = field_str(line, "type");
        const std::string d = field_str(line, "decision");
        const char* why = nullptr;
        if (t == "net.connect" && d == "deny") why = "blocked network connection";
        else if (t == "tool.call" && d == "deny") why = "denied tool call";
        else if (t == "file.delete") why = "file deletion";
        else if (field_str(line, "layer") == "emit") why = "self-reported (best_effort) record";
        else if (line.find("\"large\":true") != std::string::npos) why = "large file";
        if (why) {
          std::printf("FLAG: %s (seq=%ld)\n", why, field_num(line, "seq"));
          std::fflush(stdout);
        }
      }
    }
    usleep(static_cast<useconds_t>(interval_ms) * 1000);
  }
  return 0;
}

static int cmd_questionnaire(const std::string& path) {
  std::vector<std::string> lines;
  if (!load_verified(path, lines)) return 1;
  // Basic evidence counts.
  long records = 0, net_block = 0, tool_deny = 0, file_delete = 0, emit = 0;
  std::set<std::string> hosts, blocked;
  for (const auto& l : lines) {
    ++records;
    const std::string t = field_str(l, "type"), d = field_str(l, "decision");
    if (t == "net.connect") {
      const std::string h = field_str(l, "host");
      if (!h.empty()) hosts.insert(h);
      if (d == "deny") { ++net_block; if (!h.empty()) blocked.insert(h); }
    }
    if (t == "tool.call" && d == "deny") ++tool_deny;
    if (t == "file.delete") ++file_delete;
    if (field_str(l, "layer") == "emit") ++emit;
  }
  std::printf("# Security questionnaire (auto-drafted by agentweir)\n");
  std::printf("# Source: %s   Records: %ld\n\n", path.c_str(), records);
  std::printf("## Network egress\n");
  std::printf("Q: Does the agent make outbound network calls?\n");
  std::printf("A: Yes. %zu distinct host(s) contacted: ", hosts.size());
  for (const auto& h : hosts) std::printf("%s ", h.c_str());
  std::printf("\n\n");
  std::printf("Q: Are outbound calls restricted to an allowlist?\n");
  std::printf("A: %s (%ld blocked attempt(s) during the observed run).\n\n", net_block > 0 ? "Yes, enforced" : "Policy applied; no blocked attempts observed", net_block);
  std::printf("Q: Which hosts were blocked?\n");
  if (blocked.empty()) std::printf("A: None.\n\n");
  else { for (const auto& h : blocked) std::printf("A: %s\n", h.c_str()); std::printf("\n"); }
  std::printf("## Tooling and data\n");
  std::printf("Q: Were any tool calls denied by policy?\nA: %ld denied.\n\n", tool_deny);
  std::printf("Q: Were any files deleted?\nA: %ld deletion(s) observed.\n\n", file_delete);
  std::printf("Q: Are any records self-reported (best_effort)?\nA: %ld self-reported record(s); treat as unverified.\n\n", emit);
  std::printf("## Audit integrity\n");
  std::printf("Q: Is the audit log tamper-evident?\nA: Hash-chained JSONL; verify with 'agentweir verify %s'.\n\n", path.c_str());
  std::printf("# NOTE: Review every answer. Auto-drafted answers reflect observed behavior, not policy intent.\n");
  return 0;
}

static int cmd_init_preset(const std::string& preset, const std::string& path) {
  std::vector<std::string> hosts;
  if (preset == "claude-code") {
    hosts = {"api.anthropic.com", "registry.npmjs.org", "*.github.com", "github.com",
             "pypi.org", "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org"};
  } else if (preset == "codex") {
    hosts = {"api.openai.com", "registry.npmjs.org", "*.github.com", "github.com",
             "pypi.org", "files.pythonhosted.org"};
  } else if (preset == "cursor") {
    hosts = {"api.cursor.sh", "registry.npmjs.org", "*.github.com", "github.com",
             "pypi.org", "files.pythonhosted.org"};
  } else if (preset == "generic") {
    hosts = {"registry.npmjs.org", "*.github.com", "github.com", "pypi.org",
             "files.pythonhosted.org", "proxy.golang.org", "sum.golang.org",
             "api.openai.com", "api.anthropic.com"};
  } else {
    std::cerr << "error: unknown preset: " << preset << "\n";
    std::cerr << "available: claude-code, codex, cursor, generic\n";
    return 2;
  }
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) { std::cerr << "error: cannot write " << path << "\n"; return 2; }
  f << "# AgentWeir policy generated by: agentweir init --preset " << preset << "\n";
  f << "# STARTING POINT - review every host. This list is a guess, not an endorsement.\n";
  f << "# Default deny: anything not listed below is blocked.\n\n";
  f << "mode = enforce\n\n";
  f << "# Network: allow exact hosts and *.suffix, with ports.\n";
  for (const auto& h : hosts) f << "allow = " << h << "\n";
  f << "\n# Private/internal addresses are blocked by default.\n";
  f << "# To allow one: allow_private = myhost\n\n";
  f << "# Per-verb blocking for plain HTTP (optional; one verb per line).\n";
  f << "# deny_method = POST\n";
  f << "# deny_method = DELETE\n\n";
  f << "# MCP tool calls: deny by tool name, one name per line (name filtering only).\n";
  f << "# deny_tool = shell_exec\n";
  f << "# deny_tool = run_command\n";
  f.close();
  std::cout << "wrote " << path << " (preset " << preset << ")\n";
  std::cout << "REVIEW THIS FILE: host list is a starting point, not a guarantee.\n";
  return 0;
}

static int cmd_init(const std::string& path) {
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) { std::cerr << "error: cannot write " << path << "\n"; return 2; }
  f << "# AgentWeir starter policy.\n"
       "# Default deny: anything not listed below is blocked.\n"
       "# Edit to fit your agent, then run: agentweir check --policy " << path << " HOST:PORT\n\n"
       "mode = enforce\n\n"
       "# Network: allow exact hosts and *.suffix, with ports.\n"
       "allow = localhost\nallow = 127.0.0.1\n"
       "# allow = api.openai.com\n"
       "# allow = *.github.com\n\n"
       "# Private/internal addresses are blocked by default.\n"
       "# To allow one: allow_private = myhost\n\n"
       "# Per-verb blocking for plain HTTP (optional; one verb per line).\n"
       "# deny_method = POST\n"
       "# deny_method = DELETE\n\n"
       "# MCP tool calls: deny by tool name, one name per line (name filtering only).\n"
       "# deny_tool = shell_exec\n"
       "# deny_tool = run_command\n\n"
       "# Audit log settings are CLI flags, not policy keys.\n";
  f.close();
  std::cout << "wrote " << path << "\n";
  std::cout << "next: edit it, then 'agentweir run --policy " << path << " --log audit.jsonl -- <your command>'\n";
  return 0;
}

static int cmd_audit(const std::string& path) {
  std::vector<std::string> lines;
  if (!load_verified(path, lines)) return 1;
  std::cout << "Audit log: " << path << "\n";
  std::cout << "Records: " << lines.size() << "\n\n";
  for (const auto& l : lines) {
    const std::string t = field_str(l, "type");
    const std::string dec = field_str(l, "decision");
    const std::string host = field_str(l, "host");
    const int port = std::atoi(field_str(l, "port").c_str());
    const std::string reason = field_str(l, "reason");
    if (t == "net.connect") {
      std::cout << "  [" << dec << "] " << host;
      if (port > 0) std::cout << ":" << port;
      if (!reason.empty()) std::cout << "  (" << reason << ")";
      std::cout << "\n";
    } else if (t == "tool.call") {
      std::cout << "  tool " << field_str(l, "data") << " -> " << dec << "\n";
    } else if (t == "proc.exec") {
      std::cout << "  exec " << field_str(l, "data") << "\n";
    } else if (t == "proc.exit") {
      std::cout << "  exit " << field_str(l, "data") << "\n";
    } else if (t == "file.delete" || t == "file.write") {
      std::cout << "  " << t << " " << field_str(l, "data") << "\n";
    } else if (t == "net.confine") {
      std::cout << "  confined via " << field_str(l, "data") << "\n";
    } else {
      std::cout << "  " << t << "\n";
    }
  }
  std::cout << "\nChain verification:\n";
  // Re-run verify logic by calling cmd_verify on the same path (prints result).
  return cmd_verify(path, "");
}

static int cmd_demo() {
  char tmpl[] = "/tmp/agentweir-demo-XXXXXX";
  char* d = mkdtemp(tmpl);
  if (!d) { std::perror("mkdtemp"); return 2; }
  std::string dir = d;
  // starter policy: allow localhost only
  {
    std::ofstream f(dir + "/policy.conf");
    f << "mode = enforce\nallow = localhost\nallow = 127.0.0.1\n";
  }
  // a file to read
  {
    std::ofstream f(dir + "/note.txt");
    f << "hello from agentweir demo\n";
  }
  std::string log = dir + "/audit.jsonl";
  // resolve self
  std::string self = "agentweir";
#ifdef __linux__
  char buf[4096];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf)-1);
  if (n > 0) { buf[n] = '\0'; self = buf; }
#elif defined(__APPLE__)
  // best-effort
#endif
  // Write a demo script to avoid shell-quoting issues.
  {
    std::ofstream s(dir + "/demo.sh");
    s << "#!/bin/sh\n";
    s << "echo reading; cat " << dir << "/note.txt\n";
    s << "echo writing; echo demo > " << dir << "/out.txt\n";
    s << "echo deleting; rm -f " << dir << "/out.txt\n";
    s << "echo network; curl -sS -o /dev/null -m 3 http://example.com || true\n";
    s << "echo secret; printf 'token=ghp_abcdefghijklmnopqrstuvwxyz0123456789\\n' | " << self << " emit --log " << log << " --agent demo >/dev/null 2>&1 || true\n";
  }
  chmod((dir + "/demo.sh").c_str(), 0755);
  std::string cmd = self + " run --policy " + dir + "/policy.conf --log " + log +
                    " --watch " + dir + " -- sh " + dir + "/demo.sh";
  std::cout << "agentweir demo: scratch dir " << dir << "\n";
  std::cout << "running demo agent...\n";
  int rc = system(cmd.c_str());
  (void)rc;
  std::cout << "\n--- audit summary ---\n";
  cmd_audit(log);
  std::cout << "\nscratch dir kept at: " << dir << " (delete when done)\n";
  return 0;
}

static std::string find_template(const std::string& name) {
  std::vector<std::string> candidates;
  std::string n = name;
  if (n.find('.') == std::string::npos) n += ".yaml";
  candidates.push_back("./policies/" + n);
  candidates.push_back("policies/" + n);
  // relative to executable
  char buf[4096];
#ifdef __linux__
  ssize_t l = readlink("/proc/self/exe", buf, sizeof(buf)-1);
  if (l > 0) {
    buf[l] = '\0';
    std::string p = buf;
    size_t slash = p.rfind('/');
    if (slash != std::string::npos) candidates.push_back(p.substr(0, slash) + "/../policies/" + n);
  }
#endif
  for (const auto& c : candidates) {
    std::ifstream f(c);
    if (f.good()) return c;
  }
  return "";
}

static int cmd_init_template(const std::string& tmpl, const std::string& outpath) {
  std::string path = find_template(tmpl);
  if (path.empty()) {
    std::cerr << "error: template not found: " << tmpl << "\n";
    std::cerr << "available: shell-safe, file-write-sandbox, network-allowlist, payments-require-approval, database-readonly, secrets-redaction\n";
    return 2;
  }
  std::ifstream in(path);
  std::ofstream out(outpath, std::ios::binary | std::ios::trunc);
  std::string line;
  while (std::getline(in, line)) out << line << "\n";
  in.close(); out.close();
  std::cout << "wrote " << outpath << " from template " << tmpl << "\n";
  return 0;
}

static int cmd_policy_check(const std::string& path) {
  try {
    aw::Policy pol = aw::Policy::load(path);
    std::cout << "OK: valid policy\n";
    std::cout << "  mode: " << (pol.enforce ? "enforce" : "monitor") << "\n";
    std::cout << "  allowed hosts: " << pol.allow.size() << "\n";
    std::cout << "  allowed ports: ";
    for (int p : pol.ports) std::cout << p << " ";
    std::cout << "\n";
    std::cout << "  denied tools: " << pol.deny_tools.size() << "\n";
    std::cout << "  denied methods: " << pol.deny_methods.size() << "\n";
    // shadow check: duplicate allow entries
    std::set<std::string> seen;
    for (const auto& h : pol.allow) {
      if (seen.count(h)) std::cout << "  warning: duplicate allow entry: " << h << "\n";
      seen.insert(h);
    }
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "INVALID: " << e.what() << "\n";
    return 2;
  }
}

static int cmd_policy_explain(const std::string& path) {
  try {
    aw::Policy pol = aw::Policy::load(path);
    std::cout << "Policy: " << path << "\n";
    std::cout << "Mode: " << (pol.enforce ? "enforce (blocks disallowed)" : "monitor (logs only)") << "\n\n";
    std::cout << "Permits network to:\n";
    if (pol.allow.empty()) std::cout << "  (nothing)\n";
    for (const auto& h : pol.allow) std::cout << "  - " << h << "\n";
    std::cout << "On ports: ";
    for (int p : pol.ports) std::cout << p << " ";
    std::cout << "\n\n";
    std::cout << "Blocks: all other hosts/ports by default.\n";
    if (!pol.deny_methods.empty()) {
      std::cout << "Blocks HTTP methods: ";
      for (const auto& m : pol.deny_methods) std::cout << m << " ";
      std::cout << "\n";
    }
    if (!pol.deny_tools.empty()) {
      std::cout << "Denies MCP tools: ";
      for (const auto& t : pol.deny_tools) std::cout << t << " ";
      std::cout << "\n";
    }
    if (!pol.allow_private.empty()) {
      std::cout << "Allows private resolution for: ";
      for (const auto& h : pol.allow_private) std::cout << h << " ";
      std::cout << "\n";
    }
    std::cout << "\nNote: HTTPS content is not inspected; only host/port are controlled.\n";
    return 0;
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }
}

// Defined next to `policy verify`, because the gate must accept exactly what
// that command accepts: the same bundle parser, the same signature check.
static int gate_load_policy(const std::string& path, const std::string& pub_path,
                            bool require_signed, Policy& pol, std::string& provenance,
                            std::string& msg);

static int cmd_policy_keygen(int argc, char** argv);
static int cmd_policy_sign(int argc, char** argv);
static int cmd_policy_verify(int argc, char** argv);
static int cmd_policy_diff(int argc, char** argv);

static int cmd_policy(int argc, char** argv) {
  if (argc < 3) return usage();
  std::string sub = argv[2];
  if (sub == "check") return argc == 4 ? cmd_policy_check(argv[3]) : usage();
  if (sub == "explain") return argc == 4 ? cmd_policy_explain(argv[3]) : usage();
  if (sub == "keygen") return cmd_policy_keygen(argc, argv);
  if (sub == "sign") return cmd_policy_sign(argc, argv);
  if (sub == "verify") return cmd_policy_verify(argc, argv);
  if (sub == "diff") return cmd_policy_diff(argc, argv);
  std::cerr << "error: unknown policy subcommand: " << sub << "\n";
  return 2;
}

static int cmd_suggest(const std::string& path) {
  std::vector<std::string> lines;
  if (!load_verified(path, lines)) return 1;
  std::set<std::string> hosts, priv;
  std::set<long> ports;
  for (const auto& l : lines) {
    if (field_str(l, "type") != "net.connect") continue;
    const std::string d = field_str(l, "decision"), host = field_str(l, "host");
    if (host.empty() || (d != "allow" && d != "monitor_would_deny")) continue;
    if (field_str(l, "reason").find("private") != std::string::npos) {
      priv.insert(host);
    } else {
      hosts.insert(host);
      ports.insert(field_num(l, "port"));
    }
  }
  std::printf("# Drafted by 'agentweir suggest' from %s\n", path.c_str());
  std::printf("# REVIEW EVERY LINE. This lists what the program DID, not what is safe.\n");
  std::printf("# If the run was compromised, the bad destinations are listed here too.\n");
  std::printf("# Ports below apply to all hosts; tighten by hand if needed.\n");
  std::printf("mode = enforce\n");
  if (hosts.empty()) std::printf("# (no connections were observed)\n");
  for (const auto& h : hosts) std::printf("allow = %s\n", h.c_str());
  for (long p : ports) std::printf("allow_ports = %ld\n", p);
  for (const auto& h : priv)
    std::printf("# %s resolved to a private/internal address. Only if intended: allow = %s and allow_private = %s\n",
                h.c_str(), h.c_str(), h.c_str());
  return 0;
}

static int cmd_check(const Opts& o) {
  if (o.policy.empty() || o.rest.empty()) return usage();
  const Policy pol = Policy::load(o.policy);
  std::string host;
  int port = 0;
  if (!split_host_port(o.rest[0], host, port, -1)) {
    std::cout << "DENY: invalid host:port\n";
    return 1;
  }
  const std::string method = o.rest.size() > 1 ? o.rest[1] : "CONNECT";
  std::string reason;
  if (violates_policy(pol, host, port, method, method == "CONNECT", reason)) {
    std::cout << "DENY: " << reason << "\n";
    return 1;
  }
  std::cout << "ALLOW\n";
  return 0;
}

// ---- gate: the log as a merge blocker -------------------------------------
//
// A CI step needs one answer it can trust: the log verified, and nothing in it
// contradicts the approved policy. `gate` reads the log and the policy and
// nothing else - no network, no server, and it never writes to the log.
//
// The exit codes are distinct so a job can tell a policy finding from a log
// that cannot be trusted at all:
//   0  the log verified and matches the policy
//   1  the log contradicts the policy (each finding is printed)
//   2  usage error, or the log or policy could not be read
//   3  no judgement can be made: the log failed verification, or the policy it
//      was given cannot be shown to be approved (an unsigned or edited bundle,
//      or a plain file where --require-signed asked for a signed bundle)
//
// `--policy` takes a plain policy file or a signed bundle. A bundle is checked
// by the same code `policy verify` uses, so gating a merge on a policy nobody
// signed is refused rather than assumed; `--require-signed` makes the same true
// of a plain file, which is what a CI job wants.
//
// Two rules, because either vantage point can see a contradiction:
//   - the record says the proxy blocked it (deny / monitor_would_deny), which
//     means the action happened outside the then-current policy; and
//   - the record would be denied by the policy that is approved *now*, which
//     catches a log written under a looser policy than the one merged.
// Large writes and best_effort records are findings on their own: their content
// cannot be checked, so they cannot be signed off by a green build.
struct GateFinding {
  uint64_t seq = 0;
  std::string ts, type, detail;
};

// Markdown table cells: a hostname cannot contain '|', but a reason string
// could, and a stray pipe would silently split the table in the job summary.
// A policy that cannot be shown to be approved is neither a log failure nor a
// policy finding, so its summary section says exactly that instead of reusing
// either heading.
static std::string md_cell(const std::string& s);

static void gate_write_untrusted_summary(const std::string& path, const std::string& log,
                                         const std::string& reason) {
  if (path.empty()) return;
  std::ofstream f(path, std::ios::app);
  if (!f) {
    std::cerr << "warning: could not write the summary file: " << path << "\n";
    return;
  }
  f << "\n### agentweir gate: NO VERDICT (the policy is unproven)\n\n"
    << "`" << md_cell(log) << "` was not judged: " << md_cell(reason) << "\n\n"
    << "This is not a policy finding. Without a policy that can be shown to be\n"
    << "approved there is nothing to compare the log against. Check it with\n"
    << "`agentweir policy verify BUNDLE --pub KEYFILE` and gate the signed bundle.\n";
}

static std::string md_cell(const std::string& s) {
  std::string out;
  for (char c : s) {
    if (c == '|') out += "\\|";
    else if (c == '\n' || c == '\r') out += ' ';
    else out.push_back(c);
  }
  return out;
}

// Appends a job-summary section. Appending (not truncating) means several logs
// can be gated in one job and all of their summaries survive.
static void gate_write_summary(const std::string& path, const std::string& log,
                               const std::string& policy, size_t records,
                               const std::vector<GateFinding>& findings,
                               const std::string& chain_error) {
  if (path.empty()) return;
  std::ofstream f(path, std::ios::app);
  if (!f) {
    std::cerr << "warning: could not write the summary file: " << path << "\n";
    return;
  }
  if (!chain_error.empty()) {
    f << "\n### agentweir gate: FAILED (the log did not verify)\n\n"
      << "`" << md_cell(log) << "` could not be checked: " << md_cell(chain_error) << "\n\n"
      << "This is not a policy finding. The log cannot be trusted, so the gate made no\n"
      << "policy judgement at all. Run `agentweir verify " << md_cell(log) << "`.\n";
    return;
  }
  f << "\n### agentweir gate: " << (findings.empty() ? "PASS" : "FAIL") << "\n\n"
    << "`" << md_cell(log) << "` against `" << md_cell(policy) << "`: " << records
    << " record(s), " << findings.size() << " finding(s).\n\n";
  if (!findings.empty()) {
    f << "| seq | time | record | finding |\n|---|---|---|---|\n";
    for (const auto& x : findings)
      f << "| " << x.seq << " | " << md_cell(x.ts) << " | " << md_cell(x.type) << " | "
        << md_cell(x.detail) << " |\n";
    f << "\n";
  }
  f << "Log chain: verified. The gate reads the log only; it does not re-run the agent.\n";
}

static const char* kGateUsage =
    "agentweir gate LOG --policy FILE|BUNDLE [--pub KEYFILE] [--require-signed] [--summary FILE]";

static int cmd_gate(int argc, char** argv) {
  std::string log_path, policy_path, pub_path, summary_path;
  bool require_signed = false;
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--policy" && i + 1 < argc) policy_path = argv[++i];
    else if (a == "--pub" && i + 1 < argc) pub_path = argv[++i];
    else if (a == "--summary" && i + 1 < argc) summary_path = argv[++i];
    else if (a == "--require-signed") require_signed = true;
    else if (a.rfind("--", 0) != 0 && log_path.empty()) log_path = a;
    else {
      std::cerr << "error: unknown option " << a << "\n";
      std::cerr << "usage: " << kGateUsage << "\n";
      return 2;
    }
  }
  if (log_path.empty() || policy_path.empty()) {
    std::cerr << "usage: " << kGateUsage << "\n";
    return 2;
  }

  std::vector<std::string> lines;
  {
    std::ifstream probe(log_path);
    if (!probe) {
      std::cerr << "error: cannot read log: " << log_path << "\n";
      return 2;
    }
    for (const std::string& seg : AuditLog::segments(log_path)) {
      std::ifstream in(seg);
      std::string line;
      while (std::getline(in, line)) lines.push_back(line);
    }
  }

  Policy pol;
  std::string provenance, policy_err;
  const int policy_status =
      gate_load_policy(policy_path, pub_path, require_signed, pol, provenance, policy_err);
  if (policy_status == 3) {
    std::cerr << "UNPROVEN: " << policy_err << "\n"
              << "  A policy that cannot be shown to be approved is not a policy the gate\n"
              << "  will judge against, so there is no verdict (exit 3). Sign it with\n"
              << "  'agentweir policy sign', and pass --pub with the signer's public key.\n";
    gate_write_untrusted_summary(summary_path, log_path, policy_err);
    return 3;
  }
  if (policy_status != 0) {
    std::cerr << "error: cannot use policy: " << policy_err << "\n";
    return policy_status;
  }
  if (!provenance.empty()) std::cout << provenance << "\n";

  std::string verr, last;
  uint64_t count = 0, seq = 0;
  if (!AuditLog::verify_locked(log_path, verr, count, last, seq)) {
    std::cerr << "FAILED: the log did not pass verification: " << verr << "\n"
              << "  This is not a policy finding. The log cannot be trusted, so the gate\n"
              << "  makes no judgement at all (exit 3). Run 'agentweir verify " << log_path
              << "' for the full report.\n";
    gate_write_summary(summary_path, log_path, policy_path, lines.size(), {}, verr);
    return 3;
  }

  std::vector<GateFinding> findings;
  uint64_t connections = 0, tool_calls = 0;
  auto add = [&](uint64_t s, const std::string& ts, const std::string& type,
                 const std::string& detail) {
    findings.push_back(GateFinding{s, ts, type, detail});
  };
  for (const auto& l : lines) {
    const std::string type = field_str(l, "type");
    const std::string decision = field_str(l, "decision");
    const std::string confidence = field_str(l, "confidence");
    const std::string ts = field_str(l, "ts");
    const uint64_t s = static_cast<uint64_t>(field_num(l, "seq"));
    const bool recorded_block = decision == "deny" || decision == "monitor_would_deny";

    // The program's own claim, not something agentweir watched happen.
    if (confidence == "best_effort")
      add(s, ts, type, "best_effort record: reported by the program, not observed by agentweir");

    if (type == "net.connect") {
      ++connections;
      const std::string host = field_str(l, "host");
      const int port = static_cast<int>(field_num(l, "port"));
      const std::string method = field_str(l, "method");
      std::string reason;
      const bool bad = !host.empty() &&
                       violates_policy(pol, host, port, method, method == "CONNECT", reason);
      if (bad || recorded_block) {
        std::string detail = host + ":" + std::to_string(port);
        if (!method.empty()) detail += " (" + method + ")";
        if (bad) detail += ": " + reason;
        if (recorded_block) detail += "; the proxy recorded " + decision;
        add(s, ts, type, detail);
      }
    } else if (type == "tool.call") {
      ++tool_calls;
      const std::string name = field_str(l, "tool");
      const bool denied = !name.empty() && pol.tool_denied(name);
      if (denied || recorded_block) {
        std::string detail = "tool \"" + (name.empty() ? std::string("(unreadable name)") : name) + "\"";
        if (denied) detail += " is denied by the policy";
        if (recorded_block) detail += "; the proxy recorded " + decision;
        add(s, ts, type, detail);
      }
    } else if (type == "file.write" && l.find("\"large\":true") != std::string::npos) {
      add(s, ts, type, "large file write: size recorded, contents not hashed");
    }
  }

  if (findings.empty()) {
    std::cout << "PASS: " << lines.size() << " record(s) match " << policy_path << " ("
              << connections << " connection(s), " << tool_calls << " tool call(s)); "
                 "the chain verified\n";
    if (lines.empty())
      std::cout << "note: the log has no records, so the policy check had nothing to examine\n";
    gate_write_summary(summary_path, log_path, policy_path, lines.size(), findings, "");
    return 0;
  }
  std::cout << "FAIL: " << findings.size() << " finding(s) in " << lines.size()
            << " record(s) contradict " << policy_path << "\n";
  for (size_t i = 0; i < findings.size(); ++i)
    std::cout << "  " << (i + 1) << ". seq " << findings[i].seq << " (" << findings[i].ts
              << ", " << findings[i].type << "): " << findings[i].detail << "\n";
  std::cout << "The log chain verified; these are policy findings (exit 1)\n";
  gate_write_summary(summary_path, log_path, policy_path, lines.size(), findings, "");
  return 1;
}

// ---- timeline (gap 9.3) ---------------------------------------------------
//
// One ordered view per session, plus the causal edges the log actually
// supports. There are two kinds, and they do not carry the same weight:
//
//   connection  net.connect -> net.close carrying the same `conn` in the same
//               session. The proxy wrote that id on both records, so the edge
//               is a recorded fact, not a guess.
//   step        tool.call -> the net/file/resource records that follow it in
//               the same session before the next tool.call. The log records an
//               order but no parent pointer, so this edge is inferred from
//               adjacency and says so: "this happened in the step that tool
//               call opened", never "the tool call caused it". A connection
//               the proxy saw before any tool call is therefore not attributed
//               to one.
//
// The JSON holds only values taken from the records, in a fixed key order, with
// no clock reading, no absolute path and no locale-dependent formatting, so the
// same log produces the same bytes on every run and platform.
struct TlNode {
  uint64_t seq = 0;
  std::string id, ts, type, layer, confidence, decision, summary;
};

struct TlEdge {
  uint64_t from_seq = 0, to_seq = 0;
  std::string from, to, kind, basis, confidence;
};

struct TlSession {
  std::string name;
  std::vector<std::string> agents;
  std::vector<TlNode> nodes;
  std::vector<TlEdge> edges;
};

// A string field inside the record's `data` object (tool name, path, uri).
static std::string tl_data_str(const std::string& line, const std::string& key) {
  const size_t d = line.find("\"data\":{");
  if (d == std::string::npos) return "";
  return field_str(line.substr(d), key);
}

// A one-line description of what the record says happened. Falls back to the
// reason, then the type, so a node is never blank.
static std::string tl_summary(const std::string& l) {
  const std::string type = field_str(l, "type");
  const std::string decision = field_str(l, "decision");
  std::string s;
  if (type == "net.connect") {
    s = field_str(l, "method");
    if (!s.empty()) s += " ";
    s += field_str(l, "host") + ":" + std::to_string(field_num(l, "port"));
    if (!decision.empty()) s += " (" + decision + ")";
  } else if (type == "net.close") {
    s = "connection closed (up " + std::to_string(field_num(l, "up")) + ", down " +
        std::to_string(field_num(l, "down")) + " bytes)";
  } else if (type == "tool.call" || type == "tool.result") {
    const std::string tool = tl_data_str(l, "tool");
    s = tool.empty() ? "tool call" : "tool \"" + tool + "\"";
    if (!decision.empty()) s += " (" + decision + ")";
  } else if (type == "file.write" || type == "file.delete" || type == "file.read") {
    s = tl_data_str(l, "path");
    if (s.empty()) s = "file";
    if (l.find("\"large\":true") != std::string::npos) s += " (size recorded, not hashed)";
  } else if (type == "resource.read") {
    const std::string uri = tl_data_str(l, "uri");
    s = uri.empty() ? "resource read" : "resource " + uri;
  } else if (type == "proc.exec") {
    s = "command started";
  } else if (type == "proc.exit") {
    s = "command exited (code " + std::to_string(field_num(l, "code")) + ")";
  }
  if (s.empty()) s = field_str(l, "reason");
  if (s.empty()) s = type;
  return s;
}

// True for the record types a tool call can plausibly have caused, i.e. the
// ones a `step` edge points at. net.close is excluded: a close belongs to its
// connection, which already has a recorded edge.
static bool tl_step_target(const std::string& type) {
  return type == "net.connect" || type == "file.write" || type == "file.delete" ||
         type == "file.read" || type == "resource.read" || type == "tool.result";
}

static std::string tl_json(const std::vector<TlSession>& sessions, size_t records) {
  std::string o = "{\"v\":1,\"schema\":\"agentweir.timeline/1\",\"log\":{\"chain\":\"verified\","
                  "\"records\":" +
                  std::to_string(records) + ",\"sessions\":" + std::to_string(sessions.size()) +
                  "},\"sessions\":[";
  for (size_t i = 0; i < sessions.size(); ++i) {
    const TlSession& s = sessions[i];
    if (i) o += ",";
    o += "{\"session\":\"" + json_escape(s.name, 128) + "\",\"agents\":[";
    for (size_t a = 0; a < s.agents.size(); ++a) {
      if (a) o += ",";
      o += "\"" + json_escape(s.agents[a], 64) + "\"";
    }
    o += "],\"first_seq\":" + std::to_string(s.nodes.empty() ? 0 : s.nodes.front().seq) +
         ",\"last_seq\":" + std::to_string(s.nodes.empty() ? 0 : s.nodes.back().seq) +
         ",\"nodes\":[";
    for (size_t n = 0; n < s.nodes.size(); ++n) {
      const TlNode& x = s.nodes[n];
      if (n) o += ",";
      o += "{\"seq\":" + std::to_string(x.seq) + ",\"id\":\"" + json_escape(x.id, 64) +
           "\",\"ts\":\"" + json_escape(x.ts, 32) + "\",\"type\":\"" + json_escape(x.type, 32) +
           "\",\"layer\":\"" + json_escape(x.layer, 16) + "\",\"confidence\":\"" +
           json_escape(x.confidence, 16) + "\",\"decision\":\"" + json_escape(x.decision, 32) +
           "\",\"summary\":\"" + json_escape(x.summary, 320) + "\"}";
    }
    o += "],\"edges\":[";
    for (size_t e = 0; e < s.edges.size(); ++e) {
      const TlEdge& x = s.edges[e];
      if (e) o += ",";
      o += "{\"from\":\"" + json_escape(x.from, 64) + "\",\"to\":\"" + json_escape(x.to, 64) +
           "\",\"kind\":\"" + x.kind + "\",\"basis\":\"" + x.basis + "\",\"confidence\":\"" +
           x.confidence + "\"}";
    }
    o += "]}";
  }
  o += "]}\n";
  return o;
}

static int cmd_timeline(int argc, char** argv) {
  std::string log_path, only_session;
  bool as_json = false;
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--json") as_json = true;
    else if (a == "--session" && i + 1 < argc) only_session = argv[++i];
    else if (a.rfind("--", 0) != 0 && log_path.empty()) log_path = a;
    else {
      std::cerr << "error: unknown option " << a << "\n";
      std::cerr << "usage: agentweir timeline LOG [--json] [--session ID]\n";
      return 2;
    }
  }
  if (log_path.empty()) {
    std::cerr << "usage: agentweir timeline LOG [--json] [--session ID]\n";
    return 2;
  }

  std::vector<std::string> lines;
  {
    std::ifstream probe(log_path);
    if (!probe) {
      std::cerr << "error: cannot read log: " << log_path << "\n";
      return 2;
    }
    for (const std::string& seg : AuditLog::segments(log_path)) {
      std::ifstream in(seg);
      std::string line;
      while (std::getline(in, line)) lines.push_back(line);
    }
  }

  // Same rule as gate: an untrustworthy log is never rendered as a timeline.
  std::string verr, last;
  uint64_t count = 0, last_seq = 0;
  if (!AuditLog::verify_locked(log_path, verr, count, last, last_seq)) {
    std::cerr << "FAILED: the log did not pass verification: " << verr << "\n"
              << "  A timeline built from an edited chain would be a claim, not a record,\n"
              << "  so nothing is rendered (exit 3). Run 'agentweir verify " << log_path
              << "'.\n";
    return 3;
  }

  std::vector<TlSession> sessions;
  std::map<std::string, uint64_t> open_conn;  // session + conn -> index of the connect node
  std::map<std::string, std::pair<uint64_t, std::string>> last_tool;  // session -> seq, id
  std::map<std::string, size_t> by_name;
  for (const auto& l : lines) {
    const std::string name = field_str(l, "session");
    auto it = by_name.find(name);
    if (it == by_name.end()) {
      by_name[name] = sessions.size();
      it = by_name.find(name);
      sessions.push_back(TlSession());
      sessions.back().name = name;
    }
    TlSession& s = sessions[it->second];

    TlNode n;
    n.seq = static_cast<uint64_t>(field_num(l, "seq"));
    n.id = field_str(l, "id");
    if (n.id.empty()) n.id = "evt_" + std::to_string(n.seq);
    n.ts = field_str(l, "ts");
    n.type = field_str(l, "type");
    n.layer = field_str(l, "layer");
    n.confidence = field_str(l, "confidence");
    n.decision = field_str(l, "decision");
    n.summary = tl_summary(l);

    const std::string agent = field_str(l, "agent");
    if (!agent.empty() &&
        std::find(s.agents.begin(), s.agents.end(), agent) == s.agents.end())
      s.agents.push_back(agent);

    // A step edge from the most recent tool call in this session, if any.
    if (n.type == "tool.call") last_tool[name] = std::make_pair(n.seq, n.id);
    const uint64_t tool_seq = last_tool.count(name) ? last_tool[name].first : 0;
    const std::string tool_id = last_tool.count(name) ? last_tool[name].second : std::string();
    if (tool_seq != 0 && tl_step_target(n.type)) {
      TlEdge e;
      e.from_seq = tool_seq;
      e.to_seq = n.seq;
      e.from = tool_id;
      e.to = n.id;
      e.kind = "step";
      e.basis = "order";
      e.confidence = "inferred";
      s.edges.push_back(e);
    }

    // A recorded edge from the connect to the close of the same connection id.
    const std::string conn = std::to_string(field_num(l, "conn"));
    if (n.type == "net.connect") {
      if (field_num(l, "conn") > 0) open_conn[name + "\x1f" + conn] = s.nodes.size();
    } else if (n.type == "net.close" && field_num(l, "conn") > 0) {
      const auto c = open_conn.find(name + "\x1f" + conn);
      if (c != open_conn.end()) {
        const TlNode& from = s.nodes[c->second];
        TlEdge e;
        e.from_seq = from.seq;
        e.to_seq = n.seq;
        e.from = from.id;
        e.to = n.id;
        e.kind = "connection";
        e.basis = "conn";
        e.confidence = "recorded";
        s.edges.push_back(e);
      }
    }
    s.nodes.push_back(n);
  }

  for (TlSession& s : sessions) {
    std::stable_sort(s.nodes.begin(), s.nodes.end(),
                     [](const TlNode& a, const TlNode& b) { return a.seq < b.seq; });
    std::stable_sort(s.edges.begin(), s.edges.end(), [](const TlEdge& a, const TlEdge& b) {
      if (a.from_seq != b.from_seq) return a.from_seq < b.from_seq;
      if (a.to_seq != b.to_seq) return a.to_seq < b.to_seq;
      return a.kind < b.kind;
    });
  }

  if (!only_session.empty()) {
    std::vector<TlSession> keep;
    for (const TlSession& s : sessions)
      if (s.name == only_session) keep.push_back(s);
    if (keep.empty()) {
      std::cerr << "error: no session \"" << only_session << "\" in " << log_path << "\n";
      return 2;
    }
    sessions.swap(keep);
  }

  if (as_json) {
    std::cout << tl_json(sessions, lines.size());
    return 0;
  }

  std::cout << "timeline for " << log_path << ": " << lines.size() << " record(s), "
            << sessions.size() << " session(s), chain verified\n";
  for (const TlSession& s : sessions) {
    std::cout << "\nsession " << (s.name.empty() ? "(no session)" : "\"" + s.name + "\"")
              << " (agent " << (s.agents.empty() ? std::string("(none)") : join(s.agents, ", "))
              << "), " << s.nodes.size() << " record(s)\n";
    for (const TlNode& n : s.nodes)
      std::printf("  %5llu  %s  %-14s  %s\n", static_cast<unsigned long long>(n.seq),
                  n.ts.c_str(), n.type.c_str(), n.summary.c_str());
    if (!s.edges.empty()) std::cout << "  edges:\n";
    for (const TlEdge& e : s.edges)
      std::cout << "    " << e.from << " -> " << e.to << "  " << e.kind << " (" << e.confidence
                << ": " << e.basis << ")\n";
  }
  std::cout << "\nEdges are what the log supports: `connection` is read from the proxy's conn id;\n"
               "`step` is inferred from order in one session and is not proof of cause.\n";
  return 0;
}

// ---- command and file capture (run --watch) ------------------------------
//
// These records are what agentweir SAW happen, not what a program claimed. The
// confidence label says so: observed. They are still only as good as the
// vantage point - a program that writes outside the watched directory, or
// between the two snapshots, is not captured.

static void record_proc_exec(AuditLog& log, const Opts& o, const std::string& session,
                             const std::string& agent) {
  Event e;
  e.type = "proc.exec";
  e.layer = "proc";
  e.confidence = "observed";
  e.decision = "observed";
  e.session = session;
  e.agent = agent;
  e.reason = "command started through agentweir";
  std::vector<std::string> argv;
  for (size_t i = 0; i < o.rest.size() && i < 32; ++i) argv.push_back(q(o.rest[i], 200));
  e.data = "{\"argv\":[" + join(argv, ",") + "],\"argc\":" + std::to_string(o.rest.size()) + "}";
  try {
    log.record(e);
  } catch (const std::exception& ex) {
    record_capture_error("proc.exec", ex);
  }
}

static void record_proc_exit(AuditLog& log, const std::string& session, const std::string& agent,
                             int code, bool signalled, long ms) {
  Event e;
  e.type = "proc.exit";
  e.layer = "proc";
  e.confidence = "observed";
  e.decision = code == 0 ? "exit_zero" : "exit_nonzero";
  e.session = session;
  e.agent = agent;
  e.reason = signalled ? "command was killed by a signal" : "command exited";
  e.data = "{\"code\":" + std::to_string(code) + ",\"signalled\":" +
           (signalled ? "true" : "false") + ",\"duration_ms\":" + std::to_string(ms) + "}";
  try {
    log.record(e);
  } catch (const std::exception& ex) {
    record_capture_error("proc.exit", ex);
  }
}

static std::string entry_data(const FileChange& c, const FileEntry& f) {
  return "{\"path\":" + q(c.path, 300) + ",\"change\":\"" + c.kind + "\",\"size\":" +
         std::to_string(f.size) + ",\"sha256\":" +
         (f.sha256.empty() ? std::string("null") : "\"" + f.sha256 + "\"") +
         ",\"link\":" + (f.link ? "true" : "false") +
         ",\"large\":" + (f.large ? "true" : "false") +
         ",\"unreadable\":" + (f.unreadable ? "true" : "false") + "}";
}

static void record_file_changes(AuditLog& log, const Snapshot& before, const Snapshot& after,
                                const std::string& session, const std::string& agent) {
  for (const FileChange& c : diff_snapshots(before, after)) {
    const auto in_after = after.files.find(c.path);
    const auto in_before = before.files.find(c.path);
    if (in_after == after.files.end() && in_before == before.files.end()) continue;
    const FileEntry& f = in_after != after.files.end() ? in_after->second : in_before->second;
    Event e;
    e.type = c.kind == "deleted" ? "file.delete" : "file.write";
    e.layer = "file";
    e.confidence = "observed";
    e.decision = "observed";
    e.session = session;
    e.agent = agent;
    e.reason = "file " + c.kind + " in the watched directory";
    e.data = entry_data(c, f);
    try {
      log.record(e);
    } catch (const std::exception& ex) {
      record_capture_error("file change", ex);
    }
  }
  if (before.truncated || after.truncated) {
    Event e;
    e.type = "note";
    e.layer = "file";
    e.confidence = "observed";
    e.decision = "error";
    e.session = session;
    e.agent = agent;
    e.reason = "file capture hit its 20000-entry limit; the diff is incomplete";
    try {
      log.record(e);
    } catch (const std::exception& ex) {
      record_capture_error("capture-truncated note", ex);
    }
  }
}

static int cmd_emit(const Opts& o) {
  if (!o.rest.empty()) {
    std::cerr << "error: emit reads the event from stdin, not from arguments\n";
    return 2;
  }
  std::string in((std::istreambuf_iterator<char>(std::cin)), std::istreambuf_iterator<char>());
  EmitInput p;
  std::string err;
  if (!parse_emit(in, p, err)) {
    std::cerr << "error: " << err << "\n";
    return 2;
  }
  Event e;
  e.type = p.type;
  e.layer = "emit";
  e.confidence = "best_effort";  // the program's own claim, never a verified fact
  e.decision = p.decision;
  e.rule = p.rule;
  e.reason = p.reason;
  e.data = p.data;
  e.session = o.session.empty() ? "external" : o.session;
  e.agent = o.agent;
  std::string hash;
  try {
    AuditLog log(o.log, o.rotate_bytes, o.keep);
    const uint64_t seq = log.record(e, &hash);
    std::cout << "{\"seq\":" << seq << ",\"hash\":\"" << hash << "\"}\n";
  } catch (const std::exception& ex) {
    std::cerr << "error: " << ex.what() << "\n";
    return 2;
  }
  return 0;
}

static int cmd_mcp_proxy(const Opts& o) {
  if (o.rest.empty()) {
    std::cerr << "error: put the MCP server command after --, e.g. "
                 "agentweir mcp-proxy --log mcp.jsonl -- python3 server.py\n";
    return 2;
  }
  Policy pol;
  McpConfig cfg;
  if (!o.policy.empty()) {
    try {
      pol = Policy::load(o.policy);
    } catch (const std::exception& e) {
      std::cerr << "error: " << e.what() << "\n";
      return 2;
    }
    cfg.policy = &pol;
    cfg.enforce = pol.enforce;
  }
  std::unique_ptr<AuditLog> log;
  try {
    log.reset(new AuditLog(o.log, o.rotate_bytes, o.keep));
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }
  AuditLog* lp = log.get();
  cfg.record = [lp](const Event& e) { lp->record(e); };
  cfg.session = o.session.empty() ? new_session_id() : o.session;
  cfg.agent = o.agent;
  signal(SIGPIPE, SIG_IGN);
  return mcp_proxy(o.rest, cfg);
}

// ---- kernel-enforced network confinement (`run --confine`, Linux) ---------
//
// The command runs in a new user+network namespace whose only interface is
// loopback. A relay there accepts the command's proxy connections and hands
// each one to the proxy in this namespace over SCM_RIGHTS, so policy and logging
// are unchanged. Everything else the command tries to reach fails in the kernel
// with ENETUNREACH. That is the whole claim: network reachability, not a
// filesystem or process sandbox, and not protection from a command that kills
// its own relay (it loses the network that way, but cannot regain it).

static bool write_plain(int fd, const std::string& s) {
  size_t off = 0;
  while (off < s.size()) {
    const ssize_t n = ::write(fd, s.data() + off, s.size() - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<size_t>(n);
  }
  return true;
}

#ifdef __linux__
// Runs inside the new namespace. Single-threaded on purpose: it forks, relays
// descriptors and waits, and nothing here may exec (the command is its child).
static void sandbox_init(int ctl, const std::vector<std::string>& args) {
  std::string err;
  if (!confine_build_supported()) {
    write_plain(ctl, "ERR kernel network confinement is Linux-only\n");
    write_plain(2, "agentweir: error: kernel network confinement is Linux-only\n");
    _exit(3);
  }
  if (!enter_network_namespace(err)) {
    write_plain(ctl, "ERR " + err + "\n");
    write_plain(2, "agentweir: error: " + err + "\n");
    _exit(3);
  }
  if (!bring_up_loopback(err)) {
    write_plain(ctl, "ERR " + err + "\n");
    write_plain(2, "agentweir: error: " + err + "\n");
    _exit(3);
  }
  int bound = 0;
  std::string lerr;
  Fd lfd = make_listener("127.0.0.1", 0, bound, lerr);
  if (!lfd.ok()) {
    write_plain(ctl, "ERR cannot listen on the namespace's loopback: " + lerr + "\n");
    write_plain(2, "agentweir: error: cannot listen on the namespace's loopback: " + lerr + "\n");
    _exit(3);
  }
  const std::string proxy = "http://127.0.0.1:" + std::to_string(bound);
  for (const char* k : {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"})
    setenv(k, proxy.c_str(), 1);
  setenv("NO_PROXY", "", 1);
  setenv("no_proxy", "", 1);
  // The command must not inherit the relay listener or this control socket.
  fcntl(ctl, F_SETFD, FD_CLOEXEC);
  fcntl(lfd.get(), F_SETFD, FD_CLOEXEC);
  if (!write_plain(ctl, "PORT " + std::to_string(bound) + "\n")) _exit(3);
  // Wait for GO, so the parent has logged the confinement before the command
  // exists (records stay in a predictable order and a failed start runs nothing).
  char go[4] = {0};
  size_t got = 0;
  while (got < 3) {
    const ssize_t n = ::read(ctl, go + got, 3 - got);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) _exit(3);
    got += static_cast<size_t>(n);
  }
  // Capture the command's stdout/stderr into the audit chain while still
  // letting the user see them, mirroring the non-confined run path.
  int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
  const bool capture = (::pipe(out_pipe) == 0 && ::pipe(err_pipe) == 0);
  int mirror_out = -1, mirror_err = -1;
  if (capture) {
    mirror_out = ::dup(STDOUT_FILENO);
    mirror_err = ::dup(STDERR_FILENO);
    // Keep these descriptors out of the confined command (and any grandchild it
    // forks): they are only for sandbox_init's own mirroring. Without this, a
    // grandchild inherits the write end of the outer stdout/stderr pipe and the
    // caller's read of that pipe never sees EOF.
    if (mirror_out >= 0) ::fcntl(mirror_out, F_SETFD, FD_CLOEXEC);
    if (mirror_err >= 0) ::fcntl(mirror_err, F_SETFD, FD_CLOEXEC);
  }
  const char* lp = std::getenv("AGENTWEIR_LOG");
  std::string cap_log_path = lp ? lp : "";
  const char* sp = std::getenv("AGENTWEIR_SESSION");
  std::string cap_session = sp ? sp : "confined";
  const char* ap = std::getenv("AGENTWEIR_AGENT");
  std::string cap_agent = ap ? ap : "unknown";
  size_t cap_rotate = 64u << 20;
  int cap_keep = 5;
  if (const char* r = std::getenv("AGENTWEIR_ROTATE_BYTES")) cap_rotate = std::strtoull(r, nullptr, 10);
  if (const char* k = std::getenv("AGENTWEIR_KEEP")) cap_keep = std::atoi(k);
  if (cap_keep < 1) cap_keep = 1;
  std::unique_ptr<AuditLog> cap_log;
  if (capture && !cap_log_path.empty()) {
    try {
      cap_log.reset(new AuditLog(cap_log_path, cap_rotate, cap_keep));
    } catch (...) {
      cap_log.reset();
    }
  }

  std::vector<char*> argv;
  for (const auto& s : args) argv.push_back(const_cast<char*>(s.c_str()));
  argv.push_back(nullptr);
  signal(SIGPIPE, SIG_DFL);
  const pid_t cmd = ::fork();
  if (cmd == 0) {
    if (capture) {
      ::close(out_pipe[0]);
      ::close(err_pipe[0]);
      ::dup2(out_pipe[1], STDOUT_FILENO);
      ::dup2(err_pipe[1], STDERR_FILENO);
      ::close(out_pipe[1]);
      ::close(err_pipe[1]);
    }
#if defined(__linux__) && __has_include(<linux/landlock.h>)
    // Best-effort filesystem confinement: allow reads and execution everywhere,
    // and writes only in the current directory, /tmp and /dev. Everything here
    // is best-effort: if the kernel lacks Landlock, or any step fails, the
    // command still runs with no filesystem restriction. Restricting only
    // writes (never reads or execution) keeps normal commands working.
    {
      // ABI 1 access rights only, so this works on kernels 5.13 and newer.
      const unsigned long long read_exec = LANDLOCK_ACCESS_FS_EXECUTE |
                                            LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
      const unsigned long long write_all = read_exec | LANDLOCK_ACCESS_FS_WRITE_FILE |
                                            LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                                            LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
                                            LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                                            LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_CHAR |
                                            LANDLOCK_ACCESS_FS_MAKE_BLOCK;
      struct landlock_ruleset_attr attr;
      std::memset(&attr, 0, sizeof attr);
      attr.handled_access_fs = write_all;  // only write paths are restricted
      int rfd = static_cast<int>(syscall(SYS_landlock_create_ruleset, &attr, sizeof attr, 0));
      if (rfd >= 0) {
        bool ok = true;
        auto add_path = [&](const char* path, unsigned long long access) -> bool {
          int fd = ::open(path, O_PATH | O_CLOEXEC);
          if (fd < 0) return false;
          struct landlock_path_beneath_attr pa;
          std::memset(&pa, 0, sizeof pa);
          pa.allowed_access = access;
          pa.parent_fd = fd;
          const long rc = syscall(SYS_landlock_add_rule, rfd, LANDLOCK_RULE_PATH_BENEATH, &pa, 0);
          ::close(fd);
          return rc == 0;
        };
        // Read/execute everywhere first.
        if (!add_path("/", read_exec)) ok = false;
        char cwd[4096];
        if (getcwd(cwd, sizeof cwd)) {
          if (!add_path(cwd, write_all)) ok = false;
        } else {
          ok = false;
        }
        // /tmp and /dev are best-effort: a missing path does not disable confinement.
        add_path("/tmp", write_all);
        add_path("/dev", write_all);
        if (ok) {
          prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
          syscall(SYS_landlock_restrict_self, rfd, 0);
        }
        ::close(rfd);
      }
    }
#endif
    execvp(argv[0], argv.data());
    write_plain(2, "agentweir: cannot run command\n");
    _exit(127);
  }
  if (cmd < 0) {
    write_plain(2, "agentweir: fork failed inside the sandbox\n");
    _exit(3);
  }
  if (capture) {
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);
    out_pipe[1] = -1;
    err_pipe[1] = -1;
  }

  auto mirror_write = [](int fd, const char* buf, size_t n) {
    if (fd < 0) return;
    size_t off = 0;
    while (off < n) {
      const ssize_t w = ::write(fd, buf + off, n - off);
      if (w < 0) {
        if (errno == EINTR) continue;
        break;
      }
      off += static_cast<size_t>(w);
    }
  };
  auto record_one = [&](const std::string& stream_name, const std::string& chunk) {
    if (!cap_log || chunk.empty()) return;
    const std::string type = std::string("proc.") + (stream_name == "stdout" ? "stdout" : "stderr");
    Event e;
    e.type = type;
    e.layer = "proc";
    e.confidence = "observed";
    e.decision = "observed";
    e.session = cap_session;
    e.agent = cap_agent;
    e.reason = stream_name + " captured from the command";
    e.data = "{\"stream\":\"" + stream_name + "\",\"chunk\":" + q(chunk, 2048) +
             ",\"bytes\":" + std::to_string(chunk.size()) + "}";
    try {
      cap_log->record(e);
    } catch (...) {
    }
  };

  std::string acc_out, acc_err;
  bool out_closed = !capture, err_closed = !capture;

  auto drain_pipe = [&](int fd, std::string& acc, const std::string& stream_name, int mirror) {
    // A grandchild may have inherited this pipe's write end and outlive the
    // direct child, so read() would never return 0 (EOF) in that case and a
    // blocking drain would stall until the grandchild exits. Drain only what is
    // already buffered (non-blocking) and then stop, so the confined run always
    // completes promptly; late grandchild output is intentionally not captured.
    const int saved_flags = ::fcntl(fd, F_GETFL, 0);
    if (saved_flags >= 0) ::fcntl(fd, F_SETFL, saved_flags | O_NONBLOCK);
    char buf[4096];
    for (;;) {
      const ssize_t n = ::read(fd, buf, sizeof buf);
      if (n < 0) {
        if (errno == EINTR) continue;
        break;  // EAGAIN/EWOULDBLOCK or real error: stop draining
      }
      if (n == 0) break;  // EOF: all write ends closed
      mirror_write(mirror, buf, static_cast<size_t>(n));
      acc.append(buf, static_cast<size_t>(n));
      while (acc.size() >= 2048) {
        record_one(stream_name, acc.substr(0, 2048));
        acc.erase(0, 2048);
      }
    }
    while (!acc.empty()) {
      const size_t k = std::min(acc.size(), static_cast<size_t>(2048));
      record_one(stream_name, acc.substr(0, k));
      acc.erase(0, k);
    }
    if (saved_flags >= 0) ::fcntl(fd, F_SETFL, saved_flags);
  };

  g_child = cmd;
  for (;;) {
    pollfd pfds[4];
    pfds[0] = {lfd.get(), POLLIN, 0};
    pfds[1] = {ctl, POLLIN, 0};
    pfds[2] = {(!out_closed && capture) ? out_pipe[0] : -1, POLLIN, 0};
    pfds[3] = {(!err_closed && capture) ? err_pipe[0] : -1, POLLIN, 0};
    const int pr = poll(pfds, 4, 200);
    if (pr < 0 && errno != EINTR) break;
    if (pr > 0 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
      // The proxy side closed: there is no network left to relay to.
      char b;
      const ssize_t n = ::recv(ctl, &b, 1, MSG_DONTWAIT);
      if (n <= 0) kill(cmd, SIGTERM);
    }
    if (pr > 0 && (pfds[0].revents & POLLIN)) {
      const int c = ::accept(lfd.get(), nullptr, nullptr);
      if (c >= 0) {
        if (!send_fd(ctl, c)) kill(cmd, SIGTERM);
        ::close(c);
      }
    }
    if (capture && !out_closed && (pfds[2].revents & (POLLIN | POLLHUP | POLLERR))) {
      char buf[4096];
      ssize_t n = ::read(out_pipe[0], buf, sizeof buf);
      if (n < 0) {
        if (errno == EINTR) continue;
        n = 0;  // treat a read error as end of stream
      }
      if (n > 0) {
        mirror_write(mirror_out, buf, static_cast<size_t>(n));
        acc_out.append(buf, static_cast<size_t>(n));
        while (acc_out.size() >= 2048) {
          record_one("stdout", acc_out.substr(0, 2048));
          acc_out.erase(0, 2048);
        }
      } else {
        out_closed = true;
        while (!acc_out.empty()) {
          const size_t k = std::min(acc_out.size(), static_cast<size_t>(2048));
          record_one("stdout", acc_out.substr(0, k));
          acc_out.erase(0, k);
        }
        if (out_pipe[0] >= 0) { ::close(out_pipe[0]); out_pipe[0] = -1; }
      }
    }
    if (capture && !err_closed && (pfds[3].revents & (POLLIN | POLLHUP | POLLERR))) {
      char buf[4096];
      ssize_t n = ::read(err_pipe[0], buf, sizeof buf);
      if (n < 0) {
        if (errno == EINTR) continue;
        n = 0;
      }
      if (n > 0) {
        mirror_write(mirror_err, buf, static_cast<size_t>(n));
        acc_err.append(buf, static_cast<size_t>(n));
        while (acc_err.size() >= 2048) {
          record_one("stderr", acc_err.substr(0, 2048));
          acc_err.erase(0, 2048);
        }
      } else {
        err_closed = true;
        while (!acc_err.empty()) {
          const size_t k = std::min(acc_err.size(), static_cast<size_t>(2048));
          record_one("stderr", acc_err.substr(0, k));
          acc_err.erase(0, k);
        }
        if (err_pipe[0] >= 0) { ::close(err_pipe[0]); err_pipe[0] = -1; }
      }
    }
    if (g_stop) kill(cmd, SIGTERM);
    int st = 0;
    if (::waitpid(cmd, &st, WNOHANG) == cmd) {
      const int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
      // Drain any remaining output before reporting exit.
      if (capture && !out_closed && out_pipe[0] >= 0) drain_pipe(out_pipe[0], acc_out, "stdout", mirror_out);
      if (capture && !err_closed && err_pipe[0] >= 0) drain_pipe(err_pipe[0], acc_err, "stderr", mirror_err);
      out_closed = err_closed = true;
      write_plain(ctl, "EXIT " + std::to_string(code) + "\n");
      if (mirror_out >= 0) ::close(mirror_out);
      if (mirror_err >= 0) ::close(mirror_err);
      _exit(code);
    }
  }
  int st = 0;
  waitpid(cmd, &st, 0);
  if (capture) {
    if (!out_closed && out_pipe[0] >= 0) drain_pipe(out_pipe[0], acc_out, "stdout", mirror_out);
    if (!err_closed && err_pipe[0] >= 0) drain_pipe(err_pipe[0], acc_err, "stderr", mirror_err);
  }
  if (mirror_out >= 0) ::close(mirror_out);
  if (mirror_err >= 0) ::close(mirror_err);
  _exit(WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st));
}
#endif  // __linux__

struct Sandbox {
  Fd ctl;
  pid_t pid = -1;
  int port = 0;
  std::string err;
};

// The sandbox init is a fresh exec of this binary, not a fork-and-continue.
// That matters: unshare(CLONE_NEWUSER) requires a single-threaded caller, and a
// sanitizer runtime's background thread makes a forked child count as threaded
// (observed under ThreadSanitizer: EINVAL). A fresh process enters the
// namespace from its main thread, which is also how a plain build does it.
static bool self_exe(std::string& out) {
#ifdef __linux__
  char buf[4096];
  const ssize_t n = ::readlink("/proc/self/exe", buf, sizeof buf - 1);
  if (n > 0) {
    buf[n] = '\0';
    out = buf;
    return true;
  }
#endif
  return false;
}

// Hidden subcommand: `agentweir __sandbox-init FD COMMAND...`. Not part of the
// public interface; it is how run --confine gets a clean process to confine.
static int cmd_sandbox_init(int fd, std::vector<std::string> args) {
#ifdef __linux__
  sandbox_init(fd, args);
#else
  (void)fd;
  (void)args;
#endif
  return 3;  // unreachable
}

#ifdef __linux__
// Starts the sandbox and waits until it reports its relay port (or fails).
static Sandbox spawn_confined(const std::vector<std::string>& args, bool& ok) {
  Sandbox sb;
  ok = false;
  int sv[2];
  if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
    sb.err = std::string("socketpair: ") + std::strerror(errno);
    return sb;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    sb.err = std::string("fork: ") + std::strerror(errno);
    ::close(sv[0]);
    ::close(sv[1]);
    return sb;
  }
  if (pid == 0) {
    ::close(sv[0]);
    std::string exe;
    if (!self_exe(exe)) {
      write_plain(sv[1], "ERR cannot find this executable for the sandbox init\n");
      _exit(3);
    }
    std::vector<std::string> av{exe, "__sandbox-init", std::to_string(sv[1])};
    av.insert(av.end(), args.begin(), args.end());
    std::vector<char*> argv;
    for (const auto& s : av) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);
    execv(exe.c_str(), argv.data());
    write_plain(sv[1], "ERR cannot re-exec the sandbox init\n");
    _exit(3);
  }
  ::close(sv[1]);
  sb.ctl = Fd(sv[0]);
  sb.pid = pid;
  const timeval tv = {10, 0};
  setsockopt(sb.ctl.get(), SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  std::string acc;
  for (;;) {
    std::string bytes, err;
    bool eof = false;
    const int stray = recv_msg(sb.ctl.get(), bytes, eof, err);
    if (stray >= 0) ::close(stray);  // cannot happen before GO; never leak it
    if (!err.empty()) {
      sb.err = err;
      break;
    }
    acc += bytes;
    const size_t nl = acc.find('\n');
    if (nl != std::string::npos) {
      const std::string line = acc.substr(0, nl);
      if (line.rfind("PORT ", 0) == 0) {
        sb.port = parse_port(line.substr(5));
        ok = sb.port > 0;
      } else if (line.rfind("ERR ", 0) == 0) {
        sb.err = line.substr(4);
      }
      break;
    }
    if (eof) break;
  }
  if (!ok && sb.err.empty()) sb.err = "the sandbox exited before it was ready";
  return sb;
}

// Accepts descriptors relayed out of the sandbox and handles them exactly like
// connections the proxy accepted itself.
static void confine_loop(Server& S, int ctl) {
  std::string acc;
  for (;;) {
    std::string bytes, err;
    bool eof = false;
    const int c = recv_msg(ctl, bytes, eof, err);
    if (c >= 0) {
      if (S.active >= kMaxConnections) {
        ::close(c);
      } else {
        ++S.active;
        const uint64_t id = ++S.next_id;
        try {
          std::thread([&S, id](Fd cl) {
            try {
              handle(S, std::move(cl), id);
            } catch (const std::exception& e) {
              std::fprintf(stderr, "agentweir: confined connection %llu failed: %s\n",
                           static_cast<unsigned long long>(id), e.what());
            } catch (...) {
              std::fprintf(stderr, "agentweir: confined connection %llu failed (unknown error)\n",
                           static_cast<unsigned long long>(id));
            }
            --S.active;
          }, Fd(c)).detach();
        } catch (...) {
          --S.active;
          ::close(c);
        }
      }
    }
    if (!err.empty() || eof) return;
    acc += bytes;  // the EXIT line; the wait status is what we report
    const size_t nl = acc.find('\n');
    if (nl != std::string::npos) acc.erase(0, nl + 1);
  }
}
#endif  // __linux__

// Hands the log location and identifiers to the command, so an SDK inside it
// appends to the same chain under the same session without configuration.
static void export_run_env(const Opts& o, const std::string& session, const std::string& agent) {
  setenv("AGENTWEIR_LOG", o.log.c_str(), 1);
  setenv("AGENTWEIR_SESSION", session.c_str(), 1);
  setenv("AGENTWEIR_AGENT", agent.c_str(), 1);
  setenv("AGENTWEIR_ROTATE_BYTES", std::to_string(o.rotate_bytes).c_str(), 1);
  setenv("AGENTWEIR_KEEP", std::to_string(o.keep).c_str(), 1);
#ifdef __linux__
  // The SDKs find the binary with AGENTWEIR_BIN; point them at the copy that
  // set this up, even when it is not on PATH.
  char self[4096];
  const ssize_t selflen = ::readlink("/proc/self/exe", self, sizeof self - 1);
  if (selflen > 0) {
    self[selflen] = '\0';
    setenv("AGENTWEIR_BIN", self, 1);
  }
#endif
}

// The confined form of `run`: same policy, same log, same capture, but the
// command cannot reach anything the kernel does not give it - which is one
// loopback relay. macOS does not use this path (it wraps the exec in
// sandbox-exec in cmd_serve), so the function is absent there; otherwise a
// macOS build would carry an unused static function.
#ifndef __APPLE__
static int cmd_run_confined(Server& S, const Opts& o, const std::string& session,
                            const std::string& agent) {
#ifndef __linux__
  (void)S;
  (void)o;
  (void)session;
  (void)agent;
  std::cerr << "error: --confine needs Linux user and network namespaces; "
               "this build cannot provide them\n";
  return 2;
#else
  if (!confine_build_supported()) {
    std::cerr << "error: --confine needs Linux user and network namespaces; "
                 "this build cannot provide them\n";
    return 2;
  }
  if (!o.watch.empty()) {
    struct stat wst;
    if (::stat(o.watch.c_str(), &wst) != 0 || !S_ISDIR(wst.st_mode)) {
      std::cerr << "error: --watch needs an existing directory: " << o.watch << "\n";
      return 2;
    }
  }
  bool started = false;
  Sandbox sb = spawn_confined(o.rest, started);
  if (!started) {
    std::cerr << "error: kernel network confinement could not start: " << sb.err << "\n";
    if (sb.pid > 0) {
      int st = 0;
      while (waitpid(sb.pid, &st, 0) < 0 && errno == EINTR) {
      }
    }
    return 2;
  }
  const timeval notimeout = {0, 0};
  setsockopt(sb.ctl.get(), SOL_SOCKET, SO_RCVTIMEO, &notimeout, sizeof notimeout);

  {
    Event e;
    e.type = "net.confine";
    e.layer = "net";
    e.confidence = "enforced";  // the kernel carries this out, not the program
    e.decision = "allow";
    e.session = session;
    e.agent = agent;
    e.host = "127.0.0.1";
    e.port = sb.port;
    e.reason = "the command runs in its own network namespace, whose only route is a loopback relay to the proxy";
    e.data = "{\"mechanism\":\"user+network namespace\",\"relay\":\"127.0.0.1:" +
             std::to_string(sb.port) + "\",\"loopback_only\":true}";
    S.log->record(e);
  }
  std::cerr << "agentweir: confined: user+network namespace, relay 127.0.0.1:" << sb.port
            << " (direct egress has no route)\n";
  Snapshot before;
  if (!o.watch.empty()) before = snapshot_dir(o.watch);
  record_proc_exec(*S.log, o, session, agent);
  const auto t0 = std::chrono::steady_clock::now();
  std::thread rd([&S, &sb] { confine_loop(S, sb.ctl.get()); });
  if (!write_plain(sb.ctl.get(), "GO\n")) {
    std::cerr << "error: the sandbox exited before the command could start\n";
  }
  g_child = sb.pid;
  int st = 0;
  while (waitpid(sb.pid, &st, 0) < 0 && errno == EINTR) {
  }
  g_child = 0;
  const int exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
  const long ms = static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now() - t0)
                                     .count());
  record_proc_exit(*S.log, session, agent, exit_code, WIFSIGNALED(st) != 0, ms);
  // The sandbox closes its end on exit, and shutting ours down makes the reader
  // return even if a process the command left behind is still holding the
  // control socket open.
  ::shutdown(sb.ctl.get(), SHUT_RDWR);
  rd.join();
  if (!o.watch.empty())
    record_file_changes(*S.log, before, snapshot_dir(o.watch), session, agent);
  for (int i = 0; i < 20 && S.active > 0; ++i) usleep(100000);
  return exit_code;
#endif  // __linux__
}
#endif  // !__APPLE__

// Capture a command's stdout/stderr into the audit chain while still letting the
// user see it. Runs in its own thread; closes `fd` when done.
static void capture_stream(int fd, int mirror_fd, AuditLog& log, const std::string& session,
                           const std::string& agent, const char* stream_name) {
  char buf[4096];
  std::string acc;
  const std::string type = std::string("proc.") + (std::strcmp(stream_name, "stdout") == 0 ? "stdout" : "stderr");
  auto flush = [&]() {
    if (acc.empty()) return;
    const size_t n = std::min(acc.size(), static_cast<size_t>(2048));
    std::string chunk = acc.substr(0, n);
    acc.erase(0, n);
    Event e;
    e.type = type;
    e.layer = "proc";
    e.confidence = "observed";
    e.decision = "observed";
    e.session = session;
    e.agent = agent;
    e.reason = std::string(stream_name) + " captured from the command";
    e.data = "{\"stream\":\"" + std::string(stream_name) + "\",\"chunk\":" + q(chunk, 2048) +
             ",\"bytes\":" + std::to_string(chunk.size()) + "}";
    try {
      log.record(e);
    } catch (...) {
    }
  };
  // A grandchild may inherit this pipe's write end and outlive the direct
  // child, in which case read() would never return 0 (EOF). Poll with a short
  // timeout and stop once the direct child has exited and no more data is
  // available, so the capture thread (and the run) always completes.
  const int saved_flags = ::fcntl(fd, F_GETFL, 0);
  if (saved_flags >= 0) ::fcntl(fd, F_SETFL, saved_flags | O_NONBLOCK);
  for (;;) {
    pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    const int pr = ::poll(&pfd, 1, 100);
    if (pr < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (pr == 0) {
      // No data right now. If the direct child is gone, stop waiting for a
      // grandchild that may never close the pipe.
      if (g_child_exited.load()) break;
      continue;
    }
    if (pfd.revents & (POLLHUP | POLLERR)) {
      // Drain any remaining buffered bytes, then stop.
      for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof buf);
        if (n <= 0) break;
        if (mirror_fd >= 0) {
          size_t off = 0;
          while (off < static_cast<size_t>(n)) {
            const ssize_t w = ::write(mirror_fd, buf + off, static_cast<size_t>(n) - off);
            if (w < 0) { if (errno == EINTR) continue; break; }
            off += static_cast<size_t>(w);
          }
        }
        acc.append(buf, static_cast<size_t>(n));
        while (acc.size() >= 2048) flush();
      }
      break;
    }
    if (!(pfd.revents & POLLIN)) continue;
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
      break;
    }
    if (n == 0) break;
    if (mirror_fd >= 0) {
      size_t off = 0;
      while (off < static_cast<size_t>(n)) {
        const ssize_t w = ::write(mirror_fd, buf + off, static_cast<size_t>(n) - off);
        if (w < 0) { if (errno == EINTR) continue; break; }
        off += static_cast<size_t>(w);
      }
    }
    acc.append(buf, static_cast<size_t>(n));
    while (acc.size() >= 2048) flush();
  }
  while (!acc.empty()) flush();
  if (saved_flags >= 0) ::fcntl(fd, F_SETFL, saved_flags);
  ::close(fd);
}

static int cmd_serve(const Opts& o, bool run_mode) {
  if (o.policy.empty()) {
    std::cerr << "error: --policy is required\n";
    return 2;
  }
  if (run_mode && o.rest.empty()) {
    std::cerr << "error: put the command to run after --, e.g.  agentweir run --policy p.conf -- python3 agent.py\n";
    return 2;
  }
  if (o.confine && !run_mode) {
    std::cerr << "error: --confine is only for 'run' (it confines the command it starts)\n";
    return 2;
  }
  Server S;
  std::unique_ptr<AuditLog> log;
  try {
    S.policy = Policy::load(o.policy);
    log.reset(new AuditLog(o.log, o.rotate_bytes, o.keep));
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }
  S.log = log.get();
  S.session = o.session.empty() ? new_session_id() : o.session;
  S.agent = o.agent;

  struct sigaction sa;
  std::memset(&sa, 0, sizeof sa);
  sa.sa_handler = on_signal;

  if (run_mode && o.confine) {
#ifndef __APPLE__
    // No TCP listener on this side: the sandbox has its own loopback relay and
    // hands us the connections it accepts.
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGTERM, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
    export_run_env(o, S.session, S.agent);
    std::cerr << "agentweir: mode=" << (S.policy.enforce ? "enforce" : "monitor")
              << " log=" << o.log << "\n";
    return cmd_run_confined(S, o, S.session, S.agent);
#else
    if (::access("/usr/bin/sandbox-exec", X_OK) != 0) {
      std::cerr << "error: --confine on macOS requires /usr/bin/sandbox-exec, which is missing. "
                   "Use Docker (examples/docker-compose.yml) for isolation.\n";
      return 2;
    }
    std::cerr << "agentweir: --confine on macOS applies a seatbelt profile with sandbox-exec "
                 "(experimental, not yet tested on real hardware); outbound network is "
                 "restricted to the proxy port only. Not equivalent to Linux network "
                 "namespaces: files and processes are not confined.\n";
#endif
  }

  std::string lhost = "127.0.0.1";
  int lport = 0;
  if (!run_mode) {
    const size_t c = o.listen.rfind(':');
    lhost = o.listen.substr(0, c);
    lport = (c == std::string::npos) ? -1 : (o.listen.substr(c + 1) == "0" ? 0 : parse_port(o.listen.substr(c + 1)));
    if (lport < 0) {
      std::cerr << "error: --listen must look like 127.0.0.1:8899\n";
      return 2;
    }
    if (lhost != "127.0.0.1")
      std::cerr << "WARNING: listening on " << lhost << " exposes this proxy to other machines.\n";
  }
  int bound = 0;
  std::string err;
  Fd lfd = make_listener(lhost, lport, bound, err);
  if (!lfd.ok()) {
    std::cerr << "error: cannot listen: " << err << "\n";
    return 2;
  }

  sigaction(SIGINT, &sa, nullptr);
  sigaction(SIGTERM, &sa, nullptr);
  signal(SIGPIPE, SIG_IGN);

  std::cerr << "agentweir: mode=" << (S.policy.enforce ? "enforce" : "monitor") << " log=" << o.log << "\n";
  std::atomic<bool> stop{false};

  int exit_code = 0;
  if (!run_mode) {
    std::cout << "listening on " << lhost << ":" << bound << std::endl;
    accept_loop(S, lfd.get(), stop);
  } else {
    const std::string proxy = "http://127.0.0.1:" + std::to_string(bound);
    for (const char* k : {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"})
      setenv(k, proxy.c_str(), 1);
    setenv("NO_PROXY", "", 1);
    setenv("no_proxy", "", 1);
#ifdef __APPLE__
    if (o.confine) {
      std::cerr << "agentweir: proxy " << proxy << "\n"
                << "agentweir: NOTE a seatbelt profile limits this command's network egress to "
                << proxy << "; files and processes are not confined.\n";
    } else
#endif
    std::cerr << "agentweir: proxy " << proxy << "\n"
              << "agentweir: NOTE programs that ignore proxy settings are not restricted by this mode.\n";
    export_run_env(o, S.session, S.agent);

#ifdef __APPLE__
    // Write the profile BEFORE the command starts, and refuse to run if that
    // fails: a confinement request must never fall back to an unconfined run.
    std::string mac_profile_path;
    if (o.confine) {
      const std::string prof = seatbelt_profile_text(bound);
      if (prof.empty()) {
        std::cerr << "error: --confine could not build a seatbelt profile for port " << bound << "\n";
        return 2;
      }
      char tmpl[] = "/tmp/agentweir-sb-XXXXXX";
      const int pfd = ::mkstemp(tmpl);
      if (pfd < 0) {
        std::cerr << "error: --confine could not write a seatbelt profile: "
                  << std::strerror(errno) << "\n"
                  << "       the command was not started (there is no unconfined fallback)\n";
        return 2;
      }
      mac_profile_path = tmpl;
      if (!write_plain(pfd, prof)) {
        const int saved = errno;
        ::close(pfd);
        ::unlink(mac_profile_path.c_str());
        std::cerr << "error: --confine could not write a seatbelt profile: "
                  << std::strerror(saved) << "\n"
                  << "       the command was not started (there is no unconfined fallback)\n";
        return 2;
      }
      ::close(pfd);
      Event e;
      e.type = "net.confine";
      e.layer = "net";
      e.confidence = "enforced";  // the kernel applies the seatbelt profile
      e.decision = "allow";
      e.session = S.session;
      e.agent = S.agent;
      e.host = "127.0.0.1";
      e.port = bound;
      e.reason = "the command runs under a seatbelt profile that allows outbound connections only to the proxy's loopback port";
      e.data = "{\"mechanism\":\"macos seatbelt (sandbox-exec)\",\"relay\":\"127.0.0.1:" +
               std::to_string(bound) + "\",\"loopback_only\":true}";
      S.log->record(e);
      std::cerr << "agentweir: confined: seatbelt profile, outbound only to 127.0.0.1:" << bound
                << " (review it with `agentweir confine-profile`)\n";
    }
#endif
    Snapshot before;
    if (!o.watch.empty()) {
      struct stat wst;
      if (::stat(o.watch.c_str(), &wst) != 0 || !S_ISDIR(wst.st_mode)) {
        std::cerr << "error: --watch needs an existing directory: " << o.watch << "\n";
        return 2;
      }
      before = snapshot_dir(o.watch);
    }
    record_proc_exec(*S.log, o, S.session, S.agent);
    const auto t0 = std::chrono::steady_clock::now();
    std::vector<char*> args;
    for (const auto& s : o.rest) args.push_back(const_cast<char*>(s.c_str()));
    args.push_back(nullptr);
    // Capture the command's stdout/stderr into the chain while still showing them.
    int out_pipe[2] = {-1, -1}, err_pipe[2] = {-1, -1};
    const bool capture = (::pipe(out_pipe) == 0 && ::pipe(err_pipe) == 0);
    const int orig_out = capture ? ::dup(STDOUT_FILENO) : -1;
    const int orig_err = capture ? ::dup(STDERR_FILENO) : -1;
    // Keep these out of the command and any grandchild it forks (see
    // sandbox_init): they are capture_stream's mirror targets only.
    if (orig_out >= 0) ::fcntl(orig_out, F_SETFD, FD_CLOEXEC);
    if (orig_err >= 0) ::fcntl(orig_err, F_SETFD, FD_CLOEXEC);
    std::thread srv([&] { accept_loop(S, lfd.get(), stop); });
    const pid_t pid = fork();
    if (pid == 0) {
      signal(SIGPIPE, SIG_DFL);
      if (capture) {
        ::close(out_pipe[0]);
        ::close(err_pipe[0]);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(out_pipe[1]);
        ::close(err_pipe[1]);
      }
#ifdef __APPLE__
      if (o.confine && !mac_profile_path.empty()) {
        // Absolute path, not PATH lookup: a fake sandbox-exec earlier on PATH
        // must not be able to swallow the command (execve, not execvp).
        std::vector<char*> sa2;
        sa2.push_back(const_cast<char*>("/usr/bin/sandbox-exec"));
        sa2.push_back(const_cast<char*>("-f"));
        sa2.push_back(const_cast<char*>(mac_profile_path.c_str()));
        for (const auto& s : o.rest) sa2.push_back(const_cast<char*>(s.c_str()));
        sa2.push_back(nullptr);
        execv("/usr/bin/sandbox-exec", sa2.data());
      } else {
        execvp(args[0], args.data());
      }
#else
      execvp(args[0], args.data());
#endif
      const char m[] = "agentweir: cannot run command\n";
      if (write(2, m, sizeof m - 1) < 0) {}
      _exit(127);
    }
    if (pid < 0) {
      std::cerr << "error: fork failed\n";
      exit_code = 2;
    } else {
      g_child_exited.store(false);
      g_child = pid;
      std::thread cap_out, cap_err;
      if (capture) {
        ::close(out_pipe[1]);
        ::close(err_pipe[1]);
        cap_out = std::thread(capture_stream, out_pipe[0], orig_out, std::ref(*S.log), S.session, S.agent, "stdout");
        cap_err = std::thread(capture_stream, err_pipe[0], orig_err, std::ref(*S.log), S.session, S.agent, "stderr");
        out_pipe[0] = -1;
        err_pipe[0] = -1;
      }
      int st = 0;
      while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {
      }
      g_child = 0;
      g_child_exited.store(true);
      exit_code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
      if (capture) {
        if (cap_out.joinable()) cap_out.join();
        if (cap_err.joinable()) cap_err.join();
        if (orig_out >= 0) ::close(orig_out);
        if (orig_err >= 0) ::close(orig_err);
      }
#ifdef __APPLE__
      if (!mac_profile_path.empty()) ::unlink(mac_profile_path.c_str());
#endif
      const long ms = static_cast<long>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                            std::chrono::steady_clock::now() - t0)
                                            .count());
      record_proc_exit(*S.log, S.session, S.agent, exit_code, WIFSIGNALED(st) != 0, ms);
      if (!o.watch.empty())
        record_file_changes(*S.log, before, snapshot_dir(o.watch), S.session, S.agent);
    }
    stop = true;
    srv.join();
  }
  for (int i = 0; i < 20 && S.active > 0; ++i) usleep(100000);
  return exit_code;
}

static std::string env_or(const char* name, const std::string& fallback) {
  const char* v = std::getenv(name);
  return (v && *v) ? std::string(v) : fallback;
}

// Run curl with an explicit argv vector (no shell) so user-supplied values
// (tokens, paths, org ids, ...) can never be interpreted by a shell.
static int run_curl(const std::vector<std::string>& args) {
  std::vector<char*> argv;
  argv.push_back(const_cast<char*>("curl"));
  for (const auto& a : args) argv.push_back(const_cast<char*>(a.c_str()));
  argv.push_back(nullptr);
  pid_t pid = fork();
  if (pid < 0) { std::perror("fork"); return -1; }
  if (pid == 0) {
    execvp("curl", argv.data());
    std::perror("execvp curl");
    _exit(127);
  }
  int status = 0;
  while (waitpid(pid, &status, 0) < 0) {
    if (errno == EINTR) continue;
    std::perror("waitpid");
    return -1;
  }
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  return -1;
}

static std::string shell_quote(const std::string& s) {
  std::string out = "'";
  for (char c : s) {
    if (c == '\'') out += "'\\''";
    else out += c;
  }
  out += "'";
  return out;
}

static int cmd_wrap(int argc, char** argv) {
  std::string policy, log_path;
  bool confine = false;
  std::vector<std::string> cmd;
  bool after_dash = false;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (after_dash) { cmd.push_back(a); continue; }
    if (a == "--") { after_dash = true; continue; }
    if (a == "--policy" && i + 1 < argc) policy = argv[++i];
    else if (a == "--log" && i + 1 < argc) log_path = argv[++i];
    else if (a == "--confine") confine = true;
    else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
  }
  if (cmd.empty()) { std::cerr << "error: wrap requires -- <command>\n"; return 2; }
  if (log_path.empty()) log_path = "wrap.jsonl";
  bool policy_given = !policy.empty();
  std::string tmp_policy;
  if (policy.empty()) {
    tmp_policy = "/tmp/agentweir-wrap-policy.conf";
    std::ofstream f(tmp_policy);
    f << "mode = monitor\nallow = localhost\nallow = 127.0.0.1\n";
    f.close();
    policy = tmp_policy;
  }
  std::string self = "agentweir";
#ifdef __linux__
  char buf[4096];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1);
  if (n > 0) { buf[n] = '\0'; self = buf; }
#endif
  std::string cmdline = shell_quote(self) + " run --policy " + shell_quote(policy) + " --log " + shell_quote(log_path);
  if (confine) cmdline += " --confine";
  cmdline += " --";
  for (const auto& c : cmd) cmdline += " " + shell_quote(c);
  std::string mode = "monitor";
  if (policy_given) {
    std::ifstream pf(policy);
    std::string line;
    while (std::getline(pf, line)) {
      size_t b = line.find_first_not_of(" \t");
      if (b == std::string::npos || line.compare(b, 4, "mode") != 0) continue;
      size_t eq = line.find('=', b);
      if (eq == std::string::npos) continue;
      std::string v = line.substr(eq + 1);
      size_t vb = v.find_first_not_of(" \t");
      v = (vb == std::string::npos) ? std::string() : v.substr(vb);
      size_t ve = v.find_last_not_of(" \t\r");
      if (ve != std::string::npos) v = v.substr(0, ve + 1);
      mode = v;
      break;
    }
    std::cout << "agentweir wrap: using policy " << policy << " (mode = " << mode << ")\n";
  } else {
    std::cout << "agentweir wrap: no policy given, monitoring only (logs, does not block)\n";
  }
  std::cout << "warning: Node.js built-in fetch ignores proxy env vars by default; "
               "use --confine on Linux/Docker for kernel enforcement.\n";
  int rc = system(cmdline.c_str());
  const char* auto_push = std::getenv("AGENTWEIR_AUTO_PUSH");
  if (auto_push && std::string(auto_push) == "1") {
    std::string tok = env_or("AGENTWEIR_TOKEN", "");
    if (!tok.empty()) {
      std::string pushcmd = shell_quote(self) + " push --log " + shell_quote(log_path) + " --token " + shell_quote(tok);
      const char* api = std::getenv("AGENTWEIR_API");
      if (api) pushcmd += std::string(" --api ") + api;
      std::cout << "auto-push enabled: uploading session...\n";
      int prc = system(pushcmd.c_str());
      if (prc != 0) std::cerr << "auto-push failed (exit " << prc << ")\n";
    } else {
      std::cerr << "AGENTWEIR_AUTO_PUSH=1 set but no token; skipping push\n";
    }
  }
  std::cout << "\n--- wrap complete ---\n";
  std::cout << "log: " << log_path << "\n";
  std::cout << "next: " << self << " suggest " << log_path << " > policy.conf  (review every line)\n";
  std::cout << "then: " << self << " run --policy policy.conf --log " << log_path << " -- <command>  (enforce)\n";
  std::cout << "verify: " << self << " verify " << log_path << "\n";
  return rc == 0 ? 0 : 2;
}

static std::string html_escape(const std::string& s) {
  std::string out;
  for (char c : s) {
    switch (c) {
      case '&': out += "&amp;"; break;
      case '<': out += "&lt;"; break;
      case '>': out += "&gt;"; break;
      case '"': out += "&quot;"; break;
      default: out += c; break;
    }
  }
  return out;
}

// ---- evidence bundle (store-only zip, no compression library needed) ------

struct ZipEntry {
  std::string name, data;
};

static uint32_t crc32_bytes(const std::string& data) {
  static uint32_t table[256];
  static bool ready = false;
  if (!ready) {
    for (uint32_t i = 0; i < 256; ++i) {
      uint32_t c = i;
      for (int k = 0; k < 8; ++k) c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
      table[i] = c;
    }
    ready = true;
  }
  uint32_t c = 0xFFFFFFFFu;
  for (unsigned char ch : data) c = table[(c ^ ch) & 0xFFu] ^ (c >> 8);
  return c ^ 0xFFFFFFFFu;
}

static void put_u16(std::string& out, uint32_t v) {
  out.push_back(static_cast<char>(v & 0xFF));
  out.push_back(static_cast<char>((v >> 8) & 0xFF));
}

static void put_u32(std::string& out, uint32_t v) {
  for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>((v >> (8 * i)) & 0xFF));
}

static std::string path_base_name(const std::string& p) {
  const size_t s = p.find_last_of('/');
  return s == std::string::npos ? p : p.substr(s + 1);
}

static std::string read_file_bytes(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// A zip with stored (uncompressed) entries. Stored keeps the writer small and
// dependency-free; every unzip tool, Python's zipfile and Windows Explorer read
// it. Fixed 1980-01-01 timestamps keep the archive reproducible for one input.
static bool write_zip_file(const std::string& path, const std::vector<ZipEntry>& entries,
                           std::string& err) {
  if (entries.size() > 0xFFFF) {
    err = "too many files for one bundle";
    return false;
  }
  struct Cd {
    std::string name;
    uint32_t crc = 0, size = 0, offset = 0;
  };
  std::string out;
  std::vector<Cd> cd;
  for (const auto& e : entries) {
    if (e.name.empty() || e.name.size() > 0xFFFF || e.data.size() > 0xFFFFFFFFull) {
      err = "bundle entry name or size is out of range: " + e.name;
      return false;
    }
    Cd c;
    c.name = e.name;
    c.crc = crc32_bytes(e.data);
    c.size = static_cast<uint32_t>(e.data.size());
    c.offset = static_cast<uint32_t>(out.size());
    put_u32(out, 0x04034b50u);  // local file header
    put_u16(out, 20);           // version needed to extract
    put_u16(out, 0);            // flags
    put_u16(out, 0);            // method: stored
    put_u16(out, 0);            // mod time
    put_u16(out, 0x21);         // mod date: 1980-01-01
    put_u32(out, c.crc);
    put_u32(out, c.size);
    put_u32(out, c.size);
    put_u16(out, static_cast<uint32_t>(e.name.size()));
    put_u16(out, 0);            // extra field length
    out += e.name;
    out += e.data;
    cd.push_back(c);
  }
  const uint32_t cd_offset = static_cast<uint32_t>(out.size());
  for (const auto& c : cd) {
    put_u32(out, 0x02014b50u);  // central directory header
    put_u16(out, 20);           // version made by
    put_u16(out, 20);           // version needed
    put_u16(out, 0);
    put_u16(out, 0);
    put_u16(out, 0);
    put_u16(out, 0x21);
    put_u32(out, c.crc);
    put_u32(out, c.size);
    put_u32(out, c.size);
    put_u16(out, static_cast<uint32_t>(c.name.size()));
    put_u16(out, 0);            // extra
    put_u16(out, 0);            // comment
    put_u16(out, 0);            // disk number
    put_u16(out, 0);            // internal attrs
    put_u32(out, 0x81A40000u);  // external attrs: regular file, mode 0644
    put_u32(out, c.offset);
    out += c.name;
  }
  const uint32_t cd_size = static_cast<uint32_t>(out.size()) - cd_offset;
  put_u32(out, 0x06054b50u);    // end of central directory
  put_u16(out, 0);
  put_u16(out, 0);
  put_u16(out, static_cast<uint32_t>(cd.size()));
  put_u16(out, static_cast<uint32_t>(cd.size()));
  put_u32(out, cd_size);
  put_u32(out, cd_offset);
  put_u16(out, 0);
  std::ofstream f(path, std::ios::binary | std::ios::trunc);
  if (!f) {
    err = "cannot write " + path;
    return false;
  }
  f.write(out.data(), static_cast<std::streamsize>(out.size()));
  if (!f) {
    err = "cannot write " + path;
    return false;
  }
  return true;
}

// ---- fleet: many bundles, one report --------------------------------------
//
// One machine's bundle proves one machine. A team lead needs the other half of
// the question: which machines reported, which did not, and whether each log
// still verifies. `fleet` reads logs and evidence zips and prints one row per
// source. It never merges records, because a merged chain would describe a
// machine that does not exist and could hide a gap.

static uint32_t get_u16(const std::string& s, size_t off) {
  if (off + 2 > s.size()) return 0xFFFFFFFFu;
  return static_cast<uint32_t>(static_cast<unsigned char>(s[off])) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 1])) << 8);
}

static uint32_t get_u32(const std::string& s, size_t off) {
  if (off + 4 > s.size()) return 0xFFFFFFFFu;
  return static_cast<uint32_t>(static_cast<unsigned char>(s[off])) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 1])) << 8) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 2])) << 16) |
         (static_cast<uint32_t>(static_cast<unsigned char>(s[off + 3])) << 24);
}

// Reads a store-only zip, the kind `evidence --bundle` writes. A compressed
// entry is an error, never a guess: the alternative is reporting a bundle that
// this reader only half understood as intact.
static bool read_zip_entries(const std::string& path, std::vector<ZipEntry>& out, std::string& err) {
  const std::string z = read_file_bytes(path);
  if (z.empty()) {
    err = "cannot read " + path + " (empty or missing)";
    return false;
  }
  size_t off = 0;
  while (off + 4 <= z.size()) {
    const uint32_t sig = get_u32(z, off);
    if (sig == 0x02014b50u || sig == 0x06054b50u) break;  // central directory
    if (sig != 0x04034b50u) {
      err = "not a zip file (bad local header at byte " + std::to_string(off) + ")";
      return false;
    }
    const uint32_t flags = get_u16(z, off + 6), method = get_u16(z, off + 8);
    const uint32_t csize = get_u32(z, off + 18), usize = get_u32(z, off + 22);
    const uint32_t nlen = get_u16(z, off + 26), xlen = get_u16(z, off + 28);
    if (method != 0 || (flags & 8) != 0) {
      err = "a bundle entry is compressed or uses a data descriptor; only stored entries are read";
      return false;
    }
    if (csize != usize || csize == 0xFFFFFFFFu) {
      err = "a bundle entry has an unsupported size (zip64 is not read)";
      return false;
    }
    const size_t name_off = off + 30;
    const size_t data_off = name_off + nlen + xlen;
    if (name_off + nlen > z.size() || data_off + csize > z.size()) {
      err = "a bundle entry is cut off";
      return false;
    }
    out.push_back({z.substr(name_off, nlen), z.substr(data_off, csize)});
    off = data_off + csize;
  }
  if (out.empty()) {
    err = "no entries in " + path;
    return false;
  }
  return true;
}

static bool name_ends_with(const std::string& s, const std::string& tail) {
  return s.size() >= tail.size() && s.compare(s.size() - tail.size(), tail.size(), tail) == 0;
}

// audit.jsonl.3 is a rotated segment; audit.jsonl is the active file. The suffix
// rule matches the writer's rotation naming.
static bool name_is_rotated(const std::string& n) {
  const size_t dot = n.rfind('.');
  if (dot == std::string::npos || dot + 1 >= n.size()) return false;
  for (size_t i = dot + 1; i < n.size(); ++i)
    if (n[i] < '0' || n[i] > '9') return false;
  return true;
}

struct FleetRow {
  std::string name, err, head, checkpoint;
  uint64_t count = 0, first = 0, last = 0;
  bool ok = false;        // the chain verified
  bool unproven = false;  // it verified, but the checkpoint could not be checked
};

static FleetRow fleet_row(const std::string& src, const std::string& key) {
  FleetRow row;
  row.name = path_base_name(src);
  bool is_zip = false;
  {
    std::ifstream f(src, std::ios::binary);
    char magic[4] = {0};
    if (!f) {
      row.err = "cannot read the file";
      return row;
    }
    f.read(magic, 4);
    is_zip = f.gcount() == 4 && std::string(magic, 4) == std::string("PK\x03\x04", 4);
  }

  std::string log, tmpdir, err;
  std::vector<std::string> tmp_files;
  if (is_zip) {
    std::vector<ZipEntry> entries;
    if (!read_zip_entries(src, entries, err)) {
      row.err = err;
      return row;
    }
    char tmpl[] = "/tmp/agentweir-fleet-XXXXXX";
    char* d = mkdtemp(tmpl);
    if (!d) {
      row.err = "cannot make a temp directory";
      return row;
    }
    tmpdir = d;
    for (const auto& e : entries) {
      const bool is_log = name_ends_with(e.name, ".jsonl");
      const bool is_cp = name_ends_with(e.name, ".checkpoint");
      if (!is_log && !is_cp) continue;
      const std::string p = tmpdir + "/" + path_base_name(e.name);
      std::ofstream f(p, std::ios::binary | std::ios::trunc);
      f.write(e.data.data(), static_cast<std::streamsize>(e.data.size()));
      tmp_files.push_back(p);
      if (is_log && !name_is_rotated(path_base_name(e.name)) && log.empty()) log = p;
    }
    if (log.empty()) {
      for (const auto& p : tmp_files) std::remove(p.c_str());
      std::remove(tmpdir.c_str());
      row.err = "no .jsonl log inside the bundle";
      return row;
    }
  } else {
    log = src;
  }

  uint64_t last_seq = 0;
  std::string head;
  row.ok = AuditLog::verify_locked(log, err, row.count, head, last_seq);
  row.err = err;
  row.head = head;
  row.last = last_seq;
  row.first = row.count > 0 && last_seq >= row.count ? last_seq - row.count + 1 : 0;

  const std::string cp = log + ".checkpoint";
  if (::access(cp.c_str(), F_OK) == 0) {
    std::string cerr;
    if (check_checkpoint(log, key, cerr)) {
      row.checkpoint = "matches";
    } else if (cerr.find("is signed") != std::string::npos) {
      // Present and signed, but no key on this run: the one check that catches
      // records cut off the end was not made. Unproven is not a pass.
      row.checkpoint = "signed";
      row.unproven = true;
      row.err = "signed checkpoint not checked (pass --key FILE)";
    } else {
      // A checkpoint that no longer matches the log is a failure, not a note.
      row.checkpoint = "MISMATCH";
      row.ok = false;
      row.err = cerr;
    }
  } else {
    row.checkpoint = "none";
  }

  for (const auto& p : tmp_files) std::remove(p.c_str());
  if (!tmpdir.empty()) std::remove(tmpdir.c_str());
  return row;
}

static const char* const kFleetUsage =
    "agentweir fleet SOURCE... [--key FILE] [--out report.html]";

static int cmd_fleet(int argc, char** argv) {
  std::vector<std::string> sources;
  std::string out_path, key_path, key;
  for (int i = 2; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (a == "--key" && i + 1 < argc) key_path = argv[++i];
    else if (a.rfind("--", 0) == 0) {
      std::cerr << "error: unknown option " << a << "\n";
      return 2;
    } else sources.push_back(a);
  }
  if (sources.empty()) {
    std::cerr << "usage: " << kFleetUsage << "\n"
                 "       SOURCE is a log file or an `evidence --bundle` zip\n";
    return 2;
  }

  if (!key_path.empty()) {
    std::string kerr;
    key = read_key_file(key_path, kerr);
    if (key.empty()) {
      std::cerr << "error: " << kerr << "\n";
      return 2;
    }
  }

  std::vector<FleetRow> rows;
  for (const auto& s : sources) rows.push_back(fleet_row(s, key));

  size_t ok_count = 0, bad_count = 0, open_count = 0, no_cp = 0, mismatch = 0;
  uint64_t total = 0;
  for (const auto& r : rows) {
    if (r.unproven) ++open_count;
    else if (r.ok) ++ok_count;
    else ++bad_count;
    total += r.count;
    if (r.checkpoint == "none") ++no_cp;
    if (r.checkpoint == "MISMATCH") ++mismatch;
  }

  std::printf("fleet: %zu source(s)\n\n", rows.size());
  std::printf("%-26s %8s %12s %12s %-14s %s\n", "source", "records", "seq", "head", "checkpoint", "verdict");
  for (const auto& r : rows) {
    const std::string seq = r.count ? std::to_string(r.first) + ".." + std::to_string(r.last) : "-";
    const std::string head = r.head.size() >= 12 ? r.head.substr(0, 12) : r.head;
    const char* verdict = r.unproven ? "UNPROVEN" : (r.ok ? "OK" : "FAILED");
    std::printf("%-26s %8llu %12s %12s %-14s %s\n", r.name.c_str(),
                static_cast<unsigned long long>(r.count), seq.c_str(), head.c_str(),
                r.checkpoint.c_str(), verdict);
  }
  std::printf("\ntotals: %zu OK, %zu FAILED, %zu UNPROVEN, %llu records; %zu source(s) with no checkpoint, %zu with a mismatched one\n",
              ok_count, bad_count, open_count, static_cast<unsigned long long>(total), no_cp, mismatch);
  for (const auto& r : rows)
    if (!r.ok || r.unproven) std::printf("  %s: %s\n", r.name.c_str(), r.err.c_str());
  std::cout << "\nnote: a row says one source verified. It does not say the fleet is complete:\n"
               "      a machine that sent no bundle has no row, and a source with no checkpoint\n"
               "      could have had records removed from its end (see `checkpoint`).\n";

  if (!out_path.empty()) {
    std::string h = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>AgentWeir fleet report</title>\n"
                    "<style>body{font-family:system-ui,sans-serif;margin:2rem;} table{border-collapse:collapse;}"
                    "th,td{border:1px solid #ccc;padding:.3rem .6rem;text-align:left;} .ok{color:#137333;}"
                    ".bad{background:#fce8e6;color:#c5221f;}</style></head><body>\n";
    h += "<h1>Fleet report</h1>\n<p>" + std::to_string(rows.size()) + " source(s), " +
         std::to_string(rows.size() - bad_count) + " verified, " + std::to_string(bad_count) +
         " failed, " + std::to_string(total) + " records in total. Built " + iso_now() + ".</p>\n";
    h += "<table><tr><th>Source</th><th>Records</th><th>Sequence</th><th>Chain head</th>"
         "<th>Checkpoint</th><th>Verdict</th></tr>\n";
    for (const auto& r : rows) {
      const std::string seq = r.count ? std::to_string(r.first) + ".." + std::to_string(r.last) : "-";
      const std::string verdict = r.unproven ? "<td class=\"bad\">UNPROVEN"
                                             : (r.ok ? "<td class=\"ok\">OK"
                                                     : "<td class=\"bad\">FAILED");
      h += "<tr><td>" + html_escape(r.name) + "</td><td>" + std::to_string(r.count) +
           "</td><td>" + seq + "</td><td>" + r.head.substr(0, 16) + "</td><td>" +
           html_escape(r.checkpoint) + "</td>" + verdict + "</td></tr>\n";
    }
    h += "</table>\n";
    if (bad_count) {
      h += "<h2>Failures</h2><ul>\n";
      for (const auto& r : rows)
        if (!r.ok) h += "<li><strong>" + html_escape(r.name) + "</strong>: " + html_escape(r.err) + "</li>\n";
      h += "</ul>\n";
    }
    h += "<h2>What this report does and does not show</h2>\n"
         "<p>Each row is one machine's evidence, checked on its own. This report does not merge\n"
         "logs, so it cannot show a chain across machines. A machine that sent no evidence has no\n"
         "row: the report shows which sources verified, not which machines exist. A source with no\n"
         "checkpoint could have had records cut off its end; a signed checkpoint that was not\n"
         "checked with --key is shown as UNPROVEN, never as a pass. HTTPS content is not inspected, and\n"
         "`deny_tool` matches tool names. No independent review has been done.</p>\n</body></html>\n";
    std::ofstream f(out_path, std::ios::trunc);
    f << h;
    if (!f) {
      std::cerr << "error: cannot write " << out_path << "\n";
      return 2;
    }
    std::cout << "wrote " << out_path << "\n";
  }

  return (bad_count == 0 && open_count == 0) ? 0 : 3;
}

static std::string bundle_readme(uint64_t count, const std::string& head, const std::string& log_name,
                                 bool has_checkpoint, bool checkpoint_signed, bool has_report) {
  std::string r;
  r += "# AgentWeir evidence bundle\n\n";
  r += "Produced by `agentweir evidence` on " + iso_now() + ".\n\n";
  r += "- Log file: `" + log_name + "` (plus any `" + log_name + ".N` rotated files)\n";
  r += "- Records: " + std::to_string(count) + "\n";
  r += "- Chain head (SHA-256 of the last record): `" + head + "`\n";
  r += "- Checkpoint: ";
  if (!has_checkpoint) r += "none in this bundle (truncation cannot be ruled out)\n";
  else if (checkpoint_signed) r += "present and signed (key needed to check the signature)\n";
  else r += "present, unsigned (detects truncation, not a forged checkpoint)\n";
  r += "\n## What is in here\n\n";
  r += "- `" + log_name + "` and any `" + log_name + ".N` rotated files: the log, oldest file first.\n";
  if (has_checkpoint) r += "- `audit.jsonl.checkpoint`: the chain as it stood when it was checkpointed.\n";
  if (has_report) r += "- `report.html`: a readable report of the same log (open in a browser).\n";
  r += "- `verify.py`: a single-file verifier that needs only `python3`, not agentweir.\n";
  r += "- `verify.js`: the same verifier for Node.js, with the same checks and exit codes.\n";
  r += "\n## Verify it yourself\n\n";
  r += "    unzip <this-bundle>.zip -d evidence\n";
  r += "    cd evidence\n";
  r += "    python3 verify.py                  # checks ./" + log_name + " and its checkpoint\n";
  r += "    node verify.js                     # the same check, for a Node-only reader\n";
  if (checkpoint_signed) {
    r += "    python3 verify.py " + log_name + " --key key.txt   # also checks the signature\n";
    r += "    node verify.js " + log_name + " --key key.txt\n";
  }
  r += "\nExit codes: `0` chain valid and the checkpoint matches; `1` the log or the\n";
  r += "checkpoint does not verify (the message names the record); `3` the chain is\n";
  r += "self-consistent but there is no checkpoint, so cut-off records would not be\n";
  r += "detected. Treat `3` as unproven, not as success.\n";
  r += "\nThe verifier checks every record's own SHA-256, the link to the record before\n";
  r += "it, and that the sequence numbers have no gap, across the active log and the\n";
  r += "rotated files. With a checkpoint it also checks that the record the\n";
  r += "checkpoint names is still present with the same hash.\n";
  r += "\n## What this bundle does and does not prove\n\n";
  r += "It proves the log has not been edited, deleted, reordered or short of a\n";
  r += "signed checkpoint since it was written. It does not prove the log is\n";
  r += "complete: whoever can write to the log directory can build a new chain, which\n";
  r += "is why a checkpoint must be kept somewhere they cannot write. It also does\n";
  r += "not prove the agent did nothing else: HTTPS content is not inspected (host\n";
  r += "and port only), plain `run` relies on proxy environment variables unless\n";
  r += "`--confine` was used on Linux or macOS, `deny_tool` is name filtering, and\n";
  r += "agent-reported (`best_effort`) records are claims, not evidence.\n";
  return r;
}

static bool write_evidence_bundle(const std::string& log, const std::string& report,
                                  const std::string& bundle, std::string& err) {
  uint64_t count = 0, seq = 0;
  std::string head, verr;
  if (!AuditLog::verify_locked(log, verr, count, head, seq)) {
    err = "log failed verification: " + verr;
    return false;
  }
  const std::vector<std::string> segs = AuditLog::segments(log);
  if (segs.empty()) {
    err = "no log files found for " + log;
    return false;
  }
  std::vector<ZipEntry> entries;
  for (const auto& seg : segs) {
    const std::string data = read_file_bytes(seg);
    if (data.empty()) {
      err = "cannot read " + seg;
      return false;
    }
    entries.push_back({path_base_name(seg), data});
  }
  bool has_checkpoint = false, checkpoint_signed = false;
  const std::string cp = checkpoint_path(log);
  std::ifstream cpf(cp, std::ios::binary);
  if (cpf) {
    const std::string data = read_file_bytes(cp);
    if (!data.empty()) {
      has_checkpoint = true;
      checkpoint_signed = data.find("\"hmac\":\"") != std::string::npos;
      entries.push_back({path_base_name(cp), data});
    }
  }
  bool has_report = false;
  if (!report.empty()) {
    const std::string data = read_file_bytes(report);
    if (!data.empty()) {
      has_report = true;
      entries.push_back({path_base_name(report), data});
    }
  }
  entries.push_back({"verify.py", std::string(kVerifyBundlePy)});
  entries.push_back({"verify.js", std::string(kVerifyBundleJs)});
  entries.push_back({"README.md", bundle_readme(count, head, path_base_name(log), has_checkpoint,
                                                checkpoint_signed, has_report)});
  return write_zip_file(bundle, entries, err);
}

// ---- signed, diffable policy bundles --------------------------------------
//
// A bundle is one JSON line: the exact policy bytes in hex, their SHA-256, and
// an Ed25519 signature over the digest, the bundle name and the creation time.
// Anyone with the bundle and the signer's public key can check it with no
// server, no shared secret and no agentweir installation. The embedded policy is
// re-parsed with the same fail-closed rules as a file on disk, so a signed
// bundle cannot smuggle in a key the parser would reject.
//
// A bundle is a statement about rules, not about a machine: it says who approved
// which policy, not that every host obeyed it. Evidence of that is the log.

static const char* const kPolicyBundleKind = "agentweir-policy-bundle";

static bool hex_decode(const std::string& hex, std::string& out) {
  if (hex.size() % 2 != 0) return false;
  auto val = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
  };
  out.clear();
  out.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    const int hi = val(hex[i]), lo = val(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<char>((hi << 4) | lo));
  }
  return true;
}

static std::string hex_encode(const std::string& in) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(in.size() * 2);
  for (unsigned char c : in) {
    out.push_back(digits[c >> 4]);
    out.push_back(digits[c & 0x0f]);
  }
  return out;
}

// Whitespace-stripped hex file of an exact byte length. Used for the 32-byte
// signing seed and the 32-byte public key; anything else is refused rather than
// truncated, so a file with two keys pasted in is an error.
static bool read_hex_file(const std::string& path, size_t bytes, std::string& out, std::string& err) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    err = "cannot open " + path;
    return false;
  }
  const std::string raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  std::string hex;
  for (char c : raw) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
    hex.push_back(c);
  }
  if (hex.size() != bytes * 2) {
    err = path + " must contain exactly " + std::to_string(bytes * 2) + " hex characters (" +
          std::to_string(bytes) + " bytes)";
    return false;
  }
  if (!hex_decode(hex, out)) {
    err = path + " is not valid hex";
    return false;
  }
  return true;
}

static std::string policy_sig_message(const std::string& name, const std::string& created,
                                      const std::string& sha) {
  return std::string("agentweir-policy-v1\n") + name + "\n" + created + "\n" + sha;
}

struct PolicyBundle {
  std::string name, created, sha, policy_hex, pub, sig;
  std::string policy_text;
};

// The name is signed and re-serialised, so keep it to characters that survive a
// JSON round trip unchanged. A policy file called "weird\"name.conf" is not worth
// an escaping bug in the thing that approves policies.
static bool policy_name_ok(const std::string& name) {
  if (name.empty() || name.size() > 128) return false;
  for (char c : name) {
    const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                    (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    if (!ok) return false;
  }
  return true;
}

static std::string policy_bundle_json(const PolicyBundle& b) {
  std::string out = std::string("{\"v\":1,\"kind\":\"") + kPolicyBundleKind + "\",\"name\":\"" +
                    b.name + "\",\"created\":\"" + b.created + "\",\"sha256\":\"" + b.sha +
                    "\",\"policy_hex\":\"" + b.policy_hex + "\"";
  if (!b.sig.empty())
    out += ",\"alg\":\"ed25519\",\"pub\":\"" + b.pub + "\",\"sig\":\"" + b.sig + "\"";
  out += "}";
  return out;
}

// Says which field no longer matches the canonical form, so a failed check names
// something the reviewer can look at instead of "invalid".
static std::string policy_bundle_shape_diff(const PolicyBundle& b, const std::string& text) {
  const std::string canon = policy_bundle_json(b);
  for (const char* key : {"name", "created", "sha256", "policy_hex", "alg", "pub", "sig"}) {
    if (field_str(canon, key) != field_str(text, key))
      return std::string("field \"") + key + "\" was edited outside 'agentweir policy sign'";
  }
  return "the bundle is not the canonical line 'agentweir policy sign' writes "
         "(extra whitespace, duplicate fields or an unknown field)";
}

// Checks everything that does not need the public key: format, the digest
// binding the policy bytes, canonical form, and that the embedded policy still
// parses. Signature checking belongs to `policy verify`, which has the key.
static bool policy_bundle_parse(const std::string& text, PolicyBundle& b, Policy& pol,
                                std::string& err) {
  if (text.size() < 40 || text.rfind(std::string("{\"v\":1,\"kind\":\"") + kPolicyBundleKind + "\"", 0) != 0 ||
      text.back() != '}') {
    err = "not an agentweir policy bundle";
    return false;
  }
  b.name = field_str(text, "name");
  b.created = field_str(text, "created");
  b.sha = to_lower(field_str(text, "sha256"));
  b.policy_hex = field_str(text, "policy_hex");
  b.pub = to_lower(field_str(text, "pub"));
  b.sig = to_lower(field_str(text, "sig"));
  const std::string alg = field_str(text, "alg");
  if (!policy_name_ok(b.name)) {
    err = "field \"name\" is missing or has characters outside [A-Za-z0-9._-]";
    return false;
  }
  if (b.created.empty()) {
    err = "field \"created\" is missing";
    return false;
  }
  std::string digest;
  if (b.sha.size() != 64 || !hex_decode(b.sha, digest) || digest.size() != 32) {
    err = "field \"sha256\" is not a SHA-256 hex digest";
    return false;
  }
  if (b.policy_hex.empty()) {
    err = "field \"policy_hex\" is missing";
    return false;
  }
  if (!hex_decode(b.policy_hex, b.policy_text) || b.policy_text.empty()) {
    err = "field \"policy_hex\" is not valid hex";
    return false;
  }
  if (Sha256::of(b.policy_text) != b.sha) {
    err = "edited after signing: the embedded policy does not match the \"sha256\" field";
    return false;
  }
  if (b.sig.empty() != b.pub.empty() || (!b.sig.empty() && alg != "ed25519")) {
    err = "fields \"alg\", \"pub\" and \"sig\" must be present together, with alg \"ed25519\"";
    return false;
  }
  if (!b.sig.empty()) {
    std::string pk, sig;
    if (b.pub.size() != 64 || b.sig.size() != 128 || !hex_decode(b.pub, pk) || !hex_decode(b.sig, sig) ||
        pk.size() != 32 || sig.size() != 64) {
      err = "field \"pub\" or \"sig\" has the wrong length or is not hex";
      return false;
    }
  }
  try {
    pol = Policy::parse(b.policy_text, b.name);
  } catch (const std::exception& e) {
    err = std::string("the embedded policy is invalid: ") + e.what();
    return false;
  }
  if (policy_bundle_json(b) != text) {
    err = policy_bundle_shape_diff(b, text);
    return false;
  }
  return true;
}

static std::string rstrip(const std::string& s) {
  size_t e = s.size();
  while (e > 0 && (s[e - 1] == '\n' || s[e - 1] == '\r' || s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
  return s.substr(0, e);
}

// Writes a new Ed25519 signing key: 32 random bytes as hex, file mode 0600.
// Policy bundles, licence lines and (optionally) checkpoints all use this seed.
static int write_new_signing_key(const std::string& out_path) {
  unsigned char seed[32];
  {
    std::ifstream rnd("/dev/urandom", std::ios::binary);
    if (!rnd || !rnd.read(reinterpret_cast<char*>(seed), sizeof seed)) {
      std::cerr << "error: cannot read /dev/urandom for a new key\n";
      return 2;
    }
  }
  unsigned char sk[64];
  ed25519::keypair_from_seed(sk, seed);
  const std::string seed_hex = hex_encode(std::string(reinterpret_cast<const char*>(seed), 32)) + "\n";
  const int fd = ::open(out_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  if (fd < 0) {
    std::cerr << "error: cannot write " << out_path << ": " << std::strerror(errno) << "\n";
    return 2;
  }
  size_t off = 0;
  while (off < seed_hex.size()) {
    const ssize_t w = ::write(fd, seed_hex.data() + off, seed_hex.size() - off);
    if (w <= 0) {
      ::close(fd);
      std::cerr << "error: cannot write " << out_path << "\n";
      return 2;
    }
    off += static_cast<size_t>(w);
  }
  ::close(fd);
  std::cout << "wrote " << out_path << " (0600: this is the signing key, keep it secret)\n";
  std::cout << "public key: " << hex_encode(std::string(reinterpret_cast<const char*>(sk) + 32, 32)) << "\n";
  std::cout << "give the public key to everyone who verifies; they never need the signing key\n";
  return 0;
}

static int cmd_policy_keygen(int argc, char** argv) {
  std::string out_path = "agentweir-policy.key";
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else {
      std::cerr << "usage: agentweir policy keygen [--out FILE]\n";
      return 2;
    }
  }
  return write_new_signing_key(out_path);
}

static int cmd_policy_sign(int argc, char** argv) {
  std::string path, key_path, out_path;
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--key" && i + 1 < argc) key_path = argv[++i];
    else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (path.empty() && a.rfind("--", 0) != 0) path = a;
    else {
      std::cerr << "usage: agentweir policy sign FILE [--key KEYFILE] [--out BUNDLE]\n";
      return 2;
    }
  }
  if (path.empty()) {
    std::cerr << "usage: agentweir policy sign FILE [--key KEYFILE] [--out BUNDLE]\n";
    return 2;
  }
  if (out_path.empty()) out_path = path + ".bundle";
  const std::string text = read_file_bytes(path);
  if (text.empty()) {
    std::cerr << "error: cannot read policy file: " << path << "\n";
    return 2;
  }
  try {
    Policy::parse(text, path);
  } catch (const std::exception& e) {
    std::cerr << "error: refusing to sign an invalid policy: " << e.what() << "\n";
    return 2;
  }
  PolicyBundle b;
  b.name = path_base_name(path);
  if (!policy_name_ok(b.name)) {
    std::cerr << "error: the policy file name may contain only letters, digits, dot, underscore "
                 "and hyphen (rename it before signing)\n";
    return 2;
  }
  b.created = iso_now();
  b.sha = Sha256::of(text);
  b.policy_hex = hex_encode(text);
  if (!key_path.empty()) {
    std::string seed, kerr;
    if (!read_hex_file(key_path, 32, seed, kerr)) {
      std::cerr << "error: " << kerr << "\n";
      return 2;
    }
    unsigned char sk[64], sig[64];
    ed25519::keypair_from_seed(sk, reinterpret_cast<const unsigned char*>(seed.data()));
    const std::string msg = policy_sig_message(b.name, b.created, b.sha);
    if (ed25519::sign_detached(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), sk) != 0) {
      std::cerr << "error: signing failed\n";
      return 2;
    }
    b.pub = hex_encode(std::string(reinterpret_cast<const char*>(sk) + 32, 32));
    b.sig = hex_encode(std::string(reinterpret_cast<const char*>(sig), 64));
  }
  std::ofstream f(out_path, std::ios::binary | std::ios::trunc);
  if (!f) {
    std::cerr << "error: cannot write " << out_path << "\n";
    return 2;
  }
  f << policy_bundle_json(b) << "\n";
  f.close();
  std::cout << "wrote " << out_path << "\n";
  std::cout << "  policy: " << b.name << " (sha256 " << b.sha << ")\n";
  if (b.sig.empty()) {
    std::cout << "  unsigned: the digest catches accidental edits, not a forged bundle. "
                 "Pass --key FILE to sign.\n";
  } else {
    std::cout << "  signed: ed25519\n";
    std::cout << "  public key: " << b.pub << "\n";
    std::cout << "  verify with: agentweir policy verify " << out_path << " --pub FILE\n";
  }
  return 0;
}

static int cmd_policy_verify(int argc, char** argv) {
  std::string path, pub_path;
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--pub" && i + 1 < argc) pub_path = argv[++i];
    else if (path.empty() && a.rfind("--", 0) != 0) path = a;
    else {
      std::cerr << "usage: agentweir policy verify BUNDLE --pub KEYFILE\n";
      return 2;
    }
  }
  if (path.empty()) {
    std::cerr << "usage: agentweir policy verify BUNDLE --pub KEYFILE\n";
    return 2;
  }
  const std::string raw = read_file_bytes(path);
  if (raw.empty()) {
    std::cout << "FAILED: cannot read bundle: " << path << "\n";
    return 1;
  }
  const std::string text = rstrip(raw);
  PolicyBundle b;
  Policy pol;
  std::string err;
  if (!policy_bundle_parse(text, b, pol, err)) {
    std::cout << "FAILED: " << err << "\n";
    return 1;
  }
  if (b.sig.empty()) {
    if (!pub_path.empty()) {
      std::cout << "FAILED: the bundle is not signed but --pub was given\n";
      return 1;
    }
    // The policy is intact, but nobody proved who wrote it. That is unproven,
    // not verified: the same rule as the evidence verifier's exit 3, so a CI
    // step cannot read an unsigned bundle as approved.
    std::cout << "UNPROVEN: the bundle has no signature (the digest matches the policy, "
                 "but anyone could have written it)\n";
    std::cout << "  policy: " << b.name << " (sha256 " << b.sha << ")\n";
    std::cout << "  created: " << b.created << "\n";
    std::cout << "  sign it with 'agentweir policy sign FILE --key KEYFILE', and verify "
                 "with --pub, before treating it as approved\n";
    return 3;
  }
  {
    if (pub_path.empty()) {
      std::cout << "FAILED: the bundle is signed; pass --pub FILE (the signer's public key)\n";
      return 1;
    }
    std::string trusted, kerr;
    if (!read_hex_file(pub_path, 32, trusted, kerr)) {
      std::cout << "FAILED: " << kerr << "\n";
      return 1;
    }
    if (hex_encode(trusted) != b.pub) {
      std::cout << "FAILED: signed by a different key than --pub (field \"pub\" does not match)\n";
      return 1;
    }
    std::string sig, pk;
    hex_decode(b.sig, sig);
    hex_decode(b.pub, pk);
    const std::string msg = policy_sig_message(b.name, b.created, b.sha);
    if (sig.size() != 64 || pk.size() != 32 ||
        !ed25519::verify_detached(reinterpret_cast<const unsigned char*>(sig.data()),
                                  reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                                  reinterpret_cast<const unsigned char*>(pk.data()))) {
      std::cout << "FAILED: signature does not match (the bundle was edited after signing; "
                   "fields \"sig\", \"name\", \"created\" or \"sha256\")\n";
      return 1;
    }
  }
  std::cout << "OK: policy bundle verified\n";
  std::cout << "  policy: " << b.name << " (sha256 " << b.sha << ")\n";
  std::cout << "  created: " << b.created << "\n";
  std::cout << "  mode: " << (pol.enforce ? "enforce" : "monitor") << ", " << pol.allow.size()
            << " allowed host pattern(s)\n";
  if (b.sig.empty())
    std::cout << "  unsigned: the digest is self-consistent, but anyone could have written it\n";
  else
    std::cout << "  signed: ed25519, public key " << b.pub << "\n";
  return 0;
}

// ---- offline licence keys -------------------------------------------------
//
// A licence is one canonical JSON line signed with the same Ed25519 code as a
// policy bundle. It is checked on the buyer's machine, so no server is asked
// and no account is needed. This proves who issued the line and that nobody
// edited it. It does not stop anyone from building the source, which the
// FSL licence already allows for internal use: the paid tier sells support and
// team features, never permission to run the binary.
static const char* const kLicenceKind = "agentweir-licence";

struct Licence {
  std::string id, to, created, expires, pub, sig;
};

static std::string licence_json(const Licence& l) {
  std::string out = std::string("{\"v\":1,\"kind\":\"") + kLicenceKind + "\",\"id\":\"" + l.id +
                    "\",\"to\":\"" + l.to + "\",\"created\":\"" + l.created +
                    "\",\"expires\":\"" + l.expires + "\"";
  if (!l.sig.empty())
    out += ",\"alg\":\"ed25519\",\"pub\":\"" + l.pub + "\",\"sig\":\"" + l.sig + "\"";
  out += "}";
  return out;
}

static std::string licence_sig_message(const Licence& l) {
  return std::string("agentweir-licence-v1\n") + l.id + "\n" + l.to + "\n" + l.created + "\n" + l.expires;
}

// The licensee name is signed and re-serialised, so keep it to text that needs
// no JSON escaping. Company names with quotes are not worth an escaping bug in
// the thing that proves a payment.
static bool licence_name_ok(const std::string& s) {
  if (s.empty() || s.size() > 128) return false;
  for (char c : s)
    if (c < 0x20 || c == 0x7f || c == '"' || c == '\\') return false;
  return true;
}

static bool licence_date_ok(const std::string& d) {
  if (d.size() != 10 || d[4] != '-' || d[7] != '-') return false;
  for (size_t i = 0; i < d.size(); ++i) {
    if (i == 4 || i == 7) continue;
    if (d[i] < '0' || d[i] > '9') return false;
  }
  const int year = std::atoi(d.substr(0, 4).c_str());
  const int month = std::atoi(d.substr(5, 2).c_str());
  const int day = std::atoi(d.substr(8, 2).c_str());
  return year >= 2000 && year <= 9999 && month >= 1 && month <= 12 && day >= 1 && day <= 31;
}

static std::string random_hex(size_t bytes) {
  std::string raw(bytes, '\0');
  std::ifstream rnd("/dev/urandom", std::ios::binary);
  if (!rnd || !rnd.read(&raw[0], static_cast<std::streamsize>(bytes))) return "";
  return hex_encode(raw);
}

static std::string licence_shape_diff(const std::string& text, const Licence& l) {
  const std::string canon = licence_json(l);
  for (const char* key : {"id", "to", "created", "expires", "alg", "pub", "sig"}) {
    if (field_str(canon, key) != field_str(text, key))
      return std::string("field \"") + key + "\" was edited outside 'agentweir licence issue'";
  }
  return "the licence is not the canonical line 'agentweir licence issue' writes "
         "(extra whitespace, duplicate fields or an unknown field)";
}

// Checks format, the signature fields' shape and canonical form. The signature
// itself needs the public key, so that belongs to `licence verify`.
static bool licence_parse(const std::string& text, Licence& l, std::string& err) {
  const std::string head = std::string("{\"v\":1,\"kind\":\"") + kLicenceKind + "\"";
  if (text.size() < 60 || text.rfind(head, 0) != 0 || text.back() != '}') {
    err = "not an agentweir licence";
    return false;
  }
  l.id = field_str(text, "id");
  l.to = field_str(text, "to");
  l.created = field_str(text, "created");
  l.expires = field_str(text, "expires");
  l.pub = to_lower(field_str(text, "pub"));
  l.sig = to_lower(field_str(text, "sig"));
  const std::string alg = field_str(text, "alg");
  std::string id_bytes;
  if (l.id.size() != 16 || !hex_decode(l.id, id_bytes) || id_bytes.size() != 8) {
    err = "field \"id\" must be 16 hex characters";
    return false;
  }
  if (!licence_name_ok(l.to)) {
    err = "field \"to\" is missing, too long, or has a quote or backslash";
    return false;
  }
  if (l.created.empty()) {
    err = "field \"created\" is missing";
    return false;
  }
  if (!licence_date_ok(l.expires)) {
    err = "field \"expires\" is not a YYYY-MM-DD date";
    return false;
  }
  if (l.sig.empty() != l.pub.empty() || (!l.sig.empty() && alg != "ed25519")) {
    err = "fields \"alg\", \"pub\" and \"sig\" must be present together, with alg \"ed25519\"";
    return false;
  }
  if (!l.sig.empty()) {
    std::string pk, sig;
    if (l.pub.size() != 64 || l.sig.size() != 128 || !hex_decode(l.pub, pk) ||
        !hex_decode(l.sig, sig) || pk.size() != 32 || sig.size() != 64) {
      err = "field \"pub\" or \"sig\" has the wrong length or is not hex";
      return false;
    }
  }
  if (licence_json(l) != text) {
    err = licence_shape_diff(text, l);
    return false;
  }
  return true;
}

static int cmd_licence_keygen(int argc, char** argv) {
  std::string out_path = "agentweir-licence.key";
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else {
      std::cerr << "usage: agentweir licence keygen [--out FILE]\n";
      return 2;
    }
  }
  return write_new_signing_key(out_path);
}

static int cmd_licence_issue(int argc, char** argv) {
  std::string key_path, to, expires, out_path = "licence.json";
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--key" && i + 1 < argc) key_path = argv[++i];
    else if (a == "--to" && i + 1 < argc) to = argv[++i];
    else if (a == "--expires" && i + 1 < argc) expires = argv[++i];
    else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else {
      std::cerr << "usage: agentweir licence issue --key KEYFILE --to NAME --expires YYYY-MM-DD "
                   "[--out FILE]\n";
      return 2;
    }
  }
  if (key_path.empty() || to.empty() || expires.empty()) {
    std::cerr << "usage: agentweir licence issue --key KEYFILE --to NAME --expires YYYY-MM-DD "
                 "[--out FILE]\n";
    return 2;
  }
  if (!licence_name_ok(to)) {
    std::cerr << "error: --to must be 1-128 characters with no quote or backslash\n";
    return 2;
  }
  if (!licence_date_ok(expires)) {
    std::cerr << "error: --expires must be a date in the form YYYY-MM-DD\n";
    return 2;
  }
  const std::string today = iso_now().substr(0, 10);
  if (expires < today) {
    std::cerr << "error: --expires " << expires << " is before today (" << today
              << "); a licence that is already expired helps nobody\n";
    return 2;
  }
  std::string seed, kerr;
  if (!read_hex_file(key_path, 32, seed, kerr)) {
    std::cerr << "error: " << kerr << "\n";
    return 2;
  }
  Licence l;
  l.id = random_hex(8);
  if (l.id.empty()) {
    std::cerr << "error: cannot read /dev/urandom for a licence id\n";
    return 2;
  }
  l.to = to;
  l.created = iso_now();
  l.expires = expires;
  unsigned char sk[64], sig[64];
  ed25519::keypair_from_seed(sk, reinterpret_cast<const unsigned char*>(seed.data()));
  const std::string msg = licence_sig_message(l);
  if (ed25519::sign_detached(sig, reinterpret_cast<const unsigned char*>(msg.data()), msg.size(), sk) != 0) {
    std::cerr << "error: signing failed\n";
    return 2;
  }
  l.pub = hex_encode(std::string(reinterpret_cast<const char*>(sk) + 32, 32));
  l.sig = hex_encode(std::string(reinterpret_cast<const char*>(sig), 64));
  std::ofstream f(out_path, std::ios::binary | std::ios::trunc);
  if (!f) {
    std::cerr << "error: cannot write " << out_path << "\n";
    return 2;
  }
  f << licence_json(l) << "\n";
  f.close();
  std::cout << "wrote " << out_path << "\n";
  std::cout << "  id: " << l.id << "\n";
  std::cout << "  to: " << l.to << "\n";
  std::cout << "  expires: " << l.expires << " (inclusive)\n";
  std::cout << "  signed: ed25519\n";
  std::cout << "  public key: " << l.pub << "\n";
  std::cout << "  verify with: agentweir licence verify " << out_path << " --pub FILE\n";
  return 0;
}

// Exit 0 valid, 1 proven bad (edited, wrong key, bad signature, expired),
// 2 bad invocation, 3 cannot be proven (unsigned, or signed with no --pub).
static int cmd_licence_verify(int argc, char** argv) {
  std::string path, pub_path, at_date;
  for (int i = 3; i < argc; ++i) {
    const std::string a = argv[i];
    if (a == "--pub" && i + 1 < argc) pub_path = argv[++i];
    else if (a == "--at" && i + 1 < argc) at_date = argv[++i];
    else if (path.empty() && a.rfind("--", 0) != 0) path = a;
    else {
      std::cerr << "usage: agentweir licence verify FILE [--pub KEYFILE] [--at YYYY-MM-DD]\n";
      return 2;
    }
  }
  if (path.empty()) {
    std::cerr << "usage: agentweir licence verify FILE [--pub KEYFILE] [--at YYYY-MM-DD]\n";
    return 2;
  }
  const std::string today = at_date.empty() ? iso_now().substr(0, 10) : at_date;
  if (!licence_date_ok(today)) {
    std::cerr << "error: --at must be a date in the form YYYY-MM-DD\n";
    return 2;
  }
  const std::string raw = read_file_bytes(path);
  if (raw.empty()) {
    std::cout << "FAILED: cannot read licence: " << path << "\n";
    return 1;
  }
  Licence l;
  std::string err;
  if (!licence_parse(rstrip(raw), l, err)) {
    std::cout << "FAILED: " << err << "\n";
    return 1;
  }
  if (l.sig.empty()) {
    if (!pub_path.empty()) {
      std::cout << "FAILED: the licence is not signed but --pub was given\n";
      return 1;
    }
    std::cout << "UNPROVEN: the licence has no signature (anyone could have written it)\n";
    std::cout << "  id: " << l.id << "\n  to: " << l.to << "\n  expires: " << l.expires << "\n";
    return 3;
  }
  if (pub_path.empty()) {
    std::cout << "FAILED: the licence is signed; pass --pub FILE (the issuer's public key)\n";
    return 1;
  }
  std::string trusted, kerr;
  if (!read_hex_file(pub_path, 32, trusted, kerr)) {
    std::cout << "FAILED: " << kerr << "\n";
    return 1;
  }
  if (hex_encode(trusted) != l.pub) {
    std::cout << "FAILED: issued with a different key than --pub (field \"pub\" does not match)\n";
    return 1;
  }
  std::string sig, pk;
  hex_decode(l.sig, sig);
  hex_decode(l.pub, pk);
  const std::string msg = licence_sig_message(l);
  if (sig.size() != 64 || pk.size() != 32 ||
      !ed25519::verify_detached(reinterpret_cast<const unsigned char*>(sig.data()),
                                reinterpret_cast<const unsigned char*>(msg.data()), msg.size(),
                                reinterpret_cast<const unsigned char*>(pk.data()))) {
    std::cout << "FAILED: signature does not match (the licence was edited after issue; "
                 "fields \"sig\", \"id\", \"to\", \"created\" or \"expires\")\n";
    return 1;
  }
  if (l.expires < today) {
    std::cout << "EXPIRED: the licence for " << l.to << " ended on " << l.expires
              << " (checked as of " << today << ")\n";
    return 1;
  }
  std::cout << "OK: licence verified\n";
  std::cout << "  id: " << l.id << "\n";
  std::cout << "  to: " << l.to << "\n";
  std::cout << "  created: " << l.created << "\n";
  std::cout << "  expires: " << l.expires << " (checked as of " << today << ")\n";
  std::cout << "  signed: ed25519, public key " << l.pub << "\n";
  return 0;
}

static int cmd_licence(int argc, char** argv) {
  if (argc < 3) {
    std::cerr << "usage: agentweir licence keygen|issue|verify ...\n";
    return 2;
  }
  const std::string sub = argv[2];
  if (sub == "keygen") return cmd_licence_keygen(argc, argv);
  if (sub == "issue") return cmd_licence_issue(argc, argv);
  if (sub == "verify") return cmd_licence_verify(argc, argv);
  std::cerr << "error: unknown licence subcommand: " << sub << "\n";
  return 2;
}

// The gate's policy input. A plain policy file is used as written; a bundle is
// used only when its signature verifies with the signer's public key, which is
// the same check `policy verify` makes. Unsigned is UNPROVEN, not approved, and
// an edited bundle is refused - both exit 3, because the gate then has no
// trusted policy to compare the log against. --require-signed extends that to a
// plain file, so a CI job can demand provenance rather than trust a path.
// Returns 0 usable, 2 bad invocation or unreadable input, 3 unproven.
static int gate_load_policy(const std::string& path, const std::string& pub_path,
                            bool require_signed, Policy& pol, std::string& provenance,
                            std::string& msg) {
  const std::string raw = read_file_bytes(path);
  if (raw.empty()) {
    msg = "cannot read " + path;
    return 2;
  }
  const std::string text = rstrip(raw);
  const bool is_bundle = text.rfind("{\"v\":1,\"kind\":\"", 0) == 0;
  if (!is_bundle) {
    if (require_signed || !pub_path.empty()) {
      msg = "--require-signed/--pub were given, but " + path +
            " is a plain policy file with nothing to prove who approved it; sign it with "
            "'agentweir policy sign " + path + " --key KEYFILE' and gate the bundle";
      return 3;
    }
    try {
      pol = Policy::parse(text, path);
    } catch (const std::exception& e) {
      msg = e.what();
      return 2;
    }
    return 0;
  }
  PolicyBundle b;
  std::string err;
  if (!policy_bundle_parse(text, b, pol, err)) {
    msg = "the policy bundle cannot be read as approved: " + err;
    return 3;
  }
  if (b.sig.empty()) {
    msg = "the policy bundle \"" + b.name +
          "\" is unsigned: its digest matches the policy, but anyone could have written it";
    return 3;
  }
  if (pub_path.empty()) {
    msg = "the policy bundle \"" + b.name +
          "\" is signed; pass --pub FILE (the signer's public key) so the signature is checked";
    return 2;
  }
  std::string trusted, kerr;
  if (!read_hex_file(pub_path, 32, trusted, kerr)) {
    msg = kerr;
    return 2;
  }
  if (hex_encode(trusted) != b.pub) {
    msg = "the bundle was signed by a key other than --pub (field \"pub\" does not match)";
    return 3;
  }
  std::string sig, pk;
  hex_decode(b.sig, sig);
  hex_decode(b.pub, pk);
  const std::string m = policy_sig_message(b.name, b.created, b.sha);
  if (sig.size() != 64 || pk.size() != 32 ||
      !ed25519::verify_detached(reinterpret_cast<const unsigned char*>(sig.data()),
                                reinterpret_cast<const unsigned char*>(m.data()), m.size(),
                                reinterpret_cast<const unsigned char*>(pk.data()))) {
    msg = "the signature does not verify: the bundle was edited after signing "
          "(fields \"sig\", \"name\", \"created\" or \"sha256\")";
    return 3;
  }
  provenance = "policy bundle: " + b.name + " (sha256 " + b.sha +
               ", signed ed25519 by " + b.pub.substr(0, 16) + "...)";
  return 0;
}

struct PolicySide {
  std::string label, sha, pub;
  bool bundle = false, signed_bundle = false;
  Policy pol;
};

static bool load_policy_side(const std::string& path, PolicySide& side, std::string& err) {
  const std::string raw = read_file_bytes(path);
  if (raw.empty()) {
    err = "cannot read " + path;
    return false;
  }
  const std::string text = rstrip(raw);
  side.label = path;
  if (text.rfind("{\"v\":1,\"kind\":\"", 0) == 0) {
    PolicyBundle b;
    if (!policy_bundle_parse(text, b, side.pol, err)) return false;
    side.bundle = true;
    side.signed_bundle = !b.sig.empty();
    side.sha = b.sha;
    side.pub = b.pub;
    return true;
  }
  try {
    side.pol = Policy::parse(text, path);
  } catch (const std::exception& e) {
    err = e.what();
    return false;
  }
  side.sha = Sha256::of(text);
  return true;
}

static std::string policy_describe(const PolicySide& s) {
  std::string kind = s.bundle ? "bundle" : "policy file";
  if (s.bundle) kind += s.signed_bundle ? ", signed ed25519" : ", unsigned";
  return kind + "; sha256 " + s.sha;
}

static int cmd_policy_diff(int argc, char** argv) {
  if (argc != 5) {
    std::cerr << "usage: agentweir policy diff OLD NEW\n";
    return 2;
  }
  PolicySide a, b;
  std::string err;
  if (!load_policy_side(argv[3], a, err)) {
    std::cerr << "error: " << argv[3] << ": " << err << "\n";
    return 2;
  }
  if (!load_policy_side(argv[4], b, err)) {
    std::cerr << "error: " << argv[4] << ": " << err << "\n";
    return 2;
  }
  std::cout << "policy diff: " << a.label << " -> " << b.label << "\n";
  std::cout << "  old: " << policy_describe(a) << "\n";
  std::cout << "  new: " << policy_describe(b) << "\n";
  int changes = 0;
  auto line = [&](const char* sign, const char* key, const std::string& value) {
    std::cout << "  " << sign << " " << key << " " << value << "\n";
    ++changes;
  };
  if (a.pol.enforce != b.pol.enforce) {
    std::cout << "  mode: " << (a.pol.enforce ? "enforce" : "monitor") << " -> "
              << (b.pol.enforce ? "enforce" : "monitor") << "\n";
    ++changes;
  }
  const std::set<std::string> allow_a(a.pol.allow.begin(), a.pol.allow.end());
  const std::set<std::string> allow_b(b.pol.allow.begin(), b.pol.allow.end());
  for (const auto& h : allow_a)
    if (!allow_b.count(h)) line("-", "allow", h);
  for (const auto& h : allow_b)
    if (!allow_a.count(h)) line("+", "allow", h);
  for (int p : a.pol.ports)
    if (!b.pol.ports.count(p)) line("-", "allow_ports", std::to_string(p));
  for (int p : b.pol.ports)
    if (!a.pol.ports.count(p)) line("+", "allow_ports", std::to_string(p));
  for (const auto& h : a.pol.allow_private)
    if (!b.pol.allow_private.count(h)) line("-", "allow_private", h);
  for (const auto& h : b.pol.allow_private)
    if (!a.pol.allow_private.count(h)) line("+", "allow_private", h);
  for (const auto& m : a.pol.deny_methods)
    if (!b.pol.deny_methods.count(m)) line("-", "deny_method", m);
  for (const auto& m : b.pol.deny_methods)
    if (!a.pol.deny_methods.count(m)) line("+", "deny_method", m);
  for (const auto& t : a.pol.deny_tools)
    if (!b.pol.deny_tools.count(t)) line("-", "deny_tool", t);
  for (const auto& t : b.pol.deny_tools)
    if (!a.pol.deny_tools.count(t)) line("+", "deny_tool", t);
  for (const auto& t : a.pol.approval_tools)
    if (!b.pol.approval_tools.count(t)) line("-", "approval_tool", t);
  for (const auto& t : b.pol.approval_tools)
    if (!a.pol.approval_tools.count(t)) line("+", "approval_tool", t);
  if (changes == 0) {
    std::cout << "no semantic differences";
    if (a.sha != b.sha) std::cout << " (the files differ in bytes: comments, order or whitespace)";
    std::cout << "\n";
    return 0;
  }
  std::cout << changes << " change(s)\n";
  std::cout << "  a signature proves who wrote a bundle; run 'agentweir policy verify BUNDLE --pub FILE' "
               "before approving it\n";
  return 1;
}

static int cmd_evidence(int argc, char** argv) {
  std::string log_path, out_path, bundle_path, from_date, to_date;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (a == "--bundle" && i + 1 < argc) bundle_path = argv[++i];
    else if (a == "--from" && i + 1 < argc) from_date = argv[++i];
    else if (a == "--to" && i + 1 < argc) to_date = argv[++i];
    else if (log_path.empty() && a.rfind("--", 0) != 0) log_path = a;
    else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
  }
  if (log_path.empty() || (out_path.empty() && bundle_path.empty())) {
    std::cerr << "usage: agentweir evidence LOG --out report.html [--bundle FILE.zip]\n"
                 "       agentweir evidence LOG --bundle FILE.zip\n";
    return 2;
  }
  std::vector<std::string> lines;
  if (!load_verified(log_path, lines)) {
    if (!out_path.empty()) {
      std::ofstream f(out_path);
      if (f) {
        f << "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Agent Activity Evidence Report</title>\n"
           "<style>body{font-family:system-ui,sans-serif;margin:2rem;} .fail{background:#fce8e6;color:#c5221f;padding:.3rem .6rem;border-radius:.3rem;}</style></head><body>\n"
           "<h1>Agent Activity Evidence Report</h1>\n"
           "<div class=\"fail\">Chain verification: FAILED</div>\n"
           "<p>The log did not pass verification. Do not treat it as evidence.</p>\n"
           "</body></html>\n";
      }
    }
    std::cerr << "error: log failed verification\n";
    return 1;
  }

  std::set<std::string> agents;
  std::map<std::string, int> host_connects, host_blocked;
  std::vector<std::tuple<std::string,std::string,std::string,std::string>> blocked; // ts,host,port,reason
  std::vector<std::string> approvals, files;
  std::map<std::string, int> conf_counts, decision_counts;
  // Date-range retention/export: when --from/--to are given, the report and its
  // counts cover only records whose timestamp falls in that range. The bundle
  // still carries the full verified log; only the human-facing report is scoped.
  std::vector<std::string> report_lines;
  for (const auto& l : lines) {
    const std::string ts = field_str(l, "ts");
    std::string day = ts.size() >= 10 ? ts.substr(0, 10) : ts;
    if (!from_date.empty()) {
      std::string from_day = from_date.size() >= 10 ? from_date.substr(0, 10) : from_date;
      if (from_date.size() <= 10 ? day < from_day : ts < from_date) continue;
    }
    if (!to_date.empty()) {
      std::string to_day = to_date.size() >= 10 ? to_date.substr(0, 10) : to_date;
      if (to_date.size() <= 10 ? day > to_day : ts > to_date) continue;
    }
    report_lines.push_back(l);
  }
  std::string first_ts, last_ts;
  for (const auto& l : report_lines) {
    const std::string ts = field_str(l, "ts");
    if (!ts.empty()) {
      if (first_ts.empty() || ts < first_ts) first_ts = ts;
      if (last_ts.empty() || ts > last_ts) last_ts = ts;
    }
    const std::string agent = field_str(l, "agent");
    if (!agent.empty()) agents.insert(agent);
    const std::string conf = field_str(l, "confidence");
    if (!conf.empty()) conf_counts[conf]++;
    const std::string dec = field_str(l, "decision");
    if (!dec.empty()) decision_counts[dec]++;
    const std::string type = field_str(l, "type");
    if (type == "net.connect") {
      const std::string host = field_str(l, "host");
      const int port = (int)field_num(l, "port");
      host_connects[host]++;
      if (dec == "deny") {
        host_blocked[host]++;
        blocked.emplace_back(ts, host, std::to_string(port), field_str(l, "reason"));
      }
    }
    if (type.find("approval") != std::string::npos) approvals.push_back(l);
    if (type == "file.write" || type == "file.delete") files.push_back(l);
  }

  if (!out_path.empty()) {
  std::ofstream f(out_path);
  if (!f) { std::cerr << "error: cannot write " << out_path << "\n"; return 2; }
  f << "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n";
  f << "<title>Agent Activity Evidence Report</title>\n";
  f << "<style>\n"
     "body{font-family:system-ui,-apple-system,sans-serif;margin:2rem;max-width:900px;color:#111;}\n"
     "h1{font-size:1.6rem;} h2{margin-top:1.8rem;border-bottom:1px solid #ccc;padding-bottom:.3rem;}\n"
     "table{border-collapse:collapse;width:100%;margin:.5rem 0;} th,td{border:1px solid #ddd;padding:.4rem .6rem;text-align:left;font-size:.9rem;}\n"
     "th{background:#f5f5f5;} .badge{display:inline-block;padding:.15rem .5rem;border-radius:.3rem;font-size:.8rem;}\n"
     ".ok{background:#e6f4ea;color:#137333;} .fail{background:#fce8e6;color:#c5221f;}\n"
     ".muted{color:#555;font-size:.85rem;}\n"
     "@media print{body{margin:1cm;} .no-print{display:none;} a{color:#000;text-decoration:none;}}\n"
     "</style>\n</head><body>\n";
  f << "<h1>Agent Activity Evidence Report</h1>\n";
  f << "<p class=\"muted\">Generated by agentweir. Evidence is only as good as the log and the process that produced it.</p>\n";
  f << "<div class=\"badge ok\">Chain verification: VALID</div>\n";
  f << "<p><strong>Log:</strong> " << html_escape(log_path) << "<br>";
  f << "<strong>Records:</strong> " << report_lines.size();
  if (!from_date.empty() || !to_date.empty())
    f << " (of " << lines.size() << " in log, filtered by date range)";
  f << "<br>";
  if (!from_date.empty() || !to_date.empty())
    f << "<strong>Period filter:</strong> " << html_escape(from_date.empty() ? "(start)" : from_date)
       << " to " << html_escape(to_date.empty() ? "(end)" : to_date) << "<br>";
  f << "<strong>Period:</strong> " << html_escape(first_ts) << " to " << html_escape(last_ts) << "</p>\n";

  f << "<h2>Agents</h2>\n";
  if (agents.empty()) f << "<p class=\"muted\">(none recorded)</p>\n";
  else { f << "<ul>"; for (const auto& a : agents) f << "<li>" << html_escape(a) << "</li>"; f << "</ul>\n"; }

  f << "<h2>Hosts contacted</h2>\n<table><tr><th>Host</th><th>Connects</th><th>Blocked</th></tr>\n";
  for (const auto& kv : host_connects) {
    f << "<tr><td>" << html_escape(kv.first) << "</td><td>" << kv.second << "</td><td>"
       << host_blocked[kv.first] << "</td></tr>\n";
  }
  f << "</table>\n";

  f << "<h2>Blocked attempts</h2>\n";
  if (blocked.empty()) f << "<p class=\"muted\">None.</p>\n";
  else {
    f << "<table><tr><th>Time</th><th>Host</th><th>Port</th><th>Reason</th></tr>\n";
    for (const auto& b : blocked) {
      f << "<tr><td>" << html_escape(std::get<0>(b)) << "</td><td>" << html_escape(std::get<1>(b))
         << "</td><td>" << html_escape(std::get<2>(b)) << "</td><td>" << html_escape(std::get<3>(b)) << "</td></tr>\n";
    }
    f << "</table>\n";
  }

  f << "<h2>Human approvals</h2>\n";
  if (approvals.empty()) f << "<p class=\"muted\">None recorded.</p>\n";
  else {
    f << "<ul>";
    for (const auto& a : approvals) f << "<li><code>" << html_escape(a) << "</code></li>";
    f << "</ul>\n";
  }

  f << "<h2>Files changed</h2>\n";
  if (files.empty()) f << "<p class=\"muted\">None recorded.</p>\n";
  else {
    f << "<ul>";
    for (const auto& fl : files) f << "<li><code>" << html_escape(fl) << "</code></li>";
    f << "</ul>\n";
  }

  f << "<h2>Confidence breakdown</h2>\n<table><tr><th>Confidence</th><th>Count</th></tr>\n";
  for (const auto& kv : conf_counts) f << "<tr><td>" << html_escape(kv.first) << "</td><td>" << kv.second << "</td></tr>\n";
  f << "</table>\n";
  f << "<p class=\"muted\">enforced = proxy/kernel enforced; observed = recorded but not enforced; best_effort = agent-reported.</p>\n";

  f << "<h2>Decisions</h2>\n<table><tr><th>Decision</th><th>Count</th></tr>\n";
  for (const auto& kv : decision_counts) f << "<tr><td>" << html_escape(kv.first) << "</td><td>" << kv.second << "</td></tr>\n";
  f << "</table>\n";

  f << "<h2>Limitations (auto-generated)</h2>\n<ul>\n";
  f << "<li>This report reflects only what was recorded in the log. Events an agent chose not to report, or activity outside the watched directory, are absent.</li>\n";
  f << "<li>HTTPS content is not inspected: host and port only.</li>\n";
  f << "<li>By default <code>run</code> relies on proxy environment variables; programs that ignore them bypass it unless <code>--confine</code> was used on Linux (network namespace) or macOS (seatbelt, experimental and untested).</li>\n";
  f << "<li><code>deny_tool</code> is name filtering; a capability exposed under another name is not covered.</li>\n";
  f << "<li>Redaction is pattern matching, not a guarantee.</li>\n";
  f << "<li>The log detects edits/deletions/reordering of rotated files, but someone with full write access can rebuild the chain or truncate unless a signed checkpoint is held elsewhere.</li>\n";
  f << "<li>Not independently security reviewed. No compliance certification is claimed.</li>\n";
  f << "</ul>\n";
  f << "<p class=\"muted no-print\">Print this page (Ctrl/Cmd+P) and choose \"Save as PDF\".</p>\n";
  f << "</body></html>\n";
  f.close();
  std::cout << "wrote " << out_path << "\n";
  }

  if (!bundle_path.empty()) {
    std::string berr;
    if (!write_evidence_bundle(log_path, out_path, bundle_path, berr)) {
      std::cerr << "error: " << berr << "\n";
      return 2;
    }
    std::cout << "wrote " << bundle_path << "\n";
  }
  return 0;
}

// Retention: keep only the records at or after a cutoff. Pruning the oldest
// records leaves a shorter chain whose first record anchors it (its own hash is
// checked, its `prev` names a record that is gone), so the retained log still
// verifies. Cutting the oldest records is undetectable without a checkpoint
// held outside the directory, so the command says so.
static int cmd_retain(int argc, char** argv) {
  std::string log_path, out_path, before;
  bool dry = false;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--before" && i + 1 < argc) before = argv[++i];
    else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (a == "--dry-run") dry = true;
    else if (log_path.empty() && a.rfind("--", 0) != 0) log_path = a;
    else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
  }
  if (log_path.empty() || before.empty()) {
    std::cerr << "usage: agentweir retain LOGFILE --before DATE [--out FILE] [--dry-run]\n";
    return 2;
  }
  if (!dry && out_path.empty()) {
    std::cerr << "error: --out FILE is required unless --dry-run is given\n";
    return 2;
  }
  if (!out_path.empty())
    for (const auto& seg : AuditLog::segments(log_path))
      if (seg == out_path) {
        std::cerr << "error: --out must be a new file, not the log or one of its rotated "
                     "segments (the source log is left untouched)\n";
        return 2;
      }

  std::vector<std::string> lines;
  if (!load_verified(log_path, lines)) return 1;

  // The window keeps a suffix of the chain, so the retained file is still one
  // unbroken run of records. Day bounds (10 chars or fewer) compare as days;
  // longer bounds compare as full timestamps. Both are inclusive.
  size_t first_keep = lines.size();
  for (size_t i = 0; i < lines.size(); ++i) {
    const std::string ts = field_str(lines[i], "ts");
    bool in_window = ts.empty();
    if (!in_window) {
      std::string bound = before.size() >= 10 ? before.substr(0, 10) : before;
      in_window = before.size() <= 10 ? (ts.size() >= 10 ? ts.substr(0, 10) : ts) >= bound
                                      : ts >= before;
    }
    if (in_window) { first_keep = i; break; }
  }

  const uint64_t first_seq = field_num(lines.empty() ? "" : lines.front(), "seq");
  const uint64_t last_seq = field_num(lines.empty() ? "" : lines.back(), "seq");
  const size_t kept = lines.size() - first_keep;
  const size_t pruned = first_keep;

  std::cout << "retention plan for " << log_path << "\n";
  std::cout << "  log:      " << lines.size() << " records (seq " << first_seq << ".." << last_seq
            << ") across " << AuditLog::segments(log_path).size() << " file(s)\n";
  std::cout << "  cutoff:   keep records at or after " << before << "\n";

  if (kept == 0) {
    std::cerr << "error: the cutoff " << before << " leaves no records; refusing to write an "
                 "empty log\n";
    return 1;
  }

  const uint64_t keep_from = field_num(lines[first_keep], "seq");
  const uint64_t prune_to = pruned > 0 ? field_num(lines[first_keep - 1], "seq") : first_seq;
  std::cout << "  keep:     " << kept << (kept == 1 ? " record" : " records") << " (seq "
            << keep_from << ".." << last_seq << ")\n";
  if (pruned == 0) {
    std::cout << "  prune:    none (every record is inside the window)\n";
  } else {
    std::cout << "  prune:    " << pruned << (pruned == 1 ? " record" : " records") << " (seq "
              << first_seq << ".." << prune_to << ")\n";
    std::cout << "  anchor:   the retained log starts at seq " << keep_from
              << "; its prev names the pruned record, so the chain verifies from there\n";
    std::cout << "  note:     pruning the oldest records is not detectable without a checkpoint "
                 "held outside this directory\n";
  }

  if (dry) {
    std::cout << "dry run: nothing written (add --out FILE to write the retained log)\n";
    return 0;
  }

  std::ofstream f(out_path, std::ios::binary);
  if (!f) { std::cerr << "error: cannot write " << out_path << "\n"; return 2; }
  for (size_t i = first_keep; i < lines.size(); ++i) f << lines[i] << "\n";
  f.close();

  // Prove the result with the same verifier `agentweir verify` uses.
  std::string err, last;
  uint64_t count = 0, seq = 0;
  if (!AuditLog::verify(out_path, err, count, last, seq)) {
    std::remove(out_path.c_str());
    std::cerr << "error: the retained log did not verify (" << err << "); removed " << out_path << "\n";
    return 1;
  }
  std::cout << "wrote " << out_path << " (" << count << " records, seq " << keep_from << ".." << seq
            << ", chain valid)\n";
  std::cout << "note: the source log is unchanged\n";
  return 0;
}

static int cmd_push(int argc, char** argv) {
  std::string log_path, api, token, name, agent, org;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--log" && i + 1 < argc) log_path = argv[++i];
    else if (a == "--api" && i + 1 < argc) api = argv[++i];
    else if (a == "--token" && i + 1 < argc) token = argv[++i];
    else if (a == "--name" && i + 1 < argc) name = argv[++i];
    else if (a == "--agent" && i + 1 < argc) agent = argv[++i];
    else if (a == "--org" && i + 1 < argc) org = argv[++i];
    else if (log_path.empty() && a.rfind("--", 0) != 0) log_path = a;
    else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
  }
  if (log_path.empty()) { std::cerr << "error: --log FILE required\n"; return 2; }
  if (api.empty()) api = env_or("AGENTWEIR_API", "http://localhost:8000");
  if (token.empty()) token = env_or("AGENTWEIR_TOKEN", "");
  if (token.empty()) { std::cerr << "error: no token (set AGENTWEIR_TOKEN or --token)\n"; return 2; }
  if (name.empty()) name = log_path;

  std::vector<std::string> args;
  args.push_back("-sS");
  args.push_back("-X"); args.push_back("POST");
  args.push_back("-H"); args.push_back("Authorization: Bearer " + token);
  args.push_back("-F"); args.push_back("file=@" + log_path);
  args.push_back("-F"); args.push_back("name=" + name);
  if (!agent.empty()) { args.push_back("-F"); args.push_back("agent=" + agent); }
  if (!org.empty()) { args.push_back("-F"); args.push_back("org_id=" + org); }
  args.push_back(api + "/api/v1/sessions/upload");
  int rc = run_curl(args);
  return rc == 0 ? 0 : 2;
}

static int cmd_pull(int argc, char** argv) {
  std::string session_id, api, token, out_path;
  for (int i = 2; i < argc; ++i) {
    std::string a = argv[i];
    if (a == "--session" && i + 1 < argc) session_id = argv[++i];
    else if (a == "--api" && i + 1 < argc) api = argv[++i];
    else if (a == "--token" && i + 1 < argc) token = argv[++i];
    else if (a == "--out" && i + 1 < argc) out_path = argv[++i];
    else if (session_id.empty() && a.rfind("--", 0) != 0) session_id = a;
    else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
  }
  if (session_id.empty()) { std::cerr << "error: session id required (--session ID)\n"; return 2; }
  if (api.empty()) api = env_or("AGENTWEIR_API", "http://localhost:8000");
  if (token.empty()) token = env_or("AGENTWEIR_TOKEN", "");
  if (token.empty()) { std::cerr << "error: no token (set AGENTWEIR_TOKEN or --token)\n"; return 2; }

  std::vector<std::string> args;
  args.push_back("-sS");
  args.push_back("-H"); args.push_back("Authorization: Bearer " + token);
  if (!out_path.empty()) { args.push_back("-o"); args.push_back(out_path); }
  args.push_back(api + "/api/v1/sessions/" + session_id + "/events?limit=100000");
  int rc = run_curl(args);
  return rc == 0 ? 0 : 2;
}

int main(int argc, char** argv) {
  if (argc < 2) return usage();
  const std::string cmd = argv[1];
  Opts o;
  std::string err;
  try {
    if (cmd == "version" || cmd == "--version") {
      std::cout << "agentweir " << kVersion << "\n";
      return 0;
    }
    if (cmd == "selftest") return cmd_selftest();
    if (cmd == "init") {
      std::string tmpl, preset, path = "policy.conf";
      for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--template" && i + 1 < argc) { tmpl = argv[++i]; }
        else if (a == "--preset" && i + 1 < argc) { preset = argv[++i]; }
        else if (a.rfind("--", 0) != 0) { path = a; }
        else { std::cerr << "error: unknown option " << a << "\n"; return 2; }
      }
      if (!tmpl.empty()) return cmd_init_template(tmpl, path);
      if (!preset.empty()) return cmd_init_preset(preset, path);
      return cmd_init(path);
    }
    if (cmd == "demo") return cmd_demo();
    if (cmd == "audit") return argc == 3 ? cmd_audit(argv[2]) : usage();
    if (cmd == "__sandbox-init") {
      if (argc < 4) return usage();
      const int fd = std::atoi(argv[2]);
      if (fd < 3) return 2;
      std::vector<std::string> args;
      for (int i = 3; i < argc; ++i) args.push_back(argv[i]);
      return cmd_sandbox_init(fd, args);
    }
    if (cmd == "verify" || cmd == "checkpoint") {
      if (argc < 3) return usage();
      std::string key;
      if (!parse_key_arg(argc, argv, 3, key, err)) {
        std::cerr << "error: " << err << "\n";
        return 2;
      }
      return cmd == "verify" ? cmd_verify(argv[2], key) : cmd_checkpoint(argv[2], key);
    }
    if (cmd == "redact") {
      const bool check = argc > 2 && std::string(argv[2]) == "--check";
      return cmd_redact(check);
    }
    if (cmd == "report") return argc == 3 ? cmd_report(argv[2]) : usage();
    if (cmd == "questionnaire") return argc == 3 ? cmd_questionnaire(argv[2]) : usage();
    if (cmd == "hall") {
      bool follow = false;
      int interval = 1000;
      std::string path;
      for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--follow" || a == "--daemon" || a == "-f") { follow = true; continue; }
        if (a == "--interval" && i + 1 < argc) { interval = std::atoi(argv[++i]); if (interval < 50) interval = 50; continue; }
        if (path.empty() && a.rfind("--", 0) != 0) { path = a; continue; }
        std::cerr << "error: unknown option " << a << "\n";
        return 2;
      }
      if (path.empty()) return usage();
      return follow ? cmd_hall_follow(path, interval) : cmd_hall(path);
    }
    if (cmd == "push") return cmd_push(argc, argv);
    if (cmd == "pull") return cmd_pull(argc, argv);
    if (cmd == "gate") return cmd_gate(argc, argv);
    if (cmd == "timeline") return cmd_timeline(argc, argv);
    if (cmd == "confine-profile") return cmd_confine_profile(argc, argv);
    if (cmd == "evidence" || cmd == "export") return cmd_evidence(argc, argv);
    if (cmd == "retain") return cmd_retain(argc, argv);
    if (cmd == "fleet") return cmd_fleet(argc, argv);
    if (cmd == "policy") return cmd_policy(argc, argv);
    if (cmd == "licence" || cmd == "license") return cmd_licence(argc, argv);
    if (cmd == "wrap") return cmd_wrap(argc, argv);
    if (cmd == "suggest") return argc == 3 ? cmd_suggest(argv[2]) : usage();
    if (!parse_opts(argc, argv, 2, cmd == "run", o, err)) {
      std::cerr << "error: " << err << "\n";
      return 2;
    }
    if (o.confine && cmd != "run") {
      std::cerr << "error: --confine is only for 'run'\n";
      return 2;
    }
    if (cmd == "check") return cmd_check(o);
    if (cmd == "emit") return cmd_emit(o);
    if (cmd == "mcp-proxy") return cmd_mcp_proxy(o);
    if (cmd == "proxy") return cmd_serve(o, false);
    if (cmd == "run") return cmd_serve(o, true);
  } catch (const std::exception& e) {
    std::cerr << "error: " << e.what() << "\n";
    return 2;
  }
  return usage();
}
