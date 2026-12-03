// MCP (Model Context Protocol) stdio proxy.
//
//   agentweir mcp-proxy --policy FILE [--log FILE] -- SERVER_CMD [ARGS...]
//
// It sits between an MCP client and an MCP server: the client writes to this
// process's stdin/stdout as usual, and every message is relayed to the server
// unchanged. Because the client and the server talk JSON-RPC over this process,
// tool calls become visible without instrumenting either side.
//
// What it records: every tools/call (tool name, canonical argument hash, a
// redacted argument preview) and every resources/read (URI). What it does not
// record: model text, prompts, tool results and anything else, so the log stays
// an index of actions rather than a copy of the conversation.
//
// What it enforces: deny_tool rules on the *name* of the tool. A server that
// exposes the same capability under another name is not covered, and the proxy
// only sees calls made through it. "enforced" in the log means this proxy
// dropped that call; nothing more. See docs/capture.md.
#pragma once
#include <sys/wait.h>
#include <unistd.h>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "audit.hpp"
#include "json.hpp"
#include "policy.hpp"
#include "redact.hpp"
#include "sha256.hpp"
#include "util.hpp"

namespace aw {

struct McpConfig {
  const Policy* policy = nullptr;  // null = no tool policy: observe only
  bool enforce = false;
  std::function<void(const Event&)> record;
  std::string session, agent;
  size_t max_line = 8u << 20;
};

namespace mcp_detail {

inline std::string jstr(const std::string& s, size_t max = 400) {
  return "\"" + json_escape(redact_secrets(s), max) + "\"";
}

inline bool write_all(int fd, const std::string& s) {
  size_t off = 0;
  while (off < s.size()) {
    const ssize_t w = ::write(fd, s.data() + off, s.size() - off);
    if (w < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    off += static_cast<size_t>(w);
  }
  return true;
}

// Newline-delimited framer with a hard per-message cap. MCP's stdio transport
// uses one JSON-RPC message per line, so a line is one message.
class LineSplitter {
 public:
  std::vector<std::string> feed(const char* p, size_t n, size_t max, size_t& oversize) {
    buf_.append(p, n);
    std::vector<std::string> out;
    size_t start = 0;
    for (;;) {
      const size_t nl = buf_.find('\n', start);
      if (nl == std::string::npos) break;
      if (dropping_) {
        dropping_ = false;
      } else {
        std::string line = buf_.substr(start, nl - start);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() > max) ++oversize;
        else if (!line.empty()) out.push_back(std::move(line));
      }
      start = nl + 1;
    }
    buf_.erase(0, start);
    if (buf_.size() > max) {
      buf_.clear();
      dropping_ = true;
      ++oversize;
    }
    return out;
  }

  bool leftover(std::string& out) {
    if (dropping_ || buf_.empty()) return false;
    out.swap(buf_);
    return true;
  }

 private:
  std::string buf_;
  bool dropping_ = false;
};

inline Event make_event(const McpConfig& cfg, const char* type, const char* decision,
                        const char* confidence, const std::string& reason, const std::string& rule,
                        const std::string& data) {
  Event e;
  e.type = type;
  e.layer = "mcp";
  e.confidence = confidence;
  e.decision = decision;
  e.rule = rule;
  e.reason = reason;
  e.session = cfg.session;
  e.agent = cfg.agent;
  e.data = data;
  return e;
}

// Decides one tools/call. Returns false when the call must not be forwarded.
inline bool handle_tool_call(const McpConfig& cfg, const Json& msg, const Json& params,
                             std::mutex& out_mu) {
  const std::string* name = nullptr;
  if (params.type == Json::Obj) name = params.str_field("name");
  const char* conf = (cfg.policy && cfg.enforce) ? "enforced" : "observed";
  if (!name || name->empty()) {
    cfg.record(make_event(cfg, "tool.call", "error", "observed",
                          "tools/call without a usable tool name", "",
                          "{\"tool\":null,\"rpc\":" + (msg.get("id") ? msg.get("id")->dump() : "null") + "}"));
    return true;  // let the server answer with its own error
  }
  if (!utf8_valid(*name)) {
    cfg.record(make_event(cfg, "tool.call", "error", conf, "tool name is not valid UTF-8", "",
                          "{\"tool\":null,\"rpc\":" + (msg.get("id") ? msg.get("id")->dump() : "null") + "}"));
    return cfg.policy == nullptr || !cfg.enforce;  // refuse to pass on unusable text in enforce mode
  }

  const Json* args = params.get("arguments");
  const std::string canonical = args ? args->dump() : std::string();
  std::vector<std::string> evidence = {
      "\"tool\":" + jstr(*name, 128),
      "\"args_sha256\":\"" + Sha256::of(canonical) + "\"",
      "\"args_bytes\":" + std::to_string(canonical.size()),
  };
  if (!canonical.empty()) evidence.push_back("\"args\":" + jstr(canonical, 200));
  if (const Json* id = msg.get("id")) evidence.push_back("\"rpc\":" + id->dump());
  const std::string data = "{" + join(evidence, ",") + "}";

  const bool denied = cfg.policy && cfg.policy->tool_denied(*name);
  const bool needs_approval = cfg.policy && cfg.policy->tool_requires_approval(*name);
  if (denied && cfg.enforce) {
    cfg.record(make_event(cfg, "tool.call", "deny", "enforced",
                          "tool '" + *name + "' denied by policy", "deny_tool", data));
    const std::string id = msg.get("id") ? msg.get("id")->dump() : "null";
    const std::string body =
        "{\"jsonrpc\":\"2.0\",\"id\":" + id +
        ",\"error\":{\"code\":-32001,\"message\":\"agentweir: tool '" +
        json_escape(*name, 128) + "' blocked by policy\"}}\n";
    std::lock_guard<std::mutex> lk(out_mu);
    write_all(1, body);
    std::fprintf(stderr, "agentweir: BLOCKED MCP tool %s\n", name->c_str());
    return false;
  }
  if (needs_approval && cfg.enforce) {
    std::fprintf(stderr, "agentweir: APPROVAL REQUIRED for tool '%s'\n  args: %s\n  approve? [y/N] (30s timeout): ",
                 name->c_str(), canonical.c_str());
    fflush(stderr);
    bool approved = false;
    FILE* tty = std::fopen("/dev/tty", "r+");
    if (tty) {
      fd_set rfds; FD_ZERO(&rfds); FD_SET(fileno(tty), &rfds);
      struct timeval tv; tv.tv_sec = 30; tv.tv_usec = 0;
      int r = select(fileno(tty) + 1, &rfds, nullptr, nullptr, &tv);
      if (r > 0) {
        char buf[16] = {0};
        if (fgets(buf, sizeof(buf), tty)) {
          if (buf[0] == 'y' || buf[0] == 'Y') approved = true;
        }
      }
      std::fclose(tty);
    }
    if (!approved) {
      cfg.record(make_event(cfg, "tool.call", "deny", "enforced",
                            "tool '" + *name + "' approval denied or timed out", "approval_tool", data));
      const std::string id = msg.get("id") ? msg.get("id")->dump() : "null";
      const std::string body =
          "{\"jsonrpc\":\"2.0\",\"id\":" + id +
          ",\"error\":{\"code\":-32001,\"message\":\"agentweir: tool '" +
          json_escape(*name, 128) + "' approval denied\"}}\n";
      std::lock_guard<std::mutex> lk(out_mu);
      write_all(1, body);
      std::fprintf(stderr, "agentweir: DENIED (approval) MCP tool %s\n", name->c_str());
      return false;
    }
    cfg.record(make_event(cfg, "tool.call", "allow", "enforced",
                          "tool '" + *name + "' approved by user", "approval_tool", data));
    return true;
  }
  const char* decision = denied ? "monitor_would_deny" : "allow";
  cfg.record(make_event(cfg, "tool.call", decision, conf,
                        denied ? "tool '" + *name + "' would be denied by policy"
                               : (cfg.policy ? "tool not denied by policy" : "no MCP tool policy"),
                        denied ? "deny_tool" : "", data));
  return true;
}

inline bool handle_resource_read(const McpConfig& cfg, const Json& msg, const Json& params) {
  const std::string* uri = params.type == Json::Obj ? params.str_field("uri") : nullptr;
  if (!uri) return true;
  std::vector<std::string> evidence = {"\"uri\":" + jstr(*uri, 400)};
  if (const Json* id = msg.get("id")) evidence.push_back("\"rpc\":" + id->dump());
  cfg.record(make_event(cfg, "resource.read", "observed", "observed",
                        "MCP resource read", "", "{" + join(evidence, ",") + "}"));
  return true;
}

// Processes one client line. Returns the message to forward (empty = drop).
inline bool process_client_line(const McpConfig& cfg, const std::string& line,
                                std::mutex& out_mu) {
  Json msg;
  std::string err;
  if (!json_parse(line, msg, err, cfg.max_line)) {
    cfg.record(make_event(cfg, "mcp.message", "error", "observed",
                          "unparseable client message: " + err, "", "{}"));
    if (!cfg.enforce) return true;  // monitor: never change the conversation
    std::fprintf(stderr, "agentweir: dropped an unparseable MCP message (%s)\n", err.c_str());
    return false;
  }
  if (msg.type != Json::Obj) return true;
  const std::string* method = msg.str_field("method");
  if (!method) return true;  // a response from the client to a server request
  const Json* params = msg.get("params");

  if (*method == "tools/call")
    return handle_tool_call(cfg, msg, params ? *params : Json(), out_mu);
  if (*method == "resources/read" && params)
    return handle_resource_read(cfg, msg, *params);

  // Other requests (initialize, tools/list, prompts/get, ...) are relayed
  // without a record: logging every handshake would bury the actions.
  return true;
}

}  // namespace mcp_detail

// Runs the proxy until the client closes stdin and the server exits. Returns the
// server's exit code (128+signal when it was killed), like `run`.
inline int mcp_proxy(const std::vector<std::string>& argv, const McpConfig& cfg) {
  using namespace mcp_detail;
  if (argv.empty()) {
    std::cerr << "error: put the MCP server command after --\n";
    return 2;
  }
  int to_child[2], from_child[2];
  if (::pipe(to_child) != 0 || ::pipe(from_child) != 0) {
    std::cerr << "error: cannot create pipes: " << std::strerror(errno) << "\n";
    return 2;
  }
  const pid_t pid = ::fork();
  if (pid == 0) {
    ::dup2(to_child[0], 0);
    ::dup2(from_child[1], 1);
    ::close(to_child[0]);
    ::close(to_child[1]);
    ::close(from_child[0]);
    ::close(from_child[1]);
    ::signal(SIGPIPE, SIG_DFL);
    std::vector<char*> args;
    for (const auto& s : argv) args.push_back(const_cast<char*>(s.c_str()));
    args.push_back(nullptr);
    ::execvp(args[0], args.data());
    const char m[] = "agentweir: cannot run the MCP server\n";
    if (::write(2, m, sizeof m - 1) < 0) {
    }
    ::_exit(127);
  }
  if (pid < 0) {
    std::cerr << "error: fork failed: " << std::strerror(errno) << "\n";
    return 2;
  }
  ::close(to_child[0]);
  ::close(from_child[1]);

  {
    std::string joined;
    for (size_t i = 0; i < argv.size() && i < 16; ++i) {
      if (i) joined += " ";
      joined += argv[i];
    }
    cfg.record(make_event(cfg, "mcp.start", "observed", "observed",
                          "MCP server started through the proxy", "",
                          "{\"server\":" + jstr(joined, 400) + ",\"pid\":" + std::to_string(pid) + "}"));
  }
  std::fprintf(stderr, "agentweir: mcp-proxy pid=%d policy=%s\n", static_cast<int>(pid),
               cfg.policy ? (cfg.enforce ? "enforce" : "monitor") : "none");

  std::mutex out_mu;
  std::atomic<bool> server_closed{false};
  std::thread pump([&] {
    char buf[65536];
    for (;;) {
      const ssize_t n = ::read(from_child[0], buf, sizeof buf);
      if (n < 0 && errno == EINTR) continue;
      if (n <= 0) break;
      std::lock_guard<std::mutex> lk(out_mu);
      if (!write_all(1, std::string(buf, static_cast<size_t>(n)))) break;
    }
    // Closing our stdout is how the client learns the server is gone; it then
    // closes its end, which ends the read loop below without a close(0) race.
    ::close(1);
    server_closed = true;
  });

  LineSplitter split;
  char buf[65536];
  size_t oversize = 0;
  auto handle_over = [&](size_t n) {
    if (!n) return;
    cfg.record(make_event(cfg, "mcp.message", "error", "observed",
                          std::to_string(n) + " message(s) exceeded the " +
                              std::to_string(cfg.max_line) + "-byte limit and were dropped",
                          "", "{}"));
    std::fprintf(stderr, "agentweir: dropped %zu oversized MCP message(s)\n", n);
  };
  for (;;) {
    const ssize_t n = ::read(0, buf, sizeof buf);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) break;
    for (const std::string& line : split.feed(buf, static_cast<size_t>(n), cfg.max_line, oversize)) {
      if (process_client_line(cfg, line, out_mu) && !server_closed)
        write_all(to_child[1], line + "\n");
    }
    handle_over(oversize);
    oversize = 0;
  }
  std::string rest;
  if (split.leftover(rest)) {
    if (process_client_line(cfg, rest, out_mu))
      write_all(to_child[1], rest + "\n");
  }
  ::close(to_child[1]);  // the server sees EOF and should exit
  pump.join();
  ::close(from_child[0]);

  int st = 0;
  while (::waitpid(pid, &st, 0) < 0 && errno == EINTR) {
  }
  const int code = WIFEXITED(st) ? WEXITSTATUS(st) : 128 + WTERMSIG(st);
  Event e = make_event(cfg, "mcp.exit", code == 0 ? "exit_zero" : "exit_nonzero", "observed",
                       "MCP server exited", "",
                       "{\"code\":" + std::to_string(code) + ",\"signalled\":" +
                           (WIFSIGNALED(st) ? "true" : "false") + "}");
  try {
    cfg.record(e);
  } catch (const std::exception& ex) {
    std::fprintf(stderr, "agentweir: could not record the MCP exit: %s\n", ex.what());
  }
  return code;
}

}  // namespace aw
