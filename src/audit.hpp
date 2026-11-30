// Append-only, hash-chained event log (JSON Lines), v2.
//
// One chain covers every event type. Each record carries the hash of the record
// before it and a global sequence number, so editing, deleting, inserting or
// reordering anything in the middle of a file is detectable. The file rotates by
// size; the chain continues across the rotated files and `verify` walks them in
// order.
//
// What this does NOT stop: someone who can write to the whole directory can cut
// off the newest records (truncation) or rebuild a whole chain from scratch.
// A signed checkpoint (see write_checkpoint) makes truncation and forgery
// detectable; ship the logs and the checkpoint off the machine for anything more
// than a guard rail. See docs/log-threat-model.md.
#pragma once
#include <dirent.h>
#include <sys/stat.h>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <mutex>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include "redact.hpp"
#include "sha256.hpp"
#include "util.hpp"

namespace aw {

// One log record. Callers fill in what applies; `type` decides which fields are
// written (net.* records carry host/port/conn, other layers carry data).
struct Event {
  std::string type;        // net.connect, net.close, tool.call, proc.exec, ...
  std::string layer;       // net, mcp, proc, file, emit, supervisor, human
  std::string confidence;  // enforced, observed, best_effort
  std::string decision;    // allow, deny, error, monitor_would_deny, ...
  std::string rule;        // policy rule id, empty when no rule applied
  std::string reason;
  std::string session, agent;
  uint64_t conn = 0;
  std::string host, method;
  int port = 0;
  uint64_t up = 0, down = 0;
  std::string data;  // compact JSON object, or empty
};

inline bool is_net_type(const std::string& t) { return t.rfind("net.", 0) == 0; }

class AuditLog {
 public:
  static const std::string& genesis() {
    static const std::string g(64, '0');
    return g;
  }

  // Rotation is off when rotate_bytes is 0.
  AuditLog(const std::string& path, size_t rotate_bytes = 64u << 20, int keep = 5)
      : base_(path), rotate_bytes_(rotate_bytes), keep_(keep < 1 ? 1 : keep) {
    // A missing log (no file and no rotated segments) is a fresh start; an
    // existing one must verify before anything is appended to it.
    if (!segments(path).empty()) {
      std::string err;
      uint64_t count = 0;
      if (!verify(path, err, count, prev_, seq_))
        throw std::runtime_error("existing event log failed verification (" + err +
                                 "). Move it aside to start a new log.");
    }
    out_.open(base_, std::ios::app);
    if (!out_) throw std::runtime_error("cannot open event log for writing: " + base_);
    struct stat st;
    if (::stat(base_.c_str(), &st) == 0) written_ = static_cast<size_t>(st.st_size);
  }

  void record(const Event& e) {
    std::lock_guard<std::mutex> lock(mu_);
    ++seq_;
    const std::string body = encode(e, seq_, prev_);
    const std::string h = Sha256::of(body);
    std::string line = body.substr(0, body.size() - 1) + ",\"hash\":\"" + h + "\"}\n";
    if (rotate_bytes_ > 0 && written_ > 0 && written_ + line.size() > rotate_bytes_) rotate();
    out_ << line;
    out_.flush();
    written_ += line.size();
    prev_ = h;
  }

  // ---- inspection -------------------------------------------------------

  // The log's files in chain order (oldest rotated segment first, active last).
  static std::vector<std::string> segments(const std::string& base) {
    std::vector<std::string> out;
    const size_t slash = base.find_last_of('/');
    const std::string dir = slash == std::string::npos ? "." : base.substr(0, slash);
    const std::string name = slash == std::string::npos ? base : base.substr(slash + 1);
    std::vector<std::pair<long, std::string>> rot;
    if (DIR* d = opendir(dir.c_str())) {
      while (struct dirent* ent = readdir(d)) {
        const std::string f = ent->d_name;
        if (f.size() <= name.size() + 1) continue;
        if (f.compare(0, name.size(), name) != 0 || f[name.size()] != '.') continue;
        const std::string suffix = f.substr(name.size() + 1);
        if (suffix.find_first_not_of("0123456789") != std::string::npos) continue;
        const long n = std::atol(suffix.c_str());
        if (n <= 0) continue;
        rot.emplace_back(n, dir == "." ? f : dir + "/" + f);
      }
      closedir(d);
    }
    // Highest rotation number is the oldest file.
    std::sort(rot.begin(), rot.end(),
              [](const std::pair<long, std::string>& a, const std::pair<long, std::string>& b) {
                return a.first > b.first;
              });
    for (const auto& r : rot) out.push_back(r.second);
    struct stat st;
    if (::stat(base.c_str(), &st) == 0) out.push_back(base);
    return out;
  }

  // Verifies every record's hash, chain link and sequence number, across all
  // rotated files in order. count/last_hash/last_seq describe the whole chain.
  static bool verify(const std::string& base, std::string& err, uint64_t& count,
                     std::string& last_hash, uint64_t& last_seq) {
    count = 0;
    last_hash = genesis();
    last_seq = 0;
    const std::vector<std::string> segs = segments(base);
    if (segs.empty()) {
      err = "cannot open " + base;
      return false;
    }
    // Rotation can prune the oldest segment, so the first record we can see may
    // not be record 1. It anchors the chain: its own hash is still checked, but
    // its `prev` cannot be (the file it pointed at is gone). Pruning is therefore
    // undetectable without a checkpoint - see docs/log-threat-model.md.
    bool first = true;
    for (const std::string& path : segs)
      if (!verify_segment(path, last_hash, last_seq, count, err, first)) return false;
    return true;
  }

  // Hash of the record with sequence number `seq`, if the chain reaches it.
  static bool hash_at(const std::string& base, uint64_t seq, std::string& hash) {
    for (const std::string& path : segments(base)) {
      std::ifstream in(path);
      std::string line;
      while (std::getline(in, line)) {
        if (record_seq(line) == seq) {
          hash = record_hash(line);
          return !hash.empty();
        }
      }
    }
    return false;
  }

  size_t segments_open() const { return rotated_; }

 private:
  static std::string record_hash(const std::string& line) {
    static const std::string tag = ",\"hash\":\"";
    const size_t pos = line.rfind(tag);
    if (pos == std::string::npos || line.size() != pos + tag.size() + 64 + 2) return "";
    return line.substr(pos + tag.size(), 64);
  }

  static uint64_t record_seq(const std::string& line) {
    const std::string tag = "\"seq\":";
    const size_t pos = line.find(tag);
    if (pos == std::string::npos) return 0;
    return std::strtoull(line.c_str() + pos + tag.size(), nullptr, 10);
  }

  static bool verify_segment(const std::string& path, std::string& prev, uint64_t& seq,
                             uint64_t& count, std::string& err, bool& first) {
    std::ifstream in(path);
    if (!in) {
      err = "cannot open " + path;
      return false;
    }
    static const std::string tag = ",\"hash\":\"";
    static const std::string ptag = "\"prev\":\"";
    std::string line;
    uint64_t line_no = 0;
    while (std::getline(in, line)) {
      ++line_no;
      ++count;
      const std::string where = path + " line " + std::to_string(line_no) + ": ";
      const size_t pos = line.rfind(tag);
      if (pos == std::string::npos || line.size() != pos + tag.size() + 64 + 2 ||
          line.compare(line.size() - 2, 2, "\"}") != 0) {
        err = where + "malformed record";
        return false;
      }
      const std::string hash = line.substr(pos + tag.size(), 64);
      const std::string body = line.substr(0, pos) + "}";
      if (Sha256::of(body) != hash) {
        err = where + "hash mismatch (record was modified)";
        return false;
      }
      const size_t pp = body.rfind(ptag);
      if (pp == std::string::npos || body.size() < pp + ptag.size() + 64) {
        err = where + "malformed record";
        return false;
      }
      const size_t sp = body.find("\"seq\":");
      if (sp == std::string::npos) {
        err = where + "missing sequence number";
        return false;
      }
      const uint64_t s = std::strtoull(body.c_str() + sp + 6, nullptr, 10);
      if (first) {
        // Anchor the chain on the oldest record still present.
        prev = body.substr(pp + ptag.size(), 64);
        seq = s - 1;
        first = false;
      }
      if (body.compare(pp + ptag.size(), 64, prev) != 0) {
        err = where + "chain broken (a record was removed, inserted or reordered)";
        return false;
      }
      if (s != seq + 1) {
        err = where + "sequence gap";
        return false;
      }
      seq = s;
      prev = hash;
    }
    return true;
  }

  static std::string encode(const Event& e, uint64_t seq, const std::string& prev) {
    // Every field a caller or a program under observation can influence is
    // redacted before escaping; type/layer/confidence are our own constants.
    std::string b = "{\"v\":2,\"seq\":" + std::to_string(seq) + ",\"id\":\"evt_" +
                    std::to_string(seq) + "\",\"ts\":\"" + iso_now() + "\",\"session\":\"" +
                    json_escape(redact_secrets(e.session), 64) + "\",\"agent\":\"" +
                    json_escape(redact_secrets(e.agent), 64) +
                    "\",\"type\":\"" + json_escape(e.type, 32) + "\",\"layer\":\"" +
                    json_escape(e.layer, 16) + "\",\"confidence\":\"" +
                    json_escape(e.confidence, 16) + "\",\"decision\":\"" +
                    json_escape(e.decision, 32) + "\"";
    if (!e.rule.empty()) b += ",\"rule\":\"" + json_escape(redact_secrets(e.rule), 64) + "\"";
    b += ",\"reason\":\"" + json_escape(redact_secrets(e.reason)) + "\"";
    if (is_net_type(e.type)) {
      b += ",\"conn\":" + std::to_string(e.conn) + ",\"host\":\"" +
           json_escape(redact_secrets(e.host), 253) + "\",\"port\":" +
           std::to_string(e.port) + ",\"method\":\"" + json_escape(redact_secrets(e.method), 16) +
           "\"";
      if (e.type == "net.close")
        b += ",\"up\":" + std::to_string(e.up) + ",\"down\":" + std::to_string(e.down);
    }
    if (!e.data.empty()) b += ",\"data\":" + redact_json_strings(e.data);
    b += ",\"prev\":\"" + prev + "\"}";
    return b;
  }

  // Redacts inside the values of a JSON object produced by us: redact_secrets
  // works on raw text, and the underlying JSON is escaped afterwards by the
  // caller, so applying it to the serialised form is safe here.
  static std::string redact_json_strings(const std::string& json) {
    return redact_secrets(json);
  }

  void rotate() {
    out_.close();
    const std::string oldest = base_ + "." + std::to_string(keep_);
    std::remove(oldest.c_str());
    for (int i = keep_ - 1; i >= 1; --i) {
      const std::string from = base_ + "." + std::to_string(i);
      const std::string to = base_ + "." + std::to_string(i + 1);
      if (::access(from.c_str(), F_OK) == 0) std::rename(from.c_str(), to.c_str());
    }
    std::rename(base_.c_str(), (base_ + ".1").c_str());
    out_.open(base_, std::ios::app);
    written_ = 0;
    ++rotated_;
  }

  std::mutex mu_;
  std::string base_;
  std::ofstream out_;
  std::string prev_ = genesis();
  uint64_t seq_ = 0;
  size_t written_ = 0;
  size_t rotate_bytes_ = 0;
  int keep_ = 5;
  size_t rotated_ = 0;
};

// ---- signed checkpoints ---------------------------------------------------
//
// A checkpoint records "at this moment the chain held N records and ended with
// hash H", optionally HMAC-signed with a local key file. It is the only thing
// that makes truncation detectable: a shortened log still has a valid chain.

inline std::string checkpoint_path(const std::string& log) { return log + ".checkpoint"; }

inline std::string checkpoint_message(uint64_t seq, const std::string& last,
                                      const std::string& ts) {
  return "agentweir-checkpoint-v1\n" + std::to_string(seq) + "\n" + last + "\n" + ts;
}

inline std::string read_key_file(const std::string& path, std::string& err) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    err = "cannot open key file: " + path;
    return "";
  }
  std::string key((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  while (!key.empty() && (key.back() == '\n' || key.back() == '\r')) key.pop_back();
  if (key.size() < 16) {
    err = "key file is too short (need at least 16 bytes): " + path;
    return "";
  }
  return key;
}

inline bool write_checkpoint(const std::string& log, const std::string& key, std::string& err) {
  uint64_t count = 0, seq = 0;
  std::string last;
  if (!AuditLog::verify(log, err, count, last, seq)) return false;
  if (count == 0) {
    err = "the event log is empty; there is nothing to checkpoint";
    return false;
  }
  const std::string ts = iso_now();
  std::string out = "{\"v\":1,\"seq\":" + std::to_string(seq) + ",\"count\":" +
                    std::to_string(count) + ",\"last\":\"" + last + "\",\"ts\":\"" + ts + "\"";
  if (!key.empty())
    out += ",\"hmac\":\"" + hmac_sha256(key, checkpoint_message(seq, last, ts)) + "\"";
  out += "}\n";
  std::ofstream f(checkpoint_path(log), std::ios::trunc);
  if (!f) {
    err = "cannot write checkpoint file: " + checkpoint_path(log);
    return false;
  }
  f << out;
  f.flush();
  return static_cast<bool>(f);
}

// Checks the log against its checkpoint. With a key, a forged checkpoint is
// detected too; without one, only a log that is shorter than (or inconsistent
// with) the checkpoint is caught.
inline bool check_checkpoint(const std::string& log, const std::string& key, std::string& err) {
  std::ifstream f(checkpoint_path(log));
  if (!f) {
    err = "no checkpoint file at " + checkpoint_path(log);
    return false;
  }
  std::string cp((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
  while (!cp.empty() && (cp.back() == '\n' || cp.back() == '\r' || cp.back() == ' ' || cp.back() == '\t'))
    cp.pop_back();
  if (cp.empty() || cp.back() != '}') {
    err = "checkpoint file is malformed";
    return false;
  }
  // Parse the flat checkpoint record.
  auto str_field = [&](const char* key_name) {
    const std::string tag = std::string("\"") + key_name + "\":\"";
    const size_t p = cp.find(tag);
    if (p == std::string::npos) return std::string();
    const size_t s = p + tag.size();
    const size_t e = cp.find('"', s);
    return e == std::string::npos ? std::string() : cp.substr(s, e - s);
  };
  const std::string last = str_field("last"), ts = str_field("ts"), mac = str_field("hmac");
  const size_t sp = cp.find("\"seq\":");
  if (sp == std::string::npos || last.size() != 64 || ts.empty()) {
    err = "checkpoint file is malformed";
    return false;
  }
  const uint64_t seq = std::strtoull(cp.c_str() + sp + 6, nullptr, 10);
  if (!key.empty() || !mac.empty()) {
    if (key.empty()) {
      err = "the checkpoint is signed; pass --key FILE to verify it";
      return false;
    }
    if (mac.empty()) {
      err = "the checkpoint is not signed but --key was given";
      return false;
    }
    if (hmac_sha256(key, checkpoint_message(seq, last, ts)) != mac) {
      err = "checkpoint signature does not match (the checkpoint was edited, or the key is wrong)";
      return false;
    }
  }
  std::string err2;
  uint64_t count = 0, last_seq = 0;
  std::string log_last;
  if (!AuditLog::verify(log, err2, count, log_last, last_seq)) {
    err = err2;
    return false;
  }
  if (last_seq < seq) {
    err = "the log ends at record " + std::to_string(last_seq) + " but the checkpoint is at " +
          std::to_string(seq) + " (records were truncated)";
    return false;
  }
  std::string at;
  if (!AuditLog::hash_at(log, seq, at)) {
    err = "cannot read record " + std::to_string(seq) + " named by the checkpoint";
    return false;
  }
  if (at != last) {
    err = "record " + std::to_string(seq) + " does not match the checkpoint (the log was rewritten)";
    return false;
  }
  return true;
}

}  // namespace aw
