// Secret redaction for anything written to the event log.
//
// Every value that could carry a credential passes through redact_secrets()
// before it reaches disk. A match becomes [REDACTED:<first 16 hex of its
// sha256>], which keeps two properties that matter to an investigator:
//   1. the secret itself is never stored, not even truncated;
//   2. the same secret always becomes the same marker, so "these two calls used
//      the same credential" is still visible without the credential.
//
// This is pattern matching, not proof. A secret in an unusual shape gets
// through, so treat the log as reduced-risk, not secret-free.
//
// std::regex is ECMAScript here: no inline (?i) flags, no lookbehind, so every
// pattern below is case-insensitive by flag and avoids both.
#pragma once
#include <regex>
#include <string>
#include <vector>
#include "sha256.hpp"

namespace aw {

inline std::string redact_marker(const std::string& secret) {
  return "[REDACTED:" + Sha256::of(secret).substr(0, 16) + "]";
}

struct RedactPattern {
  std::regex re;
  bool keep_prefix;  // true when group 1 is a "Bearer " / "name = " prefix to keep
};

inline const std::vector<RedactPattern>& redact_patterns() {
  static const std::vector<RedactPattern> pats = [] {
    const auto ic = std::regex::icase | std::regex::optimize;
    return std::vector<RedactPattern>{
        // Whole PEM private-key blocks, so the base64 body is not partly kept.
        {std::regex(R"(-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----)",
                    ic), false},
        // Authorization: Bearer <token>
        {std::regex(R"((bearer\s+)[A-Za-z0-9._\-+/=]{12,})", ic), true},
        // GitHub tokens: PATs, app, OAuth, refresh, fine-grained
        {std::regex(R"(\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b)", ic), false},
        // OpenAI / Anthropic style keys
        {std::regex(R"(\bsk-[A-Za-z0-9_\-]{16,}\b)", ic), false},
        // AWS access key ids
        {std::regex(R"(\b(?:AKIA|ASIA)[0-9A-Z]{16}\b)", ic), false},
        // Slack
        {std::regex(R"(\bxox[abprs]-[A-Za-z0-9\-]{10,}\b)", ic), false},
        // Google API keys
        {std::regex(R"(\bAIza[0-9A-Za-z_\-]{35}\b)", ic), false},
        // GitLab
        {std::regex(R"(\bglpat-[A-Za-z0-9_\-]{20,}\b)", ic), false},
        // JSON Web Tokens
        {std::regex(R"(\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b)", ic),
         false},
        // name=value / name: value where the name looks like a credential
        {std::regex(R"(\b([A-Za-z0-9_\-]*(?:api[_-]?key|apikey|access[_-]?key|secret|token|password|passwd|credential|private[_-]?key)[A-Za-z0-9_\-]*)(\s*[:=]\s*)("[^"]{6,}"|'[^']{6,}'|[^\s,;&"'}]{6,}))",
                    ic), false},
    };
  }();
  return pats;
}

inline std::string redact_once(const std::string& in, const RedactPattern& p) {
  std::string out;
  std::string rest = in;
  std::smatch m;
  bool changed = false;
  while (std::regex_search(rest, m, p.re)) {
    changed = true;
    out += m.prefix().str();
    const std::string whole = m.str();
    if (p.keep_prefix && m.size() > 1 && m[1].matched) out += m[1].str();
    // The credential-shaped part: everything after the kept prefix, or the whole
    // match. For the name=value pattern, only the value (group 3) is secret.
    std::string secret = whole;
    if (p.keep_prefix && m.size() > 1 && m[1].matched) secret = whole.substr(m[1].length());
    if (m.size() > 3 && m[3].matched) secret = m[3].str();
    const bool quoted = secret.size() >= 2 && (secret.front() == '"' || secret.front() == '\'');
    if (quoted) secret = secret.substr(1, secret.size() - 2);
    if (m.size() > 3 && m[3].matched) {
      out += m[1].str() + m[2].str() + (quoted ? "\"" : "") + redact_marker(secret) +
             (quoted ? "\"" : "");
    } else {
      out += redact_marker(secret);
    }
    rest = m.suffix().str();
  }
  if (!changed) return in;
  return out + rest;
}

inline std::string redact_secrets(const std::string& in) {
  std::string out = in;
  for (const RedactPattern& p : redact_patterns()) out = redact_once(out, p);
  return out;
}

// True if the text still looks like it contains a credential. Used by
// `agentweir redact --check` and by the redaction test.
inline bool contains_secret_shape(const std::string& in) {
  for (const RedactPattern& p : redact_patterns())
    if (std::regex_search(in, p.re)) return true;
  return false;
}

}  // namespace aw
