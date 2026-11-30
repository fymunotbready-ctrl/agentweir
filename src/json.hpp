// A small, bounded JSON parser.
//
// Phase 2 has to look inside MCP messages and agent-emitted events, so the log
// writer needs JSON handling without adding a dependency the build does not
// have (the Docker image and release builds download nothing).
//
// It is deliberately strict, because the input is hostile by default:
//   * duplicate object keys are an error (no last-one-wins ambiguity),
//   * nesting is capped, and so are the message size, string length and node
//     count,
//   * numbers must match the JSON grammar and be finite ("1e999" is rejected),
//   * text must be valid UTF-8 inside string literals.
// dump() is canonical: the same parsed value always serialises to the same
// bytes, which is what the argument hashes in the log rely on.
#pragma once
#include <cmath>
#include <cstddef>
#include <cstdlib>
#include <string>
#include <utility>
#include <vector>
#include "util.hpp"

namespace aw {

struct Json {
  enum Type { Null, Bool, Num, Str, Arr, Obj };
  Type type = Null;
  bool b = false;
  std::string str;  // Str: decoded text. Num: the literal exactly as written.
  std::vector<Json> items;                        // Arr
  std::vector<std::pair<std::string, Json>> obj;  // Obj, in source order

  const Json* get(const std::string& key) const {
    if (type != Obj) return nullptr;
    for (const auto& kv : obj)
      if (kv.first == key) return &kv.second;
    return nullptr;
  }

  // Shallow view of a decoded string field; nullptr if absent or not a string.
  const std::string* str_field(const std::string& key) const {
    const Json* v = get(key);
    return (v && v->type == Str) ? &v->str : nullptr;
  }

  std::string dump() const {
    switch (type) {
      case Null:
        return "null";
      case Bool:
        return b ? "true" : "false";
      case Num:
        return str;
      case Str:
        return "\"" + json_escape(str, std::string::npos) + "\"";
      case Arr: {
        std::string out = "[";
        for (size_t i = 0; i < items.size(); ++i) {
          if (i) out += ",";
          out += items[i].dump();
        }
        return out + "]";
      }
      case Obj: {
        std::string out = "{";
        for (size_t i = 0; i < obj.size(); ++i) {
          if (i) out += ",";
          out += "\"" + json_escape(obj[i].first, std::string::npos) + "\":" + obj[i].second.dump();
        }
        return out + "}";
      }
    }
    return "null";
  }
};

class JsonParser {
 public:
  static const size_t kMaxString = 1u << 20;
  static const size_t kMaxNodes = 200000;
  static const int kMaxDepth = 32;

  JsonParser(const std::string& s, size_t max_bytes) : s_(s) {
    if (s.size() > max_bytes) {
      ok_ = false;
      err_ = "message too large (" + std::to_string(s.size()) + " bytes)";
    }
  }

  bool parse(Json& out) {
    if (!ok_) return false;
    skip_ws();
    if (!value(out, 0)) return false;
    skip_ws();
    if (i_ != s_.size()) return fail("trailing data after the JSON value");
    return true;
  }

  const std::string& err() const { return err_; }

 private:
  bool fail(const std::string& why) {
    if (ok_) {
      ok_ = false;
      err_ = why + " at byte " + std::to_string(i_);
    }
    return false;
  }

  void skip_ws() {
    while (i_ < s_.size() && (s_[i_] == ' ' || s_[i_] == '\t' || s_[i_] == '\r' || s_[i_] == '\n')) ++i_;
  }

  bool literal(const char* lit) {
    const size_t n = std::char_traits<char>::length(lit);
    if (s_.compare(i_, n, lit) != 0) return fail("invalid literal");
    i_ += n;
    return true;
  }

  bool value(Json& out, int depth) {
    if (depth > kMaxDepth) return fail("nesting too deep");
    if (++nodes_ > kMaxNodes) return fail("too many values");
    skip_ws();
    if (i_ >= s_.size()) return fail("unexpected end of input");
    const char c = s_[i_];
    if (c == '{') return object(out, depth);
    if (c == '[') return array(out, depth);
    if (c == '"') {
      out.type = Json::Str;
      return string(out.str);
    }
    if (c == 't') {
      out.type = Json::Bool;
      out.b = true;
      return literal("true");
    }
    if (c == 'f') {
      out.type = Json::Bool;
      out.b = false;
      return literal("false");
    }
    if (c == 'n') {
      out.type = Json::Null;
      return literal("null");
    }
    if (c == '-' || (c >= '0' && c <= '9')) return number(out);
    return fail("unexpected character");
  }

  bool object(Json& out, int depth) {
    out.type = Json::Obj;
    ++i_;  // '{'
    skip_ws();
    if (i_ < s_.size() && s_[i_] == '}') {
      ++i_;
      return true;
    }
    for (;;) {
      skip_ws();
      if (i_ >= s_.size() || s_[i_] != '"') return fail("object key must be a string");
      std::string key;
      if (!string(key)) return false;
      for (const auto& kv : out.obj)
        if (kv.first == key) return fail("duplicate key \"" + key + "\"");
      skip_ws();
      if (i_ >= s_.size() || s_[i_] != ':') return fail("expected ':'");
      ++i_;
      Json v;
      if (!value(v, depth + 1)) return false;
      out.obj.emplace_back(std::move(key), std::move(v));
      skip_ws();
      if (i_ >= s_.size()) return fail("unexpected end of object");
      if (s_[i_] == ',') {
        ++i_;
        continue;
      }
      if (s_[i_] == '}') {
        ++i_;
        return true;
      }
      return fail("expected ',' or '}'");
    }
  }

  bool array(Json& out, int depth) {
    out.type = Json::Arr;
    ++i_;  // '['
    skip_ws();
    if (i_ < s_.size() && s_[i_] == ']') {
      ++i_;
      return true;
    }
    for (;;) {
      Json v;
      if (!value(v, depth + 1)) return false;
      out.items.push_back(std::move(v));
      skip_ws();
      if (i_ >= s_.size()) return fail("unexpected end of array");
      if (s_[i_] == ',') {
        ++i_;
        continue;
      }
      if (s_[i_] == ']') {
        ++i_;
        return true;
      }
      return fail("expected ',' or ']'");
    }
  }

  static void put_utf8(std::string& out, uint32_t cp) {
    if (cp < 0x80) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800) {
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp < 0x10000) {
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else {
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
  }

  bool hex4(uint32_t& v) {
    if (i_ + 4 > s_.size()) return fail("short \\u escape");
    v = 0;
    for (int k = 0; k < 4; ++k) {
      const char c = s_[i_++];
      v <<= 4;
      if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
      else return fail("bad \\u escape");
    }
    return true;
  }

  bool string(std::string& out) {
    ++i_;  // opening quote
    out.clear();
    while (i_ < s_.size()) {
      const unsigned char c = static_cast<unsigned char>(s_[i_]);
      if (c == '"') {
        ++i_;
        return true;
      }
      if (c < 0x20) return fail("raw control character in a string");
      if (c != '\\') {
        out.push_back(static_cast<char>(c));
        ++i_;
      } else {
        if (++i_ >= s_.size()) return fail("unterminated escape");
        const char e = s_[i_++];
        switch (e) {
          case '"': out.push_back('"'); break;
          case '\\': out.push_back('\\'); break;
          case '/': out.push_back('/'); break;
          case 'b': out.push_back('\b'); break;
          case 'f': out.push_back('\f'); break;
          case 'n': out.push_back('\n'); break;
          case 'r': out.push_back('\r'); break;
          case 't': out.push_back('\t'); break;
          case 'u': {
            uint32_t cp = 0;
            if (!hex4(cp)) return false;
            if (cp >= 0xD800 && cp <= 0xDBFF) {
              // A high surrogate must be followed by a low one, or the text is
              // not valid Unicode; refuse rather than store a broken byte.
              if (i_ + 2 > s_.size() || s_[i_] != '\\' || s_[i_ + 1] != 'u') return fail("lone surrogate");
              i_ += 2;
              uint32_t lo = 0;
              if (!hex4(lo)) return false;
              if (lo < 0xDC00 || lo > 0xDFFF) return fail("lone surrogate");
              cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
              return fail("lone surrogate");
            }
            put_utf8(out, cp);
            break;
          }
          default:
            return fail("unknown escape");
        }
      }
      if (out.size() > kMaxString) return fail("string value too long");
    }
    return fail("unterminated string");
  }

  bool number(Json& out) {
    const size_t start = i_;
    if (s_[i_] == '-') ++i_;
    if (i_ >= s_.size()) return fail("bad number");
    if (s_[i_] == '0') {
      ++i_;
    } else if (s_[i_] >= '1' && s_[i_] <= '9') {
      while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
    } else {
      return fail("bad number");
    }
    if (i_ < s_.size() && s_[i_] == '.') {
      ++i_;
      if (i_ >= s_.size() || s_[i_] < '0' || s_[i_] > '9') return fail("bad number");
      while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
    }
    if (i_ < s_.size() && (s_[i_] == 'e' || s_[i_] == 'E')) {
      ++i_;
      if (i_ < s_.size() && (s_[i_] == '+' || s_[i_] == '-')) ++i_;
      if (i_ >= s_.size() || s_[i_] < '0' || s_[i_] > '9') return fail("bad number");
      while (i_ < s_.size() && s_[i_] >= '0' && s_[i_] <= '9') ++i_;
    }
    out.type = Json::Num;
    out.str = s_.substr(start, i_ - start);
    const double d = std::strtod(out.str.c_str(), nullptr);
    if (!std::isfinite(d)) return fail("number out of range");
    return true;
  }

  const std::string& s_;
  size_t i_ = 0;
  size_t nodes_ = 0;
  bool ok_ = true;
  std::string err_;
};

inline bool json_parse(const std::string& text, Json& out, std::string& err,
                       size_t max_bytes = 8u << 20) {
  JsonParser p(text, max_bytes);
  if (!p.parse(out)) {
    err = p.err();
    return false;
  }
  return true;
}

// True if every byte can stand in a UTF-8 string. The parser accepts raw bytes
// above 0x7F and does not re-validate them, so callers that write text to the
// log check this first and refuse rather than store broken text.
inline bool utf8_valid(const std::string& s) {
  size_t i = 0;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    size_t n = 0;
    uint32_t cp = 0;
    if (c < 0x80) {
      ++i;
      continue;
    } else if ((c & 0xE0) == 0xC0) {
      n = 1;
      cp = c & 0x1F;
    } else if ((c & 0xF0) == 0xE0) {
      n = 2;
      cp = c & 0x0F;
    } else if ((c & 0xF8) == 0xF0) {
      n = 3;
      cp = c & 0x07;
    } else {
      return false;
    }
    if (i + n >= s.size()) return false;
    for (size_t k = 1; k <= n; ++k) {
      const unsigned char cc = static_cast<unsigned char>(s[i + k]);
      if ((cc & 0xC0) != 0x80) return false;
      cp = (cp << 6) | (cc & 0x3F);
    }
    if ((n == 1 && cp < 0x80) || (n == 2 && cp < 0x800) || (n == 3 && cp < 0x10000)) return false;
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
    i += n + 1;
  }
  return true;
}

}  // namespace aw
