// File snapshots for command capture.
//
// `agentweir run --watch DIR` records what a program did to a directory: for
// every regular file, its size and SHA-256 before and after the command, and a
// created/modified/deleted event for each difference. Nothing is read into the
// log except a path and a hash, so a file full of secrets changes the log by 64
// hex characters and nothing else.
//
// Limits, stated here because they matter: symlinks are recorded but never
// followed (following one would silently widen the capture area to wherever it
// points), only regular files are hashed, files above max_hash_bytes are
// reported by size only, and the walk stops after max_entries. A program that
// writes and deletes inside a single run, or writes to a path outside the
// watched directory, is not captured. See docs/capture.md.
#pragma once
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <map>
#include <string>
#include <utility>
#include <vector>
#include "sha256.hpp"

namespace aw {

struct FileEntry {
  uint64_t size = 0;
  std::string sha256;  // empty when large, a symlink, or unreadable
  bool link = false;
  bool large = false;
  bool unreadable = false;

  bool same_as(const FileEntry& o) const {
    return size == o.size && sha256 == o.sha256 && link == o.link && large == o.large &&
           unreadable == o.unreadable;
  }
};

struct Snapshot {
  std::map<std::string, FileEntry> files;  // path relative to the watched root, '/' separated
  bool truncated = false;                  // the entry cap was hit
  uint64_t special = 0;                    // fifos, sockets and devices: not hashed
};

struct FileChange {
  std::string path;
  std::string kind;  // created, modified, deleted
};

inline std::string join_path(const std::string& dir, const std::string& name) {
  if (dir.empty()) return name;
  if (dir.back() == '/') return dir + name;
  return dir + "/" + name;
}

// Hashes a regular file without loading it into memory. Returns false when the
// file cannot be opened (races with deletion are normal during a run).
inline bool hash_file(const std::string& path, uint64_t& size, std::string& hash) {
  const int fd = ::open(path.c_str(), O_RDONLY);
  if (fd < 0) return false;
  struct stat st;
  if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
    ::close(fd);
    return false;
  }
  size = static_cast<uint64_t>(st.st_size);
  Sha256 h;
  char buf[65536];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof buf);
    if (n < 0) {
      if (errno == EINTR) continue;
      ::close(fd);
      return false;
    }
    if (n == 0) break;
    h.update(buf, static_cast<size_t>(n));
  }
  ::close(fd);
  hash = h.hex();
  return true;
}

namespace detail {

inline void walk(const std::string& root, const std::string& rel, Snapshot& out, size_t& budget,
                 size_t max_hash_bytes, int depth) {
  const std::string dir = rel.empty() ? root : join_path(root, rel);
  DIR* d = ::opendir(dir.c_str());
  if (!d) return;
  std::vector<std::string> names;
  while (struct dirent* ent = ::readdir(d)) {
    const std::string n = ent->d_name;
    if (n == "." || n == "..") continue;
    names.push_back(n);
  }
  ::closedir(d);
  std::sort(names.begin(), names.end());
  for (const std::string& n : names) {
    if (budget == 0) {
      out.truncated = true;
      return;
    }
    const std::string child_rel = rel.empty() ? n : rel + "/" + n;
    const std::string child = join_path(root, child_rel);
    struct stat st;
    if (::lstat(child.c_str(), &st) != 0) continue;  // vanished between readdir and lstat
    if (S_ISLNK(st.st_mode)) {
      // Recorded, never followed: a link can point outside the watched tree.
      FileEntry e;
      e.link = true;
      out.files[child_rel] = e;
      --budget;
    } else if (S_ISDIR(st.st_mode)) {
      if (depth < 24) walk(root, child_rel, out, budget, max_hash_bytes, depth + 1);
    } else if (S_ISREG(st.st_mode)) {
      FileEntry e;
      e.size = static_cast<uint64_t>(st.st_size);
      if (e.size > max_hash_bytes) {
        e.large = true;
      } else if (!hash_file(child, e.size, e.sha256)) {
        e.unreadable = true;
      }
      out.files[child_rel] = e;
      --budget;
    } else {
      ++out.special;  // fifo, socket, device: not captured
    }
  }
}

}  // namespace detail

inline Snapshot snapshot_dir(const std::string& root, size_t max_entries = 20000,
                             size_t max_hash_bytes = 8u << 20) {
  Snapshot s;
  size_t budget = max_entries;
  detail::walk(root, "", s, budget, max_hash_bytes, 0);
  return s;
}

// Differences between two snapshots, sorted by path so two runs over the same
// changes produce the same log order.
inline std::vector<FileChange> diff_snapshots(const Snapshot& before, const Snapshot& after) {
  std::vector<FileChange> out;
  for (const auto& kv : after.files) {
    const auto it = before.files.find(kv.first);
    if (it == before.files.end()) out.push_back({kv.first, "created"});
    else if (!it->second.same_as(kv.second)) out.push_back({kv.first, "modified"});
  }
  for (const auto& kv : before.files)
    if (!after.files.count(kv.first)) out.push_back({kv.first, "deleted"});
  std::sort(out.begin(), out.end(), [](const FileChange& a, const FileChange& b) {
    if (a.path != b.path) return a.path < b.path;
    return a.kind < b.kind;
  });
  return out;
}

}  // namespace aw
