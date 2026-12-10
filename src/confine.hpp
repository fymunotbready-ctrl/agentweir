// Kernel-enforced network confinement (Linux).
//
// `agentweir run --confine` asks the kernel, not the program's good manners, to
// limit where the program can connect. The command runs in its own user+network
// namespace whose only interface is loopback; a relay in that namespace listens
// on 127.0.0.1 and hands each accepted connection to the real proxy in the
// outer namespace over SCM_RIGHTS. The kernel has no route from the command's
// namespace to anywhere else, so ignoring proxy settings, using raw sockets or
// calling connect() directly all fail with ENETUNREACH.
//
// What this deliberately does NOT do: confine processes or AF_UNIX sockets
// (filesystem Unix sockets are shared between namespaces), inspect HTTPS, or
// defend against a command that kills its own relay - killing it loses the
// network but cannot regain it. Filesystem writes are confined separately and
// best-effort via Landlock on Linux 5.13+ (current dir, /tmp, /dev); see
// README.md. See README.md and docs/capture.md.
#pragma once
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <string>

#if defined(__linux__)
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sched.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace aw {

// True when this build can attempt kernel confinement at all. It says nothing
// about whether the running kernel permits it; enter_network_namespace() does.
inline bool confine_build_supported() {
#if defined(__linux__) || defined(__APPLE__)
  return true;
#else
  return false;
#endif
}

#if defined(__linux__)

namespace confine_detail {

inline bool write_proc(const char* path, const std::string& value, std::string& err) {
  const int fd = ::open(path, O_WRONLY);
  if (fd < 0) {
    err = std::string(path) + ": " + std::strerror(errno);
    return false;
  }
  const ssize_t n = ::write(fd, value.data(), value.size());
  const int saved = errno;
  ::close(fd);
  if (n != static_cast<ssize_t>(value.size())) {
    err = std::string(path) + ": " + std::strerror(n < 0 ? saved : EIO);
    return false;
  }
  return true;
}

}  // namespace confine_detail

// Creates a new user and network namespace and maps our uid/gid to root inside
// it, which is what makes an unprivileged process able to configure loopback
// and own the namespace. Falls back to a plain network namespace when the
// process already has the privilege to create one (root in a container).
inline bool enter_network_namespace(std::string& err) {
  // Read these BEFORE unshare: inside the new user namespace our uid is
  // unmapped (65534) until the map is written.
  const std::string uid = std::to_string(::getuid());
  const std::string gid = std::to_string(::getgid());
  if (::unshare(CLONE_NEWUSER | CLONE_NEWNET) != 0) {
    const int e = errno;
    if (::unshare(CLONE_NEWNET) == 0) return true;
    err = "cannot create a network namespace: " + std::string(std::strerror(e)) +
          " (unprivileged user namespaces may be disabled; check "
          "/proc/sys/kernel/unprivileged_userns_clone, or run as root)";
    return false;
  }
  std::string ignored;
  // setgroups must be denied before an unprivileged gid_map can be written.
  confine_detail::write_proc("/proc/self/setgroups", "deny", ignored);
  if (!confine_detail::write_proc("/proc/self/uid_map", "0 " + uid + " 1", err)) return false;
  if (!confine_detail::write_proc("/proc/self/gid_map", "0 " + gid + " 1", err)) return false;
  return true;
}

// Brings the loopback interface up with rtnetlink. The ioctl interface
// (SIOCSIFFLAGS) is not implemented by every kernel; netlink is.
inline bool bring_up_loopback(std::string& err) {
  const unsigned index = ::if_nametoindex("lo");
  if (index == 0) {
    err = "the new network namespace has no loopback interface";
    return false;
  }
  const int fd = ::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
  if (fd < 0) {
    err = std::string("netlink socket: ") + std::strerror(errno);
    return false;
  }
  sockaddr_nl local;
  std::memset(&local, 0, sizeof local);
  local.nl_family = AF_NETLINK;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
    err = std::string("netlink bind: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  const timeval tv = {5, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

  char buf[512];
  std::memset(buf, 0, sizeof buf);
  auto* msg = reinterpret_cast<nlmsghdr*>(buf);
  msg->nlmsg_len = NLMSG_LENGTH(sizeof(ifinfomsg));
  msg->nlmsg_type = RTM_NEWLINK;
  msg->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
  msg->nlmsg_seq = 1;
  auto* ifi = reinterpret_cast<ifinfomsg*>(NLMSG_DATA(msg));
  ifi->ifi_family = AF_UNSPEC;
  ifi->ifi_index = static_cast<int>(index);
  ifi->ifi_flags = IFF_UP;
  ifi->ifi_change = IFF_UP;

  if (::send(fd, buf, msg->nlmsg_len, 0) < 0) {
    err = std::string("netlink send: ") + std::strerror(errno);
    ::close(fd);
    return false;
  }
  bool ok = false;
  for (int attempt = 0; attempt < 4 && !ok; ++attempt) {
    char reply[1024];
    const ssize_t n = ::recv(fd, reply, sizeof reply, 0);
    if (n <= 0) break;
    int len = static_cast<int>(n);
    for (auto* h = reinterpret_cast<nlmsghdr*>(reply); NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
      if (h->nlmsg_type != NLMSG_ERROR) continue;
      const auto* e = reinterpret_cast<nlmsgerr*>(NLMSG_DATA(h));
      if (e->error == 0) {
        ok = true;
      } else {
        err = std::string("cannot bring loopback up: ") + std::strerror(-e->error);
        ok = false;
      }
      break;
    }
  }
  ::close(fd);
  if (!ok && err.empty()) err = "no acknowledgement for bringing loopback up";
  return ok;
}

// Sends one file descriptor over a Unix socket. Connection-oriented Unix
// sockets preserve message boundaries for small writes, so one message is one
// descriptor (or one short line of text).
inline bool send_fd(int sock, int fd) {
  char byte = 'F';
  iovec iov;
  iov.iov_base = &byte;
  iov.iov_len = 1;
  char cbuf[CMSG_SPACE(sizeof(int))];
  std::memset(cbuf, 0, sizeof cbuf);
  msghdr m;
  std::memset(&m, 0, sizeof m);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = cbuf;
  m.msg_controllen = sizeof cbuf;
  cmsghdr* c = CMSG_FIRSTHDR(&m);
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  c->cmsg_len = CMSG_LEN(sizeof(int));
  std::memcpy(CMSG_DATA(c), &fd, sizeof fd);
  ssize_t n;
  do {
    n = ::sendmsg(sock, &m, MSG_NOSIGNAL);
  } while (n < 0 && errno == EINTR);
  return n == 1;
}

// Receives one message: any text into `bytes`, and a descriptor if one was
// attached (returned, -1 otherwise). `eof` is set when the peer closed.
inline int recv_msg(int sock, std::string& bytes, bool& eof, std::string& err) {
  bytes.clear();
  eof = false;
  char buf[256];
  iovec iov;
  iov.iov_base = buf;
  iov.iov_len = sizeof buf;
  char cbuf[CMSG_SPACE(sizeof(int))];
  std::memset(cbuf, 0, sizeof cbuf);
  msghdr m;
  std::memset(&m, 0, sizeof m);
  m.msg_iov = &iov;
  m.msg_iovlen = 1;
  m.msg_control = cbuf;
  m.msg_controllen = sizeof cbuf;
  ssize_t n;
  do {
    n = ::recvmsg(sock, &m, MSG_CMSG_CLOEXEC);
  } while (n < 0 && errno == EINTR);
  if (n < 0) {
    err = std::strerror(errno);
    return -1;
  }
  if (n == 0) {
    eof = true;
    return -1;
  }
  bytes.assign(buf, static_cast<size_t>(n));
  for (cmsghdr* c = CMSG_FIRSTHDR(&m); c; c = CMSG_NXTHDR(&m, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
    if (c->cmsg_len < CMSG_LEN(sizeof(int))) continue;
    int fd = -1;
    std::memcpy(&fd, CMSG_DATA(c), sizeof fd);
    return fd;
  }
  return -1;
}

#endif  // __linux__

}  // namespace aw
