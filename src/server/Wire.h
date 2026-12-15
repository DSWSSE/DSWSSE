#pragma once
#include "Store.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <cerrno>
#include <unistd.h>
#include <stdexcept>

namespace ds::wire {
enum Op : uint32_t { Read=0, Put=1, Retire=2 };
constexpr uint32_t Magic = 0x44535732; // DSW2 wire protocol identifier.

inline void configureTcp(int fd) {
    const int enabled = 1;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &enabled, sizeof enabled) < 0)
        throw std::runtime_error("Cannot enable TCP_NODELAY");
}

inline void sendAll(int fd, const void *src, size_t len) {
    auto p = static_cast<const unsigned char*>(src);
    while (len) {
        ssize_t n = ::write(fd,p,len);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) throw std::runtime_error("Send failed");
        p+=n;
        len-=n;
    }
}
inline bool receive(int fd, void *dst, size_t len, bool allowEnd=false) {
    auto p = static_cast<unsigned char*>(dst);
    while (len) {
        ssize_t n = ::read(fd,p,len);
        if (n<0 && errno==EINTR) continue;
        if (!n && allowEnd && p==dst) return false;
        if (n<=0) throw std::runtime_error("Truncated message");
        p+=n;
        len-=n;
    }
    return true;
}
}
