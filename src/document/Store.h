#pragma once
#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace ds {
using Blob = std::vector<unsigned char>;
using Addresses = std::vector<Blob>;
using Blocks = std::vector<Blob>;
constexpr size_t AddressBytes = 16;
constexpr size_t PlainBytes = 1024;
constexpr size_t CipherBytes = PlainBytes + 12 + 16;
constexpr size_t BatchLimit = 512;

// A session owns its encrypted blocks. A successful put acknowledges the batch.
// Reads do not remove the server copy until all returned blocks are authenticated.
class Store {
public:
    virtual ~Store() = default;
    virtual void put(const Addresses&, const Blocks&) = 0;
    virtual Blocks read(const Addresses&) = 0;
    virtual void retire(const Addresses&) = 0;
};

class MemoryStore : public Store {
    std::unordered_map<std::string, Blob> entries;
public:
    void put(const Addresses&, const Blocks&) override;
    Blocks read(const Addresses&) override;
    void retire(const Addresses&) override;
    size_t size() const { return entries.size(); }
};

class SocketStore final : public Store {
    int fd;
    struct Connected {};
    SocketStore(int socket, Connected) : fd(socket) {}
public:
    explicit SocketStore(int port);
    // Takes ownership of an already connected stream.
    static SocketStore adopt(int socket) { return SocketStore(socket,Connected{}); }
    ~SocketStore();
    SocketStore(const SocketStore&) = delete;
    SocketStore& operator=(const SocketStore&) = delete;
    void put(const Addresses&, const Blocks&) override;
    Blocks read(const Addresses&) override;
    void retire(const Addresses&) override;
};
}
