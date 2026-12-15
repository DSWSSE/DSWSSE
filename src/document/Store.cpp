#include "Wire.h"
#include <unistd.h>
#include <cstring>

namespace ds {
using namespace std;
namespace {
string binary(const Blob& b) { return string(b.begin(),b.end()); }

Blocks exchangeBatch(int fd, wire::Op op, const Addresses& keys, const Blocks *values=nullptr) {
    if (keys.empty() || keys.size()>BatchLimit || (values && values->size()!=keys.size()))
        throw invalid_argument("Invalid request size");
    const size_t n = keys.size();
    uint32_t header[] = {htonl(wire::Magic),htonl(op),htonl(n)};
    Blob request(sizeof header+n*(AddressBytes+(values ? CipherBytes : 0)));
    memcpy(request.data(),header,sizeof header);
    size_t pos=sizeof header;
    for (size_t i=0; i<n; ++i) {
        if (keys[i].size()!=AddressBytes || (values && values->at(i).size()!=CipherBytes))
            throw invalid_argument("Invalid request payload");
        memcpy(request.data()+pos,keys[i].data(),AddressBytes);
        pos+=AddressBytes;
        if (values) {
            memcpy(request.data()+pos,values->at(i).data(),CipherBytes);
            pos+=CipherBytes;
        }
    }
    wire::sendAll(fd,request.data(),request.size());
    uint32_t ack;
    wire::receive(fd,&ack,sizeof ack);
    if (ntohl(ack)!=n) throw runtime_error("Document server rejected batch");
    Blocks result;
    if (op==wire::Read) {
        Blob payload(n*CipherBytes);
        wire::receive(fd,payload.data(),payload.size());
        result.reserve(n);
        for (auto it=payload.begin(); it!=payload.end(); it+=CipherBytes)
            result.emplace_back(it,it+CipherBytes);
    }
    return result;
}
}

void MemoryStore::put(const Addresses& keys, const Blocks& blocks) {
    for (size_t i=0; i<keys.size(); ++i) entries[binary(keys[i])] = blocks.at(i);
}
Blocks MemoryStore::read(const Addresses& keys) {
    Blocks result;
    for (const auto& k: keys) result.push_back(entries.at(binary(k)));
    return result;
}
void MemoryStore::retire(const Addresses& keys) {
    for (const auto& k: keys) entries.erase(binary(k));
}

SocketStore::SocketStore(int port) {
    if (port<1 || port>65535) throw invalid_argument("Invalid port");
    fd = socket(AF_INET,SOCK_STREAM,0);
    if (fd<0) throw runtime_error("socket failed");
    try { wire::configureTcp(fd); }
    catch (...) { close(fd); throw; }
    sockaddr_in addr{};
    addr.sin_family=AF_INET;
    addr.sin_port=htons(port);
    addr.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    if (connect(fd,reinterpret_cast<sockaddr*>(&addr),sizeof addr)<0) {
        close(fd);
        throw runtime_error("Cannot connect to document server. Start build/server or use --memory.");
    }
}
SocketStore::~SocketStore() { close(fd); }
void SocketStore::put(const Addresses& k,const Blocks& b) { exchangeBatch(fd,wire::Put,k,&b); }
Blocks SocketStore::read(const Addresses& k) { return exchangeBatch(fd,wire::Read,k); }
void SocketStore::retire(const Addresses& k) { exchangeBatch(fd,wire::Retire,k); }
}
