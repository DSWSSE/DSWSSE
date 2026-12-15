#include "Server.h"
#include "Wire.h"
#include <hiredis/hiredis.h>
#include <openssl/rand.h>
#include <memory>
#include <cstring>

using namespace std;
using namespace ds;
namespace {
using Reply = unique_ptr<redisReply,decltype(&freeReplyObject)>;

void session(int fd, redisContext *db, const string& name) {
    uint32_t header[3];
    while (wire::receive(fd,header,sizeof header,true)) {
        auto op = ntohl(header[1]);
        size_t n = ntohl(header[2]);
        if (ntohl(header[0])!=wire::Magic || !n || n>BatchLimit || op>wire::Retire)
            throw runtime_error("Invalid protocol or batch");
        size_t step = AddressBytes+(op==wire::Put ? CipherBytes : 0);
        Blob payload(n*step);
        wire::receive(fd,payload.data(),payload.size());
        const char *command = op==wire::Read ? "HMGET" : op==wire::Put ? "HSET" : "HDEL";
        vector<const char*> argv{command,name.data()};
        vector<size_t> sizes{char_traits<char>::length(command),name.size()};
        for (size_t i=0; i<n; ++i) {
            auto p = reinterpret_cast<const char*>(payload.data()+i*step);
            argv.push_back(p);
            sizes.push_back(AddressBytes);
            if (op==wire::Put) {
                argv.push_back(p+AddressBytes);
                sizes.push_back(CipherBytes);
            }
        }
        Reply result(static_cast<redisReply*>(redisCommandArgv(db,argv.size(),argv.data(),sizes.data())),
                     freeReplyObject);
        if (!result) throw runtime_error("Redis connection failed");
        Blob reply(sizeof header[2]);
        memcpy(reply.data(),&header[2],reply.size());
        if (op==wire::Read) {
            if (result->type!=REDIS_REPLY_ARRAY || result->elements!=n)
                throw runtime_error("Redis read failed");
            reply.reserve(reply.size()+n*CipherBytes);
            for (size_t i=0; i<n; ++i) {
                auto item = result->element[i];
                if (item->type!=REDIS_REPLY_STRING || item->len!=CipherBytes)
                    throw runtime_error("Missing or invalid block");
                reply.insert(reply.end(),item->str,item->str+item->len);
            }
        } else if (result->type!=REDIS_REPLY_INTEGER ||
                   (op==wire::Retire && result->integer!=static_cast<long long>(n))) {
            throw runtime_error("Redis did not confirm batch");
        }
        wire::sendAll(fd,reply.data(),reply.size());
    }
}
}

void serveSession(int fd, redisContext *db) {
    unsigned char random[16];
    if (RAND_bytes(random,sizeof random)!=1) throw runtime_error("Session ID failed");
    string name="dswsse:session:";
    for (unsigned char b: random) {
        const char *hex="0123456789abcdef";
        name+=hex[b>>4]; name+=hex[b&15];
    }
    auto cleanup=[&](){
        return Reply(static_cast<redisReply*>(redisCommand(db,"DEL %s",name.c_str())),freeReplyObject);
    };
    try { session(fd,db,name); }
    catch (...) { cleanup(); throw; }
    auto result=cleanup();
    if (!result || result->type!=REDIS_REPLY_INTEGER) throw runtime_error("Session cleanup failed");
}
