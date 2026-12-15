#include <csignal>
#include "Server.h"
#include "Client.h"
#include <hiredis/hiredis.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cassert>
#include <future>

int main(int argc,char **argv) {
    std::signal(SIGPIPE,SIG_IGN);
    if (argc!=3) return 1;
    const int ackDelayMs=std::stoi(argv[2]);
    int pair[2];
    if (socketpair(AF_UNIX,SOCK_STREAM,0,pair)) return 1;
    auto session=std::async(std::launch::async,[&] {
        std::unique_ptr<redisContext,decltype(&redisFree)> db(redisConnectFd(std::stoi(argv[1])),redisFree);
        try { serveSession(pair[0],db.get()); }
        catch (...) { close(pair[0]); throw; }
        close(pair[0]);
    });
    {
        auto store=ds::SocketStore::adopt(pair[1]);
        std::string body(1024,'\0');
        std::vector<Document> docs(300,Document({"a","z"},true,body));
        docs.resize(600,Document({"b"},true,"other"));
        ds::Settings settings;
        settings.keywordsPerFilter=1;
        ds::Client client(store,docs,settings);
        assert(client.columnCount()==900 && client.chunks()==900);
        for (auto word: {"a","b","z"}) {
            auto r=client.search(word);
            assert(r.documents.size()==300 && r.stats.fetched==600);
            // The fixture holds the HSET reply after receiving the write.
            assert(r.stats.writeMs>=ackDelayMs);
            assert(r.stats.fetched==r.stats.candidates-r.stats.hits+r.stats.padding);
            if (*word=='a') assert(!r.stats.padding);
            for (auto& m: r.documents) assert(m.body==(*word=='b'?"other":body));
        }
        client.flush();
    }
    session.get();
}
