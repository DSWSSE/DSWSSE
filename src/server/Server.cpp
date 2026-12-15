#include <csignal>
#include "Server.h"
#include "Wire.h"
#include <hiredis/hiredis.h>
#include <unistd.h>
#include <openssl/rand.h>
#include <iostream>
#include <memory>

using namespace std;
using namespace ds;
namespace {
struct FD {
    int fd;
    ~FD() { if (fd>=0) close(fd); }
};
}

void serve(int port,int redisPort) {
    if (port<1 || port>65535 || redisPort<1 || redisPort>65535) throw invalid_argument("Bad port");
    unique_ptr<redisContext,decltype(&redisFree)> db(redisConnect("127.0.0.1",redisPort),redisFree);
    if (!db || db->err) throw runtime_error("Cannot connect to Redis");
    FD listener{socket(AF_INET,SOCK_STREAM,0)};
    int reuse=1;
    setsockopt(listener.fd,SOL_SOCKET,SO_REUSEADDR,&reuse,sizeof reuse);
    sockaddr_in address{};
    address.sin_family=AF_INET;
    address.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    address.sin_port=htons(port);
    if (bind(listener.fd,reinterpret_cast<sockaddr*>(&address),sizeof address)<0 ||
        listen(listener.fd,1)<0) throw runtime_error("Cannot listen on document port");
    cout<<"Ready on 127.0.0.1:"<<port<<endl;
    FD peer{accept(listener.fd,nullptr,nullptr)};
    if (peer.fd<0) throw runtime_error("accept failed");
    wire::configureTcp(peer.fd);
    serveSession(peer.fd,db.get());
}

int main(int argc,char **argv) {
    std::signal(SIGPIPE,SIG_IGN);
    try { serve(argc>1?stoi(argv[1]):59090,argc>2?stoi(argv[2]):6379); }
    catch (const exception& e) { cerr<<e.what()<<'\n'; return 1; }
}
