#pragma once
// One loopback connection per experiment. Redis contains only a random session hash.
void serve(int port, int redisPort);
struct redisContext;
void serveSession(int fd, redisContext *db);
