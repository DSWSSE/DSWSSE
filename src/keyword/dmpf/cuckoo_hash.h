#ifndef CUCKOO_HASH_H
#define CUCKOO_HASH_H
#include <stdint.h>
#include <openssl/evp.h>
#define MAX_KAPPA 3

typedef struct {
    uint32_t alpha;
    uint8_t beta[16];
    int isUsed;
} Bucket;

typedef struct { uint32_t position; } CandidateBucket;

// Only the routing parameters are needed to evaluate a DMPF share.
typedef struct {
    uint8_t kappa;
    uint32_t numBuckets;
    uint32_t n;
    uint8_t aesRawKey[16];
} Routing;

typedef struct {
    Routing route;
    Bucket *buckets;
} CuckooHashTable;

CuckooHashTable *initCuckooHashTable(uint8_t kappa, uint32_t numBuckets, uint32_t inputDomain);
int insert(CuckooHashTable *table, uint32_t alpha, const uint8_t beta[16]);
// ctx must be initialized for AES-128-ECB with route->aesRawKey.
int routeWithContext(const Routing *route, uint32_t x, CandidateBucket *out, EVP_CIPHER_CTX *ctx);
int routeBuckets(const Routing *route, uint32_t x, CandidateBucket *out);
int getCandidateBuckets(const CuckooHashTable *table, uint32_t x, CandidateBucket *out);
void freeCuckooHashTable(CuckooHashTable *table);
#endif
