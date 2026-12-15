#include "cuckoo_hash.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>

CuckooHashTable *initCuckooHashTable(uint8_t kappa, uint32_t count, uint32_t domain) {
    if (!domain || !kappa || kappa > MAX_KAPPA || kappa > count) return NULL;
    CuckooHashTable *table = calloc(1, sizeof *table);
    if (!table) return NULL;
    table->route = (Routing){.kappa=kappa, .numBuckets=count, .n=domain};
    table->buckets = calloc(count, sizeof(Bucket));
    if (!table->buckets || RAND_bytes(table->route.aesRawKey, 16) != 1) {
        freeCuckooHashTable(table);
        return NULL;
    }
    return table;
}

int routeBuckets(const Routing *r, uint32_t x, CandidateBucket *out) {
    if (!r) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, r->aesRawKey, NULL) &&
             routeWithContext(r, x, out, ctx);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

int routeWithContext(const Routing *r, uint32_t x, CandidateBucket *out, EVP_CIPHER_CTX *ctx) {
    if (!ctx || !r || !out || x >= r->n || !r->kappa || r->kappa > MAX_KAPPA ||
        r->numBuckets < r->kappa) return 0;
    unsigned char block[16] = {0}, encrypted[32];
    memcpy(block, &x, sizeof x);
    int len;
    if (!EVP_EncryptUpdate(ctx, encrypted, &len, block, sizeof block) || len != 16) return 0;
    for (int i = 0; i < r->kappa; ++i) {
        uint32_t h;
        memcpy(&h, encrypted + 4*i, 4);
        h %= r->numBuckets;
        // Distinct candidates prevent cancelling the same share twice.
        for (int j = 0; j < i; ++j) {
            if (h == out[j].position) {
                h = (h + 1) % r->numBuckets;
                j = -1;
            }
        }
        out[i].position = h;
    }
    return 1;
}

int getCandidateBuckets(const CuckooHashTable *table, uint32_t x, CandidateBucket *out) {
    return table && routeBuckets(&table->route, x, out);
}

// Search for an empty bucket before moving anything. Each bucket is visited
// at most once. On failure the table is unchanged and the caller can reseed.
int insert(CuckooHashTable *t, uint32_t alpha, const uint8_t beta[16]) {
    CandidateBucket candidates[MAX_KAPPA];
    if (!beta || !getCandidateBuckets(t, alpha, candidates)) return 0;
    Bucket item = {.alpha=alpha, .isUsed=1};
    memcpy(item.beta, beta, sizeof item.beta);
    uint32_t count = t->route.numBuckets;
    uint32_t empty = count;
    for (int i = 0; i < t->route.kappa; ++i) {
        uint32_t pos = candidates[i].position;
        if (!t->buckets[pos].isUsed) empty = pos;
        else if (t->buckets[pos].alpha == alpha) return 0;
    }
    if (empty != count) {
        t->buckets[empty] = item;
        return 1;
    }
    uint32_t *parent = calloc(count, sizeof *parent);
    uint32_t *queue = calloc(count, sizeof *queue);
    int ok = 0;
    if (!parent || !queue) goto done;
    for (uint32_t i = 0; i < count; ++i) parent[i] = count;
    size_t tail = 0;
    for (int i = 0; i < t->route.kappa; ++i) {
        uint32_t pos = candidates[i].position;
        queue[tail++] = parent[pos] = pos;
    }
    for (size_t head = 0; head < tail; ++head) {
        uint32_t pos = queue[head];
        if (!t->buckets[pos].isUsed) {
            while (parent[pos] != pos) {
                t->buckets[pos] = t->buckets[parent[pos]];
                pos = parent[pos];
            }
            t->buckets[pos] = item;
            ok = 1;
            break;
        }
        if (!getCandidateBuckets(t, t->buckets[pos].alpha, candidates)) goto done;
        for (int i = 0; i < t->route.kappa; ++i) {
            uint32_t next = candidates[i].position;
            if (parent[next] == count) {
                parent[next] = pos;
                queue[tail++] = next;
            }
        }
    }
done:
    free(parent);
    free(queue);
    return ok;
}

void freeCuckooHashTable(CuckooHashTable *t) {
    if (t) free(t->buckets);
    free(t);
}
