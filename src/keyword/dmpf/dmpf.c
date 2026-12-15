#include "dmpf.h"
#include <stdlib.h>
#include <string.h>

void freeDMPFKey(DMPFKey *key) {
    if (!key) return;
    if (key->dpfKeys)
        for (uint32_t i = 0; i < key->route.numBuckets; ++i) free(key->dpfKeys[i]);
    free(key->dpfKeys);
    free(key);
}

static CuckooHashTable *place(const uint32_t *alphas, uint32_t count, int depth,
                              uint8_t kappa, uint32_t buckets) {
    for (int attempt = 0; attempt < 8; ++attempt) {
        CuckooHashTable *t = initCuckooHashTable(kappa, buckets, 1u << depth);
        if (!t) return NULL;
        uint32_t i = 0;
        for (; i < count; ++i) {
            // Store an index locally so payloads need not fit in a hash bucket.
            uint8_t ref[16] = {0};
            memcpy(ref, &i, sizeof i);
            if (!insert(t, alphas[i], ref)) break;
        }
        if (i == count) return t;
        freeCuckooHashTable(t);
    }
    return NULL;
}

int genDMPFKeys(const uint32_t *alphas, Bitmap *const *betas, uint32_t count,
                int depth, uint8_t kappa, uint32_t buckets,
                DMPFKey **left, DMPFKey **right) {
    if (!left || !right || left == right) return 0;
    *left = *right = NULL;
    if (!alphas || !betas || !count || count > buckets || depth < 1 || depth > 31)
        return 0;
    for (uint32_t i = 0; i < count; ++i)
        if (alphas[i] >= (1u << depth) || !betas[i] || !betas[i]->data ||
            betas[i]->bitSize != betas[0]->bitSize) return 0;

    CuckooHashTable *t = place(alphas, count, depth, kappa, buckets);
    if (!t) return 0;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    Bitmap *zero = createBitmap(betas[0]->bitSize);
    DMPFKey *key[2] = {NULL, NULL};
    int ok = 0;
    if (!ctx || !zero) goto done;
    for (int p = 0; p < 2; ++p) {
        key[p] = calloc(1, sizeof *key[p]);
        if (!key[p]) goto done;
        key[p]->route = t->route;
        key[p]->domainSize = depth;
        key[p]->outputBits = zero->bitSize;
        key[p]->dpfKeys = calloc(buckets, sizeof(unsigned char *));
        if (!key[p]->dpfKeys) goto done;
    }
    for (uint32_t i = 0; i < buckets; ++i) {
        Bucket *b = &t->buckets[i];
        uint32_t ref;
        memcpy(&ref, b->beta, sizeof ref);
        genDPF(ctx, depth, b->alpha, b->isUsed ? betas[ref] : zero,
               &key[0]->dpfKeys[i], &key[1]->dpfKeys[i]);
        if (!key[0]->dpfKeys[i] || !key[1]->dpfKeys[i]) goto done;
    }
    *left = key[0];
    *right = key[1];
    ok = 1;
done:
    if (!ok) {
        freeDMPFKey(key[0]);
        freeDMPFKey(key[1]);
    }
    EVP_CIPHER_CTX_free(ctx);
    freeBitmap(zero);
    freeCuckooHashTable(t);
    return ok;
}

Bitmap *evalDMPF(const DMPFKey *key, uint32_t x) {
    CandidateBucket candidates[MAX_KAPPA];
    if (!key || !routeBuckets(&key->route, x, candidates)) return NULL;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return NULL;
    Bitmap *out = createBitmap(key->outputBits);
    for (int i = 0; out && i < key->route.kappa; ++i) {
        unsigned char *k = key->dpfKeys[candidates[i].position];
        Bitmap *part = evalDPF(ctx, key->domainSize, k, x);
        if (!part || part->bitSize != out->bitSize) {
            freeBitmap(out);
            out = NULL;
        } else {
            xorBitmaps(out, part);
        }
        freeBitmap(part);
    }
    EVP_CIPHER_CTX_free(ctx);
    return out;
}
