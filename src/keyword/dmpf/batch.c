#include "dmpf.h"
#include "../dpf_core.h"

// Positions arrive in ascending order. Each bucket needs only the most
// recent path. Revisit its first differing edge, retaining both children.
typedef DpfNode Children[2];

struct DMPFWorkspace {
    EVP_CIPHER_CTX *ctx, *routing;
    Children *paths;
    uint32_t *last;
    uint8_t *leaf;
    size_t levels, buckets, bytes;
};

void freeDMPFWorkspace(DMPFWorkspace *w) {
    if (!w) return;
    EVP_CIPHER_CTX_free(w->ctx);
    EVP_CIPHER_CTX_free(w->routing);
    free(w->paths);
    free(w->last);
    free(w->leaf);
    free(w);
}

DMPFWorkspace *createDMPFWorkspace(void) {
    DMPFWorkspace *w = calloc(1,sizeof *w);
    if (!w) return NULL;
    w->ctx = EVP_CIPHER_CTX_new();
    w->routing = EVP_CIPHER_CTX_new();
    if (!w->ctx || !w->routing) {
        freeDMPFWorkspace(w);
        return NULL;
    }
    return w;
}

static int reserve(DMPFWorkspace *w, size_t buckets, size_t depth, size_t bytes) {
    if (buckets > SIZE_MAX / depth / sizeof(Children)) return 0;
    if (w->levels < buckets*depth) {
        Children *paths = realloc(w->paths,buckets*depth*sizeof *paths);
        if (!paths) return 0;
        w->paths = paths;
        w->levels = buckets*depth;
    }
    if (w->buckets < buckets) {
        uint32_t *last = realloc(w->last,buckets*sizeof *last);
        if (!last) return 0;
        w->last = last;
        w->buckets = buckets;
    }
    if (w->bytes < bytes) {
        uint8_t *leaf = realloc(w->leaf,bytes);
        if (!leaf) return 0;
        w->leaf = leaf;
        w->bytes = bytes;
    }
    return 1;
}

int evalDMPFWithWorkspace(DMPFWorkspace *w, const DMPFKey *key, uint32_t count,
                          uint8_t *out, size_t capacity) {
    if (!key || !out || !count || count > key->route.n) return 0;
    const int depth = key->domainSize;
    const size_t bytes = (key->outputBits + 7u) / 8;
    if (!bytes || capacity / bytes < count || depth < 1 || depth > 31) return 0;
    const Routing *route = &key->route;
    if (!w || !reserve(w,route->numBuckets,depth,bytes)) return 0;
    Children *paths = w->paths;
    uint32_t *last = w->last;
    // Reset every path before using a new key. Zero denotes no prior visit.
    memset(last,0,route->numBuckets*sizeof *last);
    uint8_t *leaf = w->leaf;
    EVP_CIPHER_CTX *ctx = w->ctx, *routing = w->routing;
    int ok = 0;
    if (!EVP_EncryptInit_ex(routing, EVP_aes_128_ecb(), NULL, route->aesRawKey, NULL))
        goto done;
    memset(out, 0, count * bytes);
    for (uint32_t x = 0; x < count; ++x, out += bytes) {
        CandidateBucket candidates[MAX_KAPPA];
        if (!routeWithContext(route, x, candidates, routing)) goto done;
        for (int i = 0; i < route->kappa; ++i) {
            uint32_t b = candidates[i].position;
            const unsigned char *k = key->dpfKeys[b];
            Children *path = paths + (size_t)b * depth;
            DpfNode node;
            memcpy(&node.seed, k + 1, 16);
            node.t = k[17];
            const unsigned char *cw = k + DPF_HEADER;
            // A first visit differs above the root. Otherwise the highest
            // differing bit identifies the first edge to take from the cache.
            uint32_t diff = last[b] ? x ^ (last[b]-1) : (1u << depth);
            for (int j = 0; j < depth; ++j, cw += DPF_LAYER) {
                int shift = depth - 1 - j;
                int bit = (x >> shift) & 1;
                DpfNode *children = path[j];
                if ((diff >> (shift+1)) &&
                    !dpf_expand(ctx, node.seed, children)) goto done;
                node = dpf_descend(node, children[bit], cw, bit);
            }
            last[b] = x+1;
            if (!dpf_stream(ctx, node.seed, 1, leaf, bytes)) goto done;
            for (size_t j = 0; j < bytes; ++j)
                out[j] ^= leaf[j] ^ (cw[j] & -node.t);
        }
        if (key->outputBits % 8) out[bytes-1] &= (1u << (key->outputBits % 8)) - 1;
    }
    ok = 1;
done:
    // Reuse capacity only. Clear key-dependent material even on failure.
    EVP_CIPHER_CTX_reset(ctx);
    EVP_CIPHER_CTX_reset(routing);
    OPENSSL_cleanse(leaf,bytes);
    OPENSSL_cleanse(paths,(size_t)route->numBuckets*depth*sizeof *paths);
    return ok;
}

int evalDMPFBatch(const DMPFKey *key, uint32_t count, uint8_t *out, size_t capacity) {
    DMPFWorkspace *w = createDMPFWorkspace();
    int ok = evalDMPFWithWorkspace(w,key,count,out,capacity);
    freeDMPFWorkspace(w);
    return ok;
}
