// Shared two-party XOR DPF for the local experiments. Keys are opaque,
// process-local buffers. Never interpret an untrusted byte string as a key.
#ifndef DSWSSE_DPF_CORE_H
#define DSWSSE_DPF_CORE_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

typedef unsigned __int128 DpfSeed;
typedef struct {
    DpfSeed seed;
    unsigned char t;
} DpfNode;

// Header: depth, seed, party, output bits. Then one correction per
// level (16-byte seed and two control bits), followed by the leaf mask.
enum { DPF_HEADER = 22, DPF_LAYER = 18 };

static inline uint32_t dpf_width(const unsigned char *key) {
    uint32_t bits;
    memcpy(&bits, key + 18, sizeof bits);
    return bits;
}

static inline int dpf_in_range(int depth, DpfSeed x) {
    return depth >= 1 && depth <= 128 && (depth == 128 || (x >> depth) == 0);
}

// AES-CTR with separate counter ranges for tree expansion and leaf output.
static inline int dpf_stream(EVP_CIPHER_CTX *ctx, DpfSeed seed, int leaf,
                             unsigned char *out, int len) {
    unsigned char iv[16] = {0};
    iv[0] = leaf;
    int wrote;
    memset(out, 0, len);
    // Keep the initialized cipher provider, but reset both key and IV for every node.
    const EVP_CIPHER *cipher = EVP_CIPHER_CTX_cipher(ctx);
    int reuse = cipher && EVP_CIPHER_nid(cipher) == NID_aes_128_ctr;
    return EVP_EncryptInit_ex(ctx, reuse ? NULL : EVP_aes_128_ctr(), NULL,
                              (unsigned char *)&seed, iv) == 1 &&
           EVP_EncryptUpdate(ctx, out, &wrote, out, len) == 1 && wrote == len;
}

static inline int dpf_expand(EVP_CIPHER_CTX *ctx, DpfSeed seed, DpfNode child[2]) {
    DpfSeed raw[2];
    if (!dpf_stream(ctx, seed, 0, (unsigned char *)raw, sizeof raw)) return 0;
    for (int i = 0; i < 2; ++i) {
        child[i].t = raw[i] & 1;
        child[i].seed = raw[i] ^ child[i].t;
    }
    return 1;
}

static inline DpfNode dpf_descend(DpfNode parent, DpfNode child,
                                   const unsigned char *cw, int bit) {
    DpfSeed mask;
    memcpy(&mask, cw, sizeof mask);
    if (parent.t) {
        child.seed ^= mask;
        child.t ^= cw[16 + bit];
    }
    return child;
}

static inline int dpf_pair(EVP_CIPHER_CTX *ctx, int depth, DpfSeed alpha,
                           const unsigned char *data, uint32_t bits,
                           unsigned char **left, unsigned char **right) {
    if (!left || !right || left == right) return 0;
    *left = *right = NULL;
    if (!ctx || !data || !bits || bits > INT_MAX || !dpf_in_range(depth, alpha))
        return 0;
    int bytes = (bits + 7u) / 8;
    size_t tail = DPF_HEADER + depth * DPF_LAYER;
    unsigned char *key[2] = {malloc(tail + bytes), malloc(tail + bytes)};
    if (!key[0] || !key[1]) goto fail;
    DpfNode node[2];
    for (int p = 0; p < 2; ++p) {
        if (RAND_bytes((unsigned char *)&node[p].seed, 16) != 1) goto fail;
        node[p].t = p;
        key[p][0] = depth;
        memcpy(key[p] + 1, &node[p].seed, 16);
        key[p][17] = p;
        memcpy(key[p] + 18, &bits, sizeof bits);
    }
    for (int i = 0; i < depth; ++i) {
        int keep = (alpha >> (depth - i - 1)) & 1;
        DpfNode child[2][2];
        for (int p = 0; p < 2; ++p)
            if (!dpf_expand(ctx, node[p].seed, child[p])) goto fail;
        // Equal states on the discarded branch, opposite controls on target.
        DpfSeed mask = child[0][!keep].seed ^ child[1][!keep].seed;
        unsigned char *cw = key[0] + DPF_HEADER + i * DPF_LAYER;
        memcpy(cw, &mask, 16);
        for (int b = 0; b < 2; ++b)
            cw[16+b] = child[0][b].t ^ child[1][b].t ^ (b == keep);
        for (int p = 0; p < 2; ++p)
            node[p] = dpf_descend(node[p], child[p][keep], cw, keep);
    }
    for (int p = 0; p < 2; ++p)
        if (!dpf_stream(ctx, node[p].seed, 1, key[p] + tail, bytes)) goto fail;
    for (int j = 0; j < bytes; ++j)
        key[0][tail+j] ^= data[j] ^ key[1][tail+j];
    memcpy(key[1] + DPF_HEADER, key[0] + DPF_HEADER, tail + bytes - DPF_HEADER);
    *left = key[0];
    *right = key[1];
    return 1;
fail:
    free(key[0]);
    free(key[1]);
    return 0;
}

static inline int dpf_eval(EVP_CIPHER_CTX *ctx, int depth, const unsigned char *key,
                           DpfSeed x, unsigned char *out, uint32_t bits) {
    if (!ctx || !key || !out || !bits || bits > INT_MAX ||
        !dpf_in_range(depth, x) || key[0] != depth || dpf_width(key) != bits) return 0;
    DpfNode node;
    memcpy(&node.seed, key + 1, 16);
    node.t = key[17];
    const unsigned char *cw = key + DPF_HEADER;
    for (int i = depth - 1; i >= 0; --i, cw += DPF_LAYER) {
        int bit = (x >> i) & 1;
        DpfNode child[2];
        if (!dpf_expand(ctx, node.seed, child)) return 0;
        node = dpf_descend(node, child[bit], cw, bit);
    }
    int bytes = (bits + 7u) / 8;
    if (!dpf_stream(ctx, node.seed, 1, out, bytes)) return 0;
    if (node.t)
        for (int j = 0; j < bytes; ++j) out[j] ^= cw[j];
    if (bits % 8) out[bytes-1] &= (1u << (bits % 8)) - 1;
    return 1;
}
#endif
