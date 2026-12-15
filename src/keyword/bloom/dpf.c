// Byte-packed DPF selectors for the Bloom filter.
#include "dpf.h"
#include "../dpf_core.h"

static int byteDepth(uint32_t bits) {
    size_t bytes = ((size_t)bits + 7) / 8;
    int depth = 1;
    while (((size_t)1 << depth) < bytes) ++depth;
    return depth;
}

size_t selectorKeyBytes(uint32_t bits) {
    return DPF_HEADER + byteDepth(bits) * DPF_LAYER + 1;
}

int makeSelector(uint32_t bits, uint32_t index, unsigned char **a, unsigned char **b) {
    if (index >= bits) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t mask = 0x80u >> (index % 8);
    int ok = dpf_pair(ctx, byteDepth(bits), index/8, &mask, 8, a, b);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

int selectBitShare(const unsigned char *key, const uint8_t *ciphertext,
                   uint32_t bits, uint8_t *answer) {
    if (!key || !ciphertext || !bits || !answer) return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    int depth = byteDepth(bits);
    size_t bytes = ((size_t)bits + 7) / 8;
    // GF(2) inner product over the whole row. No query index on the server.
    uint8_t acc = 0;
    for (size_t x = 0; x < bytes; ++x) {
        uint8_t selector;
        if (!dpf_eval(ctx, depth, key, x, &selector, 8)) {
            EVP_CIPHER_CTX_free(ctx);
            return -1;
        }
        acc ^= selector & ciphertext[x];
    }
    EVP_CIPHER_CTX_free(ctx);
    *answer = __builtin_parity(acc);
    return 0;
}

// Same tree and correction words as dpf_eval. Walk each prefix once, keeping
// only the path to the current leaf. Ignore leaves beyond the physical row.
static int expandPrefix(EVP_CIPHER_CTX *ctx, DpfNode node, const uint8_t *cw,
                        int depth, size_t count, uint8_t *out) {
    if (!depth) {
        if (!dpf_stream(ctx, node.seed, 1, out, 1)) return 0;
        *out ^= cw[0] & (uint8_t)(0u - node.t);
        return 1;
    }
    DpfNode child[2];
    if (!dpf_expand(ctx, node.seed, child)) return 0;
    size_t half = (size_t)1 << (depth - 1);
    const uint8_t *next = cw + DPF_LAYER;
    if (!expandPrefix(ctx, dpf_descend(node, child[0], cw, 0), next,
                      depth - 1, count < half ? count : half, out)) return 0;
    return count <= half ||
           expandPrefix(ctx, dpf_descend(node, child[1], cw, 1), next,
                        depth - 1, count - half, out + half);
}

int expandSelector(const unsigned char *key, uint32_t bits, uint8_t *out) {
    if (!bits || !key || !out || key[0] != byteDepth(bits) || dpf_width(key) != 8)
        return -1;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;
    DpfNode root;
    memcpy(&root.seed, key + 1, sizeof root.seed);
    root.t = key[17];
    int ok = expandPrefix(ctx, root, key + DPF_HEADER, key[0], ((size_t)bits+7)/8, out);
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}
