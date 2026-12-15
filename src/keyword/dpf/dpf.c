#include "dpf.h"
#include "../dpf_core.h"

void genDPF(EVP_CIPHER_CTX *ctx, int depth, uint128_t index, Bitmap *data,
            unsigned char **k0, unsigned char **k1) {
    dpf_pair(ctx, depth, index, data ? data->data : NULL,
             data ? data->bitSize : 0, k0, k1);
}

Bitmap *evalDPF(EVP_CIPHER_CTX *ctx, int depth, unsigned char *key, uint128_t x) {
    if (!ctx || !key || !dpf_in_range(depth, x) || key[0] != depth) return NULL;
    Bitmap *out = createBitmap(dpf_width(key));
    if (!out || !dpf_eval(ctx, depth, key, x, out->data, out->bitSize)) {
        freeBitmap(out);
        return NULL;
    }
    return out;
}

// Pass a zero-initialized array of 2^depth slots. Caller owns successful results.
int evalAllDPF(EVP_CIPHER_CTX *ctx, int depth, unsigned char *key,
               Bitmap **results, int count) {
    if (!results || depth < 1 || depth > 30 || count != (1 << depth)) return 0;
    for (int i = 0; i < count; ++i) if (results[i]) return 0;
    for (int i = 0; i < count; ++i) {
        results[i] = evalDPF(ctx, depth, key, i);
        if (!results[i]) {
            while (i > 0) {
                freeBitmap(results[--i]);
                results[i] = NULL;
            }
            return 0;
        }
    }
    return 1;
}
