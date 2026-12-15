#include "bloom_filter.h"
#include "dpf.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <string.h>
#include <stdlib.h>

static const uint32_t bloomFilterSzDict[][2] = {
    {1024, 1808},
    {2048, 2024},
    {4096, 2264},
    {8192, 2512},
    {16384, 2792},
    {32768, 3112},
    {65536, 3464},
    {131072, 3888},
    {262144, 4304},
    {524288, 4728},
    {1048576, 5288},
    {0, 0} // End of the size table.
};

uint32_t getOptimalBloomFilterSize(size_t count) {
    size_t i = 0;
    while (bloomFilterSzDict[i+1][0] && count > bloomFilterSzDict[i][0]) ++i;
    // Table IV gives bytes. Only the selector tree rounds its domain up.
    return bloomFilterSzDict[i][1];
}

static size_t bytesFor(uint32_t bits) { return ((size_t)bits + 7) / 8; }

static uint8_t bitAt(const uint8_t *bytes, uint32_t i) {
    return (bytes[i/8] >> (7 - i%8)) & 1;
}

// Hash 0x0000 || keyword with SHA-256. Number bits most significant first.
int bloomIndexes(uint32_t out[], const char *word, uint32_t bits) {
    if (!out || !word || !bits) return -1;
    uint8_t digest[32], prefix[2] = {0};
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) &&
             EVP_DigestUpdate(ctx, prefix, 2) && EVP_DigestUpdate(ctx, word, strlen(word)) &&
             EVP_DigestFinal_ex(ctx, digest, NULL);
    EVP_MD_CTX_free(ctx);
    if (!ok) return -1;
    for (int k = 0; k < BLOOM_FILTER_K; ++k) {
        uint32_t hash = 0;
        for (int j = 0; j < 4; ++j) hash = (hash << 8) | digest[4*k+j];
        out[k] = hash % bits;
    }
    return 0;
}

int generateBloomFilter(uint8_t *bf, const char *words[], size_t n, uint32_t bits) {
    if (!bf || !bits || (n && !words)) return -1;
    memset(bf, 0, bytesFor(bits));
    uint32_t idx[BLOOM_FILTER_K];
    for (size_t i = 0; i < n; ++i) {
        if (bloomIndexes(idx, words[i], bits)) return -1;
        for (int k = 0; k < BLOOM_FILTER_K; ++k)
            bf[idx[k]/8] |= 0x80u >> (idx[k]%8);
    }
    return 0;
}

int checkKeyword(const uint8_t *bf, uint32_t bits, const char *word) {
    uint32_t idx[BLOOM_FILTER_K];
    if (!bf || bloomIndexes(idx, word, bits)) return -1;
    for (int k = 0; k < BLOOM_FILTER_K; ++k)
        if (!bitAt(bf, idx[k])) return 0;
    return 1;
}

int generateBloomKeys(BloomClient *c) {
    return c && RAND_bytes(c->maskKey, sizeof c->maskKey) == 1 ? 0 : -1;
}

// The index uses a native-endian 64-bit counter followed by zeroes.
static void maskInput(uint8_t in[16], uint32_t column, uint32_t block) {
    uint64_t counter = ((uint64_t)column << 32) | block;
    memcpy(in, &counter, sizeof counter);
    memset(in + sizeof counter, 0, 16 - sizeof counter);
}

static int maskBlock(const BloomClient *c, uint32_t block, uint8_t out[16]) {
    uint8_t in[16];
    maskInput(in, c->docId, block);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int len;
    int ok = ctx && EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, c->maskKey, NULL) &&
             EVP_CIPHER_CTX_set_padding(ctx, 0) &&
             EVP_EncryptUpdate(ctx, out, &len, in, sizeof in) && len == 16;
    EVP_CIPHER_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int maskRow(const BloomClient *c, uint8_t *row) {
    size_t bytes = bytesFor(c->bloomFilterSz);
    for (size_t i = 0; i < bytes; i += 16) {
        uint8_t mask[16];
        if (maskBlock(c, i/16, mask)) return -1;
        for (size_t j = 0; j < 16 && i+j < bytes; ++j) row[i+j] ^= mask[j];
    }
    return 0;
}

int maskBloomFilter(const BloomClient *c, uint8_t *bf, size_t capacity) {
    if (!c || !bf || !c->bloomFilterSz || capacity < bytesFor(c->bloomFilterSz)) return -1;
    return maskRow(c, bf);
}

int encryptBloomFilter(const BloomClient *c, const char *words[], size_t n,
                       uint8_t *encrypted, size_t capacity) {
    if (!c || capacity < bytesFor(c->bloomFilterSz) ||
        generateBloomFilter(encrypted, words, n, c->bloomFilterSz)) return -1;
    return maskRow(c, encrypted);
}

static int validRow(const ServerStorage *row) {
    return row && row->encrypted_bf && row->bloomFilterSz &&
           row->bytes >= bytesFor(row->bloomFilterSz);
}

// Reference decryption for testing only.
int decryptBloomFilter(const BloomClient *c, const ServerStorage *row,
                       uint8_t *plain, size_t capacity) {
    if (!c || !plain || !validRow(row) || row->bloomFilterSz != c->bloomFilterSz ||
        capacity < bytesFor(c->bloomFilterSz)) return -1;
    memcpy(plain, row->encrypted_bf, bytesFor(c->bloomFilterSz));
    return maskRow(c, plain);
}

void freeDPFContext(QueryContext *q) {
    if (!q) return;
    for (int p = 0; p < 2; ++p)
        for (int i = 0; i < BLOOM_FILTER_K; ++i) free(q->dpf_keys[p][i]);
    *q = (QueryContext){0};
}

int generateDPFKeys(QueryContext *q, uint32_t bits, const char *word) {
    if (!q) return -1;
    *q = (QueryContext){.bits=bits};
    if (bloomIndexes(q->indexes, word, bits)) return -1;
    for (int i = 0; i < BLOOM_FILTER_K; ++i) {
        if (makeSelector(bits, q->indexes[i], &q->dpf_keys[0][i], &q->dpf_keys[1][i])) {
            freeDPFContext(q);
            return -1;
        }
    }
    return 0;
}

int serverProcessQuery(const ServerStorage *row, unsigned char *const keys[],
                       uint8_t response[BLOOM_FILTER_K]) {
    if (!validRow(row) || !keys || !response) return -1;
    for (int i = 0; i < BLOOM_FILTER_K; ++i)
        if (selectBitShare(keys[i], row->encrypted_bf, row->bloomFilterSz,
                           &response[i])) return -1;
    return 0;
}

int clientProcessResponses(const uint8_t a[], const uint8_t b[],
                           const QueryContext *q, const BloomClient *c) {
    if (!a || !b || !q || !c || q->bits != c->bloomFilterSz) return -1;
    int found = 1;
    for (int i = 0; i < BLOOM_FILTER_K; ++i) {
        uint32_t idx = q->indexes[i];
        uint8_t mask[16];
        if (idx >= q->bits || a[i] > 1 || b[i] > 1 || maskBlock(c, idx/128, mask))
            return -1;
        found &= a[i] ^ b[i] ^ bitAt(mask, idx%128);
    }
    return found;
}

// Pack the selected MSB-first mask bit from up to eight AES blocks in
// the same LSB-first column order as the replies from serverProcessBatch.
static uint8_t packMask(uint8_t masks[][16], size_t n, uint32_t bit) {
    unsigned packed = 0;
    for (size_t i = 0; i < 8 && i < n; ++i)
        packed |= (unsigned)bitAt(masks[i], bit) << i;
    return (uint8_t)packed;
}

typedef struct {
    uint32_t index;
    size_t slot;
} MaskSlot;

struct BloomMerge {
    EVP_CIPHER_CTX *ctx;
    MaskSlot *order;
    size_t capacity;
};

BloomMerge *createBloomMerge(void) {
    BloomMerge *w = calloc(1,sizeof *w);
    if (!w) return NULL;
    w->ctx = EVP_CIPHER_CTX_new();
    if (!w->ctx) { free(w); return NULL; }
    return w;
}

void freeBloomMerge(BloomMerge *w) {
    if (!w) return;
    EVP_CIPHER_CTX_free(w->ctx);
    free(w->order);
    free(w);
}

static int byIndex(const void *a, const void *b) {
    uint32_t x = ((const MaskSlot *)a)->index, y = ((const MaskSlot *)b)->index;
    return (x > y) - (x < y);
}

int mergeSharedQueries(BloomMerge *work, const BloomClient *base, size_t count,
                       const QueryContext *queries, size_t words,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *out, size_t capacity) {
    if (!work || !work->ctx || !base || !queries || !a || !b || !out ||
        !count || count > UINT32_MAX || !words || !base->bloomFilterSz ||
        words > SIZE_MAX / BLOOM_FILTER_K / sizeof(MaskSlot)) return -1;
    const size_t stride = count/8 + (count%8 != 0);
    const size_t slots = words * BLOOM_FILTER_K;
    if (stride > capacity/words || stride > replyBytes/slots) return -1;
    if (slots > work->capacity) {
        MaskSlot *order = realloc(work->order,slots*sizeof *order);
        if (!order) return -1;
        work->order = order;
        work->capacity = slots;
    }
    MaskSlot *order = work->order;
    for (size_t i = 0; i < slots; ++i) {
        const QueryContext *q = queries + i/BLOOM_FILTER_K;
        uint32_t idx = q->indexes[i%BLOOM_FILTER_K];
        if (q->bits != base->bloomFilterSz || idx >= q->bits) return -1;
        order[i] = (MaskSlot){idx,i};
    }
    qsort(order,slots,sizeof *order,byIndex);

    enum { TILE = 256 };
    uint8_t input[TILE][16], masks[TILE][16];
    EVP_CIPHER_CTX *ctx = work->ctx;
    int rc = -1;
    if (!EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, base->maskKey, NULL) ||
        !EVP_CIPHER_CTX_set_padding(ctx, 0)) goto done;
    memset(out, 0xff, stride*words);
    // All words use this same column key. Generate each block once, then
    // apply each bit to its own response slot, including duplicate hashes.
    for (size_t first = 0, end; first < slots; first = end) {
        uint32_t block = order[first].index/128;
        end = first+1;
        while (end < slots && order[end].index/128 == block) ++end;
        for (size_t start = 0; start < count; ) {
            size_t n = count-start < TILE ? count-start : TILE;
            for (size_t j = 0; j < n; ++j)
                maskInput(input[j], (uint32_t)(start+j), block);
            int len, bytes = (int)(16*n);
            if (!EVP_EncryptUpdate(ctx, (uint8_t *)masks, &len, (const uint8_t *)input, bytes)
                || len != bytes) goto done;
            for (size_t i = first; i < end; ++i) {
                size_t slot = order[i].slot;
                size_t src = slot*stride + start/8;
                uint8_t *dst = out + (slot/BLOOM_FILTER_K)*stride + start/8;
                uint32_t bit = order[i].index%128;
                for (size_t j = 0; j < n; j += 8)
                    dst[j/8] &= a[src+j/8] ^ b[src+j/8] ^ packMask(masks+j,n-j,bit);
            }
            start += n;
        }
    }
    int tail;
    if (!EVP_EncryptFinal_ex(ctx, masks[0], &tail) || tail) goto done;
    if (count%8)
        for (size_t i = 1; i <= words; ++i) out[i*stride-1] &= (1u << (count%8))-1;
    rc = 0;
done:
    OPENSSL_cleanse(masks, sizeof masks);
    EVP_CIPHER_CTX_reset(ctx);
    return rc;
}

int mergeSharedColumns(const BloomClient *base, size_t count, const QueryContext *q,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *out, size_t capacity) {
    MaskSlot order[BLOOM_FILTER_K];
    BloomMerge work = {EVP_CIPHER_CTX_new(), order, BLOOM_FILTER_K};
    int rc = mergeSharedQueries(&work,base,count,q,1,a,b,replyBytes,out,capacity);
    EVP_CIPHER_CTX_free(work.ctx);
    return rc;
}
