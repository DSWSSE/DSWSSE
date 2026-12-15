#include "bloom_filter.h"
#include "dpf.h"
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>

struct BloomMatrix {
    uint32_t bits;
    size_t count, stride, pitch;
    // BF bit r in doc d is rows[r * pitch + d/8], bit d%8.
    // Preserve unused ciphertext bits too, for exact per-party equivalence.
    uint8_t rows[];
};

static size_t byteCount(size_t n) {
    return n / 8 + (n % 8 != 0);
}

static int fits(const BloomMatrix *m, const ServerStorage *row) {
    return row && row->encrypted_bf && row->bloomFilterSz == m->bits &&
           row->bytes >= byteCount(m->bits);
}

BloomMatrix *buildBloomMatrix(const ServerStorage docs[], size_t count) {
    if (!docs || !count || !docs[0].bloomFilterSz) return NULL;
    size_t bytes = byteCount(docs[0].bloomFilterSz);
    size_t stride = byteCount(count);
    if (stride > (SIZE_MAX - sizeof(BloomMatrix)) / 8 / bytes) return NULL;
    BloomMatrix *m = malloc(sizeof *m + 8 * bytes * stride);
    if (!m) return NULL;
    m->count = count;
    m->bits = docs[0].bloomFilterSz;
    m->pitch = m->stride = stride;
    // Transpose 8 documents at a time. No data-dependent lookup tables.
    for (size_t group = 0; group < stride; ++group) {
        size_t base = group * 8;
        size_t n = count - base < 8 ? count - base : 8;
        for (size_t d = 0; d < n; ++d) {
            if (!fits(m, docs + base + d)) {
                free(m);
                return NULL;
            }
        }
        for (size_t x = 0; x < bytes; ++x) {
            uint8_t tile[8] = {0};
            for (size_t d = 0; d < n; ++d) {
                uint8_t value = docs[base+d].encrypted_bf[x];
                for (int bit = 0; bit < 8; ++bit)
                    tile[bit] |= ((value >> (7-bit)) & 1u) << d;
            }
            for (int bit = 0; bit < 8; ++bit)
                m->rows[(8*x+bit)*stride+group] = tile[bit];
        }
    }
    return m;
}

void freeBloomMatrix(BloomMatrix *m) {
    free(m);
}

// Replace an existing column with fresh ciphertext. Callers must synchronize
// updates with readers and use a new client mask for each document version.
int setBloomColumn(BloomMatrix *m, size_t doc, const ServerStorage *row) {
    if (!m || doc >= m->count || !fits(m, row)) return -1;
    unsigned shift = doc % 8;
    uint8_t clear = (uint8_t)~(1u << shift);
    size_t rows = 8 * byteCount(m->bits);
    for (size_t r = 0; r < rows; ++r) {
        uint8_t *dst = m->rows + r*m->pitch + doc/8;
        unsigned bit = (row->encrypted_bf[r/8] >> (7-r%8)) & 1u;
        *dst = (*dst & clear) | (bit << shift);
    }
    return 0;
}

// Only the physical row pitch has spare capacity. Replies stay tightly packed.
int appendBloomColumns(BloomMatrix **matrix, const ServerStorage docs[], size_t n) {
    if (!matrix || !*matrix || !docs || !n) return -1;
    BloomMatrix *m = *matrix;
    size_t old = m->count;
    if (n > SIZE_MAX-old) return -1;
    for (size_t i=0; i<n; ++i) if (!fits(m, docs+i)) return -1;
    size_t stride = byteCount(old+n);
    if (stride > m->pitch) {
        size_t rows = 8*byteCount(m->bits);
        size_t pitch = stride + stride/8 + 8;
        if (pitch > (SIZE_MAX-sizeof *m)/rows) return -1;
        BloomMatrix *next = calloc(1, sizeof *m + rows*pitch);
        if (!next) return -1;
        next->bits = m->bits;
        next->pitch = pitch;
        for (size_t r=0; r<rows; ++r)
            memcpy(next->rows+r*pitch, m->rows+r*m->pitch, m->stride);
        free(m);
        *matrix = m = next;
    }
    m->count = old+n;
    m->stride = stride;
    for (size_t i=0; i<n; ++i) setBloomColumn(m, old+i, docs+i);
    return 0;
}

// One fixed scan per key. Broadcast each selector bit to an entire row.
// Never skip rows based on the selector or the ciphertext.
static void aggregate(const BloomMatrix *m, const uint8_t *selector, uint8_t *restrict dst) {
    const size_t stride = m->stride;
    const size_t bytes = byteCount(m->bits);
    memset(dst, 0, stride);
    for (size_t x = 0; x < bytes; ++x) {
        const uint8_t *row = m->rows + x * 8 * m->pitch;
        for (int bit = 7; bit >= 0; --bit, row += m->pitch) {
            uint64_t mask = (uint64_t)0 - ((selector[x] >> bit) & 1u);
            size_t j = 0;
            for (; j + 8 <= stride; j += 8) {
                uint64_t word, acc;
                memcpy(&word, row+j, sizeof word);
                memcpy(&acc, dst+j, sizeof acc);
                acc ^= word & mask;
                memcpy(dst+j, &acc, sizeof acc);
            }
            for (; j < stride; ++j) dst[j] ^= row[j] & mask;
        }
    }
}

#if defined(__GNUC__) && defined(__x86_64__)
#include <immintrin.h>

// Stage a small row panel in L1. The same aligned panel feeds all slots.
// Each slot keeps its partial XOR in registers across all rows of the panel.
// Zero padding is local, so the on-disk and wire layouts stay unchanged.
__attribute__((target("avx2")))
static void aggregateAVX2(const BloomMatrix *m, const uint8_t *selectors,
                          size_t slots, uint8_t *restrict reply) {
    enum { ROWS = 64, LANES = 8, WIDTH = 32*LANES };
    const size_t stride = m->stride, rows = byteCount(m->bits)*8;
    _Alignas(32) uint8_t panel[ROWS][WIDTH];
    for (size_t base = 0; base < stride; base += WIDTH) {
        size_t n = stride-base < WIDTH ? stride-base : WIDTH;
        if (n < WIDTH) memset(panel,0,sizeof panel);
        for (size_t first = 0; first < rows; first += ROWS) {
            size_t height = rows-first < ROWS ? rows-first : ROWS;
            for (size_t r = 0; r < height; ++r)
                memcpy(panel[r],m->rows+(first+r)*m->pitch+base,n);
            for (size_t k = 0; k < slots; ++k) {
                uint8_t *dst = reply + k*stride + base;
                __m256i acc[LANES] = {0};
                if (first) memcpy(acc,dst,n);
                const uint8_t *sel = selectors + (first/8)*slots + k;
                for (size_t r = 0; r < height; ++r) {
                    __m256i mask = _mm256_set1_epi32(-((sel[(r/8)*slots] >> (7-r%8)) & 1));
                    #pragma GCC unroll 8
                    for (int j=0; j<LANES; ++j) {
                        __m256i v = _mm256_load_si256((const __m256i *)(panel[r]+32*j));
                        acc[j] = _mm256_xor_si256(acc[j],_mm256_and_si256(mask,v));
                    }
                }
                memcpy(dst,acc,n);
            }
        }
    }
}
#endif

int aggregateSelectors(const BloomMatrix *m, const uint8_t *selectors,
                       size_t slots, uint8_t *restrict reply, size_t capacity) {
    if (!m || !selectors || !slots || !reply || capacity / slots < m->stride ||
        SIZE_MAX / slots < byteCount(m->bits)) return -1;
    const size_t stride = m->stride;
    const size_t rows = 8 * byteCount(m->bits);
#if defined(__GNUC__) && defined(__x86_64__)
    if (stride >= 128 && __builtin_cpu_supports("avx2")) {
        aggregateAVX2(m,selectors,slots,reply);
        return 0;
    }
#endif
    memset(reply, 0, slots * stride);
    for (size_t base = 0; base < stride; base += 384) {
        size_t n = stride - base < 384 ? stride - base : 384;
        for (size_t r = 0; r < rows; ++r) {
            const uint8_t *row = m->rows + r*m->pitch + base;
            const uint8_t *sel = selectors + (r/8)*slots;
            for (size_t k = 0; k < slots; ++k) {
                uint8_t mask = -((sel[k] >> (7-r%8)) & 1u);
                uint8_t *dst = reply + k*stride + base;
                for (size_t j = 0; j < n; ++j) dst[j] ^= row[j] & mask;
            }
        }
    }
    return 0;
}

int serverProcessBatch(const BloomMatrix *m, unsigned char *const keys[],
                       uint8_t *reply, size_t capacity) {
    if (!m || !keys || !reply || capacity / BLOOM_FILTER_K < m->stride) return -1;
    size_t bytes = byteCount(m->bits);
    uint8_t *selector = malloc(bytes);
    if (!selector) return -1;
    int status = 0;
    for (int k = 0; k < BLOOM_FILTER_K; ++k) {
        if (expandSelector(keys[k], m->bits, selector)) {
            status = -1;
            break;
        }
        aggregate(m, selector, reply + k*m->stride);
    }
    OPENSSL_cleanse(selector, bytes);
    free(selector);
    return status;
}

int clientProcessBatch(const BloomClient clients[], size_t count, const QueryContext *q,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *matches, size_t capacity) {
    size_t stride = byteCount(count);
    if (!clients || !count || !q || !a || !b || !matches || capacity < stride ||
        replyBytes / BLOOM_FILTER_K < stride) return -1;
    // The general API also accepts rotated column keys and arbitrary IDs.
    // Only the contiguous, single-key case can use one AES context.
    size_t col = 0;
    while (col < count && clients[col].docId == col &&
           clients[col].bloomFilterSz == q->bits &&
           CRYPTO_memcmp(clients[col].maskKey, clients[0].maskKey, sizeof clients[0].maskKey) == 0)
        ++col;
    if (col == count)
        return mergeSharedColumns(clients, count, q, a, b, replyBytes, matches, capacity);

    memset(matches, 0, stride);
    for (size_t d = 0; d < count; ++d) {
        uint8_t left[BLOOM_FILTER_K], right[BLOOM_FILTER_K];
        for (int k = 0; k < BLOOM_FILTER_K; ++k) {
            size_t pos = k*stride + d/8;
            left[k] = (a[pos] >> (d%8)) & 1;
            right[k] = (b[pos] >> (d%8)) & 1;
        }
        int hit = clientProcessResponses(left, right, q, clients+d);
        if (hit < 0) return -1;
        matches[d/8] |= hit << (d%8);
    }
    return 0;
}
