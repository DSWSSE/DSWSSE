#define _POSIX_C_SOURCE 200809L
#include "batch_demo.h"
#include "bloom_filter.h"
#include "dpf.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// Local two-party experiment. Only the matrix and one party's keys go into
// serverProcessBatch. The row-wise copy is retained solely for comparisons.
typedef struct {
    size_t count, bytes, stride;
    uint32_t bits;
    BloomClient *clients;
    ServerStorage *docs;
    BloomMatrix *matrix;
    uint8_t *cipher, *reply[2], *matches, *reference;
} Experiment;

static double nowMs(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000.0 + t.tv_nsec * 1e-6;
}

static void release(Experiment *e) {
    freeBloomMatrix(e->matrix);
    free(e->clients);
    free(e->docs);
    free(e->cipher);
    free(e->matches);
    free(e->reference);
    free(e->reply[0]);
    free(e->reply[1]);
}

static int setup(Experiment *e, size_t count, uint32_t bits, int compare) {
    e->count = count;
    e->bits = bits;
    e->bytes = ((size_t)bits + 7)/8;
    e->stride = (count+7)/8;
    e->clients = calloc(count, sizeof *e->clients);
    e->docs = calloc(count, sizeof *e->docs);
    e->cipher = calloc(count, e->bytes);
    e->matches = malloc(e->stride);
    e->reply[0] = malloc(BLOOM_FILTER_K * e->stride);
    e->reply[1] = malloc(BLOOM_FILTER_K * e->stride);
    if (compare) e->reference = malloc(BLOOM_FILTER_K * e->stride);
    if (!e->clients || !e->docs || !e->cipher || !e->matches || !e->reply[0] ||
        !e->reply[1] || (compare && !e->reference)) return 0;
    const char *words[] = {"apple", "orange", "banana", "pear"};
    BloomClient base = {.bloomFilterSz=bits};
    if (generateBloomKeys(&base)) return 0;
    for (size_t d = 0; d < count; ++d) {
        e->clients[d] = base;
        e->clients[d].docId = d;
        uint8_t *cipher = e->cipher + d*e->bytes;
        e->docs[d] = (ServerStorage){cipher, e->bytes, bits};
        if (encryptBloomFilter(&e->clients[d], words, (d+1)%5, cipher, e->bytes)) return 0;
    }
    double start = nowMs();
    e->matrix = buildBloomMatrix(e->docs, count);
    printf("docs=%zu bits=%u transpose_ms=%.3f matrix_bytes=%zu reply_bytes_per_party=%zu\n",
           count, bits, nowMs()-start, 8*e->bytes*e->stride, BLOOM_FILTER_K*e->stride);
    return e->matrix != NULL;
}

// Identical reply layout for all three timed paths.
static int baseline(Experiment *e, unsigned char *const keys[]) {
    memset(e->reference, 0, BLOOM_FILTER_K*e->stride);
    for (size_t d = 0; d < e->count; ++d) {
        uint8_t tmp[BLOOM_FILTER_K];
        if (serverProcessQuery(e->docs+d, keys, tmp)) return -1;
        for (int k = 0; k < BLOOM_FILTER_K; ++k)
            e->reference[k*e->stride+d/8] |= tmp[k] << (d%8);
    }
    return 0;
}

static int reuseOnly(Experiment *e, unsigned char *const keys[]) {
    uint8_t *mask = malloc(e->bytes);
    if (!mask) return -1;
    memset(e->reference, 0, BLOOM_FILTER_K*e->stride);
    int status = 0;
    for (int k = 0; k < BLOOM_FILTER_K; ++k) {
        if (expandSelector(keys[k], e->bits, mask)) {
            status = -1;
            break;
        }
        for (size_t d = 0; d < e->count; ++d) {
            uint8_t acc = 0;
            const uint8_t *src = e->docs[d].encrypted_bf;
            for (size_t x = 0; x < e->bytes; ++x) acc ^= src[x] & mask[x];
            e->reference[k*e->stride+d/8] |= __builtin_parity(acc) << (d%8);
        }
    }
    OPENSSL_cleanse(mask, e->bytes);
    free(mask);
    return status;
}

enum { ORIGINAL, REUSE, MATRIX, CLIENT, STAGES };
static int query(Experiment *e, const char *word, double ms[STAGES]) {
    QueryContext q;
    if (generateDPFKeys(&q, e->bits, word)) return 0;
    size_t len = BLOOM_FILTER_K * e->stride;
    int ok = 0;
    for (int p = 0; p < 2; ++p) {
        unsigned char **keys = q.dpf_keys[p];
        double start = nowMs();
        if (serverProcessBatch(e->matrix, keys, e->reply[p], len)) goto done;
        ms[MATRIX] += nowMs() - start;
        if (!e->reference) continue;
        start = nowMs();
        if (baseline(e, keys)) goto done;
        ms[ORIGINAL] += nowMs() - start;
        if (memcmp(e->reference, e->reply[p], len)) goto done;
        start = nowMs();
        if (reuseOnly(e, keys)) goto done;
        ms[REUSE] += nowMs() - start;
        if (memcmp(e->reference, e->reply[p], len)) goto done;
    }
    double start = nowMs();
    if (clientProcessBatch(e->clients, e->count, &q, e->reply[0], e->reply[1],
                           len, e->matches, e->stride)) goto done;
    ms[CLIENT] += nowMs() - start;
    // Independent reference outside all timed sections.
    uint8_t *plain = malloc(e->bytes);
    if (!plain) goto done;
    ok = 1;
    for (size_t d = 0; d < e->count; ++d) {
        int actual = (e->matches[d/8] >> (d%8)) & 1;
        if (decryptBloomFilter(e->clients+d, e->docs+d, plain, e->bytes) ||
            actual != checkKeyword(plain, e->bits, word)) {
            ok = 0;
            break;
        }
        for (int k = 0; k < BLOOM_FILTER_K; ++k) {
            size_t j = k*e->stride + d/8;
            uint32_t x = q.indexes[k];
            int combined = ((e->reply[0][j] ^ e->reply[1][j]) >> (d%8)) & 1;
            int want = (e->docs[d].encrypted_bf[x/8] >> (7-x%8)) & 1;
            if (combined != want) ok = 0;
        }
    }
    free(plain);
done:
    freeDPFContext(&q);
    if (!ok) fprintf(stderr, "Batch query failed or mismatched\n");
    return ok;
}

static int checkSize(size_t n, uint32_t bits) {
    Experiment e = {0};
    double ms[STAGES] = {0};
    int ok = 0;
    if (!setup(&e, n, bits, 1)) goto done;
    if (!query(&e, "apple", ms) || !query(&e, "absent", ms)) goto done;
    // Change one column without rebuilding the matrix. Rotate its mask key.
    size_t d = n-1;
    const char *newWords[] = {"replacement"};
    if (setBloomColumn(e.matrix, n, e.docs) != -1 ||
        generateBloomKeys(e.clients+d) ||
        encryptBloomFilter(e.clients+d, newWords, 1, e.cipher+d*e.bytes, e.bytes) ||
        setBloomColumn(e.matrix, d, e.docs+d) ||
        !query(&e, "replacement", ms) || !query(&e, "apple", ms)) goto done;
    ok = 1;
done:
    release(&e);
    return ok;
}

int verifyBatch(void) {
    return checkSize(1, 1) && checkSize(8, 128) && checkSize(9, 257) &&
           checkSize(65, 73) && checkSize(17, 1808);
}

int runBenchmark(int argc, char **argv) {
    // --batch omits both slow reference loops for larger matrices.
    int compare = strcmp(argv[1], "--bench") == 0;
    unsigned long args[] = {128, 2048, 3};
    if (argc > 5 || (!compare && strcmp(argv[1], "--batch"))) goto usage;
    for (int i = 2; i < argc; ++i) {
        char *end;
        unsigned long value = strtoul(argv[i], &end, 10);
        if (*end || !value || value > UINT32_MAX) goto usage;
        args[i-2] = value;
    }
    Experiment e = {0};
    int ok = setup(&e, args[0], args[1], compare);
    double ms[STAGES] = {0};
    for (unsigned long i = 0; ok && i < args[2]; ++i)
        ok = query(&e, i%2 ? "banana" : "apple", ms);
    if (ok) {
        double parties = 2.0 * args[2];
        printf("rounds=%lu per_party_ms: ", args[2]);
        if (compare) printf("original=%.3f reuse_only=%.3f ", ms[ORIGINAL]/parties,
                            ms[REUSE]/parties);
        printf("matrix=%.3f client_merge_ms=%.3f verified\n",
               ms[MATRIX]/parties, ms[CLIENT]/args[2]);
    }
    release(&e);
    return ok ? 0 : 1;
usage:
    fprintf(stderr, "Usage: %s [--bench|--batch [docs [bits [rounds]]]]\n", argv[0]);
    return 2;
}
