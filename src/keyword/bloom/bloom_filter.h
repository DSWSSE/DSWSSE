#ifndef BLOOM_FILTER_H
#define BLOOM_FILTER_H
#include <stddef.h>
#include <stdint.h>
#define BLOOM_FILTER_K 7

typedef struct {
    uint8_t maskKey[16];
    uint32_t bloomFilterSz; // bits
    uint32_t docId;
} BloomClient;

typedef struct {
    const uint8_t *encrypted_bf;
    size_t bytes;
    uint32_t bloomFilterSz;
} ServerStorage;

typedef struct {
    unsigned char *dpf_keys[2][BLOOM_FILTER_K];
    uint32_t indexes[BLOOM_FILTER_K];
    uint32_t bits;
} QueryContext;

uint32_t getOptimalBloomFilterSize(size_t docCount);
int bloomIndexes(uint32_t out[], const char *word, uint32_t bits);
int generateBloomFilter(uint8_t *bf, const char *keywords[], size_t count, uint32_t bits);
int generateBloomKeys(BloomClient *client);
int maskBloomFilter(const BloomClient *client, uint8_t *bf, size_t capacity);
int encryptBloomFilter(const BloomClient *client, const char *keywords[], size_t count,
                       uint8_t *encrypted, size_t capacity);
int decryptBloomFilter(const BloomClient *client, const ServerStorage *row,
                       uint8_t *plain, size_t capacity);
int generateDPFKeys(QueryContext *query, uint32_t bits, const char *keyword);
void freeDPFContext(QueryContext *query);
int serverProcessQuery(const ServerStorage *row, unsigned char *const keys[],
                       uint8_t response[BLOOM_FILTER_K]);
// Membership functions return 1 for a possible match, 0 for absent, -1 on error.
int checkKeyword(const uint8_t *bf, uint32_t bits, const char *keyword);
int clientProcessResponses(const uint8_t a[], const uint8_t b[],
                           const QueryContext *query, const BloomClient *client);

// Each matrix column is one encrypted document. All columns have equal width.
// The matrix owns a copy of the ciphertext, never the client keys.
typedef struct BloomMatrix BloomMatrix;
BloomMatrix *buildBloomMatrix(const ServerStorage docs[], size_t count);
void freeBloomMatrix(BloomMatrix *matrix);
// May replace *matrix on success. Failure leaves it unchanged.
int appendBloomColumns(BloomMatrix **matrix, const ServerStorage docs[], size_t n);
int setBloomColumn(BloomMatrix *matrix, size_t doc, const ServerStorage *row);

// Each party returns K bitmaps of ceil(count/8) bytes. Document 0 is bit 0.
// The client returns one bitmap in the same document order. All return 0 on success.
// One party's selectors[BF byte][slot] -> reply[slot][column byte].
int aggregateSelectors(const BloomMatrix *matrix, const uint8_t *selectors,
                       size_t slots, uint8_t *reply, size_t capacity);
int serverProcessBatch(const BloomMatrix *matrix, unsigned char *const keys[],
                       uint8_t *reply, size_t capacity);
int clientProcessBatch(const BloomClient clients[], size_t count, const QueryContext *query,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *matches, size_t capacity);
// Only for columns sharing one mask key and numbered 0..count-1.
// The base client's docId is ignored. Output must not alias either reply.
int mergeSharedColumns(const BloomClient *base, size_t count, const QueryContext *q,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *out, size_t capacity);
// One output bitmap per word. Replies use [word][hash][column byte] order.
// Reuse a workspace sequentially. No mask values are cached across calls.
typedef struct BloomMerge BloomMerge;
BloomMerge *createBloomMerge(void);
void freeBloomMerge(BloomMerge *work);
int mergeSharedQueries(BloomMerge *work, const BloomClient *base, size_t count,
                       const QueryContext *queries, size_t words,
                       const uint8_t *a, const uint8_t *b, size_t replyBytes,
                       uint8_t *out, size_t capacity);
#endif
