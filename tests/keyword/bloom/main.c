#include "batch_demo.h"
#include "bloom_filter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char *generate_keywords[] = {
    "apple", "banana", "cherry", "date", "elderberry", "fig", "grape", 
    "honeydew", "kiwi", "lemon", "mango", "nectarine", "orange", "pear",
    "quince", "raspberry", "strawberry", "tangerine", "ugli", "vanilla",
    "watermelon", "xigua", "yam", "zucchini", "almond", "basil", "cinnamon",
    "dill", "eggplant", "fennel", "ginger", "horseradish", "iceberg", "jicama",
    "kale", "lettuce", "mushroom", "nutmeg", "olive", "pepper", "quinoa",
    "rosemary", "sage", "thyme", "udon", "vinegar", "wasabi", "xylitol",
    "yeast", "zest", "avocado", "blueberry", "cantaloupe", "dragonfruit",
    "elderflower", "fraise", "guava", "huckleberry", "ilama", "jackfruit",
    "kumquat", "lychee", "mulberry", "nance", "olallieberry", "papaya",
    "queen", "rambutan", "soursop", "tamarind", "ugni", "voavanga", "wolfberry"
};

static int verifyQuery(const BloomClient *client, const ServerStorage *row,
                       const uint8_t *plain, const char *word, int expected) {
    QueryContext q;
    if (generateDPFKeys(&q, client->bloomFilterSz, word)) return 0;
    uint8_t reply[2][BLOOM_FILTER_K];
    int ok = 0;
    for (int p = 0; p < 2; ++p)
        if (serverProcessQuery(row, q.dpf_keys[p], reply[p])) goto done;
    // Validate every selected ciphertext bit before checking membership.
    for (int k = 0; k < BLOOM_FILTER_K; ++k) {
        uint32_t x = q.indexes[k];
        int raw = (row->encrypted_bf[x/8] >> (7-x%8)) & 1;
        if ((reply[0][k] ^ reply[1][k]) != raw) goto done;
    }
    int actual = clientProcessResponses(reply[0], reply[1], &q, client);
    printf("doc %u, %s: %d (expected %d)\n", client->docId, word, actual, expected);
    if (actual != expected || checkKeyword(plain, q.bits, word) != actual) goto done;
    if (expected) {
        // A flipped response for any required bit must change this positive result.
        for (int k = 0; k < BLOOM_FILTER_K; ++k) {
            reply[0][k] ^= 1;
            if (clientProcessResponses(reply[0], reply[1], &q, client) != 0) goto done;
            reply[0][k] ^= 1;
        }
    }
    ok = 1;
done:
    freeDPFContext(&q);
    return ok;
}

static int verifyRow(uint32_t id, uint32_t bits, const char *words[], size_t count,
                     int apple, int zucchini) {
    BloomClient client = {.docId=id, .bloomFilterSz=bits};
    size_t bytes = (bits + 7)/8;
    uint8_t *plain = malloc(bytes), *cipher = malloc(bytes), *ref = malloc(bytes);
    ServerStorage row = {cipher, bytes, bits};
    int ok = plain && cipher && ref && !generateBloomKeys(&client) &&
        !generateBloomFilter(ref, words, count, bits) &&
        !encryptBloomFilter(&client, words, count, cipher, bytes) &&
        decryptBloomFilter(&client, &row, plain, bytes-1) == -1 &&
        !decryptBloomFilter(&client, &row, plain, bytes) && !memcmp(ref, plain, bytes) &&
        verifyQuery(&client, &row, plain, "apple", apple) &&
        verifyQuery(&client, &row, plain, "zucchini", zucchini) &&
        verifyQuery(&client, &row, plain, "nonexist", 0);
    free(plain);
    free(cipher);
    free(ref);
    return ok;
}

int main(int argc, char **argv) {
    if (argc > 1) return runBenchmark(argc, argv);
    const char *single[] = {"apple"};
    size_t count = sizeof generate_keywords / sizeof generate_keywords[0];
    return !(verifyRow(0, getOptimalBloomFilterSize(1), generate_keywords, count, 1, 1) &&
             verifyRow(1, 257, single, 1, 1, 0) &&
             verifyRow(2, 128, NULL, 0, 0, 0) && verifyBatch());
}
