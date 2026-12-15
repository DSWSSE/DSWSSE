// dpf_test.c
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include "dpf.h"
#include "bitmap.h"

int testBasicDPF(EVP_CIPHER_CTX *ctx) {
    int domainSize = 8;  
    uint128_t index = 42;  
    
    Bitmap* data = createBitmap(8);
    setBit(data, 0, true);

    unsigned char *k0 = NULL, *k1 = NULL;
    genDPF(ctx, domainSize, index, data, &k0, &k1);
    
    if (!k0 || !k1) {
        freeBitmap(data);
        return 0;
    }

    Bitmap* result0 = evalDPF(ctx, domainSize, k0, index);
    Bitmap* result1 = evalDPF(ctx, domainSize, k1, index);
    
    if (!result0 || !result1) {
        free(k0);
        free(k1);
        freeBitmap(data);
        return 0;
    }

    xorBitmaps(result0, result1);
    
    int success = 1;
    for (uint32_t i = 0; i < data->bitSize; i++) {
        if (getBit(result0, i) != getBit(data, i)) {
            success = 0;
            break;
        }
    }

    uint128_t wrongIndex = (index + 1) % (1 << domainSize);
    
    freeBitmap(result0);
    freeBitmap(result1);
    
    result0 = evalDPF(ctx, domainSize, k0, wrongIndex);
    result1 = evalDPF(ctx, domainSize, k1, wrongIndex);
    
    if (!result0 || !result1) {
        free(k0);
        free(k1);
        freeBitmap(data);
        return 0;
    }

    xorBitmaps(result0, result1);
    
    for (uint32_t i = 0; i < data->bitSize; i++) {
        if (getBit(result0, i) != 0) {
            success = 0;
            break;
        }
    }
    
    free(k0);
    free(k1);
    freeBitmap(data);
    freeBitmap(result0);
    freeBitmap(result1);
    
    return success;
}

int testMultipleEvals(EVP_CIPHER_CTX *ctx) {
    int domainSize = 5;  
    uint128_t index = 17;  
    
    Bitmap* data = createBitmap(8);
    setBit(data, 0, true);
    setBit(data, 2, true);
    setBit(data, 5, true);

    unsigned char *k0 = NULL, *k1 = NULL;
    genDPF(ctx, domainSize, index, data, &k0, &k1);
    
    if (!k0 || !k1) {
        freeBitmap(data);
        return 0;
    }
    
    unsigned int domainSize_val = 1 << domainSize;
    
    unsigned int correct = 0;
    
    for (uint128_t x = 0; x < domainSize_val; x++) {
        Bitmap* r0 = evalDPF(ctx, domainSize, k0, x);
        Bitmap* r1 = evalDPF(ctx, domainSize, k1, x);
        
        if (!r0 || !r1) {
            free(k0);
            free(k1);
            freeBitmap(data);
            return 0;
        }
        
        xorBitmaps(r0, r1);
        
        int isZero = 1;
        for (uint32_t i = 0; i < data->bitSize; i++) {
            if (getBit(r0, i) != 0) {
                isZero = 0;
                break;
            }
        }
        
        int isCorrect = 1;
        if (x == index) {
            for (uint32_t i = 0; i < data->bitSize; i++) {
                if (getBit(r0, i) != getBit(data, i)) {
                    isCorrect = 0;
                    break;
                }
            }
        } else {
            isCorrect = isZero;
        }
        
        if (isCorrect) correct++;
        
        freeBitmap(r0);
        freeBitmap(r1);
    }

    free(k0);
    free(k1);
    freeBitmap(data);
    
    return correct == domainSize_val;
}

int testDifferentDomainSizes(EVP_CIPHER_CTX *ctx) {
    int domainSizes[] = {3, 6, 10};
    int numTests = sizeof(domainSizes) / sizeof(domainSizes[0]);
    int allPassed = 1;
    
    for (int t = 0; t < numTests; t++) {
        int domainSize = domainSizes[t];
        unsigned int domainSize_val = 1 << domainSize;

        uint128_t index = rand() % domainSize_val;
        
        Bitmap* data = createBitmap(8);
        for (uint32_t i = 0; i < data->bitSize; i++) {
            setBit(data, i, rand() % 2);
        }
        
        unsigned char *k0 = NULL, *k1 = NULL;
        genDPF(ctx, domainSize, index, data, &k0, &k1);
        
        if (!k0 || !k1) {
            freeBitmap(data);
            allPassed = 0;
            continue;
        }
        
        Bitmap* r0 = evalDPF(ctx, domainSize, k0, index);
        Bitmap* r1 = evalDPF(ctx, domainSize, k1, index);
        
        if (!r0 || !r1) {
            free(k0);
            free(k1);
            freeBitmap(data);
            allPassed = 0;
            continue;
        }
        
        xorBitmaps(r0, r1);
        
        int isCorrect = 1;
        for (uint32_t i = 0; i < data->bitSize; i++) {
            if (getBit(r0, i) != getBit(data, i)) {
                isCorrect = 0;
                break;
            }
        }

        free(k0);
        free(k1);
        freeBitmap(data);
        freeBitmap(r0);
        freeBitmap(r1);
        
        if (!isCorrect) {
            allPassed = 0;
        }
    }
    
    return allPassed;
}

static int testFullDomainEval(EVP_CIPHER_CTX *ctx) {
    Bitmap *a[16] = {0}, *b[16] = {0};
    unsigned char *left = NULL, *right = NULL;
    Bitmap *payload = createBitmap(13);
    if (!payload) return 0;
    payload->data[0] = 0xd3;
    payload->data[1] = 0x1a;
    int ok = 0;
    genDPF(ctx, 4, 15, payload, &left, &right);
    if (!left || !right || evalAllDPF(ctx, 4, left, a, 15) ||
        !evalAllDPF(ctx, 4, left, a, 16) || !evalAllDPF(ctx, 4, right, b, 16))
        goto done;
    for (int x = 0; x < 16; ++x) {
        if (a[x]->bitSize != 13 || b[x]->bitSize != 13) goto done;
        xorBitmaps(a[x], b[x]);
        for (int i = 0; i < 2; ++i)
            if (a[x]->data[i] != (x == 15 ? payload->data[i] : 0)) goto done;
    }
    ok = 1;
done:
    for (int x = 0; x < 16; ++x) {
        freeBitmap(a[x]);
        freeBitmap(b[x]);
    }
    free(left);
    free(right);
    freeBitmap(payload);
    return ok;
}

int main() {
    OpenSSL_add_all_algorithms();
    
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return 1;
    }
    
    srand(time(NULL));
    
    int tests_passed = 0;
    int total_tests = 4;
    
    if (testBasicDPF(ctx)) tests_passed++;
    if (testMultipleEvals(ctx)) tests_passed++;
    if (testDifferentDomainSizes(ctx)) tests_passed++;
    if (testFullDomainEval(ctx)) tests_passed++;
    
    EVP_CIPHER_CTX_free(ctx);
    EVP_cleanup();
    
    printf("DPF: %d/%d tests passed\n", tests_passed, total_tests);
    return tests_passed == total_tests ? 0 : 1;
}
