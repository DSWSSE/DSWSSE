#include "dmpf.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static int check(const uint32_t *points, uint32_t n, uint32_t bits, uint32_t buckets) {
    Bitmap *data[16] = {0};
    DMPFKey *a = NULL, *b = NULL;
    int ok = 0;
    uint8_t *batch = NULL;
    if (n > 16) return 0;
    uint32_t bytes = (bits + 7) / 8;
    for (uint32_t i = 0; i < n; ++i) {
        data[i] = createBitmap(bits);
        if (!data[i]) goto done;
        for (uint32_t j = 0; j < bytes; ++j) data[i]->data[j] = 10*(i+1) + j;
        if (bits % 8) data[i]->data[bytes-1] &= (1u << (bits % 8)) - 1;
    }
    batch = malloc(64 * bytes);
    if (!batch || !genDMPFKeys(points, data, n, 5, 3, buckets, &a, &b)) goto done;
    if (!evalDMPFBatch(a, 32, batch, 32*bytes) ||
        !evalDMPFBatch(b, 32, batch+32*bytes, 32*bytes) ||
        evalDMPFBatch(a, 32, batch, 32*bytes-1)) goto done;
    for (uint32_t x = 0; x < 32; ++x) {
        Bitmap *u = evalDMPF(a, x);
        Bitmap *v = evalDMPF(b, x);
        int match = u && v && u->bitSize == bits && v->bitSize == bits;
        if (match) match = !memcmp(u->data,batch+x*bytes,bytes) &&
                           !memcmp(v->data,batch+(32+x)*bytes,bytes);
        if (match) {
            xorBitmaps(u, v);
            uint32_t i = 0;
            while (i < n && points[i] != x) ++i;
            for (uint32_t j = 0; j < bytes; ++j) {
                uint8_t expected = i < n ? data[i]->data[j] : 0;
                if (u->data[j] != expected) {
                    fprintf(stderr, "x=%u byte=%u expected=%u actual=%u\n",
                            x, j, expected, u->data[j]);
                    match = 0;
                    break;
                }
            }
        }
        freeBitmap(u);
        freeBitmap(v);
        if (!match) goto done;
    }
    printf("DMPF %u points, %u buckets, %u bits: both shares verified\n", n, buckets, bits);
    ok = 1;
done:
    free(batch);
    freeDMPFKey(a);
    freeDMPFKey(b);
    for (uint32_t i = 0; i < n; ++i) freeBitmap(data[i]);
    return ok;
}

int main(void) {
    uint32_t original[] = {1,2,3};
    uint32_t edges[] = {0,31,6,9,12,14,19,22,23,29};
    uint32_t invalid[] = {1,1,32};
    Bitmap *one = createBitmap(8);
    Bitmap *data[] = {one, one};
    DMPFKey *a, *b;
    if (!one || genDMPFKeys(invalid, data, 2, 5, 3, 8, &a, &b) ||
        genDMPFKeys(invalid+1, data, 2, 5, 3, 8, &a, &b) ||
        genDMPFKeys(original, data, 2, 5, 3, 2, &a, &b)) return 1;
    freeBitmap(one);
    return !(check(original, 3, 128, 8) && check(edges, 10, 8, 16) &&
             check(edges, 10, 1000, 17) && check(edges, 1, 13, 3));
}
