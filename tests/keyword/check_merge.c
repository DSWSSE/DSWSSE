// Differential test for shared-key, packed client merge.
#include "bloom_filter.h"
#include <openssl/rand.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

static void compare(size_t cols, uint32_t bits, int pattern) {
    BloomClient c={.bloomFilterSz=bits};
    assert(generateBloomKeys(&c)==0);
    QueryContext q={.bits=bits};
    uint32_t edges[]={0,7,8,127,128,129,bits-1};
    for (int k=0; k<BLOOM_FILTER_K; ++k)
        q.indexes[k]=(pattern==0? edges[k] : pattern==1? bits-1 : (uint32_t)k*137)%bits;
    size_t stride=(cols+7)/8, bytes=stride*BLOOM_FILTER_K;
    uint8_t a[bytes],b[bytes],packed[stride],ref[stride];
    assert(RAND_bytes(a,bytes)==1 && RAND_bytes(b,bytes)==1);
    memset(ref,0,stride);
    for (size_t i=0; i<cols; ++i) {
        uint8_t left[BLOOM_FILTER_K],right[BLOOM_FILTER_K];
        c.docId=i;
        for (int k=0;k<BLOOM_FILTER_K;++k) {
            size_t p=k*stride+i/8;
            left[k]=(a[p]>>(i%8))&1;
            right[k]=(b[p]>>(i%8))&1;
        }
        int bit=clientProcessResponses(left,right,&q,&c);
        assert(bit>=0);
        ref[i/8]|=(uint8_t)bit<<(i%8);
    }
    assert(!mergeSharedColumns(&c,cols,&q,a,b,bytes,packed,stride));
    assert(!memcmp(packed,ref,stride));
    assert(mergeSharedColumns(&c,cols,&q,a,b,bytes-1,packed,stride)<0);
    assert(mergeSharedColumns(&c,cols,&q,a,b,bytes,packed,stride-1)<0);
}

// Build known plaintext matches. One bit at a time rejects each non-match,
// including positions that share an AES block or repeat the same index.
static void knownMatches(void) {
    enum { COLS=257, STRIDE=(COLS+7)/8, BITS=257, BYTES=STRIDE*BLOOM_FILTER_K };
    QueryContext q = {.bits=BITS, .indexes={0,7,8,127,128,128,256}};
    BloomClient clients[COLS] = {{.bloomFilterSz=BITS}};
    assert(generateBloomKeys(&clients[0])==0);
    uint8_t a[BYTES], b[BYTES], packed[STRIDE], expected[STRIDE]={0};
    assert(RAND_bytes(a,BYTES)==1);
    for (int pass=0; pass<3; ++pass) {
        // Use a different physical ID, then a rotated key, to test the fallback.
        memcpy(b,a,BYTES);
        for (int col=0; col<COLS; ++col) {
            clients[col]=clients[0];
            clients[col].docId=col;
            if (col==COLS-1 && pass==1) clients[col].docId=9001;
            if (col==COLS-1 && pass==2) assert(generateBloomKeys(&clients[col])==0);
            uint8_t mask[(BITS+7)/8];
            assert(!encryptBloomFilter(clients+col,NULL,0,mask,sizeof mask));
            int reject=col%8;
            if (col==COLS-1) reject=7;
            if (reject==7) expected[col/8] |= 1u<<(col%8);
            for (int k=0; k<BLOOM_FILTER_K; ++k) {
                uint32_t bit=q.indexes[k];
                unsigned m=(mask[bit/8]>>(7-bit%8))&1u;
                b[k*STRIDE+col/8] ^= (m ^ (reject!=k))<<(col%8);
            }
        }
        assert(!clientProcessBatch(clients,COLS,&q,a,b,BYTES,packed,STRIDE));
        assert(!memcmp(packed,expected,STRIDE));
    }
}

// Compare an individual server share against direct scalar parity, including
// partial rows, partial AVX2 panels, and encrypted padding bits.
static void matrixShare(size_t cols) {
    enum { BITS=73, BYTES=10, SLOTS=14 };
    size_t stride=(cols+7)/8;
    ServerStorage docs[cols];
    uint8_t data[cols][BYTES],sel[BYTES][SLOTS],reply[SLOTS*stride],ref[SLOTS*stride];
    assert(RAND_bytes(data[0],sizeof data)==1 && RAND_bytes(sel[0],sizeof sel)==1);
    for (size_t i=0;i<cols;++i) docs[i]=(ServerStorage){data[i],BYTES,BITS};
    BloomMatrix *m=buildBloomMatrix(docs,cols);
    assert(m && !aggregateSelectors(m,sel[0],SLOTS,reply,sizeof reply));
    memset(ref,0,sizeof ref);
    for (size_t i=0;i<cols;++i)
        for (size_t k=0;k<SLOTS;++k) {
            unsigned v=0;
            for (size_t j=0;j<BYTES;++j) v ^= data[i][j] & sel[j][k];
            ref[k*stride+i/8] |= __builtin_parity(v) << (i%8);
        }
    assert(!memcmp(reply,ref,sizeof ref));
    freeBloomMatrix(m);
}

static void crossKeyword(void) {
    enum { COLS=513, STRIDE=(COLS+7)/8, BITS=257, WIDTH=STRIDE*BLOOM_FILTER_K };
    QueryContext q[] = {
        {.bits=BITS,.indexes={0,7,8,127,128,128,256}},
        {.bits=BITS,.indexes={7,7,8,8,9,9,127}},
        {.bits=BITS,.indexes={0,7,8,127,128,128,256}}
    };
    BloomMerge *w=createBloomMerge();
    BloomClient c={.bloomFilterSz=BITS};
    uint8_t a[3*WIDTH], b[3*WIDTH], out[3*STRIDE], ref[STRIDE];
    assert(w && RAND_bytes(a,sizeof a)==1 && RAND_bytes(b,sizeof b)==1);
    size_t widths[]={1,3,2,3};
    for (size_t i=0;i<4;++i) {
        size_t n=widths[i];
        assert(!generateBloomKeys(&c));
        assert(!mergeSharedQueries(w,&c,COLS,q,n,a,b,n*WIDTH,out,n*STRIDE));
        for (size_t j=0;j<n;++j) {
            assert(!mergeSharedColumns(&c,COLS,q+j,a+j*WIDTH,b+j*WIDTH,WIDTH,ref,STRIDE));
            assert(!memcmp(out+j*STRIDE,ref,STRIDE));
        }
        assert(mergeSharedQueries(w,&c,COLS,q,n,a,b,n*WIDTH-1,out,n*STRIDE)<0);
    }
    freeBloomMerge(w);
}

int main(void) {
    crossKeyword();
    size_t columns[]={1,1016,1017,2048,2049,4096,8842};
    for (size_t i=0;i<sizeof columns/sizeof *columns;++i) matrixShare(columns[i]);
    knownMatches();
    size_t n[]={1,7,8,9,63,64,65,255,256,257,513,8842};
    uint32_t m[]={1,127,128,129,2512};
    for(size_t i=0;i<sizeof(n)/sizeof(*n);++i)
        for(size_t j=0;j<sizeof(m)/sizeof(*m);++j)
            for(int p=0;p<3;++p) compare(n[i],m[j],p);
    puts("180 bitmap comparisons, known matches, matrix shares and cross-word masks passed");
}
