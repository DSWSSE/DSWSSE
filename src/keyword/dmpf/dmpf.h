#ifndef DMPF_H
#define DMPF_H
#include "../dpf/dpf.h"
#include "cuckoo_hash.h"

typedef struct {
    Routing route;
    unsigned char **dpfKeys;
    int domainSize;
    uint32_t outputBits;
} DMPFKey;

// All targets must be distinct, with equally wide payloads. Returns 1 on success.
int genDMPFKeys(const uint32_t *alphas, Bitmap *const *betas, uint32_t count,
                int depth, uint8_t kappa, uint32_t buckets,
                DMPFKey **left, DMPFKey **right);
Bitmap *evalDMPF(const DMPFKey *key, uint32_t x);
// One party, positions [0,count), ceil(outputBits/8) bytes per position.
int evalDMPFBatch(const DMPFKey *key, uint32_t count, uint8_t *out, size_t capacity);
// Reusable per-party scratch. Calls on one workspace must be sequential.
typedef struct DMPFWorkspace DMPFWorkspace;
DMPFWorkspace *createDMPFWorkspace(void);
void freeDMPFWorkspace(DMPFWorkspace *work);
int evalDMPFWithWorkspace(DMPFWorkspace *work, const DMPFKey *key, uint32_t count,
                          uint8_t *out, size_t capacity);
void freeDMPFKey(DMPFKey *key);
#endif
