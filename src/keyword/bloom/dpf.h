#ifndef BF_DPF_H
#define BF_DPF_H
#include <stdint.h>
#include <stddef.h>

// Serialized length of one party's byte selector.
size_t selectorKeyBytes(uint32_t bits);

// The XOR of the two selectors is zero except for one bit at index.
int makeSelector(uint32_t bits, uint32_t index, unsigned char **a, unsigned char **b);
int selectBitShare(const unsigned char *key, const uint8_t *ciphertext,
                   uint32_t bits, uint8_t *answer);
// Expand one server key over the ceil(bits/8) byte positions in order.
int expandSelector(const unsigned char *key, uint32_t bits, uint8_t *out);
#endif
