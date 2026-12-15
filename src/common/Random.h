#pragma once
#include <cstdint>
#include <stdexcept>
#include <openssl/rand.h>

namespace ds {
// Uniform distributions and shuffle consume independent randomness from OpenSSL.
struct Random {
    using result_type = uint32_t;
    static constexpr result_type min() { return 0; }
    static constexpr result_type max() { return UINT32_MAX; }
    result_type operator()() {
        uint32_t x;
        if (RAND_bytes(reinterpret_cast<unsigned char*>(&x), sizeof x) != 1)
            throw std::runtime_error("Random generation failed");
        return x;
    }
};
}
