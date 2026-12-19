// file: src/core/sha384.hpp - FIPS 180-4 SHA-384
//
// One-shot digest()/hex() for callers with a contiguous buffer, plus Hasher
// for vm_hash, which streams Proto spans instead of copying them into one blob.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace rbx::sha384 {

// FIPS 180-4 SHA-384 of [data, data+len); writes the 48-byte digest to out.
// `data` may be null when len == 0.
void digest(const void* data, size_t len, uint8_t out[48]);

// Lowercase hex (96 chars) of a 48-byte digest.
std::string hex(const uint8_t d[48]);

// Streaming SHA-384 state: seeded IVs, 128-byte blocks, 128-bit length field.
struct Hasher {
    uint64_t h[8];
    uint8_t block[128];
    size_t block_len;
    uint64_t total_lo;  // bytes hashed, low 64 bits
    uint64_t total_hi;  // bytes hashed, high 64 bits

    Hasher();
    void update(const void* data, size_t len);
    void finish(uint8_t out[48]);
};

}  // namespace rbx::sha384
