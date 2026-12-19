// file: src/core/sha384.cpp - FIPS 180-4 SHA-384
#include "core/sha384.hpp"

#include <cstring>

namespace rbx::sha384 {
namespace {

// SHA-384 initial hash values (FIPS 180-4 5.3.4).
constexpr uint64_t kIv[8] = {
    0xcbbb9d5dc1059ed8ull, 0x629a292a367cd507ull, 0x9159015a3070dd17ull,
    0x152fecd8f70e5939ull, 0x67332667ffc00b31ull, 0x8eb44a8768581511ull,
    0xdb0c2e0d64f98fa7ull, 0x47b5481dbefa4fa4ull,
};

// SHA-512/384 round constants (FIPS 180-4 4.2.3).
constexpr uint64_t kRound[80] = {
    0x428a2f98d728ae22ull, 0x7137449123ef65cdull, 0xb5c0fbcfec4d3b2full,
    0xe9b5dba58189dbbcull, 0x3956c25bf348b538ull, 0x59f111f1b605d019ull,
    0x923f82a4af194f9bull, 0xab1c5ed5da6d8118ull, 0xd807aa98a3030242ull,
    0x12835b0145706fbeull, 0x243185be4ee4b28cull, 0x550c7dc3d5ffb4e2ull,
    0x72be5d74f27b896full, 0x80deb1fe3b1696b1ull, 0x9bdc06a725c71235ull,
    0xc19bf174cf692694ull, 0xe49b69c19ef14ad2ull, 0xefbe4786384f25e3ull,
    0x0fc19dc68b8cd5b5ull, 0x240ca1cc77ac9c65ull, 0x2de92c6f592b0275ull,
    0x4a7484aa6ea6e483ull, 0x5cb0a9dcbd41fbd4ull, 0x76f988da831153b5ull,
    0x983e5152ee66dfabull, 0xa831c66d2db43210ull, 0xb00327c898fb213full,
    0xbf597fc7beef0ee4ull, 0xc6e00bf33da88fc2ull, 0xd5a79147930aa725ull,
    0x06ca6351e003826full, 0x142929670a0e6e70ull, 0x27b70a8546d22ffcull,
    0x2e1b21385c26c926ull, 0x4d2c6dfc5ac42aedull, 0x53380d139d95b3dfull,
    0x650a73548baf63deull, 0x766a0abb3c77b2a8ull, 0x81c2c92e47edaee6ull,
    0x92722c851482353bull, 0xa2bfe8a14cf10364ull, 0xa81a664bbc423001ull,
    0xc24b8b70d0f89791ull, 0xc76c51a30654be30ull, 0xd192e819d6ef5218ull,
    0xd69906245565a910ull, 0xf40e35855771202aull, 0x106aa07032bbd1b8ull,
    0x19a4c116b8d2d0c8ull, 0x1e376c085141ab53ull, 0x2748774cdf8eeb99ull,
    0x34b0bcb5e19b48a8ull, 0x391c0cb3c5c95a63ull, 0x4ed8aa4ae3418acbull,
    0x5b9cca4f7763e373ull, 0x682e6ff3d6b2b8a3ull, 0x748f82ee5defb2fcull,
    0x78a5636f43172f60ull, 0x84c87814a1f0ab72ull, 0x8cc702081a6439ecull,
    0x90befffa23631e28ull, 0xa4506cebde82bde9ull, 0xbef9a3f7b2c67915ull,
    0xc67178f2e372532bull, 0xca273eceea26619cull, 0xd186b8c721c0c207ull,
    0xeada7dd6cde0eb1eull, 0xf57d4f7fee6ed178ull, 0x06f067aa72176fbaull,
    0x0a637dc5a2c898a6ull, 0x113f9804bef90daeull, 0x1b710b35131c471bull,
    0x28db77f523047d84ull, 0x32caab7b40c72493ull, 0x3c9ebe0a15c9bebcull,
    0x431d67c49c100d4cull, 0x4cc5d4becb3e42b6ull, 0x597f299cfc657e2aull,
    0x5fcb6fab3ad6faecull, 0x6c44198c4a475817ull,
};

inline uint64_t rotr(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }

inline uint64_t load_be64(const uint8_t* p) {
    return (static_cast<uint64_t>(p[0]) << 56) | (static_cast<uint64_t>(p[1]) << 48) |
           (static_cast<uint64_t>(p[2]) << 40) | (static_cast<uint64_t>(p[3]) << 32) |
           (static_cast<uint64_t>(p[4]) << 24) | (static_cast<uint64_t>(p[5]) << 16) |
           (static_cast<uint64_t>(p[6]) << 8) | static_cast<uint64_t>(p[7]);
}

inline void store_be64(uint8_t* p, uint64_t v) {
    p[0] = static_cast<uint8_t>(v >> 56);
    p[1] = static_cast<uint8_t>(v >> 48);
    p[2] = static_cast<uint8_t>(v >> 40);
    p[3] = static_cast<uint8_t>(v >> 32);
    p[4] = static_cast<uint8_t>(v >> 24);
    p[5] = static_cast<uint8_t>(v >> 16);
    p[6] = static_cast<uint8_t>(v >> 8);
    p[7] = static_cast<uint8_t>(v);
}

void compress(uint64_t h[8], const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) w[i] = load_be64(block + i * 8);
    for (int i = 16; i < 80; ++i) {
        const uint64_t s0 = rotr(w[i - 15], 1) ^ rotr(w[i - 15], 8) ^ (w[i - 15] >> 7);
        const uint64_t s1 = rotr(w[i - 2], 19) ^ rotr(w[i - 2], 61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
    uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];

    for (int i = 0; i < 80; ++i) {
        const uint64_t S1 = rotr(e, 14) ^ rotr(e, 18) ^ rotr(e, 41);
        const uint64_t ch = (e & f) ^ (~e & g);
        const uint64_t t1 = hh + S1 + ch + kRound[i] + w[i];
        const uint64_t S0 = rotr(a, 28) ^ rotr(a, 34) ^ rotr(a, 39);
        const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint64_t t2 = S0 + maj;

        hh = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }

    h[0] += a;
    h[1] += b;
    h[2] += c;
    h[3] += d;
    h[4] += e;
    h[5] += f;
    h[6] += g;
    h[7] += hh;
}

}  // namespace

Hasher::Hasher() : block_len(0), total_lo(0), total_hi(0) {
    for (int i = 0; i < 8; ++i) h[i] = kIv[i];
    std::memset(block, 0, sizeof(block));
}

void Hasher::update(const void* data, size_t len) {
    if (len == 0) return;
    const uint8_t* in = static_cast<const uint8_t*>(data);

    // 128-bit byte counter so a multi-exabyte stream still has a length field.
    const uint64_t lo = static_cast<uint64_t>(len);
    const uint64_t next = total_lo + lo;
    if (next < total_lo) ++total_hi;
    total_lo = next;

    if (block_len != 0) {
        const size_t room = 128 - block_len;
        const size_t take = len < room ? len : room;
        std::memcpy(block + block_len, in, take);
        block_len += take;
        in += take;
        len -= take;
        if (block_len == 128) {
            compress(h, block);
            block_len = 0;
        }
    }
    while (len >= 128) {
        compress(h, in);
        in += 128;
        len -= 128;
    }
    if (len != 0) {
        std::memcpy(block, in, len);
        block_len = len;
    }
}

void Hasher::finish(uint8_t out[48]) {
    // Message bit length: total_bytes * 8 as 128-bit big-endian.
    const uint64_t bits_hi = (total_lo >> 61) | (total_hi << 3);
    const uint64_t bits_lo = total_lo << 3;

    size_t pos = block_len;
    block[pos++] = 0x80;
    if (pos > 112) {
        if (pos < 128) std::memset(block + pos, 0, 128 - pos);
        compress(h, block);
        pos = 0;
    }
    std::memset(block + pos, 0, 112 - pos);
    store_be64(block + 112, bits_hi);
    store_be64(block + 120, bits_lo);
    compress(h, block);
    block_len = 0;

    // SHA-384 is SHA-512 truncated to the leftmost 48 bytes (H0..H5).
    for (int i = 0; i < 6; ++i) store_be64(out + i * 8, h[i]);
}

void digest(const void* data, size_t len, uint8_t out[48]) {
    Hasher h;
    h.update(data, len);
    h.finish(out);
}

std::string hex(const uint8_t d[48]) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string s(96, '0');
    for (int i = 0; i < 48; ++i) {
        s[static_cast<size_t>(i) * 2] = kHex[d[i] >> 4];
        s[static_cast<size_t>(i) * 2 + 1] = kHex[d[i] & 0x0f];
    }
    return s;
}

}  // namespace rbx::sha384
