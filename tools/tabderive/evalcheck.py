#!/usr/bin/env python3
# file: tools/tabderive/evalcheck.py - offline reimplementation of the 0.751
# kind-1 chunk verifier (0x2106200 in the capmem virtual-layout dump).
#
# Evaluate(sig), sig = 16 bytes:
#   acc = C0 ^ XOR_i T1a[i][sig[i]] ^ T1b[i][sig[i]]
#         ^ XOR_{i, b set in sig[i]} XOR_{j < i, sig[j] != 0}
#               Q[pair(i,j)*8 + b][sig[j]]
#   result = acc[0:12]  (the low 12 bytes of the 16-byte xmm accumulator)
#
# Table bases in the dump (virtual layout == file offset):
#   Q   = 0x6d4a1b0   stride 0x1000 per (pair*8+bit) block, 0x10 per value byte
#   T1b = 0x710a1b0   stride 0x1000 per input-byte index i, 0x10 per value byte
#   C0  = 0x711a1b0   16-byte initial accumulator
#   T1a = 0x711a1c0   stride 0x1000 per input-byte index i, 0x10 per value byte
#
#   py -3 tools\tabderive\evalcheck.py <dump> <blob>
import struct
import sys

Q_BASE = 0x6D4A1B0
T1B_BASE = 0x710A1B0
C0_BASE = 0x711A1B0
T1A_BASE = 0x711A1C0


def pair_index(i, j):
    """Pair index for 0 <= j < i < 16, as the verifier computes it:
    r8 - tri(j) - 1 + i with r8 = 15*j  ->  j*(29-j)//2 - 1 + i."""
    return (15 * j - (j * (j + 1)) // 2 - 1) + i


def evaluate(dump, sig):
    """sig: 16-byte bytes/bytearray. Returns 16-byte accumulator."""
    acc = bytearray(dump[C0_BASE:C0_BASE + 16])
    for i in range(16):
        v = sig[i]
        if v == 0:
            continue
        a = T1A_BASE + 0x1000 * i + 0x10 * v
        b = T1B_BASE + 0x1000 * i + 0x10 * v
        for k in range(16):
            acc[k] ^= dump[a + k] ^ dump[b + k]
        # quadratic terms: bits b of sig[i] (MSB-first), j < i, sig[j] != 0
        for bit in range(8):
            if not (v & (0x80 >> bit)):
                continue
            for j in range(i):
                w = sig[j]
                if w == 0:
                    continue
                q = Q_BASE + 0x1000 * (pair_index(i, j) * 8 + bit) + 0x10 * w
                for k in range(16):
                    acc[k] ^= dump[q + k]
    return bytes(acc)


# --- BLAKE3 (single chunk <= 1024 B), reference shape -------------------------

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]
PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]
CHUNK_START, CHUNK_END, PARENT, ROOT = 1, 2, 4, 8


def _rotr(x, n):
    return ((x >> n) | ((x << (32 - n)) & 0xFFFFFFFF)) & 0xFFFFFFFF


def _g(s, a, b, c, d, x, y):
    s[a] = (s[a] + s[b] + x) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + y) & 0xFFFFFFFF
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr(s[b] ^ s[c], 7)


def compress(cv, block, counter, block_len, flags):
    m = list(block) + [0] * (16 - len(block))
    s = list(cv) + IV[0:4] + [counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF,
                              block_len, flags]
    for r in range(7):
        _g(s, 0, 4, 8, 12, m[0], m[1])
        _g(s, 1, 5, 9, 13, m[2], m[3])
        _g(s, 2, 6, 10, 14, m[4], m[5])
        _g(s, 3, 7, 11, 15, m[6], m[7])
        _g(s, 0, 5, 10, 15, m[8], m[9])
        _g(s, 1, 6, 11, 12, m[10], m[11])
        _g(s, 2, 7, 8, 13, m[12], m[13])
        _g(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[PERM[i]] for i in range(16)]
    out = [0] * 16
    for i in range(8):
        out[i] = s[i] ^ s[i + 8]
        out[i + 8] = s[i + 8] ^ cv[i]
    return out


def blake3(data):
    """32-byte digest, single-chunk path (data <= 1024 bytes)."""
    assert len(data) <= 1024, "single-chunk path only"
    blocks = []
    for off in range(0, len(data), 64):
        chunk = data[off:off + 64]
        w = list(struct.unpack("<16I", chunk + b"\0" * (64 - len(chunk))))
        blocks.append((w, len(chunk)))
    if not blocks:
        blocks = [([0] * 16, 0)]
    cv = IV[:]
    n = len(blocks)
    for bi, (w, blen) in enumerate(blocks):
        fl = 0
        if bi == 0:
            fl |= CHUNK_START
        if bi == n - 1:
            fl |= CHUNK_END | ROOT
        out = compress(cv, w, 0, blen, fl)
        if bi == n - 1:
            return struct.pack("<8I", *out[0:8])
        cv = out[0:8]
    raise AssertionError


def main():
    dump_path, blob_path = sys.argv[1], sys.argv[2]
    dump = open(dump_path, "rb").read()
    blob = open(blob_path, "rb").read()

    magic = blob[:8]
    rest = blob[8:]
    sig = rest[-24:-8]
    body = rest[:-24]
    print(f"blob {len(blob)} B = 8 magic + {len(body)} body + 24 trailer")
    print(f"magic {magic.hex(' ')}")
    print(f"sig   {sig.hex(' ')}")

    h = blake3(body)
    print(f"blake3(body) = {h.hex()}")
    target = h[4:16]
    print(f"target h[4:16] = {target.hex()}")

    acc = evaluate(dump, sig)
    print(f"acc    = {acc.hex(' ')}")
    print(f"acc[0:12] == target: {acc[:12] == target}")

    # also check whether T1b/T1a index by sig byte at i matches reversed roles
    return 0 if acc[:12] == target else 1


if __name__ == "__main__":
    sys.exit(main())
