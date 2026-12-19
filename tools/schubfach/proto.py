#!/usr/bin/env python3
"""Prototype of the Schubfach renderer from Giulietti's paper, checked against
CPython's repr (shortest round-trip) before porting to C++."""

import math
import random
import re
import struct
import sys

KC = 661961961083          # floor(log10 2^e) coefficient, result 15
KA = -274743187321         # floor(log10(3/4 * 2^e)) offset, result 14
KQ = 41
C2 = 913124641741
Q2 = 38
KMIN, KMAX = -324, 292
CTINY = 3
MASK63 = (1 << 63) - 1

# load the generated table
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from schubfach_table import TABLE  # noqa: E402  (generated below if absent)


def floor_log10_pow2(e):
    return (e * KC) >> KQ


def floor_log10_3_4_pow2(e):
    return (e * KC + KA) >> KQ


def floor_log2_pow10(e):
    return (e * C2) >> Q2


def round_odd(ghi, glo, cp):
    x1 = (glo * cp) >> 64
    y0 = (ghi * cp) & ((1 << 64) - 1)
    y1 = (ghi * cp) >> 64
    z = (y0 >> 1) + x1
    vbp = y1 + (z >> 63)
    vb = vbp | (((z & MASK63) + MASK63) >> 63)
    return vb


def normalize(f, exp):
    while f % 10 == 0 and f > 0:
        f //= 10
        exp += 1
    return f, exp


def schubfach(x, M=1):
    """x > 0 finite double. Returns (significand, exponent10), no trailing zeros."""
    bits = struct.unpack("<Q", struct.pack("<d", x))[0]
    biased = (bits >> 52) & 0x7FF
    mant = bits & ((1 << 52) - 1)
    if biased == 0:
        c, q = mant, -1074
    else:
        c, q = mant | (1 << 52), biased - 1023 - 52

    delta_k = 0
    if M == 2 and c < CTINY:
        c *= 10
        delta_k = -1

    irregular = (c == (1 << 52)) and (q > -1074)
    k = floor_log10_3_4_pow2(q) if irregular else floor_log10_pow2(q)
    e_tab = -k
    assert -292 <= e_tab <= 324, (e_tab, q, c)
    g1, g0 = TABLE[e_tab + 292]
    h = q + floor_log2_pow10(e_tab) + 2
    assert 1 <= h <= 6, (h, q, k)

    cb = 4 * c
    cbl = 4 * c - (1 if irregular else 2)
    cbr = 4 * c + 2
    vbl = round_odd(g1, g0, cbl << h)
    vb = round_odd(g1, g0, cb << h)
    vbr = round_odd(g1, g0, cbr << h)
    out = c & 1

    s = vb >> 2
    if s >= 10 * M:
        sp = s // 10
        if vbl + out <= 40 * sp:
            return normalize(sp, k + 1 + delta_k)
        if 40 * (sp + 1) + out <= vbr:
            return normalize(sp + 1, k + 1 + delta_k)
    u_in = vbl + out <= 4 * s
    w_in = 4 * (s + 1) + out <= vbr
    if u_in and not w_in:
        return normalize(s, k + delta_k)
    if not u_in and w_in:
        return normalize(s + 1, k + delta_k)
    vcmp = 4 * s + 2
    if vb < vcmp:
        return normalize(s, k + delta_k)
    if vb > vcmp:
        return normalize(s + 1, k + delta_k)
    if s % 2 == 0:
        return normalize(s, k + delta_k)
    return normalize(s + 1, k + delta_k)


def digits_of_repr(x):
    """Extract normalized (significand, exponent) from CPython's repr."""
    s = repr(x).lower()
    assert "inf" not in s and "nan" not in s and "e" not in s or True
    if "e" in s:
        mant, e = s.split("e")
        e = int(e)
    else:
        mant, e = s, 0
    if "." in mant:
        ip, fp = mant.split(".")
    else:
        ip, fp = mant, ""
    digits = ip + fp
    # value = digits * 10^(e - len(fp))
    f = int(digits)
    exp = e - len(fp)
    return normalize(f, exp)


def main():
    rng = random.Random(0xC0FFEE)
    # targeted values
    tests = []
    for k in range(-323, 309):
        try:
            v = float("1e%d" % k)
            if v > 0 and math.isfinite(v):
                tests.append(v)
        except Exception:
            pass
    for a in range(1, 10):
        for k in range(-323, 308):
            v = float("%de%d" % (a, k))
            if v > 0 and math.isfinite(v):
                tests.append(v)
    # every biased exponent near boundaries
    for be in list(range(1, 8)) + list(range(1018, 1026)) + list(range(2040, 2047)):
        for mant in (0, 1, 2, (1 << 52) - 1, (1 << 52) - 2, 0x5555555555555):
            bits = (be << 52) | (mant & ((1 << 52) - 1))
            v = struct.unpack("<d", struct.pack("<Q", bits))[0]
            if v > 0 and math.isfinite(v):
                tests.append(v)
    # subnormals
    for mant in list(range(1, 200)) + [1 << 51, (1 << 52) - 1]:
        bits = mant
        v = struct.unpack("<d", struct.pack("<Q", bits))[0]
        tests.append(v)
    # random bit patterns
    for _ in range(300000):
        bits = rng.getrandbits(64)
        be = (bits >> 52) & 0x7FF
        if be == 0x7FF:
            continue
        if bits >> 63:
            continue
        if (bits & ((1 << 52) - 1)) == 0 and be == 0:
            continue
        v = struct.unpack("<d", struct.pack("<Q", bits))[0]
        tests.append(v)

    bad = 0
    for i, v in enumerate(tests):
        got = schubfach(v, M=1)
        want = digits_of_repr(v)
        if got != want:
            bad += 1
            print("MISMATCH v=%r bits=%016x got=%s want=%s" % (
                v, struct.unpack("<Q", struct.pack("<d", v))[0], got, want))
            if bad > 20:
                break
    print("checked", len(tests), "values, mismatches:", bad)
    if bad:
        sys.exit(1)


if __name__ == "__main__":
    main()


