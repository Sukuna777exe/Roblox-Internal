#!/usr/bin/env python3
# file: tools/tabderive/extract.py - lift the 0.751 Evaluate tables out of the
# capmem virtual-layout dump into the four files solver.cpp loads.
#
# Layout proven against signed1_exact.bc (evalcheck.py):
#   constant    16 B        C0  @ 0x711a1b0
#   linear-b    0x10000 B   T1b @ 0x710a1b0   (per i: 0x1000, 256 x 16 B)
#   linear-a    0x10000 B   T1a @ 0x711a1c0
#   quadratic   0x3c0000 B  Q   @ 0x6d4a1b0   (960 blocks x 256 x 16 B)
#
#   py -3 tools\tabderive\extract.py <dump> <outdir>
import os
import sys

REGIONS = [
    ("signature-constant.bin", 0x711A1B0, 16),
    ("signature-linear-a.bin", 0x711A1C0, 0x10000),
    ("signature-linear-b.bin", 0x710A1B0, 0x10000),
    ("signature-quadratic.bin", 0x6D4A1B0, 0x3C0000),
]


def main():
    dump_path, outdir = sys.argv[1], sys.argv[2]
    dump = open(dump_path, "rb").read()
    os.makedirs(outdir, exist_ok=True)

    # invariant: bytes 12..15 of every 16-byte entry are zero (96-bit values)
    for name, off, size in REGIONS:
        blob = dump[off:off + size]
        if len(blob) != size:
            raise SystemExit(f"{name}: short read at {off:#x}")
        pad = sum(1 for k in range(0, size, 16) if any(blob[k + 12:k + 16]))
        dst = os.path.join(outdir, name)
        with open(dst, "wb") as f:
            f.write(blob)
        print(f"{name:28s} {size:8d} B  <- {off:#x}  nonzero-pad-entries={pad}")


if __name__ == "__main__":
    main()
