#!/usr/bin/env python3
# file: tools/tabderive/dump.py - inspect a virtual-layout client image dump
#
# The dumps produced by `rbxinject --dump/--dump-merge` are the image as it sits
# in memory: file offset == RVA, ImageBase as the loader mapped it. That means a
# PE parser that trusts FileAlignment/raw offsets reports nonsense, so this reads
# the *virtual* layout only: section VA + VirtualSize describe what exists, and
# the file is indexed by VA.
#
#   py -3 tools\tabderive\dump.py info   <dump>
#   py -3 tools\tabderive\dump.py str    <dump> <text>
#   py -3 tools\tabderive\dump.py xref   <dump> <rva-hex>
#   py -3 tools\tabderive\dump.py dis    <dump> <rva-hex> [len-hex]
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP


def load(path):
    with open(path, "rb") as f:
        return f.read()


def pe(data):
    e = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e:e + 4] != b"PE\0\0":
        raise SystemExit("not a PE at 0x3c")
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    optsz = struct.unpack_from("<H", data, e + 20)[0]
    opt = e + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    base = struct.unpack_from("<Q", data, opt + 24)[0]
    so = opt + optsz
    secs = []
    for i in range(nsec):
        o = so + i * 40
        name = data[o:o + 8].rstrip(b"\0").decode("latin1")
        vs, va, rs, ra = struct.unpack_from("<IIII", data, o + 8)
        ch = struct.unpack_from("<I", data, o + 36)[0]
        secs.append((name, va, vs, rs, ra, ch))
    return {"e": e, "magic": magic, "base": base, "sections": secs}


def main():
    cmd = sys.argv[1]
    data = load(sys.argv[2])
    info = pe(data)
    print(f"size={len(data)} ({len(data):#x}) imagebase={info['base']:#x} optmagic={info['magic']:#x}")
    if cmd == "info":
        for name, va, vs, rs, ra, ch in info["sections"]:
            end = va + max(vs, rs)
            print(f"{name:10s} va={va:#010x} vs={vs:#010x} end={end:#010x} "
                  f"raw={ra:#010x}/{rs:#010x} ch={ch:#010x} in_file={end <= len(data)}")
        return
    if cmd == "str":
        needle = sys.argv[3].encode()
        hits, at = [], 0
        while True:
            at = data.find(needle, at)
            if at < 0:
                break
            hits.append(at)
            at += 1
        print(f"{len(hits)} hit(s) for {sys.argv[3]!r}")
        for h in hits[:40]:
            print(f"  rva={h:#x} abs={info['base'] + h:#x} ctx={data[max(0, h - 8):h + 40]!r}")
        return
    if cmd == "bytes":
        pat = bytes.fromhex(sys.argv[3].replace(" ", ""))
        hits, at = [], 0
        while True:
            at = data.find(pat, at)
            if at < 0:
                break
            hits.append(at)
            at += 1
        print(f"{len(hits)} hit(s) for {pat.hex(' ')}")
        for h in hits[:60]:
            sec = next((s[0] for s in info["sections"] if s[1] <= h < s[1] + max(s[2], s[3])), "?")
            print(f"  rva={h:#x} abs={info['base'] + h:#x} {sec} ctx={data[max(0, h - 16):h + 24].hex(' ')}")
        return
    if cmd == "xref":
        target = int(sys.argv[3], 0)
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        lo = 0
        for name, va, vs, rs, ra, ch in info["sections"]:
            if not (ch & 0x20000000):  # not executable
                continue
            seg = data[va:va + vs]
            hits = []
            for ins in md.disasm(seg, va):
                for op in ins.operands:
                    if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                        if ins.address + ins.size + op.mem.disp == target:
                            hits.append((ins.address, ins.mnemonic, ins.op_str))
                    elif op.type == X86_OP_IMM and ins.mnemonic in ("call", "jmp"):
                        if op.imm == target:
                            hits.append((ins.address, ins.mnemonic, ins.op_str))
            for a, m, o in hits:
                print(f"{name} {a:#x}: {m} {o}")
        return
    if cmd == "dis":
        rva = int(sys.argv[3], 0)
        ln = int(sys.argv[4], 0) if len(sys.argv) > 4 else 0x100
        md = Cs(CS_ARCH_X86, CS_MODE_64)
        md.detail = True
        for ins in md.disasm(data[rva:rva + ln], rva):
            extra = ""
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    tgt = ins.address + ins.size + op.mem.disp
                    extra += f"   ; {tgt:#x} (abs {info['base'] + tgt:#x})"
                elif op.type == X86_OP_IMM and ins.mnemonic in ("call", "jmp"):
                    extra += f"   ; {op.imm:#x}"
            print(f"{ins.address:08x}  {ins.bytes.hex(' '):32s} {ins.mnemonic:<8s}{ins.op_str}{extra}")
        return
    raise SystemExit("unknown command")


if __name__ == "__main__":
    main()
