// file: tools/sig.cpp - structural signature matcher for a page-encrypted client
//
// The fork moves struct offsets, so exact byte windows never line up: the same
// function reads [rcx+18h] here and [rcx+20h] there, and every call target moves.
// What does not move is the sequence of opcodes, modrm bytes and register fields.
//
// So this decodes the reference function once, marks every displacement and
// immediate byte as a wildcard, and then scans a dump region counting how many of
// the remaining (exact) bytes agree at each position. No text, no disassembler, no
// alignment requirement on the dump side.
//
//   rbxsig <dll> <local-rva-hex> <dump> <start-hex> <end-hex> [--min 0.85] [--top 8]
//          [--cap 192] [--sig]
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct Insn {
    int len;
    uint8_t wild[16];
};

// Enough of the x86-64 length rules to know where the operands sit in the
// instructions MSVC actually emits. A wrong length only blurs one window; the
// matcher scores the whole function, not a single instruction.
bool decode(const uint8_t* p, int avail, Insn& out) {
    std::memset(&out, 0, sizeof(out));
    int i = 0;
    bool opsz16 = false;
    for (;;) {
        if (i >= avail) return false;
        uint8_t b = p[i];
        if (b == 0x66) { opsz16 = true; ++i; continue; }
        if (b == 0x67) { ++i; continue; }
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 || b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65) { ++i; continue; }
        break;
    }
    bool rexw = false;
    if (i < avail && p[i] >= 0x40 && p[i] <= 0x4F) {
        rexw = (p[i] & 8) != 0;
        ++i;
    }
    if (i >= avail) return false;
    uint8_t op = p[i++];
    bool has_modrm = false;
    int imm = 0;

    if (op == 0x0F) {
        if (i >= avail) return false;
        uint8_t op2 = p[i++];
        if (op2 >= 0x80 && op2 <= 0x8F) {
            imm = 4;
        } else if (op2 == 0x38 || op2 == 0x3A) {
            if (i >= avail) return false;
            ++i;
            has_modrm = true;
            if (op2 == 0x3A) imm = 1;
        } else {
            has_modrm = true;
            if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 || op2 == 0xA4 ||
                op2 == 0xAC || op2 == 0xBA || op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 ||
                op2 == 0xC6)
                imm = 1;
        }
    } else if (op >= 0x50 && op <= 0x5F) {
    } else if (op >= 0x90 && op <= 0x97) {
    } else if (op >= 0xB0 && op <= 0xB7) {
        imm = 1;
    } else if (op >= 0xB8 && op <= 0xBF) {
        imm = rexw ? 8 : (opsz16 ? 2 : 4);
    } else if (op >= 0x70 && op <= 0x7F) {
        imm = 1;
    } else if (op == 0x68) {
        imm = opsz16 ? 2 : 4;
    } else if (op == 0x6A) {
        imm = 1;
    } else if (op == 0xE8 || op == 0xE9) {
        imm = 4;
    } else if (op == 0xEB) {
        imm = 1;
    } else if (op == 0xA8) {
        imm = 1;
    } else if (op == 0xA9) {
        imm = opsz16 ? 2 : 4;
    } else if (op == 0xC2 || op == 0xCA) {
        imm = 2;
    } else if (op == 0xCD) {
        imm = 1;
    } else if (op == 0xC3 || op == 0xCB || op == 0xC9 || op == 0xCC || op == 0x98 || op == 0x99 ||
               op == 0xF4 || op == 0xF5 || op == 0xF8 || op == 0xF9 || op == 0xFC || op == 0xFD) {
    } else if (op == 0x80 || op == 0x83 || op == 0xC0 || op == 0xC1 || op == 0xC6) {
        has_modrm = true;
        imm = 1;
    } else if (op == 0x81 || op == 0xC7) {
        has_modrm = true;
        imm = opsz16 ? 2 : 4;
    } else if (op == 0xF6 || op == 0xF7) {
        has_modrm = true;
    } else {
        has_modrm = true;
    }

    int modrm_at = -1;
    if (has_modrm) {
        if (i >= avail) return false;
        modrm_at = i;
        uint8_t m = p[i++];
        int mod = (m >> 6) & 3, rm = m & 7;
        if (mod != 3 && rm == 4) {
            if (i >= avail) return false;
            uint8_t s = p[i++];
            if ((s & 7) == 5 && mod == 0) {
                for (int k = 0; k < 4; ++k) out.wild[i + k] = 1;
                i += 4;
            }
        }
        if (mod == 0 && rm == 5) {
            for (int k = 0; k < 4; ++k) out.wild[i + k] = 1;
            i += 4;
        } else if (mod == 1) {
            out.wild[i] = 1;
            i += 1;
        } else if (mod == 2) {
            for (int k = 0; k < 4; ++k) out.wild[i + k] = 1;
            i += 4;
        }
    }
    if ((op == 0xF6 || op == 0xF7) && modrm_at >= 0) {
        int reg = (p[modrm_at] >> 3) & 7;
        if (reg == 0 || reg == 1) imm = (op == 0xF6) ? 1 : (opsz16 ? 2 : 4);
    }
    for (int k = 0; k < imm; ++k) out.wild[i + k] = 1;
    i += imm;
    out.len = i;
    return i > 0 && i <= 15;
}

struct Pe {
    std::vector<uint8_t> img;
    std::vector<uint8_t> raw;
    uint32_t text_off = 0, text_rva = 0, text_size = 0;
};

bool load_pe(const std::wstring& path, Pe& pe) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamoff n = in.tellg();
    if (n < 0x400) return false;
    in.seekg(0);
    pe.raw.resize((size_t)n);
    in.read(reinterpret_cast<char*>(pe.raw.data()), n);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    pe.img.assign(nt->OptionalHeader.SizeOfImage, 0);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        auto* s = IMAGE_FIRST_SECTION(nt) + i;
        uint32_t span = std::min<uint32_t>(s->Misc.VirtualSize, uint32_t(pe.raw.size()));
        if ((size_t)s->PointerToRawData + s->SizeOfRawData > pe.raw.size()) continue;
        if ((size_t)s->VirtualAddress + span > pe.img.size()) continue;
        memcpy(pe.img.data() + s->VirtualAddress, pe.raw.data() + s->PointerToRawData, span);
        if (!memcmp(s->Name, ".text", 5)) {
            pe.text_rva = s->VirtualAddress;
            pe.text_size = span;
            pe.text_off = s->PointerToRawData;
        }
    }
    return pe.text_size != 0;
}

bool function_bounds(Pe& pe, uint32_t rva, uint32_t& lo, uint32_t& hi) {
    uint32_t pdata = 0, psize = 0;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.raw.data());
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.raw.data() + dos->e_lfanew);
    pdata = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].VirtualAddress;
    psize = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION].Size;
    if (!pdata || !psize) return false;
    auto* rf = reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(pe.img.data() + pdata);
    size_t n = psize / sizeof(IMAGE_RUNTIME_FUNCTION_ENTRY);
    for (size_t i = 0; i < n; ++i) {
        uint32_t b = rf[i].BeginAddress, e = rf[i].EndAddress;
        if (b & 1) continue;
        if (rva >= b && rva < e) {
            lo = b;
            hi = e;
            return true;
        }
    }
    return false;
}

struct Hit {
    uint64_t at;
    uint32_t matched;
};

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 6) {
        wprintf(L"usage: rbxsig <dll> <local-rva-hex> <dump> <start-hex> <end-hex>\n");
        wprintf(L"              [--min 0.85] [--top 8] [--cap 192] [--sig]\n");
        return 2;
    }
    std::wstring dll = argv[1];
    uint32_t rva = (uint32_t)wcstoull(argv[2], nullptr, 16);
    std::wstring dumpPath = argv[3];
    uint64_t start = wcstoull(argv[4], nullptr, 16);
    uint64_t end = wcstoull(argv[5], nullptr, 16);
    double minScore = 0.85;
    int top = 8, cap = 192;
    bool showSig = false;
    for (int i = 6; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--min" && i + 1 < argc) minScore = _wtof(argv[++i]);
        else if (a == L"--top" && i + 1 < argc) top = _wtoi(argv[++i]);
        else if (a == L"--cap" && i + 1 < argc) cap = _wtoi(argv[++i]);
        else if (a == L"--sig") showSig = true;
    }

    Pe pe;
    if (!load_pe(dll, pe)) {
        wprintf(L"cannot map %ls\n", dll.c_str());
        return 1;
    }
    uint32_t lo = 0, hi = 0;
    if (!function_bounds(pe, rva, lo, hi)) {
        wprintf(L"no .pdata entry covers 0x%X\n", rva);
        return 1;
    }
    uint32_t span = std::min<uint32_t>(cap, hi - lo);
    const uint8_t* fn = pe.img.data() + lo;

    std::vector<uint8_t> wild(span, 0);
    int pos = 0, insns = 0;
    while (pos < (int)span) {
        Insn in{};
        if (!decode(fn + pos, (int)span - pos, in)) break;
        for (int k = 0; k < in.len; ++k) wild[pos + k] = in.wild[k];
        pos += in.len;
        ++insns;
    }
    if (pos < (int)span) span = pos;
    int must = 0;
    for (uint32_t i = 0; i < span; ++i)
        if (!wild[i]) ++must;
    wprintf(L"reference 0x%X..0x%X (%u bytes, %d insns), %d exact bytes\n", lo, lo + span, span,
            insns, must);
    if (showSig) {
        for (uint32_t i = 0; i < span; ++i) {
            wprintf(L"%s%02X", wild[i] ? L"??" : L"", fn[i]);
            if ((i + 1) % 16 == 0) wprintf(L"\n");
        }
        wprintf(L"\n");
    }

    std::ifstream in(dumpPath, std::ios::binary | std::ios::ate);
    if (!in) {
        wprintf(L"cannot read %ls\n", dumpPath.c_str());
        return 1;
    }
    std::streamoff n = in.tellg();
    if (end > (uint64_t)n) end = (uint64_t)n;
    if (start >= end) {
        wprintf(L"empty range\n");
        return 1;
    }
    std::vector<uint8_t> region((size_t)(end - start));
    in.seekg((std::streamoff)start);
    in.read(reinterpret_cast<char*>(region.data()), (std::streamoff)region.size());

    // The first few exact bytes are a free filter; the rest only gets counted
    // when they hit.
    int probe[6], probes = 0;
    for (uint32_t i = 0; i < span && probes < 6; ++i)
        if (!wild[i]) probe[probes++] = (int)i;

    std::vector<Hit> hits;
    for (size_t off = 0; off + span <= region.size(); ++off) {
        const uint8_t* q = region.data() + off;
        bool ok = true;
        for (int k = 0; k < probes; ++k)
            if (q[probe[k]] != fn[probe[k]]) { ok = false; break; }
        if (!ok) continue;
        uint32_t m = 0;
        for (uint32_t i = 0; i < span; ++i)
            if (!wild[i] && q[i] == fn[i]) ++m;
        hits.push_back({start + off, m});
    }
    std::sort(hits.begin(), hits.end(), [](auto& a, auto& b) { return a.matched > b.matched; });
    wprintf(L"scanned 0x%llX..0x%llX (%zu bytes), %zu candidate position(s)\n",
            (unsigned long long)start, (unsigned long long)end, region.size(), hits.size());
    int shown = 0;
    for (auto& h : hits) {
        if (shown++ >= top) break;
        double pct = must ? (100.0 * h.matched / must) : 0.0;
        wprintf(L"  0x%08llX  %u/%d exact bytes (%.1f%%)%s\n", (unsigned long long)h.at, h.matched,
                must, pct, pct >= minScore * 100 ? L"  <- over threshold" : L"");
    }
    return 0;
}
