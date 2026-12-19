// file: tools/refs.cpp - find code that references an address inside a client
// dump, without touching the live process
//
// This is the cheap way to pin a Luau function whose page code we cannot match
// by pattern: the fork changes function bodies, but the string arguments do not
// change. "bytecode version mismatch", "cannot resume dead coroutine" and
// "stack overflow" all live in .rdata, and the loader / resumer reference them
// with a RIP-relative lea. Resolving a 4-byte displacement is exact, so a hit is
// a fact, not a score.
//
// The dumps are virtual-layout (rva == file offset), so a displacement computed
// from RVAs equals the one in the live module.
//
//   rbxrefs <dump> <target-rva-hex> [start-rva-hex] [end-rva-hex]
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct Dump {
    std::vector<uint8_t> b;
};

bool load(const std::wstring& path, Dump& d) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamoff n = in.tellg();
    if (n <= 0) return false;
    in.seekg(0);
    d.b.resize((size_t)n);
    in.read(reinterpret_cast<char*>(d.b.data()), n);
    return true;
}

int32_t disp_at(const Dump& d, size_t off, size_t at) {
    int32_t v = 0;
    memcpy(&v, d.b.data() + off + at, 4);
    return v;
}

// Instruction lengths for the two encodings that can carry a RIP-relative
// operand here. Everything else on this compiler is either shorter or not a
// reference, so missing a few exotic forms costs nothing.
const char* form_name(uint8_t b0, uint8_t b1, uint8_t modrm) {
    if ((b0 == 0x48 || b0 == 0x4C) && (b1 == 0x8D || b1 == 0x8B || b1 == 0x89 || b1 == 0x3B ||
                                       b1 == 0x39 || b1 == 0x03 || b1 == 0x2B) &&
        (modrm & 0xC7) == 0x05)
        return b1 == 0x8D ? "lea" : (b1 == 0x89 || b1 == 0x39 ? "mov-store" : "mov-load");
    return nullptr;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        wprintf(L"usage: rbxrefs <dump> <target-rva-hex> [start-rva-hex] [end-rva-hex]\n");
        return 2;
    }
    Dump d;
    if (!load(argv[1], d)) {
        wprintf(L"cannot read %ls\n", argv[1]);
        return 1;
    }
    uint64_t target = wcstoull(argv[2], nullptr, 16);
    uint64_t start = argc > 3 ? wcstoull(argv[3], nullptr, 16) : 0;
    uint64_t end = argc > 4 ? wcstoull(argv[4], nullptr, 16) : d.b.size();
    if (end > d.b.size()) end = d.b.size();
    if (start >= end) {
        wprintf(L"empty range\n");
        return 1;
    }

    // qword mode: find every 8-byte slot holding an address. MSVC routes most
    // string literals through a __const pointer table, so the loader does
    // `mov rcx,[rip+table]` and never leas the literal itself. Finding the slot
    // first turns that into a second, ordinary xref.
    if (argc > 3 && std::wstring(argv[2]) == L"qword") {
        uint64_t want = wcstoull(argv[3], nullptr, 16);
        uint64_t s2 = argc > 4 ? wcstoull(argv[4], nullptr, 16) : 0;
        uint64_t e2 = argc > 5 ? wcstoull(argv[5], nullptr, 16) : d.b.size();
        if (e2 > d.b.size()) e2 = d.b.size();
        int n = 0;
        for (uint64_t off = s2; off + 8 <= e2; ++off) {
            uint64_t v = 0;
            memcpy(&v, d.b.data() + off, 8);
            if (v == want) {
                wprintf(L"slot 0x%08llX\n", (unsigned long long)off);
                ++n;
            }
        }
        wprintf(L"%d slot(s)\n", n);
        return n ? 0 : 3;
    }

    int hits = 0;
    for (uint64_t off = start; off + 7 <= end; ++off) {
        uint8_t b0 = d.b[(size_t)off], b1 = d.b[(size_t)off + 1], modrm = d.b[(size_t)off + 2];
        const char* kind = form_name(b0, b1, modrm);
        if (kind) {
            int64_t to = (int64_t)off + 7 + disp_at(d, (size_t)off, 3);
            if ((uint64_t)to == target) {
                wprintf(L"0x%08llX  %-9hs -> 0x%llX\n", (unsigned long long)off, kind,
                        (unsigned long long)target);
                ++hits;
            }
            continue;
        }
        if ((b0 == 0xE8 || b0 == 0xE9) && off + 5 <= end) {
            // Call/jmp rel32 only counts when it lands exactly on the target;
            // the dumps keep intra-image encodings intact.
            int32_t v = 0;
            memcpy(&v, d.b.data() + off + 1, 4);
            int64_t to = (int64_t)off + 5 + v;
            if ((uint64_t)to == target) {
                wprintf(L"0x%08llX  %-9hs -> 0x%llX\n", (unsigned long long)off,
                        b0 == 0xE8 ? "call" : "jmp", (unsigned long long)target);
                ++hits;
            }
        }
    }
    wprintf(L"%d reference(s)\n", hits);
    return hits ? 0 : 3;
}
