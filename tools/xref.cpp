// file: tools/xref.cpp - find rip-relative references to one address in a client dump
//
// The client's .rdata is readable in a dump (only unexecuted code pages are
// encrypted), so error strings are the reliable way into the Lua VM: the loader
// that formats "%s: bytecode version mismatch" is luau_load, the one that
// formats "cannot resume dead coroutine" is lua_resume, and so on.
//
// Every rip-relative operand ends with a 4-byte displacement whose value is
// target - (position + 4). That is a linear scan with no disassembler:
//
//   rbxref <image> <target-rva-hex> [--text]
//
// Prints each referencing address with the surrounding bytes so the instruction
// that owns it can be read directly.
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <vector>

namespace {

struct Image {
    std::vector<uint8_t> b;
    uint64_t text_va = 0, text_size = 0;
};

bool load(const std::wstring& path, Image& img) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    f.seekg(0);
    img.b.resize((size_t)n);
    f.read(reinterpret_cast<char*>(img.b.data()), n);
    if (!f) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.b.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.b.data() + dos->e_lfanew);
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0) {
            img.text_va = sec[i].VirtualAddress;
            img.text_size = sec[i].Misc.VirtualSize;
            return true;
        }
    }
    return false;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        wprintf(L"usage: rbxref <image> <target-rva-hex> [--all]\n");
        return 2;
    }
    std::wstring path = argv[1];
    uint64_t target = wcstoull(argv[2], nullptr, 16);
    bool all = (argc > 3 && std::wstring(argv[3]) == L"--all");

    Image img;
    if (!load(path, img)) {
        wprintf(L"cannot read image %ls\n", path.c_str());
        return 1;
    }

    uint64_t from = img.text_va;
    uint64_t to = img.text_va + img.text_size;
    if (to > img.b.size()) to = img.b.size();
    if (to < from + 8) {
        wprintf(L"image too small\n");
        return 1;
    }

    int hits = 0;
    for (uint64_t q = from; q + 4 <= to; ++q) {
        int32_t disp = 0;
        std::memcpy(&disp, img.b.data() + q, 4);
        uint64_t at = q + 4 + (int64_t)disp;
        if (at != target) continue;
        ++hits;
        uint64_t lo = q >= 12 ? q - 12 : 0;
        uint64_t hi = q + 6 < img.b.size() ? q + 6 : img.b.size();
        wprintf(L"ref at 0x%llX  instr 0x%llX  disp 0x%08X\n  ", (unsigned long long)q,
                (unsigned long long)(q - 3), (uint32_t)disp);
        for (uint64_t i = lo; i < hi; ++i) {
            wprintf(L"%s%02X", i == q ? L"[" : L" ", img.b[(size_t)i]);
            if (i == q + 3) wprintf(L"]");
        }
        wprintf(L"\n");
        if (!all && hits >= 24) {
            wprintf(L"... stopping after 24 (use --all)\n");
            break;
        }
    }
    wprintf(L"%d reference%s\n", hits, hits == 1 ? L"" : L"s");
    return hits ? 0 : 1;
}
