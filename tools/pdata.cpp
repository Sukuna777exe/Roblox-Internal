// file: tools/pdata.cpp - list every function boundary from the exception
// directory, for both a real PE and a virtual-layout client dump
//
// Pattern matching failed on this build because the fork changes function
// bodies, and reordering inside a translation unit breaks sequence alignment.
// What survives both is the shape of the program: how many functions exist and
// how big each one is. The exception directory (.pdata) holds exactly that, is
// read-only data, and is never page-encrypted the way .text is.
//
//   rbxpdata <file> [start-rva-hex] [end-rva-hex]
//
// Output: "<rva> <size>" one per line, plus a summary on stderr.
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct Pe {
    std::vector<uint8_t> b;
    uint32_t pdata_rva = 0;
    uint32_t pdata_size = 0;
    bool image_layout = false;  // true: rva == file offset (a raw dump)
};

bool load(const std::wstring& path, Pe& pe) {
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in) return false;
    std::streamoff n = in.tellg();
    if (n < 0x400) return false;
    in.seekg(0);
    pe.b.resize((size_t)n);
    in.read(reinterpret_cast<char*>(pe.b.data()), n);

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.b.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > pe.b.size()) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.b.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    pe.pdata_rva = dir.VirtualAddress;
    pe.pdata_size = dir.Size;

    // A raw dump keeps rva == file offset, so its section headers describe an
    // address space that no longer mirrors the file. Both cases have to be
    // distinguished before any RVA is converted, or every read lands a section
    // table's width off.
    pe.image_layout = true;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        auto* s = IMAGE_FIRST_SECTION(nt) + i;
        if (s->PointerToRawData != 0 && s->PointerToRawData != s->VirtualAddress) {
            pe.image_layout = false;
            break;
        }
    }
    return pe.pdata_rva != 0;
}

void* at(Pe& pe, uint32_t rva, size_t need) {
    uint32_t off = rva;
    if (!pe.image_layout) {
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(pe.b.data());
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(pe.b.data() + dos->e_lfanew);
        off = 0;
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            auto* s = IMAGE_FIRST_SECTION(nt) + i;
            uint32_t span = s->Misc.VirtualSize ? s->Misc.VirtualSize : s->SizeOfRawData;
            if (rva >= s->VirtualAddress && rva < s->VirtualAddress + span) {
                off = rva - s->VirtualAddress + s->PointerToRawData;
                break;
            }
        }
        if (!off) return nullptr;
    }
    if ((size_t)off + need > pe.b.size()) return nullptr;
    return pe.b.data() + off;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        wprintf(L"usage: rbxpdata <file> [start-rva-hex] [end-rva-hex]\n");
        return 2;
    }
    Pe pe;
    if (!load(argv[1], pe)) {
        wprintf(L"not a PE or no exception directory: %ls\n", argv[1]);
        return 1;
    }
    uint32_t lo = argc > 2 ? (uint32_t)wcstoull(argv[2], nullptr, 16) : 0;
    uint32_t hi = argc > 3 ? (uint32_t)wcstoull(argv[3], nullptr, 16) : 0xFFFFFFFFu;

    size_t count = pe.pdata_size / 12;
    auto* rf = reinterpret_cast<IMAGE_RUNTIME_FUNCTION_ENTRY*>(at(pe, pe.pdata_rva, pe.pdata_size));
    if (!rf) {
        wprintf(L"exception directory rva 0x%X size 0x%X not readable in file\n", pe.pdata_rva,
                pe.pdata_size);
        return 1;
    }
    wprintf(L"pdata rva 0x%X, %zu entries, image_layout=%d\n", pe.pdata_rva, count,
            pe.image_layout ? 1 : 0);

    std::vector<std::pair<uint32_t, uint32_t>> funcs;
    funcs.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        uint32_t b = rf[i].BeginAddress, e = rf[i].EndAddress;
        if (b & 1) continue;  // chained unwind record
        if (e <= b) continue;
        if (b < lo || b >= hi) continue;
        funcs.emplace_back(b, e - b);
    }
    std::sort(funcs.begin(), funcs.end());
    for (auto& f : funcs) wprintf(L"%08X %06X\n", f.first, f.second);
    wprintf(L"%zu functions in range\n", funcs.size());
    return 0;
}
