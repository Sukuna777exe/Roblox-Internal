// file: tools/slot.cpp - find every indirect call through one .rdata slot
//
// Roblox inlines luaD_rawrunprotected at several sites: instead of calling the
// wrapper at 0x24C6E60 they `call qword ptr [0x693CBD8]` directly (the slot holds
// the real protected-run engine). A caller scan on the wrapper therefore misses
// exactly the functions we care about - luau_load among them - so this scan walks
// the indirect form and prints the argument setup that precedes it.
//
//   rbxslot <dump> <slot-rva-hex> <start-hex> <end-hex> [before-bytes]
#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <fstream>
#include <vector>

int wmain(int argc, wchar_t** argv) {
    if (argc < 5) {
        wprintf(L"usage: rbxslot <dump> <slot-rva-hex> <start-hex> <end-hex> [before]\n");
        return 2;
    }
    const uint64_t slot = wcstoull(argv[2], nullptr, 16);
    const uint64_t start = wcstoull(argv[3], nullptr, 16);
    uint64_t end = wcstoull(argv[4], nullptr, 16);
    const int before = argc > 5 ? _wtoi(argv[5]) : 32;

    std::ifstream in(argv[1], std::ios::binary | std::ios::ate);
    if (!in) {
        wprintf(L"cannot read %ls\n", argv[1]);
        return 1;
    }
    const std::streamoff n = in.tellg();
    if (end > (uint64_t)n) end = (uint64_t)n;
    if (start >= end) {
        wprintf(L"empty range\n");
        return 1;
    }
    std::vector<uint8_t> buf((size_t)(end - start));
    in.seekg((std::streamoff)start);
    in.read(reinterpret_cast<char*>(buf.data()), (std::streamoff)buf.size());

    int hits = 0;
    for (size_t i = 0; i + 6 <= buf.size(); ++i) {
        if (buf[i] != 0xFF || buf[i + 1] != 0x15) continue;
        int32_t d = 0;
        memcpy(&d, buf.data() + i + 2, 4);
        const uint64_t t = start + i + 6 + (int64_t)d;
        if (t != slot) continue;
        ++hits;
        // nearest `lea rdx,[rip+disp]` in the window names the protected body
        long rdx = -1;
        size_t b = i >= (size_t)before ? i - (size_t)before : 0;
        for (size_t k = b; k + 7 <= i; ++k) {
            if (buf[k] == 0x48 && buf[k + 1] == 0x8D &&
                (buf[k + 2] & 0xC7) == 0x05) {
                int32_t dd = 0;
                memcpy(&dd, buf.data() + k + 3, 4);
                rdx = (long)(start + k + 7 + (int64_t)dd);
            }
        }
        wprintf(L"0x%08llX  call [0x%llX]", (unsigned long long)(start + i),
                (unsigned long long)slot);
        if (rdx >= 0) wprintf(L"  f=0x%lX", rdx);
        wprintf(L"\n   pre:");
        for (size_t k = b; k < i; ++k) wprintf(L" %02X", buf[k]);
        wprintf(L"\n");
    }
    wprintf(L"%d indirect call(s) to slot 0x%llX\n", hits, (unsigned long long)slot);
    return 0;
}
