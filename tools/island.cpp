// file: tools/island.cpp - high-rate sampler for the Luau VM code island
//
// The merge dump showed the island 0x24C0000..0x24E8000 fully readable except
// two 4 KB pages. Those two never executed during the sampling window, so the
// images we hit for `luau_load` (its OOM branch pushes "not enough memory")
// resolve to nothing. A whole-image pass takes ~3.5 s and a page that is
// decrypted for a few milliseconds during a script compile is missed every time.
//
// This sampler does the opposite: it reads one small window as fast as the
// target allows, keeps the first readable snapshot of every page, and writes it
// into the existing flat image at offset == RVA so the other tools (rbxscan,
// rbxrefs, rbxpage) can consume it unchanged. 160 KB per pass at ~50 passes/s is
// under 8 MB/s, which is far below the 48 MB/s merge cap that froze nothing.
//
//   rbxisland <pid> <start-rva-hex> <size-hex> <seconds> [--image <path>]
//
// A page counts as captured when at least 64 bytes are non-zero and the byte
// histogram is not flat: ciphertext is ~50% high bytes, MSVC code ~40%, and an
// untouched page is all zero.
#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdio>
#include <string>
#include <vector>

namespace {

constexpr DWORD kPage = 4096;

uint64_t module_base(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    uint64_t base = 0;
    if (Module32FirstW(snap, &me)) base = (uint64_t)me.modBaseAddr;
    CloseHandle(snap);
    return base;
}

// 0 = definitely not code, 1 = plausibly decrypted code
int code_score(const uint8_t* p) {
    int nonzero = 0, high = 0;
    for (DWORD i = 0; i < kPage; ++i) {
        if (p[i]) ++nonzero;
        if (p[i] & 0x80) ++high;
    }
    if (nonzero < 64) return 0;
    const int delta = high - 1600;
    if (delta < 0) return -delta < 300 ? 1 : 0;
    return delta < 300 ? 1 : 0;
}

uint64_t now_ms() {
    return GetTickCount64();
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 5) {
        wprintf(L"usage: rbxisland <pid> <start-rva-hex> <size-hex> <seconds> [--image <path>] [--mbps N] [--all]\n");
        return 2;
    }
    const DWORD pid = (DWORD)_wtoi(argv[1]);
    const uint64_t start = wcstoull(argv[2], nullptr, 16);
    const uint64_t size = wcstoull(argv[3], nullptr, 16);
    const int seconds = _wtoi(argv[4]);
    std::wstring image;
    int mbps = 48;
    bool save_all = false;
    for (int i = 5; i < argc; ++i) {
        if (std::wstring(argv[i]) == L"--image" && i + 1 < argc) image = argv[++i];
        else if (std::wstring(argv[i]) == L"--mbps" && i + 1 < argc) mbps = _wtoi(argv[++i]);
        else if (std::wstring(argv[i]) == L"--all") save_all = true;
    }
    if (mbps <= 0) mbps = 48;

    if (!size || size % kPage) {
        wprintf(L"size must be a positive multiple of 0x1000\n");
        return 2;
    }
    const uint64_t base = module_base(pid);
    if (!base) {
        wprintf(L"cannot resolve module base for pid %lu (error %lu)\n", pid, GetLastError());
        return 1;
    }
    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed (error %lu)\n", GetLastError());
        return 1;
    }

    HANDLE out = INVALID_HANDLE_VALUE;
    if (!image.empty()) {
        out = CreateFileW(image.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (out == INVALID_HANDLE_VALUE) wprintf(L"image is read-only, sampling without saving\n");
    }

    const size_t pages = (size_t)(size / kPage);
    std::vector<uint8_t> page(kPage);
    std::vector<char> captured(pages, 0);

    wprintf(L"base=0x%llX range=0x%llX..0x%llX pages=%zu budget=%ds\n",
            (unsigned long long)base, (unsigned long long)start,
            (unsigned long long)(start + size), pages, seconds);
    fflush(stdout);

    const uint64_t deadline = now_ms() + (uint64_t)seconds * 1000;
    const uint64_t t0 = now_ms();
    const uint64_t rate = (uint64_t)mbps * 1024 * 1024;  // read budget per second
    uint64_t bytes = 0;
    uint64_t passes = 0, saved = 0, last_report = now_ms();
    std::vector<size_t> fresh;

    while (now_ms() < deadline) {
        ++passes;
        for (size_t p = 0; p < pages; ++p) {
            if (captured[p]) continue;
            // Pace every read, not just the saves: an unfiltered pass is 110 MB of
            // ReadProcessMemory and at full speed it starves a launching client.
            const uint64_t elapsed = now_ms() - t0;
            if (bytes > rate * elapsed / 1000 + rate / 100) Sleep(1);
            SIZE_T got = 0;
            if (!ReadProcessMemory(proc, (LPCVOID)(base + start + p * kPage), page.data(), kPage,
                                   &got) ||
                got != kPage)
                continue;
            bytes += kPage;
            int nz = 0;
            for (DWORD i = 0; i < kPage; ++i)
                if (page[i]) { ++nz; if (nz > 64) break; }
            if (nz <= 64) continue;  // untouched / still zero: not evidence of anything
            if (!save_all && !code_score(page.data())) continue;
            captured[p] = 1;
            ++saved;
            fresh.push_back(p);
            if (out != INVALID_HANDLE_VALUE) {
                LARGE_INTEGER off;
                off.QuadPart = (LONGLONG)(start + p * kPage);
                if (SetFilePointerEx(out, off, nullptr, FILE_BEGIN))
                    WriteFile(out, page.data(), kPage, nullptr, nullptr);
            }
            // (handled by the paced read above)
        }
        if (saved == pages) break;
        const uint64_t t = now_ms();
        if (t - last_report >= 2000) {
            last_report = t;
            wprintf(L"  %llus  passes=%llu  captured=%llu/%zu\n",
                    (unsigned long long)((t - (deadline - (uint64_t)seconds * 1000)) / 1000),
                    (unsigned long long)passes, (unsigned long long)saved, pages);
            fflush(stdout);
        }
    }

    if (out != INVALID_HANDLE_VALUE) CloseHandle(out);
    CloseHandle(proc);

    wprintf(L"\npasses=%llu captured=%llu/%zu\n", (unsigned long long)passes,
            (unsigned long long)saved, pages);
    if (!fresh.empty()) {
        wprintf(L"new pages:");
        for (size_t p : fresh) wprintf(L" 0x%llX", (unsigned long long)(start + p * kPage));
        wprintf(L"\n");
    }
    wprintf(L"missing:");
    int miss = 0;
    for (size_t p = 0; p < pages; ++p)
        if (!captured[p]) {
            wprintf(L" 0x%llX", (unsigned long long)(start + p * kPage));
            ++miss;
            if (miss % 12 == 0) wprintf(L"\n        ");
        }
    wprintf(L"%s\n", miss ? L"" : L" (none)");
    return saved ? 0 : 1;
}
