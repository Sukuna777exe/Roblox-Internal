// file: src/common/mem.cpp — ReadProcessMemory-backed probing (cannot fault)
#include "common/mem.hpp"

#include <windows.h>

#include <cstring>

namespace rbx::mem {
namespace {

// VirtualQuery returns the region that *contains* addr, so a span may cross any
// number of region boundaries; the caller walks them. A region is usable only if
// it is committed and has a protection that permits reads.
bool page_ok(uintptr_t at, uintptr_t& region_end) {
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQuery(reinterpret_cast<void*>(at), &mbi, sizeof(mbi)) != sizeof(mbi)) return false;
    if (mbi.State != MEM_COMMIT) return false;

    const DWORD p = mbi.Protect;
    if (p & (PAGE_GUARD | PAGE_NOACCESS)) return false;

    const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                           PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
    if ((p & readable) == 0) return false;

    region_end = reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
    return region_end > at;
}

}  // namespace

bool readable(uintptr_t addr, size_t len) {
    if (len == 0 || addr < 0x10000) return false;

    const uintptr_t end = addr + len;
    if (end < addr) return false;  // wraparound

    uintptr_t at = addr;
    while (at < end) {
        uintptr_t region_end = 0;
        if (!page_ok(at, region_end)) return false;
        at = region_end;
    }
    return true;
}

bool read(uintptr_t addr, void* out, size_t len) {
    if (len == 0) return true;
    if (addr < 0x10000) return false;

    // One call, no span arithmetic: ReadProcessMemory fails cleanly on a guard
    // page, an unmapped hole in the middle of the span, or a region the target
    // freed between two VirtualQuery walks. Everything in this image reads
    // through here, so a stale heap pointer costs a FALSE, not the process.
    SIZE_T got = 0;
    if (!ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(addr), out, len, &got))
        return false;
    return got == len;
}

bool write(uintptr_t addr, const void* src, size_t len) {
    if (len == 0) return true;
    if (addr < 0x10000) return false;

    // Measured 20:48 on 0.751: asking VirtualProtect for PAGE_EXECUTE_READWRITE
    // on a page that is not yet executable fails in-process with 1655
    // (ERROR_DYNAMIC_CODE_BLOCKED) even though the mitigation query reports
    // dynamic-code=0. The previous version requested RWX unconditionally, so
    // every write to an already-writable page failed before touching it (the
    // scheduler's dance mailbox write no-op'd, box+0x10 stayed 0, and the
    // postresume stub jumped to null). Write pages that already have write
    // access directly; only raise protection on read-only pages and never add
    // execute to a page that did not already have it.
    const uint8_t* in = static_cast<const uint8_t*>(src);
    const uintptr_t end = addr + len;
    if (end < addr) return false;
    uintptr_t at = addr;
    while (at < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<void*>(at), &mbi, sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        const DWORD base = mbi.Protect & 0xFF;
        const uintptr_t region_end =
            reinterpret_cast<uintptr_t>(mbi.BaseAddress) + mbi.RegionSize;
        const uintptr_t chunk_end = region_end < end ? region_end : end;
        const size_t n = chunk_end - at;
        void* dst = reinterpret_cast<void*>(at);
        const bool writable =
            (base & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE |
                     PAGE_EXECUTE_WRITECOPY)) != 0;
        if (writable) {
            std::memcpy(dst, in + (at - addr), n);
        } else {
            DWORD want = 0;
            if (base == PAGE_READONLY) {
                want = PAGE_READWRITE;
            } else if (base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE) {
                want = PAGE_EXECUTE_READWRITE;
            } else {
                return false;
            }
            DWORD old = 0;
            if (!VirtualProtect(dst, n, want, &old)) return false;
            std::memcpy(dst, in + (at - addr), n);
            DWORD ignored = 0;
            VirtualProtect(dst, n, old, &ignored);
        }
        at = chunk_end;
    }
    FlushInstructionCache(GetCurrentProcess(), reinterpret_cast<void*>(addr), len);
    return true;
}

bool dump_image(uintptr_t base, const std::wstring& path, DumpStats& stats) {
    stats = DumpStats{};
    stats.base = base;
    if (!base) return false;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    size_t size = nt->OptionalHeader.SizeOfImage;
    if (size < 0x1000 || size > (size_t)0x40000000) return false;
    stats.image_size = size;

    HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        stats.error = GetLastError();
        return false;
    }

    const size_t chunk = 64u << 10;
    static unsigned char buf[64 * 1024];
    HANDLE self = GetCurrentProcess();
    size_t done = 0;

    while (done < size) {
        const size_t n = size - done < chunk ? size - done : chunk;
        SIZE_T got = 0;
        bool ok = ReadProcessMemory(self, reinterpret_cast<LPCVOID>(base + done), buf, n, &got) &&
                  got == n;

        if (!ok) {
            // Hyperion can leave a page execute-only until something runs it. Ask
            // for read access for the length of this copy, then put the original
            // protection back. A refusal is not fatal: the page is recorded as a
            // zero page below.
            DWORD old = 0;
            if (VirtualProtect(reinterpret_cast<void*>(base + done), n, PAGE_EXECUTE_READ, &old)) {
                SIZE_T again = 0;
                ok = ReadProcessMemory(self, reinterpret_cast<LPCVOID>(base + done), buf, n,
                                       &again) &&
                     again == n;
                DWORD ignored = 0;
                VirtualProtect(reinterpret_cast<void*>(base + done), n, old, &ignored);
                if (ok) ++stats.unlocked;
            }
        }

        if (!ok) {
            std::memset(buf, 0, n);
            ++stats.zero_pages;
        }

        DWORD written = 0;
        if (!WriteFile(f, buf, (DWORD)n, &written, nullptr) || written != n) {
            stats.error = GetLastError();
            break;
        }
        done += n;
    }

    CloseHandle(f);
    stats.written = done;
    return stats.error == 0 && done == size;
}

}  // namespace rbx::mem
