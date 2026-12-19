// file: src/common/mem.hpp — fault-proof reads for a manually mapped image
//
// A manually mapped image is absent from the PEB module list, so
// RtlLookupFunctionEntry cannot find its UNWIND_INFO. That makes __try/__except
// inert here: a bad pointer is an immediate process kill, not a caught
// exception.
//
// ReadProcessMemory on your own process is the one primitive that cannot fault:
// it walks the address the same way a probe would and returns FALSE for an
// unmapped page, a guard page, a no-access page, or a page that dies mid-copy.
// That is the guard. VirtualQuery-based validation stays as a cheap pre-filter
// for bulk loops, never as the safety net.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace rbx::mem {

// True when [addr, addr+len) is committed, readable, and free of
// PAGE_GUARD/PAGE_NOACCESS over its whole span.
bool readable(uintptr_t addr, size_t len);

// Never faults. Returns false when any byte of the span is unreadable.
bool read(uintptr_t addr, void* out, size_t len);

template <typename T>
bool read(uintptr_t addr, T& out) {
    return read(addr, &out, sizeof(T));
}

// Never faults. Used for the few places that patch a struct field in the live
// VM (identity, capability mask) where a C API call is unavailable.
bool write(uintptr_t addr, const void* src, size_t len);

template <typename T>
bool write(uintptr_t addr, const T& v) {
    return write(addr, &v, sizeof(T));
}

// Writes the mapped image at `base` (SizeOfImage bytes, offset == RVA) to `path`
// using self-reads only. Pages the protection refuses to decode read back as
// zeroes; the return value reports how many pages that was so the caller can
// tell a complete dump from a partial one.
struct DumpStats {
    uintptr_t base = 0;
    size_t image_size = 0;
    size_t written = 0;
    size_t zero_pages = 0;
    size_t unlocked = 0;
    size_t error = 0;
};

bool dump_image(uintptr_t base, const std::wstring& path, DumpStats& stats);

}  // namespace rbx::mem
