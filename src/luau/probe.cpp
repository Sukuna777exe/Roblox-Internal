// file: src/luau/probe.cpp — detour on luaD_rawrunprotected: the offset oracle
#include "luau/probe.hpp"

#include "common/log.hpp"
#include "common/mem.hpp"
#include "hook/detour.hpp"
#include "luau/api.hpp"

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <intrin.h>

namespace rbx::luau::probe {
namespace {

using RawFn = int (RBX_CALL*)(lua_State*, void*, void*);

// Trampoline MinHook hands back: the original prologue plus a jump into the
// function body after the patched bytes. Our own execution path uses this, not
// the patched entry, so the recorder never sees its own calls.
RawFn g_tramp = nullptr;
std::atomic<bool> g_armed{false};
std::atomic<void*> g_landing{nullptr};
std::atomic<unsigned long long> g_calls{0};

struct Slot {
    uint64_t f = 0;      // Pfunc the caller passed
    uint64_t site = 0;   // return address inside the caller
    uint64_t L = 0;      // the lua_State that crossed the edge
    uint64_t n = 0;      // how many times this Pfunc was observed
};

constexpr int kSlots = 96;
Slot g_slot[kSlots];
std::atomic<int> g_used{0};
volatile long g_lock = 0;

// One line of raw bytes so the offline disassembler can carry the load. Reads go
// through RPM: a wrong page returns false instead of killing the client, which
// is the only protection available inside a manually mapped image.
void hex_at(uintptr_t at, size_t n, char* out, size_t cap) {
    unsigned char buf[32]{};
    size_t got = n < sizeof(buf) ? n : sizeof(buf);
    if (!mem::read(at, buf, got)) {
        std::snprintf(out, cap, "<unreadable>");
        return;
    }
    size_t o = 0;
    for (size_t i = 0; i < got && o + 3 < cap; ++i) {
        o += (size_t)std::snprintf(out + o, cap - o, "%02x", buf[i]);
    }
    if (o < cap) out[o] = 0;
}

// Function boundaries in this image are not described by any table: the
// exception directory is stripped. What is left is the MSVC linker's int3
// padding between functions, so a run of 0xCC is the boundary marker. This is
// the same rule tools/rdump.py uses offline, just applied to live bytes.
uintptr_t fn_start(uintptr_t at, uintptr_t lo) {
    constexpr size_t kWin = 0x600;
    if (at < lo + 4) return 0;
    uintptr_t from = at - kWin;
    if (from < lo) from = lo;
    size_t len = (size_t)(at - from);
    unsigned char buf[kWin]{};
    if (len > sizeof(buf)) len = sizeof(buf);
    if (!mem::read(from, buf, len)) return 0;

    int run = 0;
    for (size_t i = len; i-- > 1;) {
        if (buf[i] == 0xCC) {
            if (++run >= 3) {
                // Skip the whole filler run, then the next byte is the entry.
                size_t j = i;
                while (j + 1 < len && buf[j + 1] == 0xCC) ++j;
                uintptr_t start = from + j + 1;
                return start <= at ? start : 0;
            }
        } else {
            run = 0;
        }
    }
    return 0;
}

void record(lua_State* L, void* f, uintptr_t site) {
    g_calls.fetch_add(1, std::memory_order_relaxed);
    if (!g_landing.load(std::memory_order_relaxed)) {
        g_landing.store(L, std::memory_order_relaxed);
    }

    const uint64_t fv = (uint64_t)(uintptr_t)f;
    const int used = g_used.load(std::memory_order_acquire);
    for (int i = 0; i < used; ++i) {
        if (g_slot[i].f == fv) {
            g_slot[i].n += 1;
            return;
        }
    }

    while (InterlockedCompareExchange(&g_lock, 1, 0) != 0) YieldProcessor();
    const int n = g_used.load(std::memory_order_relaxed);
    int hit = -1;
    for (int i = 0; i < n; ++i) {
        if (g_slot[i].f == fv) {
            hit = i;
            break;
        }
    }
    if (hit >= 0) {
        g_slot[hit].n += 1;
    } else if (n < kSlots) {
        g_slot[n].f = fv;
        g_slot[n].site = (uint64_t)site;
        g_slot[n].L = (uint64_t)(uintptr_t)L;
        g_slot[n].n = 1;
        g_used.store(n + 1, std::memory_order_release);
    }
    InterlockedExchange(&g_lock, 0);
}

__declspec(noinline) int RBX_CALL detour(lua_State* L, void* f, void* ud) {
    // The patch is a jump, not a call, so the top of stack at entry is still the
    // return address the caller pushed. That address is inside luau_load,
    // lua_resume or luaD_pcall - whichever function owns this protected call.
    void* site = _ReturnAddress();
    record(L, f, (uintptr_t)site);
    return g_tramp(L, f, ud);
}

}  // namespace

bool arm(uintptr_t module_base) {
    if (g_armed.load()) return true;
    if (!module_base) {
        log::write("probe: no module base");
        return false;
    }
    if (!hook::init()) {
        log::write("probe: MinHook init refused");
        return false;
    }

    void* target = reinterpret_cast<void*>(module_base + kRvaRawProtected);
    void* orig = nullptr;
    if (!hook::attach(target, reinterpret_cast<void*>(&detour), &orig,
                      "luaD_rawrunprotected")) {
        return false;
    }

    g_tramp = reinterpret_cast<RawFn>(orig);
    // Route this image's own protected calls through the trampoline: same
    // semantics as the patched entry, but it never re-enters the recorder.
    rawrunprotected = reinterpret_cast<decltype(rawrunprotected)>(g_tramp);
    g_armed.store(true);
    log::write("probe: armed target=%p trampoline=%p (image rva 0x%llx)", target, orig,
               (unsigned long long)kRvaRawProtected);
    return true;
}

bool armed() { return g_armed.load(); }

void* captured() { return g_landing.load(std::memory_order_relaxed); }

unsigned long long calls() { return g_calls.load(std::memory_order_relaxed); }

int distinct() { return g_used.load(std::memory_order_acquire); }

void report() {
    const int n = g_used.load(std::memory_order_acquire);
    log::write("probe: %llu protected calls, %d distinct Pfunc",
               (unsigned long long)g_calls.load(std::memory_order_relaxed), n);

    // Every candidate below is logged as an absolute VA; subtract the image base
    // (printed in the boot log) to get the RVA that executor.ini wants.
    const uintptr_t lo = 0;
    for (int i = 0; i < n; ++i) {
        const Slot& s = g_slot[i];
        char fbytes[80]{};
        char sbytes[80]{};
        hex_at((uintptr_t)s.f, 24, fbytes, sizeof fbytes);
        hex_at((uintptr_t)s.site - 20, 24, sbytes, sizeof sbytes);

        const uintptr_t fstart = fn_start((uintptr_t)s.f, lo);
        const uintptr_t sstart = fn_start((uintptr_t)s.site, lo);
        log::write("probe: pfunc=%llx calls=%llu", (unsigned long long)s.f,
                   (unsigned long long)s.n);
        log::write("probe:   pfunc start=%llx bytes=%s", (unsigned long long)fstart, fbytes);
        log::write("probe:   site=%llx caller start=%llx bytes=%s",
                   (unsigned long long)s.site, (unsigned long long)sstart, sbytes);
    }
}

}  // namespace rbx::luau::probe
