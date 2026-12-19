// file: src/core/vm_stack.cpp — CallInfo chain walker (0.751.1594 layout)
//
// Every field access goes through rbx::mem::read/write (ReadProcessMemory /
// WriteProcessMemory-backed on self), so a garbage lua_State* or a torn-down
// thread returns false instead of faulting. No Lua API calls, no dependency on
// exported symbols.
#include "core/vm_stack.hpp"

#include "common/mem.hpp"

namespace rbx::vmstack {
namespace {

// Canonical user-mode ceiling; mem::read is the real guard, this only rejects
// values that would turn offset arithmetic into nonsense before the read.
constexpr uintptr_t kUserMax = 0x00007FFFFFFFFFFFull;

bool usable_ptr(uintptr_t p) {
    return p >= 0x10000 && p < kUserMax && (p & 0x7) == 0;
}

struct Chain {
    uintptr_t ci;
    uintptr_t base_ci;
    int depth;
};

// L->ci / L->base_ci with the VM's own invariants:
//   ci >= base_ci, (ci - base_ci) % 0x30 == 0, frames <= LUAI_MAXCALLS (0x4e20).
bool read_chain(lua_State* thread, Chain& out) {
    const uintptr_t L = reinterpret_cast<uintptr_t>(thread);
    if (!usable_ptr(L)) return false;

    uintptr_t ci = 0;
    uintptr_t base_ci = 0;
    if (!mem::read(L + layout::kStateCi, ci) || !mem::read(L + layout::kStateBaseCi, base_ci))
        return false;
    if (!usable_ptr(ci) || !usable_ptr(base_ci)) return false;
    if (ci < base_ci) return false;

    const uintptr_t span = ci - base_ci;
    if (span % layout::kCiStride != 0) return false;
    const uintptr_t count = span / layout::kCiStride;
    if (count >= layout::kMaxDepth) return false;

    out.ci = ci;
    out.base_ci = base_ci;
    out.depth = static_cast<int>(count);
    return true;
}

// CallInfo at `ci`: base, func, top, nresults. Sanity:
//   base/func/top are 8-aligned user pointers and top never sits below base.
bool frame_read(uintptr_t ci, Frame& out) {
    uintptr_t base = 0;
    uintptr_t func = 0;
    uintptr_t top = 0;
    int32_t nresults = 0;
    if (!mem::read(ci + layout::kCiBase, base)) return false;
    if (!mem::read(ci + layout::kCiFunc, func)) return false;
    if (!mem::read(ci + layout::kCiTop, top)) return false;
    if (!mem::read(ci + layout::kCiNresults, nresults)) return false;
    if (!usable_ptr(base) || !usable_ptr(func) || !usable_ptr(top)) return false;
    if (top < base) return false;

    out.ci = ci;
    out.func = func;
    out.base = base;
    out.nresults_flags = static_cast<int>(nresults);
    return true;
}

// Frame pointer for `level`, validating against the chain. Mirrors the VM's
// unsigned(level) < unsigned((ci - base_ci) / 0x30) test (0x24C573C, 0x24D982C).
bool frame_ptr(const Chain& chain, int level, uintptr_t& ci_out) {
    if (level < 0) return false;
    if (static_cast<uintptr_t>(level) >= static_cast<uintptr_t>(chain.depth)) return false;
    ci_out = chain.ci - static_cast<uintptr_t>(level) * layout::kCiStride;
    return true;
}

}  // namespace

bool frame_at(lua_State* thread, int level, Frame& out) {
    Chain chain{};
    if (!read_chain(thread, chain)) return false;

    uintptr_t ci = 0;
    if (!frame_ptr(chain, level, ci)) return false;

    Frame tmp{};
    if (!frame_read(ci, tmp)) return false;
    out = tmp;
    return true;
}

bool range(lua_State* thread, int level, uintptr_t& base, uintptr_t& limit) {
    Chain chain{};
    if (!read_chain(thread, chain)) return false;

    uintptr_t ci = 0;
    if (!frame_ptr(chain, level, ci)) return false;

    Frame frame{};
    if (!frame_read(ci, frame)) return false;

    // Upper bound: ci->top always; clamped by the live top for the innermost
    // frame (level 0) or by the callee's func slot for a caller frame (level>0,
    // younger ci = ci + 0x30 — the callee's TValues start at its func).
    uintptr_t upper = 0;
    if (!mem::read(ci + layout::kCiTop, upper) || upper < frame.base) return false;

    uintptr_t cap = 0;
    if (level == 0) {
        if (!mem::read(reinterpret_cast<uintptr_t>(thread) + layout::kStateTop, cap)) return false;
    } else {
        if (!mem::read(ci + layout::kCiStride + layout::kCiFunc, cap)) return false;
    }
    if (!usable_ptr(cap)) return false;
    if (cap < upper) upper = cap;
    if (upper <= frame.base) return false;

    const uint64_t span = static_cast<uint64_t>(upper - frame.base);
    if (span % layout::kTValueSize != 0) return false;

    base = frame.base;
    limit = upper;
    return true;
}

bool slot(lua_State* thread, int level, int slot1, uint64_t out16[2]) {
    if (!out16) return false;
    out16[0] = 0;
    out16[1] = 0;
    if (slot1 <= 0) return false;

    uintptr_t base = 0;
    uintptr_t limit = 0;
    if (!range(thread, level, base, limit)) return false;

    const uint64_t span = static_cast<uint64_t>(limit - base);
    const uint64_t off = static_cast<uint64_t>(slot1 - 1) * layout::kTValueSize;
    if (off > span || span - off < layout::kTValueSize) return false;

    const uintptr_t addr = base + static_cast<uintptr_t>(off);
    if (!mem::read(addr, out16, layout::kTValueSize)) {
        out16[0] = 0;
        out16[1] = 0;
        return false;
    }
    return true;
}

bool write_slot(lua_State* thread, int level, int slot1, const uint8_t raw16[16]) {
    if (!raw16) return false;
    if (slot1 <= 0) return false;

    uintptr_t base = 0;
    uintptr_t limit = 0;
    if (!range(thread, level, base, limit)) return false;

    const uint64_t span = static_cast<uint64_t>(limit - base);
    const uint64_t off = static_cast<uint64_t>(slot1 - 1) * layout::kTValueSize;
    if (off > span || span - off < layout::kTValueSize) return false;

    const uintptr_t addr = base + static_cast<uintptr_t>(off);
    return mem::write(addr, raw16, layout::kTValueSize);
}

int depth(lua_State* thread) {
    Chain chain{};
    if (!read_chain(thread, chain)) return 0;
    return chain.depth;
}

}  // namespace rbx::vmstack
