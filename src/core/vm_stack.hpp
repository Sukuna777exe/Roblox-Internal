// file: src/core/vm_stack.hpp — CallInfo chain reader/writer for debug.getstack
//
// Layout pinned to Roblox 0.751.1594 (image capmem1594b.bin, see docs/B3_STACK.md
// for the per-offset disassembly evidence). The CallInfo array is contiguous
// (Luau 0.750+ form): the previous frame is ci - 0x30, there is no linked
// previous/next pointer. All accesses go through rbx::mem::read/write, so a
// stale or hostile lua_State* costs a false return, never a fault.
#pragma once

#include <cstdint>

namespace rbx::vmstack {

// api.hpp models the VM state as opaque `void`; mirror that here so callers can
// pass rbx::luau::lua_State* without pulling the Luau bindings into this header.
using lua_State = void;

// One addressable call frame. `nresults_flags` is ci->nresults (int32 at
// ci+0x28); the paired flags word lives at ci+0x2c and is not packed here.
struct Frame {
    uintptr_t ci;             // CallInfo* (0x30-byte stride, previous = ci - 0x30)
    uintptr_t func;           // ci->func: TValue* holding the closure
    uintptr_t base;           // ci->base: TValue* of register 0; slot n = base + (n-1)*16
    int nresults_flags;       // ci->nresults
};

// Derived offsets (0.751.1594). Kept public so the selftest and callers that
// need a raw field (e.g. ci->p, savedpc, flags) share one table.
namespace layout {

// lua_State
constexpr uintptr_t kStateStatus = 0x03;      // uint8
constexpr uintptr_t kStateTop = 0x18;         // TValue*
constexpr uintptr_t kStateGlobal = 0x20;      // global_State*
constexpr uintptr_t kStateStackLast = 0x28;   // TValue*
constexpr uintptr_t kStateBase = 0x30;        // TValue*
constexpr uintptr_t kStateStack = 0x38;       // TValue*
constexpr uintptr_t kStateCi = 0x40;          // CallInfo*
constexpr uintptr_t kStateNCcalls = 0x58;     // uint16
constexpr uintptr_t kStateBaseCcalls = 0x5A;  // uint16
constexpr uintptr_t kStateGt = 0x70;          // TValue* (globals table, used when ci == base_ci)
constexpr uintptr_t kStateBaseCi = 0x80;      // CallInfo* (base of the ci array)

// CallInfo (stride 0x30)
constexpr uintptr_t kCiStride = 0x30;
constexpr uintptr_t kCiBase = 0x00;           // TValue*
constexpr uintptr_t kCiFunc = 0x08;           // TValue*
constexpr uintptr_t kCiTop = 0x10;            // TValue*
constexpr uintptr_t kCiProto = 0x18;          // Proto* (0 for C frames)
constexpr uintptr_t kCiSavedPc = 0x20;        // Instruction* / int errfunc union
constexpr uintptr_t kCiNresults = 0x28;       // int32
constexpr uintptr_t kCiFlags = 0x2C;          // uint32

// CallInfo flags (0.750 lstate.h, confirmed by the >>2 & 1 read at 0x24C5753)
constexpr uint32_t kFlagReturn = 1u << 0;
constexpr uint32_t kFlagHandle = 1u << 1;
constexpr uint32_t kFlagNative = 1u << 2;
constexpr uint32_t kFlagOpYield = 1u << 3;
constexpr uint32_t kFlagPcall = 1u << 4;

// TValue
constexpr uintptr_t kTValueSize = 0x10;
constexpr uintptr_t kTValueTag = 0x0C;        // int32 type tag (nil=0, string=5, table=6, function=7)

// growCI rejects once (ci - base_ci) / 0x30 + 1 >= 0x4e20 (LUAI_MAXCALLS = 20000,
// 0x24CACBF..0x24CACC7); the reader caps at the same 0x4e20 frames.
constexpr uintptr_t kMaxDepth = 0x4E20;

}  // namespace layout

// Frame at `level` on `thread`: level 0 is thread's current ci, level 1 its
// caller, ... Valid iff unsigned(level) < unsigned(depth(thread)) (the VM's own
// comparison at 0x24C573C / 0x24D982C). Fills `out` only on success.
bool frame_at(lua_State* thread, int level, Frame& out);

// Reads the 16-byte TValue at register `slot1` (1-based: base + (slot1-1)*16)
// of frame `level` into `out16` (value qword in [0], tag dword in [1] low half,
// padding in [1] high half). Bounds: slot fully below min(ci->top, younger
// frame's func) for level > 0, min(ci->top, L->top) for level 0. Zeroes
// `out16` and returns false on any out-of-range/garbage input.
bool slot(lua_State* thread, int level, int slot1, uint64_t out16[2]);

// Resolves frame `level` to its register array [base, limit): same chain,
// frame, cap and alignment validation slot() applies. `limit` is the exclusive
// end: min(ci->top, L->top) for level 0, min(ci->top, younger callee ci->func)
// for level > 0. On success writes base/limit; on any failure returns false
// and leaves the outputs untouched. Never faults (rbx::mem::read only).
bool range(lua_State* thread, int level, uintptr_t& base, uintptr_t& limit);

// Writes the 16-byte TValue `raw16` into register `slot1` (1-based:
// base + (slot1-1)*16) of frame `level`. Requires slot1 >= 1, non-null raw16,
// and the full 16-byte slot below `limit` as resolved by range(). Returns
// false on any invalid input without touching memory. Goes through
// rbx::mem::write only.
bool write_slot(lua_State* thread, int level, int slot1, const uint8_t raw16[16]);

// Number of addressable call frames: (L->ci - L->base_ci) / 0x30, the VM's own
// lua_stackdepth. 0 on garbage. Note the base_ci sentinel itself is not
// addressable by level (level depth-1 is base_ci + 0x30).
int depth(lua_State* thread);

}  // namespace rbx::vmstack
