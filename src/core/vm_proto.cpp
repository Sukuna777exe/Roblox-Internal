// file: src/core/vm_proto.cpp - Luau Proto reader for Roblox 0.751.1594
//
// Every offset is from docs/B3_PROTO.md, derived from the 0.751 image
// (capmem1594b.bin / capmem.bin). This file only reads; it never writes.
#include "core/vm_proto.hpp"

#include <cstring>

#include "common/mem.hpp"

namespace rbx::vmproto {
namespace {

// A damaged count must not turn into a 100 GB pointer walk.
constexpr int kMaxArray = 1 << 20;

bool read_u8(uintptr_t addr, uint8_t& out) { return rbx::mem::read(addr, out); }

bool read_i32(uintptr_t addr, int32_t& out) { return rbx::mem::read(addr, out); }

bool read_u64(uintptr_t addr, uint64_t& out) { return rbx::mem::read(addr, out); }

int clamp_count(int32_t n) {
    if (n <= 0) return 0;
    return n > kMaxArray ? 0 : n;  // absurd -> treat as damaged
}

// field stores (field - target): target = field - stored.
uintptr_t decode_sub(uintptr_t field, uint64_t stored) {
    return static_cast<uintptr_t>(static_cast<uint64_t>(field) - stored);
}

// field stores (target - field): target = field + stored.
uintptr_t decode_add(uintptr_t field, uint64_t stored) {
    return static_cast<uintptr_t>(static_cast<uint64_t>(field) + stored);
}

// field stores (field XOR target): target = field XOR stored.
uintptr_t decode_xor(uintptr_t field, uint64_t stored) {
    return static_cast<uintptr_t>(static_cast<uint64_t>(field) ^ stored);
}

// True when `proto` is a readable, 8-aligned Proto (tag byte matches).
bool is_proto(uintptr_t proto) {
    if (proto == 0 || (proto & 7) != 0) return false;
    uint8_t tag = 0;
    return read_u8(proto + off::kTag, tag) && tag == kProtoTag;
}

}  // namespace

bool geometry(const void* proto, Geometry& out) {
    out = Geometry{};
    const uintptr_t p = reinterpret_cast<uintptr_t>(proto);
    if (!is_proto(p)) return false;

    uint8_t maxstack = 0, vararg = 0, tag_unused = 0;
    int32_t sizecode = 0, sizek_v = 0, sizep_v = 0;

    uint64_t code = 0, k = 0, plist = 0;
    uint64_t source_enc = 0;
    int32_t linedefined = 0;

    if (!read_u8(p + off::kMaxStackSize, maxstack)) return false;
    if (!read_u8(p + off::kIsVararg, vararg)) return false;
    (void)tag_unused;
    if (!read_i32(p + off::kSizeCode, sizecode)) return false;
    if (!read_i32(p + off::kSizeK, sizek_v)) return false;
    if (!read_i32(p + off::kSizeP, sizep_v)) return false;
    if (!read_u64(p + off::kInstructions, code)) return false;
    if (!read_u64(p + off::kConstants, k)) return false;
    if (!read_u64(p + off::kProtos, plist)) return false;
    if (!read_u64(p + off::kSource, source_enc)) return false;
    if (!read_i32(p + off::kLineDefined, linedefined)) return false;

    out.instructions = code;
    out.sizecode = clamp_count(sizecode);
    out.constants = k;
    out.sizek = clamp_count(sizek_v);
    out.protos = plist;
    out.sizep = clamp_count(sizep_v);
    out.stacksize = maxstack;
    out.vararg = vararg != 0;
    out.source = decode_xor(p + off::kSource, source_enc);
    out.linedefined = linedefined;
    return true;
}

int sizek(const void* proto) {
    const uintptr_t p = reinterpret_cast<uintptr_t>(proto);
    if (!is_proto(p)) return 0;
    int32_t n = 0;
    if (!read_i32(p + off::kSizeK, n)) return 0;
    return clamp_count(n);
}

bool constant(const void* proto, int idx, uint64_t out16[2]) {
    if (!out16) return false;
    out16[0] = out16[1] = 0;
    const uintptr_t p = reinterpret_cast<uintptr_t>(proto);
    if (!is_proto(p) || idx < 0 || idx >= sizek(proto)) return false;
    uint64_t k = 0;
    if (!read_u64(p + off::kConstants, k) || k == 0) return false;
    // TValue is 16 bytes: value qword at +0, extra qword at +8, tag dword at +0xC.
    const uintptr_t slot = k + static_cast<uintptr_t>(idx) * 16;
    return rbx::mem::read(slot, out16, 16);
}

int sizep(const void* proto) {
    const uintptr_t p = reinterpret_cast<uintptr_t>(proto);
    if (!is_proto(p)) return 0;
    int32_t n = 0;
    if (!read_i32(p + off::kSizeP, n)) return 0;
    return clamp_count(n);
}

uintptr_t child_proto(const void* proto, int idx) {
    const uintptr_t p = reinterpret_cast<uintptr_t>(proto);
    if (!is_proto(p) || idx < 0 || idx >= sizep(proto)) return 0;
    uint64_t arr = 0;
    if (!read_u64(p + off::kProtos, arr) || arr == 0) return 0;
    uint64_t child = 0;
    if (!read_u64(arr + static_cast<uintptr_t>(idx) * 8, child)) return 0;
    return static_cast<uintptr_t>(child);
}

}  // namespace rbx::vmproto
