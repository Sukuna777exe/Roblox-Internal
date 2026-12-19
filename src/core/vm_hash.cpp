// file: src/core/vm_hash.cpp - canonical SHA-384 fingerprint of a Luau Proto tree
//
// Canonical stream per Proto node, all integers little-endian fixed width:
//   "rbxexec-fnhash-v1\0" (18 bytes), marker 0x01,
//   u8 numparams, u8 isvararg, u8 maxstack, u8 nups, u8 flags,
//   u32 sizecode, raw instructions (sizecode*4 bytes),
//   u32 sizek, raw 16-byte TValues (sizek*16 bytes),
//   u32 sizep, then per child: u8 0/1 and, when 1, the child's own stream.
// Excluded: source, lineinfo, debugname, pointers, linedefined.
#include "core/vm_hash.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

#include "common/mem.hpp"
#include "core/sha384.hpp"
#include "core/vm_proto.hpp"

namespace rbx::vmhash {
namespace {

// sizeof("rbxexec-fnhash-v1") == 18, including the trailing NUL.
constexpr char kDomainTag[] = "rbxexec-fnhash-v1";
constexpr uint8_t kMarker = 0x01;

constexpr int kMaxDepth = 64;
constexpr int kMaxNodes = 4096;
constexpr int32_t kMaxCount = 1 << 20;  // reject absurd counts outright

// Read granularity for instruction/constant spans: keeps a hostile count from
// forcing one giant allocation while still hashing the full raw bytes.
constexpr size_t kSpanChunk = 64 * 1024;

struct Emitter {
    rbx::sha384::Hasher h;
    std::vector<uint8_t> chunk;
    int nodes = 0;

    Emitter() : chunk(kSpanChunk) {}

    void bytes(const void* p, size_t n) { h.update(p, n); }

    void u8(uint8_t v) { h.update(&v, 1); }

    void u32le(uint32_t v) {
        const uint8_t b[4] = {
            static_cast<uint8_t>(v),
            static_cast<uint8_t>(v >> 8),
            static_cast<uint8_t>(v >> 16),
            static_cast<uint8_t>(v >> 24),
        };
        h.update(b, sizeof(b));
    }

    bool span(uintptr_t addr, size_t len) {
        if (len == 0) return true;
        if (addr == 0) return false;
        size_t done = 0;
        while (done < len) {
            const size_t n = len - done < chunk.size() ? len - done : chunk.size();
            if (!rbx::mem::read(addr + done, chunk.data(), n)) return false;
            h.update(chunk.data(), n);
            done += n;
        }
        return true;
    }
};

bool emit_proto(Emitter& e, uintptr_t proto, int depth) {
    if (depth > kMaxDepth) return false;
    if (++e.nodes > kMaxNodes) return false;
    if (proto == 0) return false;

    // Existing reader validates alignment, tag, and that the pointer fields
    // are readable; it also gives the decoded instructions/constants pointers.
    rbx::vmproto::Geometry g;
    if (!rbx::vmproto::geometry(reinterpret_cast<const void*>(proto), g)) return false;

    using rbx::vmproto::off::kFlags;
    using rbx::vmproto::off::kIsVararg;
    using rbx::vmproto::off::kMaxStackSize;
    using rbx::vmproto::off::kNumParams;
    using rbx::vmproto::off::kNups;
    using rbx::vmproto::off::kSizeCode;
    using rbx::vmproto::off::kSizeK;
    using rbx::vmproto::off::kSizeP;
    using rbx::vmproto::off::kTag;

    uint8_t tag = 0, nups = 0, maxstack = 0, numparams = 0, flags = 0, isvararg = 0;
    if (!rbx::mem::read(proto + kTag, tag) || tag != rbx::vmproto::kProtoTag) return false;
    if (!rbx::mem::read(proto + kNups, nups)) return false;
    if (!rbx::mem::read(proto + kMaxStackSize, maxstack)) return false;
    if (!rbx::mem::read(proto + kNumParams, numparams)) return false;
    if (!rbx::mem::read(proto + kFlags, flags)) return false;
    if (!rbx::mem::read(proto + kIsVararg, isvararg)) return false;

    // geometry() clamps an absurd count to 0, which would silently drop the
    // array from the hash. Read the raw int32s so absurd values are refused.
    int32_t sizecode = 0, sizek = 0, sizep = 0;
    if (!rbx::mem::read(proto + kSizeCode, sizecode)) return false;
    if (!rbx::mem::read(proto + kSizeK, sizek)) return false;
    if (!rbx::mem::read(proto + kSizeP, sizep)) return false;
    if (sizecode < 0 || sizecode > kMaxCount) return false;
    if (sizek < 0 || sizek > kMaxCount) return false;
    if (sizep < 0 || sizep > kMaxCount) return false;

    e.bytes(kDomainTag, sizeof(kDomainTag));  // includes the trailing NUL
    e.u8(kMarker);
    e.u8(numparams);
    e.u8(isvararg);
    e.u8(maxstack);
    e.u8(nups);
    e.u8(flags);

    e.u32le(static_cast<uint32_t>(sizecode));
    if (!e.span(g.instructions, static_cast<size_t>(sizecode) * 4u)) return false;

    e.u32le(static_cast<uint32_t>(sizek));
    if (!e.span(g.constants, static_cast<size_t>(sizek) * 16u)) return false;

    e.u32le(static_cast<uint32_t>(sizep));
    for (int i = 0; i < sizep; ++i) {
        const uintptr_t child =
            rbx::vmproto::child_proto(reinterpret_cast<const void*>(proto), i);
        if (child == 0) {
            e.u8(0);
            continue;
        }
        e.u8(1);
        if (!emit_proto(e, child, depth + 1)) return false;
    }
    return true;
}

}  // namespace

bool hash_proto(uintptr_t proto, std::string& hex_out) {
    hex_out.clear();
    if (proto == 0) return false;

    Emitter e;
    if (!emit_proto(e, proto, 0)) return false;

    uint8_t d[48];
    e.h.finish(d);
    hex_out = rbx::sha384::hex(d);
    return true;
}

bool hash_closure(const void* closure, std::string& hex_out) {
    hex_out.clear();
    const uintptr_t c = reinterpret_cast<uintptr_t>(closure);
    if (c == 0) return false;

    // Closure+0x05 is isC: a nonzero byte means a C closure (no Proto to hash).
    uint8_t is_c = 0;
    if (!rbx::mem::read(c + 0x05, is_c)) return false;
    if (is_c != 0) return false;

    // Closure+0x18 is the Proto* (plain 8-byte pointer).
    uint64_t proto = 0;
    if (!rbx::mem::read(c + 0x18, proto)) return false;
    if (proto == 0) return false;

    return hash_proto(static_cast<uintptr_t>(proto), hex_out);
}

}  // namespace rbx::vmhash
