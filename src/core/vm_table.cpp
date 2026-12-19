// file: src/core/vm_table.cpp - read-only LuaTable walker (0.751.1594 layout)
//
// Every field access goes through rbx::mem::read (ReadProcessMemory on self),
// so a garbage table pointer, a freed node array, or a torn-down object returns
// false instead of faulting. No writes, no Lua API calls, no exported symbols.
//
// Derivation sites (docs/B3_TABLE.md has the full byte-level evidence):
//   luaH_new field init   0x24C4F26..0x24C4F62
//   array element getter  0x254F800  (1-based, stride 0x10, base Table+0x28)
//   hash bucket + chain   0x2514633..0x2514688 (stride 0x20, tt:4 | next:28)
//   node key/value copy   0x24F02FE..0x24F0316
//   TString len/data      0x156A76A (eq) and 0x1F5A3E5 (luaS_newlstr call)
#include "core/vm_table.hpp"

#include <cstring>

#include "common/mem.hpp"

namespace rbx::vmtable {
namespace {

constexpr uintptr_t kUserMax = 0x00007FFFFFFFFFFFull;

bool usable_ptr(uintptr_t p) {
    return p >= 0x10000 && p < kUserMax && (p & 0x7) == 0;
}

// The node dword at +0x1C packs tt into the low 4 bits and the chain link into
// the high 28; the VM masks with `and eax, 0xF` before ever looking at the tag
// (0x24F030C), so we do the same before building a TValue-shaped key.
void key_to_tv(uintptr_t node, uint64_t out[2]) {
    uint64_t payload = 0;
    uint32_t extra = 0;
    uint32_t packed = 0;
    mem::read(node + off::kNodeKeyPayload, payload);
    mem::read(node + off::kNodeKeyExtra, extra);
    mem::read(node + off::kNodeKeyTagNext, packed);
    out[0] = payload;
    out[1] = static_cast<uint64_t>(extra) | (static_cast<uint64_t>(packed & 0xFu) << 32);
}

void set_number_key(uint64_t out[2], int idx1) {
    const double n = static_cast<double>(idx1);
    uint64_t bits = 0;
    static_assert(sizeof(bits) == sizeof(n));
    std::memcpy(&bits, &n, sizeof(bits));
    out[0] = bits;
    out[1] = static_cast<uint64_t>(kTagNumber) << 32;
}

// Whole-span readability. A Table's array and node blocks are each a single
// allocation, so either the entire span is committed or nothing is worth
// walking. This keeps a plausible-looking garbage header from turning into
// millions of failed per-node reads.
bool span_ok(uintptr_t base, size_t bytes) {
    if (base == 0 || bytes == 0) return false;
    if (bytes > (size_t{1} << 32)) return false;
    return mem::readable(base, bytes);
}

uint32_t value_tag(const uint64_t tv[2]) {
    return static_cast<uint32_t>(tv[1] >> 32);
}

}  // namespace

bool view(const void* table, TableView& out) {
    out = TableView{};

    const uintptr_t t = reinterpret_cast<uintptr_t>(table);
    if (!usable_ptr(t)) return false;

    uint8_t tag = 0;
    if (!mem::read(t + off::kTag, tag) || tag != kTableTag) return false;

    int32_t sizearray = 0;
    uint8_t lsizenode = 0;
    uint8_t readonly = 0;
    if (!mem::read(t + off::kSizearray, sizearray)) return false;
    if (!mem::read(t + off::kLsizenode, lsizenode)) return false;
    if (!mem::read(t + off::kReadonly, readonly)) return false;
    if (sizearray < 0) return false;
    if (lsizenode > kMaxLsizenode) return false;

    uintptr_t array = 0;
    uintptr_t nodes = 0;
    uintptr_t metatable = 0;
    if (!mem::read(t + off::kArray, array)) return false;
    if (!mem::read(t + off::kNode, nodes)) return false;
    if (!mem::read(t + off::kMetatable, metatable)) return false;

    // A table with a non-zero sizearray always owns its array block; NULL here
    // means the header is not a table we trust.
    if (sizearray > 0 && array == 0) return false;

    out.array = array;
    out.sizearray = sizearray;
    out.nodes = nodes;
    out.nodecount = 1 << lsizenode;
    out.readonly = readonly != 0;
    out.metatable = metatable;
    return true;
}

bool array_value(const TableView& tv, int idx1, uint64_t out16[2]) {
    out16[0] = 0;
    out16[1] = 0;
    if (idx1 < 1 || idx1 > tv.sizearray) return false;
    if (tv.array == 0) return false;

    const uintptr_t elem = tv.array + static_cast<uintptr_t>(idx1 - 1) * off::kTvStride;
    uint64_t raw[2] = {0, 0};
    if (!mem::read(elem, raw, sizeof(raw))) return false;
    if (value_tag(raw) == kTagNil) return false;

    out16[0] = raw[0];
    out16[1] = raw[1];
    return true;
}

bool node_at(const void* table, int i, uint64_t key16[2], uint64_t val16[2], bool& live) {
    key16[0] = 0;
    key16[1] = 0;
    val16[0] = 0;
    val16[1] = 0;
    live = false;

    TableView tv;
    if (!view(table, tv)) return false;
    if (i < 0 || i >= tv.nodecount) return false;
    if (tv.nodes == 0) return false;

    const uintptr_t node = tv.nodes + static_cast<uintptr_t>(i) * off::kNodeStride;
    uint64_t raw[2] = {0, 0};
    if (!mem::read(node + off::kNodeValPayload, raw, sizeof(raw))) return false;

    key_to_tv(node, key16);
    val16[0] = raw[0];
    val16[1] = raw[1];
    // luaH_next's own test: `!ttisnil(gval(n))`. A DEADKEY node always has a
    // nil value, so this one predicate covers empty and dead slots alike.
    live = value_tag(val16) != kTagNil;
    return true;
}

void for_each_entry(const void* table,
                    void (*cb)(void* ctx, const uint64_t key16[2], const uint64_t val16[2]),
                    void* ctx) {
    if (cb == nullptr) return;

    TableView tv;
    if (!view(table, tv)) return;

    // --- array part: key = number (i + 1), value = array[i] ---------------
    if (tv.sizearray > 0 && tv.array != 0) {
        const size_t bytes = static_cast<size_t>(tv.sizearray) * off::kTvStride;
        if (span_ok(tv.array, bytes)) {
            for (int i = 0; i < tv.sizearray; ++i) {
                uint64_t raw[2] = {0, 0};
                if (!mem::read(tv.array + static_cast<uintptr_t>(i) * off::kTvStride, raw,
                               sizeof(raw)))
                    break;
                if (value_tag(raw) == kTagNil) continue;

                uint64_t key[2];
                set_number_key(key, i + 1);
                cb(ctx, key, raw);
            }
        }
    }

    // --- hash part: node index order, skipping nil-valued slots -----------
    if (tv.nodes == 0 || tv.nodecount <= 0) return;

    const size_t bytes = static_cast<size_t>(tv.nodecount) * off::kNodeStride;
    if (!span_ok(tv.nodes, bytes)) return;

    for (int i = 0; i < tv.nodecount; ++i) {
        const uintptr_t node = tv.nodes + static_cast<uintptr_t>(i) * off::kNodeStride;

        uint64_t raw[2] = {0, 0};
        if (!mem::read(node + off::kNodeValPayload, raw, sizeof(raw))) break;
        if (value_tag(raw) == kTagNil) continue;

        uint64_t key[2];
        key_to_tv(node, key);
        cb(ctx, key, raw);
    }
}

bool read_string_value(const uint64_t tv[2], std::string& out) {
    out.clear();

    const uint32_t tag = value_tag(tv);
    if (tag != kTagString) return false;

    const uintptr_t str = static_cast<uintptr_t>(tv[0]);
    if (!usable_ptr(str)) return false;

    uint32_t len = 0;
    if (!mem::read(str + off::kStrLen, len)) return false;
    if (len > kMaxStringBytes) return false;
    if (len == 0) return true;

    // Data is inline at +0x18; confirm the whole span is committed before the
    // copy so a huge bogus length costs a false return, not a stall.
    if (!mem::readable(str + off::kStrData, len)) return false;

    out.resize(len);
    if (!mem::read(str + off::kStrData, out.data(), len)) {
        out.clear();
        return false;
    }
    return true;
}

}  // namespace rbx::vmtable
