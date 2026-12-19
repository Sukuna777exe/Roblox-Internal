// file: src/core/vm_table.hpp — read-only LuaTable walker for Roblox 0.751.1594
//
// Layout pinned to the 0.751.1594 image dump (capmem1594b.bin, file offset ==
// RVA). Every constant below carries a disassembly site in docs/B3_TABLE.md;
// nothing here is inherited from the 0.750 source tree without image proof.
//
// Two shapes matter:
//   LuaTable (0x30 bytes) — tt at +0x00, sizearray at +0x08, metatable at
//     +0x10, node at +0x20, array at +0x28.
//   LuaNode (0x20 bytes) — value TValue at +0x00 (payload/extra/tag at
//     +0x00/+0x08/+0x0C), key at +0x10 (payload +0x10, extra +0x18, and a
//     packed dword at +0x1C holding `tt:4 | next:28`).
//
// Every read goes through rbx::mem::read (ReadProcessMemory on self), so a
// stale or hostile table pointer costs a false return, never a fault.
#pragma once

#include <cstdint>
#include <string>

namespace rbx::vmtable {

// Mirrors the api.hpp convention: the VM is opaque here so callers can pass
// rbx::luau::lua_State* without pulling the Luau bindings into this header.
using lua_State = void;

namespace off {

// ---- LuaTable object (kTableBytes = 0x30) --------------------------------
constexpr uintptr_t kTag        = 0x00;  // byte; 6 = LUA_TTABLE (luaH_new)
constexpr uintptr_t kMemcat     = 0x01;  // byte
constexpr uintptr_t kMarked     = 0x02;  // byte GC colour
constexpr uintptr_t kFlags      = 0x03;  // byte tmcache/flags
constexpr uintptr_t kLsizenode  = 0x04;  // byte; nodecount = 1 << this
constexpr uintptr_t kSafeenv    = 0x05;  // byte
constexpr uintptr_t kReadonly   = 0x06;  // byte; != 0 => table is readonly
constexpr uintptr_t kReserved7  = 0x07;  // byte; luaH_new writes 0xFF here
constexpr uintptr_t kSizearray  = 0x08;  // int32; length of the array part
constexpr uintptr_t kAboundary  = 0x0C;  // int32; array boundary / lastfree
constexpr uintptr_t kMetatable  = 0x10;  // LuaTable* (NULL when unset)
constexpr uintptr_t kGclist     = 0x18;  // GCObject* gray link
constexpr uintptr_t kNode       = 0x20;  // LuaNode*; dummynode when empty
constexpr uintptr_t kArray      = 0x28;  // TValue*; NULL when sizearray == 0
constexpr uintptr_t kTableBytes = 0x30;  // allocator size class for a Table

// ---- LuaNode (kNodeStride = 0x20) ----------------------------------------
constexpr uintptr_t kNodeValPayload = 0x00;  // TValue.value (8)
constexpr uintptr_t kNodeValExtra   = 0x08;  // TValue.extra (4)
constexpr uintptr_t kNodeValTag     = 0x0C;  // TValue.tt (4, full dword)
constexpr uintptr_t kNodeKeyPayload = 0x10;  // TKey.value (8)
constexpr uintptr_t kNodeKeyExtra   = 0x18;  // TKey.extra (4)
constexpr uintptr_t kNodeKeyTagNext = 0x1C;  // dword: low 4 = tt, high 28 = next
constexpr uintptr_t kNodeStride     = 0x20;

// ---- TValue (16 bytes) ---------------------------------------------------
constexpr uintptr_t kTvPayload = 0x00;
constexpr uintptr_t kTvExtra   = 0x08;
constexpr uintptr_t kTvTag     = 0x0C;  // dword
constexpr uintptr_t kTvStride  = 0x10;  // sizeof(TValue)

// ---- TString (for read_string_value) -------------------------------------
constexpr uintptr_t kStrAtom  = 0x06;  // int16 interned-atom cache
constexpr uintptr_t kStrNext  = 0x08;  // TString* bucket chain
constexpr uintptr_t kStrHash  = 0x10;  // uint32
constexpr uintptr_t kStrLen   = 0x14;  // uint32
constexpr uintptr_t kStrData  = 0x18;  // char[] inline after the header

}  // namespace off

// lua_Type values as they appear in this build (LUA_VECTOR_DOUBLE == 0, so
// LUA_TVECTOR sits between NUMBER and STRING). Verified against the
// reallymarkobject jump table at 0x24DE906..0x24DE990.
constexpr uint8_t kTagNil      = 0;
constexpr uint8_t kTagBool     = 1;
constexpr uint8_t kTagLightUd  = 2;
constexpr uint8_t kTagNumber   = 3;
constexpr uint8_t kTagVector   = 4;
constexpr uint8_t kTagString   = 5;
constexpr uint8_t kTagTable    = 6;
constexpr uint8_t kTagFunction = 7;
constexpr uint8_t kTagUserdata = 8;
constexpr uint8_t kTagThread   = 9;
constexpr uint8_t kTagBuffer   = 10;
// 11 = class, 12 = object (GC-only, never a TValue tag)
constexpr uint8_t kTagDeadKey  = 13;  // TKey-only: value was nil'd, key dropped
constexpr uint8_t kTableTag    = 6;   // byte at Table+0x00 for a real table

// lsizenode above this means the header is not a table we are willing to walk:
// 1<<24 nodes is 512 MB of node array, far past anything a live game builds.
constexpr int kMaxLsizenode = 24;

// Sanity ceiling for a decoded string; anything longer is a bad pointer.
constexpr uint32_t kMaxStringBytes = 1u << 24;  // 16 MB

// Flattened view of a LuaTable header. `array`/`nodes` are raw pointers and
// may be NULL (array) or the static dummynode (nodes); both are handled.
struct TableView {
    uintptr_t array;    // TValue* at Table+0x28
    int sizearray;      // int32 at Table+0x08
    uintptr_t nodes;    // LuaNode* at Table+0x20
    int nodecount;      // 1 << uint8(Table+0x04)
    bool readonly;      // byte at Table+0x06 != 0
    uintptr_t metatable;  // LuaTable* at Table+0x10, 0 when unset
};

// Reads the header of `table` and validates it. Fails when the pointer is not
// a plausible user-mode address, when byte[0] != 6, when sizearray is negative,
// or when lsizenode exceeds kMaxLsizenode. Never faults.
bool view(const void* table, TableView& out);

// 1-based array read: idx1 in [1, sizearray] and the slot must hold a non-nil
// value, otherwise false (out16 is zeroed). out16 is the raw 16-byte TValue.
bool array_value(const TableView& tv, int idx1, uint64_t out16[2]);

// Node read, i in [0, tv.nodecount). Returns false when the table is invalid,
// i is out of range, or the node bytes are unreadable. key16/val16 are filled
// whenever the read succeeds; `live` is true when the node's value tag != 0,
// which is exactly the test luaH_next uses to skip empty and dead slots.
// The key is normalised into TValue shape: its tag is the low 4 bits of the
// packed dword at +0x1C, so the `next` link never leaks into key16[1].
bool node_at(const void* table, int i, uint64_t key16[2], uint64_t val16[2], bool& live);

// Walks every live entry: array slots first (key = number i+1), then node
// slots with a non-nil value, in node index order. Nil array slots, empty
// nodes and DEADKEY nodes are skipped, matching luaH_next / pairs().
// `cb` must not throw; the walk aborts silently if a read fails mid-way.
void for_each_entry(const void* table,
                    void (*cb)(void* ctx, const uint64_t key16[2], const uint64_t val16[2]),
                    void* ctx);

// Decodes a tag-5 TValue into its bytes. Returns false when the tag is not a
// string, the payload is not a plausible pointer, or the TString header is
// unreadable / longer than kMaxStringBytes. Embedded NULs are preserved.
bool read_string_value(const uint64_t tv[2], std::string& out);

}  // namespace rbx::vmtable
