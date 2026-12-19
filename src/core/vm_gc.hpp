// file: src/core/vm_gc.hpp — GC-object enumeration over the Luau page lists
//
// Layout pinned to Roblox 0.751.1594 (docs/B3_GC.md). Modern Luau has no
// singly-linked `allgc` GCObject list: every GC object is carved out of a
// `lua_Page`, and the pages themselves are linked from global_State
// (+0x1b8 main list, +0x4b0 cage list, +0x2f00 tagged pagesets). This walker
// replays the client's own sweep walk (sweepgcopage at 0x24E17D0): per page
// it derives [start,end) from blockSize/pageSize/freeNext exactly as the
// sweep does, then visits every carved slot whose tt byte is not LUA_TNIL(0)
// (tt==0 marks an already-freed block; freeobj resets it). All reads go
// through rbx::mem::read, so a stale lua_State* or a list torn by a concurrent
// GC step costs a stopped walk, never a fault. The callback must not rely on
// objects staying alive after it returns.
#pragma once

#include <cstddef>
#include <cstdint>

namespace rbx::vmgc {

// api.hpp models the VM state as opaque `void`; mirror that here so callers can
// pass rbx::luau::lua_State* without pulling the Luau bindings into this header.
using lua_State = void;

namespace layout {

// global_State* lives at lua_State+0x20 (every GC entry point reads it there,
// e.g. sweepgcopage 0x24E1889: `mov rax,[r15+0x20]` with r15 = lua_State*).
constexpr uintptr_t kStateGlobal = 0x20;

constexpr uintptr_t kAllGcPages = 0x1b8;      // lua_Page* allgcopages (collectable objects)
constexpr uintptr_t kAllGcPagesCage = 0x4b0;  // lua_Page* allgcopages_cage (caged-realloc objects)
constexpr uintptr_t kTaggedPagesetBase = 0x2f00;  // LuauPageset[8]; allpages at +0x00, sweeppage at +0x08
constexpr uintptr_t kTaggedPagesetStride = 0x150;
constexpr int kTaggedPagesetCount = 8;
// Tagged set index for LUA_TBUFFER(10): TAGGED_PAGESET_BASE is LUA_TSTRING(5),
// so buffer pages live in set 10-5=5. The other sets are null sweep cursors
// in this build (sweepgcopage only processes types -1/4/10), but every set
// head is read and validated the same way, so a populated set is still walked.
constexpr int kBufferPageset = 10 - 5;

// lua_Page fields (allocator 0x254D370 page init; sweep 0x24E17D0).
constexpr uintptr_t kPagePrev = 0x00;
constexpr uintptr_t kPageNext = 0x08;
constexpr uintptr_t kPageSize = 0x20;    // int32, incl. the 0x40 header
constexpr uintptr_t kPageBlockSize = 0x24;  // int32, slot stride
constexpr uintptr_t kPageFreeList = 0x28;  // void*, recycled-block head (pool pages)
constexpr uintptr_t kPageFreeNext = 0x30;  // int32, next untouched-carve offset (decremented per carve)
constexpr uintptr_t kPageBusy = 0x34;    // int32, allocated slot count
constexpr uintptr_t kPageFlags = 0x38;   // int32; bit0: data is indirect (*[page+0x40])
constexpr uintptr_t kPageData = 0x40;    // first slot (or dataptr when flags&1)

// GCObject header (CommonHeader), verified in reallymarkobject 0x24DE850.
constexpr uintptr_t kObjTt = 0x00;       // uint8 tag
constexpr uintptr_t kObjMemcat = 0x01;   // uint8
constexpr uintptr_t kObjMarked = 0x02;   // uint8, white/gray/black bits (`and [rdx+2],0xfc` at 0x24DE85A)
constexpr uintptr_t kObjGclist = 0x08;   // list link, reused as the page free-list link while free

// Luau tags (enum lua_Type, LUA_VECTOR_DOUBLE=0): 0..4 are value types,
// 5..15 are GCObject tags. Verified against reallymarkobject's jump table at
// 0x24DE990 (tt-4 in 0..11): 4/5/10 share the leaf handler 0x24DE940, 6/7/8/9
// have their own, 11/12 share the function handler 0x24DE972, 13 bails,
// 14/15 proto/upval. The task-supplied proto=10/upval=11 numbering omits
// buffer/class/object/deadkey and is wrong for this build.
constexpr int kTagNil = 0;
constexpr int kTagBoolean = 1;
constexpr int kTagLightUserData = 2;
constexpr int kTagNumber = 3;
constexpr int kTagVector = 4;
constexpr int kTagString = 5;
constexpr int kTagTable = 6;
constexpr int kTagFunction = 7;
constexpr int kTagUserData = 8;
constexpr int kTagThread = 9;
constexpr int kTagBuffer = 10;
constexpr int kTagClass = 11;
constexpr int kTagObject = 12;
constexpr int kTagDeadKey = 13;  // GCObject-only; freed-table key tombstone
constexpr int kTagProto = 14;    // GCObject-only
constexpr int kTagUpval = 15;    // GCObject-only (matches luau::kTagUpval)

// Walk bounds: stop cleanly (never loop forever on a torn/cyclic list).
constexpr size_t kMaxObjects = 20000000;  // 20M visited objects
constexpr size_t kMaxPages = 250000;      // pages are >=16KB; this bound is unreachable on a real heap

}  // namespace layout

// True when L is readable, [L+0x20] yields a readable global_State whose
// allgcopages head is null or a readable page header. Never throws/faults.
bool state_ok(lua_State* L);

// Tag byte at obj+0x00, or -1 when obj is null/unreadable.
int tt_of(uintptr_t obj);

// Lowercase name for tag 0..15; nullptr outside. ("deadkey"/"proto"/"upval"
// are GCObject-only tags that never appear in a TValue tag dword.)
const char* tag_name(int tt);

// Visits every live GC object reachable from L's page lists (main, cage,
// then tagged pagesets 0..7), in page order. A slot is visited when its tt
// byte reads back != LUA_TNIL(0) — the same test sweepgcopage applies — so
// freed blocks and never-carved tail slots are skipped. Stops cleanly at
// the first unreadable page/object, after kMaxObjects visits, or after
// kMaxPages pages. cb==nullptr counts silently. Never throws.
void for_each(lua_State* L, void (*cb)(void* ctx, uintptr_t obj, int tt), void* ctx);

// Number of objects for_each would visit (0 when state_ok fails).
size_t count(lua_State* L);

}  // namespace rbx::vmgc
