// file: src/core/vm_gc.cpp — page-list GC-object walker (see vm_gc.hpp)
#include "core/vm_gc.hpp"

#include "common/mem.hpp"

namespace rbx::vmgc {
namespace {

using namespace layout;

bool global_of(lua_State* L, uintptr_t& g) {
    if (!L) return false;
    uintptr_t gp = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + kStateGlobal, gp)) return false;
    if (!gp || (gp & 0x7) != 0) return false;
    g = gp;
    return true;
}

struct Budget {
    size_t objects = 0;
    size_t pages = 0;
};

// One page, replaying sweepgcopage's getpagewalkinfo math (0x24E1968..0x24E19C2):
//   blockSize = i32[page+0x24], pageSize = i32[page+0x20]
//   data      = flags&1 ? *[page+0x40] : page+0x40     (cmp dword [rdi+0x38],1)
//   count     = (pageSize-0x40)/blockSize
//   start     = data + i32[page+0x30] + blockSize      (freeNext+blockSize)
//   end       = data + count*blockSize
//   per slot: cmp byte [rbx],0 / je skip               (tt==LUA_TNIL => freed)
bool walk_page(uintptr_t page, Budget& budget, void (*cb)(void*, uintptr_t, int), void* ctx) {
    if ((page & 0xF) != 0) return false;
    int32_t blockSize = 0, pageSize = 0, freeNext = 0, flags = 0;
    if (!mem::read(page + kPageBlockSize, blockSize)) return false;
    if (!mem::read(page + kPageSize, pageSize)) return false;
    if (!mem::read(page + kPageFreeNext, freeNext)) return false;
    if (!mem::read(page + kPageFlags, flags)) return false;
    // Sanity bounds mirror the allocator's invariants (pages are 16KB/32KB,
    // block sizes are size-class multiples of 8 up to the page itself).
    if (blockSize < 16 || (blockSize & 7) != 0 || blockSize > 0x100000) return false;
    if (pageSize <= 0x40 || pageSize > 0x400000 || pageSize < 0x40 + blockSize) return false;

    const size_t count_slots = static_cast<size_t>(pageSize - 0x40) / static_cast<size_t>(blockSize);
    uintptr_t data = page + kPageData;
    if (flags & 1) {
        if (!mem::read(data, data) || !data) return false;
    }
    // freeNext starts at (count-1)*blockSize and drops by blockSize per carve;
    // a count=1 standalone page sits at exactly -blockSize after its carve.
    // The sweep trusts that invariant; clamp instead of trusting it here so a
    // torn page can only shrink the walk, never aim it below `data`.
    int64_t start_off = static_cast<int64_t>(freeNext) + blockSize;
    if (start_off < 0) start_off = 0;
    if (start_off > static_cast<int64_t>(count_slots * static_cast<size_t>(blockSize))) return false;

    const uintptr_t end = data + count_slots * static_cast<size_t>(blockSize);
    for (uintptr_t p = data + static_cast<uintptr_t>(start_off); p != end; p += static_cast<size_t>(blockSize)) {
        if (budget.objects >= kMaxObjects) return false;
        uint8_t tt = 0;
        if (!mem::read(p + kObjTt, tt)) return false;
        if (tt == kTagNil) continue;  // freed block (freeobj zeroes tt) or never carved
        ++budget.objects;
        if (cb) cb(ctx, p, static_cast<int>(tt));
    }
    return true;
}

// Walks one singly-linked page list (next = qword[page+0x08], the field the
// sweep saves at 0x24E1820 and steps at 0x24E1A33). Stops at the first page
// that fails validation/readback, or at the page budget (cycle fall-back).
void walk_list(uintptr_t head, Budget& budget, void (*cb)(void*, uintptr_t, int), void* ctx) {
    uintptr_t page = head;
    while (page) {
        if (budget.pages >= kMaxPages || budget.objects >= kMaxObjects) return;
        ++budget.pages;
        uintptr_t next = 0;
        if (!mem::read(page + kPageNext, next)) return;
        if (!walk_page(page, budget, cb, ctx)) return;
        page = next;
    }
}

}  // namespace

int tt_of(uintptr_t obj) {
    if (!obj) return -1;
    uint8_t tt = 0;
    if (!mem::read(obj + kObjTt, tt)) return -1;
    return static_cast<int>(tt);
}

const char* tag_name(int tt) {
    switch (tt) {
        case kTagNil: return "nil";
        case kTagBoolean: return "boolean";
        case kTagLightUserData: return "lightuserdata";
        case kTagNumber: return "number";
        case kTagVector: return "vector";
        case kTagString: return "string";
        case kTagTable: return "table";
        case kTagFunction: return "function";
        case kTagUserData: return "userdata";
        case kTagThread: return "thread";
        case kTagBuffer: return "buffer";
        case kTagClass: return "class";
        case kTagObject: return "object";
        case kTagDeadKey: return "deadkey";
        case kTagProto: return "proto";
        case kTagUpval: return "upval";
        default: return nullptr;
    }
}

bool state_ok(lua_State* L) {
    uintptr_t g = 0;
    if (!global_of(L, g)) return false;
    // Through allgcopages (+0x1b8): the heap struct is one allocation.
    if (!mem::readable(g, kAllGcPages + 8)) return false;
    uintptr_t head = 0;
    if (!mem::read(g + kAllGcPages, head)) return false;
    if (head && !mem::readable(head, kPageData)) return false;
    return true;
}

void for_each(lua_State* L, void (*cb)(void* ctx, uintptr_t obj, int tt), void* ctx) {
    uintptr_t g = 0;
    if (!global_of(L, g)) return;
    Budget budget;
    uintptr_t head = 0;
    // Main collectable-object list (sweep cursor g+0x70 mirrors this head).
    if (mem::read(g + kAllGcPages, head)) walk_list(head, budget, cb, ctx);
    // Cage list (e20b0: [g+0x608]=[g+0x4b0]; singlestep sweeps cursor +0x608 second).
    if (mem::read(g + kAllGcPagesCage, head)) walk_list(head, budget, cb, ctx);
    // Tagged pagesets (atomic 0x24E2101ff resets sweeppage=allpages per set).
    for (int i = 0; i < kTaggedPagesetCount; ++i) {
        if (budget.objects >= kMaxObjects || budget.pages >= kMaxPages) break;
        if (mem::read(g + kTaggedPagesetBase + static_cast<uintptr_t>(i) * kTaggedPagesetStride, head))
            walk_list(head, budget, cb, ctx);
    }
}

size_t count(lua_State* L) {
    struct Ctx {
        size_t n = 0;
    };
    Ctx c;
    for_each(L,
             [](void* p, uintptr_t, int) { ++static_cast<Ctx*>(p)->n; },
             &c);
    return c.n;
}

}  // namespace rbx::vmgc
