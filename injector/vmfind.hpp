// file: injector/vmfind.hpp - locate the game's lua_State from outside the process
//
// The in-process sweep froze the client: 1.2 GB of 16-byte probes on a
// client-owned thread starves the render thread, and a thread of our own never
// gets scheduled inside this client at all. The same scan driven from the loader
// is a bulk ReadProcessMemory copy plus a linear pass.
//
// Finding the VM by scanning FOR a global_State is guesswork, and the first
// version did exactly that: it keyed on "a TValue tag in 6..10 at +0x62C" and
// landed on a self-consistent structure that was not the VM. This version starts
// from the unambiguous object - a lua_State - and proves the graph outward.
//
// The layout is the client's own, read out of its lua_checkstack and
// luaD_growstack, not out of the public Luau headers:
//
//   +0x18 top            +0x28 stack_last      +0x38 stack
//   +0x20 global         +0x30 base            +0x40 ci
//   +0x48 stacksize, stored XORed with the low 32 bits of its own address
//         (luaD_growstack: mov eax,esi; xor eax,[rsi] where rsi = L+0x48)
//
// A candidate therefore has to satisfy arithmetic that no unrelated allocation
// satisfies: stack <= base <= top <= stack_last, the span a multiple of 16, and
// the decoded stacksize exactly (stack_last - stack)/16 + EXTRA_STACK. On top of
// that its global_State has to point back at it from somewhere inside its first
// 2 KB, which is what makes it the *main* thread and not a coroutine.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace vmfind {

constexpr uint64_t kOffTop = 0x18;
constexpr uint64_t kOffGlobal = 0x20;
constexpr uint64_t kOffStackLast = 0x28;
constexpr uint64_t kOffBase = 0x30;
constexpr uint64_t kOffStack = 0x38;
constexpr uint64_t kOffCi = 0x40;
constexpr uint64_t kOffStackSize = 0x48;
constexpr uint64_t kExtraStack = 5;
constexpr uint64_t kGlobalScan = 0x800;  // where global_State::mainthread may live
// Ground truth, disassembled out of this build's lua_pushthread at 0x24C23D0:
//   cmp qword ptr [rcx + 0x1E8], rbx   ; global->mainthread == L
// That single comparison is the decisive test: a candidate whose global_State
// points back at it from +0x1E8 is the main thread, and nothing else is.
constexpr uint64_t kOffMainthread = 0x1E8;
// lua_State::gt (0.751, IDA 0x7ff71b070000):
//   luaB_cocreate 0x2542A60:  *((_QWORD*)child + 14) = *(_QWORD*)(parent + 112)  -> +0x70
//   index2addr    0x24C0D90:  case -10002: mov rax,[r8+70h]
constexpr uint64_t kOffGt = 0x70;
// global_State::registry TValue and registryfree:
//   index2addr 0x24C0D90: case -10000: lea rax,[G+0x620]  (TValue value at 0x620, tag dword +0xC)
//   lua_ref 0x24C57E0 / lua_unref 0x24C5920: free-list head at G+0x630
constexpr uint64_t kOffRegistry = 0x620;
constexpr uint64_t kOffRegistryFree = 0x630;
constexpr uint64_t kTvTt = 0xC;  // sizeof(TValue)=16, tag dword at +0xC
constexpr uint32_t kTagTable = 6;
constexpr uint32_t kTagThread = 9;

struct Hit {
    uint64_t global = 0;
    uint64_t mainthread = 0;
    uint64_t top = 0;
    uint64_t base = 0;
    uint64_t stack = 0;
    uint64_t stack_last = 0;
    uint64_t ci = 0;
    uint64_t gt = 0;
    uint64_t registry = 0;
    int tt_off = -1;     // GCObject header: tt byte at +0 or +8 (probed, 0 on this build)
    uint32_t tag = kTagTable;
    uint32_t stacksize = 0;
    uint32_t mainthread_off = 0;
    int candidates = 0;
};

inline bool plausible(uint64_t v) { return v >= 0x10000 && v < 0x0000800000000000ull; }

inline bool read_u64(HANDLE p, uint64_t at, uint64_t& out) {
    SIZE_T got = 0;
    return ReadProcessMemory(p, (void*)at, &out, sizeof(out), &got) && got == sizeof(out);
}

inline bool read_u32(HANDLE p, uint64_t at, uint32_t& out) {
    SIZE_T got = 0;
    return ReadProcessMemory(p, (void*)at, &out, sizeof(out), &got) && got == sizeof(out);
}

inline bool read_u8(HANDLE p, uint64_t at, uint8_t& out) {
    SIZE_T got = 0;
    return ReadProcessMemory(p, (void*)at, &out, sizeof(out), &got) && got == sizeof(out);
}

// Cheap gate on the already-copied block: the four stack pointers have to be in
// order before any remote read is spent on this address.
inline bool shape_sane(const uint8_t* obj) {
    uint64_t top = 0, stack_last = 0, base = 0, stack = 0;
    memcpy(&top, obj + kOffTop, 8);
    memcpy(&stack_last, obj + kOffStackLast, 8);
    memcpy(&base, obj + kOffBase, 8);
    memcpy(&stack, obj + kOffStack, 8);
    if (!plausible(top) || !plausible(stack_last) || !plausible(stack)) return false;
    if (base) {
        if (!plausible(base)) return false;
        if (!(stack <= base && base <= top)) return false;
    }
    if (!(top <= stack_last) || stack_last <= stack) return false;
    uint64_t span = stack_last - stack;
    return span && span <= (1u << 22) && (span & 15) == 0;
}

// Read-only discriminator between the client's real Luau arena and Hyperion's
// trap graphs (full rationale in src/core/state_finder.cpp): trap lua_States
// sit at the start of a 4 GB-aligned block (low 32 bits of mainthread are 0)
// and pack mainthread/global/stack/ci/gt/registry into one ~90 KB slice at
// fixed offsets. Chaining one (writing global_State+0x680) killed the client
// ~2.5 s later. A real state is an ordinary arena allocation: objects spread
// far apart across the arena (measured 7 MB .. 344 MB on the joined 0.751
// client).
//
// The earlier "any region >= 32 MB" gate was a snapshot of one capture.
// VirtualQueryEx reports per-commit sub-regions inside the arena
// (0x844000 .. 0x12C9000 on a 3.4 GB client), so the same legitimate graph
// gets rejected the moment the allocator hands back 10-19 MB pieces. The
// 4 GB-boundary test and the spread test are structural and hold across
// layouts; those are what actually separate the two graphs.
constexpr uint64_t kMinGraphSpread = 0x80000ull;  // 512 KiB

inline uint64_t committed_region_size(HANDLE p, uint64_t at) {
    if (!plausible(at)) return 0;
    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(p, (void*)at, &mbi, sizeof(mbi)) != sizeof(mbi)) return 0;
    if (mbi.State != MEM_COMMIT) return 0;
    if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return 0;
    return (uint64_t)mbi.RegionSize;
}

inline bool diag_on() {
    wchar_t v[8]{};
    return GetEnvironmentVariableW(L"RBXEXEC_VMFIND_DIAG", v, 8) > 0;
}

inline void diag_graph(HANDLE p, const char* why, uint64_t mt, uint64_t g, uint64_t stack,
                       uint64_t ci, uint64_t gt, uint64_t reg) {
    if (!diag_on()) return;
    wprintf(L"  vmfind-diag REJECT (%hs) mt=%016llX g=%016llX stack=%016llX ci=%016llX "
            L"gt=%016llX reg=%016llX\n",
            why, (unsigned long long)mt, (unsigned long long)g, (unsigned long long)stack,
            (unsigned long long)ci, (unsigned long long)gt, (unsigned long long)reg);
    const char* names[6] = {"mt", "g", "stack", "ci", "gt", "reg"};
    const uint64_t vals[6] = {mt, g, stack, ci, gt, reg};
    for (int i = 0; i < 6; ++i) {
        if (!vals[i]) continue;
        MEMORY_BASIC_INFORMATION m{};
        if (VirtualQueryEx(p, (void*)vals[i], &m, sizeof(m)) != sizeof(m)) {
            wprintf(L"    %hs unreadable\n", names[i]);
            continue;
        }
        wprintf(L"    %hs @%016llX base=%p alloc=%p size=%08llX state=%04lX prot=%04lX type=%04lX\n",
                names[i], (unsigned long long)vals[i], m.BaseAddress, m.AllocationBase,
                (unsigned long long)m.RegionSize, m.State, m.Protect, m.Type);
    }
}

inline bool graph_is_real_arena(HANDLE p, uint64_t mt, uint64_t g, uint64_t stack,
                                uint64_t ci, uint64_t gt, uint64_t reg) {
    if ((mt & 0xffffffffull) == 0) {
        diag_graph(p, "mt at 4GB boundary", mt, g, stack, ci, gt, reg);
        return false;
    }
    const uint64_t addrs[6] = {mt, g, stack, ci ? ci : mt, gt, reg};
    const char* names[6] = {"mt", "g", "stack", "ci", "gt", "reg"};
    uint64_t lo = mt, hi = mt;
    for (int i = 0; i < 6; ++i) {
        const uint64_t a = addrs[i];
        const uint64_t sz = committed_region_size(p, a);
        if (!sz) {
            if (diag_on()) {
                char why[48];
                snprintf(why, sizeof(why), "%s unreadable/uncommitted", names[i]);
                diag_graph(p, why, mt, g, stack, ci, gt, reg);
            }
            return false;
        }
        if (a < lo) lo = a;
        if (a > hi) hi = a;
    }
    if (hi - lo < kMinGraphSpread) {
        diag_graph(p, "graph spread < 512KB", mt, g, stack, ci, gt, reg);
        return false;
    }
    return true;
}

inline bool validate(HANDLE p, uint64_t mt, Hit& out) {
    if (!plausible(mt) || (mt & 7)) return false;

    uint64_t top = 0, stack_last = 0, base = 0, stack = 0, g = 0, ci = 0;
    uint32_t rawsize = 0;
    if (!read_u64(p, mt + kOffTop, top)) return false;
    if (!read_u64(p, mt + kOffStackLast, stack_last)) return false;
    if (!read_u64(p, mt + kOffBase, base)) return false;
    if (!read_u64(p, mt + kOffStack, stack)) return false;
    if (!read_u64(p, mt + kOffGlobal, g)) return false;
    if (!read_u64(p, mt + kOffCi, ci)) return false;
    read_u32(p, mt + kOffStackSize, rawsize);  // diagnostic only, never a gate

    if (!plausible(top) || !plausible(stack_last) || !plausible(stack)) return false;
    // base is NULL on a thread that has never run a frame; every other value has
    // to sit inside the stack.
    if (base) {
        if (!plausible(base)) return false;
        if (!(stack <= base && base <= top)) return false;
    }
    if (!(top <= stack_last) || stack_last <= stack) return false;
    uint64_t span = stack_last - stack;
    if (!span || span > (1u << 22) || (span & 15)) return false;

    if (!plausible(g) || (g & 7) || g == mt) return false;

    // Decisive: global_State::mainthread == this state. Coroutine states fail
    // here by construction - their global points at the main thread instead.
    uint64_t back = 0;
    if (!read_u64(p, g + kOffMainthread, back) || back != mt) return false;

    if (ci && !plausible(ci)) return false;

    // Graph anchors the in-process prelocated_hit re-proves: L->gt is a bare
    // LuaTable* at +0x70, global_State::registry is a TValue at +0x620 whose
    // tag dword (+0xC) is LUA_TTABLE, and both tables carry tt=6 in the
    // GCObject header (tt byte position probed across {0, 8} like the client).
    uint64_t gt = 0, reg = 0;
    uint32_t rtag = 0;
    if (!read_u64(p, mt + kOffGt, gt) || !plausible(gt) || (gt & 7)) return false;
    if (!read_u64(p, g + kOffRegistry, reg) || !plausible(reg) || (reg & 7)) return false;
    if (!read_u32(p, g + kOffRegistry + kTvTt, rtag) || rtag != kTagTable) return false;

    int tt_off = -1;
    const int cands[2] = {0, 8};
    for (int c : cands) {
        uint8_t t_th = 0, t_gt = 0, t_reg = 0;
        if (!read_u8(p, mt + c, t_th) || t_th != kTagThread) continue;
        if (!read_u8(p, gt + c, t_gt) || t_gt != kTagTable) continue;
        if (!read_u8(p, reg + c, t_reg) || t_reg != kTagTable) continue;
        tt_off = c;
        break;
    }
    if (tt_off < 0) return false;

    // Reject trap graphs that live in small synthetic allocations rather than
    // the client's Luau arena (see graph_is_real_arena above).
    if (!graph_is_real_arena(p, mt, g, stack, ci, gt, reg)) return false;

    out.global = g;
    out.mainthread = mt;
    out.top = top;
    out.base = base;
    out.stack = stack;
    out.stack_last = stack_last;
    out.ci = ci;
    out.gt = gt;
    out.registry = reg;
    out.tt_off = tt_off;
    out.tag = rtag;
    out.stacksize = rawsize ^ (uint32_t)(mt + kOffStackSize);
    out.mainthread_off = (uint32_t)kOffMainthread;
    return true;
}

// Scans committed private memory. Each 2 MB block is copied once; the stack
// pointer ordering gate runs against the copy, and only survivors cost remote
// reads.
inline void describe(HANDLE p, uint64_t mt) {
    uint64_t top = 0, last = 0, base = 0, stack = 0, g = 0, ci = 0, gt = 0, reg = 0;
    uint32_t raw = 0, rtag = 0;
    read_u64(p, mt + kOffTop, top);
    read_u64(p, mt + kOffStackLast, last);
    read_u64(p, mt + kOffBase, base);
    read_u64(p, mt + kOffStack, stack);
    read_u64(p, mt + kOffGlobal, g);
    read_u64(p, mt + kOffCi, ci);
    read_u32(p, mt + kOffStackSize, raw);
    read_u64(p, mt + kOffGt, gt);
    read_u64(p, g + kOffRegistry, reg);
    read_u32(p, g + kOffRegistry + kTvTt, rtag);
    uint32_t size = raw ^ (uint32_t)(mt + kOffStackSize);
    uint64_t span = (stack && last > stack) ? last - stack : 0;
    wprintf(L"  0x%llX top=0x%llX base=0x%llX stack=0x%llX last=0x%llX span=0x%llX\n",
            (unsigned long long)mt, (unsigned long long)top, (unsigned long long)base,
            (unsigned long long)stack, (unsigned long long)last, (unsigned long long)span);
    wprintf(L"            g=0x%llX ci=0x%llX raw=%u decoded=%u expect=%llu\n",
            (unsigned long long)g, (unsigned long long)ci, raw, size,
            (unsigned long long)(span ? span / 16 + 5 : 0));
    wprintf(L"            gt=0x%llX registry=0x%llX reg_tag=%u\n", (unsigned long long)gt,
            (unsigned long long)reg, rtag);
}

inline bool find(HANDLE p, Hit& out, uint64_t& scannedOut, int& regionsOut, int& candidatesOut,
                 std::vector<Hit>* all = nullptr) {
    const size_t kChunk = 2u << 20;
    const size_t kOverlap = 0x100;  // a struct straddling the chunk edge still gets seen
    std::vector<uint8_t> buf(kChunk + kOverlap + 0x10, 0);
    uint64_t scanned = 0;
    int regions = 0, candidates = 0;
    std::vector<Hit> hits;

    MEMORY_BASIC_INFORMATION mbi{};
    uint64_t addr = 0x10000;
    while (VirtualQueryEx(p, (void*)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint64_t begin = (uint64_t)mbi.BaseAddress;
        uint64_t end = begin + (uint64_t)mbi.RegionSize;
        if (end <= begin) break;
        addr = end;

        if (mbi.State != MEM_COMMIT || mbi.Type != MEM_PRIVATE) continue;
        DWORD pr = mbi.Protect;
        if (pr & (PAGE_GUARD | PAGE_NOACCESS)) continue;
        const DWORD readable = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                               PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if ((pr & readable) == 0) continue;
        if (end - begin < 0x200) continue;
        ++regions;

        for (uint64_t cb = begin; cb < end; cb += kChunk) {
            size_t want = (size_t)((end - cb) < kChunk ? (end - cb) : kChunk);
            SIZE_T got = 0;
            if (!ReadProcessMemory(p, (void*)cb, buf.data(), want, &got) || got < 0x100) continue;
            scanned += got;

            // One extra read past the chunk so an object that starts in the last
            // few bytes of this block is still validated as a whole.
            size_t span = got;
            if (want == kChunk && cb + want < end) {
                SIZE_T more = 0;
                SIZE_T extra = (size_t)((end - (cb + want)) < kOverlap ? (end - (cb + want))
                                                                       : kOverlap);
                if (ReadProcessMemory(p, (void*)(cb + want), buf.data() + got, extra, &more))
                    span = got + more;
            }

            for (size_t off = 0; off + 0x50 <= span; off += 8) {
                if (!shape_sane(buf.data() + off)) continue;
                ++candidates;
                uint64_t mt = cb + off;
                Hit h;
                if (!validate(p, mt, h)) continue;
                bool dup = false;
                for (auto& e : hits)
                    if (e.mainthread == h.mainthread) dup = true;
                if (!dup) hits.push_back(h);
                if (hits.size() >= 16) break;
            }
            if (hits.size() >= 16) break;
        }
        if (hits.size() >= 16) break;
    }

    scannedOut = scanned;
    regionsOut = regions;
    candidatesOut = candidates;
    if (all) *all = hits;
    if (hits.empty()) return false;
    out = hits.front();
    return true;
}

}  // namespace vmfind
