// file: src/core/state_finder.cpp — heap sweep for the Lua VM graph
#include "core/state_finder.hpp"

#include "common/config.hpp"
#include "common/log.hpp"
#include "common/mem.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <string>

namespace rbx::core::finder {

Geometry geo;
ScanStats last_stats;

// `Geometry` carries default member initializers, which means its namespace-scope
// instance is constructed by the CRT's static-init pass. A manually mapped image
// never runs that pass, so the object arrives zeroed and every offset is 0 - the
// sweep then probes offset 0 of every heap block and the cycle test degenerates
// into garbage. Assigning a value-initialized temporary runs the same
// initializers at a point we control.
void init_geometry() {
    geo = Geometry{};
    log::write("find: geometry mainthread=0x%llx registry=0x%llx cb=0x%llx span=%llu",
               (unsigned long long)geo.off_mainthread, (unsigned long long)geo.off_registry,
               (unsigned long long)geo.off_cb, (unsigned long long)geo.sizeof_global);
}

namespace {

struct Region {
    uintptr_t begin = 0;
    uintptr_t end = 0;
};

// Committed, readable, private memory. Image sections are excluded: the VM
// objects are allocated, never mapped, and skipping images removes the client's
// own 150 MB of .text from the sweep.
std::vector<Region> build_regions() {
    std::vector<Region> out;
    uintptr_t at = 0x10000;
    MEMORY_BASIC_INFORMATION mbi{};
    while (VirtualQuery(reinterpret_cast<void*>(at), &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t begin = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t end = begin + mbi.RegionSize;
        if (end <= begin) break;

        if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE) {
            DWORD p = mbi.Protect;
            bool readable = (p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                                  PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                  PAGE_EXECUTE_WRITECOPY)) != 0;
            if (!readable || (p & PAGE_GUARD) || (p & PAGE_NOACCESS)) readable = false;
            if (readable && end - begin >= 0x1000) out.push_back({begin, end});
        }
        at = end;
        if (at < begin) break;  // wraparound guard
    }
    return out;
}

class Map {
public:
    explicit Map(std::vector<Region> r) : regions_(std::move(r)) {}

    const Region* find(uintptr_t a, uintptr_t len) const {
        if (cached_ && cached_->begin <= a && a <= cached_->end && len <= cached_->end - a)
            return cached_;
        size_t lo = 0, hi = regions_.size();
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            if (regions_[mid].end <= a) lo = mid + 1;
            else hi = mid;
        }
        if (lo >= regions_.size()) return nullptr;
        const Region& r = regions_[lo];
        if (r.begin <= a && len <= r.end - a) {
            cached_ = &r;
            return &r;
        }
        return nullptr;
    }

    const std::vector<Region>& regions() const { return regions_; }

private:
    std::vector<Region> regions_;
    mutable const Region* cached_ = nullptr;
};

// Every address below came out of scanned memory, and __try/__except cannot fire
// in a manually mapped image (no module-list entry means no UNWIND_INFO, so the
// OS cannot find the handler). The page map is the only guard available.
bool read_u32(uintptr_t at, uint32_t& v) { return mem::read(at, v); }

bool read_u64(uintptr_t at, uint64_t& v) { return mem::read(at, v); }

inline bool plausible(uint64_t p) { return p >= 0x10000 && p < 0x0000800000000000ull; }

// Read-only discriminator between the client's real Luau arena and Hyperion's
// trap graphs. A trap satisfies the whole pointer cycle and table tags, but:
//   * its lua_State sits at the start of a 4 GB-aligned block - the low 32 bits
//     of mainthread are zero (0x15000000000, 0x15a00000000, 0x2b100000000,
//     0x2ba00000000, 0x2bb00000000 in the captures to date); real states are
//     ordinary arena allocations (0x2af1acc60d0, 0x220cb3360d0);
//   * it packs mainthread/global/stack/ci/gt/registry into one ~90 KB slice at
//     fixed offsets (stack +0x11c90, ci +0x9d88, gt +0x15fa0, registry +0x15f70
//     from mainthread), while a real state spreads them across its arena
//     (>= 512 KiB; measured 7 MB .. 344 MB on the joined 0.751 client).
// Chaining a trap (writing global_State+0x680) killed the client ~2.5 s later,
// so this runs before any candidate reaches bind_step's install.
//
// The old "any region >= 32 MB" gate is deliberately gone: it was measured on
// one capture, and VirtualQuery reports per-commit sub-regions inside the
// arena (0x844000 .. 0x12C9000 on a 3.4 GB client) - the same legitimate graph
// fails the gate whenever the allocator hands back 10-19 MB pieces. The 4 GB
// boundary and the spread are the structural tells; region size is not.
constexpr uint64_t kMinGraphSpread = 0x80000;      // 512 KiB between the outermost objects

bool graph_is_real_arena(uint64_t mt, uint64_t g, uint64_t stack, uint64_t ci,
                         uint64_t gt, uint64_t reg) {
    if (!plausible(mt) || !plausible(g) || !plausible(stack) || !plausible(gt) ||
        !plausible(reg))
        return false;
    if ((mt & 0xffffffffull) == 0) return false;
    const uint64_t addrs[6] = {mt, g, stack, ci ? ci : mt, gt, reg};
    uint64_t lo = mt, hi = mt;
    for (uint64_t a : addrs) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(a)), &mbi,
                         sizeof(mbi)) != sizeof(mbi))
            return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        if (a < lo) lo = a;
        if (a > hi) hi = a;
    }
    if (hi - lo < kMinGraphSpread) return false;
    return true;
}

// A table tag sits in a small band; the exact value depends on LUA_VECTOR_SIZE
// and whether buffer/userdata variants are compiled in, so accept the band and
// report what was actually seen.
[[maybe_unused]] inline bool table_tag(uint32_t tt) { return tt >= 6 && tt <= 10; }

struct Cache {
    uint32_t size = 0;
    uint32_t stamp = 0;
    uint64_t rva = 0;
    bool valid = false;
};

std::wstring cache_path() { return cfg::data_dir() + L"\\state.cache"; }

Cache read_cache() {
    Cache c;
    std::ifstream f(cache_path());
    if (!f) return c;
    std::string key;
    uint64_t v = 0;
    while (f >> key >> std::hex >> v) {
        if (key == "size=") c.size = (uint32_t)v;
        else if (key == "stamp=") c.stamp = (uint32_t)v;
        else if (key == "rva=") c.rva = v;
        else if (key == "ok=") c.valid = v != 0;
    }
    return c;
}

}  // namespace

bool validate(void* candidate_global, Hit& out) {
    uintptr_t g = reinterpret_cast<uintptr_t>(candidate_global);
    if (!plausible(g) || (g & 0xf)) return false;
    if (geo.tv_size == 0 || geo.sizeof_global == 0) init_geometry();

    // Proven three-hop cycle: g --[+1E8]--> mainthread --[+20]--> g. Nothing else
    // in the heap produces it, and unlike the old registry test it needs no
    // offset we have not read out of the client's own instructions.
    uint64_t mt = 0, back = 0, top = 0, base = 0, stack = 0, last = 0, ci = 0;
    if (!read_u64(g + geo.off_mainthread, mt)) return false;
    if (!plausible(mt) || (mt & 0xf)) return false;
    if (!read_u64(mt + geo.off_global, back) || back != g) return false;

    if (!read_u64(mt + geo.off_top, top)) return false;
    if (!read_u64(mt + geo.off_base, base)) return false;
    if (!read_u64(mt + geo.off_stack, stack)) return false;
    if (!read_u64(mt + geo.off_stack_last, last)) return false;
    if (!read_u64(mt + geo.off_ci, ci)) return false;

    if (!plausible(top) || !plausible(base) || !plausible(stack) || !plausible(last)) return false;
    if (!(stack <= base && base <= top && top <= last)) return false;
    const uint64_t span = last - stack;
    if (!span || span > (1u << 22) || (span & 15)) return false;

    // The active call frame has to bracket the live stack.
    if (!plausible(ci) || (ci & 7)) return false;
    uint64_t cibase = 0, citop = 0;
    if (!read_u64(ci, cibase) || !read_u64(ci + 0x10, citop)) return false;
    if (!plausible(cibase) || !plausible(citop)) return false;
    if (cibase < stack || cibase > top) return false;
    if (citop < top || citop > last + 0x2000) return false;

    // mainthread of a live state is LUA_OK. The resume callbacks are zero on a
    // fresh 0.751 VM until a hook installs them, so zero is valid; any callback
    // that is present must still be a user-mode code address.
    uint8_t status = 1;
    if (!mem::read(mt + geo.off_status, status)) return false;
    if (status != 0) return false;

    uint64_t pre = 0, post = 0;
    read_u64(g + geo.off_cb, pre);
    read_u64(g + geo.off_postresume, post);
    for (uint64_t cb : {pre, post}) {
        if (!cb) continue;
        if (cb < 0x00007F0000000000ull || cb >= 0x0000800000000000ull) return false;
    }

    // The registry is a TValue at global_State::registry (0x620): value is the
    // registry LuaTable*, tag dword at +0xC is LUA_TTABLE (6). L->gt is a bare
    // LuaTable* at lua_State +0x70. Both tables carry tt=6 in their GCObject
    // header, which this build stores at byte 0 (luaH_new: *(u8*)obj = 6).
    uint64_t gt = 0, reg = 0;
    uint32_t reg_tag = 0;
    if (!read_u64(mt + geo.off_gt, gt) || !plausible(gt)) return false;
    if (!read_u64(g + geo.off_registry, reg) || !plausible(reg)) return false;
    if (!read_u32(g + geo.off_registry + geo.tv_tt, reg_tag) || reg_tag != 6) return false;
    uint8_t gt_tt = 0, reg_tt = 0;
    if (!mem::read(gt, gt_tt) || gt_tt != 6) return false;
    if (!mem::read(reg, reg_tt) || reg_tt != 6) return false;

    out.thread = reinterpret_cast<void*>(mt);
    out.global = candidate_global;
    out.callbacks = reinterpret_cast<void*>(g);
    out.registry = reinterpret_cast<void*>(reg);
    out.registry_tag = (int)reg_tag;
    return true;
}

namespace {

// The previous sweep probed every 16 bytes in place. Two problems: each probe
// was a live dereference inside this image (and __try cannot fire here), and the
// only pre-filter was a table tag that any TValue slot satisfies. This version
// reads each region once with ReadProcessMemory - which returns FALSE instead of
// faulting - and then tests a signature that needs three conditions to agree:
//
//   [c+0x1E8] = mainthread            (plausible, 8-aligned)
//   [c+0x678] = cb.preresume          (a code pointer inside the client image)
//   [c+0x680] = cb.postresume         (a code pointer inside the client image)
//
// Two adjacent in-image code pointers eight bytes apart, at exactly those
// offsets, plus a heap pointer at 0x1E8: nothing but global_State produces it.
// Only survivors get a real dereference chain, so the expensive reads scale
// with candidates, not with bytes.
struct SweepState {
    bool active = false;
    bool exhausted = false;
    std::vector<Region> regions;
    size_t ri = 0;          // region index
    uintptr_t win = 0;      // absolute start of the currently buffered window
    uintptr_t win_end = 0;  // absolute end of that window
    uintptr_t at = 0;       // absolute probe cursor
    std::vector<uint8_t> buf;
    uintptr_t code_base = 0;
    uintptr_t code_end = 0;
    uint64_t bytes = 0;
    uint64_t started = 0;
};

SweepState g_sweep;

constexpr uintptr_t kProbeStride = 0x10;
constexpr size_t kWindowBytes = 32u << 20;  // one buffered slice at a time
constexpr uintptr_t kOverlap = 0x700;       // > sizeof(global_State) fields used

}  // namespace

void seek_begin(uintptr_t code_base, size_t code_size) {
    if (geo.sizeof_global == 0) init_geometry();
    g_sweep.regions = build_regions();
    g_sweep.ri = 0;
    g_sweep.win = 0;
    g_sweep.win_end = 0;
    g_sweep.at = 0;
    g_sweep.buf.clear();
    g_sweep.code_base = code_base;
    g_sweep.code_end = code_base + code_size;
    g_sweep.bytes = 0;
    g_sweep.exhausted = false;
    g_sweep.started = GetTickCount64();
    g_sweep.active = true;
    for (const Region& r : g_sweep.regions) g_sweep.bytes += r.end - r.begin;
    log::write("find: sweep armed over %.1f MB in %zu regions (code 0x%llX..0x%llX)",
               g_sweep.bytes / (1024.0 * 1024.0), g_sweep.regions.size(),
               (unsigned long long)g_sweep.code_base, (unsigned long long)g_sweep.code_end);
}

void seek_cancel() { g_sweep.active = false; }

int seek_percent() {
    if (!g_sweep.active) return g_sweep.exhausted ? 100 : -1;
    if (g_sweep.regions.empty()) return 100;
    return (int)((g_sweep.ri * 100) / g_sweep.regions.size());
}

bool seek_step(int budget_ms, Hit& out, bool& finished) {
    finished = false;
    if (!g_sweep.active) {
        finished = true;
        return false;
    }

    const uint64_t deadline = GetTickCount64() + (uint64_t)(budget_ms > 0 ? budget_ms : 0);
    const uintptr_t need = geo.off_postresume + 8;

    auto in_code = [&](uint64_t v) {
        return g_sweep.code_base && v >= g_sweep.code_base && v < g_sweep.code_end;
    };

    for (;;) {
        // Load the next buffer when the cursor runs out of the current window.
        while (g_sweep.at + need > g_sweep.win_end) {
            if (g_sweep.at && g_sweep.win_end < g_sweep.regions[g_sweep.ri].end) {
                // Window was a slice of a larger region: slide forward with overlap.
                g_sweep.at = g_sweep.win_end - kOverlap;
            } else if (g_sweep.at) {
                ++g_sweep.ri;
            }

            if (g_sweep.ri >= g_sweep.regions.size()) {
                finished = true;
                g_sweep.exhausted = true;
                g_sweep.active = false;
                last_stats.bytes = g_sweep.bytes;
                last_stats.regions = g_sweep.regions.size();
                last_stats.millis = (uint32_t)(GetTickCount64() - g_sweep.started);
                log::write("find: sweep exhausted after %u ms (%.1f MB, %zu regions)",
                           last_stats.millis, last_stats.bytes / (1024.0 * 1024.0),
                           last_stats.regions);
                return false;
            }

            const Region& r = g_sweep.regions[g_sweep.ri];
            uintptr_t start = g_sweep.at ? g_sweep.at : r.begin;
            if (start < r.begin) start = r.begin;
            start &= ~(uintptr_t)0xF;
            const uintptr_t left = r.end - start;
            if (left < need) {
                g_sweep.at = 0;
                continue;
            }
            const size_t len = left < kWindowBytes ? (size_t)left : kWindowBytes;

            g_sweep.buf.resize(len);
            if (!mem::read(start, g_sweep.buf.data(), len)) {
                // A region that vanished mid-sweep: skip it whole.
                g_sweep.at = 0;
                ++g_sweep.ri;
                continue;
            }
            g_sweep.win = start;
            g_sweep.win_end = start + len;
            g_sweep.at = start;
        }

        // Probe the buffered window. No dereference happens in this loop.
        const uint8_t* b = g_sweep.buf.data();
        const uintptr_t base = g_sweep.win;
        const size_t limit = (size_t)(g_sweep.win_end - base);
        size_t o = (size_t)(g_sweep.at - base);
        unsigned spin = 0;

        for (; o + need <= limit; o += kProbeStride) {
            if ((++spin & 0x3FF) == 0 && GetTickCount64() >= deadline) {
                g_sweep.at = base + o;
                return false;
            }

            const uint64_t pre = *reinterpret_cast<const uint64_t*>(b + o + geo.off_cb);
            const uint64_t post = *reinterpret_cast<const uint64_t*>(b + o + geo.off_postresume);
            const bool pre_ok = pre == 0 || in_code(pre);
            const bool post_ok = post == 0 || in_code(post);
            if ((!pre_ok || !post_ok) || (!pre && !post)) continue;

            const uint64_t mt = *reinterpret_cast<const uint64_t*>(b + o + geo.off_mainthread);
            if (!plausible(mt) || (mt & 7)) continue;

            Hit h;
            if (!validate(reinterpret_cast<void*>(base + o), h)) continue;

            g_sweep.at = base + o + kProbeStride;
            out = h;
            return true;
        }

        g_sweep.at = base + o;
        if (GetTickCount64() >= deadline) return false;
    }
}

std::vector<Hit> scan(int max_hits) {
    std::vector<Hit> hits;
    seek_begin(g_sweep.code_base, (size_t)(g_sweep.code_end - g_sweep.code_base));

    for (;;) {
        Hit h;
        bool finished = false;
        bool got = seek_step(50, h, finished);

        if (got) {
            bool dup = false;
            for (auto& e : hits) {
                if (e.global == h.global) {
                    dup = true;
                    break;
                }
            }
            if (!dup) {
                hits.push_back(h);
                log::write("find: vm %zu global=%p mainthread=%p registry=%p tag=%d", hits.size(),
                           h.global, h.thread, h.registry, h.registry_tag);
            }
            if ((int)hits.size() >= max_hits) {
                seek_cancel();
                break;
            }
        }
        if (finished) break;
    }

    last_stats.millis = (uint32_t)(GetTickCount64() - g_sweep.started);
    log::write("find: swept %.1f MB in %zu regions, %u ms, %zu candidate%s",
               last_stats.bytes / (1024.0 * 1024.0), last_stats.regions, last_stats.millis,
               hits.size(), hits.size() == 1 ? "" : "s");
    return hits;
}

namespace {

// The heap sweep walks ~1.4 GB of private memory and has taken this client down
// mid-pass. It is not necessary. The client keeps the game's Lua state in a
// writable global - ScriptContext owns the VM and the whole service graph hangs
// off it - so the only address space worth reading is the image's own writable
// data: 26 MB, not 1.4 GB.
//
// Three filters, cheapest first, so the expensive one is almost never paid:
//   1. buffered pass: the qword must be a 16-aligned pointer outside the image
//   2. one RPM read:    [p + 0x1E8] must be a 16-aligned plausible pointer
//   3. validate():      the full mainthread cycle, callback code pointers and
//                       stack bracket, exactly as the cache path uses it
// Every heap touch goes through ReadProcessMemory, so a stale candidate costs a
// skipped slot rather than the process.
struct RootState {
    bool active = false;
    bool exhausted = false;
    std::vector<Region> regions;
    size_t ri = 0;
    uintptr_t win = 0;
    uintptr_t win_end = 0;
    uintptr_t at = 0;
    std::vector<uint8_t> buf;
    uintptr_t image_lo = 0;
    uintptr_t image_hi = 0;
    uint64_t probed = 0;
    uint64_t candidates = 0;
    uint64_t started = 0;
};

RootState g_roots;
constexpr size_t kRootWindow = 4u << 20;

std::vector<Region> image_writable_regions(uintptr_t base, uintptr_t& image_hi) {
    std::vector<Region> out;
    image_hi = base;
    if (!base) return out;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return out;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return out;
    image_hi = base + nt->OptionalHeader.SizeOfImage;

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        const DWORD ch = sec[i].Characteristics;
        if (!(ch & IMAGE_SCN_MEM_WRITE) || !(ch & IMAGE_SCN_MEM_READ)) continue;
        const uintptr_t b = base + sec[i].VirtualAddress;
        const uintptr_t e = b + sec[i].Misc.VirtualSize;
        if (e <= b) continue;
        if (!mem::readable(b, 16)) continue;
        out.push_back({b, e});
    }
    return out;
}

}  // namespace

void seek_roots_begin(uintptr_t module_base) {
    if (geo.sizeof_global == 0) init_geometry();
    uintptr_t hi = module_base;
    g_roots.regions = image_writable_regions(module_base, hi);
    g_roots.ri = 0;
    g_roots.win = 0;
    g_roots.win_end = 0;
    g_roots.at = 0;
    g_roots.buf.clear();
    g_roots.image_lo = module_base;
    g_roots.image_hi = hi;
    g_roots.probed = 0;
    g_roots.candidates = 0;
    g_roots.exhausted = false;
    g_roots.started = GetTickCount64();
    g_roots.active = true;

    uint64_t bytes = 0;
    for (const Region& r : g_roots.regions) bytes += r.end - r.begin;
    log::write("find: roots armed over %.1f MB in %zu writable sections (image 0x%llX..0x%llX)",
               bytes / (1024.0 * 1024.0), g_roots.regions.size(),
               (unsigned long long)g_roots.image_lo, (unsigned long long)g_roots.image_hi);
}

int seek_roots_percent() {
    if (!g_roots.active) return g_roots.exhausted ? 100 : -1;
    if (g_roots.regions.empty()) return 100;
    return (int)((g_roots.ri * 100) / g_roots.regions.size());
}

unsigned long long seek_roots_candidates() { return g_roots.candidates; }

bool seek_roots_step(int budget_ms, Hit& out, bool& finished) {
    finished = false;
    if (!g_roots.active) {
        finished = true;
        return false;
    }
    const uint64_t deadline = GetTickCount64() + (uint64_t)(budget_ms > 0 ? budget_ms : 0);

    for (;;) {
        if (g_roots.ri >= g_roots.regions.size()) {
            finished = true;
            g_roots.exhausted = true;
            g_roots.active = false;
            log::write("find: roots exhausted after %llu ms (%llu qwords, %llu candidates)",
                       (unsigned long long)(GetTickCount64() - g_roots.started),
                       (unsigned long long)g_roots.probed,
                       (unsigned long long)g_roots.candidates);
            return false;
        }

        const Region& r = g_roots.regions[g_roots.ri];
        uintptr_t start = g_roots.at ? g_roots.at : r.begin;
        if (start < r.begin) start = r.begin;
        start &= ~(uintptr_t)7;
        if (start + 8 > r.end) {
            g_roots.at = 0;
            ++g_roots.ri;
            continue;
        }

        size_t len = (size_t)(r.end - start);
        if (len > kRootWindow) len = kRootWindow;
        g_roots.buf.resize(len);
        if (!mem::read(start, g_roots.buf.data(), len)) {
            g_roots.at = 0;
            ++g_roots.ri;
            continue;
        }
        g_roots.win = start;
        g_roots.win_end = start + len;

        const uint8_t* b = g_roots.buf.data();
        for (size_t o = 0; o + 8 <= len; o += 8) {
            if ((o & 0xFFFF) == 0 && GetTickCount64() >= deadline) {
                g_roots.at = g_roots.win + o;
                return false;
            }
            const uint64_t v = *reinterpret_cast<const uint64_t*>(b + o);
            ++g_roots.probed;
            if (v < 0x10000 || (v & 0xF)) continue;
            if (v >= g_roots.image_lo && v < g_roots.image_hi) continue;
            if (v >= 0x00007FFF00000000ull) continue;

            ++g_roots.candidates;
            uint64_t mt = 0;
            if (!mem::read((uintptr_t)(v + geo.off_mainthread), mt)) continue;
            if (!plausible(mt) || (mt & 0xF)) continue;

            Hit h;
            if (!validate(reinterpret_cast<void*>((uintptr_t)v), h)) continue;

            g_roots.at = g_roots.win + o + 8;
            log::write("find: root hit at %p -> global=%p mainthread=%p", (void*)(g_roots.win + o),
                       h.global, h.thread);
            out = h;
            return true;
        }

        g_roots.at = g_roots.win + len;
        if (GetTickCount64() >= deadline) return false;
    }
}

void* cached_thread(uintptr_t module_base, uint32_t module_size, uint32_t module_stamp) {
    Cache c = read_cache();
    if (!c.valid || c.size != module_size || c.stamp != module_stamp) return nullptr;
    if (!module_base) return nullptr;

    Hit h;
    if (!validate(reinterpret_cast<void*>((uintptr_t)(module_base + c.rva)), h)) {
        // The cache holds a global_State RVA, not a thread RVA.
        log::write("find: cache stale (build %08X/%08X)", module_size, module_stamp);
        return nullptr;
    }
    log::write("find: cache hit global=%p mainthread=%p", h.global, h.thread);
    return h.thread;
}

// The heap sweep is the one operation that cannot run inside this process: 1.2 GB
// of 16-byte probes on a client-owned thread starves the render thread and the
// window turns "Not Responding" inside five seconds, and a thread of our own
// never gets scheduled at all. So the sweep runs in the loader process, where a
// bulk ReadProcessMemory copy costs nothing the client can feel, and this reads
// the one graph it proved.
//
// vm.txt is written by `rbxinject --find-vm`. The addresses inside are absolute,
// so a relaunch with a different ASLR base makes them dead - and this validator
// is what says so, in microseconds, before anything is dereferenced.
bool prelocated_hit(uintptr_t module_base, Hit& out) {
    if (!module_base) return false;
    std::wstring path = cfg::data_dir() + L"\\vm.txt";
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return false;

    unsigned long long img = 0, g = 0, mt = 0, gt = 0, reg = 0;
    int tt_off = -1, tag = -1;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        int d = 0;
        if (sscanf_s(line, "image=0x%llx", &v) == 1) img = v;
        else if (sscanf_s(line, "g=0x%llx", &v) == 1) g = v;
        else if (sscanf_s(line, "mainthread=0x%llx", &v) == 1) mt = v;
        else if (sscanf_s(line, "gt=0x%llx", &v) == 1) gt = v;
        else if (sscanf_s(line, "registry=0x%llx", &v) == 1) reg = v;
        else if (sscanf_s(line, "tt_off=%d", &d) == 1) tt_off = d;
        else if (sscanf_s(line, "tag=%d", &d) == 1) tag = d;
    }
    fclose(f);

    if (!g || !mt) return false;
    if (img && img != module_base) {
        // Heap addresses do not move with the module, so no offset arithmetic can
        // rescue them: the file is from another launch and has to be re-taken.
        // This runs on every boot tick until the loader overwrites vm.txt, so
        // report one stale image per boot instead of fifty lines a second.
        static unsigned long long logged_img = 0;
        if (logged_img != img) {
            logged_img = img;
            log::write("find: vm.txt image 0x%llX != module 0x%llX (rerun --find-vm)", img,
                       (unsigned long long)module_base);
        }
        return false;
    }

    // Re-prove the whole graph. The loader proved it too; a pointer that is still
    // true one second later is the difference between an executor and a crash.
    uint64_t back = 0, base = 0, top = 0, gtmp = 0, gtcur = 0, regtmp = 0;
    uint32_t rtag = 0;
    uint8_t t_thread = 0, t_gt = 0, t_reg = 0;

    if (!mem::read(mt + geo.off_global, gtmp) || gtmp != g) return false;
    if (!mem::read(g + geo.off_mainthread, back) || back != mt) return false;
    if (!mem::read(mt + geo.off_base, base) || !mem::read(mt + geo.off_top, top)) return false;
    if (!top || top < base || ((top - base) & 15) != 0) return false;
    if (!mem::read(mt + geo.off_gt, gtcur) || gtcur != gt) return false;
    if (!mem::read(g + geo.off_registry, regtmp) || regtmp != reg) return false;
    if (!mem::read(g + geo.off_registry + geo.tv_tt, rtag)) return false;

    if (tt_off != 8 && tt_off != 0) return false;
    if (!mem::read((uintptr_t)(mt + tt_off), t_thread) || t_thread != 9) return false;
    if (!mem::read((uintptr_t)(gt + tt_off), t_gt) || t_gt != 6) return false;
    if (!mem::read((uintptr_t)(reg + tt_off), t_reg) || t_reg != 6) return false;
    if (rtag != 6) return false;

    // Trap graphs (4 GB-aligned state, ~90 KB packed slice, small synthetic
    // allocation) fail here; real states live in the client's Luau arena.
    uint64_t stack = 0, ci = 0;
    if (!mem::read((uintptr_t)mt + geo.off_stack, stack)) return false;
    if (!mem::read((uintptr_t)mt + geo.off_ci, ci)) return false;
    if (!graph_is_real_arena(mt, g, stack, ci, gt, reg)) return false;

    out.thread = reinterpret_cast<void*>((uintptr_t)mt);
    out.global = reinterpret_cast<void*>((uintptr_t)g);
    out.callbacks = reinterpret_cast<void*>((uintptr_t)g);
    out.registry = reinterpret_cast<void*>((uintptr_t)reg);
    out.registry_tag = (int)rtag;
    (void)tag;
    return true;
}

// Structural proof for one (mainthread, global) pair named by vm.txt. This is
// the same battery prelocated_hit runs on the primary fields, plus live
// gt/registry table-tag reads. It deliberately does NOT call validate():
// validate insists the state sits at a resumable instant with an in-image
// resume callback, and a state parked in the Roblox scheduler - or one whose
// postresume slot this executor already chained during an earlier candidate
// probe - fails that test even though its graph is intact.
bool prove_pair(uint64_t mt, uint64_t g, int tt_off, Hit& out) {
    if (!plausible(mt) || !plausible(g) || (mt & 0xf) || (g & 0xf)) return false;
    uint64_t gtmp = 0, back = 0, base = 0, top = 0, gt = 0, reg = 0;
    uint32_t rtag = 0;
    uint8_t t_thread = 0, t_gt = 0, t_reg = 0;
    if (!mem::read((uintptr_t)mt + geo.off_global, gtmp) || gtmp != g) return false;
    if (!mem::read((uintptr_t)g + geo.off_mainthread, back) || back != mt) return false;
    if (!mem::read((uintptr_t)mt + geo.off_base, base) ||
        !mem::read((uintptr_t)mt + geo.off_top, top))
        return false;
    if (!top || top < base || ((top - base) & 15) != 0) return false;
    if (!mem::read((uintptr_t)mt + geo.off_gt, gt) || !plausible(gt) || (gt & 0xf)) return false;
    if (!mem::read((uintptr_t)g + geo.off_registry, reg) || !plausible(reg) || (reg & 0xf))
        return false;
    if (!read_u32((uintptr_t)g + geo.off_registry + geo.tv_tt, rtag) || rtag != 6) return false;
    if (!mem::read((uintptr_t)(mt + (uint64_t)tt_off), t_thread) || t_thread != 9) return false;
    if (!mem::read((uintptr_t)(gt + (uint64_t)tt_off), t_gt) || t_gt != 6) return false;
    if (!mem::read((uintptr_t)(reg + (uint64_t)tt_off), t_reg) || t_reg != 6) return false;

    // Trap graphs (4 GB-aligned state, ~90 KB packed slice, small synthetic
    // allocation) fail here; real states live in the client's Luau arena. This
    // is the read-only check that lets the Select stage skip the Hyperion
    // honeypots instead of chaining them.
    uint64_t stack = 0, ci = 0;
    if (!mem::read((uintptr_t)mt + geo.off_stack, stack)) return false;
    if (!mem::read((uintptr_t)mt + geo.off_ci, ci)) return false;
    if (!graph_is_real_arena(mt, g, stack, ci, gt, reg)) return false;

    out.thread = reinterpret_cast<void*>((uintptr_t)mt);
    out.global = reinterpret_cast<void*>((uintptr_t)g);
    out.callbacks = reinterpret_cast<void*>((uintptr_t)g);
    out.registry = reinterpret_cast<void*>((uintptr_t)reg);
    out.registry_tag = (int)rtag;
    return true;
}

bool prelocated_hits(uintptr_t module_base, std::vector<Hit>& out) {
    out.clear();
    if (!module_base) return false;
    if (geo.tv_size == 0 || geo.sizeof_global == 0) init_geometry();
    std::wstring path = cfg::data_dir() + L"\\vm.txt";
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return false;

    unsigned long long img = 0, g = 0, mt = 0;
    int tt_off = -1, tag = -1;
    struct Cand {
        unsigned long long mt, g;
    };
    Cand cands[16];
    int nc = 0;
    char line[160];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long a = 0, b = 0;
        int d = 0;
        if (sscanf_s(line, "image=0x%llx", &img) == 1) continue;
        if (sscanf_s(line, "g=0x%llx", &g) == 1) continue;
        if (sscanf_s(line, "mainthread=0x%llx", &mt) == 1) continue;
        if (sscanf_s(line, "tt_off=%d", &tt_off) == 1) continue;
        if (sscanf_s(line, "tag=%d", &tag) == 1) continue;
        if (sscanf_s(line, "cand=0x%llx,0x%llx", &a, &b) == 2) {
            if (nc < (int)(sizeof(cands) / sizeof(cands[0])) && a && b) cands[nc++] = {a, b};
        }
    }
    fclose(f);

    if (img && img != module_base) {
        static unsigned long long logged_img = 0;
        if (logged_img != img) {
            logged_img = img;
            log::write("find: vm.txt image 0x%llX != module 0x%llX (rerun --find-vm)", img,
                       (unsigned long long)module_base);
        }
        return false;
    }
    // Older single-state files carry only the primary fields.
    if (nc == 0 && g && mt) cands[nc++] = {mt, g};
    if (nc == 0) return false;
    if (tt_off != 0 && tt_off != 8) return false;

    // Append the primary pair if the cand= lines did not already include it:
    // the loader wrote it last and it is the graph the file proves in full.
    bool have_primary = false;
    for (int i = 0; i < nc; ++i)
        if (cands[i].mt == mt && cands[i].g == g) have_primary = true;
    if (g && mt && !have_primary && nc < (int)(sizeof(cands) / sizeof(cands[0])))
        cands[nc++] = {mt, g};

    int rejected = 0;
    for (int i = 0; i < nc; ++i) {
        Hit h;
        if (!prove_pair(cands[i].mt, cands[i].g, tt_off, h)) {
            ++rejected;
            continue;
        }
        if (tag == 5 || tag == 6) h.registry_tag = tag;
        bool dup = false;
        for (const Hit& e : out)
            if (e.global == h.global) dup = true;
        if (!dup) out.push_back(h);
    }
    log::write("find: vm.txt candidates parsed=%d accepted=%zu rejected=%d tt_off=%d tag=%d",
               nc, out.size(), rejected, tt_off, tag);
    return !out.empty();
}

void store_cache(uintptr_t module_base, uint32_t module_size, uint32_t module_stamp,
                 void* thread) {
    if (!thread || !module_base) return;

    // Callers hand us a thread; the cache stores its global_State RVA.
    uint64_t g = 0;
    if (!read_u64(reinterpret_cast<uintptr_t>(thread) + geo.off_global, g)) return;
    Hit h;
    if (!validate(reinterpret_cast<void*>(g), h)) return;
    uintptr_t gaddr = reinterpret_cast<uintptr_t>(h.global);
    if (gaddr < module_base) return;

    std::ofstream f(cache_path(), std::ios::trunc);
    if (!f) return;
    f << "size= " << std::hex << module_size << "\n"
      << "stamp= " << std::hex << module_stamp << "\n"
      << "rva= 0x" << std::hex << (gaddr - module_base) << "\n"
      << "ok= 1\n";
    log::write("find: cache written (rva 0x%llX)", (unsigned long long)(gaddr - module_base));
}

}  // namespace rbx::core::finder
