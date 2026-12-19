// file: src/core/identity.cpp — identity/capability writes with readback verify
// rbxexec — author: ＳＵＫＵＮＡ
#include "core/identity.hpp"

#include "core/identity_caps.hpp"
#include "common/log.hpp"
#include "common/mem.hpp"
#include "common/scan.hpp"

#include <atomic>
#include <cstdio>
#include <fstream>

namespace rbx::core::identity {
namespace {

int g_level = 8;
int64_t g_state_offset = 0;
int64_t g_caps_offset = 0;
uint64_t g_caps = ~0ull;
std::atomic<int> g_current{1};
std::atomic<bool> g_warned{false};

// 0.751 client-path identity record.
//
// 0.751.0.7511602: pool descriptor slot 0x8A92708 -> descriptor VA. 1602
// shifted the data section +0x100: 1594's identity slot 0x8A92608 (92 call
// sites in the 915-site 0x8840 histogram) is 0x8A92708 in 1602 (112 sites),
// and 0x8A91308->0x8A91408, 0x8AD0D48->0x8AD0E48 moved the same +0x100.
// 0x8A92608 in 1602 now holds an unrelated heap pointer, and feeding that to
// 0x8840 kills the client (exit 0xC0000409) on the first job.
//
// printidentity does:
//   rcx = *[base+0x8A92708]           ; pool descriptor (slot shifted in 1602)
//   obj = 0x8840(rcx, 1)              ; per-OS-thread singleton slot
//   identity = dword [obj]; assetId = qword [obj+8]
// 0x8840 reads the descriptor as { ctx @+0x00, ctor @+0x08, bit u16 @+0x10,
// slot u16 @+0x12 }: it takes bit bit[desc+0x10] of the thread slab's bit
// table and, when clear, calls ctor(desc, slab+slot). The descriptor is
// validated before the call so a moved slot degrades to "record unavailable"
// instead of jumping through garbage (0xC0000409 from CFG on [desc+8]).
// Calling the same accessor on the thread that is about to lua_resume a job
// lands on the exact record the script's own printidentity()/engine reads.
using PoolFn = void* (*)(void*, uint32_t);

struct PoolDescFields {
    uint64_t ctor = 0;
    uint16_t bit = 0;
    uint16_t slot = 0;
};

bool read_pool_desc(uint64_t desc, PoolDescFields* out) {
    if (desc < 0x10000 || (desc >> 47) != 0) return false;
    uint64_t ctor = 0;
    uint32_t packed = 0;
    if (!mem::read(static_cast<uintptr_t>(desc) + 8, &ctor, sizeof(ctor))) return false;
    if (!mem::read(static_cast<uintptr_t>(desc) + 0x10, &packed, sizeof(packed))) return false;
    if (ctor < 0x10000 || (ctor >> 47) != 0) return false;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(reinterpret_cast<void*>(static_cast<uintptr_t>(ctor)), &mbi, sizeof(mbi)))
        return false;
    if (mbi.State != MEM_COMMIT) return false;
    const DWORD prot = mbi.Protect;
    if (!(prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                  PAGE_EXECUTE_WRITECOPY)))
        return false;
    const uint16_t bit = static_cast<uint16_t>(packed & 0xFFFF);
    const uint16_t slot = static_cast<uint16_t>(packed >> 16);
    // 1594 descriptor: bit 0x72 / slot 0x138 (and 0x71 / 0x170); a thread slab
    // keeps these well under a page, so anything larger is not a descriptor.
    if (bit >= 0x400 || slot >= 0x1000) return false;
    out->ctor = ctor;
    out->bit = bit;
    out->slot = slot;
    return true;
}

int* thread_identity_record() {
    if (!luau::lua_resume) return nullptr;
    const uintptr_t base = reinterpret_cast<uintptr_t>(luau::lua_resume) - luau::kRvaResume;
    uint64_t desc = 0;
    if (!mem::read(base + luau::kRvaPoolDescSlot, desc) || !desc) return nullptr;
    PoolDescFields f;
    if (!read_pool_desc(desc, &f)) {
        static std::atomic<bool> warned{false};
        uint64_t ctor = 0;
        uint32_t packed = 0;
        mem::read(static_cast<uintptr_t>(desc) + 8, &ctor, sizeof(ctor));
        mem::read(static_cast<uintptr_t>(desc) + 0x10, &packed, sizeof(packed));
        if (!warned.exchange(true))
            log::write("identity: pool descriptor %llx at slot 0x%zx rejected "
                       "(ctor=%llx bit=0x%x slot=0x%x) - record unavailable",
                       (unsigned long long)desc, (size_t)luau::kRvaPoolDescSlot,
                       (unsigned long long)ctor, (unsigned)packed & 0xFFFFu,
                       (unsigned)(packed >> 16));
        return nullptr;
    }
    auto fn = reinterpret_cast<PoolFn>(base + luau::kRvaPoolAccessor);
    void* obj = fn(reinterpret_cast<void*>(static_cast<uintptr_t>(desc)), 1);
    return reinterpret_cast<int*>(obj);
}

}  // namespace

void configure(int level, int64_t state_offset, int64_t capabilities_offset, uint64_t caps) {
    g_level = level;
    g_state_offset = state_offset;
    g_caps_offset = capabilities_offset;
    g_caps = caps;
    g_current = level;  // getidentity() reports the configured level from the first script
    log::write("identity: level=%d state_offset=%lld caps_offset=%lld caps=%llx", g_level,
               (long long)g_state_offset, (long long)g_caps_offset,
               (unsigned long long)g_caps);
}

bool apply(luau::lua_State* L, int level) {
    if (!L) return false;

    if (g_state_offset > 0) {
        auto base = reinterpret_cast<uintptr_t>(L);
        auto slot = base + (uintptr_t)g_state_offset;
        if (!scan::readable(slot, sizeof(int))) {
            if (!g_warned.exchange(true)) log::write("identity: state_offset unreadable");
            return false;
        }

        *reinterpret_cast<int*>(slot) = level;
        int back = *reinterpret_cast<int*>(slot);
        if (back != level) {
            log::write("identity: readback mismatch (%d != %d)", back, level);
            return false;
        }

        if (g_caps_offset > 0) {
            auto caps = base + (uintptr_t)g_caps_offset;
            if (scan::readable(caps, sizeof(uint64_t))) {
                *reinterpret_cast<uint64_t*>(caps) = g_caps;
            }
        }

        g_current = level;
        return true;
    }

    // Client path: write the per-OS-thread record produced by 0x8840.
    int* rec = thread_identity_record();
    if (!rec) {
        if (!g_warned.exchange(true)) {
            log::write("identity: client record unavailable; running at inherited identity");
        }
        return false;
    }
    int before = 0;
    mem::read(reinterpret_cast<uintptr_t>(rec), &before, sizeof(before));
    if (!mem::write(reinterpret_cast<uintptr_t>(rec), &level, sizeof(level))) {
        log::write("identity: record write failed at %p", (void*)rec);
        return false;
    }
    int back = 0;
    mem::read(reinterpret_cast<uintptr_t>(rec), &back, sizeof(back));
    if (back != level) {
        log::write("identity: readback mismatch (%d != %d) at %p", back, level, (void*)rec);
        return false;
    }
    g_current = level;
    if (before != level) {
        log::write("identity: thread record %p inherited=%d applied=%d", (void*)rec, before, level);
    }

    // Prime the record's 64-bit capability cache (0.751.1594: gates at
    // 0x2009CF0 / 0x2009E00 / 0x7F25D0 / 0x7F26C0 read it directly). The
    // record is lazy: rec+0x30 holds 0x2009690 once armed by 0x20096C0, and
    // the first gate runs
    //     rec[0x28] = caps(L) & (rec[0x28] | 0xffffffffffffff00)
    // (0x2009690: `or r10, -0x100; and rax, r10`) then clears rec+0x30.
    // Only the low byte of the old cache survives. The pool zero-fills the
    // record, so an unprimed cache locks the low 8 capabilities
    // (Plugin/LocalUser/WritePlayer/RobloxScript/RobloxEngine/NotAccessible)
    // to zero for the life of the thread — the identity-8 Instance.new
    // "lacking capability WritePlayer" failure. Store the identity's mask and
    // mark the lazy arm resolved so gates use it as-is.
    uint64_t cache = idcaps::mask_for_identity(level);
    uint64_t zero = 0;
    if (!mem::write(reinterpret_cast<uintptr_t>(rec) + 0x28, &cache, sizeof(cache)) ||
        !mem::write(reinterpret_cast<uintptr_t>(rec) + 0x30, &zero, sizeof(zero))) {
        log::write("identity: capability cache write failed at %p", (void*)rec);
        return false;
    }
    return true;
}

int read(luau::lua_State* L) {
    if (!L) return g_current.load();
    if (g_state_offset > 0) {
        auto slot = reinterpret_cast<uintptr_t>(L) + (uintptr_t)g_state_offset;
        if (!scan::readable(slot, sizeof(int))) return -1;
        return *reinterpret_cast<int*>(slot);
    }
    int* rec = thread_identity_record();
    if (!rec) return -1;
    int v = -1;
    if (!mem::read(reinterpret_cast<uintptr_t>(rec), &v, sizeof(v))) return -1;
    return v;
}

int current() { return g_current.load(); }

bool dump(luau::lua_State* L, const std::wstring& path) {
    if (!L) return false;
    constexpr size_t kSize = 0x200;
    if (!scan::readable(reinterpret_cast<uintptr_t>(L), kSize)) {
        log::write("identity: state not readable for dump");
        return false;
    }
    std::ofstream f(path.c_str(), std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(reinterpret_cast<const char*>(L), (std::streamsize)kSize);
    f.flush();
    log::write("identity: dumped %zu bytes of lua_State %p -> %ls", kSize, L, path.c_str());
    return true;
}

}  // namespace rbx::core::identity
