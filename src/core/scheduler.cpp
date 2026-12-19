// file: src/core/scheduler.cpp — chains lua_Callbacks::postresume so jobs run on the engine thread
// rbxexec — author: ＳＵＫＵＮＡ
#include "core/scheduler.hpp"

#include "common/log.hpp"
#include "common/mem.hpp"
#include "common/scan.hpp"
#include "core/cave.hpp"
#include "core/state_finder.hpp"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <mutex>
#include <string>
#include <thread>

#include <tlhelp32.h>
#include <intrin.h>

// dllmain.cpp publishes the per-thread TLS block for this manually mapped
// image. Every entry point that can run on a client-owned thread has to bind it
// before the first CRT call, or the CRT's own thread-local reads (locale,
// errno, string formatting in log::write) land on an index ntdll never
// initialised for that thread - measured exit 0xC0000141 STATUS_INVALID_TLS_VALUE
// exactly one postresume call after install.
void rbx_tls_attach();
extern std::atomic<unsigned long long> g_postresume_calls;

namespace rbx::core::sched {

namespace {

using lua_State = luau::lua_State;

std::mutex g_mu;
std::condition_variable g_cv;
TickFn g_tick;
lua_State* g_main = nullptr;
std::thread g_watchdog;

std::atomic<bool> g_stop{true};
std::atomic<bool> g_callbacks{false};
bool g_wake = false;

luau::lua_Callbacks* g_cb = nullptr;
void (*g_prev_postresume)(lua_State*) = nullptr;
void (**g_slot)(lua_State*) = nullptr;
// Preresume chaining (client only). The engine calls cb.preresume(L) at
// global+0x678 before running L and cb.postresume(L) at +0x680 after. Both
// slots point at the same install_fn (the dance stub in the live client); the
// hook tells them apart by the return address of the call inside lua_resume.
void (**g_preresume_slot)(lua_State*) = nullptr;
void (*g_prev_preresume)(lua_State*) = nullptr;
uintptr_t g_preresume_ret = 0;
uintptr_t g_postresume_ret = 0;

// Park interrupt. Two callback layouts sit on the bench:
//  * exported accessor (0.750 harness): cb.interrupt sits 0x58 bytes before
//    cb.postresume in the mirrored lua_Callbacks (postresume 0x60/harness);
//  * shipping 0.751 client: reordered struct, postresume at global+0x680 and
//    VM_INTERRUPT reads the handler from global+0x688 (interpreter sites
//    0x250748D / 0x2507CF8 / 0x250CDA6 / 0x250E517 / 0x250F71C / 0x250F7DD /
//    0x250FEDF: `mov rax,[r12+0x20]; mov rax,[rax+0x688]; test rax,rax` then
//    `add qword ptr [ci+0x20],4` (savedpc++) and call interrupt(L,-1)).
void (**g_interrupt_slot)(lua_State*, int) = nullptr;
void (*g_prev_interrupt)(lua_State*, int) = nullptr;
std::atomic<lua_State*> g_watch_thread{nullptr};
std::atomic<bool> g_interrupt_fired{false};
std::atomic<bool> g_interrupt_armed{false};
volatile LONG* g_parked_flag = nullptr;   // mailbox box+0x00, cached at arm time
volatile LONG* g_inflight_ctr = nullptr;  // mailbox box+0x04, cached at arm time

// The OS thread the engine last entered a resume on. The VM-follow pass checks
// this so a vehicle that happens to ride the Lua thread never swaps the state
// it is standing on.
std::atomic<unsigned long> g_game_tid{0};

// VM safepoint hook, active only for the duration of one armed lua_resume.
// gc == -1 is the plain VM safepoint (lvmexecute VM_INTERRUPT / lstrlib match);
// GC steps call with gc >= 0 and non-yieldable sites raise nCcalls above
// baseCcalls (lstrlib does nCcalls++ around the call), so the yieldability
// guard is the VM's own rule: yield only when nCcalls <= baseCcalls. Writes
// LUA_YIELD (1) into lua_State::status (+0x03, 0.751) so VM_INTERRUPT's
// `if (L->status != 0)` rewinds savedpc and exits; no allocation, no locks,
// no logging. Everything else chains the engine's previous handler.
void park_interrupt(lua_State* L, int gc) {
    volatile LONG* inflight = g_inflight_ctr;
    if (inflight) InterlockedIncrement(inflight);
    bool acted = false;
    if (gc == -1 && L && L == g_watch_thread.load(std::memory_order_relaxed)) {
        volatile LONG* parked = g_parked_flag;
        if (parked && *parked != 0) {
            auto* bytes = reinterpret_cast<unsigned char*>(L);
            const unsigned short nc =
                *reinterpret_cast<volatile unsigned short*>(bytes + luau::kNCcallsOffset);
            const unsigned short bc =
                *reinterpret_cast<volatile unsigned short*>(bytes + luau::kBaseCcallsOffset);
            if (nc <= bc) {
                *reinterpret_cast<volatile unsigned char*>(bytes + luau::kStatusOffset) =
                    1;  // LUA_YIELD
                g_interrupt_fired.store(true, std::memory_order_relaxed);
                acted = true;
            }
        }
    }
    if (!acted) {
        void (*prev)(lua_State*, int) = g_prev_interrupt;
        if (prev) prev(L, gc);
    }
    if (inflight) InterlockedDecrement(inflight);
}

bool looks_like_code(void* p) {
    if (!p) return true;  // null is a valid previous value
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery(p, &mbi, sizeof(mbi))) return false;
    if (mbi.State != MEM_COMMIT) return false;
    DWORD prot = mbi.Protect;
    return (prot & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                    PAGE_EXECUTE_WRITECOPY)) != 0;
}

// lua_resume calls cb.preresume and cb.postresume through the CFG dispatch slot
// (0.751.0.7511594, lua_resume RVA 0x24CCB30; 1602: 0x24CCB70):
//   +0x25  mov rax,[rax+0x678]   ; cb.preresume
//   +0x2C  test rax,rax / je
//   +0x34  call [rip+disp]       ; -> return site +0x3A
//   +0x6E  mov rax,[rcx+0x680]   ; cb.postresume
//   +0x75  test rax,rax / je
//   +0x7D  call [rip+disp]       ; -> return site +0x83
// The site offsets are re-scanned from the live function body so a client
// update that moves the prologue does not leave a hardcoded return address.
size_t resume_call_site(const uint8_t* code, size_t n, uint32_t disp) {
    for (size_t i = 3; i + 8 < n; ++i) {
        if (code[i] != (uint8_t)(disp & 0xFF) || code[i + 1] != (uint8_t)((disp >> 8) & 0xFF) ||
            code[i + 2] != 0 || code[i + 3] != 0)
            continue;
        // 3 bytes before the displacement: `48 8B <modrm mod=10>` = mov reg,[reg+disp32]
        if (code[i - 3] != 0x48 || code[i - 2] != 0x8B || (code[i - 1] & 0xC0) != 0x80) continue;
        const size_t lim = (i + 0x40 < n) ? i + 0x40 : n;
        for (size_t j = i + 4; j + 6 <= lim; ++j) {
            if (code[j] == 0xFF && code[j + 1] == 0x15) return j + 6;  // call [rip+disp]
        }
    }
    return 0;
}

// Distinct-context ledger for resume diagnostics: one row per unique
// [L+0x10] pointer seen from the preresume/postresume hook. Lock-free append
// (rare contention, 64 cheap reads) so the hook never blocks on a mutex while
// the engine is resuming.
struct P10Ledger {
    uint64_t seen[64]{};
    std::atomic<int> n{0};
    bool add(uint64_t v) {
        const int c = n.load(std::memory_order_acquire);
        for (int i = 0; i < c && i < 64; ++i)
            if (seen[i] == v) return false;
        if (c >= 64) return false;
        int expect = c;
        if (!n.compare_exchange_strong(expect, c + 1, std::memory_order_acq_rel)) return false;
        seen[c] = v;
        return true;
    }
};
P10Ledger g_p10_ledger;

void sample_resume_ctx(lua_State* L, const char* tag) {
    if (!L) return;
    uint64_t p10 = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + 0x10, p10) || !p10) return;
    if (!g_p10_ledger.add(p10)) return;
    uint64_t def = 0;
    mem::read(static_cast<uintptr_t>(p10) + 0x80, def);
    log::write("sched: ctx%s L=%p p10=%llx def=%llx", tag, (void*)L,
               (unsigned long long)p10, (unsigned long long)def);
}

// Capability default for an engine-resumed thread. The capability getter reads
// caps = [[L+0x10]+0x80] & *proto_mask. A connection callback the engine
// dispatches on a thread it created comes up with the context default at 0, so
// the getter yields 0 & ~0 == 0 and the first Instance access inside the
// callback dies with "The current thread cannot access ... (lacking capability
// Plugin)" - which is what killed every Rayfield/Fluent drag and click handler.
// Only the zero default is lifted (a non-zero default is the engine's own and
// is logged, not touched); the chunk whose protos decode to g_full_caps_mask
// then runs its callbacks with the same capability as its main body.
void grant_resume_caps(lua_State* L, const char* tag) {
    if (!L) return;
    uint64_t p10 = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + 0x10, p10) || !p10) return;
    uint64_t before = 0;
    if (!mem::read(static_cast<uintptr_t>(p10) + 0x80, before)) return;
    static std::atomic<int> logged{0};
    static std::atomic<int> lifted{0};
    if (before == ~0ull) {
        if (logged.fetch_add(1) < 8)
            log::write("sched: %s caps L=%p p10=%llx already=~0", tag, (void*)L,
                       (unsigned long long)p10);
        return;
    }
    if (before != 0) {
        if (logged.fetch_add(1) < 30)
            log::write("sched: %s caps L=%p p10=%llx default=%llx (nonzero, left alone)", tag,
                       (void*)L, (unsigned long long)p10, (unsigned long long)before);
        return;
    }
    const bool ok = mem::write(static_cast<uintptr_t>(p10) + 0x80, ~0ull);
    uint64_t after = 0;
    mem::read(static_cast<uintptr_t>(p10) + 0x80, after);
    if (lifted.fetch_add(1) < 30)
        log::write("sched: %s caps L=%p p10=%llx zero->%llx ok=%d", tag, (void*)L,
                   (unsigned long long)p10, (unsigned long long)after, (int)ok);
}

void postresume_hook(lua_State* L) {
    // Dance mode: count mapped entries so the injector never restores the host's
    // disk bytes over this image while a frame of ours is live on any stack.
    struct Inflight {
        volatile LONG* p;
        Inflight() : p(rbx::core::cave::dance_inflight()) {
            if (p) InterlockedIncrement(p);
        }
        ~Inflight() {
            if (p) InterlockedDecrement(p);
        }
    } inflight;

    g_postresume_calls.fetch_add(1, std::memory_order_relaxed);
    g_game_tid.store(GetCurrentThreadId(), std::memory_order_relaxed);

    // Bisect gate: RBXEXEC_HOOKMIN=1 reduces this to a single interlocked
    // increment - no TLS bind, no log, no tick - so a death can be attributed
    // to the function being entered at all versus to what it does.
    {
        static volatile LONG minim = -1;
        if (minim < 0) {
            wchar_t v[8]{};
            minim = GetEnvironmentVariableW(L"RBXEXEC_HOOKMIN", v, 8) > 0 ? 1 : 0;
        }
        if (minim == 1) {
            static volatile LONG hits = 0;
            InterlockedIncrement(&hits);
            return;
        }
    }

    // Client-mode hook. This runs inside the engine's own resume path, so an
    // exception escaping here would unwind through engine frames and terminate
    // the process (observed: exit 0xE06D7363). Nothing below is allowed out.
    // TLS first: this thread was created by the client, not by the loader.
    rbx_tls_attach();
    try {
        // Shared entry for cb.preresume and cb.postresume once preresume is
        // wired to the same stub. The return address lands inside lua_resume
        // right after the respective call; the preresume pass lifts the
        // capability default and returns (the engine is about to run L), the
        // postresume pass keeps the original tick.
        const uintptr_t ra = reinterpret_cast<uintptr_t>(_ReturnAddress());
        if (g_preresume_ret && ra == g_preresume_ret) {
            sample_resume_ctx(L, "pre");
            grant_resume_caps(L, "preresume");
            if (g_prev_preresume) g_prev_preresume(L);
            return;
        }
        sample_resume_ctx(L, "post");
        if (g_postresume_ret && ra == g_postresume_ret) grant_resume_caps(L, "postresume");

        static std::atomic<int> enters{0};
        int n = enters.fetch_add(1);
        if (n < 3) log::write("sched: postresume enter %d thread=%lu", n + 1, GetCurrentThreadId());
        if (g_prev_postresume) g_prev_postresume(L);

        // global_State -> mainthread, straight out of the struct. This is the reason
        // the vehicle no longer needs lua_mainthread (or any other symbol) to find
        // the state the engine is actually running: every resumed thread carries the
        // pointer to its own global_State at +0x18, and that struct names the main
        // thread at +0xa8.
        lua_State* main = nullptr;
        if (luau::lua_mainthread) {
            main = luau::lua_mainthread(L);
        } else if (L) {
            void* global = *reinterpret_cast<void**>(reinterpret_cast<char*>(L) +
                                                      finder::geo.off_global);
            if (global) {
                main = *reinterpret_cast<lua_State**>(reinterpret_cast<char*>(global) +
                                                      finder::geo.off_mainthread);
            }
        }
        if (!main) return;

        TickFn fn;
        {
            std::lock_guard lk(g_mu);
            fn = g_tick;
        }
        if (fn) fn(main, true);
        if (n < 3) log::write("sched: postresume leave %d", n + 1);
    } catch (...) {
        static std::atomic<int> reported{0};
        if (reported.fetch_add(1) < 3)
            log::write("sched: postresume hook swallowed an exception");
    }
}

void watchdog() {
    using namespace std::chrono_literals;
    for (;;) {
        lua_State* main = nullptr;
        TickFn fn;
        {
            std::unique_lock lk(g_mu);
            g_cv.wait_for(lk, 100ms, [] { return g_stop.load() || g_wake; });
            g_wake = false;
            if (g_stop.load()) return;
            main = g_main;
            fn = g_tick;
        }
        if (main && fn) fn(main, false);
    }
}

}  // namespace

// ---- hardware-breakpoint vehicle (RBXEXEC_HWBP=1) -------------------------
//
// The postresume slot is content-checked by the protection. Measured 14:19:32:
// writing the *same* value back into global_State+0x680 survives the run, while
// writing any other pointer (even a bare `ret` inside ntdll's signed .text)
// kills the client ~0.4 s later. So the vehicle must not change engine memory
// at all. A hardware execution breakpoint on lua_resume reaches the same
// moment - the engine's own Luau thread, between resumes - with Dr0 living in
// the thread context instead of process memory.
void* g_hwbp_target = nullptr;
volatile LONG g_hwbp_hits = 0;

LONG CALLBACK hwbp_handler(EXCEPTION_POINTERS* ep) {
    if (!ep || !ep->ExceptionRecord || !ep->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP)
        return EXCEPTION_CONTINUE_SEARCH;
    auto* ctx = ep->ContextRecord;
    if (reinterpret_cast<void*>(ctx->Rip) != g_hwbp_target) return EXCEPTION_CONTINUE_SEARCH;
    rbx_tls_attach();
    LONG n = InterlockedIncrement(&g_hwbp_hits);
    if (n <= 6)
        log::write("hwbp: hit %ld thread=%lu rip=%p", n, GetCurrentThreadId(), (void*)ctx->Rip);
    ctx->EFlags |= 0x10000;  // RF: the instruction at Rip still has to execute
    return EXCEPTION_CONTINUE_EXECUTION;
}

void arm_hwbp_all_threads(void* target) {
    const DWORD me = GetCurrentThreadId();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        log::write("hwbp: thread snapshot failed (%lu)", GetLastError());
        return;
    }
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    int armed = 0, denied = 0;
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != GetCurrentProcessId()) continue;
            if (te.th32ThreadID == me) continue;  // keep our entry thread trap-free
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                       THREAD_SET_CONTEXT,
                                   FALSE, te.th32ThreadID);
            if (!th) {
                ++denied;
                continue;
            }
            bool ok = SuspendThread(th) != (DWORD)-1;
            CONTEXT c{};
            c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
            ok = ok && GetThreadContext(th, &c);
            if (ok) {
                c.Dr0 = reinterpret_cast<DWORD64>(target);
                c.Dr7 = (c.Dr7 & ~(0xFull << 16)) | 1;  // BP0: execute, 1 byte
                ok = SetThreadContext(th, &c);
            }
            ResumeThread(th);
            CloseHandle(th);
            if (ok) ++armed;
            else ++denied;
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    log::write("hwbp: armed on %d threads (%d denied) target=%p", armed, denied, target);
}

void start(lua_State* main, TickFn tick, int64_t postresume_offset, void* callbacks_addr) {
    // Snapshot the live binding before stop() tears it down. If the new state's
    // slot is rejected (or the state never reaches an install), the previous
    // binding is put back instead of leaving both VMs unhooked.
    struct PriorBinding {
        bool live = false;
        void (**slot)(lua_State*) = nullptr;
        void (*installed)(lua_State*) = nullptr;
        void (*prev_postresume)(lua_State*) = nullptr;
        void (**preresume_slot)(lua_State*) = nullptr;
        void (*prev_preresume)(lua_State*) = nullptr;
        uintptr_t preresume_ret = 0;
        uintptr_t postresume_ret = 0;
        luau::lua_Callbacks* cb = nullptr;
        void (**interrupt_slot)(lua_State*, int) = nullptr;
        void (*prev_interrupt)(lua_State*, int) = nullptr;
        lua_State* main = nullptr;
        TickFn tick;
    } prior;
    {
        std::lock_guard lk(g_mu);
        prior.main = g_main;
        prior.tick = g_tick;
    }
    if (g_callbacks && g_slot) {
        prior.live = true;
        prior.slot = g_slot;
        prior.installed = *g_slot;
        prior.prev_postresume = g_prev_postresume;
        prior.preresume_slot = g_preresume_slot;
        prior.prev_preresume = g_prev_preresume;
        prior.preresume_ret = g_preresume_ret;
        prior.postresume_ret = g_postresume_ret;
        prior.cb = g_cb;
        prior.interrupt_slot = g_interrupt_slot;
        prior.prev_interrupt = g_prev_interrupt;
    }
    stop();
    {
        std::lock_guard lk(g_mu);
        g_main = main;
        g_tick = std::move(tick);
        g_stop = false;
        g_wake = false;
    }

    // Vehicle experiment: hardware execution breakpoint instead of the hashed
    // callback slot. Same timing, zero engine writes.
    //
    // RBXEXEC_HWBP=veh   register the handler only (isolates VEH registration)
    // RBXEXEC_HWBP=self  additionally arm the current thread's Dr0
    // RBXEXEC_HWBP=all   arm every other thread (default)
    {
        wchar_t gate[16]{};
        if (GetEnvironmentVariableW(L"RBXEXEC_HWBP", gate, 16) > 0) {
            void* target = reinterpret_cast<void*>(luau::lua_resume);
            if (target) {
                g_hwbp_target = target;
                AddVectoredExceptionHandler(1, hwbp_handler);
                log::write("sched: hwbp handler registered (mode=%ls, target %p)", gate, target);
                if (_wcsicmp(gate, L"veh") != 0 && _wcsicmp(gate, L"self") != 0)
                    arm_hwbp_all_threads(target);
                if (_wcsicmp(gate, L"self") == 0) {
                    CONTEXT c{};
                    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(GetCurrentThread(), &c)) {
                        c.Dr0 = reinterpret_cast<DWORD64>(target);
                        c.Dr7 = (c.Dr7 & ~(0xFull << 16)) | 1;
                        log::write("hwbp: self arm = %d", SetThreadContext(GetCurrentThread(), &c));
                    }
                }
                log::write("sched: hwbp vehicle on lua_resume %p (no engine write)", target);
                return;
            }
            log::write("sched: hwbp requested but lua_resume is unbound");
        }
    }

    // Two ways in: the exported accessor when the build has one, or the address
    // the heap sweep already resolved (global_State + [api] callbacks_offset).
    // The second is what makes this work on a client that exports nothing.
    g_cb = luau::lua_callbacks ? luau::lua_callbacks(main)
                               : reinterpret_cast<luau::lua_Callbacks*>(callbacks_addr);
    if (g_cb) {
        size_t off = postresume_offset >= 0 ? (size_t)postresume_offset
                                            : offsetof(luau::lua_Callbacks, postresume);
        auto slot = reinterpret_cast<void (**)(lua_State*)>(
            reinterpret_cast<char*>(g_cb) + off);
        if (scan::readable(reinterpret_cast<uintptr_t>(slot), sizeof(void*)) &&
            looks_like_code(reinterpret_cast<void*>(*slot))) {
            g_prev_postresume = *slot;

            // Interrupt slot. The exported 0.750 accessor keeps interrupt
            // 0x58 bytes before postresume; the shipping 0.751 client reordered
            // the callbacks struct and its VM_INTERRUPT loads the handler from
            // global+0x688 with postresume at global+0x680 (interpreter site
            // 0x250748D: mov rax,[r12+0x20]; mov rax,[rax+0x688]; test; then
            // savedpc++ at ci+0x20 and call interrupt(L,-1)). Only kept if
            // readable and whatever is in it looks like code or null; the live
            // value is re-read at every interrupt_arm so an engine-side handler
            // installed later is preserved across our resume.
            {
                const bool exported_layout = luau::lua_callbacks != nullptr;
                bool have_slot = false;
                size_t interrupt_off = 0;
                if (!exported_layout) {
                    interrupt_off = off + 0x08;  // 0x680 postresume -> 0x688 interrupt
                    have_slot = true;
                } else {
                    constexpr size_t kInterruptDelta =
                        offsetof(luau::lua_Callbacks, postresume) -
                        offsetof(luau::lua_Callbacks, interrupt);
                    if (off >= kInterruptDelta) {
                        interrupt_off = off - kInterruptDelta;
                        have_slot = true;
                    }
                }
                if (have_slot) {
                    auto islot = reinterpret_cast<void (**)(lua_State*, int)>(
                        reinterpret_cast<char*>(g_cb) + interrupt_off);
                    if (scan::readable(reinterpret_cast<uintptr_t>(islot), sizeof(void*)) &&
                        looks_like_code(reinterpret_cast<void*>(*islot))) {
                        g_interrupt_slot = islot;
                        g_prev_interrupt = *islot;
                        log::write("sched: interrupt slot %p prev=%p", (void*)islot,
                                   (void*)g_prev_interrupt);
                    } else {
                        log::write("sched: interrupt slot %p rejected (prev=%p)",
                                   (void*)islot,
                                   scan::readable(reinterpret_cast<uintptr_t>(islot),
                                                  sizeof(void*))
                                       ? (void*)*islot
                                       : nullptr);
                    }
                }
            }

            // Experiment: does the protection react to the *value* in the slot
            // rather than to anything executed? RBXEXEC_PR_SIGNED stores the
            // address of a bare `ret` inside ntdll's signed .text: the engine
            // calls it every resume and it returns immediately. If the client
            // survives this but dies with &postresume_hook, the scan is on the
            // pointer, and every engine-visible pointer must be signed.
            void (*install_fn)(lua_State*) = &postresume_hook;

            // Experiment: install a *properly exported, one-arg-tolerant* system
            // function instead of our hook. GetTickCount(L) ignores its argument
            // and returns - harmless under the engine's call convention, unlike
            // the byte-scanned `ret` which can land mid-instruction.
            {
                wchar_t gate[8]{};
                if (GetEnvironmentVariableW(L"RBXEXEC_PR_BENIGN", gate, 8) > 0) {
                    HMODULE k = GetModuleHandleW(L"kernel32.dll");
                    install_fn = reinterpret_cast<void (*)(lua_State*)>(
                        GetProcAddress(k, "GetTickCount"));
                    log::write("sched: benign postresume experiment fn=%p",
                               (void*)install_fn);
                }
            }
            {
                wchar_t gate[8]{};
                if (GetEnvironmentVariableW(L"RBXEXEC_PR_SIGNED", gate, 8) > 0) {
                    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
                    auto base = reinterpret_cast<uint8_t*>(nt);
                    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
                    auto nt_hdr = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
                    auto sec = IMAGE_FIRST_SECTION(nt_hdr);
                    for (int i = 0; i < nt_hdr->FileHeader.NumberOfSections; ++i) {
                        if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
                        auto p = base + sec[i].VirtualAddress;
                        for (DWORD k = 0; k < sec[i].Misc.VirtualSize; ++k) {
                            if (p[k] == 0xC3) {  // ret
                                install_fn = reinterpret_cast<void (*)(lua_State*)>(p + k);
                                break;
                            }
                        }
                        if (install_fn != &postresume_hook) break;
                    }
                    log::write("sched: signed-ret experiment install=%p (ntdll %p)",
                               (void*)install_fn, (void*)base);
                }
            }

            // Experiment: write the *same* pointer back into the slot. If the
            // client dies anyway, the slot is monitored by write/protection, not
            // by content hash, and no engine write can ever be safe here.
            {
                wchar_t same[8]{};
                if (GetEnvironmentVariableW(L"RBXEXEC_PR_SAME", same, 8) > 0) {
                    void* cur = *slot;
                    mem::write(reinterpret_cast<uintptr_t>(slot), &cur, sizeof(cur));
                    log::write("sched: same-value write at %p (=%p), hook not installed",
                               (void*)slot, cur);
                    return;
                }
            }

            // Experiment: install the signed-module jump stub the injector
            // prepared (cave.txt) instead of a mapped-image pointer. Tests the
            // one property the earlier cases could not separate: whether the
            // engine accepts a callback that lives in a signed module while it
            // rejects the same function in the mapped image.
            {
                wchar_t gate[8]{};
                if (GetEnvironmentVariableW(L"RBXEXEC_PR_CAVE", gate, 8) > 0) {
                    wchar_t dir[MAX_PATH]{};
                    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
                    std::wstring p = n ? std::wstring(dir, n) : std::wstring(L".");
                    p += L"\\rbxexec\\cave.txt";
                    HANDLE f = CreateFileW(p.c_str(), GENERIC_READ,
                                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                           OPEN_EXISTING, 0, nullptr);
                    char buf[512]{};
                    DWORD got = 0;
                    if (f != INVALID_HANDLE_VALUE) {
                        ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr);
                        CloseHandle(f);
                    }
                    auto slot = [&](const char* key, unsigned long long& out) {
                        size_t klen = std::strlen(key);
                        const char* q = buf;
                        while (q && *q) {
                            if (std::strncmp(q, key, klen) == 0 && q[klen] == '=') {
                                out = _strtoui64(q + klen + 1, nullptr, 0);
                                return true;
                            }
                            q = std::strchr(q, '\n');
                            if (q) ++q;
                        }
                        return false;
                    };
                    unsigned long long cpid = 0, stub = 0;
                    slot("pid", cpid);
                    slot("stub", stub);
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (stub && (!cpid || cpid == GetCurrentProcessId()) &&
                        VirtualQuery(reinterpret_cast<void*>((uintptr_t)stub), &mbi,
                                     sizeof(mbi)) &&
                        mbi.Type == MEM_IMAGE) {
                        install_fn = reinterpret_cast<void (*)(lua_State*)>((uintptr_t)stub);
                        log::write("sched: postresume -> cave stub %p (module target)",
                                   (void*)(uintptr_t)stub);
                    } else {
                        log::write("sched: cave stub unavailable (stub=%llx pid=%llu)",
                                   stub, cpid);
                    }
                }
            }

            // Dance mode (injector --dance): the injector replaces this image's
            // pages with the host's own bytes through every gate scan, so the
            // slot must point at the parked-aware stub in a signed module rather
            // than into the mapped image. cave.txt names the stub, the mailbox
            // page and this pid. The stub calls postresume_hook (box+0x10) when
            // unparked and tail-jumps g_prev_postresume (box+0x18) while parked.
            {
                wchar_t dir[MAX_PATH]{};
                DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
                std::wstring p = n ? std::wstring(dir, n) : std::wstring(L".");
                p += L"\\rbxexec\\cave.txt";
                HANDLE f = CreateFileW(p.c_str(), GENERIC_READ,
                                       FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                       OPEN_EXISTING, 0, nullptr);
                char buf[1024]{};
                DWORD got = 0;
                if (f != INVALID_HANDLE_VALUE) {
                    ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr);
                    CloseHandle(f);
                }
                auto field = [&](const char* key, unsigned long long& out) {
                    size_t klen = std::strlen(key);
                    const char* q = buf;
                    while (q && *q) {
                        if (std::strncmp(q, key, klen) == 0 && q[klen] == '=') {
                            out = _strtoui64(q + klen + 1, nullptr, 0);
                            return true;
                        }
                        q = std::strchr(q, '\n');
                        if (q) ++q;
                    }
                    return false;
                };
                unsigned long long cpid = 0, dance = 0, box = 0, poststub = 0;
                field("pid", cpid);
                field("dance", dance);
                field("parkbox", box);
                field("poststub", poststub);
                MEMORY_BASIC_INFORMATION mbi{};
                if (dance && box && poststub && (!cpid || cpid == GetCurrentProcessId()) &&
                    VirtualQuery(reinterpret_cast<void*>((uintptr_t)poststub), &mbi,
                                 sizeof(mbi)) &&
                    mbi.Type == MEM_IMAGE && scan::readable((uintptr_t)box, 0x40)) {
                    const uintptr_t active = reinterpret_cast<uintptr_t>(&postresume_hook);
                    const uintptr_t parked = reinterpret_cast<uintptr_t>(g_prev_postresume);
                    bool box_ok = mem::write((uintptr_t)box + 0x10, &active, sizeof(active));
                    // No previous callback (the usual 0.751 case): keep the
                    // injector's parked target (a bare `ret` inside the timer
                    // stub). Writing 0 would make the parked tail-jump null.
                    if (parked && box_ok)
                        box_ok = mem::write((uintptr_t)box + 0x18, &parked, sizeof(parked));
                    uintptr_t back = 0;
                    const bool rb = box_ok && mem::read((uintptr_t)box + 0x10, &back, sizeof(back)) &&
                                    back == active;
                    if (!box_ok || !rb) {
                        // Keep the default install_fn (&postresume_hook): never write a
                        // null or leave the stub live with a null box+0x10.
                        log::write("sched: dance mailbox write FAILED (box=%p want=%p readback=%p "
                                   "err=%lu) - falling back to direct hook",
                                   (void*)(uintptr_t)box, (void*)active, (void*)back,
                                   GetLastError());
                    } else {
                        install_fn = reinterpret_cast<void (*)(lua_State*)>((uintptr_t)poststub);
                        log::write("sched: dance postresume -> stub %p box %p active=%p parked=%p",
                                   (void*)(uintptr_t)poststub, (void*)(uintptr_t)box,
                                   (void*)active, (void*)parked);
                    }
                } else if (dance) {
                    log::write("sched: dance state incomplete (box=%llx poststub=%llx pid=%llu)",
                               box, poststub, cpid);
                }
            }

            *slot = install_fn;
            g_slot = slot;
            g_callbacks = true;
            log::write("sched: postresume chained at %p (offset 0x%zx), prev=%p",
                       (void*)slot, off, (void*)g_prev_postresume);

            // Preresume sits 8 bytes before postresume in both layouts (client
            // global+0x678 vs +0x680; exported struct preresume, postresume).
            // Client path only - the harness VM has no capability gate. The
            // same install_fn goes in (the dance stub on the live client, so
            // the stored pointer still lands in a signed module) and the hook
            // sorts pre from post by lua_resume's call-site return address.
            // RBXEXEC_NOPRERESUME=1 skips the install (isolates whether an
            // engine-side watch reacts to the 0x678 write).
            wchar_t preg[8]{};
            const bool preresume_enabled =
                GetEnvironmentVariableW(L"RBXEXEC_NOPRERESUME", preg, 8) == 0;
            if (!preresume_enabled) {
                log::write("sched: preresume skipped (RBXEXEC_NOPRERESUME)");
            } else if (!luau::lua_callbacks && off >= 8 && luau::lua_resume) {
                auto pslot = reinterpret_cast<void (**)(lua_State*)>(
                    reinterpret_cast<char*>(g_cb) + off - 8);
                void (*pcur)(lua_State*) = nullptr;
                bool usable = scan::readable(reinterpret_cast<uintptr_t>(pslot), sizeof(void*));
                if (usable) {
                    pcur = *pslot;
                    usable = pcur == nullptr || looks_like_code(reinterpret_cast<void*>(pcur));
                }
                if (usable) {
                    uint8_t code[0x120]{};
                    const uintptr_t rbase = reinterpret_cast<uintptr_t>(luau::lua_resume);
                    if (mem::read(rbase, code, sizeof(code))) {
                        const size_t pre_off = resume_call_site(code, sizeof(code), 0x678);
                        const size_t post_off = resume_call_site(code, sizeof(code), 0x680);
                        if (pre_off && post_off) {
                            g_prev_preresume = pcur;
                            g_preresume_ret = rbase + pre_off;
                            g_postresume_ret = rbase + post_off;
                            g_preresume_slot = pslot;
                            *pslot = install_fn;
                            log::write("sched: preresume chained at %p prev=%p ret=%p/%p",
                                       (void*)pslot, (void*)pcur, (void*)g_preresume_ret,
                                       (void*)g_postresume_ret);
                        } else {
                            log::write("sched: preresume sites not found (pre=0x%zx post=0x%zx)",
                                       pre_off, post_off);
                        }
                    }
                } else {
                    log::write("sched: preresume slot rejected (%p prev=%p)", (void*)pslot,
                               (void*)pcur);
                }
            }
        } else {
            log::write("sched: postresume slot rejected (offset 0x%zx, prev=%p)", off,
                       (void*)*slot);
        }
    }

    if (!g_callbacks && prior.live && prior.slot) {
        // The new state had no installable slot: put the previous hook back so
        // the executor keeps its clock on the old VM.
        *prior.slot = prior.installed;
        g_slot = prior.slot;
        g_prev_postresume = prior.prev_postresume;
        g_cb = prior.cb;
        if (prior.preresume_slot) {
            *prior.preresume_slot = prior.installed;
            g_preresume_slot = prior.preresume_slot;
            g_prev_preresume = prior.prev_preresume;
            g_preresume_ret = prior.preresume_ret;
            g_postresume_ret = prior.postresume_ret;
        }
        g_interrupt_slot = prior.interrupt_slot;
        g_prev_interrupt = prior.prev_interrupt;
        g_callbacks = true;
        {
            std::lock_guard lk(g_mu);
            g_main = prior.main;
            g_tick = std::move(prior.tick);
        }
        log::write("sched: new slot rejected - previous binding kept (slot %p fn %p)",
                   (void*)prior.slot, (void*)prior.installed);
    } else if (!g_callbacks) {
        log::write("sched: no postresume slot — own-thread mode (VM race risk)");
    }

    // Client-mode survival rule, measured: thread creation inside this process is
    // blocked. std::thread throws std::system_error, and that exception escaping a
    // boot vehicle terminated the client with exit 0xE06D7363 (exit code captured
    // live at 14:04:37). The postresume hook IS the clock in callbacks mode, so the
    // watchdog would only duplicate it - skip it there, and never let the throw
    // leave this function in either mode.
    if (!g_callbacks) {
        try {
            g_watchdog = std::thread(watchdog);
        } catch (const std::exception& e) {
            log::write("sched: watchdog unavailable (%s) - postresume/vehicle ticks only",
                       e.what());
        } catch (...) {
            log::write("sched: watchdog unavailable (unknown exception) - vehicle ticks only");
        }
    } else {
        log::write("sched: watch 0 threads (postresume callback is the clock)");
    }
}

void notify() {
    {
        std::lock_guard lk(g_mu);
        g_wake = true;
    }
    g_cv.notify_all();
}

void stop() {
    {
        std::lock_guard lk(g_mu);
        g_stop = true;
    }
    g_cv.notify_all();
    if (g_watchdog.joinable()) g_watchdog.join();

    if (g_callbacks && g_slot) {
        *g_slot = g_prev_postresume;
        log::write("sched: postresume restored");
    }
    if (g_preresume_slot) {
        *g_preresume_slot = g_prev_preresume;
        g_preresume_slot = nullptr;
        log::write("sched: preresume restored");
    }
    g_prev_preresume = nullptr;
    g_preresume_ret = 0;
    g_postresume_ret = 0;
    if (g_interrupt_armed.load(std::memory_order_acquire)) interrupt_disarm();
    g_interrupt_slot = nullptr;
    g_prev_interrupt = nullptr;
    g_parked_flag = nullptr;
    g_inflight_ctr = nullptr;
    g_watch_thread.store(nullptr, std::memory_order_relaxed);
    g_interrupt_fired.store(false, std::memory_order_relaxed);
    g_callbacks = false;
    g_slot = nullptr;
    g_prev_postresume = nullptr;
    g_cb = nullptr;

    std::lock_guard lk(g_mu);
    g_main = nullptr;
    g_tick = nullptr;
}

bool interrupt_arm(lua_State* thread) {
    g_interrupt_fired.store(false, std::memory_order_relaxed);
    if (!thread || !g_interrupt_slot) return false;
    // Only dance mode has a mailbox page to arm against. Outside it (the stock
    // 0.750 harness VM, a plain inject without --dance) the raw 0.751
    // lua_State offsets are not valid, so never touch the slot.
    volatile LONG* parked = rbx::core::cave::dance_parked();
    if (!parked) return false;
    g_parked_flag = parked;
    g_inflight_ctr = rbx::core::cave::dance_inflight();
    g_watch_thread.store(thread, std::memory_order_relaxed);
    // Never capture our own handler as "previous": if a prior arm was left
    // active, keep the engine's original chain target untouched.
    void (*cur)(lua_State*, int) = *g_interrupt_slot;
    if (cur != &park_interrupt) g_prev_interrupt = cur;
    *g_interrupt_slot = &park_interrupt;
    g_interrupt_armed.store(true, std::memory_order_release);
    return true;
}

void interrupt_disarm() {
    if (!g_interrupt_armed.exchange(false, std::memory_order_acq_rel)) return;
    if (g_interrupt_slot) *g_interrupt_slot = g_prev_interrupt;
    g_watch_thread.store(nullptr, std::memory_order_relaxed);
}

bool interrupt_take() {
    return g_interrupt_fired.exchange(false, std::memory_order_relaxed);
}

bool callbacks_mode() { return g_callbacks.load(); }

bool on_engine_thread() {
    const unsigned long t = g_game_tid.load(std::memory_order_relaxed);
    return t != 0 && t == GetCurrentThreadId();
}

}  // namespace rbx::core::sched
