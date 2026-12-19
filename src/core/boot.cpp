// file: src/core/boot.cpp — resumable boot sequence
#include "core/boot.hpp"

#include "common/config.hpp"
#include "common/log.hpp"
#include "common/mem.hpp"
#include "common/scan.hpp"
#include "core/cave.hpp"
#include "core/console.hpp"
#include "core/executor.hpp"
#include "core/scheduler.hpp"
#include "core/state_finder.hpp"
#include "hook/detour.hpp"
#include "luau/api.hpp"
#include "luau/probe.hpp"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <future>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

// Defined in dllmain.cpp. A manually mapped image is not in the loader's module
// list, so Windows never runs its TLS initializer for a new thread; the first
// locale/errno access inside the CRT then walks a null slot. Every thread this
// image creates calls this before it touches anything else.
void rbx_tls_attach();

// Defined in dllmain.cpp at global scope. Declared here at global scope too:
// inside rbx::core::boot it would name a different symbol (LNK2019).
extern std::atomic<unsigned long long> g_postresume_calls;

namespace rbx::core::boot {

namespace {

enum class Stage {
    Idle,
    Config,
    Console,
    Modules,
    Target,
    Hook,
    Bind,
    Probe,
    Select,
    Cache,
    Sweep,
    Install,
    Done,
    Failed,
};

std::mutex g_mu;
std::atomic<bool> g_kicked{false};
std::atomic<bool> g_done{false};
// Read by console/pipe handlers on other vehicles while boot or a candidate
// probe holds g_mu. Atomic so stage_name()/progress() never block on the lock.
std::atomic<Stage> g_stage{Stage::Idle};

// A manually mapped image never runs namespace-scope dynamic initializers, so
// everything with a real constructor lives behind a first-use guard. boot() is
// the first code that touches these, and it touches them within milliseconds of
// the image being mapped.
struct Hold {
    cfg::Config cfg;
    scan::Module module;
    std::string bind_err;
};

// A manually mapped image never runs namespace-scope dynamic initializers AND
// never initializes the CRT's thread-safe-static guard, so `static Hold h;`
// inside a function faults on first use (the guard needs _Init_thread_mutex).
// Explicit storage + a constant-initialized flag keeps construction CRT-free.
alignas(Hold) unsigned char g_hold_storage[sizeof(Hold)];
std::atomic<int> g_hold_state{0};  // 0 empty, 1 building, 2 ready

Hold& hold() {
    int s = g_hold_state.load(std::memory_order_acquire);
    if (s != 2) {
        int expected = 0;
        if (g_hold_state.compare_exchange_strong(expected, 1)) {
            new (g_hold_storage) Hold();
            g_hold_state.store(2, std::memory_order_release);
        } else {
            while (g_hold_state.load(std::memory_order_acquire) != 2) YieldProcessor();
        }
    }
    return *reinterpret_cast<Hold*>(g_hold_storage);
}
int g_stage_gate = 99;
std::atomic<int> g_percent{-1};
bool g_sweeping = false;
bool g_roots_started = false;
uint64_t g_started = 0;
uint64_t g_last_log = 0;

// Multi-state binding. A joined client keeps the pre-join home DataModel VM
// alive next to the game's own VM, and vm.txt names every graph the loader
// proved. The only honest discriminator is the state itself: `game.PlaceId` is
// 0 on the home shell and the real place id on the game. Candidates that never
// produce a tick time out. The probe is polled from vehicle ticks (bind_step),
// so no client thread ever waits on the game thread while holding the boot lock.
struct BindCtx;
BindCtx* g_bind = nullptr;
int g_cand_chosen = -1;
bool g_select_failed = false;

// ---- VM follow (place switch / rejoin) -------------------------------------
//
// The engine builds a new Luau VM for every DataModel. After a place switch or
// a rejoin the bound VM stops being resumed, and since its postresume callback
// is the executor's only clock, every later script would sit in the queue until
// the operator injects again. The pass below watches that clock and moves the
// binding to the state the engine is resuming now, in process, on the pump
// vehicle.
//
// Silence alone is not proof: a loading place is silent too, and the dance
// mailbox stops the clock for ~12 s every ~48 s. So a pass only takes a
// candidate that answers game.PlaceId > 0, and it puts the previous binding
// back when nothing better answers. A shell binding (place 0) is the exception:
// a game joined after the attach has to be picked up without a re-attach, so
// that pass re-arms on a backoff.
constexpr uint64_t kAutoQuietMs = 8000;
constexpr uint64_t kAutoGapMs = 2000;       // a vehicle gap this long is a park
constexpr uint64_t kAutoFirstRetryMs = 8000;
constexpr uint64_t kAutoMaxRetryMs = 60000;
constexpr uint64_t kAutoScanWallMs = 4000;
constexpr int kAutoScanBudgetMs = 2;
constexpr size_t kAutoMaxCands = 8;
// A controller-serviced refresh is a ~13 s bulk sweep of this client; 45 s is
// long enough for a dance park to sit between the request and the answer.
constexpr uint64_t kAutoRefreshTimeoutMs = 45000;

enum class AutoPhase { Idle, Scan, Probe };

AutoPhase g_auto_phase = AutoPhase::Idle;
BindCtx* g_auto_bind = nullptr;
finder::Hit g_auto_cands[kAutoMaxCands];
size_t g_auto_count = 0;
uint64_t g_auto_last_calls = 0;
uint64_t g_auto_last_change = 0;
uint64_t g_auto_last_tick = 0;
uint64_t g_auto_next = 0;
uint64_t g_auto_pass0 = 0;
uint64_t g_auto_retry_ms = kAutoFirstRetryMs;
luau::lua_State* g_auto_prev_main = nullptr;
uint64_t g_auto_prev_g = 0;
bool g_auto_prev_dead = false;
// Host image base of the pass in flight, so a probe that found nothing can ask
// the controller for a fresh sweep without re-resolving the module.
uint64_t g_auto_image = 0;
// Controller refresh request state (see auto_refresh_* below).
bool g_auto_refresh_pending = false;
uint64_t g_auto_refresh_nonce = 0;
uint64_t g_auto_refresh_at = 0;
// PlaceId the current binding answered (-1 when unknown). A 0 binding is the
// home shell, and the one state that keeps the pass armed on an active clock.
long long g_bound_place = -1;

// Candidates already probed that never answered a PlaceId. A stale graph left
// in the controller's vm.txt stays listed until the next sweep, and probing it
// costs the live binding for the 2.5 s wait. Remember the instance (global,
// mainthread, registry table) so it is probed once instead of every backoff
// tick; a new VM reusing the address triple fails the prune and is probed again.
constexpr size_t kAutoRejectedMax = 16;
struct AutoRejected {
    uint64_t global;
    uint64_t thread;
    uint64_t registry;
    uint64_t at;
};
AutoRejected g_auto_rejected[kAutoRejectedMax];
size_t g_auto_rejected_n = 0;
// Controller refresh pacing: one sweep is ~12 s and 2.57 GB serviced on the
// injector's gates, so requests back off 8/16/32/60 s instead of being
// re-issued on every failed pass.
uint64_t g_auto_refresh_next = 0;
uint64_t g_auto_refresh_backoff = kAutoFirstRetryMs;

// Measured on this client: a thread created by this image never executes a
// single instruction. The probe written as the first statement of both workers
// stayed -1 for the life of the process, while the handles and tids came back
// valid. So the sweep runs inline on whichever client-owned vehicle is pumping,
// bounded by the caller's millisecond budget. Every read is page-validated, so a
// heap block that dies mid-sweep costs a skipped page, not a fault.

// __try cannot live in a function that owns unwound objects, and step_locked has
// module/std::string locals in other branches. A leaf loader keeps the guard
// where it is cheap and legal.
__declspec(noinline) uint64_t guarded_load64(uintptr_t at) {
    __try {
        return *reinterpret_cast<uint64_t*>(at);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

const char* name_of(Stage s) {
    switch (s) {
        case Stage::Idle: return "idle";
        case Stage::Config: return "config";
        case Stage::Console: return "console";
        case Stage::Modules: return "modules";
        case Stage::Target: return "target";
        case Stage::Hook: return "hook";
        case Stage::Bind: return "bind";
        case Stage::Probe: return "probe";
        case Stage::Select: return "select";
        case Stage::Cache: return "cache";
        case Stage::Sweep: return "sweep";
        case Stage::Install: return "install";
        case Stage::Done: return "done";
        case Stage::Failed: return "failed";
    }
    return "?";
}

void advance(Stage next) {
    g_stage = next;
    g_percent = -1;
    log::write("boot: stage -> %s (%llu ms)", name_of(next),
               (unsigned long long)(GetTickCount64() - g_started));
}

void fail(const char* why) {
    log::write("boot: failed at %s: %s", name_of(g_stage), why);
    g_stage = Stage::Failed;
    g_done = true;
}

uint32_t module_stamp(const scan::Module& m) {
    auto base = reinterpret_cast<uint8_t*>(m.base);
    if (!base) return 0;
    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return 0;
    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return 0;
    return nt->FileHeader.TimeDateStamp;
}

// ---- multi-state binding ----------------------------------------------------
//
// A joined client keeps more than one Luau VM alive: the home DataModel
// (Mobile.rbxl, PlaceId 0) from before the join and the game DataModel that
// replaced it. `rbxinject --find-vm` lists every graph it proved; the only
// honest way to tell which one is the game is to ask each of them from inside.
// A live state answers `game.PlaceId` on its next resume; a dead one never
// ticks and times out. The home shell answers 0 and is kept only as a fallback.
const char* kBindProbe =
    "local p = -1\n"
    "pcall(function() if game ~= nil then p = game.PlaceId or 0 end end)\n"
    "print('rbxbind place=' .. tostring(p))\n";

long long parse_probe_place(const std::string& out) {
    static const char kKey[] = "rbxbind place=";
    const size_t at = out.find(kKey);
    if (at == std::string::npos) return -1;
    return _strtoi64(out.c_str() + at + sizeof(kKey) - 1, nullptr, 10);
}

constexpr long long kBindProbeWaitMs = 2500;   // charged only while the client is unparked
constexpr uint64_t kBindGapMs = 500;           // a tick gap this long is a park window
constexpr uint64_t kBindWallLimitMs = 45000;  // hard ceiling per selection pass

// In dance mode the injector's mailbox carries the parked flag at box+0; while
// it is set, the signed-module stubs bypass this image entirely.
bool park_paused() {
    const uintptr_t box = cave::dance_box();
    if (!box) return false;
    return *reinterpret_cast<volatile LONG*>(box) != 0;
}

struct BindCtx {
    std::vector<finder::Hit> cands;
    std::vector<finder::Hit> dead;   // probed, never answered a PlaceId
    size_t idx = 0;
    int live = -1;          // first candidate that answered as the home shell (place 0)
    int chosen = -1;
    long long place = -1;
    int tried = 0;
    bool waiting = false;   // a probe job is in flight on cands[idx]
    std::shared_ptr<std::promise<Result>> prom;
    std::shared_future<Result> fut;
    uint64_t last_ms = 0;
    uint64_t wall0 = 0;
    long long waited_ms = 0;
};

bool auto_rejected_hit(const finder::Hit& h);
void auto_reject_hit(const finder::Hit& h);
void auto_rejected_prune();

void install_hit(const finder::Hit& h) {
    auto& ex = Executor::get();
    if (ex.installed()) ex.uninstall(ex.main_state());
    luau::set_types_from_table_tag(h.registry_tag);
    ex.set_callbacks_offset((int64_t)finder::geo.off_postresume);
    ex.install(static_cast<luau::lua_State*>(h.thread), h.global);
}

// No more candidates left: keep the first live shell if there was one, else
// leave nothing installed.
int bind_exhausted(BindCtx& b) {
    auto& ex = Executor::get();
    if (b.live >= 0) {
        b.chosen = b.live;
        b.place = 0;
        // The shell that answered is usually still the installed state: every
        // candidate after it was either skipped by the liveness gate or probed
        // and failed, and a failed probe leaves nothing installed. Re-installing
        // it would only churn a state that already proved it ticks.
        if (ex.installed() &&
            ex.main_state() == static_cast<luau::lua_State*>(b.cands[b.chosen].thread)) {
            log::write("bind: no game state - keeping installed home shell mainthread=%p",
                       b.cands[b.chosen].thread);
            g_bound_place = 0;
            return 1;
        }
        install_hit(b.cands[b.chosen]);
        if (ex.installed()) {
            g_bound_place = 0;
            return 1;
        }
    }
    if (ex.installed()) ex.uninstall(ex.main_state());
    return -1;
}

// One non-blocking step of the selection. 0 = still working, 1 = a candidate is
// chosen and installed (b.chosen / b.place), -1 = none answered.
//
// The probe is submitted as an ordinary executor job and polled from vehicle
// ticks. Nothing here blocks: this runs under the boot lock on whatever client
// thread a vehicle rides, and waiting on the game thread from here would stall
// every other vehicle and the pipe.
int bind_step(BindCtx& b) {
    auto& ex = Executor::get();
    const uint64_t now = GetTickCount64();
    if (b.wall0 == 0) {
        b.wall0 = now;
        b.last_ms = now;
    }

    if (!b.waiting) {
        if (b.idx >= b.cands.size()) return bind_exhausted(b);
        const finder::Hit& h = b.cands[b.idx];

        // No read-only liveness gate before the chain. The earlier gate sampled
        // L->top / L->ci for movement, which is the wrong clock for this
        // engine: Roblox scripts run on coroutine threads, so an idle main
        // thread keeps top/ci fixed for minutes while the VM ticks thousands of
        // resumes - the gate rejected every real state and the 01:39 attach
        // ended with zero candidates tried.
        //
        // The candidate list is already safe to chain: prelocated_hits() runs
        // prove_pair(), which rejects the Hyperion trap graphs (the ones that
        // pass the pointer cycle but sit in a 64 KB..1 MB synthetic allocation
        // instead of the client's Luau arena) with the same in_large_arena()
        // read-only check used by validate(). Liveness is the probe itself: the
        // state is chained, asked for PlaceId, and a state the engine never
        // resumes simply times out and gets skipped.
        log::write("bind: trying candidate %zu/%zu global=%p mainthread=%p", b.idx + 1,
                   b.cands.size(), h.global, h.thread);
        install_hit(h);
        if (!ex.installed()) {
            log::write("bind: candidate %zu refused install", b.idx + 1);
            auto_reject_hit(h);
            b.dead.push_back(h);
            ++b.tried;
            ++b.idx;
            return b.idx >= b.cands.size() ? bind_exhausted(b) : 0;
        }
        auto prom = std::make_shared<std::promise<Result>>();
        b.fut = prom->get_future().share();
        b.prom = prom;
        ex.submit(
            kBindProbe, "=rbxexec_bind",
            [prom](Result r) {
                try {
                    prom->set_value(std::move(r));
                } catch (...) {
                }
            },
            /*drop_on_swap=*/true);
        b.waiting = true;
        b.waited_ms = 0;
        b.last_ms = now;
        return 0;
    }

    // Waiting on the probe job. Vehicle ticks stop during an injector gate
    // park, so the first tick after a park shows a multi-second gap: never
    // charge that gap (or a slice taken while the mailbox says parked) against
    // the probe.
    const uint64_t gap = now >= b.last_ms ? now - b.last_ms : 0;
    b.last_ms = now;
    if (!park_paused() && gap < kBindGapMs) b.waited_ms += (long long)gap;

    bool answered = false;
    Result r;
    if (b.fut.valid()) {
        try {
            if (b.fut.wait_for(std::chrono::milliseconds(0)) == std::future_status::ready) {
                r = b.fut.get();
                answered = true;
            }
        } catch (...) {
            answered = true;
            r.ok = false;
            r.error = "probe future threw";
        }
    }
    if (!answered && b.waited_ms < kBindProbeWaitMs && now - b.wall0 < kBindWallLimitMs)
        return 0;

    const finder::Hit& h = b.cands[b.idx];
    long long place = answered && r.ok ? parse_probe_place(r.output) : -1;
    log::write("bind: state global=%p mainthread=%p -> %s place=%lld (ok=%d timed_out=%d "
               "waited=%lld ms)%s%s",
               h.global, h.thread, answered ? "answered" : "timeout", place, r.ok ? 1 : 0,
               r.timed_out ? 1 : 0, b.waited_ms, r.error.empty() ? "" : " err=", r.error.c_str());
    b.waiting = false;
    b.prom.reset();
    b.fut = std::shared_future<Result>();
    ++b.tried;
    if (place > 0) {
        b.chosen = (int)b.idx;
        b.place = place;
        return 1;  // the probe ran on this candidate, so it is the installed one
    }
    if (place == 0) {
        if (b.live < 0) b.live = (int)b.idx;
    } else {
        auto_reject_hit(h);
        b.dead.push_back(h);
    }
    ++b.idx;
    return b.idx >= b.cands.size() ? bind_exhausted(b) : 0;
}

// ---- rejected-graph memory --------------------------------------------------
bool auto_rejected_hit(const finder::Hit& h) {
    const uint64_t g = reinterpret_cast<uint64_t>(h.global);
    const uint64_t t = reinterpret_cast<uint64_t>(h.thread);
    const uint64_t r = reinterpret_cast<uint64_t>(h.registry);
    for (size_t i = 0; i < g_auto_rejected_n; ++i) {
        const AutoRejected& e = g_auto_rejected[i];
        if (e.global == g && e.thread == t && e.registry == r) return true;
    }
    return false;
}

void auto_reject_hit(const finder::Hit& h) {
    if (!h.global) return;
    const uint64_t now = GetTickCount64();
    const uint64_t g = reinterpret_cast<uint64_t>(h.global);
    const uint64_t t = reinterpret_cast<uint64_t>(h.thread);
    const uint64_t r = reinterpret_cast<uint64_t>(h.registry);
    for (size_t i = 0; i < g_auto_rejected_n; ++i) {
        AutoRejected& e = g_auto_rejected[i];
        if (e.global == g && e.thread == t && e.registry == r) {
            e.at = now;
            return;
        }
    }
    if (g_auto_rejected_n < kAutoRejectedMax) {
        g_auto_rejected[g_auto_rejected_n++] = {g, t, r, now};
        return;
    }
    size_t oldest = 0;
    for (size_t i = 1; i < g_auto_rejected_n; ++i)
        if (g_auto_rejected[i].at < g_auto_rejected[oldest].at) oldest = i;
    g_auto_rejected[oldest] = {g, t, r, now};
}

// Forget rejections whose graph no longer validates or whose mainthread moved:
// the address block is gone, and anything that reuses it is a fresh state.
void auto_rejected_prune() {
    size_t w = 0;
    for (size_t i = 0; i < g_auto_rejected_n; ++i) {
        const AutoRejected e = g_auto_rejected[i];
        finder::Hit v;
        if (finder::validate(reinterpret_cast<void*>(static_cast<uintptr_t>(e.global)), v) &&
            reinterpret_cast<uint64_t>(v.thread) == e.thread &&
            reinterpret_cast<uint64_t>(v.registry) == e.registry) {
            g_auto_rejected[w++] = e;
        }
    }
    if (w != g_auto_rejected_n)
        log::write("auto: pruned %zu dead rejection(s)", g_auto_rejected_n - w);
    g_auto_rejected_n = w;
}

void auto_rejected_clear() {
    if (g_auto_rejected_n) log::write("auto: cleared %zu rejected graph(s)", g_auto_rejected_n);
    g_auto_rejected_n = 0;
}

// One bounded unit of boot. Returns true when the caller should stop calling.
bool step_locked(int budget_ms) {

    // A host can hand its state over while boot is still walking: adoption
    // installs the executor directly, so every remaining stage is a no-op. This
    // also runs after a latched failure - the host was about to resolve exactly
    // what the sweep could not find, so the failure is no longer the truth.
    // Select is excluded: candidate probes install the executor on each state
    // they try, and that is not a finished boot until a state is picked.
    if (g_stage != Stage::Done && g_stage != Stage::Select && Executor::get().installed()) {
        log::write("boot: executor installed - boot complete at %s", name_of(g_stage));
        g_stage = Stage::Done;
        g_done = true;
        return true;
    }

    switch (g_stage) {
        case Stage::Idle:
            return true;

        case Stage::Config: {
            log::write("boot: config begin");
            // Struct-layout defaults live in default member initializers, whose
            // static initialization a mapped image never runs. Install them
            // explicitly before anything reads an offset.
            finder::init_geometry();
            log::write("boot: hold acquire");
            Hold& h = hold();
            log::write("boot: hold ok (map=%zu)", h.cfg.functions.size());
            auto loaded = cfg::load(cfg::default_ini());
            log::write("boot: load returned, assigning");
            h.cfg = std::move(loaded);
            log::write("boot: assigned");
            log::write("boot: config (module=%ls console=%d pipe=%d)", h.cfg.module.c_str(),
                       h.cfg.console ? 1 : 0, h.cfg.pipe ? 1 : 0);
            Executor::get().configure(h.cfg);
            log::write("boot: executor configured");
            advance(Stage::Console);
            return false;
        }

        case Stage::Console: {
            bool host_pump = true;  // a vehicle already exists; console starts none
            console::start(hold().cfg, host_pump);
            advance(Stage::Modules);
            return false;
        }

        case Stage::Modules: {
            // One snapshot for the whole boot. Everything downstream reads the
            // cache instead of round-tripping the loader.
            scan::refresh_modules();
            log::write("boot: %zu modules visible", scan::modules().size());
            advance(Stage::Target);
            return false;
        }

        case Stage::Target: {
            auto module = scan::find(hold().cfg.module);
            if (!module && !hold().cfg.module.empty() && hold().cfg.module != L"*") {
                for (const wchar_t* candidate : {L"RobloxStudioBeta.exe", L"RobloxPlayerBeta.exe"}) {
                    module = scan::find(candidate);
                    if (module) break;
                }
            }
            if (!module) module = scan::host();
            if (!module) fail("no module to bind against");
            else {
                hold().module = *module;
                log::write("boot: target %ls base=%p size=%zx", hold().module.leaf.c_str(),
                           hold().module.base, hold().module.size);

                // Hyperion keeps most of .text encrypted on disk and decodes a
                // page only when it runs, so an external dump (or the file on
                // disk) is not the code that executes. This image can read its
                // own pages, so the plaintext copy is taken from inside.
                //
                // Trigger is either RBXEXEC_DUMPIMAGE (only useful when the
                // operator launched the client with it set) or a marker file the
                // loader can drop without touching the target's environment.
                const std::wstring flag = cfg::data_dir() + L"\\dumpimage.flag";
                wchar_t dump[8]{};
                const bool want_dump =
                    GetEnvironmentVariableW(L"RBXEXEC_DUMPIMAGE", dump, 8) > 0 ||
                    GetFileAttributesW(flag.c_str()) != INVALID_FILE_ATTRIBUTES;
                if (want_dump) {
                    DeleteFileW(flag.c_str());
                    mem::DumpStats st;
                    std::wstring path = cfg::data_dir() + L"\\insider.bin";
                    uint64_t t0 = GetTickCount64();
                    bool ok = mem::dump_image((uintptr_t)hold().module.base, path, st);
                    log::write("boot: image dump %s size=0x%zx written=0x%zx zeropages=%zu "
                               "unlocked=%zu err=%zu in %llu ms -> %ls",
                               ok ? "ok" : "partial", st.image_size, st.written, st.zero_pages,
                               st.unlocked, st.error,
                               (unsigned long long)(GetTickCount64() - t0), path.c_str());
                }
                advance(Stage::Bind);
            }
            return false;
        }

        case Stage::Hook: {
            // The detour is a dead end on this build and it is also lethal: ACG
            // refuses every new executable page in-process (VirtualAlloc/VirtualProtect
            // exec -> 1655 "memory alloc failed"), and the one attempt that got past
            // the allocator patched the client's own .text - the process was gone two
            // seconds later. So the trampoline path is opt-in through a marker file
            // and the boot defaults to data-only discovery (image scan -> heap sweep).
            const std::wstring hook_flag = cfg::data_dir() + L"\\hook.flag";
            if (GetFileAttributesW(hook_flag.c_str()) == INVALID_FILE_ATTRIBUTES) {
                log::write("boot: probe detour skipped (hook.flag absent) - data-only path");
                advance(Stage::Probe);
                return false;
            }
            if (!hook::init()) {
                log::write("boot: hook init failed (probe unavailable)");
            } else if (luau::probe::arm(reinterpret_cast<uintptr_t>(hold().module.base))) {
                log::write("boot: probe armed on luaD_rawrunprotected");
            } else {
                log::write("boot: probe could not attach (falling back to sweep)");
            }
            advance(Stage::Probe);
            return false;
        }

        case Stage::Probe: {
            // A bound C API means this is a host we serve directly: there is no
            // engine safepoint to catch and no client-shaped global_State in the
            // image to scan for. The host hands its state over through
            // rbxexec_capture_state instead.
            if (luau::public_api() && !luau::probe::captured()) {
                log::write("boot: C API bound - waiting for the host state handoff");
                advance(Stage::Cache);
                return false;
            }

            // A vm.txt written by `rbxinject --find-vm` lists every VM graph the
            // loader proved from outside. Re-prove them here and hand the list to
            // the Select stage, which asks each state for its game.PlaceId: a
            // joined client keeps the pre-join home VM alive next to the game's.
            {
                std::vector<finder::Hit> cands;
                if (finder::prelocated_hits((uintptr_t)hold().module.base, cands)) {
                    log::write("boot: vm.txt lists %zu candidate state(s)", cands.size());
                    for (size_t i = 0; i < cands.size(); ++i)
                        log::write("boot:   candidate %zu global=%p mainthread=%p registry=%p",
                                   i + 1, cands[i].global, cands[i].thread, cands[i].registry);
                    BindCtx* b = new BindCtx();
                    b->cands = std::move(cands);
                    g_bind = b;
                    advance(Stage::Select);
                    return false;
                }
            }

            luau::lua_State* L = static_cast<luau::lua_State*>(luau::probe::captured());
            if (L) {
                uint64_t g = 0;
                const uintptr_t gp = reinterpret_cast<uintptr_t>(L) + finder::geo.off_global;
                if (mem::read(gp, g) && g) {
                    finder::Hit h;
                    if (finder::validate(reinterpret_cast<void*>(g), h)) {
                        luau::probe::report();
                        log::write("boot: probe L=%p global=%p mainthread=%p (%llu calls, %d pfunc)",
                                   L, (void*)g, h.thread,
                                   (unsigned long long)luau::probe::calls(), luau::probe::distinct());
                        Executor::get().set_callbacks_offset((int64_t)finder::geo.off_postresume);
                        Executor::get().install(static_cast<luau::lua_State*>(h.thread),
                                                reinterpret_cast<void*>(g));
                        Executor::get().mark_ready("live protected VM call captured");
                        advance(Stage::Install);
                        return false;
                    }
                    // The landing state may belong to a thread that is already
                    // unwinding; report once so the geometry is in the log.
                    uint64_t now = GetTickCount64();
                    if (now - g_last_log > 5000) {
                        g_last_log = now;
                        log::write("boot: probe L=%p global=%p does not validate yet", L, (void*)g);
                    }
                }
            }

            // MinHook cannot place a trampoline on this client: ACG blocks new
            // executable memory process-wide (VirtualAlloc of an exec page returns
            // 1655), which is why every attach so far reported "memory alloc
            // failed". So when the probe is not armed, boot does not wait for a
            // hook that will never fire - it takes the bounded root scan instead.
            if (!luau::probe::armed()) {
                if (!g_roots_started) {
                    g_roots_started = true;
                    finder::seek_roots_begin(reinterpret_cast<uintptr_t>(hold().module.base));
                }
                finder::Hit rh;
                bool rdone = false;
                if (finder::seek_roots_step(budget_ms, rh, rdone)) {
                    log::write("boot: vm root global=%p mainthread=%p (%llu candidates, %d%%)",
                               rh.global, rh.thread, finder::seek_roots_candidates(),
                               finder::seek_roots_percent());
                    Executor::get().set_callbacks_offset((int64_t)finder::geo.off_postresume);
                    Executor::get().install(static_cast<luau::lua_State*>(rh.thread), rh.global);
                    Executor::get().mark_ready("image root scan found the VM");
                    finder::store_cache(reinterpret_cast<uintptr_t>(hold().module.base),
                                        (uint32_t)hold().module.size, module_stamp(hold().module),
                                        rh.global);
                    advance(Stage::Install);
                    return false;
                }
                if (rdone) {
                    log::write("boot: no VM root in the image's writable data");
                    advance(Stage::Cache);
                    return false;
                }
                uint64_t now = GetTickCount64();
                if (now - g_last_log > 2000) {
                    g_last_log = now;
                    log::write("boot: root scan %d%% (%llu candidate pointers)",
                               finder::seek_roots_percent(),
                               (unsigned long long)finder::seek_roots_candidates());
                }
                return false;
            }

            uint64_t now = GetTickCount64();
            // A place that never issues a protected VM call is not a place yet.
            // Twenty-five seconds is several frames of loading screen.
            if (now - g_started > 25000) {
                luau::probe::report();
                log::write("boot: probe timed out - falling back to the sweep path");
                advance(Stage::Cache);
            }
            return false;
        }

        case Stage::Bind: {
            // Two binders, selected by what the process publishes:
            //   * a host that exports the Luau C API (offline harness, embedded
            //     VM) gets the public symbols - and only that mode has a real
            //     luau_load/lua_resume pair, because luaD_rawrunprotected is
            //     not exported at all;
            //   * the shipping client exports nothing, so its execution path is
            //     address math against the module base (bind_core).
            Hold& h = hold();
            bool exports_api = scan::export_contains(h.module, "lua_newthread").has_value();
            for (const auto& m : scan::modules()) {
                if (exports_api) break;
                if (scan::export_contains(m, "lua_newthread")) exports_api = true;
            }

            wchar_t force[8]{};
            const bool want_export =
                exports_api || GetEnvironmentVariableW(L"RBXEXEC_BIND", force, 8) > 0;

            h.bind_err.clear();
            if (want_export) {
                bool bound = luau::bind(h.module, h.cfg, h.bind_err);
                log::write("boot: export bind=%d%s%s", bound ? 1 : 0, bound ? "" : " ",
                           h.bind_err.c_str());
            } else {
                bool core = luau::bind_core(h.module, h.cfg, h.bind_err);
                log::write("boot: core bind=%d%s%s", core ? 1 : 0, core ? "" : " ",
                           h.bind_err.c_str());
            }
            advance(Stage::Hook);
            return false;
        }

        case Stage::Select: {
            if (!g_bind) {
                advance(Stage::Cache);
                return false;
            }
            BindCtx& b = *g_bind;
            const int rc = bind_step(b);
            if (rc == 0) return false;
            if (rc == 1) {
                const finder::Hit& h = b.cands[b.chosen];
                g_cand_chosen = b.chosen;
                g_bound_place = b.place;
                log::write("boot: selected candidate %d/%zu global=%p mainthread=%p place=%lld "
                           "(%s) tried=%d waited=%lld ms",
                           b.chosen + 1, b.cands.size(), h.global, h.thread, b.place,
                           b.place > 0 ? "game" : "shell", b.tried, b.waited_ms);
                finder::store_cache((uintptr_t)hold().module.base,
                                    (uint32_t)hold().module.size, module_stamp(hold().module),
                                    h.thread);
                delete g_bind;
                g_bind = nullptr;
                advance(Stage::Install);
                return false;
            }
            log::write("boot: none of the %zu candidate(s) answered PlaceId after %d trial(s) - "
                       "falling back to the scan path",
                       b.cands.size(), b.tried);
            g_select_failed = true;
            delete g_bind;
            g_bind = nullptr;
            advance(Stage::Cache);
            return false;
        }

        case Stage::Cache: {
            uint32_t stamp = module_stamp(hold().module);
            void* cached = finder::cached_thread(reinterpret_cast<uintptr_t>(hold().module.base),
                                                 (uint32_t)hold().module.size, stamp);
            if (cached) {
                finder::Hit h;
                uint64_t g =
                    guarded_load64(reinterpret_cast<uintptr_t>(cached) + finder::geo.off_global);
                if (g && finder::validate(reinterpret_cast<void*>(g), h)) {
                    log::write("boot: state from cache (%.2f ms)",
                               (double)(GetTickCount64() - g_started));
                    if (g_stage_gate < 3) {
                        log::write("boot: halted by RBXEXEC_STAGE=%d (cache only)", g_stage_gate);
                        g_stage = Stage::Done;
                        g_done = true;
                        return true;
                    }
                    luau::set_types_from_table_tag(h.registry_tag);
                    Executor::get().set_callbacks_offset((int64_t)finder::geo.off_postresume);
                    Executor::get().install(static_cast<luau::lua_State*>(h.thread), h.global);
                    advance(Stage::Install);
                    return false;
                }
            }
            advance(Stage::Sweep);
            return false;
        }

        case Stage::Sweep: {
            // Short-circuit before the sweep is even armed: if the loader already
            // found the graph from outside the process, this is a validate() and
            // an install, and no client thread ever touches the 1.2 GB heap. This
            // runs before the opt-in gate below - a prelocated graph is exactly
            // the case where the sweep must not be needed.
            if (!g_sweeping && !g_select_failed) {
                finder::Hit ph;
                if (finder::prelocated_hit((uintptr_t)hold().module.base, ph)) {
                    log::write("boot: vm adopted from vm.txt global=%p mainthread=%p registry=%p",
                               ph.global, ph.thread, ph.registry);
                    luau::set_types_from_table_tag(ph.registry_tag);
                    Executor::get().set_callbacks_offset((int64_t)finder::geo.off_postresume);
                    Executor::get().install(static_cast<luau::lua_State*>(ph.thread), ph.global);
                    finder::store_cache((uintptr_t)hold().module.base,
                                        (uint32_t)hold().module.size, module_stamp(hold().module),
                                        ph.thread);
                    advance(Stage::Install);
                    return false;
                }
            }

            // The sweep is the fallback, not the default. It walks 1.4 GB of live
            // heap and has taken the client down mid-pass on this build, so it is
            // opt-in: RBXEXEC_SWEEP=1 in the client environment.
            wchar_t sweep[8]{};
            const std::wstring sweep_flag = cfg::data_dir() + L"\\sweep.flag";
            if (!g_sweeping && GetEnvironmentVariableW(L"RBXEXEC_SWEEP", sweep, 8) == 0 &&
                GetFileAttributesW(sweep_flag.c_str()) == INVALID_FILE_ATTRIBUTES) {
                // A host with the public C API has no engine safepoint to catch
                // and no client heap to sweep: its state arrives through
                // rbxexec_capture_state. Wait for the handoff instead of
                // declaring a failure the host was about to resolve.
                if (luau::public_api()) {
                    uint64_t now = GetTickCount64();
                    if (now - g_started < 15000) {
                        if (now - g_last_log > 2000) {
                            g_last_log = now;
                            log::write("boot: waiting for the host to hand over a lua_State");
                        }
                        return false;
                    }
                    log::write("boot: host never offered a state (15 s)");
                }
                log::write("boot: sweep disabled (RBXEXEC_SWEEP unset, sweep.flag absent) - "
                           "probe found no state");
                fail("no lua_State: probe silent and the sweep is disabled");
                return true;
            }

            if (!g_sweeping) {
                if (g_stage_gate < 3) {
                    log::write("boot: halted by RBXEXEC_STAGE=%d (before sweep)", g_stage_gate);
                    g_stage = Stage::Done;
                    g_done = true;
                    return true;
                }
                log::write("boot: sweeping committed private memory for the VM graph");
                g_last_log = 0;
                finder::seek_begin(reinterpret_cast<uintptr_t>(hold().module.base),
                                   hold().module.size);
                g_sweeping = true;
                // Fall through into the sweep body: the first call gets the same
                // budget as every later one, so the arm is not a free stall.
            }

            finder::Hit h;
            bool finished = false;
            if (finder::seek_step(budget_ms, h, finished)) {
                g_sweeping = false;
                log::write("boot: vm located at %d%% of the sweep", finder::seek_percent());
                luau::set_types_from_table_tag(h.registry_tag);
                Executor::get().set_callbacks_offset((int64_t)finder::geo.off_postresume);
                Executor::get().install(static_cast<luau::lua_State*>(h.thread), h.global);
                finder::store_cache(reinterpret_cast<uintptr_t>(hold().module.base),
                                    (uint32_t)hold().module.size, module_stamp(hold().module),
                                    h.thread);
                advance(Stage::Install);
                return false;
            }

            g_percent = finder::seek_percent();
            if (finished) {
                g_sweeping = false;
                fail("no lua_State found in private memory");
                return true;
            }

            // Progress line at most every 2 s: a frozen-looking log is as bad as
            // a frozen client when you read it after the fact.
            uint64_t now = GetTickCount64();
            if (now - g_last_log > 2000) {
                g_last_log = now;
                log::write("boot: sweep %d%% (%llu ms)", g_percent.load(),
                           (unsigned long long)(now - g_started));
            }
            return false;
        }

        case Stage::Install: {
            if (Executor::get().installed()) {
                log::write("boot: complete in %llu ms (mode=%s)",
                           (unsigned long long)(GetTickCount64() - g_started),
                           sched::callbacks_mode() ? "postresume" : "own-thread");
                g_stage = Stage::Done;
                g_done = true;
                return true;
            }
            fail("state found but executor did not install");
            return true;
        }

        case Stage::Done:
        case Stage::Failed:
            g_done = true;
            return true;
    }
    return true;
}

}  // namespace

// No driver thread. Every CreateThread this image made on this client returned a
// valid handle and a tid and then never executed one instruction - measured with
// in-memory probes before and after the TLS bind. Boot is driven by the client's
// own threads through the vehicles in dllmain.cpp, and nothing here outlives the
// call that stepped it.
void kick() {
    if (g_kicked.exchange(true)) return;
    std::lock_guard lk(g_mu);
    if (g_stage != Stage::Idle) return;
    g_started = GetTickCount64();
    g_done = false;
    g_stage = Stage::Config;

    wchar_t gate[8]{};
    g_stage_gate = GetEnvironmentVariableW(L"RBXEXEC_STAGE", gate, 8) ? _wtoi(gate) : 99;
    log::write("boot: kicked on thread %lu (stage gate %d)", GetCurrentThreadId(), g_stage_gate);
}

bool tick(int budget_ms) {
    if (!g_kicked.load()) return false;
    if (g_done.load()) return true;
    if (budget_ms < 1) budget_ms = 1;

    // Never queue vehicles behind the boot lock: if another vehicle is already
    // stepping a stage, this tick is a no-op and the caller moves on.
    std::unique_lock lk(g_mu, std::try_to_lock);
    if (!lk.owns_lock()) return false;
    return step_locked(budget_ms);
}

bool done() { return g_done.load(); }

const char* stage_name() { return name_of(g_stage.load(std::memory_order_relaxed)); }

int progress() { return g_percent.load(std::memory_order_relaxed); }

bool adopt(void* state) {
    auto* L = static_cast<luau::lua_State*>(state);
    if (!L) return false;

    // The host can call this from any thread and at any point in boot, including
    // after the sweep gate already latched a failure. Take the snapshot under the
    // boot lock, then release it: sched::start() joins a watchdog that ticks
    // through the same lock.
    cfg::Config cfg_copy;
    scan::Module module;
    {
        std::lock_guard lk(g_mu);
        cfg_copy = hold().cfg;
        module = hold().module;
    }

    if (!module.base) {
        scan::refresh_modules();
        if (auto host = scan::host()) module = *host;
        else if (!scan::modules().empty()) module = scan::modules().front();
    }

    // A host that publishes the C API is served by the public symbols. bind_core
    // is the client path: its RVAs are offsets into RobloxPlayerBeta, and calling
    // them here would jump into the host exe's bytes.
    if (!luau::public_api()) {
        std::string err;
        if (!module.base || !luau::bind(module, cfg_copy, err)) {
            log::write("boot: state handoff refused - C API bind failed (%s)", err.c_str());
            return false;
        }
    }
    if (!luau::exec_ready()) {
        log::write("boot: state handoff refused - execution path not ready");
        return false;
    }

    // Prove the pointer before installing. lua_gettop walks L->top and L->base,
    // and a wrong pointer is an access violation inside a VM call, not a status.
    if (!luau::lua_gettop || !scan::readable(reinterpret_cast<uintptr_t>(L), 0x80)) {
        log::write("boot: state handoff refused - %p is not a readable lua_State", state);
        return false;
    }
    const int top = luau::lua_gettop(L);
    if (top < 0 || top > 100000) {
        log::write("boot: state handoff refused - implausible stack depth %d", top);
        return false;
    }

    Executor::get().configure(cfg_copy);
    Executor::get().install(L, nullptr);
    if (!Executor::get().installed()) {
        log::write("boot: state handoff failed - executor refused %p", state);
        return false;
    }
    Executor::get().mark_ready("host state handoff");
    log::write("boot: state adopted from host at %p (top=%d, mode=%s) - boot complete", state, top,
               sched::callbacks_mode() ? "postresume" : "own-thread");

    std::lock_guard lk(g_mu);
    g_stage = Stage::Done;
    g_done = true;
    return true;
}

std::string rebind_from_vm() {
    if (finder::geo.sizeof_global == 0) finder::init_geometry();
    {
        // A candidate selection pass owns the executor's install slot; a rebind
        // running beside it would fight over the same mainthread. Refuse until
        // the pass finishes.
        std::unique_lock lk(g_mu, std::try_to_lock);
        if (!lk.owns_lock())
            return "[status] error\n[error] boot/select is busy; try again in a few seconds\n";
        if (g_stage.load() == Stage::Select && g_bind)
            return "[status] error\n[error] state selection is running; try again in a few seconds\n";
    }
    scan::Module m;
    if (auto f = scan::find(L"RobloxPlayerBeta.exe")) m = *f;
    else if (auto h = scan::host()) m = *h;
    if (!m.base) return "[status] error\n[error] no target module\n";

    std::vector<finder::Hit> cands;
    const bool pre_ok = finder::prelocated_hits((uintptr_t)m.base, cands);
    if (!pre_ok || cands.empty()) {
        // vm.txt is refreshed only by an external --find-vm, so after a place
        // switch it names a dead graph or nothing at all. Walk the image's own
        // writable data for the state the engine is resuming now.
        finder::seek_roots_begin((uintptr_t)m.base);
        const uint64_t wall0 = GetTickCount64();
        for (;;) {
            finder::Hit h;
            bool finished = false;
            if (finder::seek_roots_step(4, h, finished)) {
                bool dup = false;
                for (const auto& c : cands)
                    if (c.global == h.global) dup = true;
                if (!dup && cands.size() < 16) cands.push_back(h);
            }
            if (finished || GetTickCount64() - wall0 > 3000) break;
        }
        log::write("rebind: vm.txt empty/stale - live scan found %zu candidate(s)", cands.size());
    }
    if (cands.empty())
        return "[status] error\n[error] no live Lua state found in this image; re-attach if the "
               "client was restarted\n";

    auto& ex = Executor::get();
    luau::lua_State* prev_main = ex.main_state();
    uint64_t prev_g = 0;
    if (prev_main)
        mem::read(reinterpret_cast<uintptr_t>(prev_main) + finder::geo.off_global, prev_g);
    log::write("rebind: %zu candidate(s) from vm.txt (current main=%p)", cands.size(),
               (void*)prev_main);

    // The pipe command runs on whichever vehicle thread is pumping. Step the
    // same polled binder the boot stage uses; Sleep between steps is the only
    // wait, and the game thread keeps draining the probe through its own hook.
    BindCtx b;
    b.cands = std::move(cands);
    int rc = 0;
    while (rc == 0) {
        rc = bind_step(b);
        if (rc == 0) Sleep(20);
    }

    char buf[448];
    if (rc == 1) {
        const finder::Hit& h = b.cands[b.chosen];
        g_bound_place = b.place;
        log::write("rebind: bound candidate %d/%zu global=%p mainthread=%p place=%lld (%s) "
                   "tried=%d",
                   b.chosen + 1, b.cands.size(), h.global, h.thread, b.place,
                   b.place > 0 ? "game" : "shell", b.tried);
        finder::store_cache((uintptr_t)m.base, (uint32_t)m.size, module_stamp(m), h.thread);
        {
            std::lock_guard lk(g_mu);
            g_cand_chosen = b.chosen;
            g_select_failed = false;
            if (!g_done.load()) {
                g_stage = Stage::Done;
                g_done = true;
            }
        }
        snprintf(buf, sizeof(buf),
                 "[status] ok\n[rebind] bound=%d/%zu mainthread=%p global=%p place=%lld (%s) "
                 "tried=%d\n",
                 b.chosen + 1, b.cands.size(), h.thread, h.global, b.place,
                 b.place > 0 ? "game" : "shell", b.tried);
        return buf;
    }

    // Nothing answered: put the previous binding back so the executor stays usable.
    if (prev_main) {
        if (ex.installed()) ex.uninstall(ex.main_state());
        ex.set_callbacks_offset((int64_t)finder::geo.off_postresume);
        ex.install(prev_main, reinterpret_cast<void*>(static_cast<uintptr_t>(prev_g)));
        log::write("rebind: no candidate answered; restored main=%p global=0x%llX",
                   (void*)prev_main, (unsigned long long)prev_g);
    }
    snprintf(buf, sizeof(buf),
             "[status] error\n[error] no candidate answered PlaceId (tried=%d of %zu)\n", b.tried,
             b.cands.size());
    return buf;
}

// ---- controller-serviced VM refresh ----------------------------------------
//
// The in-process heap sweep is not an option (it froze the renderer) and the
// image's writable sections never hold a heap lua_State. The resident
// `rbxinject --dance` controller, on the other hand, already owns a bulk
// ReadProcessMemory scanner (vmfind::find). So the DLL asks it for a fresh
// vm.txt through two small files in the data directory:
//
//   DLL  -> vm.req    nonce=<hex> pid=<dec> image=<hex>
//   ctrl -> vm.ready  nonce=<hex> hits=<n>
//
// Both are written .tmp then moved into place, so a reader never sees half a
// line. The controller scans only when asked (never on a timer), only outside
// the dance park, and the 8/16/32/60 s auto-follow backoff paces the requests.
namespace {

bool auto_refresh_write_request(uintptr_t image_base) {
    const std::wstring path = cfg::data_dir() + L"\\vm.req";
    const std::wstring tmp = path + L".tmp";
    uint64_t nonce = GetTickCount64();
    if (!nonce) nonce = 1;
    FILE* f = nullptr;
    if (_wfopen_s(&f, tmp.c_str(), L"wb") != 0 || !f) {
        log::write("auto: vm refresh request write failed (%ls)", tmp.c_str());
        return false;
    }
    fprintf(f, "nonce=0x%llX\npid=%lu\nimage=0x%llX\n", (unsigned long long)nonce,
            (unsigned long)GetCurrentProcessId(), (unsigned long long)image_base);
    fclose(f);
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        log::write("auto: vm refresh request move failed (%lu)", GetLastError());
        return false;
    }
    g_auto_refresh_pending = true;
    g_auto_refresh_nonce = nonce;
    g_auto_refresh_at = GetTickCount64();
    log::write("auto: vm refresh requested (nonce=0x%llX)", (unsigned long long)nonce);
    return true;
}

bool auto_refresh_read_ack(uint64_t& nonce) {
    nonce = 0;
    const std::wstring path = cfg::data_dir() + L"\\vm.ready";
    FILE* f = nullptr;
    if (_wfopen_s(&f, path.c_str(), L"rb") != 0 || !f) return false;
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        if (sscanf_s(line, "nonce=0x%llx", &v) == 1 && v) nonce = v;
    }
    fclose(f);
    return nonce != 0;
}

void auto_refresh_reset(const char* why) {
    g_auto_refresh_pending = false;
    // A request that timed out counts as a sweep, so the next ask waits a full
    // backoff instead of firing immediately from the next idle pass.
    g_auto_refresh_next = GetTickCount64() + g_auto_refresh_backoff;
    g_auto_refresh_backoff =
        g_auto_refresh_backoff < kAutoMaxRetryMs / 2 ? g_auto_refresh_backoff * 2
                                                     : kAutoMaxRetryMs;
    log::write("auto: vm refresh %s", why);
}

}  // namespace

// ---- automatic VM follow ---------------------------------------------------
//
// Called from every vehicle after boot is done. Returns in microseconds unless
// a switch pass is in progress, in which case it advances at most `budget_ms`
// of work: the root scan is sliced, and bind_step() is a non-blocking poll.
void auto_tick(int budget_ms) {
    if (!g_done.load()) return;
    auto& ex = Executor::get();
    if (!sched::callbacks_mode()) {
        g_auto_phase = AutoPhase::Idle;
        return;
    }
    // Unbound is a state this follower has to be able to leave on its own. A
    // place switch destroys the VM the hook was chained to before the next one
    // exists, and a probe that fails on a stale graph leaves nothing installed;
    // the pass below only needs the image base and vm.txt, not a live binding.
    // Never swap a state while a chunk is on its stack, and never from the OS
    // thread the engine is resuming on.
    if (ex.active_script() || sched::on_engine_thread()) return;
    if (budget_ms < 1) budget_ms = 1;

    const uint64_t now = GetTickCount64();

    // A vehicle gap is a dance park or a suspended pump thread, never VM
    // silence: the signed timer stub returns while the injector holds the pages.
    if (g_auto_last_tick && now - g_auto_last_tick > kAutoGapMs) g_auto_last_change = now;
    g_auto_last_tick = now;

    if (park_paused()) {
        g_auto_last_change = now;
        g_auto_last_calls = g_postresume_calls.load(std::memory_order_relaxed);
        return;
    }

    const uint64_t calls = g_postresume_calls.load(std::memory_order_relaxed);
    if (calls != g_auto_last_calls) {
        g_auto_last_calls = calls;
        g_auto_last_change = now;
    }
    if (g_auto_last_change == 0) g_auto_last_change = now;

    if (g_auto_phase == AutoPhase::Idle) {
        if (now < g_auto_next) return;
        const bool quiet = now - g_auto_last_change >= kAutoQuietMs;
        // A live game binding is swapped only on a quiet clock; an unbound
        // executor has no clock to wait for and scans immediately.
        if (!quiet && ex.installed() && g_bound_place != 0) return;

        // A refresh request is answered by the controller through two files:
        // vm.req is ignored until vm.ready carries this request's nonce. While
        // waiting, check once a second and keep the rest of the pass idle.
        bool acked_now = false;
        if (g_auto_refresh_pending) {
            uint64_t ack = 0;
            if (auto_refresh_read_ack(ack) && ack == g_auto_refresh_nonce) {
                g_auto_refresh_pending = false;
                acked_now = true;
                // The sweep ran; do not ask for another until the backoff has
                // elapsed even when the fresh vm.txt still yields zero usable
                // candidates (all rejected/stale until the next place loads).
                g_auto_refresh_next = now + g_auto_refresh_backoff;
                g_auto_refresh_backoff =
                    g_auto_refresh_backoff < kAutoMaxRetryMs / 2 ? g_auto_refresh_backoff * 2
                                                                 : kAutoMaxRetryMs;
                log::write("auto: vm refresh ready (nonce=0x%llX)",
                           (unsigned long long)g_auto_refresh_nonce);
            } else if (now - g_auto_refresh_at > kAutoRefreshTimeoutMs) {
                // The controller is parked, gone, or the scan failed; drop the
                // ask and let the backoff start the next one.
                auto_refresh_reset("timed out");
            } else {
                g_auto_next = now + 1000;
                return;
            }
        }

        luau::lua_State* cur = ex.main_state();
        uint64_t cur_g = 0;
        if (cur) mem::read(reinterpret_cast<uintptr_t>(cur) + finder::geo.off_global, cur_g);
        finder::Hit cur_hit;
        const bool cur_valid =
            cur_g && finder::validate(reinterpret_cast<void*>(cur_g), cur_hit);

        scan::Module m;
        if (auto f = scan::find(L"RobloxPlayerBeta.exe")) m = *f;
        else if (auto h = scan::host()) m = *h;
        if (!m.base) {
            g_auto_next = now + 10000;
            return;
        }

        g_auto_prev_main = cur;
        g_auto_prev_g = cur_g;
        g_auto_prev_dead = !cur_valid;
        g_auto_image = (uintptr_t)m.base;
        g_auto_count = 0;

        // The loader's vm.txt is refreshed only by an external --find-vm, so it
        // usually names the state we already hold. It is still the cheapest
        // source for a second graph the client keeps alive.
        //
        // After a place switch the file names graphs the client has already
        // destroyed. Probing one costs the live binding (install_hit uninstalls
        // first) and then times out, so keep only the graphs whose cycle still
        // validates read-only; a list that filters down to nothing asks the
        // controller for a fresh sweep below.
        auto_rejected_prune();
        std::vector<finder::Hit> pre;
        size_t stale = 0, rejected = 0;
        if (finder::prelocated_hits((uintptr_t)m.base, pre)) {
            for (const auto& h : pre) {
                if (g_auto_count >= kAutoMaxCands) break;
                if (cur_g && reinterpret_cast<uint64_t>(h.global) == cur_g) continue;
                if (auto_rejected_hit(h)) {
                    ++rejected;
                    continue;
                }
                finder::Hit live_h;
                if (!finder::validate(h.global, live_h)) {
                    ++stale;
                    continue;
                }
                g_auto_cands[g_auto_count++] = h;
            }
        }
        if (stale)
            log::write("auto: dropped %zu stale prelocated graph(s) of %zu", stale, pre.size());
        if (rejected)
            log::write("auto: skipped %zu already-rejected graph(s)", rejected);
        // vm.txt is only rewritten on request. An ack consumed this pass
        // suppresses an immediate re-request so the data directory never turns
        // into a request loop; the backoff below paces the next one.
        if (g_auto_count == 0 && !acked_now && !g_auto_refresh_pending &&
            now >= g_auto_refresh_next)
            auto_refresh_write_request((uintptr_t)m.base);
        finder::seek_roots_begin((uintptr_t)m.base);
        g_auto_pass0 = now;
        g_auto_phase = AutoPhase::Scan;
        log::write("auto: %s (quiet=%llu ms, cur=%p valid=%d, %zu prelocated) - scanning",
                   g_bound_place == 0 ? "shell bound, looking for a game state" : "vm silent",
                   (unsigned long long)(now - g_auto_last_change), (void*)cur, cur_valid ? 1 : 0,
                   g_auto_count);
        return;
    }

    if (g_auto_phase == AutoPhase::Scan) {
        finder::Hit h;
        bool finished = false;
        const bool got = finder::seek_roots_step(kAutoScanBudgetMs, h, finished);
        if (got) {
            if (!auto_rejected_hit(h)) {
                bool dup = g_auto_prev_g && reinterpret_cast<uint64_t>(h.global) == g_auto_prev_g;
                for (size_t i = 0; i < g_auto_count; ++i)
                    if (g_auto_cands[i].global == h.global) dup = true;
                if (!dup && g_auto_count < kAutoMaxCands) {
                    g_auto_cands[g_auto_count++] = h;
                    log::write("auto: candidate %zu global=%p mainthread=%p", g_auto_count,
                               h.global, h.thread);
                }
            }
            if (g_auto_count >= kAutoMaxCands) finished = true;
        }
        if (!finished && now - g_auto_pass0 < kAutoScanWallMs) return;

        if (g_auto_count == 0) {
            g_auto_phase = AutoPhase::Idle;
            if (g_auto_refresh_pending) {
                // The controller is sweeping now; poll for its answer instead
                // of starting another image-only pass.
                g_auto_next = now + 1000;
                log::write("auto: waiting for vm refresh (nonce=0x%llX)",
                           (unsigned long long)g_auto_refresh_nonce);
                return;
            }
            log::write("auto: no second VM in the image's writable data - retrying in %llu ms",
                       (unsigned long long)g_auto_retry_ms);
            g_auto_next = now + g_auto_retry_ms;
            g_auto_retry_ms = g_auto_retry_ms < kAutoMaxRetryMs / 2 ? g_auto_retry_ms * 2
                                                                    : kAutoMaxRetryMs;
            return;
        }

        auto* b = new BindCtx();
        b->cands.assign(g_auto_cands, g_auto_cands + g_auto_count);
        g_auto_count = 0;
        g_auto_bind = b;
        g_auto_phase = AutoPhase::Probe;
        log::write("auto: probing %zu candidate(s)", b->cands.size());
        return;
    }

    if (g_auto_phase == AutoPhase::Probe && g_auto_bind) {
        BindCtx& b = *g_auto_bind;
        const int rc = bind_step(b);
        if (rc == 0) return;

        if (rc == 1) {
            const finder::Hit& h = b.cands[b.chosen];
            g_bound_place = b.place;
            g_auto_refresh_pending = false;
            log::write("auto: bound %d/%zu global=%p mainthread=%p place=%lld (%s)", b.chosen + 1,
                       b.cands.size(), h.global, h.thread, b.place,
                       b.place > 0 ? "game" : "shell");
            g_auto_retry_ms = kAutoFirstRetryMs;
            g_auto_refresh_backoff = kAutoFirstRetryMs;
            g_auto_refresh_next = 0;
            g_auto_next = now + (b.place > 0 ? 5000 : kAutoFirstRetryMs);
        } else {
            // Nothing answered. bind_exhausted either installed a shell it
            // proved with a probe, or left the executor unbound. Restore the
            // previous binding only when it was alive and nothing live took
            // its place.
            if (ex.installed()) {
                g_bound_place = 0;
                log::write("auto: no game state answered; shell kept (main=%p)",
                           (void*)ex.main_state());
            } else if (!g_auto_prev_dead && g_auto_prev_g) {
                finder::Hit ph;
                if (finder::validate(reinterpret_cast<void*>(g_auto_prev_g), ph)) {
                    install_hit(ph);
                    if (ex.installed())
                        log::write("auto: previous binding restored (main=%p)",
                                   (void*)ex.main_state());
                }
            }
            if (!ex.installed())
                log::write("auto: no live state answered and the old binding is gone");
            // The list came from a vm.txt the controller had not refreshed, so
            // every graph in it was stale. Ask for a fresh bulk sweep now
            // instead of re-probing the same dead list on the next backoff
            // tick; the ack poll paces the wait while it runs.
            if (!g_auto_refresh_pending && g_auto_image && now >= g_auto_refresh_next)
                auto_refresh_write_request((uintptr_t)g_auto_image);
            g_auto_retry_ms = g_auto_retry_ms < kAutoMaxRetryMs / 2 ? g_auto_retry_ms * 2
                                                                    : kAutoMaxRetryMs;
            g_auto_next = now + (g_auto_refresh_pending ? 1000 : g_auto_retry_ms);
        }
        delete g_auto_bind;
        g_auto_bind = nullptr;
        g_auto_phase = AutoPhase::Idle;
        g_auto_last_change = now;
        g_auto_last_calls = g_postresume_calls.load(std::memory_order_relaxed);
    }
}

}  // namespace rbx::core::boot
