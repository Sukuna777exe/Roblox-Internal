// file: src/dllmain.cpp — injection entry point, detours, boot sequence
// rbxexec — author: ＳＵＫＵＮＡ
#include <windows.h>

#include <atomic>
#include <string>

#include "common/config.hpp"
#include "common/log.hpp"
#include "common/scan.hpp"
#include "core/boot.hpp"
#include "core/cave.hpp"
#include "core/console.hpp"
#include "core/executor.hpp"
#include "core/forensics.hpp"
#include "hook/detour.hpp"
#include "luau/api.hpp"

// Telemetry shared with scheduler.cpp: how many times the engine has invoked the
// postresume slot (the game-thread execution clock). Printed in the cave pump
// heartbeat so a live log shows whether the engine stopped resuming or the hook
// stopped draining.
std::atomic<unsigned long long> g_postresume_calls{0};

namespace {

HMODULE g_self = nullptr;
bool g_host_pump = false;  // timer drove boot; the host loop services the pipe

// A manually mapped image never passes through the loader's TLS pass, so the
// PE's _tls_index is never assigned and the loader TLS pointer array at
// TEB+0x58 has no entry for this module. That is only a problem for images
// with thread_local variables; this one has none (checked in rbxexec.map and
// the disassembly), so there is no loader TLS index to publish and the array
// must not be written - see tls_attach.
bool loader_knows_image(HMODULE base) {
    auto* teb = reinterpret_cast<uint8_t*>(NtCurrentTeb());
    auto* peb = *reinterpret_cast<uint8_t**>(teb + 0x60);
    if (!peb) return true;
    auto* ldr = *reinterpret_cast<uint8_t**>(peb + 0x18);
    if (!ldr) return true;

    auto* head = reinterpret_cast<LIST_ENTRY*>(ldr + 0x10);
    for (auto* e = head->Flink; e && e != head; e = e->Flink) {
        // LDR_DATA_TABLE_ENTRY: InLoadOrderLinks at +0x0, DllBase at +0x30.
        auto* entry = reinterpret_cast<uint8_t*>(e);
        auto* dll_base = *reinterpret_cast<HMODULE*>(entry + 0x30);
        if (dll_base == base) return true;
    }
    return false;
}

// Set once in DllMain. A loader-registered image stays registered and a mapped
// image never appears in the list, so the answer cannot change. Walking the PEB
// module list on every pump tick was reading a list the client mutates (its own
// DLL loads) without the loader lock - a crash waiting for the right moment.
bool g_mapped = true;

// Diagnostic VEH: the client's fail-fast writes nothing, so when an exception
// happens inside the mapped image this logs the record before the client's own
// handler can terminate the process. Gated by RBXEXEC_DIAG.
std::atomic<int> g_diag_records{0};

void log_tls_state(const char* where);

bool diag_noise(DWORD code) {
    switch (code) {
        case 0xE06D7363u:  // C++ throw
        case 0x80000003u:  // breakpoint
        case 0x406D1388u:  // SetThreadName
        case 0xC000008Cu:  // array bounds
        case 0xC0000094u:  // integer divide by zero (client uses guard pages)
        case 0xC000013Au:  // DLL not found lookup noise
            return true;
    }
    return false;
}

LONG CALLBACK diag_handler(EXCEPTION_POINTERS* ep) {
    auto* er = ep ? ep->ExceptionRecord : nullptr;
    if (!er || !g_self) return EXCEPTION_CONTINUE_SEARCH;
    // C++ throws are normally noise (the client raises them in its own code).
    // RBXEXEC_EHTRACE=1 keeps exactly that code and logs its stack, which is how
    // an unhandled 0xE06D7363 death is traced back to the frame that threw.
    static std::atomic<int> eh_records{0};
    const bool eh_traced = er->ExceptionCode == 0xE06D7363u;
    if (eh_traced) {
        wchar_t gate[8]{};
        if (GetEnvironmentVariableW(L"RBXEXEC_EHTRACE", gate, 8) == 0)
            return EXCEPTION_CONTINUE_SEARCH;
        if (eh_records.fetch_add(1) >= 40) return EXCEPTION_CONTINUE_SEARCH;
        rbx::log::write("diag: cxx-throw at %p thread=%lu", (void*)er->ExceptionAddress,
                        GetCurrentThreadId());
        if (ep->ContextRecord) {
            auto* sp = (uint64_t*)ep->ContextRecord->Rsp;
            uintptr_t self = (uintptr_t)g_self;
            int shown = 0;
            for (int i = 0; i < 160 && shown < 16; ++i) {
                uint64_t v = 0;
                __try {
                    v = sp[i];
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    break;
                }
                if (v >= self && v < self + 0x300000) {
                    rbx::log::write("diag:   cxx frame[%d] %p rva %llX", i, (void*)v,
                                    (unsigned long long)(v - self));
                    ++shown;
                }
            }
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }
    if (diag_noise(er->ExceptionCode)) return EXCEPTION_CONTINUE_SEARCH;
    if (g_diag_records.fetch_add(1) >= 24) return EXCEPTION_CONTINUE_SEARCH;

    uintptr_t addr = (uintptr_t)er->ExceptionAddress;
    uintptr_t base = (uintptr_t)g_self;
    rbx::log::write("diag: exception %08lX at %p (rva %llX, ours=%d) thread=%lu", er->ExceptionCode,
                    (void*)addr,
                    (unsigned long long)(addr >= base && addr < base + 0x400000 ? addr - base : 0),
                    addr >= base && addr < base + 0x400000 ? 1 : 0, GetCurrentThreadId());
    log_tls_state("fault");
    if (er->NumberParameters >= 2)
        rbx::log::write("diag:   info[0]=%llu info[1]=%p", (unsigned long long)er->ExceptionInformation[0],
                        (void*)er->ExceptionInformation[1]);
    if (ep->ContextRecord)
        rbx::log::write("diag:   rip=%p rsp=%p rbp=%p", (void*)ep->ContextRecord->Rip,
                        (void*)ep->ContextRecord->Rsp, (void*)ep->ContextRecord->Rbp);

    // Walk the raw stack for return addresses inside the mapped image. The fault
    // RIP can land in padding after a bad indirect call, and then the only thing
    // that says where it came from is the frame above it.
    if (ep->ContextRecord) {
        auto* sp = (uint64_t*)ep->ContextRecord->Rsp;
        int shown = 0;
        for (int i = 0; i < 96 && shown < 10; ++i) {
            uint64_t v = 0;
            __try {
                v = sp[i];
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                break;
            }
            if (v >= base && v < base + 0x200000) {
                rbx::log::write("diag:   stack[%02d] rva %llX", i,
                                (unsigned long long)(v - base));
                ++shown;
            }
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

// Per-thread rendezvous for a mapped image.
//
// History: this image used to TlsAlloc a slot, point _tls_index at it, and
// publish a block with (*TEB+0x58)[slot] = block. That store is wrong in a
// mapped module. TEB+0x58 is the loader's TLS pointer array, sized by
// LdrpAllocateTls for the modules the loader knows about, and a manually
// mapped image is not one of them. Index 65 can sit past the committed end of
// that heap block, so the publish itself faults (measured: write at arr+0x208
// crossing into an uncommitted page -> 0xC0000005 in the store, before any
// payload ran).
//
// There is also nothing to publish. rbxexec.map shows _tls_index referenced
// only by log_tls_state and the old tls_attach; no translation unit here
// declares a thread_local, so no compiler-emitted access to TEB+0x58 exists in
// the image. The CRT's per-thread data (libucrt per_thread_data.obj) goes
// through the Win32 TlsAlloc/FLS space, not through _tls_index.
//
// What remains is bookkeeping inside the image: every thread that enters
// mapped code is handed one module-resident block exactly once and recorded in
// the registry. No TEB write, no TlsAlloc, no TlsSetValue.
constexpr size_t kTlsBlockSize = 0x400;
constexpr unsigned kTlsBlockCount = 32;
alignas(16) unsigned char g_tls_pool[kTlsBlockCount][kTlsBlockSize];
std::atomic<unsigned> g_tls_used{0};

struct TlsBind {
    unsigned long tid;
    void* block;
};
TlsBind g_tls_binds[kTlsBlockCount]{};
std::atomic<unsigned> g_tls_bind_count{0};
std::atomic<unsigned long> g_tls_last_tid{0};
std::atomic<void*> g_tls_last_block{nullptr};

void tls_attach() {
    if (!g_self || !g_mapped) return;

    // No logging before the block exists: vsnprintf reads the CRT's per-thread
    // locale, which is the thing this function exists to make safe.
    unsigned long me = GetCurrentThreadId();
    void* block = nullptr;
    bool known = false;
    if (g_tls_last_tid.load(std::memory_order_relaxed) == me) {
        block = g_tls_last_block.load(std::memory_order_relaxed);
        known = block != nullptr;
    }
    if (!known) {
        unsigned n = g_tls_bind_count.load(std::memory_order_acquire);
        if (n > kTlsBlockCount) n = kTlsBlockCount;
        for (unsigned i = 0; i < n; ++i) {
            if (g_tls_binds[i].tid == me) {
                block = g_tls_binds[i].block;
                known = true;
                break;
            }
        }
    }

    if (!block) {
        unsigned idx = g_tls_used.fetch_add(1, std::memory_order_relaxed);
        if (idx >= kTlsBlockCount) return;
        block = g_tls_pool[idx];

        g_tls_binds[idx].tid = me;
        g_tls_binds[idx].block = block;
        g_tls_bind_count.store(idx + 1, std::memory_order_release);
        g_tls_last_block.store(block, std::memory_order_relaxed);
        g_tls_last_tid.store(me, std::memory_order_relaxed);
        rbx::log::write("rbxexec: thread %lu bound, block %p", me, block);
    }
}

// Diagnostic only: which per-thread block the current thread carries.
void log_tls_state(const char* where) {
    void* block = nullptr;
    unsigned long me = GetCurrentThreadId();
    if (g_tls_last_tid.load(std::memory_order_relaxed) == me)
        block = g_tls_last_block.load(std::memory_order_relaxed);
    rbx::log::write("diag:   tls@%s thread=%lu block=%p used=%u", where, me, block,
                    g_tls_used.load(std::memory_order_relaxed));
}

// The old boot() ran the whole sequence inline: config, console start, a fresh
// Toolhelp snapshot per symbol inside bind(), MinHook, then a full address-space
// sweep. It was called from a WM_TIMER handler, which is the client's own window
// thread, and it held off message dispatch for far longer than the ~5 s Windows
// allows before it repaints the frame as "Not Responding".
//
// The sequence now lives in core/boot.cpp as a resumable state machine. boot()
// only starts it; every vehicle calls drive() afterwards and gets control back
// inside a couple of milliseconds, no matter how slow the machine is.
void boot() { rbx::core::boot::kick(); }

// Single entry point for every vehicle: advance boot within a budget, then
// service the pipe. The budget is enforced in exactly one place.
void drive(int budget_ms) {
    if (!rbx::core::boot::done()) rbx::core::boot::tick(budget_ms);
    else rbx::core::boot::auto_tick(budget_ms);
    rbx::core::console::pump();
}

}  // namespace

// Global-linkage bridge for other translation units: boot's worker threads must
// bind their TLS block before their first CRT call, and tls_attach() itself has
// internal linkage so the client's symbol scan has nothing to match.
void rbx_tls_attach() { tls_attach(); }

// Boot and the pipe run on the host's own message loop. Every thread vehicle is
// closed on a protected client (CreateRemoteThread -> STATUS_INVALID_THREAD,
// APC never delivered, pool callbacks never dispatched), but the client already
// owns a window and a pump, and a subclassed proc executes foreign code from a
// thread the client itself created. Timer ticks every 50 ms: first tick boots,
// later ticks poll the pipe so no thread is ever spawned.
namespace {

std::atomic<bool> g_booted{false};
HWND g_hwnd = nullptr;
WNDPROC g_orig_wndproc = nullptr;
constexpr UINT_PTR kTimerId = 0x52B1;
unsigned long long g_ticks = 0;

LRESULT CALLBACK pump_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_TIMER && wp == kTimerId) {
        tls_attach();  // first thread-local use on this thread must not race
        if (!g_booted.exchange(true)) {
            wchar_t gate[8]{};
            bool pump_only = GetEnvironmentVariableW(L"RBXEXEC_NOBOOT", gate, 8) > 0;
            rbx::log::write("rbxexec: pump tick on thread %lu - booting (pump_only=%d)",
                            GetCurrentThreadId(), pump_only ? 1 : 0);
            if (!pump_only) boot();
        }
        ++g_ticks;
        if (g_ticks == 20)
            rbx::log::write("rbxexec: pump alive on thread %lu", GetCurrentThreadId());
        // 2 ms of boot per tick. Enough to grind a multi-gigabyte sweep down over
        // a few seconds, short enough that the window this runs on keeps painting
        // - which is the entire difference between this and "Not Responding".
        drive(2);
        return 0;
    }
    return CallWindowProcW(g_orig_wndproc, hwnd, msg, wp, lp);
}

BOOL CALLBACK enum_window(HWND hwnd, LPARAM lp) {
    DWORD pid = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid != GetCurrentProcessId()) return TRUE;
    if (!IsWindowVisible(hwnd)) return TRUE;
    *reinterpret_cast<HWND*>(lp) = hwnd;
    return FALSE;
}

bool arm_pump() {    EnumWindows(&enum_window, reinterpret_cast<LPARAM>(&g_hwnd));
    if (!g_hwnd) {
        rbx::log::write("rbxexec: no visible window — pump not armed");
        return false;
    }

    LONG_PTR prev = SetWindowLongPtrW(g_hwnd, GWLP_WNDPROC,
                                      reinterpret_cast<LONG_PTR>(&pump_proc));
    if (!prev) {
        rbx::log::write("rbxexec: SetWindowLongPtr failed (%lu)", GetLastError());
        return false;
    }
    g_orig_wndproc = reinterpret_cast<WNDPROC>(prev);

    if (!SetTimer(g_hwnd, kTimerId, 50, nullptr)) {
        rbx::log::write("rbxexec: SetTimer failed (%lu)", GetLastError());
        SetWindowLongPtrW(g_hwnd, GWLP_WNDPROC, prev);
        g_orig_wndproc = nullptr;
        return false;
    }

    rbx::log::write("rbxexec: pump armed on window %p (timer 0x%llX)", (void*)g_hwnd,
                    (unsigned long long)kTimerId);
    // Only a mapped image has to borrow the host loop; a loader-registered DLL
    // keeps its own poll thread even if it happened to subclass a window.
    if (!loader_knows_image(g_self)) g_host_pump = true;
    return true;
}

DWORD WINAPI boot_work(PVOID) {
    tls_attach();
    if (!g_booted.exchange(true)) boot();
    for (;;) {
        drive(4);
        if (rbx::core::boot::done()) break;
        Sleep(1);
    }
    return 0;
}

// The pump as its own thread. Touching the client's window proc is the loudest
// thing a mapped image can do — a foreign WNDPROC pointer in one of its window
// classes is a one-field giveaway, and the timer also blocks the UI thread while
// boot scans. A thread created from inside the process is a different question
// from a remote thread creation, and this is the experiment that answers it.
DWORD WINAPI pump_thread(PVOID) {
    tls_attach();
    rbx::log::write("rbxexec: pump thread %lu up", GetCurrentThreadId());
    if (!g_booted.exchange(true)) boot();
    for (;;) {
        drive(4);
        Sleep(10);
    }
    return 0;
}

// Timer-queue pump. The thread that fires this callback is created inside
// ntdll, not inside this image, and its start address belongs to a signed
// module - the property a protected client checks when it decides whether a new
// thread is allowed to run. Measured: WM_TIMER ticks stop ~1.5 s after arming on
// a headless client (its UI thread parks without dispatching), while this one
// keeps firing for the life of the process.
HANDLE g_tq = nullptr;
HANDLE g_tq_timer = nullptr;
bool g_tq_noop = false;
bool g_tq_naked = false;
bool g_tq_noraw = false;      // naked: increment only, never touch the log
unsigned long g_tq_period = 20;
unsigned long long g_tq_stop = 0;  // stop the timer after this many ticks (0 = never)
std::atomic<int> g_tq_raw{0};
std::atomic<bool> g_tq_stopped{false};

void pump_from_hook(int budget_ms);

// The thread pool records the start routine in the kernel's thread object, and
// it is readable from inside and from outside (NtQueryInformationThread class 9).
// If the protection enumerates threads and terminates any whose start routine is
// outside a signed module, this is what it reads. Log it, and when asked, rewrite
// it to a signed address before anything else can look.
void* thread_start_address() {
    using Qit = long(NTAPI*)(void*, unsigned long, void*, unsigned long, unsigned long*);
    auto qit = reinterpret_cast<Qit>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!qit) return nullptr;
    void* start = nullptr;
    unsigned long len = 0;
    if (qit(GetCurrentThread(), 9, &start, sizeof(start), &len) != 0) return nullptr;
    return start;
}

bool set_thread_start_address(void* addr) {
    using Sit = long(NTAPI*)(void*, unsigned long, void*, unsigned long);
    auto sit = reinterpret_cast<Sit>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationThread"));
    if (!sit) return false;
    return sit(GetCurrentThread(), 9, &addr, sizeof(addr)) == 0;
}

void tq_first_tick_probe() {
    void* start = thread_start_address();
    rbx::log::write("rbxexec: tq thread start=%p", start);

    wchar_t gate[8]{};
    if (GetEnvironmentVariableW(L"RBXEXEC_SPOOF", gate, 8) == 0) return;

    // A signed address that exists in every process. BaseThreadInitThunk is the
    // thunk every CreateThread thread runs before its start routine, so a thread
    // whose recorded start is this function is unremarkable.
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    void* fake = k32 ? (void*)GetProcAddress(k32, "BaseThreadInitThunk") : nullptr;
    if (!fake) return;
    bool ok = set_thread_start_address(fake);
    rbx::log::write("rbxexec: spoof start -> %p ok=%d readback=%p", fake, ok ? 1 : 0,
                    thread_start_address());
}

void CALLBACK tq_tick(PVOID, BOOLEAN) {
    if (g_tq_naked) {
        // Naked vehicle: no TLS block, no CRT, no log mutex, no GetEnvironment-
        // Variable - only an atomic increment and, every 100 ticks, one raw
        // WriteFile through the handle forensics opened at attach. This is the
        // experiment that separates "the tripwire is foreign code running at all"
        // from "the tripwire is something the CRT does on the way in".
        unsigned long long t = ++g_ticks;
        if (g_tq_stop && t >= g_tq_stop && !g_tq_stopped.exchange(true))
            DeleteTimerQueueTimer(g_tq, g_tq_timer, nullptr);
        if (!g_tq_noraw && t % 100 == 0) rbx::forensics::heartbeat(t);
        return;
    }

    // TLS before anything else, including the first thread_local read: this
    // thread belongs to ntdll's timer pool and has never run our code.
    tls_attach();
    if (g_tq_raw.fetch_add(1) == 0) tq_first_tick_probe();
    if (g_tq_noop) {
        // Control run: the callback exists only to prove it is still being
        // called. No pipe, no boot, no logging per tick.
        unsigned long long t = ++g_ticks;
        if (t == 1 || (t <= 200 ? (t % 50 == 0) : (t % 500 == 0)))
            rbx::log::write("rbxexec: noop tick %llu thread=%lu", t, GetCurrentThreadId());
        return;
    }
    int n = g_tq_raw.load();
    if (n <= 3) rbx::log::write("rbxexec: tq raw %d thread=%lu", n, GetCurrentThreadId());
    pump_from_hook(8);
    // Dense for the first 300 ticks: when a vehicle dies, the last number
    // written is the only evidence of where it stopped.
    if (g_ticks <= 300 && g_ticks % 20 == 0)
        rbx::log::write("rbxexec: tq tick %llu thread=%lu", g_ticks, GetCurrentThreadId());
    else if (g_ticks % 100 == 0)
        rbx::log::write("rbxexec: tq alive ticks=%llu thread=%lu", g_ticks, GetCurrentThreadId());
    if (g_ticks % 100 == 0) rbx::forensics::heartbeat(g_ticks);
}

bool arm_pump_tq() {
    wchar_t noop[8]{};
    g_tq_noop = GetEnvironmentVariableW(L"RBXEXEC_TQNOOP", noop, 8) > 0;
    wchar_t naked[8]{};
    g_tq_naked = GetEnvironmentVariableW(L"RBXEXEC_TQNAKED", naked, 8) > 0;

    // Period and lifetime are environment-tunable because the only way to tell
    // a wall-clock watchdog from a tick-counted one is to move the period and
    // watch where the death lands.
    wchar_t buf[16]{};
    if (GetEnvironmentVariableW(L"RBXEXEC_TQMS", buf, 16) > 0) {
        unsigned long ms = wcstoul(buf, nullptr, 10);
        if (ms >= 1 && ms <= 5000) g_tq_period = ms;
    }
    if (GetEnvironmentVariableW(L"RBXEXEC_TQSTOP", buf, 16) > 0)
        g_tq_stop = wcstoull(buf, nullptr, 10);
    if (g_tq_naked && GetEnvironmentVariableW(L"RBXEXEC_TQRAW", buf, 16) > 0) g_tq_noraw = true;
    if (g_tq_naked) {
        if (!rbx::forensics::open_log()) {
            rbx::log::write("rbxexec: naked tick has no log handle, falling back to noop");
            g_tq_naked = false;
        } else {
            rbx::log::write("rbxexec: naked timer vehicle (no TLS, no CRT in callback)");
        }
    }
    g_tq = CreateTimerQueue();
    if (!g_tq) {
        rbx::log::write("rbxexec: CreateTimerQueue failed (%lu)", GetLastError());
        return false;
    }
    if (!CreateTimerQueueTimer(&g_tq_timer, g_tq, &tq_tick, nullptr, 80, g_tq_period,
                               WT_EXECUTEINTIMERTHREAD)) {
        rbx::log::write("rbxexec: CreateTimerQueueTimer failed (%lu)", GetLastError());
        CloseHandle(g_tq);
        g_tq = nullptr;
        return false;
    }
    g_host_pump = true;
    rbx::log::write("rbxexec: pump armed on timer queue (timer thread, %lu ms, stop=%llu)",
                    g_tq_period, g_tq_stop);
    return true;
}

// Hook pump. Every timer vehicle measured so far stops being scheduled a few
// seconds in while the process keeps running, so the pipe goes silent with
// nobody servicing it. This vehicle creates no thread at all: it rides a
// function the client already calls thousands of times a second, so the work
// happens on a client-owned thread with a client return address underneath.
//
// The cost is that the detour must be re-entrancy safe (our own pipe code calls
// Sleep) and must not block: a 20 ms gate keeps it to one poll per frame.
// Owner thread, not a thread_local flag. A thread_local access compiles to a
// load through TEB->TlsStorage[_tls_index], and on a foreign thread that slot is
// null until tls_attach() has run there. Measured: the timer thread entered
// pump_from_hook, read t_in_pump through the null block, and the process died on
// an access violation at offset 0x4 of the TLS template. A thread id costs one
// GetCurrentThreadId and cannot fault.
std::atomic<unsigned long> g_pump_owner{0};
unsigned long long g_last_pump_ms = 0;
std::atomic<unsigned long long> g_last_veh_ms{0};

// Continue-handler pump. This client raises exceptions constantly - its own
// integrity probes show up in the forensics log as illegal instruction,
// breakpoint and single-step faults, dozens per second. A vectored continue
// handler runs on the faulting thread after the client's own handlers have
// decided to continue, with the client's frames still on the stack. That is a
// client-owned thread, at a point the client itself chose, and unlike a timer
// there is no object in the process for the protection to enumerate and cancel.
LONG CALLBACK pump_on_continue(EXCEPTION_POINTERS*) {
    if (!g_booted.load(std::memory_order_relaxed)) return EXCEPTION_CONTINUE_SEARCH;
    unsigned long long now = GetTickCount64();
    unsigned long long last = g_last_veh_ms.load(std::memory_order_relaxed);
    if (now - last < 20) return EXCEPTION_CONTINUE_SEARCH;
    if (!g_last_veh_ms.compare_exchange_strong(last, now))
        return EXCEPTION_CONTINUE_SEARCH;
    static std::atomic<unsigned long long> veh_hits{0};
    unsigned long long hit = veh_hits.fetch_add(1) + 1;
    if (hit <= 3 || hit % 200 == 0)
        rbx::log::write("rbxexec: veh pump hit %llu thread=%lu", hit, GetCurrentThreadId());
    pump_from_hook(1);
    return EXCEPTION_CONTINUE_SEARCH;
}

// Default on for a mapped image: a user-launched client cannot set
// RBXEXEC_VEH, and when a timer vehicle is cancelled seconds in this is the
// only pump left that runs on a thread the client already trusts.
bool arm_pump_veh() {
    wchar_t gate[8]{};
    DWORD gn = GetEnvironmentVariableW(L"RBXEXEC_VEH", gate, 8);
    if (gn > 0 && gate[0] == L'0') {
        rbx::log::write("rbxexec: vectored-handler pump disabled (RBXEXEC_VEH=0)");
        return false;
    }
    if (!AddVectoredContinueHandler(0, &pump_on_continue)) {
        rbx::log::write("rbxexec: AddVectoredContinueHandler failed (%lu)", GetLastError());
        return false;
    }
    rbx::log::write("rbxexec: pump armed on vectored continue handler");
    return true;
}

// Lease, not a latch. The first version used a boolean and the pump died for
// good the moment a vehicle was suspended while holding it - measured: ticks
// stopped at 300 and every later connect hung on an instance nobody serviced.
// A lease expires, and a takeover tells the pipe to rebuild its instance so two
// threads can never share the same state.
std::atomic<unsigned long long> g_pump_lease{0};
std::atomic<bool> g_pipe_stale{false};

bool take_lease() {
    unsigned long long now = GetTickCount64();
    unsigned long long prev = g_pump_lease.load(std::memory_order_relaxed);
    if (prev && now - prev < 250) return false;
    if (!g_pump_lease.compare_exchange_strong(prev, now)) return false;
    if (prev) g_pipe_stale.store(true);  // previous holder never released
    return true;
}

using SleepFn = void(WINAPI*)(DWORD);
using TickFn = ULONGLONG(WINAPI*)();
SleepFn g_orig_sleep = nullptr;
TickFn g_orig_tick = nullptr;

void pump_from_hook(int budget_ms) {
    // First statement in every vehicle: a thread that has never run our code has
    // no TLS block bound, and the next thread_local touched would fault.
    tls_attach();

    unsigned long me = GetCurrentThreadId();
    if (g_pump_owner.load(std::memory_order_relaxed) == me) return;  // re-entered
    if (!take_lease()) return;
    g_pump_owner.store(me, std::memory_order_relaxed);
    if (g_pipe_stale.exchange(false)) rbx::core::console::reset_instance();
    try {
        if (!g_booted.exchange(true)) {
            wchar_t gate[8]{};
            bool pump_only = GetEnvironmentVariableW(L"RBXEXEC_NOBOOT", gate, 8) > 0;
            rbx::log::write("rbxexec: hook tick on thread %lu - boot=%d", GetCurrentThreadId(),
                            pump_only ? 0 : 1);
            if (!pump_only) boot();
        } else {
            ++g_ticks;
        }
        // This vehicle rides Sleep/GetTickCount64, which the client calls thousands of
        // times a second. 1 ms keeps boot moving without ever becoming the reason a
        // frame is late: the detour runs on a client thread inside a client frame.
        drive(budget_ms);
    } catch (...) {
        // The vehicle is a detour inside a client API call. A C++ exception
        // crossing back into the engine terminates the process (exit 0xE06D7363),
        // so the pump absorbs it and reports once.
        static std::atomic<int> reported{0};
        if (reported.fetch_add(1) < 3)
            rbx::log::write("rbxexec: pump swallowed an exception on thread %lu",
                            GetCurrentThreadId());
    }
    g_pump_owner.store(0, std::memory_order_relaxed);
    g_pump_lease.store(0, std::memory_order_release);
}

void WINAPI detour_sleep(DWORD ms) {
    if (g_orig_sleep) g_orig_sleep(ms);
    DWORD now = (DWORD)GetTickCount();
    if (now - (DWORD)g_last_pump_ms >= 20) {
        g_last_pump_ms = now;
        pump_from_hook(1);
    }
}

ULONGLONG WINAPI detour_tick() {
    ULONGLONG v = g_orig_tick ? g_orig_tick() : GetTickCount64();
    DWORD now = (DWORD)v;
    if (now - (DWORD)g_last_pump_ms >= 20) {
        g_last_pump_ms = now;
        pump_from_hook(1);
    }
    return v;
}

bool g_hook_armed_once = false;

bool arm_pump_hook() {
    if (g_hook_armed_once) return true;
    g_hook_armed_once = true;
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (!k32) return false;
    int armed = 0;
    void* sleep_at = (void*)GetProcAddress(k32, "Sleep");
    if (sleep_at && rbx::hook::attach(sleep_at, (void*)&detour_sleep, (void**)&g_orig_sleep, "Sleep"))
        ++armed;
    void* tick_at = (void*)GetProcAddress(k32, "GetTickCount64");
    if (tick_at && rbx::hook::attach(tick_at, (void*)&detour_tick, (void**)&g_orig_tick,
                                "GetTickCount64"))
        ++armed;
    if (!armed) {
        rbx::log::write("rbxexec: hook pump could not attach any anchor");
        return false;
    }
    g_host_pump = true;
    rbx::log::write("rbxexec: pump armed on kernel32 hooks (%d anchor%s)", armed,
                    armed == 1 ? "" : "s");
    return true;
}

bool arm_pump_thread() {
    DWORD tid = 0;
    HANDLE h = CreateThread(nullptr, 0, &pump_thread, nullptr, 0, &tid);
    if (!h) {
        rbx::log::write("rbxexec: CreateThread failed (%lu)", GetLastError());
        return false;
    }
    CloseHandle(h);
    g_host_pump = true;  // this thread services the pipe; console starts no other
    rbx::log::write("rbxexec: pump thread armed (tid %lu)", tid);
    return true;
}

// The client's own mitigation policy decides which vehicles are possible at all.
// ACG (ProcessDynamicCodePolicy) is the one that matters: when it is on, no
// in-process path can turn a page executable - VirtualProtect returns 1655
// (ERROR_DYNAMIC_CODE_BLOCKED) - and every executable byte has to be prepared
// from outside, by the injector. That is a completely different design, so the
// policy is logged on every attach before anything else runs.
static void log_mitigations() {
    using Gpm = BOOL(WINAPI*)(HANDLE, PROCESS_MITIGATION_POLICY, PVOID, SIZE_T);
    auto gpm = reinterpret_cast<Gpm>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessMitigationPolicy"));
    if (!gpm) {
        rbx::log::write("rbxexec: GetProcessMitigationPolicy unavailable");
        return;
    }
    struct Row {
        PROCESS_MITIGATION_POLICY policy;
        const char* name;
    };
    static const Row kRows[] = {
        {ProcessDynamicCodePolicy, "dynamic-code"},   {ProcessControlFlowGuardPolicy, "cfg"},
        {ProcessSignaturePolicy, "signature"},        {ProcessImageLoadPolicy, "image-load"},
        {ProcessExtensionPointDisablePolicy, "ext-points"},
        {ProcessChildProcessPolicy, "child-process"}, {ProcessDEPPolicy, "dep"},
        {ProcessASLRPolicy, "aslr"},
    };
    for (auto& r : kRows) {
        DWORD v = 0;
        if (gpm(GetCurrentProcess(), r.policy, &v, sizeof(v)))
            rbx::log::write("rbxexec: mitigation %s=0x%lX", r.name, v);
        else
            rbx::log::write("rbxexec: mitigation %s=? (%lu)", r.name, GetLastError());
    }

    // One page of fresh RW memory, then ask for execute. This is the in-process
    // half of the ACG question; the injector answers the other half.
    void* page = VirtualAlloc(nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (page) {
        DWORD old = 0;
        BOOL ok = VirtualProtect(page, 0x1000, PAGE_EXECUTE_READ, &old);
        DWORD err = ok ? 0 : GetLastError();
        rbx::log::write("rbxexec: acg probe exec ok=%d err=%lu", ok ? 1 : 0, err);
        VirtualFree(page, 0, MEM_RELEASE);
    }

    // NOTE: do not VirtualProtect a page that contains live code here. Measured
    // 20:44 on this client: RX -> RW on the image's own page succeeded but the
    // RX restore failed with 1655, leaving the page non-executable and killing
    // DllMain with 0xC0000409 on the very next instruction. The injector does
    // the host-page swaps cross-process; the image never re-protects itself.
}

}  // namespace

extern "C" __declspec(dllexport) const char* rbxexec_version() { return "1.0.0"; }

// Host handoff. A process that created the lua_State itself (the offline
// harness, an embedded VM) knows where it is; boot does not, because a
// stack-allocated VM graph never appears in the target module's writable data
// and there is no safepoint to catch. The host calls this once after its state
// is live. The published C API is bound against the loaded modules, the
// executor installs on the offered state, and boot closes as complete.
extern "C" __declspec(dllexport) int rbxexec_capture_state(void* state) {
    tls_attach();
    return rbx::core::boot::adopt(state) ? 1 : 0;
}

// Deterministic kick for the injector: call the export on a hijacked thread and
// boot runs there instead of waiting for the first timer tick.
extern "C" __declspec(dllexport) void rbxexec_boot_now() {
    tls_attach();
    try {
        if (!g_booted.exchange(true)) boot();
        // A hijacked thread is a client thread; run one bounded slice and hand it
        // back rather than holding it for the whole boot.
        for (int i = 0; i < 64 && !rbx::core::boot::done(); ++i) drive(2);
    } catch (...) {
        rbx::log::write("rbxexec: entry boot swallowed an exception");
    }
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_self = module;
        g_mapped = !loader_knows_image(module);
        tls_attach();
        DisableThreadLibraryCalls(module);

        // Synchronous proof of entry: this line lands even if every thread
        // primitive the target offers is later denied.
        rbx::cfg::ensure_dirs();
        rbx::log::init(rbx::cfg::log_path());
        rbx::log::write("rbxexec: attach pid %lu (dll %p, mapped=%d)", GetCurrentProcessId(), module,
                        g_mapped ? 1 : 0);
        log_mitigations();

        // Dance mode: the injector restores the host's own bytes over this
        // image's pages through every gate scan. No vehicle that lives in this
        // image may stay registered while those pages are not ours.
        const bool dance = g_mapped && rbx::core::cave::dance_mode();
        if (dance) rbx::log::write("rbxexec: dance mode - image-resident vehicles disabled");

        {
            wchar_t g[8]{};
            if (GetEnvironmentVariableW(L"RBXEXEC_DIAG", g, 8) > 0 && !dance) {
                AddVectoredExceptionHandler(1, diag_handler);
                rbx::log::write("diag: veh installed");
            }
        }

        // Forensics goes in before any pump exists: a run with RBXEXEC_NOBOOT=1
        // never reaches boot stage 6, and those are exactly the runs where the
        // crash record matters most. The flag file exists because a user-launched
        // client never inherits the loader's environment.
        {
            wchar_t gate[8]{};
            bool on = GetEnvironmentVariableW(L"RBXEXEC_FORENSICS", gate, 8) > 0;
            if (!on) {
                wchar_t dir[MAX_PATH]{};
                DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
                if (n && n < MAX_PATH - 32) {
                    std::wstring p = std::wstring(dir, n) + L"\\rbxexec\\forensics.flag";
                    on = GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
                }
            }
            if (on && dance) {
                rbx::log::write("rbxexec: forensics skipped (dance mode)");
            } else if (on) {
                rbx::forensics::install();
                rbx::log::write("rbxexec: forensics armed at attach");
            }
        }

        bool mapped = g_mapped;

        // Pipe experiments. A protection that watches the object namespace sees
        // the pipe first - before any script runs - so both the name and the
        // presence of the server are testable dimensions.
        {
            wchar_t off[8]{};
            if (GetEnvironmentVariableW(L"RBXEXEC_NOPIPE", off, 8) > 0) {
                rbx::core::console::set_pipe_enabled(false);
                rbx::log::write("rbxexec: pipe server disabled (RBXEXEC_NOPIPE)");
            }
            wchar_t pname[128]{};
            if (GetEnvironmentVariableW(L"RBXEXEC_PIPE", pname, 128) > 0) {
                rbx::core::console::set_pipe_name(pname);
                rbx::log::write("rbxexec: pipe name %ls", pname);
            }
        }

        // RBXEXEC_PUMP overrides the choice; handy for A/B testing the two
        // vehicles without a rebuild. "none" arms nothing at all: entry runs,
        // no thread, no timer, no pipe. It is the control that says whether the
        // client reacts to the image itself or to a vehicle.
        wchar_t mode[16]{};
        GetEnvironmentVariableW(L"RBXEXEC_PUMP", mode, 16);
        bool force_thread = _wcsicmp(mode, L"thread") == 0;
        bool force_timer = _wcsicmp(mode, L"timer") == 0;
        bool force_tq = _wcsicmp(mode, L"tq") == 0;
        bool force_veh = _wcsicmp(mode, L"veh") == 0;
        if (_wcsicmp(mode, L"none") == 0) {
            rbx::log::write("rbxexec: pump disabled (RBXEXEC_PUMP=none)");
            // Control mode still needs one client-owned thread to run boot, or
            // nothing installs and the run proves only that the image can sit in
            // memory. The entry thread is client-owned: boot here, bounded, then
            // hand it back. Nothing of ours ticks again - no timer, no helper
            // thread, no vectored handler - so the only vehicle left is the
            // postresume callback, which is the thing under test.
            if (mapped) {
                try {
                    if (!g_booted.exchange(true)) boot();
                    for (int i = 0; i < 512 && !rbx::core::boot::done(); ++i) drive(2);
                    rbx::log::write("rbxexec: entry boot done=%d stage=%s",
                                    rbx::core::boot::done() ? 1 : 0,
                                    rbx::core::boot::stage_name());
                } catch (...) {
                    rbx::log::write("rbxexec: entry boot swallowed an exception");
                }
            }
            return TRUE;
        }
        if (force_tq && !mapped) {
            // Same vehicle, loader-known image: the timer thread exists in a
            // process whose image the loader already accepted. If the client
            // kills only mapped-image timers, this run stays alive.
            rbx::log::write("rbxexec: tq requested on a loader-known image");
        }

        // Every mapped image gets the exception-driven vehicle. It costs one
        // handler entry and it is the only pump that runs on a thread the client
        // already trusts, so a cancelled timer no longer means a dead pipe. It
        // goes in before the cave block because a successful cave arm returns.
        if (mapped && !dance) arm_pump_veh();

        // Stub-in-a-signed-module: the callback address resolves into a loaded
        // system DLL instead of the mapped image. Same timer, same thread, one
        // variable changed - the address the protection looks at.
        //
        // Measured on 0.751: a timer callback whose address is inside the mapped
        // image is terminated 6-11 s after it starts firing. A user-launched
        // client never inherits RBXEXEC_CAVE, so for a mapped image with no
        // explicit RBXEXEC_PUMP override the cave.txt the injector prepared is
        // the default vehicle; arm() rejects a cave belonging to another pid.
        {
            wchar_t cavemode[8]{};
            bool env_cave = GetEnvironmentVariableW(L"RBXEXEC_CAVE", cavemode, 8) > 0;
            bool auto_cave = mapped && mode[0] == 0 && !force_tq && !force_timer &&
                             !force_thread && !force_veh;
            if (env_cave || auto_cave) {
                if (rbx::core::cave::arm()) return TRUE;
                if (env_cave)
                    rbx::log::write("rbxexec: cave vehicle refused, falling through");
            }
        }

        // VEH-only: the handler runs on client-owned threads at the client's own
        // exception sites, so it needs a first kick - nothing else will call
        // drive() and the boot state machine would never leave stage 0.
        if (force_veh) {
            if (!g_booted.exchange(true)) {
                wchar_t gate[8]{};
                bool pump_only = GetEnvironmentVariableW(L"RBXEXEC_NOBOOT", gate, 8) > 0;
                if (!pump_only) boot();
                drive(2);
            }
            return TRUE;
        }

        // A loader-registered image keeps a real thread. A mapped image does not:
        // CreateThread succeeds, the handle is valid, and the thread is never
        // scheduled (verified - "pump thread armed" logs, "pump thread up" never
        // does).
        //
        // A mapped image gets the timer queue: an ntdll-owned thread whose start
        // address lives in a signed module, so the client's thread filter has
        // nothing to reject. The window timer stays available as
        // RBXEXEC_PUMP=timer, but on a headless client it stops firing ~1.5 s in
        // and every later connect hangs on a pipe nobody services.
        if (force_thread || (!mapped && !force_timer && !force_tq)) {
            if (arm_pump_thread()) return TRUE;
            rbx::log::write("rbxexec: thread pump refused, trying the timer queue");
        }
        if (_wcsicmp(mode, L"hook") == 0) {
            // Hook-only mode: MinHook first, then ride the client's own calls.
            // No timer, no thread - the vehicle with the smallest footprint.
            if (rbx::hook::init() && arm_pump_hook()) return TRUE;
            rbx::log::write("rbxexec: hook pump refused, falling back");
        }
        if (force_timer) {
            if (arm_pump()) return TRUE;
            rbx::log::write("rbxexec: window timer refused, trying the timer queue");
        }
        if (arm_pump_tq()) return TRUE;
        if (!force_timer && arm_pump()) return TRUE;

        rbx::log::write("rbxexec: falling back to pool work item");
        if (!QueueUserWorkItem(&boot_work, nullptr,
                               WT_EXECUTEDEFAULT | WT_EXECUTELONGFUNCTION))
            rbx::log::write("rbxexec: QueueUserWorkItem failed (%lu)", GetLastError());
    } else if (reason == DLL_PROCESS_DETACH) {
        rbx::log::write("rbxexec: DLL_PROCESS_DETACH");
        rbx::log::shutdown();
    }
    return TRUE;
}

// Module-resident thunk target. The injector writes a 12-byte stub into a signed
// module's padding - mov rax, <this function>; jmp rax - and arms the timer with
// the stub, so the timer object records a module address while the work still
// runs from the mapped image. Signature matches WAITORTIMERCALLBACK.
static std::atomic<unsigned long long> g_cave_ticks{0};

extern "C" __declspec(dllexport) void CALLBACK rbx_tq_entry(void*, unsigned char) {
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

    wchar_t noop[8]{};
    if (GetEnvironmentVariableW(L"RBXEXEC_TQNOOP", noop, 8) > 0) {
        ++g_cave_ticks;
        return;
    }
    pump_from_hook(8);
    unsigned long long t = ++g_cave_ticks;
    if (t <= 3 || t % 50 == 0) {
        unsigned long long post = g_postresume_calls.load(std::memory_order_relaxed);
        uintptr_t box = rbx::core::cave::dance_box();
        unsigned long parked = 0;
        unsigned long long active = 0;
        volatile LONG* infl = rbx::core::cave::dance_inflight();
        if (box) {
            parked = *reinterpret_cast<volatile unsigned long*>(box);
            active = *reinterpret_cast<volatile unsigned long long*>(box + 0x10);
        }
        rbx::log::write(
            "rbxexec: cave pump %llu ticks thread=%lu post=%llu parked=%lu active=%llx "
            "inflight=%ld",
            t, GetCurrentThreadId(), post, parked, active,
            infl ? static_cast<long>(*infl) : -1L);
    }
}

// Control export: a timer callback with no calls, so the only foreign thing on
// the thread is the instruction pointer itself - no mapped return address is
// ever pushed on the stack. Separates "RIP outside a module" from "foreign
// return address on the stack".
extern "C" __declspec(dllexport) void CALLBACK rbx_tq_nop(void*, unsigned char) {
    ++g_cave_ticks;
}
