// file: injector/main.cpp - rbxexec loader
// rbxexec — author: ＳＵＫＵＮＡ
//
// Methods:
//   map      manual-map rbxexec.dll into the target: sections, relocations,
//            imports resolved against the target's own modules, entry point
//            called through a hijacked thread. No LoadLibrary, no module-list
//            entry, so a protected client has nothing new to enumerate.
//   thread   CreateRemoteThread(LoadLibraryExW)          (blocked on Hyperion)
//   rtl      RtlCreateUserThread(LoadLibraryW)           (blocked on Hyperion)
//   apc      QueueUserAPC + NtAlertThread                (blocked on Hyperion)
//
//   rbxinject --name RobloxPlayerBeta.exe
//   rbxinject --pid 1234 --method map --dll path\rbxexec.dll
//   rbxinject --list
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

// Set by --dry: map the image, resolve everything, never call the entry point.
bool g_dry = false;
bool g_cave_only = false;
bool g_cave = false;
bool g_cave_jump = false;
bool g_no_cave = false;
unsigned long long g_watch_ms = 0;  // --watch <ms>: report the exit code if the target dies
bool g_fake_mod = false;
bool g_stomp = false;
bool g_stomp_text = false;
bool g_poke_text = false;
std::wstring g_write_probe;        // --write-probe <mode>: stomp-write isolation, no code
size_t g_write_probe_size = 0;     // --probe-size <hex>: bytes for --write-probe
uintptr_t g_write_probe_rva = 0;   // --probe-rva <hex>: force the write RVA in the host
bool g_write_probe_rva_set = false;
uintptr_t g_write_probe_rva2 = 0;  // --probe-rva2 <hex>: optional second range
bool g_write_probe_rva2_set = false;
size_t g_write_probe_size2 = 0;    // --probe-size2 <hex>
int g_write_probe_fill = -1;       // --probe-fill <hexbyte>: constant fill instead of image bytes
double g_probe_restore_at = -1.0;  // --probe-restore-at <sec>: target uptime to restore disk-original bytes
double g_probe_reapply_at = -1.0;  // --probe-reapply-at <sec>: target uptime to reapply the probe fill
bool g_scan_sig = false;
bool g_patch_rva = false;
uintptr_t g_patch_rva_at = 0;
std::vector<uint8_t> g_patch_rva_bytes;
std::wstring g_stomp_mod;
std::string g_cave_export = "rbx_tq_entry";
// --state <hex>: use this lua_State instead of sweeping (skips the 5 s scan).
uint64_t g_force_state = 0;
// --dance: park-aware cave stubs plus a resident controller that restores the
// host module's original pages through each ~48.2 s gate scan.
bool g_dance = false;
double g_gate_first = 50.95;   // --gate-first <sec>  gate 1 dump time (uptime)
double g_gate_period = 48.2;   // --gate-period <sec> gate interval
double g_dance_lead = 10.0;    // --dance-lead <sec>  park starts this long before gate
double g_dance_hold = 2.0;     // --dance-hold <sec>  stay parked this long after gate

// Dance mailbox layout: one PAGE_READWRITE page allocated in the target. Both
// cave stubs read it before touching mapped code; the injector flips parked=1
// and waits for inflight==0 before restoring host pages.
constexpr size_t kBoxParked = 0x00;         // u32 parked flag
constexpr size_t kBoxInflight = 0x04;       // u32 mapped entries in flight
constexpr size_t kBoxActiveTq = 0x08;       // u64 rbx_tq_entry (injector)
constexpr size_t kBoxActivePr = 0x10;       // u64 postresume_hook (sched::start)
constexpr size_t kBoxParkedPr = 0x18;       // u64 g_prev_postresume (sched::start)
constexpr size_t kBoxParkedTqTicks = 0x20;  // u64 timer ticks handled while parked
constexpr size_t kBoxParkedPrEvents = 0x28; // u64 postresume calls handled while parked

void report_token(HANDLE proc);

// ---------------------------------------------------------------- processes
struct Target {
    DWORD pid = 0;
    std::wstring name;
};

std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

std::wstring exe_dir() {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path, n);
    auto slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? s : s.substr(0, slash);
}

std::vector<Target> processes() {
    std::vector<Target> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            Target t;
            t.pid = pe.th32ProcessID;
            t.name = pe.szExeFile;
            out.push_back(std::move(t));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return out;
}

DWORD find_by_name(const std::wstring& name) {
    std::wstring want = lower(name);
    for (auto& t : processes()) {
        if (lower(t.name) == want) return t.pid;
    }
    return 0;
}

void enable_debug_privilege() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token))
        return;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    if (LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &tp.Privileges[0].Luid))
        AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
    CloseHandle(token);
}

struct ModuleRef {
    uintptr_t base = 0;
    std::wstring path;
};

ModuleRef module_in(DWORD pid, const std::wstring& leaf) {
    ModuleRef found;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return found;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (lower(me.szModule) == lower(leaf)) {
                found.base = (uintptr_t)me.modBaseAddr;
                found.path = me.szExePath;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return found;
}

// ---------------------------------------------------------------- hijack core
// NtContinue number from the local ntdll stub; the target runs the same OS.
uint32_t nt_ssn(const char* name) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    const uint8_t* p = (const uint8_t*)GetProcAddress(ntdll, name);
    if (!p) return 0;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
        return *(const uint32_t*)(p + 4);
    return 0;
}

struct Code {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back((uint8_t)(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back((uint8_t)(v >> (8 * i)));
    }
    void mov_rax(uint64_t v) { u8(0x48); u8(0xB8); u64(v); }
    void mov_rcx(uint64_t v) { u8(0x48); u8(0xB9); u64(v); }
    void mov_r10(uint64_t v) { u8(0x49); u8(0xBA); u64(v); }
    void mov_eax(uint32_t v) { u8(0xB8); u32(v); }
    void mov_edx(uint32_t v) { u8(0xBA); u32(v); }
    void xor_edx() { u8(0x31); u8(0xD2); }
    void xor_r8d() { u8(0x45); u8(0x31); u8(0xC0); }
    void call_rax() { u8(0xFF); u8(0xD0); }
    void syscall() { u8(0x0F); u8(0x05); }
    void int3() { u8(0xCC); }
};

// call entry(base, DLL_PROCESS_ATTACH, nullptr) ; NtContinue(ctx, FALSE)
std::vector<uint8_t> entry_stub(uint64_t base, uint64_t entry, uint64_t ctx, uint32_t ssn) {
    Code c;
    c.mov_rcx(base);
    c.mov_edx(1);  // DLL_PROCESS_ATTACH
    c.xor_r8d();
    c.mov_rax(entry);
    c.call_rax();
    c.mov_r10(ctx);
    c.xor_edx();
    c.mov_eax(ssn);
    c.syscall();
    c.int3();
    return c.b;
}

void* xalloc(HANDLE proc, size_t n, DWORD prot) {
    return VirtualAllocEx(proc, nullptr, n, MEM_COMMIT | MEM_RESERVE, prot);
}
bool xwrite(HANDLE proc, void* dst, const void* src, size_t n) {
    return WriteProcessMemory(proc, dst, src, n, nullptr) != FALSE;
}
void xfree(HANDLE proc, void* p) {
    if (p) VirtualFreeEx(proc, p, 0, MEM_RELEASE);
}

// Allocate one page inside +/- max_disp of both a and b. The parked-aware
// stubs address their mailbox with a 32-bit RIP-relative displacement, so the
// page must live within 2 GB of the stub modules. VirtualAllocEx(nullptr, ...)
// lands anywhere in the process, so walk the target's free regions and take
// the first one that fits.
void* xalloc_near(HANDLE proc, uintptr_t a, uintptr_t b, size_t n, DWORD prot,
                  uintptr_t max_disp = 0x70000000ull) {
    const uintptr_t amin = a < b ? a : b;
    const uintptr_t amax = a < b ? b : a;
    int64_t lo64 = (int64_t)amin - (int64_t)max_disp;
    int64_t hi64 = (int64_t)amax + (int64_t)max_disp;
    if (lo64 < 0x10000) lo64 = 0x10000;
    if (hi64 > 0x7FFFFFFEFFFFll) hi64 = 0x7FFFFFFEFFFFll;
    uintptr_t lo = ((uintptr_t)lo64 + 0xFFFF) & ~(uintptr_t)0xFFFF;
    uintptr_t hi = (uintptr_t)hi64;

    auto fits = [&](uintptr_t p) {
        auto ok = [&](uintptr_t t) {
            const int64_t d = (int64_t)p - (int64_t)t;
            return d >= -(int64_t)max_disp && d <= (int64_t)max_disp;
        };
        return ok(a) && ok(b);
    };

    for (uintptr_t cur = lo; cur < hi;) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(proc, (void*)cur, &mbi, sizeof(mbi))) break;
        const uintptr_t base = (uintptr_t)mbi.BaseAddress;
        const uintptr_t end = base + mbi.RegionSize;
        if (end <= cur) break;
        if (mbi.State == MEM_FREE) {
            uintptr_t cand = (cur + 0xFFFF) & ~(uintptr_t)0xFFFF;
            if (cand < base) cand = (base + 0xFFFF) & ~(uintptr_t)0xFFFF;
            if (cand >= base && cand + n <= end && cand + n <= hi && fits(cand)) {
                void* p = VirtualAllocEx(proc, (void*)cand, n, MEM_COMMIT | MEM_RESERVE, prot);
                if (p && fits((uintptr_t)p)) return p;
                if (p) VirtualFreeEx(proc, p, 0, MEM_RELEASE);
            }
        }
        cur = end;
    }

    // Fallback: a few direct hints relative to the first stub.
    static const int64_t kOffs[] = {0x08000000, -0x08000000, 0x10000000, -0x10000000,
                                    0x20000000, -0x20000000, 0x30000000, -0x30000000};
    for (int64_t off : kOffs) {
        const int64_t h = (int64_t)a + off;
        if (h < 0x10000 || h > 0x7FFFFFFEFFFFll) continue;
        uintptr_t hint = ((uintptr_t)h) & ~(uintptr_t)0xFFFF;
        if (!fits(hint)) continue;
        void* p = VirtualAllocEx(proc, (void*)hint, n, MEM_COMMIT | MEM_RESERVE, prot);
        if (p && fits((uintptr_t)p)) return p;
        if (p) VirtualFreeEx(proc, p, 0, MEM_RELEASE);
    }
    return nullptr;
}

typedef LONG NTSTATUS;
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UStr;
typedef struct {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} Cid;
typedef struct {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    Cid ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
    ULONG Pad;
} SThread;
typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UStr ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
    SThread Threads[1];
} SProcess;
typedef NTSTATUS(NTAPI* PFN_QSI)(ULONG, PVOID, ULONG, PULONG);

DWORD pick_waiting_thread(DWORD pid) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qsi = ntdll ? (PFN_QSI)GetProcAddress(ntdll, "NtQuerySystemInformation") : nullptr;
    if (!qsi) return 0;

    ULONG size = 1u << 20;
    std::vector<uint8_t> buf;
    NTSTATUS st = -1;
    for (int i = 0; i < 8; ++i) {
        buf.resize(size);
        st = qsi(5, buf.data(), size, &size);
        if (st == 0) break;
        size *= 2;
    }
    if (st != 0) return 0;

    uint8_t* p = buf.data();
    for (;;) {
        auto* sp = (SProcess*)p;
        if ((DWORD)(uintptr_t)sp->UniqueProcessId == pid) {
            DWORD best = 0;
            ULONG best_wait = 0;
            for (ULONG i = 0; i < sp->NumberOfThreads; ++i) {
                SThread& t = sp->Threads[i];
                if (t.ThreadState != 5) continue;
                if (t.WaitTime >= best_wait) {
                    best_wait = t.WaitTime;
                    best = (DWORD)(uintptr_t)t.ClientId.UniqueThread;
                }
            }
            return best;
        }
        if (!sp->NextEntryOffset) break;
        p += sp->NextEntryOffset;
    }
    return 0;
}

// Entry-thread choice. The longest-waiting thread is a good default, but the
// safest place to borrow a stack is a thread parked in the window message loop:
// it holds no loader or heap lock, and its stack is shallow. System DLL bases
// are per-boot, so the same user32/win32u range is valid in both processes.
// ---------------------------------------------------------------- thread survey
// Which thread is actually running the VM? On a live game the state's main thread
// never returns to its base CallInfo, so a call from an unrelated pool worker is a
// data race against the engine's own script thread. The VM thread is found by RIP:
// it is the one sitting inside the client's Lua code, not in a wait.
struct ThreadRip {
    DWORD tid = 0;
    uintptr_t rip = 0;
    uintptr_t rsp = 0;
};

struct ModRange {
    uintptr_t base = 0;
    uintptr_t end = 0;
    std::wstring leaf;
};

std::vector<ModRange> module_ranges(DWORD pid) {
    std::vector<ModRange> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModRange r;
            r.base = (uintptr_t)me.modBaseAddr;
            r.end = r.base + me.modBaseSize;
            r.leaf = me.szModule;
            out.push_back(r);
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

std::wstring where_in(const std::vector<ModRange>& mods, uintptr_t addr) {
    for (auto& m : mods) {
        if (addr >= m.base && addr < m.end) {
            wchar_t b[160];
            swprintf_s(b, L"%ls+0x%llX", m.leaf.c_str(), (unsigned long long)(addr - m.base));
            return b;
        }
    }
    return L"<unmapped>";
}

std::vector<ThreadRip> thread_rips(DWORD pid) {
    std::vector<ThreadRip> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return out;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    if (Thread32First(snap, &te)) {
        do {
            if (te.th32OwnerProcessID != pid) continue;
            HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT |
                                       THREAD_QUERY_INFORMATION,
                                   FALSE, te.th32ThreadID);
            if (!th) continue;
            if (SuspendThread(th) == (DWORD)-1) {
                CloseHandle(th);
                continue;
            }
            CONTEXT c{};
            c.ContextFlags = CONTEXT_CONTROL;
            if (GetThreadContext(th, &c)) {
                ThreadRip t;
                t.tid = te.th32ThreadID;
                t.rip = (uintptr_t)c.Rip;
                t.rsp = (uintptr_t)c.Rsp;
                out.push_back(t);
            }
            ResumeThread(th);
            CloseHandle(th);
        } while (Thread32Next(snap, &te));
    }
    CloseHandle(snap);
    return out;
}

// The thread that is inside the client's Lua code right now. On a live game this
// is the only legal place to run a call: the state's main thread never returns to
// its base CallInfo, so any other thread would be racing the engine for the same
// lua_State. The Lua cluster in this build sits just under image+0x2550000, and a
// thread with RIP in that band is executing the VM, not waiting.
DWORD pick_vm_thread(DWORD pid, uintptr_t image_base) {
    std::vector<ThreadRip> rs = thread_rips(pid);
    for (auto& t : rs) {
        uintptr_t off = t.rip - image_base;
        if (t.rip >= image_base && off >= 0x2400000 && off < 0x2600000) return t.tid;
    }
    return 0;
}

DWORD pick_entry_thread(HANDLE proc, DWORD pid) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qsi = ntdll ? (PFN_QSI)GetProcAddress(ntdll, "NtQuerySystemInformation") : nullptr;
    if (!qsi) return 0;

    ULONG size = 1u << 20;
    std::vector<uint8_t> buf;
    NTSTATUS st = -1;
    for (int i = 0; i < 8; ++i) {
        buf.resize(size);
        st = qsi(5, buf.data(), size, &size);
        if (st == 0) break;
        size *= 2;
    }
    if (st != 0) return 0;

    struct Cand {
        ULONG wait;
        DWORD tid;
    };
    std::vector<Cand> cands;

    uint8_t* p = buf.data();
    for (;;) {
        auto* sp = (SProcess*)p;
        if ((DWORD)(uintptr_t)sp->UniqueProcessId == pid) {
            for (ULONG i = 0; i < sp->NumberOfThreads; ++i) {
                SThread& t = sp->Threads[i];
                if (t.ThreadState != 5) continue;
                cands.push_back({t.WaitTime, (DWORD)(uintptr_t)t.ClientId.UniqueThread});
            }
            break;
        }
        if (!sp->NextEntryOffset) break;
        p += sp->NextEntryOffset;
    }
    if (cands.empty()) return 0;
    std::sort(cands.begin(), cands.end(),
              [](const Cand& a, const Cand& b) { return a.wait > b.wait; });

    auto base_of = [](const wchar_t* name) { return (uintptr_t)GetModuleHandleW(name); };
    uintptr_t u32 = base_of(L"user32.dll");
    uintptr_t w32u = base_of(L"win32u.dll");
    uintptr_t ntd = base_of(L"ntdll.dll");
    auto inside = [](uintptr_t addr, uintptr_t base) {
        return base && addr >= base && addr < base + 0x300000;
    };

    // Which thread to take matters more than what to run on it.
    //
    // The old policy picked the longest-waiting thread that had user32/win32u
    // frames - that is the window message loop by construction, and a client
    // whose message loop never returns terminates itself inside ~35 s. Measured
    // with a 14-byte counter stub as the payload, so the payload was not the
    // cause: three separate runs, 35.1 s / 40.1 s window, stub or full boot.
    //
    // The expendable threads are ntdll's thread-pool workers: the pool notices a
    // worker has stopped answering and starts another, while the thread we took
    // keeps running our code. So: never an address on a user32/win32u frame,
    // prefer a stack that bottoms out in ntdll, and only fall back to anything
    // else when no pool worker is waiting.
    DWORD fallback = 0;
    for (size_t k = 0; k < cands.size() && k < 24; ++k) {
        HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, cands[k].tid);
        if (!th) continue;
        if (SuspendThread(th) == (DWORD)-1) {
            CloseHandle(th);
            continue;
        }
        CONTEXT c{};
        c.ContextFlags = CONTEXT_FULL;
        bool ok = GetThreadContext(th, &c) != FALSE;
        ResumeThread(th);
        CloseHandle(th);
        if (!ok) continue;
        uint64_t frames[16]{};
        SIZE_T got = 0;
        if (!ReadProcessMemory(proc, (void*)(uintptr_t)c.Rsp, frames, sizeof(frames), &got))
            continue;

        bool ui = false, pool = false;
        for (size_t f = 0; f < got / sizeof(uint64_t); ++f) {
            uintptr_t a = (uintptr_t)frames[f];
            if (inside(a, u32) || inside(a, w32u)) ui = true;
            if (inside(a, ntd)) pool = true;
        }
        if (ui) continue;  // message loop: not ours to take
        if (!fallback) fallback = cands[k].tid;
        if (pool) {
            wprintf(L"  entry thread: tid %lu from the ntdll pool (wait %lu ms)\n",
                    (unsigned long)cands[k].tid, (unsigned long)cands[k].wait);
            return cands[k].tid;
        }
    }
    if (fallback) {
        wprintf(L"  entry thread: tid %lu, no pool worker waiting\n", (unsigned long)fallback);
        return fallback;
    }
    wprintf(L"  entry thread: every candidate is a UI thread, taking %lu anyway\n",
            (unsigned long)cands[0].tid);
    return cands[0].tid;
}

struct HijackResult {
    bool context_set = false;
    bool resumed = false;
    DWORD last_error = 0;
    void* stub = nullptr;
};HijackResult hijack_into(HANDLE proc, DWORD tid, const std::vector<uint8_t>& code,
                         void* ctx_remote, void* stack_top, bool already_suspended = false) {
    HijackResult r;
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                               THREAD_QUERY_INFORMATION,
                           FALSE, tid);
    if (!th) {
        r.last_error = GetLastError();
        return r;
    }
    if (!already_suspended && SuspendThread(th) == (DWORD)-1) {
        r.last_error = GetLastError();
        CloseHandle(th);
        return r;
    }
    CONTEXT c{};
    c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &c)) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    if (!xwrite(proc, ctx_remote, &c, sizeof(c))) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    r.stub = xalloc(proc, 0x1000, PAGE_EXECUTE_READWRITE);
    if (!r.stub || !xwrite(proc, r.stub, code.data(), code.size())) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    CONTEXT n = c;
    n.Rip = (DWORD64)(uintptr_t)r.stub;
    DWORD64 sp;
    if (stack_top) {
        sp = (DWORD64)(uintptr_t)stack_top;
    } else {
        // Run on the thread's own stack. A fresh VirtualAllocEx stack looks fine
        // until the CRT's stack probes consult the TEB stack limits and fault -
        // measured as "target died during entry init" one second in. 0x200 bytes
        // below RSP stays inside the committed stack and keeps 16-byte alignment.
        sp = (c.Rsp - 0x200) & ~(DWORD64)0xF;
        uint64_t zero = 0;
        xwrite(proc, (void*)(uintptr_t)sp, &zero, sizeof(zero));
    }
    n.Rsp = sp;
    if (!SetThreadContext(th, &n)) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    r.context_set = true;
    if (!already_suspended) ResumeThread(th);
    r.resumed = !already_suspended;
    CloseHandle(th);
    return r;
}

// ---------------------------------------------------------------- pe mapper
struct LocalModule {
    uintptr_t base = 0;
    size_t size = 0;
    std::wstring leaf;
};

std::vector<LocalModule> local_modules() {
    std::vector<LocalModule> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            LocalModule m;
            m.base = (uintptr_t)me.modBaseAddr;
            m.size = me.modBaseSize;
            m.leaf = me.szModule;
            out.push_back(std::move(m));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

const LocalModule* containing(const std::vector<LocalModule>& mods, uintptr_t addr) {
    for (auto& m : mods) {
        if (addr >= m.base && addr < m.base + m.size) return &m;
    }
    return nullptr;
}

std::vector<uint8_t> read_file(const std::wstring& path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

bool image_from_file(const std::vector<uint8_t>& file, std::vector<uint8_t>& image,
                     PIMAGE_NT_HEADERS64& nt) {
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = (PIMAGE_DOS_HEADER)file.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size())
        return false;
    nt = (PIMAGE_NT_HEADERS64)(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    image.assign(nt->OptionalHeader.SizeOfImage, 0);
    if (nt->OptionalHeader.SizeOfHeaders > image.size()) return false;
    memcpy(image.data(), file.data(), nt->OptionalHeader.SizeOfHeaders);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (!sec[i].SizeOfRawData || !sec[i].PointerToRawData) continue;
        size_t n = sec[i].SizeOfRawData;
        if (sec[i].Misc.VirtualSize) n = std::min<size_t>(n, sec[i].Misc.VirtualSize);
        size_t off = sec[i].VirtualAddress;
        if (off >= image.size()) continue;
        n = std::min(n, image.size() - off);
        if (sec[i].PointerToRawData + n > file.size()) continue;
        memcpy(image.data() + off, file.data() + sec[i].PointerToRawData, n);
    }
    return true;
}

bool relocate(std::vector<uint8_t>& image, PIMAGE_NT_HEADERS64 nt, uint64_t delta) {
    if (!delta) return true;
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!dir.VirtualAddress || !dir.Size) return true;
    if ((size_t)dir.VirtualAddress + dir.Size > image.size()) return false;

    uint8_t* p = image.data() + dir.VirtualAddress;
    uint8_t* end = p + dir.Size;
    while (p + sizeof(IMAGE_BASE_RELOCATION) <= end) {
        auto* block = (PIMAGE_BASE_RELOCATION)p;
        if (!block->SizeOfBlock) break;
        if (p + block->SizeOfBlock > end) break;
        size_t count = (block->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto* entries = (WORD*)(p + sizeof(IMAGE_BASE_RELOCATION));
        for (size_t i = 0; i < count; ++i) {
            WORD e = entries[i];
            WORD type = e >> 12;
            WORD off = e & 0x0FFF;
            size_t at = (size_t)block->VirtualAddress + off;
            if (type == IMAGE_REL_BASED_ABSOLUTE) continue;
            if (at + 8 > image.size()) return false;
            if (type == IMAGE_REL_BASED_DIR64) {
                *(uint64_t*)(image.data() + at) += delta;
            } else if (type == IMAGE_REL_BASED_HIGHLOW) {
                *(uint32_t*)(image.data() + at) += (uint32_t)delta;
            } else {
                wprintf(L"unsupported relocation type %u\n", type);
                return false;
            }
        }
        p += block->SizeOfBlock;
    }
    return true;
}

// RVA -> raw file offset through the section table. The import descriptor
// lives at the image RVA, but its name/name-thunk strings must be read from
// the file at the mapped raw offset, not at the RVA itself.
size_t rva_to_file(const std::vector<uint8_t>& file, PIMAGE_NT_HEADERS64 nt, uint32_t rva) {
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        uint32_t va = sec[i].VirtualAddress;
        uint32_t span = std::max<uint32_t>(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (rva < va || rva >= va + span) continue;
        uint32_t delta = rva - va;
        if (delta >= sec[i].SizeOfRawData) return SIZE_MAX;
        size_t off = (size_t)sec[i].PointerToRawData + delta;
        return off < file.size() ? off : SIZE_MAX;
    }
    if (rva < nt->OptionalHeader.SizeOfHeaders && rva < file.size()) return rva;
    return SIZE_MAX;
}

// Read the target's export table over the wire. Forwarded exports ("DLL.Name")
// are followed into the owning module in the same process, so a local forwarder
// like user32!SetWindowLongPtrW -> win32u never breaks the mapping.
bool rp(HANDLE proc, uintptr_t addr, void* out, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(proc, reinterpret_cast<LPCVOID>(addr), out, n, &got) && got == n;
}

uintptr_t remote_export(HANDLE proc, uintptr_t base, const char* name, WORD ordinal, int depth = 0);

// Module lookup with API-set indirection: names like
// api-ms-win-core-synch-l1-2-0.dll never appear in a module list, but the local
// loader resolves them to the real host module, which the target also has.
ModuleRef resolve_module(DWORD pid, const std::wstring& leaf) {
    ModuleRef rm = module_in(pid, leaf);
    if (rm.base) return rm;

    std::string narrow(leaf.begin(), leaf.end());
    HMODULE local = GetModuleHandleA(narrow.c_str());
    if (!local) local = LoadLibraryA(narrow.c_str());
    if (!local) return {};

    wchar_t path[MAX_PATH]{};
    if (!GetModuleFileNameW(local, path, MAX_PATH)) return {};
    std::wstring full(path);
    auto slash = full.find_last_of(L"\\/");
    std::wstring host = slash == std::wstring::npos ? full : full.substr(slash + 1);
    return module_in(pid, host);
}

uintptr_t remote_export(HANDLE proc, uintptr_t base, const char* name, WORD ordinal, int depth) {
    if (!base || depth > 8) return 0;

    IMAGE_DOS_HEADER dos{};
    if (!rp(proc, base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) return 0;
    IMAGE_NT_HEADERS64 nt{};
    if (!rp(proc, base + dos.e_lfanew, &nt, sizeof(nt)) || nt.Signature != IMAGE_NT_SIGNATURE)
        return 0;

    auto& dir = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;

    IMAGE_EXPORT_DIRECTORY ed{};
    if (!rp(proc, base + dir.VirtualAddress, &ed, sizeof(ed))) return 0;
    if (!ed.NumberOfFunctions || ed.NumberOfFunctions > 0x10000) return 0;
    if (ed.NumberOfNames > 0x10000) return 0;

    std::vector<DWORD> funcs(ed.NumberOfFunctions);
    std::vector<DWORD> names(ed.NumberOfNames);
    std::vector<WORD> ords(ed.NumberOfNames);
    if (!rp(proc, base + ed.AddressOfFunctions, funcs.data(), funcs.size() * sizeof(DWORD)))
        return 0;
    if (ed.NumberOfNames) {
        if (!rp(proc, base + ed.AddressOfNames, names.data(), names.size() * sizeof(DWORD)))
            return 0;
        if (!rp(proc, base + ed.AddressOfNameOrdinals, ords.data(), ords.size() * sizeof(WORD)))
            return 0;
    }

    DWORD index = 0;
    bool found = false;
    if (ordinal) {
        if (ordinal < ed.Base) return 0;
        index = ordinal - ed.Base;
        found = index < ed.NumberOfFunctions;
    } else if (name) {
        for (DWORD i = 0; i < ed.NumberOfNames; ++i) {
            char buf[256]{};
            if (!rp(proc, base + names[i], buf, sizeof(buf) - 1)) continue;
            if (strcmp(buf, name) != 0) continue;
            index = ords[i];
            found = index < ed.NumberOfFunctions;
            break;
        }
    }
    if (!found) return 0;

    DWORD rva = funcs[index];
    if (!rva) return 0;

    if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) {
        char fwd[256]{};
        if (!rp(proc, base + rva, fwd, sizeof(fwd) - 1)) return 0;
        std::string s(fwd);
        auto dot = s.find('.');
        if (dot == std::string::npos || dot == 0) return 0;

        std::wstring dll(s.begin(), s.begin() + dot);
        std::string fn = s.substr(dot + 1);
        if (dll.find(L'.') == std::wstring::npos) dll += L".dll";

        ModuleRef rm = resolve_module(GetProcessId(proc), dll);
        if (!rm.base) return 0;

        WORD by_ordinal = 0;
        const char* by_name = nullptr;
        std::string ordinal_text;
        if (!fn.empty() && fn[0] == '#') {
            ordinal_text = fn.substr(1);
            by_ordinal = (WORD)strtoul(ordinal_text.c_str(), nullptr, 10);
        } else {
            by_name = fn.c_str();
        }
        return remote_export(proc, rm.base, by_name, by_ordinal, depth + 1);
    }

    return base + rva;
}

bool resolve_imports(std::vector<uint8_t>& image, const std::vector<uint8_t>& file,
                     PIMAGE_NT_HEADERS64 nt, HANDLE proc, DWORD pid, uintptr_t target_base) {
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!dir.VirtualAddress || !dir.Size) return true;
    if ((size_t)dir.VirtualAddress + dir.Size > image.size()) return false;

    auto* desc = (PIMAGE_IMPORT_DESCRIPTOR)(image.data() + dir.VirtualAddress);
    for (; desc->Name; ++desc) {
        size_t name_off = rva_to_file(file, nt, desc->Name);
        if (name_off == SIZE_MAX) return false;
        const char* dll = (const char*)file.data() + name_off;
        std::wstring leaf(dll, dll + strlen(dll));

        ModuleRef rm = resolve_module(pid, leaf);
        if (!rm.base) {
            wprintf(L"target is missing module %ls (imported by rbxexec.dll)\n", leaf.c_str());
            return false;
        }

        size_t lookup_off = rva_to_file(file, nt,
                                        desc->OriginalFirstThunk ? desc->OriginalFirstThunk
                                                                 : desc->FirstThunk);
        if (lookup_off == SIZE_MAX) return false;
        if (desc->FirstThunk >= image.size()) return false;

        for (size_t i = 0;; ++i) {
            size_t lr = lookup_off + i * 8;
            size_t ir = (size_t)desc->FirstThunk + i * 8;
            if (lr + 8 > file.size() || ir + 8 > image.size()) return false;
            uint64_t thunk = *(const uint64_t*)(file.data() + lr);
            if (!thunk) break;

            uint64_t value = 0;
            const char* label = nullptr;
            if (thunk & IMAGE_ORDINAL_FLAG64) {
                value = remote_export(proc, rm.base, nullptr, (WORD)(thunk & 0xFFFF));
                label = "<ordinal>";
            } else {
                size_t ibn_off = rva_to_file(file, nt, (uint32_t)thunk);
                if (ibn_off == SIZE_MAX || ibn_off + sizeof(IMAGE_IMPORT_BY_NAME) > file.size())
                    return false;
                label = (const char*)file.data() + ibn_off + 2;  // past the Hint WORD
                value = remote_export(proc, rm.base, label, 0);
            }
            if (!value) {
                wprintf(L"import unresolved in target: %ls!%hs\n", leaf.c_str(), label);
                return false;
            }
            *(uint64_t*)(image.data() + ir) = value;
        }
    }
    (void)target_base;
    return true;
}

DWORD page_protection(DWORD characteristics) {
    if (characteristics & IMAGE_SCN_MEM_EXECUTE)
        return (characteristics & IMAGE_SCN_MEM_WRITE) ? PAGE_EXECUTE_READWRITE
                                                       : PAGE_EXECUTE_READ;
    if (characteristics & IMAGE_SCN_MEM_WRITE) return PAGE_READWRITE;
    return PAGE_READONLY;
}

bool protect_sections(HANDLE proc, uintptr_t base, PIMAGE_NT_HEADERS64 nt) {
    auto* sec = IMAGE_FIRST_SECTION(nt);
    DWORD old = 0;
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        size_t n = std::max<size_t>(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
        if (!n) continue;
        n = (n + 0xFFF) & ~(size_t)0xFFF;
        VirtualProtectEx(proc, (void*)(base + sec[i].VirtualAddress), n,
                         page_protection(sec[i].Characteristics), &old);
    }
    size_t h = (nt->OptionalHeader.SizeOfHeaders + 0xFFF) & ~(size_t)0xFFF;
    VirtualProtectEx(proc, (void*)base, h, PAGE_READONLY, &old);
    return true;
}

bool log_mentions_boot(DWORD pid) {
    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
    if (!n) return false;
    std::wstring path = std::wstring(dir, n) + L"\\rbxexec\\rbxexec.log";
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;

    // Only the tail can describe this injection; the log is append-only across
    // sessions and a PID is reused, so a match from the top of the file would be
    // a boot from an earlier launch.
    std::streamoff size = f.tellg();
    if (size <= 0) return false;
    const std::streamoff kTail = 65536;
    std::streamoff start = size > kTail ? size - kTail : 0;
    f.seekg(start);
    std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

    // The DLL logs "rbxexec: attach pid <pid> ..." at DllMain. Older builds
    // wrote "booting in pid <pid>"; accept either.
    char needle[64], legacy[64];
    sprintf_s(needle, "attach pid %lu", pid);
    sprintf_s(legacy, "booting in pid %lu", pid);
    return data.find(needle) != std::string::npos || data.find(legacy) != std::string::npos;
}

struct StompHit {
    uintptr_t at = 0;
    std::wstring module;
    std::string section;
    size_t span = 0;
};

bool rread(HANDLE proc, uintptr_t addr, void* dst, size_t n);

// A mapped image is killed because its RIP resolves to no loaded module. The
// fix is to put the image where a real module already lives: the unused tail of
// a large, non-executable section of a signed system DLL. Every sampled RIP then
// resolves to that DLL, and the pages are MEM_IMAGE of a signed file. .rsrc is
// the best host - it is big, read-only, and a game client does not read
// SETUPAPI's dialogs - and the image goes at the end of the section so the
// resource directory and most blobs stay intact.
// TH32CS_SNAPMODULE can return a *truncated* list on a large process: the call
// succeeds, Module32Next stops early, and the module you asked for is simply
// absent. Measured here as "9 modules" on a client that was 18 s old. Retry the
// enumeration and keep the attempt with the longest list; when a host was named
// explicitly, require it to be present before the list is accepted.
static size_t snapshot_modules(DWORD pid, std::vector<MODULEENTRY32W>& out,
                               const std::wstring& want) {
    size_t best = 0;
    for (int attempt = 0; attempt < 8; ++attempt) {
        std::vector<MODULEENTRY32W> cur;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) {
            MODULEENTRY32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(snap, &me)) {
                do {
                    cur.push_back(me);
                } while (Module32NextW(snap, &me));
            }
            CloseHandle(snap);
        }
        if (cur.size() > best) {
            best = cur.size();
            out.swap(cur);
        }
        bool have = want.empty();
        for (auto& m : out) {
            if (_wcsicmp(m.szModule, want.c_str()) == 0) {
                have = true;
                break;
            }
        }
        if (have && (want.empty() || best >= 40)) break;
        Sleep(40);
    }
    return best;
}

bool find_stomp_cave(DWORD pid, HANDLE proc, size_t need, StompHit& hit) {
    // Two hosts, two bets.
    //   data: an unused .rsrc tail. Nothing reads SETUPAPI's dialogs.
    //   text: the tail of a whole executable section of a DLL the client loaded
    //         but has no reason to call - the media encoders and the legacy
    //         renderers. Execution there resolves to a real signed module's
    //         .text, which is the only place a payload has been measured to
    //         survive indefinitely on this client (the atlthunk counter cave).
    static const wchar_t* kPreferData[] = {
        L"SETUPAPI.dll",       L"windows.storage.dll", L"WININET.dll",
        L"combase.dll",        L"CoreUIComponents.dll", L"d3d11.dll",
        L"twinapi.appcore.dll", L"WindowsCodecs.dll",  L"MFPlat.DLL",
        L"gdiplus.dll",        L"inputhost.dll",
    };
    static const wchar_t* kPreferText[] = {
        L"windows.storage.dll", L"SHELL32.dll",      L"amdxx64.dll",
        L"dbghelp.dll",         L"MFPlat.DLL",       L"WindowsCodecs.dll",
        L"d3d9.dll",            L"gdiplus.dll",      L"twinapi.appcore.dll",
        L"inputhost.dll",
    };
    const wchar_t** kPrefer = g_stomp_text ? kPreferText : kPreferData;
    const int kPreferCount = g_stomp_text ? (int)_countof(kPreferText)
                                          : (int)_countof(kPreferData);

    std::vector<MODULEENTRY32W> mods;
    snapshot_modules(pid, mods, g_stomp_mod);

    auto rank = [&](const std::wstring& leaf) -> int {
        for (int i = 0; i < kPreferCount; ++i)
            if (_wcsicmp(leaf.c_str(), kPrefer[i]) == 0) return 100 - i;
        return 0;
    };

    int best = -1;
    for (auto& m : mods) {
        std::wstring leaf = m.szModule;
        if (lower(leaf).find(L"roblox") != std::wstring::npos) continue;
        if (!g_stomp_mod.empty() && _wcsicmp(leaf.c_str(), g_stomp_mod.c_str()) != 0) continue;
        if (m.modBaseSize < need) continue;

        uint8_t hdr[0x1000]{};
        if (!rread(proc, (uintptr_t)m.modBaseAddr, hdr, sizeof(hdr))) continue;
        auto* dos = (IMAGE_DOS_HEADER*)hdr;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        if (dos->e_lfanew <= 0 ||
            (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > sizeof(hdr))
            continue;
        auto* nt = (IMAGE_NT_HEADERS64*)(hdr + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
        auto* sh = IMAGE_FIRST_SECTION(nt);
        if ((uint8_t*)(sh + nt->FileHeader.NumberOfSections) > hdr + sizeof(hdr)) continue;

        int mod_rank = rank(leaf);
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            bool exec = (sh[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
            if (exec != g_stomp_text) continue;
            uint32_t vs = sh[i].Misc.VirtualSize;
            if (vs < need) continue;
            // In text mode take at most a third of a section. Overwriting most
            // of a live DLL's code is a self-inflicted crash (measured: the
            // amdenc64 host died inside 1.5 s with 93% of its .text replaced),
            // and it teaches nothing about the protection.
            if (g_stomp_text && (size_t)vs < need * 3) continue;
            char name[9]{};
            memcpy(name, sh[i].Name, 8);
            int score = mod_rank * 10;
            if (g_stomp_text) {
                if (strcmp(name, ".text") == 0) score += 50;
            } else {
                if (strcmp(name, ".rsrc") == 0) score += 50;
                if (sh[i].Characteristics & IMAGE_SCN_MEM_DISCARDABLE) score += 30;
            }
            if (score <= best) continue;
            size_t off = ((size_t)vs - need) & ~(size_t)0xFFF;
            if (off + need > vs) continue;
            best = score;
            hit.at = (uintptr_t)m.modBaseAddr + sh[i].VirtualAddress + off;
            hit.module = leaf;
            hit.section = name;
            hit.span = vs;
        }
    }
    if (!hit.at) {
        wprintf(L"  stomp: no %ls section >= 0x%zX bytes in %zu modules (host filter '%ls')\n",
                g_stomp_text ? L"exec" : L"non-exec", need, mods.size(),
                g_stomp_mod.empty() ? L"any" : g_stomp_mod.c_str());
        return false;
    }
    return true;
}

// Control experiment for docs/METHODS.md section 2: change 16 bytes in a page of
// a loaded module's executable section that is never executed, and do nothing
// else. The write is made with PAGE_READWRITE - never PAGE_EXECUTE_* - so
// Hyperion's protection hook has no executable transition to whitelist and the
// page never becomes a "new" executable region. What is left is the init-time
// page hash: if the client dies anyway, the map covers this page and no
// "put the code in a signed module" vehicle can work. If it lives, the 38.6 s
// stomp death was the host calling our bytes, and footprint is the constraint.
bool poke_text_probe(HANDLE proc) {
    StompHit hit;
    // pid 0 in CreateToolhelp32Snapshot means *this* process, not the target.
    // Passing 0 here made the probe enumerate the injector's own nine modules
    // and report "no section" while the client was never looked at.
    if (!find_stomp_cave(GetProcessId(proc), proc, 0x1000, hit)) return false;

    // find_stomp_cave targets the tail chunk at off = (vs - 0x1000) & ~0xFFF.
    // The interesting address is one byte past VirtualSize: still inside the
    // mapped last page, outside the image's declared size. A hash loop that walks
    // whole 0x1000 chunks from the section start cannot cover those bytes.
    const size_t vs = hit.span;
    if ((vs & 0xFFF) == 0) {
        wprintf(L"poke: section ends on a page boundary, no padding to test\n");
        return false;
    }
    const size_t off_need = (vs - 0x1000) & ~(size_t)0xFFF;
    const size_t pad = vs - off_need;  // 0x1000 < pad < 0x2000 when vs is unaligned
    const uintptr_t at = hit.at + pad; // == section_va + vs, one past VirtualSize

    uint8_t nop[16];
    memset(nop, 0x90, sizeof(nop));

    DWORD old = 0;
    if (!VirtualProtectEx(proc, (void*)at, sizeof(nop), PAGE_READWRITE, &old)) {
        wprintf(L"poke: VirtualProtectEx(RW) failed at 0x%llX (%lu)\n",
                (unsigned long long)at, GetLastError());
        return false;
    }
    BOOL wrote = xwrite(proc, (void*)at, nop, sizeof(nop));
    DWORD err = wrote ? 0 : GetLastError();

    DWORD restore = old;
    if (restore & PAGE_EXECUTE_WRITECOPY) restore = PAGE_EXECUTE_READ;
    else if (restore & PAGE_WRITECOPY) restore = PAGE_READONLY;
    DWORD tmp = 0;
    VirtualProtectEx(proc, (void*)at, sizeof(nop), restore, &tmp);

    if (!wrote) {
        wprintf(L"poke: WriteProcessMemory failed (%lu)\n", err);
        return false;
    }
    uint8_t back[16]{};
    if (!rread(proc, at, back, sizeof(back)) || memcmp(back, nop, sizeof(nop)) != 0) {
        wprintf(L"poke: readback mismatch\n");
        return false;
    }
    wprintf(L"poke 16 bytes at 0x%llX in %ls!%hs (section 0x%zX, old=%08lX) - "
            L"no code, no thread, no exec transition\n",
            (unsigned long long)at, hit.module.c_str(), hit.section.c_str(), vs, old);
    return true;
}

// Stomp-write isolation probe. Mirrors the stomp write path while varying one
// dimension at a time so the ~34 s death can be attributed: protection class
// (RW vs RWX), whether any byte is written at all (perm-*), whether the bytes
// already there are rewritten unchanged (same-*), whether the real image bytes
// are written (write-*), and the final protection (restore vs sections vs keep).
// No entry, no thread, no executed byte - watched externally like --dry.
// Modes: {perm,write,same}-{rw,rwx}-{keep,restore,sections}
bool write_probe(HANDLE proc, const std::vector<uint8_t>& image, PIMAGE_NT_HEADERS64 nt,
                 const std::wstring& mode, size_t need) {
    StompHit hit;
    if (!find_stomp_cave(GetProcessId(proc), proc, need, hit)) return false;
    uintptr_t at = hit.at;
    uintptr_t host_base = 0;
    if (g_write_probe_rva_set || g_write_probe_rva2_set) {
        ModuleRef host = module_in(GetProcessId(proc), hit.module);
        if (!host.base) {
            wprintf(L"writeprobe: host %ls base not found\n", hit.module.c_str());
            return false;
        }
        host_base = host.base;
        if (g_write_probe_rva_set) at = host.base + g_write_probe_rva;
    }
    const bool rwx = mode.find(L"rwx") != std::wstring::npos;
    const bool write_image = mode.find(L"write") != std::wstring::npos;
    const bool same = mode.find(L"same") != std::wstring::npos;
    const bool restore = mode.find(L"restore") != std::wstring::npos;
    const bool sections = mode.find(L"sections") != std::wstring::npos;

    auto write_range = [&](uintptr_t addr, size_t n) -> bool {
        std::vector<uint8_t> b(n);
        if (same) {
            if (!rread(proc, addr, b.data(), n)) return false;
        } else if (g_write_probe_fill >= 0) {
            for (size_t i = 0; i < n; ++i) b[i] = (uint8_t)g_write_probe_fill;
        } else {
            for (size_t i = 0; i < n; ++i) b[i] = i < image.size() ? image[i] : 0xCC;
        }
        DWORD old = 0;
        const DWORD want = rwx ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (!VirtualProtectEx(proc, (void*)addr, n, want, &old)) {
            wprintf(L"writeprobe: VirtualProtectEx(%ls) failed at 0x%llX (%lu)\n",
                    rwx ? L"RWX" : L"RW", (unsigned long long)addr, GetLastError());
            return false;
        }
        if (write_image || same) {
            if (!xwrite(proc, (void*)addr, b.data(), n)) {
                wprintf(L"writeprobe: WriteProcessMemory failed (%lu)\n", GetLastError());
                return false;
            }
        }
        DWORD final = want;
        if (sections) {
            protect_sections(proc, addr, nt);
            final = 0;
        } else if (restore) {
            DWORD r = old;
            if (r & PAGE_EXECUTE_WRITECOPY) r = PAGE_EXECUTE_READ;
            else if (r & PAGE_WRITECOPY) r = PAGE_READONLY;
            DWORD tmp = 0;
            VirtualProtectEx(proc, (void*)addr, n, r, &tmp);
            final = r;
        }
        bool readback = true;
        if (write_image || same) {
            uint8_t back[16]{};
            const size_t probe = n < sizeof(back) ? n : sizeof(back);
            readback = rread(proc, addr, back, probe) && memcmp(back, b.data(), probe) == 0;
        }
        wprintf(L"writeprobe %ls 0x%zX at 0x%llX in %ls!%hs (section 0x%zX, old=%08lX final=%08lX readback=%ls)\n",
                mode.c_str(), n, (unsigned long long)addr, hit.module.c_str(), hit.section.c_str(),
                hit.span, old, final, readback ? L"ok" : L"MISMATCH");
        return readback;
    };
    if (host_base && g_write_probe_rva2_set && g_write_probe_size2) {
        bool ok1 = write_range(at, need);
        bool ok2 = write_range(host_base + g_write_probe_rva2, g_write_probe_size2);
        return ok1 && ok2;
    }
    return write_range(at, need);
}

// Content-restore ("dance") probe. Writes non-original bytes over a host
// module's executable range, then rewrites the host file's on-disk original
// bytes back before the next gate scan window, and optionally reapplies the
// fill later. If the gate compares page content against the loaded image,
// restoring originals during the scan window should keep the client alive,
// and reapplying afterwards should let a later gate catch it again.
// --probe-restore-at / --probe-reapply-at are target uptime seconds.
uint64_t filetime_u64(const FILETIME& f) {
    return ((uint64_t)f.dwHighDateTime << 32) | (uint64_t)f.dwLowDateTime;
}

double target_uptime_seconds(HANDLE proc) {
    FILETIME c{}, e{}, k{}, u{};
    if (!GetProcessTimes(proc, &c, &e, &k, &u)) return -1.0;
    FILETIME now{};
    GetSystemTimePreciseAsFileTime(&now);
    return (double)((int64_t)filetime_u64(now) - (int64_t)filetime_u64(c)) / 1e7;
}

// Map [rva, rva+n) of a PE file on disk to raw bytes. Fails if any chunk
// lands outside a section's raw data.
bool disk_bytes_for_rva(const std::vector<uint8_t>& file, uintptr_t rva, size_t n,
                        std::vector<uint8_t>& out) {
    if (file.size() < 0x40) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const size_t nt_off = (size_t)dos->e_lfanew;
    if (nt_off + sizeof(IMAGE_NT_HEADERS64) > file.size()) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(file.data() + nt_off);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    out.assign(n, 0);
    size_t done = 0;
    while (done < n) {
        const uintptr_t cur = rva + done;
        bool ok = false;
        for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            const uintptr_t va = sec[i].VirtualAddress;
            const size_t span =
                (size_t)std::max<uintptr_t>(sec[i].Misc.VirtualSize, sec[i].SizeOfRawData);
            if (cur < va || cur >= va + span) continue;
            const uintptr_t off_in_sec = cur - va;
            if (off_in_sec >= sec[i].SizeOfRawData) continue;  // zero-filled tail, no disk bytes
            const size_t take = (size_t)std::min<uintptr_t>(
                (uintptr_t)sec[i].SizeOfRawData - off_in_sec, n - done);
            const uintptr_t foff = (uintptr_t)sec[i].PointerToRawData + off_in_sec;
            if (foff + take > file.size()) return false;
            memcpy(out.data() + done, file.data() + foff, take);
            done += take;
            ok = true;
            break;
        }
        if (!ok) return false;
    }
    return true;
}

bool orig_dance_probe(HANDLE proc, const std::wstring& mode, size_t need) {
    (void)mode;
    const DWORD pid = GetProcessId(proc);
    StompHit hit;
    if (!find_stomp_cave(pid, proc, need, hit)) return false;
    ModuleRef host = module_in(pid, hit.module);
    if (!host.base) {
        wprintf(L"writeprobe: host %ls base not found\n", hit.module.c_str());
        return false;
    }
    const uintptr_t at = g_write_probe_rva_set ? host.base + g_write_probe_rva : hit.at;
    const uintptr_t rva = at - host.base;
    const size_t n = need;

    std::vector<uint8_t> disk = read_file(host.path);
    std::vector<uint8_t> orig;
    if (!disk_bytes_for_rva(disk, rva, n, orig)) {
        wprintf(L"writeprobe dance: cannot map rva 0x%zX size 0x%zX in %ls to disk bytes\n", rva,
                n, host.path.c_str());
        return false;
    }
    const uint8_t fill_byte = g_write_probe_fill >= 0 ? (uint8_t)g_write_probe_fill : 0xCC;
    std::vector<uint8_t> fill(n, fill_byte);

    // Snapshot the range before touching it and confirm it matches disk.
    std::vector<uint8_t> before(n);
    if (!rread(proc, at, before.data(), n)) {
        wprintf(L"writeprobe dance: snapshot of 0x%zX at 0x%llX failed (%lu)\n", n,
                (unsigned long long)at, GetLastError());
        return false;
    }
    size_t match = 0, diff = 0;
    for (size_t i = 0; i < n; ++i) {
        if (before[i] == orig[i]) ++match;
        else ++diff;
    }
    wprintf(L"writeprobe orig-check 0x%zX at 0x%llX in %ls!%hs rva=0x%zX disk-match=%zu "
            L"disk-diff=%zu\n",
            n, (unsigned long long)at, hit.module.c_str(), hit.section.c_str(), rva, match,
            diff);

    auto rewrite = [&](const std::vector<uint8_t>& bytes, const wchar_t* what) -> bool {
        DWORD old = 0;
        if (!VirtualProtectEx(proc, (void*)at, n, PAGE_READWRITE, &old)) {
            wprintf(L"writeprobe %ls: VirtualProtectEx(RW) failed at 0x%llX (%lu) up=%.2fs\n",
                    what, (unsigned long long)at, GetLastError(), target_uptime_seconds(proc));
            return false;
        }
        const bool wrote = xwrite(proc, (void*)at, bytes.data(), n);
        DWORD r = old;
        if (r & PAGE_EXECUTE_WRITECOPY) r = PAGE_EXECUTE_READ;
        else if (r & PAGE_WRITECOPY) r = PAGE_READONLY;
        DWORD tmp = 0;
        VirtualProtectEx(proc, (void*)at, n, r, &tmp);
        std::vector<uint8_t> back(n);
        const bool ok = wrote && rread(proc, at, back.data(), n) && back == bytes;
        wprintf(L"writeprobe %ls 0x%zX at 0x%llX in %ls!%hs old=%08lX final=%08lX up=%.2fs "
                L"verify=%ls\n",
                what, n, (unsigned long long)at, hit.module.c_str(), hit.section.c_str(), old,
                r, target_uptime_seconds(proc), ok ? L"ok" : L"MISMATCH");
        return ok;
    };

    auto sleep_until_uptime = [&](double mark) {
        for (;;) {
            const double rem = mark - target_uptime_seconds(proc);
            if (rem <= 0) break;
            if (rem > 0.05) Sleep(20);
            else Sleep(2);
        }
    };

    if (!rewrite(fill, L"dance-fill")) return false;
    if (g_probe_restore_at > 0) {
        sleep_until_uptime(g_probe_restore_at);
        if (!rewrite(orig, L"dance-restore-orig")) return false;
    }
    if (g_probe_reapply_at > 0) {
        sleep_until_uptime(g_probe_reapply_at);
        if (!rewrite(fill, L"dance-reapply-fill")) return false;
    }
    return true;
}

// Named-RVA patch. The reader takes its bytecode verifier verdict at
// 0x24E51EE (`cmp eax, edi`) and branches `jnz` at 0x24E51F0 to the real parse;
// zero means "bytecode corrupted". Flipping that one branch is the difference
// between a parse and a refusal. The write uses PAGE_READWRITE and restores the
// original protection - never an executable transition - the same shape as
// --poke-text (16-byte .text writes measured alive 180 s, docs/SURVIVAL.md 8).
bool patch_rva_probe(HANDLE proc, DWORD pid) {
    if (g_patch_rva_bytes.empty() || g_patch_rva_bytes.size() > 32) {
        wprintf(L"patch: need --patch-rva <hex> and --patch-bytes <hex>\n");
        return false;
    }
    std::vector<MODULEENTRY32W> mods;
    snapshot_modules(pid, mods, L"RobloxPlayerBeta.exe");
    const MODULEENTRY32W* host = nullptr;
    for (auto& m : mods)
        if (_wcsicmp(m.szModule, L"RobloxPlayerBeta.exe") == 0) { host = &m; break; }
    if (!host && !mods.empty()) host = &mods[0];
    if (!host) {
        wprintf(L"patch: no client module in snapshot (%zu modules)\n", mods.size());
        return false;
    }
    const uintptr_t at = (uintptr_t)host->modBaseAddr + g_patch_rva_at;
    const size_t n = g_patch_rva_bytes.size();
    uint8_t had[32]{};
    const bool could_read = rread(proc, at, had, n);

    MEMORY_BASIC_INFORMATION mbi{};
    const SIZE_T vq = VirtualQueryEx(proc, (const void*)at, &mbi, sizeof mbi);
    wprintf(L"patch: at 0x%llX (base 0x%llX rva 0x%llX) n=%zu rread=%d bytes=",
            (unsigned long long)at, (unsigned long long)host->modBaseAddr,
            (unsigned long long)g_patch_rva_at, n, could_read ? 1 : 0);
    for (size_t i = 0; could_read && i < n; ++i) wprintf(L"%02X", had[i]);
    if (vq == sizeof(mbi)) {
        wprintf(L" vq state=0x%lx protect=0x%lx type=0x%lx region=0x%llX+0x%llX",
                (unsigned long)mbi.State, (unsigned long)mbi.Protect, (unsigned long)mbi.Type,
                (unsigned long long)(uintptr_t)mbi.BaseAddress,
                (unsigned long long)mbi.RegionSize);
    } else {
        wprintf(L" vq failed (%lu)", GetLastError());
    }
    wprintf(L"\n");

    DWORD old = 0;
    if (!VirtualProtectEx(proc, (void*)at, n, PAGE_READWRITE, &old)) {
        const DWORD e1 = GetLastError();
        wprintf(L"patch: VirtualProtectEx(RW) failed at 0x%llX (%lu), trying RWX\n",
                (unsigned long long)at, e1);
        if (!VirtualProtectEx(proc, (void*)at, n, PAGE_EXECUTE_READWRITE, &old)) {
            wprintf(L"patch: VirtualProtectEx(RWX) failed too (%lu)\n", GetLastError());
            return false;
        }
    }
    const BOOL wrote = xwrite(proc, (void*)at, g_patch_rva_bytes.data(), n);
    const DWORD werr = wrote ? 0 : GetLastError();
    DWORD restore = old;
    if (restore & PAGE_EXECUTE_WRITECOPY) restore = PAGE_EXECUTE_READ;
    else if (restore & PAGE_WRITECOPY) restore = PAGE_READONLY;
    DWORD tmp = 0;
    VirtualProtectEx(proc, (void*)at, n, restore, &tmp);

    if (!wrote) {
        wprintf(L"patch: WriteProcessMemory failed (%lu)\n", werr);
        return false;
    }
    uint8_t back[32]{};
    const bool same = rread(proc, at, back, n) && memcmp(back, g_patch_rva_bytes.data(), n) == 0;
    wprintf(L"patch: %ls!rva 0x%llX at 0x%llX old=", host->szModule,
            (unsigned long long)g_patch_rva_at, (unsigned long long)at);
    for (size_t i = 0; i < n; ++i) wprintf(L"%02X", could_read ? had[i] : 0);
    wprintf(L" new=");
    for (size_t i = 0; i < n; ++i) wprintf(L"%02X", back[i]);
    wprintf(L" prot_old=%08lX readback=%ls\n", old, same ? L"ok" : L"MISMATCH");
    return same;
}

// Ground truth for the bytecode format. Every genuine Luau blob in the client
// starts with the 8-byte header the loader insists on, and those blobs live in
// the heap - the image dump only holds the constant itself. Read the committed
// heap, find the header, and print what follows it. If the byte after the header
// is a version our compiler never emits, that is the whole "corrupted" answer.
bool scan_sig_probe(HANDLE proc) {
    static const uint8_t kSig[8] = {0x52, 0x7a, 0x10, 0x4a, 0x5b, 0x32, 0x09, 0xe0};
    const uintptr_t kMax = 0x7FFFFFFF0000ull;
    const size_t kChunk = 4u << 20;
    std::vector<uint8_t> buf(kChunk + 8);
    int hits = 0;

    for (uintptr_t addr = 0x10000; addr < kMax;) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(proc, (void*)addr, &mbi, sizeof(mbi))) break;
        uintptr_t next = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (next <= addr) break;

        bool usable = mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE &&
                      (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0 &&
                      (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_EXECUTE_READ |
                                      PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY |
                                      PAGE_EXECUTE_WRITECOPY)) != 0;
        if (!usable || mbi.RegionSize < 8) {
            addr = next;
            continue;
        }

        for (uintptr_t base = addr; base < next;) {
            size_t want = (size_t)std::min<size_t>(kChunk, next - base);
            SIZE_T got = 0;
            if (ReadProcessMemory(proc, (void*)base, buf.data(), want, &got) && got >= 8) {
                for (size_t i = 0; i + 8 <= got; ++i) {
                    if (memcmp(buf.data() + i, kSig, 8) != 0) continue;
                    uint8_t out[80]{};
                    SIZE_T got2 = 0;
                    ReadProcessMemory(proc, (void*)(base + i), out, sizeof(out), &got2);
                    wprintf(L"sig %llX (%zu bytes) ", (unsigned long long)(base + i), got2);
                    size_t n = got2 > sizeof(out) ? sizeof(out) : (size_t)got2;
                    for (size_t k = 0; k < n && k < 72; ++k) wprintf(L"%02X", out[k]);
                    wprintf(L"\n");
                    if (hits == 0) {
                        // Keep one body for the loader test. Bytes after the
                        // header, since the loader re-adds the header itself.
                        char dir[MAX_PATH]{};
                        DWORD dl = GetEnvironmentVariableA("LOCALAPPDATA", dir, MAX_PATH);
                        if (dl > 0 && dl < MAX_PATH) {
                            std::string path = std::string(dir) + "\\rbxexec\\genuine.bc";
                            size_t body = got > i + 8 ? got - (i + 8) : 0;
                            if (body > 65536) body = 65536;
                            FILE* f = nullptr;
                            if (fopen_s(&f, path.c_str(), "wb") == 0 && f) {
                                fwrite(buf.data() + i + 8, 1, body, f);
                                fclose(f);
                                wprintf(L"body %zu bytes -> %hs\n", body, path.c_str());
                            }
                        }
                    }
                    if (++hits >= 12) return true;
                }
            }
            if (want < 8) break;
            base += want - 7;  // overlap so a header split across chunks is still seen
            if (want < kChunk) break;
        }
        addr = next;
    }
    if (!hits) wprintf(L"scan: no signed blob found in %llu regions\n",
                       (unsigned long long)0);
    return hits > 0;
}

bool cave_prepare(DWORD pid, HANDLE proc, uintptr_t jump_target);
bool rread(HANDLE proc, uintptr_t addr, void* dst, size_t n);

struct DanceCave {
    uintptr_t box = 0;
    uintptr_t tq_stub = 0;
    uintptr_t post_stub = 0;
};
bool dance_cave_prepare(DWORD pid, HANDLE proc, uintptr_t tq_target,
                        const std::wstring& host_module, DanceCave& out);
bool dance_controller(HANDLE proc, uintptr_t base, size_t image_size, PIMAGE_NT_HEADERS64 nt,
                      const StompHit& sh, uintptr_t host_base, const std::wstring& host_path,
                      const DanceCave& cave);
// Services the mapped DLL's vm.req/vm.ready refresh protocol while the
// controller waits for the next gate (defined after write_vm_file).
bool service_vm_refresh(HANDLE proc, uintptr_t image_base, double seconds_to_park);

// The periodic scan that kills foreign execution resolves a sampled RIP through
// the loader's module lists - an address inside no module has no owner and is
// the thing it terminates on. A manually mapped image has no entry in those
// lists, so it resolves to nothing no matter how legitimate its headers are.
// This inserts a plausible LDR_DATA_TABLE_ENTRY for the mapped range at the tail
// of all three lists. Offsets are the Win10/11 x64 layout; the first real entry
// is read back first so a wrong offset shows up as a diagnostic instead of a
// corrupted list.
bool add_fake_module(DWORD pid, HANDLE proc, uintptr_t base, size_t size,
                     uint32_t entry_rva) {
    (void)pid;
    using NtQip = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto qip = reinterpret_cast<NtQip>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!qip) {
        wprintf(L"  fakemod: NtQueryInformationProcess not found\n");
        return false;
    }

    struct PBI {
        PVOID Reserved1;
        PVOID PebBaseAddress;
        PVOID Reserved2[2];
        ULONG_PTR UniqueProcessId;
        PVOID Reserved3;
    } pbi{};
    ULONG len = 0;
    LONG st = qip(proc, 0, &pbi, sizeof(pbi), &len);
    if (st < 0 || !pbi.PebBaseAddress) {
        wprintf(L"  fakemod: NtQueryInformationProcess failed (0x%X)\n", (unsigned)st);
        return false;
    }
    uintptr_t peb = (uintptr_t)pbi.PebBaseAddress;
    uintptr_t ldr = 0;
    if (!rread(proc, peb + 0x18, &ldr, sizeof(ldr)) || !ldr) {
        wprintf(L"  fakemod: PEB->Ldr unreadable\n");
        return false;
    }

    const uintptr_t head_load = ldr + 0x10;
    const uintptr_t head_mem = ldr + 0x20;
    const uintptr_t head_init = ldr + 0x30;
    uintptr_t first = 0;
    if (rread(proc, head_load, &first, 8) && first && first != head_load) {
        uintptr_t rb = 0, re = 0, rs = 0;
        uint32_t rf = 0;
        rread(proc, first + 0x30, &rb, 8);
        rread(proc, first + 0x38, &re, 8);
        rread(proc, first + 0x40, &rs, 8);
        rread(proc, first + 0x68, &rf, 4);
        wprintf(L"  fakemod: layout first=0x%llX base=0x%llX entry=0x%llX size=0x%zX flags=0x%08X\n",
                (unsigned long long)first, (unsigned long long)rb,
                (unsigned long long)re, (size_t)rs, rf);
    } else {
        wprintf(L"  fakemod: InLoadOrderModuleList head unreadable - not inserting\n");
        return false;
    }

    // A name that is a real signed system file under System32, so a scanner that
    // only sanity-checks the path and the on-disk signature sees a normal DLL.
    const wchar_t* full_name = L"C:\\Windows\\System32\\msacm32.dll";
    const wchar_t* leaf_name = L"msacm32.dll";
    const size_t full_bytes = (wcslen(full_name) + 1) * sizeof(wchar_t);
    const size_t leaf_bytes = (wcslen(leaf_name) + 1) * sizeof(wchar_t);

    uint8_t* strblock = (uint8_t*)xalloc(proc, full_bytes + leaf_bytes, PAGE_READWRITE);
    if (!strblock) {
        wprintf(L"  fakemod: string allocation failed (%lu)\n", GetLastError());
        return false;
    }
    uintptr_t leaf_remote = (uintptr_t)strblock + full_bytes;
    if (!xwrite(proc, strblock, full_name, full_bytes) ||
        !xwrite(proc, (void*)leaf_remote, leaf_name, leaf_bytes)) {
        wprintf(L"  fakemod: string write failed (%lu)\n", GetLastError());
        xfree(proc, strblock);
        return false;
    }

    const size_t kEntrySize = 0x120;
    uint8_t buf[kEntrySize]{};
    auto put64 = [&](size_t off, uint64_t v) { memcpy(buf + off, &v, 8); };
    auto put32 = [&](size_t off, uint32_t v) { memcpy(buf + off, &v, 4); };
    auto put16 = [&](size_t off, uint16_t v) { memcpy(buf + off, &v, 2); };

    put64(0x00, head_load);  // InLoadOrderLinks.Flink
    put64(0x08, head_load);  // InLoadOrderLinks.Blink
    put64(0x10, head_mem);
    put64(0x18, head_mem);
    put64(0x20, head_init);
    put64(0x28, head_init);
    put64(0x30, base);
    put64(0x38, base + entry_rva);
    put64(0x40, size);
    put16(0x48, (uint16_t)(full_bytes - sizeof(wchar_t)));
    put16(0x4A, (uint16_t)full_bytes);
    put64(0x50, (uintptr_t)strblock);
    put16(0x58, (uint16_t)(leaf_bytes - sizeof(wchar_t)));
    put16(0x5A, (uint16_t)leaf_bytes);
    put64(0x60, leaf_remote);
    // IMAGE_DLL | ENTRY_PROCESSED | PROCESS_ATTACH_CALLED | LOAD_NOTIFICATIONS_SENT
    put32(0x68, 0x0001C004u);
    put64(0xE8, base);  // OriginalBase
    put32(0x104, 1);    // ReferenceCount

    void* entry = xalloc(proc, kEntrySize, PAGE_READWRITE);
    if (!entry) {
        wprintf(L"  fakemod: entry allocation failed (%lu)\n", GetLastError());
        xfree(proc, strblock);
        return false;
    }
    if (!xwrite(proc, entry, buf, sizeof(buf))) {
        wprintf(L"  fakemod: entry write failed (%lu)\n", GetLastError());
        xfree(proc, entry);
        xfree(proc, strblock);
        return false;
    }

    uintptr_t entry_addr = (uintptr_t)entry;
    auto link_list = [&](uintptr_t head, size_t link_off) -> bool {
        uintptr_t prev = 0;
        if (!rread(proc, head + 8, &prev, 8) || !prev) return false;
        uintptr_t links = entry_addr + link_off;
        uint64_t hv = head;
        if (!xwrite(proc, (void*)links, &hv, 8)) return false;
        if (!xwrite(proc, (void*)(links + 8), &prev, 8)) return false;
        if (!xwrite(proc, (void*)prev, &links, 8)) return false;
        if (!xwrite(proc, (void*)(head + 8), &links, 8)) return false;
        return true;
    };
    if (!link_list(head_load, 0x00) || !link_list(head_mem, 0x10) ||
        !link_list(head_init, 0x20)) {
        wprintf(L"  fakemod: list insert failed (%lu)\n", GetLastError());
        return false;
    }

    uintptr_t back = 0;
    rread(proc, head_load + 8, &back, 8);
    wprintf(L"  fakemod: entry=0x%llX inserted, load tail=0x%llX name=%ls base=0x%llX\n",
            (unsigned long long)entry_addr, (unsigned long long)back, leaf_name,
            (unsigned long long)base);
    return true;
}

uint32_t file_export_rva(const std::vector<uint8_t>& img, PIMAGE_NT_HEADERS64 nt, const char* name) {
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXPORT) return 0;
    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;
    if ((size_t)dir.VirtualAddress + dir.Size > img.size()) return 0;
    auto* ed = (IMAGE_EXPORT_DIRECTORY*)(img.data() + dir.VirtualAddress);
    if (!ed->NumberOfNames || !ed->AddressOfNames || !ed->AddressOfNameOrdinals ||
        !ed->AddressOfFunctions)
        return 0;
    auto* names = (uint32_t*)(img.data() + ed->AddressOfNames);
    auto* ords = (uint16_t*)(img.data() + ed->AddressOfNameOrdinals);
    auto* funcs = (uint32_t*)(img.data() + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; ++i) {
        if ((size_t)names[i] >= img.size()) continue;
        if (strcmp((const char*)(img.data() + names[i]), name) != 0) continue;
        if (ords[i] >= ed->NumberOfFunctions) return 0;
        return funcs[ords[i]];
    }
    return 0;
}

bool inject_map(DWORD pid, const std::wstring& dll, DWORD forced_tid = 0,
                bool already_suspended = false) {
    std::vector<uint8_t> file = read_file(dll);
    if (file.empty()) {
        wprintf(L"cannot read dll: %ls\n", dll.c_str());
        return false;
    }

    PIMAGE_NT_HEADERS64 nt = nullptr;
    std::vector<uint8_t> image;
    if (!image_from_file(file, image, nt)) {
        wprintf(L"not a valid x64 PE image: %ls\n", dll.c_str());
        return false;
    }

    uint32_t ssn = nt_ssn("NtContinue");
    if (!ssn) {
        wprintf(L"NtContinue syscall number parse failed\n");
        return false;
    }

    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                  PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed: %lu\n", GetLastError());
        return false;
    }
    report_token(proc);

    // --dance implies the text-stomp map: the image lives in a signed host's
    // executable section and the resident controller restores the host's disk
    // pages through each gate scan.
    if (g_dance) {
        g_stomp = true;
        g_stomp_text = true;
        if (g_stomp_mod.empty()) g_stomp_mod = L"windows.storage.dll";
        wprintf(L"dance mode: stomp-text host=%ls gate=%.2f+%.2f*(k-1) lead=%.1f hold=%.1f\n",
                g_stomp_mod.c_str(), g_gate_first, g_gate_period, g_dance_lead, g_dance_hold);
    }

    // Control experiment: touch a module's code padding and nothing else. No
    // image, no thread, no timer - if the client still dies, then writing any
    // byte into a loaded module is what gets caught and the hiding problem
    // moves entirely. If it survives, only the foreign region is the signal.
    if (g_cave_only) {
        bool ok = cave_prepare(pid, proc, 0);
        CloseHandle(proc);
        return ok;
    }

    if (g_scan_sig) {
        bool ok = scan_sig_probe(proc);
        CloseHandle(proc);
        return ok;
    }

    if (g_poke_text) {
        bool ok = poke_text_probe(proc);
        CloseHandle(proc);
        return ok;
    }

    if (!g_write_probe.empty()) {
        size_t need = g_write_probe_size ? g_write_probe_size : image.size();
        if (need > image.size()) need = image.size();
        const bool dance = g_write_probe.find(L"dance") != std::wstring::npos;
        bool ok = dance ? orig_dance_probe(proc, g_write_probe, need)
                        : write_probe(proc, image, nt, g_write_probe, need);
        CloseHandle(proc);
        return ok;
    }

    // Applied before the image is mapped, so the load the DLL performs at entry
    // reads the patched branch. Failure aborts: injecting onto an unpatched
    // reader only reproduces the known refusal.
    if (g_patch_rva && !patch_rva_probe(proc, pid)) {
        CloseHandle(proc);
        return false;
    }

    uintptr_t preferred = (uintptr_t)nt->OptionalHeader.ImageBase;
    size_t image_size = nt->OptionalHeader.SizeOfImage;

    void* base = nullptr;
    StompHit stomp_hit;
    if (g_stomp) {
        StompHit sh;
        if (!find_stomp_cave(pid, proc, image_size, sh)) {
            CloseHandle(proc);
            return false;
        }
        DWORD old = 0;
        if (!VirtualProtectEx(proc, (void*)sh.at, image_size, PAGE_EXECUTE_READWRITE, &old)) {
            wprintf(L"  stomp: VirtualProtectEx failed at 0x%llX (%lu)\n",
                    (unsigned long long)sh.at, GetLastError());
            CloseHandle(proc);
            return false;
        }
        stomp_hit = sh;
        base = (void*)sh.at;
        wprintf(L"stomp 0x%llX in %ls!%hs (section 0x%zX, old=%08lX)\n",
                (unsigned long long)sh.at, sh.module.c_str(), sh.section.c_str(), sh.span,
                old);
    } else {
        base = VirtualAllocEx(proc, (void*)preferred, image_size,
                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!base) base = VirtualAllocEx(proc, nullptr, image_size, MEM_COMMIT | MEM_RESERVE,
                                         PAGE_READWRITE);
        if (!base) {
            wprintf(L"VirtualAllocEx(0x%zX) failed: %lu\n", image_size, GetLastError());
            CloseHandle(proc);
            return false;
        }
    }

    uint64_t delta = (uintptr_t)base - preferred;
    if (!relocate(image, nt, delta)) {
        wprintf(L"relocation failed\n");
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }
    if (!resolve_imports(image, file, nt, proc, pid, (uintptr_t)base)) {
        wprintf(L"import resolution failed - image not mapped\n");
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }
    if (!xwrite(proc, base, image.data(), image.size())) {
        wprintf(L"WriteProcessMemory(image) failed: %lu\n", GetLastError());
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }
    protect_sections(proc, (uintptr_t)base, nt);

    // Default for a plain map: thunk the timer callback through a stub written
    // into a signed module's code padding. Measured: a timer whose callback
    // address is inside the mapped image is terminated 6-11 s after it starts
    // firing; the stub makes the recorded callback address belong to a signed
    // module. --cave alone keeps the counter-only test stub; --cave-jump (or the
    // default) also emits the export jump so the timer calls rbx_tq_entry.
    DanceCave dance_cave;
    if (g_dance) {
        uint32_t rva = file_export_rva(image, nt, g_cave_export.c_str());
        uintptr_t jump = rva ? (uintptr_t)base + rva : 0;
        if (!jump) {
            wprintf(L"  dance: %hs export not found in the dll\n", g_cave_export.c_str());
            CloseHandle(proc);
            return false;
        }
        if (!dance_cave_prepare(pid, proc, jump, stomp_hit.module, dance_cave)) {
            wprintf(L"  dance: cave preparation failed\n");
            CloseHandle(proc);
            return false;
        }
    } else {
        bool auto_cave = !g_cave && !g_cave_jump && !g_no_cave && !g_dry && !g_stomp &&
                         !g_cave_only;
        bool want_cave = g_cave || g_cave_jump || auto_cave;
        bool want_jump = g_cave_jump || auto_cave;
        if (want_cave) {
            uintptr_t jump = 0;
            if (want_jump) {
                uint32_t rva = file_export_rva(image, nt, g_cave_export.c_str());
                if (rva)
                    jump = (uintptr_t)base + rva;
                else
                    wprintf(L"  cave: %hs export not found in the dll\n", g_cave_export.c_str());
            }
            if (!cave_prepare(pid, proc, jump) && want_jump)
                wprintf(L"  cave: no signed-module stub - the timer pump falls back to the "
                        L"mapped callback and may be terminated\n");
        }
    }

    // Insert the module entry after the Toolhelp scan above: a module snapshot
    // walks the same lists we are about to extend, and it is taken while they are
    // still untouched. It also has to happen after the entry point runs: the DLL
    // decides "mapped vs loader-known" by looking itself up in this list, and a
    // fake entry present at DllMain time makes it skip its TLS setup.

    uintptr_t entry = (uintptr_t)base + nt->OptionalHeader.AddressOfEntryPoint;
    wprintf(L"mapped image at 0x%llX (size 0x%zX, preferred 0x%llX, delta %+lld)\n",
            (unsigned long long)(uintptr_t)base, image_size, (unsigned long long)preferred,
            (long long)delta);
    wprintf(L"entry 0x%llX (RVA 0x%lX)\n", (unsigned long long)entry,
            (unsigned long)nt->OptionalHeader.AddressOfEntryPoint);

    // --dry leaves the image resident and never calls its entry point. It exists
    // to separate "the protection kills anything foreign in memory" from "the
    // protection kills us because we ran something".
    if (g_dry) {
        wprintf(L"dry: image resident, entry not called\n");
        CloseHandle(proc);
        return true;
    }

    DWORD tid = forced_tid ? forced_tid : pick_entry_thread(proc, pid);
    if (!tid) {
        wprintf(L"no waiting thread for the entry call\n");
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }
    wprintf(L"entry call on thread %lu (NtContinue ssn 0x%X)\n", tid, ssn);

    void* ctx = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* stack = xalloc(proc, 0x40000, PAGE_READWRITE);
    if (!ctx || !stack) {
        wprintf(L"entry stack/context allocation failed: %lu\n", GetLastError());
        xfree(proc, ctx);
        xfree(proc, stack);
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    std::vector<uint8_t> code = entry_stub((uint64_t)(uintptr_t)base, (uint64_t)entry,
                                           (uint64_t)(uintptr_t)ctx, ssn);
    HijackResult r = hijack_into(proc, tid, code, ctx, nullptr, already_suspended);
    if (!r.context_set) {
        wprintf(L"SetThreadContext failed: %lu\n", r.last_error);
        xfree(proc, r.stub);
        xfree(proc, ctx);
        xfree(proc, stack);
        if (!g_stomp) VirtualFreeEx(proc, base, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    // The entry point initialises the CRT and returns from DllMain; the boot
    // thread it spawns keeps running. Give it a moment, then reclaim the call
    // frame. A failed CRT init shows up as a dead process, not a log line.
    Sleep(1500);
    bool alive = WaitForSingleObject(proc, 0) == WAIT_TIMEOUT;
    if (!alive) {
        DWORD code = 0;
        GetExitCodeProcess(proc, &code);
        wprintf(L"target died during entry init: exit=0x%08lX\n", code);
        CloseHandle(proc);
        return false;
    }

    // Only now: DllMain has already decided whether the image is loader-known.
    if (g_fake_mod)
        add_fake_module(pid, proc, (uintptr_t)base, image_size,
                        nt->OptionalHeader.AddressOfEntryPoint);

    xfree(proc, r.stub);
    xfree(proc, ctx);
    xfree(proc, stack);

    bool logged = false;
    DWORD boot_exit = 0;
    bool boot_dead = false;
    for (int i = 0; i < 30; ++i) {
        if (log_mentions_boot(pid)) {
            logged = true;
            break;
        }
        if (WaitForSingleObject(proc, 0) == WAIT_OBJECT_0) {
            boot_dead = GetExitCodeProcess(proc, &boot_exit) != 0;
            break;
        }
        Sleep(100);
    }

    if (!logged) {
        if (boot_dead)
            wprintf(L"image mapped, but no boot line appeared - target exited with 0x%08lX\n",
                    boot_exit);
        else
            wprintf(L"image mapped, but no boot line appeared in the log\n");
        wprintf(L"  the CRT/DllMain did not run - treat as failed\n");
        CloseHandle(proc);
        return false;
    }
    wprintf(L"boot line seen for pid %lu - manual map delivered\n", pid);

    // --dance: stay resident for the life of the client and restore the host
    // module's original pages through every gate scan window.
    if (g_dance) {
        ModuleRef host = module_in(pid, stomp_hit.module);
        if (!host.base) {
            wprintf(L"dance: host module %ls base not found\n", stomp_hit.module.c_str());
            CloseHandle(proc);
            return false;
        }
        bool ok = dance_controller(proc, (uintptr_t)base, image_size, nt, stomp_hit, host.base,
                                   host.path, dance_cave);
        CloseHandle(proc);
        return ok;
    }

    // --watch: keep the injector around long enough to capture how the target
    // dies. 0xC0000409 is a fail-fast from the protection (no dump, no event),
    // 0xC0000005 leaves a Crashpad minidump, anything else is named by its code.
    if (g_watch_ms) {
        DWORD wr = WaitForSingleObject(proc, (DWORD)g_watch_ms);
        if (wr == WAIT_OBJECT_0) {
            DWORD code = 0;
            GetExitCodeProcess(proc, &code);
            wprintf(L"target exited within %llu ms: exit=0x%08lX\n", g_watch_ms, code);
        } else if (wr == WAIT_TIMEOUT) {
            wprintf(L"target alive after %llu ms\n", g_watch_ms);
        } else {
            wprintf(L"watch wait failed (%lu)\n", GetLastError());
        }
    }
    CloseHandle(proc);
    return true;
}

// ---------------------------------------------------------------- loaders
std::vector<uint8_t> loader_stub(uintptr_t remote_path, uintptr_t remote_fn) {
    std::vector<uint8_t> s;
    auto u64 = [&](uint64_t v) {
        for (int i = 0; i < 8; ++i) s.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
    };
    auto u32 = [&](uint32_t v) {
        for (int i = 0; i < 4; ++i) s.push_back((uint8_t)((v >> (i * 8)) & 0xFF));
    };
    s.push_back(0x48); s.push_back(0x83); s.push_back(0xEC); s.push_back(0x28);
    s.push_back(0x48); s.push_back(0xB9); u64(remote_path);
    s.push_back(0x31); s.push_back(0xD2);
    s.push_back(0x41); s.push_back(0xB8); u32(LOAD_WITH_ALTERED_SEARCH_PATH);
    s.push_back(0x48); s.push_back(0xB8); u64(remote_fn);
    s.push_back(0xFF); s.push_back(0xD0);
    s.push_back(0x48); s.push_back(0x83); s.push_back(0xC4); s.push_back(0x28);
    s.push_back(0xC3);
    return s;
}

// A pipe created inside an AppContainer or low-integrity process is not
// connectable from a normal user session, which looks exactly like a dead server.
// Print what the target's token actually says so the pipe question is answered
// with a number instead of a guess.
void report_token(HANDLE proc) {
    HANDLE tok = nullptr;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &tok)) {
        wprintf(L"token: OpenProcessToken failed (%lu)\n", GetLastError());
        return;
    }
    DWORD il = 0, n = 0;
    if (GetTokenInformation(tok, TokenIntegrityLevel, nullptr, 0, &n) ||
        GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
        std::vector<uint8_t> buf(n);
        if (GetTokenInformation(tok, TokenIntegrityLevel, buf.data(), n, &n)) {
            auto* label = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buf.data());
            DWORD rid = *GetSidSubAuthority(label->Label.Sid,
                                            *GetSidSubAuthorityCount(label->Label.Sid) - 1);
            il = rid;
        }
    }
    BOOL appcontainer = FALSE;
    GetTokenInformation(tok, TokenIsAppContainer, &appcontainer, sizeof(appcontainer), &n);
    wprintf(L"token: integrity=0x%lX appcontainer=%d\n", il, appcontainer ? 1 : 0);
    CloseHandle(tok);
}

bool plausible_module_handle(DWORD rc) { return rc >= 0x10000u && rc < 0x80000000u; }

// Leave one anonymous region in the target and exit. `rwx` is the shape every
// manual map needs; `rw` is the control that proves the protection is reacting to
// executable bytes and not to the allocation itself.
bool probe_alloc(DWORD pid, DWORD prot) {
    HANDLE p = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_QUERY_INFORMATION,
                           FALSE, pid);
    if (!p) {
        wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
        return false;
    }
    void* at = xalloc(p, 0x10000, prot);
    if (!at) {
        wprintf(L"VirtualAllocEx(prot=0x%lX) failed (%lu)\n", prot, GetLastError());
        CloseHandle(p);
        return false;
    }
    std::vector<uint8_t> filler(0x10000, 0xCC);
    if (prot != PAGE_READWRITE && !xwrite(p, at, filler.data(), filler.size()))
        wprintf(L"fill failed (%lu)\n", GetLastError());

    MEMORY_BASIC_INFORMATION mbi{};
    VirtualQueryEx(p, at, &mbi, sizeof(mbi));
    wprintf(L"probe: at 0x%llX size 0x%zX prot 0x%lX type 0x%lX state 0x%lX\n",
            (unsigned long long)(uintptr_t)at, mbi.RegionSize, mbi.Protect, mbi.Type, mbi.State);
    CloseHandle(p);
    return true;
}


const wchar_t* status_hint(DWORD rc) {
    switch (rc) {
        case 0xC0000712u: return L"STATUS_PROCESS_IS_PROTECTED - the target image rejects foreign threads";
        case 0xC000071Cu: return L"STATUS_INVALID_THREAD - the protection killed the remote thread";
        case 0xC0000135u: return L"STATUS_DLL_NOT_FOUND - the remote loader could not resolve the path";
        case 0xC0000142u: return L"STATUS_DLL_INIT_FAILED - DllMain returned failure in the target";
        default: return nullptr;
    }
}

void report_remote_result(DWORD rc, const wchar_t* stage) {
    if (const wchar_t* hint = status_hint(rc)) {
        wprintf(L"%ls: 0x%08lX %ls\n", stage, rc, hint);
    } else {
        wprintf(L"%ls: 0x%08lX\n", stage, rc);
    }
}

bool inject_loader(DWORD pid, const std::wstring& dll, const std::wstring& method,
                   const std::wstring& verify) {
    HANDLE proc = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION |
                                  PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                  SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        DWORD err = GetLastError();
        wprintf(L"OpenProcess failed: %lu\n", err);
        if (err == ERROR_ACCESS_DENIED) {
            wprintf(L"  access denied - a protected client (Hyperion) blocks handle-based injection.\n");
            wprintf(L"  see docs/HYPERION.md.\n");
        }
        return false;
    }

    size_t bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* remote = VirtualAllocEx(proc, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        wprintf(L"VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return false;
    }
    if (!xwrite(proc, remote, dll.c_str(), bytes)) {
        wprintf(L"WriteProcessMemory failed: %lu\n", GetLastError());
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
    FARPROC load_ex = kernel ? GetProcAddress(kernel, "LoadLibraryExW") : nullptr;
    FARPROC load_plain = kernel ? GetProcAddress(kernel, "LoadLibraryW") : nullptr;
    if (!load_ex || !load_plain) {
        wprintf(L"GetProcAddress(LoadLibraryExW/LoadLibraryW) failed\n");
        VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
        CloseHandle(proc);
        return false;
    }

    uintptr_t local_kernel = (uintptr_t)kernel;
    uintptr_t fn_rva = (uintptr_t)load_ex - local_kernel;
    uintptr_t plain_rva = (uintptr_t)load_plain - local_kernel;
    ModuleRef remote_kernel = module_in(pid, L"kernel32.dll");

    auto module_present = [&]() {
        for (int i = 0; i < 20; ++i) {
            if (module_in(pid, verify).base) return true;
            Sleep(100);
        }
        return false;
    };

    auto run_remote_thread = [&]() -> bool {
        DWORD exit_code = 0;
        if (remote_kernel.base && fn_rva) {
            std::vector<uint8_t> code = loader_stub((uintptr_t)remote, remote_kernel.base + fn_rva);
            void* stub = VirtualAllocEx(proc, nullptr, code.size(), MEM_COMMIT | MEM_RESERVE,
                                        PAGE_EXECUTE_READWRITE);
            if (stub && xwrite(proc, stub, code.data(), code.size())) {
                HANDLE thread = CreateRemoteThread(
                    proc, nullptr, 0,
                    reinterpret_cast<LPTHREAD_START_ROUTINE>(stub), nullptr, 0, nullptr);
                if (thread) {
                    WaitForSingleObject(thread, 15000);
                    DWORD rc = 0;
                    GetExitCodeThread(thread, &rc);
                    if (plausible_module_handle(rc)) exit_code = rc;
                    else report_remote_result(rc, L"LoadLibraryExW stub");
                    CloseHandle(thread);
                } else {
                    wprintf(L"CreateRemoteThread failed: %lu\n", GetLastError());
                }
                VirtualFreeEx(proc, stub, 0, MEM_RELEASE);
            }
        }
        if (!exit_code && remote_kernel.base) {
            wprintf(L"LoadLibraryExW path failed, falling back to LoadLibraryW\n");
            HANDLE thread = CreateRemoteThread(
                proc, nullptr, 0,
                reinterpret_cast<LPTHREAD_START_ROUTINE>(remote_kernel.base + plain_rva),
                remote, 0, nullptr);
            if (thread) {
                WaitForSingleObject(thread, 10000);
                DWORD rc = 0;
                GetExitCodeThread(thread, &rc);
                if (plausible_module_handle(rc)) exit_code = rc;
                else report_remote_result(rc, L"LoadLibraryW");
                CloseHandle(thread);
            }
        }
        (void)exit_code;
        return module_present();
    };

    auto run_rtl_thread = [&]() -> bool {
        if (!remote_kernel.base) return false;
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto rtl_create = ntdll ? reinterpret_cast<intptr_t(NTAPI*)(
                                     HANDLE, void*, unsigned char, unsigned long, unsigned long*,
                                     unsigned long*, void*, void*, HANDLE*, void*)>(
                                     GetProcAddress(ntdll, "RtlCreateUserThread"))
                                : nullptr;
        if (!rtl_create) {
            wprintf(L"RtlCreateUserThread unavailable\n");
            return false;
        }
        HANDLE thread = nullptr;
        intptr_t st = rtl_create(proc, nullptr, FALSE, 0, nullptr, nullptr,
                                 (void*)(remote_kernel.base + plain_rva), remote, &thread, nullptr);
        if (st != 0) {
            report_remote_result((DWORD)st, L"RtlCreateUserThread");
            return false;
        }
        if (thread) {
            WaitForSingleObject(thread, 10000);
            DWORD rc = 0;
            GetExitCodeThread(thread, &rc);
            if (!plausible_module_handle(rc)) report_remote_result(rc, L"RtlCreated thread");
            CloseHandle(thread);
        }
        return module_present();
    };

    auto run_apc = [&]() -> bool {
        if (!remote_kernel.base) return false;
        HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
        auto nt_alert = ntdll ? reinterpret_cast<intptr_t(NTAPI*)(HANDLE)>(
                                   GetProcAddress(ntdll, "NtAlertThread"))
                              : nullptr;
        auto fn = (PAPCFUNC)(remote_kernel.base + plain_rva);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (snap == INVALID_HANDLE_VALUE) return false;
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        int queued = 0, denied = 0, seen = 0;
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID != pid) continue;
                ++seen;
                HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE,
                                       te.th32ThreadID);
                if (!th) {
                    if (GetLastError() == ERROR_ACCESS_DENIED) ++denied;
                    continue;
                }
                if (QueueUserAPC(fn, th, (ULONG_PTR)remote)) {
                    ++queued;
                    if (nt_alert) nt_alert(th);
                }
                CloseHandle(th);
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        wprintf(L"APC: %d of %d target threads queued (%d thread handles denied)\n", queued, seen,
                denied);
        if (!queued) return false;
        return module_present();
    };

    bool loaded = false;
    if (method == L"thread") loaded = run_remote_thread();
    else if (method == L"rtl") loaded = run_rtl_thread();
    else if (method == L"apc") loaded = run_apc();
    else loaded = run_remote_thread() || run_rtl_thread() || run_apc();

    VirtualFreeEx(proc, remote, 0, MEM_RELEASE);
    CloseHandle(proc);

    if (!loaded) {
        wprintf(L"no loader method produced rbxexec.dll in the target\n");
        wprintf(L"  the module list is the only proof that counts; treat this as a failed injection.\n");
        return false;
    }
    return true;
}

// ---------------------------------------------------------------- image dump
//
// Hyperion maps the client's .text execute-only and hooks the memory APIs
// inside it, so an in-process dump reads back zeros. This process has no such
// hooks: ReadProcessMemory and VirtualProtectEx go straight to the kernel and a
// protection change is honoured for the whole target, so the code can be
// copied out without ever running code in the game.
bool dump_image(DWORD pid, const std::wstring& leaf, const std::wstring& out) {
    // Read-only on purpose. The earlier version asked for PROCESS_VM_OPERATION and
    // flipped 64 KB chunks to PAGE_EXECUTE_READ when a read failed; the client's
    // anti-cheat watches its own page protections and the session died within a
    // second of the dump (CrashHandler session id logged 06:47:41, dump 06:47:40).
    // A page that cannot be read plainly is a page we do not get.
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!p) {
        wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
        return false;
    }

    ModuleRef m = module_in(pid, leaf);
    if (!m.base) {
        wprintf(L"%ls is not in the target's module list\n", leaf.c_str());
        CloseHandle(p);
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    SIZE_T got = 0;
    if (!ReadProcessMemory(p, (void*)m.base, &dos, sizeof(dos), &got) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        wprintf(L"cannot read DOS header at 0x%llX\n", (unsigned long long)m.base);
        CloseHandle(p);
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadProcessMemory(p, (void*)(m.base + dos.e_lfanew), &nt, sizeof(nt), &got) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        wprintf(L"cannot read NT header at 0x%llX\n", (unsigned long long)m.base);
        CloseHandle(p);
        return false;
    }

    size_t size = nt.OptionalHeader.SizeOfImage;
    if (size < 0x1000 || size > (size_t)0x80000000) {
        wprintf(L"implausible image size 0x%zX\n", size);
        CloseHandle(p);
        return false;
    }

    std::ofstream f(out, std::ios::binary | std::ios::trunc);
    if (!f) {
        wprintf(L"cannot create %ls\n", out.c_str());
        CloseHandle(p);
        return false;
    }

    wprintf(L"image base=0x%llX size=0x%zX\n", (unsigned long long)m.base, size);

    const size_t chunk = 64u << 10;
    std::vector<uint8_t> buf(chunk, 0);
    size_t done = 0, faults = 0, unlocks = 0;
    DWORD last_err = 0;

    while (done < size) {
        size_t n = size - done < chunk ? size - done : chunk;
        void* at = (void*)(m.base + done);
        SIZE_T r = 0;
        BOOL ok = ReadProcessMemory(p, at, buf.data(), n, &r);
        if (!ok || r != n) {
            last_err = GetLastError();
        }
        if (!ok || r != n) {
            size_t have = r < n ? (size_t)r : 0;
            memset(buf.data() + have, 0, n - have);
            ++faults;
        }
        f.write(reinterpret_cast<const char*>(buf.data()), (std::streamsize)n);
        done += n;
    }
    f.close();
    CloseHandle(p);

    wprintf(L"written 0x%zX of 0x%zX  unlocks=%zu faults=%zu last_error=%lu\n", done, size,
            unlocks, faults, last_err);
    if (faults) {
        wprintf(L"  zero-filled %zu chunk(s): that memory is unreadable even after a "
                L"protection change\n", faults);
    }
    return faults * chunk < size / 2;  // more than half recovered counts as a dump
}

// ------------------------------------------------------------ cave writer
//
// The mapped image cannot make a page executable on the current client:
// VirtualProtect returns 1655 (ERROR_DYNAMIC_CODE_BLOCKED) in-process, while
// VirtualProtectEx from here works (the block is a usermode hook on the target's
// ntdll, and a cross-process call never enters it). So the stub that moves the
// timer callback into a signed module has to be written from outside, before the
// entry point runs; the image only arms the timer against the address.
//
// Stub: mov rax, <counter>; inc qword [rax]; ret   (14 bytes)
// Landing spot: 0xCC padding inside an executable section, preferably the tail
// of a leaf function that .pdata describes - an unwind of the running callback
// then pops one return address and stops, exactly like a normal leaf frame.
struct CaveHit {
    uintptr_t at = 0;
    uintptr_t module_base = 0;
    std::wstring module;
    std::wstring section;
    size_t offset = 0;
    bool covered = false;
};

constexpr size_t kCaveNeed = 16;                 // 14-byte stub + slack
constexpr size_t kCaveMaxImage = 32u << 20;

bool rread(HANDLE proc, uintptr_t addr, void* dst, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(proc, (LPCVOID)addr, dst, n, &got) && got == n;
}

bool page_valid(const std::vector<uint8_t>& ok, size_t off, size_t n) {
    if (!n) return false;
    size_t first = off / 0x1000;
    size_t last = (off + n - 1) / 0x1000;
    if (last >= ok.size()) return false;
    for (size_t i = first; i <= last; ++i)
        if (!ok[i]) return false;
    return true;
}

// Last run of >= need 0xCC bytes inside [from, to).
bool cc_run(uint8_t* p, size_t from, size_t to, size_t need, size_t& out) {
    bool found = false;
    size_t i = from;
    while (i < to) {
        if (p[i] != 0xCC) {
            ++i;
            continue;
        }
        size_t j = i;
        while (j < to && p[j] == 0xCC) ++j;
        if (j - i >= need) {
            out = i;
            found = true;
        }
        i = j;
    }
    return found;
}

// Same, but a slot that would overlap [avoid_abs, avoid_abs+need) is skipped.
// A stub already written into a CC run splits the run in the live bytes, so the
// remainder is what a second scan of the same module finds.
bool pick_cc_slot(uint8_t* p, size_t from, size_t to, size_t need, uintptr_t base,
                  uintptr_t avoid_abs, size_t& out) {
    size_t at = 0;
    if (!cc_run(p, from, to, need, at)) return false;
    if ((at & 0xFFF) + need > 0x1000) return false;
    if (avoid_abs) {
        const uintptr_t a = base + at;
        if (!(a + need <= avoid_abs || a >= avoid_abs + need)) {
            if (at <= from) return false;
            return pick_cc_slot(p, from, at, need, base, avoid_abs, out);
        }
    }
    out = at;
    return true;
}

struct Sec {
    uint32_t va = 0;
    uint32_t vsize = 0;
    char name[9]{};
    bool exec = false;
};

// The SDK ships RUNTIME_FUNCTION but not the structure it points at.
struct UnwindInfo {
    BYTE version;  // low 3 bits: version; high 5: flags
    BYTE prolog;
    BYTE codes;
    BYTE frame;
};

bool find_cave(HANDLE proc, const MODULEENTRY32W& me, CaveHit& hit, size_t need = kCaveNeed,
               uintptr_t avoid_abs = 0) {
    uintptr_t base = (uintptr_t)me.modBaseAddr;
    size_t size = me.modBaseSize;
    if (size < 0x1000 || size > kCaveMaxImage) return false;

    std::vector<uint8_t> img(size, 0);
    std::vector<uint8_t> ok((size + 0xFFF) / 0x1000, 0);
    for (size_t off = 0; off < size; off += 0x10000) {
        size_t n = std::min<size_t>(0x10000, size - off);
        if (rread(proc, base + off, img.data() + off, n)) {
            size_t cnt = (n + 0xFFF) / 0x1000;
            for (size_t i = 0; i < cnt && off / 0x1000 + i < ok.size(); ++i)
                ok[off / 0x1000 + i] = 1;
        } else {
            for (size_t pg = off; pg < off + n; pg += 0x1000) {
                size_t pn = std::min<size_t>(0x1000, size - pg);
                if (rread(proc, base + pg, img.data() + pg, pn)) ok[pg / 0x1000] = 1;
            }
        }
    }
    if (!ok[0]) return false;

    auto* dos = (IMAGE_DOS_HEADER*)img.data();
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if (dos->e_lfanew <= 0 || (size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > size)
        return false;
    auto* nt = (IMAGE_NT_HEADERS64*)(img.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_EXCEPTION) return false;

    std::vector<Sec> secs;
    auto* sh = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        Sec s{};
        s.va = sh[i].VirtualAddress;
        s.vsize = sh[i].Misc.VirtualSize;
        for (int c = 0; c < 8 && sh[i].Name[c]; ++c) s.name[c] = (char)sh[i].Name[c];
        s.exec = (sh[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
        if (s.vsize) secs.push_back(s);
    }
    auto section_of = [&](uint32_t va) -> const Sec* {
        for (auto& s : secs)
            if (va >= s.va && va < s.va + s.vsize) return &s;
        return nullptr;
    };

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (dir.VirtualAddress && dir.Size >= sizeof(RUNTIME_FUNCTION) &&
        page_valid(ok, dir.VirtualAddress, sizeof(RUNTIME_FUNCTION))) {
        auto* rf = (RUNTIME_FUNCTION*)(img.data() + dir.VirtualAddress);
        size_t count = std::min<size_t>(dir.Size / sizeof(RUNTIME_FUNCTION), 400000);
        for (size_t k = count; k-- > 0;) {
            auto& f = rf[k];
            if (!f.BeginAddress || f.EndAddress <= f.BeginAddress) continue;
            uint32_t len = f.EndAddress - f.BeginAddress;
            if (len < 0x40) continue;
            uint32_t uw = f.UnwindData & ~1u;
            if (!uw || (size_t)uw + 4 > size || !page_valid(ok, uw, 4)) continue;
            auto* ui = (UnwindInfo*)(img.data() + uw);
            if ((ui->version & 7) != 1) continue;
            if ((ui->version >> 3) != 0) continue;  // no EH / UH / chain info
            if (ui->codes != 0) continue;           // leaf: unwind pops RIP only
            auto* sec = section_of(f.BeginAddress);
            if (!sec || !sec->exec) continue;
            if (!page_valid(ok, f.BeginAddress, len)) continue;
            size_t from = len > 0x100 ? f.EndAddress - 0x100 : f.BeginAddress + 0x20;
            size_t at = 0;
            if (!pick_cc_slot(img.data(), from, f.EndAddress, need, base, avoid_abs, at))
                continue;
            hit.at = base + at;
            hit.module_base = base;
            hit.module = me.szModule;
            hit.section.assign(sec->name, sec->name + strlen(sec->name));
            hit.offset = at - sec->va;
            hit.covered = true;
            return true;
        }
    }

    // Fallback: the last CC run in any executable section, page-contained.
    for (auto it = secs.rbegin(); it != secs.rend(); ++it) {
        if (!it->exec || it->vsize < need) continue;
        if (!page_valid(ok, it->va, it->vsize)) continue;
        size_t at = 0;
        if (!pick_cc_slot(img.data(), it->va, it->va + it->vsize, need, base, avoid_abs, at))
            continue;
        hit.at = base + at;
        hit.module_base = base;
        hit.module = me.szModule;
        hit.section.assign(it->name, it->name + strlen(it->name));
        hit.offset = at - it->va;
        hit.covered = false;
        return true;
    }
    return false;
}

std::wstring cave_file() {
    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
    std::wstring p = n ? std::wstring(dir, n) : std::wstring(L".");
    p += L"\\rbxexec";
    CreateDirectoryW(p.c_str(), nullptr);
    return p + L"\\cave.txt";
}

void cave_record(const char* body) {
    std::ofstream f(cave_file(), std::ios::binary | std::ios::trunc);
    f << body;
}

bool write_cave_stub(HANDLE proc, CaveHit& hit, uintptr_t jump_target, uintptr_t& counter) {
    uint8_t code[16]{};
    size_t len = 0;
    uintptr_t page = 0;
    if (jump_target) {
        // mov rax, <target>; jmp rax
        code[0] = 0x48;
        code[1] = 0xB8;
        memcpy(code + 2, &jump_target, sizeof(jump_target));
        code[10] = 0xFF;
        code[11] = 0xE0;
        len = 12;
    } else {
        void* p = xalloc(proc, 0x1000, PAGE_READWRITE);
        if (!p) {
            wprintf(L"  cave: counter page failed (%lu)\n", GetLastError());
            return false;
        }
        page = (uintptr_t)p;
        // mov rax, <counter>; inc qword [rax]; ret
        code[0] = 0x48;
        code[1] = 0xB8;
        memcpy(code + 2, &page, sizeof(page));
        code[10] = 0x48;
        code[11] = 0xFF;
        code[12] = 0x00;
        code[13] = 0xC3;
        len = 14;
    }

    DWORD old = 0;
    if (!VirtualProtectEx(proc, (void*)hit.at, 16, PAGE_EXECUTE_READWRITE, &old)) {
        wprintf(L"  cave: VirtualProtectEx(RWX) failed at 0x%llX (%lu)\n",
                (unsigned long long)hit.at, GetLastError());
        if (page) xfree(proc, (void*)page);
        return false;
    }
    BOOL wrote = xwrite(proc, (void*)hit.at, code, len);
    DWORD err = wrote ? 0 : GetLastError();
    FlushInstructionCache(proc, (void*)hit.at, len);
    DWORD restore = old;
    if (restore & PAGE_EXECUTE_WRITECOPY) restore = PAGE_EXECUTE_READ;
    else if (restore & PAGE_WRITECOPY) restore = PAGE_READONLY;
    DWORD tmp = 0;
    VirtualProtectEx(proc, (void*)hit.at, 16, restore, &tmp);

    if (!wrote) {
        wprintf(L"  cave: WriteProcessMemory failed (%lu)\n", err);
        if (page) xfree(proc, (void*)page);
        return false;
    }
    uint8_t back[16]{};
    if (!rread(proc, hit.at, back, len) || memcmp(back, code, len) != 0) {
        wprintf(L"  cave: readback mismatch\n");
        if (page) xfree(proc, (void*)page);
        return false;
    }
    counter = page;
    return true;
}

// Module candidates for a code cave: the small system DLLs the client loads and
// never calls, preferred order first, then every other non-Roblox module small
// enough to scan.
void cave_module_order(DWORD pid, std::vector<MODULEENTRY32W>& order) {
    const wchar_t* kPrefer[] = {
        L"atlthunk.dll",         L"IconCodecService.dll", L"TextInputFramework.dll",
        L"propsys.dll",          L"msctf.dll",            L"InputHost.dll",
        L"dxcore.dll",           L"WindowsCodecs.dll",    L"windows.storage.dll",
        L"CoreUIComponents.dll", L"TextShaping.dll",      L"edputil.dll",
    };

    std::vector<MODULEENTRY32W> mods;
    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 4; ++attempt) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap != INVALID_HANDLE_VALUE) break;
        // ERROR_BAD_LENGTH is the documented transient: the module list changed
        // between the size probe and the snapshot. Retry; it is not fatal.
        DWORD err = GetLastError();
        wprintf(L"  cave: module snapshot failed (%lu), retry %d\n", err, attempt + 1);
        Sleep(60);
    }
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me{};
        me.dwSize = sizeof(me);
        if (Module32FirstW(snap, &me)) {
            do {
                mods.push_back(me);
            } while (Module32NextW(snap, &me));
        } else {
            wprintf(L"  cave: Module32First failed (%lu)\n", GetLastError());
        }
        CloseHandle(snap);
    }

    auto push = [&](const MODULEENTRY32W& m) {
        for (auto& o : order)
            if (o.modBaseAddr == m.modBaseAddr) return;
        order.push_back(m);
    };
    for (auto* n : kPrefer)
        for (auto& m : mods)
            if (_wcsicmp(m.szModule, n) == 0) push(m);
    for (auto& m : mods) {
        if (m.modBaseSize < 0x2000 || m.modBaseSize > 12u << 20) continue;
        std::wstring leaf = lower(m.szModule);
        if (leaf.find(L"roblox") != std::wstring::npos) continue;
        if (leaf == L"ntdll.dll" || leaf == L"kernel32.dll" || leaf == L"kernelbase.dll" ||
            leaf == L"user32.dll" || leaf == L"win32u.dll" || leaf == L"gdi32.dll")
            continue;
        push(m);
    }
}

bool cave_prepare(DWORD pid, HANDLE proc, uintptr_t jump_target) {
    std::vector<MODULEENTRY32W> order;
    cave_module_order(pid, order);

    int tried = 0;
    for (auto& m : order) {
        if (++tried > 24) break;
        CaveHit hit;
        if (!find_cave(proc, m, hit)) {
            // Uninteresting modules are silent; the preferred ones say why.
            continue;
        }
        uintptr_t counter = 0;
        if (!write_cave_stub(proc, hit, jump_target, counter)) continue;
        char body[640];
        sprintf_s(body,
                  "pid=%lu\nstub=0x%llX\ncounter=0x%llX\nmodule=%ls\nsection=%ls\n"
                  "offset=0x%zX\ncovered=%d\nkind=%s\n",
                  pid, (unsigned long long)hit.at, (unsigned long long)counter,
                  hit.module.c_str(), hit.section.c_str(), hit.offset, hit.covered ? 1 : 0,
                  jump_target ? "jump" : "counter");
        cave_record(body);
        wprintf(L"  cave 0x%llX in %ls!%ls+0x%zX covered=%d\n", (unsigned long long)hit.at,
                hit.module.c_str(), hit.section.c_str(), hit.offset, hit.covered ? 1 : 0);
        wprintf(L"  cave counter 0x%llX\n", (unsigned long long)counter);
        return true;
    }
    cave_record("stub=0\ncounter=0\nmodule=\n");
    wprintf(L"  cave: no usable padding in %d module(s)\n", tried);
    return false;
}

// ------------------------------------------------------------ dance stubs
//
// Compact parked-aware stubs. Both address the mailbox through a signed 32-bit
// RIP-relative displacement, so the mailbox page is allocated within +/-2 GB of
// both stubs (xalloc_near) and the code fits the 18-29 byte alignment padding
// runs that actually exist in loaded system modules:
//
//   timer stub (16 bytes):
//     48 8D 05 dd dd dd dd   lea rax, [rip+box]
//     83 38 00               cmp dword [rax], 0        ; parked?
//     75 03                  jne ret
//     FF 60 08               jmp qword [rax+8]        ; rbx_tq_entry
//     C3                     ret
//
//   postresume stub (18 bytes):
//     48 8D 05 dd dd dd dd   lea rax, [rip+box]
//     83 38 00               cmp dword [rax], 0
//     75 03                  jne parked
//     FF 60 10               jmp qword [rax+0x10]     ; postresume_hook
//     FF 60 18               jmp qword [rax+0x18]     ; prev callback / ret
//
// Neither stub builds a frame: tail-jumping preserves the caller's stack and
// return address. In-flight accounting lives in the mapped entry points
// (rbx_tq_entry and postresume_hook), which increment box+0x04 on entry and
// decrement it before returning. While parked=1, neither stub touches the
// mapped image: the timer stub returns and the postresume stub tail-jumps the
// engine's previous callback (box+0x18 defaults to the timer stub's own `ret`).
//
// Mailbox layout:
//   +0x00 u32 parked                  +0x04 u32 mapped entries in flight
//   +0x08 u64 rbx_tq_entry            (injector)
//   +0x10 u64 postresume_hook         (sched::start)
//   +0x18 u64 previous callback / ret (injector default, sched::start if prev)
constexpr size_t kParkNeed = 18;  // longest stub is 18 bytes

std::vector<uint8_t> park_tq_stub(uintptr_t stub_at, uintptr_t box) {
    const int64_t disp = (int64_t)box - (int64_t)(stub_at + 7);
    if (disp < INT32_MIN || disp > INT32_MAX) return {};
    const uint32_t d = (uint32_t)(int32_t)disp;
    std::vector<uint8_t> c;
    auto put = [&](uint8_t v) { c.push_back(v); };
    put(0x48); put(0x8D); put(0x05);  // lea rax, [rip+disp32]
    for (int i = 0; i < 4; ++i) put((uint8_t)(d >> (8 * i)));
    put(0x83); put(0x38); put(0x00);  // cmp dword [rax], 0
    put(0x75); put(0x03);             // jne +3 (to ret)
    put(0xFF); put(0x60); put(0x08);  // jmp qword [rax+8]
    put(0xC3);                        // ret
    return c;                         // 16 bytes
}

std::vector<uint8_t> park_pr_stub(uintptr_t stub_at, uintptr_t box) {
    const int64_t disp = (int64_t)box - (int64_t)(stub_at + 7);
    if (disp < INT32_MIN || disp > INT32_MAX) return {};
    const uint32_t d = (uint32_t)(int32_t)disp;
    std::vector<uint8_t> c;
    auto put = [&](uint8_t v) { c.push_back(v); };
    put(0x48); put(0x8D); put(0x05);  // lea rax, [rip+disp32]
    for (int i = 0; i < 4; ++i) put((uint8_t)(d >> (8 * i)));
    put(0x83); put(0x38); put(0x00);  // cmp dword [rax], 0
    put(0x75); put(0x03);             // jne +3 (to parked)
    put(0xFF); put(0x60); put(0x10);  // jmp qword [rax+0x10] (postresume_hook)
    put(0xFF); put(0x60); put(0x18);  // parked: jmp qword [rax+0x18] (prev/ret)
    return c;                         // 18 bytes
}

// Writes both stubs into two signed modules (the stomp host is excluded - its
// pages are the ones the controller swaps) and records them in cave.txt.
bool dance_cave_prepare(DWORD pid, HANDLE proc, uintptr_t tq_target,
                        const std::wstring& host_module, DanceCave& out) {
    std::vector<MODULEENTRY32W> order;
    cave_module_order(pid, order);
    auto usable = [&](const MODULEENTRY32W& m) {
        return _wcsicmp(m.szModule, host_module.c_str()) != 0;
    };

    CaveHit tq_hit, pr_hit;
    int tried = 0;
    for (auto& m : order) {
        if (!usable(m)) continue;
        if (++tried > 24) break;
        if (find_cave(proc, m, tq_hit, kParkNeed)) break;
    }
    if (!tq_hit.at) {
        wprintf(L"  dance: no %zu-byte CC run for the timer stub\n", kParkNeed);
        return false;
    }
    // Prefer a second module so each modified page lands in a different module
    // (budget is per-module), then fall back to another run in the same module.
    tried = 0;
    for (auto& m : order) {
        if (!usable(m)) continue;
        if (_wcsicmp(m.szModule, tq_hit.module.c_str()) == 0) continue;
        if (++tried > 24) break;
        if (find_cave(proc, m, pr_hit, kParkNeed)) break;
    }
    if (!pr_hit.at) {
        tried = 0;
        for (auto& m : order) {
            if (!usable(m)) continue;
            if (++tried > 24) break;
            if (find_cave(proc, m, pr_hit, kParkNeed, tq_hit.at)) break;
        }
    }
    if (!pr_hit.at) {
        wprintf(L"  dance: no second %zu-byte CC run for the postresume stub\n", kParkNeed);
        return false;
    }

    uint8_t* box = (uint8_t*)xalloc_near(proc, tq_hit.at, pr_hit.at, 0x1000,
                                         PAGE_READWRITE, 0x70000000ull);
    if (!box) {
        wprintf(L"  dance: near mailbox page failed (%lu)\n", GetLastError());
        return false;
    }
    const uintptr_t box_addr = (uintptr_t)box;

    // The timer stub's last byte is a `ret`; it is a safe parked target for the
    // postresume stub when the engine had no previous callback.
    const uintptr_t ret_gadget = tq_hit.at + 15;
    uint8_t zero[0x40]{};
    memcpy(zero + kBoxActiveTq, &tq_target, sizeof(tq_target));
    memcpy(zero + kBoxParkedPr, &ret_gadget, sizeof(ret_gadget));
    if (!xwrite(proc, box, zero, sizeof(zero))) {
        wprintf(L"  dance: mailbox write failed (%lu)\n", GetLastError());
        xfree(proc, box);
        return false;
    }

    auto write_stub = [&](CaveHit& hit, const std::vector<uint8_t>& code) -> bool {
        if (code.empty() || code.size() > kParkNeed) {
            wprintf(L"  dance: stub encoding failed at 0x%llX\n", (unsigned long long)hit.at);
            return false;
        }
        DWORD old = 0;
        if (!VirtualProtectEx(proc, (void*)hit.at, code.size(), PAGE_EXECUTE_READWRITE, &old)) {
            wprintf(L"  dance: VirtualProtectEx(RWX) failed at 0x%llX (%lu)\n",
                    (unsigned long long)hit.at, GetLastError());
            return false;
        }
        BOOL wrote = xwrite(proc, (void*)hit.at, code.data(), code.size());
        DWORD err = wrote ? 0 : GetLastError();
        FlushInstructionCache(proc, (void*)hit.at, code.size());
        DWORD restore = old;
        if (restore & PAGE_EXECUTE_WRITECOPY) restore = PAGE_EXECUTE_READ;
        else if (restore & PAGE_WRITECOPY) restore = PAGE_READONLY;
        DWORD tmp = 0;
        VirtualProtectEx(proc, (void*)hit.at, code.size(), restore, &tmp);
        if (!wrote) {
            wprintf(L"  dance: WriteProcessMemory failed (%lu)\n", err);
            return false;
        }
        std::vector<uint8_t> back(code.size());
        if (!rread(proc, hit.at, back.data(), back.size()) || back != code) {
            wprintf(L"  dance: stub readback mismatch at 0x%llX\n",
                    (unsigned long long)hit.at);
            return false;
        }
        return true;
    };

    const std::vector<uint8_t> tq_code = park_tq_stub(tq_hit.at, box_addr);
    const std::vector<uint8_t> pr_code = park_pr_stub(pr_hit.at, box_addr);
    if (!write_stub(tq_hit, tq_code) || !write_stub(pr_hit, pr_code)) {
        xfree(proc, box);
        return false;
    }

    char body[1024];
    sprintf_s(body,
              "pid=%lu\nstub=0x%llX\ncounter=0x%llX\nmodule=%ls\nsection=%ls\n"
              "offset=0x%zX\ncovered=%d\nkind=jump\n"
              "parkbox=0x%llX\npoststub=0x%llX\npostmodule=%ls\npostsection=%ls\n"
              "postoffset=0x%zX\npostcovered=%d\ndance=1\n",
              pid, (unsigned long long)tq_hit.at, (unsigned long long)box_addr,
              tq_hit.module.c_str(), tq_hit.section.c_str(), tq_hit.offset,
              tq_hit.covered ? 1 : 0, (unsigned long long)box_addr,
              (unsigned long long)pr_hit.at, pr_hit.module.c_str(), pr_hit.section.c_str(),
              pr_hit.offset, pr_hit.covered ? 1 : 0);
    cave_record(body);
    wprintf(L"  dance timer stub 0x%llX in %ls!%ls+0x%zX covered=%d len=%zu\n",
            (unsigned long long)tq_hit.at, tq_hit.module.c_str(), tq_hit.section.c_str(),
            tq_hit.offset, tq_hit.covered ? 1 : 0, tq_code.size());
    wprintf(L"  dance postresume stub 0x%llX in %ls!%ls+0x%zX covered=%d len=%zu\n",
            (unsigned long long)pr_hit.at, pr_hit.module.c_str(), pr_hit.section.c_str(),
            pr_hit.offset, pr_hit.covered ? 1 : 0, pr_code.size());
    wprintf(L"  dance mailbox 0x%llX (tq target 0x%llX ret %llX)\n",
            (unsigned long long)box_addr, (unsigned long long)tq_target,
            (unsigned long long)ret_gadget);

    out.box = box_addr;
    out.tq_stub = tq_hit.at;
    out.post_stub = pr_hit.at;
    return true;
}

// ------------------------------------------------------------ dance controller
//
// Measured on 0.751: the client re-reads loaded modules' executable pages
// against their on-disk image every ~48.2 s of uptime and terminates the
// process (0xC0000005 at RobloxPlayerBeta.dll+0xCC765C) when a module shows
// more than 17 changed pages. The mapped image is 325 executable pages inside a
// signed host's .text, far over budget; the bypass measured two-sided is to put
// the host's own disk bytes back for the scan window and reapply the image
// after it. This controller stays resident and does that every cycle:
//
//   T(k) = gate_first + gate_period*(k-1) seconds of process uptime
//   park at T - lead, wait until the mailbox says no mapped entry is in flight,
//   snapshot, restore host disk bytes, hold past T + hold, reapply, unpark.
//
// The parked-aware stubs return without entering the mapped image while parked,
// so no thread executes pages that are briefly the host's own code.
bool dance_controller(HANDLE proc, uintptr_t base, size_t image_size, PIMAGE_NT_HEADERS64 nt,
                      const StompHit& sh, uintptr_t host_base, const std::wstring& host_path,
                      const DanceCave& cave) {
    const uintptr_t rva = base - host_base;
    std::vector<uint8_t> disk = read_file(host_path);
    std::vector<uint8_t> orig;
    if (!disk_bytes_for_rva(disk, rva, image_size, orig)) {
        wprintf(L"dance: cannot read host bytes rva=0x%zX size=0x%zX from %ls\n", rva,
                image_size, host_path.c_str());
        return false;
    }

    std::vector<uint8_t> snap(image_size), check(image_size);
    if (!rread(proc, base, snap.data(), image_size)) {
        wprintf(L"dance: snapshot of mapped image failed (%lu)\n", GetLastError());
        return false;
    }

    auto read32 = [&](size_t off, DWORD& v) {
        return rread(proc, cave.box + off, &v, sizeof(v));
    };
    auto write32 = [&](size_t off, DWORD v) {
        return xwrite(proc, (void*)(cave.box + off), &v, sizeof(v));
    };
    auto alive = [&] { return WaitForSingleObject(proc, 0) == WAIT_TIMEOUT; };
    auto uptime = [&] { return target_uptime_seconds(proc); };

    const double up0 = uptime();
    int gate = 1;
    for (;;) {
        const double t = g_gate_first + g_gate_period * (gate - 1);
        if (t - g_dance_lead > up0 + 0.5 || (t > up0 + 4.0 && up0 < t - 3.0)) break;
        ++gate;
    }

    wprintf(L"dance: controller up=%.2fs base=0x%llX host=%ls rva=0x%zX img=0x%zX "
            L"box=0x%llX first-gate=%d\n",
            up0, (unsigned long long)base, host_path.c_str(), rva, image_size,
            (unsigned long long)cave.box, gate);

    // vm.req / vm.txt carry the client executable base: boot::auto_tick resolves
    // RobloxPlayerBeta.exe and writes that as image=, so the refresh service has
    // to be handed the same base, not the stomp host module (windows.storage).
    ModuleRef client = module_in(GetProcessId(proc), L"RobloxPlayerBeta.exe");
    const uintptr_t client_base = (uintptr_t)client.base;
    if (!client_base)
        wprintf(L"dance: RobloxPlayerBeta.exe base not found - vm refresh cannot match image=\n");

    for (;;) {
        const double t = g_gate_first + g_gate_period * (gate - 1);
        double park_at = t - g_dance_lead;
        const double now = uptime();
        if (park_at < now + 0.2) park_at = now + 0.2;

        for (;;) {
            if (!alive()) {
                wprintf(L"dance: target exited before gate %d (up=%.2fs)\n", gate, uptime());
                return true;
            }
            const double rem = park_at - uptime();
            if (rem <= 0) break;
            // A full vm refresh is ~13-18 s on this client; never start one that
            // could run into the park window.
            if (rem > 20.0 && client_base)
                service_vm_refresh(proc, client_base, rem);
            Sleep(rem > 0.1 ? 10 : 1);
        }

        if (!write32(kBoxParked, 1)) {
            wprintf(L"dance: gate %d cannot set the parked flag (%lu)\n", gate, GetLastError());
            return false;
        }
        // Grace: a callback that read parked=0 just before the store finishes
        // its handful of instructions long before this expires. New callbacks
        // see the flag and never touch the mapped image.
        Sleep(150);

        DWORD inflight = 1;
        const double quiesce_deadline = t - 3.2;
        for (;;) {
            if (!read32(kBoxInflight, inflight)) {
                wprintf(L"dance: gate %d mailbox read failed (%lu)\n", gate, GetLastError());
                return false;
            }
            if (!inflight) {
                // A mapped entry decrements before its epilogue and return, and a
                // callback that read parked=0 just before the store may still be
                // about to enter. Settle, then confirm nothing entered.
                Sleep(40);
                if (!read32(kBoxInflight, inflight)) {
                    wprintf(L"dance: gate %d mailbox read failed (%lu)\n", gate,
                            GetLastError());
                    return false;
                }
                if (!inflight) break;
            }
            if (uptime() >= quiesce_deadline) break;
            Sleep(5);
        }
        const double up_park = uptime();
        if (inflight) {
            wprintf(L"dance: gate %d up=%.2fs BUSY inflight=%lu - host bytes not restored\n",
                    gate, up_park, inflight);
            write32(kBoxParked, 0);
            ++gate;
            continue;
        }

        if (!rread(proc, base, snap.data(), image_size)) {
            wprintf(L"dance: gate %d live snapshot failed (%lu)\n", gate, GetLastError());
            write32(kBoxParked, 0);
            return false;
        }

        DWORD old = 0;
        const bool rw = VirtualProtectEx(proc, (void*)base, image_size, PAGE_READWRITE, &old) != 0;
        const DWORD err = rw ? 0 : GetLastError();
        const bool wrote = rw && xwrite(proc, (void*)base, orig.data(), image_size);
        DWORD tmp = 0;
        if (rw) VirtualProtectEx(proc, (void*)base, image_size, PAGE_EXECUTE_READ, &tmp);
        FlushInstructionCache(proc, (void*)base, image_size);
        const bool verified = wrote && rread(proc, base, check.data(), image_size) && check == orig;
        wprintf(L"dance: gate %d PARK up=%.2fs T=%.2fs lead=%.2fs rw=%d err=%lu old=%08lX "
                L"restore=%ls\n",
                gate, up_park, t, t - up_park, rw ? 1 : 0, err, old,
                verified ? L"ok" : L"MISMATCH");
        if (!verified) {
            DWORD o2 = 0;
            if (VirtualProtectEx(proc, (void*)base, image_size, PAGE_READWRITE, &o2))
                xwrite(proc, (void*)base, snap.data(), image_size);
            protect_sections(proc, base, nt);
            write32(kBoxParked, 0);
            return false;
        }

        const double unpark_at = t + g_dance_hold;
        for (;;) {
            if (!alive()) {
                wprintf(L"dance: target died parked at up=%.2fs (gate %d)\n", uptime(), gate);
                return false;
            }
            const double rem = unpark_at - uptime();
            if (rem <= 0) break;
            Sleep(rem > 0.1 ? 10 : 1);
        }

        DWORD o2 = 0;
        const bool rw2 = VirtualProtectEx(proc, (void*)base, image_size, PAGE_READWRITE, &o2) != 0;
        const bool wrote2 = rw2 && xwrite(proc, (void*)base, snap.data(), image_size);
        protect_sections(proc, base, nt);
        FlushInstructionCache(proc, (void*)base, image_size);
        const bool verified2 = wrote2 && rread(proc, base, check.data(), image_size) && check == snap;
        DWORD after = 0;
        read32(kBoxInflight, after);
        const bool cleared = write32(kBoxParked, 0);
        const double up_unpark = uptime();
        wprintf(L"dance: gate %d UNPARK up=%.2fs (T+%.2fs) rw=%d reapply=%ls flag=%d "
                L"inflight=%lu\n",
                gate, up_unpark, up_unpark - t, rw2 ? 1 : 0, verified2 ? L"ok" : L"MISMATCH",
                cleared ? 1 : 0, after);
        if (!verified2) return false;
        ++gate;
    }
}

// ---------------------------------------------------------------- peek
//
// Read a handful of qwords from the target without running anything inside it.
// The cave stub has no way to report (a call to WriteFile would put foreign code
// back on the stack), so the counter it bumps is read from outside instead.
bool peek_qwords(DWORD pid, unsigned long long addr, int count) {
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!p) {
        wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
        return false;
    }
    for (int i = 0; i < count; ++i) {
        unsigned long long a = addr + (unsigned long long)i * 8;
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(p, reinterpret_cast<LPCVOID>(a), &mbi, sizeof(mbi))) {
            wprintf(L"  [%016llX] query failed (%lu)\n", a, GetLastError());
            continue;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & PAGE_GUARD) ||
            mbi.Protect == PAGE_NOACCESS) {
            wprintf(L"  [%016llX] unreadable (state=%lu prot=0x%lX)\n", a, mbi.State, mbi.Protect);
            continue;
        }
        unsigned long long v = 0;
        SIZE_T got = 0;
        if (ReadProcessMemory(p, reinterpret_cast<LPCVOID>(a), &v, sizeof(v), &got) &&
            got == sizeof(v)) {
            wprintf(L"  [%016llX] %llu (0x%llX)\n", a, v, v);
        } else {
            wprintf(L"  [%016llX] read failed (%lu)\n", a, GetLastError());
        }
    }
    CloseHandle(p);
    return true;
}

// ---------------------------------------------------------------- vm locate
//
// The sweep that used to run inside the client froze it. Measured twice: 1.2 GB
// of 16-byte-stride reads driven from a client-owned thread starves the render
// thread, and Windows paints the window "Not Responding" within five seconds.
// The same scan from out here is a bulk ReadProcessMemory copy plus a linear
// pass: no client thread is involved, and the copy runs at memory speed.
//
// The pattern is the global_State graph, validated field by field, never a single
// magic value:
//   g + 0xA8             -> mainthread, 8-aligned, in user space
//   mainthread + 0x18    -> g                      (lua_State::global back-pointer)
//   mainthread + 0x20/38 -> base/top, plausible, top >= base, 16-aligned
//   g + 0x620            -> registry TValue value, plausible
//   g + 0x62C            -> registry TValue tag, 6..10 (table)
// A false positive has to satisfy all six at once inside a 21 KB object.
#include "vmfind.hpp"
#include "xrun.hpp"

std::wstring default_vm_path() {
    wchar_t* la = nullptr;
    size_t n = 0;
    _wdupenv_s(&la, &n, L"LOCALAPPDATA");
    std::wstring base = la ? la : L"C:\\";
    free(la);
    return base + L"\\rbxexec\\vm.txt";
}

// The DLL reads this back with a byte parser, not a JSON library, so the format
// is one key=hex line at a time and nothing else. A stale file is worse than no
// file, so it is written to .tmp and moved into place in one call.
bool write_vm_file(const std::wstring& path, DWORD pid, uint64_t image_base, const vmfind::Hit& h,
                   const std::vector<vmfind::Hit>& hits, uint64_t scanned, int regions,
                   uint64_t took_ms) {
    std::wstring tmp = path + L".tmp";
    FILE* f = nullptr;
    if (_wfopen_s(&f, tmp.c_str(), L"wb") != 0 || !f) {
        wprintf(L"cannot write %ls (%lu)\n", tmp.c_str(), GetLastError());
        return false;
    }
    // pid is the validity key: the heap is per-process, so a mainthread left over
    // from the previous launch is a pointer into an address space that no longer
    // exists. A reader that ignores pid will call into nothing.
    fprintf(f, "pid=%lu\n", pid);
    fprintf(f, "image=0x%llX\n", (unsigned long long)image_base);
    fprintf(f, "g=0x%llX\n", (unsigned long long)h.global);
    fprintf(f, "mainthread=0x%llX\n", (unsigned long long)h.mainthread);
    fprintf(f, "top=0x%llX\n", (unsigned long long)h.top);
    fprintf(f, "base=0x%llX\n", (unsigned long long)h.base);
    fprintf(f, "stack=0x%llX\n", (unsigned long long)h.stack);
    fprintf(f, "stack_last=0x%llX\n", (unsigned long long)h.stack_last);
    fprintf(f, "ci=0x%llX\n", (unsigned long long)h.ci);
    fprintf(f, "stacksize=%u\n", h.stacksize);
    fprintf(f, "mainthread_off=0x%X\n", h.mainthread_off);
    // Graph anchors the mapped DLL re-proves inside the client (prelocated_hit):
    // gt is lua_State::gt, registry is the global_State::registry TValue value,
    // tt_off is the GCObject tt byte offset, tag is the registry TValue tag.
    fprintf(f, "gt=0x%llX\n", (unsigned long long)h.gt);
    fprintf(f, "registry=0x%llX\n", (unsigned long long)h.registry);
    fprintf(f, "tt_off=%d\n", h.tt_off);
    fprintf(f, "tag=%u\n", h.tag);
    // Every graph the scan proved, in scan order. A joined client has more than
    // one live Luau VM (the pre-join home DataModel and the game DataModel); the
    // DLL asks each candidate for game.PlaceId and binds the one that answers > 0.
    fprintf(f, "cands=%zu\n", hits.size());
    for (const auto& c : hits) {
        fprintf(f, "cand=0x%llX,0x%llX\n", (unsigned long long)c.mainthread,
                (unsigned long long)c.global);
    }
    fprintf(f, "scanned=%llu\n", (unsigned long long)scanned);
    fprintf(f, "regions=%d\n", regions);
    fprintf(f, "took_ms=%llu\n", (unsigned long long)took_ms);
    fclose(f);
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING)) {
        wprintf(L"cannot move %ls into place (%lu)\n", tmp.c_str(), GetLastError());
        return false;
    }
    return true;
}

// ------------------------------------------------------- vm refresh service
//
// The mapped DLL's auto-follow cannot scan 2+ GB from a client thread without
// freezing the renderer, and vm.txt is written only at attach time. So when the
// DLL needs a state it does not already hold (a game joined after the attach,
// or a place switch), boot::auto_tick drops %LOCALAPPDATA%\rbxexec\vm.req with a
// nonce and polls vm.ready. This runs from the controller's pre-gate wait loop:
// vmfind::find reads the target from outside the process, write_vm_file
// publishes every graph it proves, and vm.ready carries the nonce back.
// image_base is the host module base (RobloxPlayerBeta.exe), not the mapped
// cave: the DLL's image= is the same value prelocated_hit compares vm.txt's
// image= against, so a refresh the DLL cannot read would be worse than none.
bool service_vm_refresh(HANDLE proc, uintptr_t image_base, double seconds_to_park) {
    static uint64_t last_check = 0;
    static uint64_t last_nonce = 0;
    const uint64_t now = GetTickCount64();
    if (now - last_check < 500) return false;
    last_check = now;
    if (seconds_to_park < 20.0) return false;

    std::wstring vm_path = default_vm_path();
    const size_t slash = vm_path.find_last_of(L'\\');
    const std::wstring dir =
        slash == std::wstring::npos ? std::wstring() : vm_path.substr(0, slash + 1);
    const std::wstring req_path = dir + L"vm.req";
    const std::wstring ack_path = dir + L"vm.ready";

    FILE* f = nullptr;
    if (_wfopen_s(&f, req_path.c_str(), L"rb") != 0 || !f) return false;
    unsigned long long nonce = 0, image = 0;
    unsigned long req_pid = 0;
    char line[160];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long v = 0;
        unsigned long p = 0;
        if (sscanf_s(line, "nonce=0x%llx", &v) == 1) nonce = v;
        else if (sscanf_s(line, "pid=%lu", &p) == 1) req_pid = p;
        else if (sscanf_s(line, "image=0x%llx", &v) == 1) image = v;
    }
    fclose(f);
    if (!nonce || nonce == last_nonce) return false;
    const DWORD pid = GetProcessId(proc);
    if (req_pid && req_pid != pid) return false;
    if (image && image != image_base) return false;
    last_nonce = nonce;

    vmfind::Hit hit;
    uint64_t scanned = 0;
    int regions = 0, candidates = 0;
    std::vector<vmfind::Hit> hits;
    const ULONGLONG t0 = GetTickCount64();
    const bool found = vmfind::find(proc, hit, scanned, regions, candidates, &hits);
    const ULONGLONG took = GetTickCount64() - t0;
    if (found && !hits.empty())
        write_vm_file(vm_path, pid, image_base, hits.front(), hits, scanned, regions, took);

    const std::wstring tmp = ack_path + L".tmp";
    FILE* a = nullptr;
    if (_wfopen_s(&a, tmp.c_str(), L"wb") == 0 && a) {
        fprintf(a, "nonce=0x%llX\nhits=%zu\n", nonce, hits.size());
        fclose(a);
        if (!MoveFileExW(tmp.c_str(), ack_path.c_str(), MOVEFILE_REPLACE_EXISTING))
            wprintf(L"dance: cannot move %ls into place (%lu)\n", tmp.c_str(), GetLastError());
    } else {
        wprintf(L"dance: cannot write %ls (%lu)\n", tmp.c_str(), GetLastError());
    }
    wprintf(L"dance: vm refresh nonce=0x%llX hits=%zu scanned=%.1f MB took=%llums\n", nonce,
            hits.size(), (double)scanned / (1024.0 * 1024.0), (unsigned long long)took);
    return found;
}

// ---------------------------------------------------------------- merged dump
//
// Hyperion keeps most of .text encrypted and decrypts a page only around the
// time it executes, so one snapshot is a patchwork: the hot pages read as code
// and everything else reads as noise (measured: plaintext pages sit at ~38% high
// bytes with visible int3/zero padding, encrypted ones at ~50% with none).
//
// One page per 4 KB, sampled over several passes, and the first pass that sees a
// page in code shape wins. Between passes the client keeps running, so the pages
// that decrypt are whatever it needs next - which over a minute covers the Lua
// VM paths a script executor calls.
bool dump_merge(DWORD pid, const std::wstring& leaf, const std::wstring& out, int passes) {
    HANDLE p = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!p) {
        wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
        return false;
    }
    ModuleRef m = module_in(pid, leaf);
    if (!m.base) {
        wprintf(L"%ls is not in the target's module list\n", leaf.c_str());
        CloseHandle(p);
        return false;
    }
    IMAGE_DOS_HEADER dos{};
    SIZE_T got0 = 0;
    if (!ReadProcessMemory(p, (void*)m.base, &dos, sizeof(dos), &got0) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE) {
        wprintf(L"cannot read DOS header at 0x%llX\n", (unsigned long long)m.base);
        CloseHandle(p);
        return false;
    }
    IMAGE_NT_HEADERS64 nt{};
    if (!ReadProcessMemory(p, (void*)(m.base + dos.e_lfanew), &nt, sizeof(nt), &got0) ||
        nt.Signature != IMAGE_NT_SIGNATURE) {
        wprintf(L"cannot read NT headers\n");
        CloseHandle(p);
        return false;
    }
    const size_t kPage = 0x1000;
    const size_t size = nt.OptionalHeader.SizeOfImage;
    // Whole pages only. size/0x1000 + 1 was off by one and the resume loop's
    // page pointer walked one page past the buffer (0xC0000005).
    const size_t pages = size / kPage;
    std::vector<uint8_t> image(size, 0), page(kPage, 0);
    std::vector<uint16_t> best(pages, 0xFFFF);  // fewest high bytes seen for this page
    std::vector<uint8_t> have(pages, 0);

    size_t total_plain = 0;

    // Resume from a previous session when the file already holds this build:
    // coverage should grow across runs, not restart from zero every time.
    {
        std::ifstream prev(out, std::ios::binary);
        if (prev) {
            prev.read(reinterpret_cast<char*>(image.data()), (std::streamsize)size);
            if ((size_t)prev.gcount() == size) {
                size_t kept = 0;
                for (size_t idx = 0; idx < pages; ++idx) {
                    if (idx * kPage + kPage > size) break;
                    const uint8_t* q = image.data() + idx * kPage;
                    int high = 0, nz = 0;
                    for (size_t i = 0; i < kPage; ++i) {
                        if (q[i] >= 0x80) ++high;
                        if (q[i]) ++nz;
                    }
                    if (!nz) continue;
                    if (idx == 0) {
                        have[idx] = 1;
                        best[idx] = 0;
                        ++kept;
                        continue;
                    }
                    int score = high > 1600 ? high - 1600 : 1600 - high;
                    if (score > 420) continue;
                    have[idx] = 1;
                    best[idx] = (uint16_t)score;
                    ++kept;
                }
                wprintf(L"resumed %ls with %zu captured pages\n", out.c_str(), kept);
                total_plain += kept;
            }
        }
    }

    // A burst dump starves the render thread and the client stops responding.
    // The same volume spread out is invisible, and every extra second buys
    // pages Hyperion has decrypted but not yet re-encrypted.
    int seconds = 0;
    {
        wchar_t v[32]{};
        if (GetEnvironmentVariableW(L"RBXEXEC_SAMPLE_SECONDS", v, 32)) seconds = _wtoi(v);
    }
    int mbps = 48;
    {
        wchar_t v[32]{};
        if (GetEnvironmentVariableW(L"RBXEXEC_SAMPLE_MBPS", v, 32)) mbps = _wtoi(v);
    }
    const ULONGLONG deadline = seconds > 0 ? GetTickCount64() + (ULONGLONG)seconds * 1000ull : 0;
    const ULONGLONG per_tick = (ULONGLONG)(mbps > 0 ? mbps : 4000) * 1000000ull / 100ull;
    ULONGLONG tick_at = GetTickCount64(), tick_bytes = 0;
    ULONGLONG started = GetTickCount64(), last_report = started, last_flush = started;

    for (int pass = 0; deadline ? GetTickCount64() < deadline : pass < passes; ++pass) {
        size_t plain = 0, fresh = 0;
        for (size_t off = 0; off + kPage <= size; off += kPage) {
            const size_t idx = off / kPage;
            // Once a page is captured, resample it only a quarter of the time:
            // the point of a long sample is the pages still missing.
            if (have[idx] && idx != 0 && (((size_t)pass + idx) & 3) != 0) continue;
            SIZE_T got = 0;
            if (!ReadProcessMemory(p, (void*)(m.base + off), page.data(), kPage, &got) ||
                got != kPage)
                continue;
            tick_bytes += kPage;
            if (tick_bytes >= per_tick) {
                ULONGLONG now = GetTickCount64();
                ULONGLONG spent = now - tick_at;
                if (spent < 10) Sleep((DWORD)(10 - spent));
                tick_at = GetTickCount64();
                tick_bytes = 0;
            }
            int high = 0;
            for (size_t i = 0; i < kPage; ++i)
                if (page[i] >= 0x80) ++high;
            // Ciphertext sits at ~50% high bytes (2048), decrypted MSVC code at
            // ~40% (1600), an untouched zero page at 0%. Distance from the code
            // mode separates all three; "first page that is not obviously
            // ciphertext" does not, because a zero page also passes that test and
            // then wins every later comparison.
            int score = high > 1600 ? high - 1600 : 1600 - high;
            // The PE header page is mostly zeros and ASCII, so it never looks
            // like code and the entropy filter would discard it — but it is the
            // only place SizeOfImage and the exception directory live, and
            // without those the dump cannot be parsed as an image at all.
            if (idx == 0) {
                std::memcpy(image.data() + off, page.data(), kPage);
                if (!have[idx]) {
                    have[idx] = 1;
                    ++fresh;
                    ++total_plain;
                }
                continue;
            }
            if (score > 420) continue;
            ++plain;
            if (score >= best[idx]) continue;
            std::memcpy(image.data() + off, page.data(), kPage);
            best[idx] = (uint16_t)score;
            if (!have[idx]) {
                have[idx] = 1;
                ++fresh;
                ++total_plain;
            }
        }
        ULONGLONG now = GetTickCount64();
        if (now - last_report >= 10000 || pass == 0) {
            wprintf(L"t=%llus pass=%d plain=%zu new=%zu kept=%zu/%zu\n",
                    (unsigned long long)((now - started) / 1000ull), pass + 1, plain, fresh,
                    total_plain, pages);
            last_report = now;
        }
        // Flush periodically: a client restart must not throw away the pages
        // this session already recovered.
        if (now - last_flush >= 60000) {
            std::ofstream f(out, std::ios::binary);
            if (f) f.write(reinterpret_cast<const char*>(image.data()), (std::streamsize)size);
            last_flush = now;
        }
    }

    std::ofstream f(out, std::ios::binary);
    if (!f) {
        wprintf(L"cannot write %ls\n", out.c_str());
        CloseHandle(p);
        return false;
    }
    f.write(reinterpret_cast<const char*>(image.data()), (std::streamsize)size);
    CloseHandle(p);
    wprintf(L"wrote %llu bytes, %zu of %zu pages readable\n", (unsigned long long)size,
            total_plain, size / kPage);
    return true;
}

// ------------------------------------------------------------ external exec
//
// The whole execution path with the client's own code, from outside the
// process: sweep for the state, borrow a pool thread for one call at a time,
// compile the chunk with the engine's luau_load, run it with the engine's
// lua_resume. No image is mapped, no thread is created, no page stays
// executable for longer than one call.
std::wstring vm_file_path() {
    wchar_t* la = nullptr;
    size_t n = 0;
    _wdupenv_s(&la, &n, L"LOCALAPPDATA");
    std::wstring base = la ? la : L"C:\\";
    free(la);
    return base + L"\\rbxexec\\vm.txt";
}

// The cached state is only valid for the launch that wrote it: the heap is
// per-process, so a stale mainthread is a pointer into a dead address space.
// pid is the key - a mismatch or an unreadable state means sweep again.
uint64_t cached_state(uintptr_t image_base, DWORD pid) {
    std::ifstream f(vm_file_path());
    if (!f) return 0;
    std::string body((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    uint64_t img = 0, mt = 0, file_pid = 0;
    auto grab = [&](const char* key, uint64_t& out) {
        size_t p = body.find(std::string(key) + "=0x");
        if (p == std::string::npos) {
            p = body.find(std::string(key) + "=");
            if (p == std::string::npos) return false;
            out = strtoull(body.c_str() + p + strlen(key) + 1, nullptr, 10);
            return out != 0;
        }
        out = strtoull(body.c_str() + p + strlen(key) + 3, nullptr, 16);
        return out != 0;
    };
    if (!grab("pid", file_pid) || file_pid != pid) return 0;
    if (!grab("image", img) || img != image_base) return 0;
    if (!grab("mainthread", mt)) return 0;
    return mt;
}

const char* kProbeChunk =
    "return \"RBXEXEC|\" .. tostring(typeof(game)) .. \"|\" .. tostring(typeof(task)) .. "
    "\"|\" .. tostring(typeof(Instance)) .. \"|\" .. tostring(pcall(function() return "
    "game:GetService(\"Players\") end))";

int run_external(DWORD pid, const std::wstring& name, const std::string& source, bool raw,
                 bool search, bool no_probe = false, bool abi = false,
                 const std::wstring& capture_out = L"", uintptr_t capture_rva = 0,
                 size_t capture_len = 0, bool ping = false, int idle_ms = 0) {
    HANDLE proc = OpenProcess(PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                                  PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
        return 1;
    }
    ModuleRef m = module_in(pid, name);
    if (!m.base) {
        wprintf(L"%ls is not in the target's module list\n", name.c_str());
        CloseHandle(proc);
        return 1;
    }
    wprintf(L"target 0x%llX (pid %lu, %ls)\n", (unsigned long long)m.base, pid, name.c_str());

    xrun::BuildCheck bc = xrun::verify_build(proc, m.base);
    if (!bc.ok) {
        wprintf(L"build check failed: %hs\n", bc.why.c_str());
        wprintf(L"  nothing was called - the RVAs in injector/xrun.hpp are for another build\n");
        CloseHandle(proc);
        return 1;
    }
    if (bc.cold)
        wprintf(L"build check: %d prologue(s) verified, %hs\n", bc.readable, bc.why.c_str());

    std::vector<uint64_t> states;
    const uint64_t force_state = g_force_state;
    if (force_state) {
        states.push_back(force_state);
        wprintf(L"state forced: 0x%llX (sweep skipped)\n", (unsigned long long)force_state);
    }
    uint64_t cached = (search || force_state) ? 0 : cached_state(m.base, pid);
    if (cached) {
        xrun::StateInfo st;
        if (xrun::read_state(proc, cached, st)) {
            wprintf(L"state from vm.txt: 0x%llX (status %u)\n", (unsigned long long)cached,
                    st.status);
            states.push_back(cached);
        } else {
            wprintf(L"vm.txt state 0x%llX is gone - sweeping\n", (unsigned long long)cached);
        }
    }
    if (states.empty()) {
        ULONGLONG t0 = GetTickCount64();
        // (sweep only when neither --state nor a live vm.txt supplied one)
        vmfind::Hit hit;
        uint64_t scanned = 0;
        int regions = 0, candidates = 0;
        std::vector<vmfind::Hit> hits;
        bool ok = vmfind::find(proc, hit, scanned, regions, candidates, &hits);
        wprintf(L"sweep: %.1f MB over %d regions, %d stack-shaped, %llu ms\n",
                (double)scanned / (1024.0 * 1024.0), regions, candidates,
                (unsigned long long)(GetTickCount64() - t0));
        if (!ok) {
            wprintf(L"no lua_State found\n");
            CloseHandle(proc);
            return 1;
        }
        // Cache it for the next --run in the same launch: the sweep is 5 s of
        // bulk reads the client does not need to pay twice.
        write_vm_file(default_vm_path(), pid, m.base, hit, hits, scanned, regions,
                      GetTickCount64() - t0);
        for (auto& h : hits) states.push_back(h.mainthread);
    }

    if (idle_ms) {
        // Read-only: how often is each candidate state sitting at its base
        // CallInfo with status 0? That window is the only moment the VM is not
        // using the state, and it is the only moment a call from another thread
        // is legal.
        struct Stat {
            uint64_t L;
            int idle = 0;
            int total = 0;
            int longest = 0;
            int run = 0;
        };
        std::vector<Stat> stats;
        for (uint64_t L : states) stats.push_back({L});
        ULONGLONG t0 = GetTickCount64();
        while (GetTickCount64() - t0 < (ULONGLONG)idle_ms) {
            for (auto& s : stats) {
                xrun::StateInfo si;
                ++s.total;
                bool ok = xrun::read_state(proc, s.L, si);
                if (ok && si.status == 0 && si.ci == si.base_ci) {
                    ++s.idle;
                    if (++s.run > s.longest) s.longest = s.run;
                } else {
                    s.run = 0;
                }
            }
            Sleep(0);
        }
        for (auto& s : stats) {
            wprintf(L"  state 0x%llX idle %d/%d (%.1f%%) longest run %d\n",
                    (unsigned long long)s.L, s.idle, s.total,
                    s.total ? 100.0 * s.idle / s.total : 0.0, s.longest);
        }
        CloseHandle(proc);
        return 0;
    }

    // On a joined client the VM thread is the only safe borrower: it owns the
    // lua_State while it runs, so a call from it cannot race the engine. A bare
    // shell has no such thread, and there the pool worker is the right choice.
    DWORD tid = pick_vm_thread(pid, m.base);
    bool on_vm = tid != 0;
    if (!tid) tid = pick_entry_thread(proc, pid);
    if (!tid) {
        wprintf(L"no waiting thread to borrow\n");
        CloseHandle(proc);
        return 1;
    }
    wprintf(L"  entry thread: tid %lu %ls\n", tid,
            on_vm ? L"(inside the Lua VM)" : L"(ntdll pool worker)");

    // A self-loop inside the target's own ntdll: the borrowed thread returns into
    // it and waits there. No executable memory is created in the process.
    ModuleRef nt = module_in(pid, L"ntdll.dll");
    xrun::Gadget gadget = xrun::find_selfloop(proc, nt.base);
    if (!gadget.addr) {
        wprintf(L"no EB FE self-loop found in the target's ntdll - nothing was called\n");
        CloseHandle(proc);
        return 1;
    }
    wprintf(L"return gadget 0x%llX (ntdll+0x%llX)\n", (unsigned long long)gadget.addr,
            (unsigned long long)(gadget.addr - nt.base));

    uint64_t chosen = 0;
    for (uint64_t L : states) {
        xrun::StateInfo st;
        if (!xrun::read_state(proc, L, st)) {
            wprintf(L"  state 0x%llX: unreadable\n", (unsigned long long)L);
            continue;
        }
        wprintf(L"  state 0x%llX g=0x%llX status=%u ci=0x%llX base_ci=0x%llX top=0x%llX base=0x%llX %ls\n",
                (unsigned long long)L, (unsigned long long)st.g, st.status,
                (unsigned long long)st.ci, (unsigned long long)st.base_ci,
                (unsigned long long)st.top, (unsigned long long)st.base,
                st.resumable ? L"resumable" : L"busy");
        if (!st.resumable) continue;
        if (ping) {
            wprintf(L"  ping: lua_checkstack(L, 8) on 0x%llX\n", (unsigned long long)L);
            xrun::CallOut p =
                xrun::call_fn(proc, tid, gadget, m.base + xrun::kRvaLuaCheckstack, L, 8, 0, 0,
                              8000);
            wprintf(L"  ping returned=%d value=%lld thread_gone=%d %llu ms %hs\n", (int)p.returned,
                    (long long)p.value, (int)p.thread_gone, (unsigned long long)p.ms,
                    p.note.empty() ? "" : p.note.c_str());
            CloseHandle(proc);
            return 0;
        }
        if (!capture_out.empty()) {
            wprintf(L"  capture: one load call on 0x%llX, reading the function while it runs\n",
                    (unsigned long long)L);
            xrun::Capture cap;
            xrun::CallOut co;
            if (capture_len) cap.buf.assign(capture_len, 0);
            if (capture_rva) cap.at = m.base + capture_rva;
            if (!xrun::capture_load(proc, tid, gadget, m.base, L, "=probe", source, cap, co))
                wprintf(L"  capture: cannot stage a page\n");
            wprintf(L"  call returned=%d value=%lld thread_gone=%d %llu ms %hs\n", (int)co.returned,
                    (long long)co.value, (int)co.thread_gone, (unsigned long long)co.ms,
                    co.note.empty() ? "" : co.note.c_str());
            wprintf(L"  capture: got=%d tries=%llu last_error=%lu of %zu bytes\n", (int)cap.got,
                    (unsigned long long)cap.tries, cap.last_error, cap.buf.size());
            if (cap.got) {
                FILE* f = nullptr;
                if (_wfopen_s(&f, capture_out.c_str(), L"wb") == 0 && f) {
                    fwrite(cap.buf.data(), 1, cap.buf.size(), f);
                    fclose(f);
                    wprintf(L"  wrote %ls\n", capture_out.c_str());
                }
                std::string head = xrun::hexdump(cap.buf.data(), 48);
                wprintf(L"  first 48 bytes: %hs\n", head.c_str());
            }
            CloseHandle(proc);
            return 0;
        }
        if (abi) {
            wprintf(L"  abi probe on 0x%llX (source %zu bytes):\n", (unsigned long long)L,
                    source.size());
            std::vector<xrun::LoadTry> tries =
                xrun::abi_probe(proc, tid, gadget, m.base, L, source, "=probe");
            for (auto& t : tries) {
                wprintf(L"    [%d] %-22hs load=%lld tag=%u %llu ms  \"%hs\"\n", t.order + 1,
                        t.shape, t.status, t.tag, (unsigned long long)t.ms, t.text.c_str());
            }
            CloseHandle(proc);
            return 0;
        }
        if (no_probe) {
            chosen = L;
            break;
        }

        xrun::ChunkResult probe =
            xrun::run_chunk(proc, tid, gadget, m.base, L, kProbeChunk, "=probe", "RBXEXEC");
        wprintf(L"    probe load=%lld resume=%lld tag=%u %hs%hs\n", probe.load_status,
                probe.resume_status, probe.top_tag,
                probe.text.empty() ? "" : probe.text.c_str(),
                probe.note.empty() ? "" : probe.note.c_str());
        if (!probe.debug.empty()) wprintf(L"    error object:\n%hs\n", probe.debug.c_str());
        if (!probe.load_ok) {
            std::string dump = xrun::dump_stack(proc, L, 6);
            wprintf(L"    stack:\n%hs", dump.c_str());
        }
        if (probe.load_ok && probe.ran && probe.text.rfind("RBXEXEC", 0) == 0) {
            chosen = L;
            break;
        }
    }
    if (!chosen) {
        wprintf(L"no state answered the probe - nothing was executed\n");
        CloseHandle(proc);
        return 2;
    }

    // The chunk runs under task.spawn by default: a script that yields or loops
    // must not own the state's main thread when this process exits.
    std::string body;
    if (raw) {
        body = source;
    } else {
        body = "task.spawn(function()\n";
        body += source;
        body += "\nend)\nreturn \"RBXEXEC|spawned\"";
    }

    xrun::ChunkResult run =
        xrun::run_chunk(proc, tid, gadget, m.base, chosen, body, "=exec", "RBXEXEC");
    wprintf(L"exec on 0x%llX: load=%lld resume=%lld tag=%u\n", (unsigned long long)chosen,
            run.load_status, run.resume_status, run.top_tag);
    if (!run.load_ok) {
        std::string dump = xrun::dump_stack(proc, chosen, 6);
        wprintf(L"  stack:\n%hs", dump.c_str());
    }
    if (!run.text.empty()) wprintf(L"  result: %hs\n", run.text.c_str());
    if (!run.note.empty()) wprintf(L"  note: %hs\n", run.note.c_str());
    wprintf(L"  prints from the chunk land in the client's own log/output window\n");
    CloseHandle(proc);
    return (run.load_ok && (run.resume_status == 0 || run.resume_status == 1)) ? 0 : 3;
}

void usage() {
    wprintf(L"rbxinject - rbxexec loader\n");
    wprintf(L"  --name <exe>    process image name (default RobloxPlayerBeta.exe)\n");
    wprintf(L"  --pid <n>       explicit process id\n");
    wprintf(L"  --dll <path>    path to rbxexec.dll (default: beside rbxinject.exe)\n");
    wprintf(L"  --method <m>    map (default), thread, rtl, apc\n");
    wprintf(L"  --verify <dll>  module name to verify (loader methods only)\n");
    wprintf(L"  --dump <path>   write the target's live image to <path> and exit\n");
    wprintf(L"  --dump-merge <path> <passes>\n");
    wprintf(L"                  repeated snapshots, keeping the first plaintext copy of every page\n");
    wprintf(L"                  (Hyperion only decrypts a page around the time it executes)\n");
    wprintf(L"                  set RBXEXEC_SAMPLE_SECONDS to sample until a deadline instead of\n");
    wprintf(L"                  running <passes>, and RBXEXEC_SAMPLE_MBPS to cap read bandwidth\n");
    wprintf(L"                  (default 48 MB/s; a burst dump freezes the client's render thread)\n");
    wprintf(L"  --find-vm       locate the game lua_State and write it to --vm-out\n");
    wprintf(L"  --vm-out <path> file for --find-vm (default %%LOCALAPPDATA%%\\rbxexec\\vm.txt)\n");
    wprintf(L"  --run           compile and run a Luau chunk in the live client from outside\n");
    wprintf(L"                  the process (no mapping, no new thread); needs --script or --code\n");
    wprintf(L"  --script <path> Luau source file for --run (UTF-8, BOM tolerated)\n");
    wprintf(L"  --code <lua>    inline Luau source for --run\n");
    wprintf(L"  --raw           run the chunk on the state directly instead of under task.spawn\n");
    wprintf(L"  --no-probe      skip the probe chunk, use the first resumable state\n");
    wprintf(L"  --abi-probe     try all four luau_load argument shapes and report which compiles\n");
    wprintf(L"  --capture-load <path>\n");
    wprintf(L"                  one load call, capturing the function's bytes while it executes\n");
    wprintf(L"  --capture-rva <hex> --capture-len <hex>   region to capture (default luau_load)\n");
    wprintf(L"  --ping          call lua_checkstack on the state and report (no chunk, no compile)\n");
    wprintf(L"  --idle <ms>     sample every candidate state and report how often it is idle\n");
    wprintf(L"  --threads       print every thread's current RIP, mapped to its module\n");
    wprintf(L"  --search        ignore vm.txt and sweep for the state again\n");
    wprintf(L"  --state <hex>   use this lua_State for --run and skip the sweep\n");
    wprintf(L"  --dry           map the image but never call its entry point\n");
    wprintf(L"  --probe <k>     leave one anonymous allocation (rwx, exec, rw) and exit\n");
    wprintf(L"  --suspended     start --exe suspended, map, then resume\n");
    wprintf(L"  --exe <path>    client executable for --suspended\n");
    wprintf(L"  --token         print the target token's integrity/appcontainer state\n");
    wprintf(L"  --peek <addr>   read qwords at <addr> (hex) from the target and exit\n");
    wprintf(L"  --cave          write the test counter stub into a signed module before entry\n");
    wprintf(L"  --cave-jump     same, but the stub jumps to rbx_tq_entry (default for --method map)\n");
    wprintf(L"  --no-cave       do not prepare the signed-module cave stub\n");
    wprintf(L"  --watch <ms>    after the boot line, wait and report the target's exit code\n");
    wprintf(L"  --fake-mod      insert an LDR entry covering the mapped image\n");
    wprintf(L"  --stomp         map into a signed DLL's unused section instead of fresh memory\n");
    wprintf(L"  --stomp-text    same, but into the tail of an unused DLL's executable section\n");
    wprintf(L"  --dance         text-stomp map + parked-aware TQ/postresume stubs + a resident\n");
    wprintf(L"                  controller that restores the host's disk pages through each\n");
    wprintf(L"                  periodic gate scan (gate schedule: --gate-first 50.95,\n");
    wprintf(L"                  --gate-period 48.2, --dance-lead 10.0, --dance-hold 2.0)\n");
    wprintf(L"  --poke-text     16 bytes into a never-executed .text page; no code, no thread\n");
    wprintf(L"  --scan-sig      dump genuine signed Luau blobs from the target heap\n");
    wprintf(L"  --cave-only     write only the module cave stub, map nothing\n");
    wprintf(L"  --list          list running Roblox processes\n");
}

}  // namespace

// --------------------------------------------------------------- early load
//
// Start the client suspended, map the image while its first instruction has not
// retired, then let it run. Everything Hyperion builds its baseline from is
// created later; the mapped image predates it. Whether that matters is exactly
// what this mode measures.
bool run_suspended(const std::wstring& exe, const std::wstring& dll) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmd = L"\"" + exe + L"\"";
    if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_SUSPENDED,
                        nullptr, nullptr, &si, &pi)) {
        wprintf(L"CreateProcess failed (%lu)\n", GetLastError());
        return false;
    }
    wprintf(L"started suspended pid=%lu tid=%lu\n", pi.dwProcessId, pi.dwThreadId);

    bool mapped = inject_map(pi.dwProcessId, dll, pi.dwThreadId, true);
    if (mapped) {
        ResumeThread(pi.hThread);
        wprintf(L"resumed: client runs with the image already resident\n");
    } else {
        TerminateProcess(pi.hProcess, 1);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return mapped;
}

int wmain(int argc, wchar_t** argv) {
    // The harness redirects stdout to a file and kills the controller; block
    // buffering would throw away every gate PARK/UNPARK line on exit.
    setvbuf(stdout, nullptr, _IONBF, 0);
    std::wstring name = L"RobloxPlayerBeta.exe";
    std::wstring dll;
    std::wstring verify;
    DWORD pid = 0;
    bool list = false;
    std::wstring method = L"map";
    std::wstring dump;
    std::wstring probe;
    std::wstring exe;
    bool suspended = false;
    bool token = false;
    unsigned long long peek_addr = 0;
    bool peek = false;
    bool find_vm = false;
    bool vm_diag = false;
    std::wstring vm_out;
    int merge_passes = 0;
    bool run_script = false;
    bool run_raw = false;
    bool run_search = false;
    bool run_noprobe = false;
    bool run_abi = false;
    bool run_ping = false;
    std::wstring capture_out;
    uintptr_t capture_rva = 0;
    size_t capture_len = 0;
    int idle_ms = 0;
    bool survey_threads = false;
    std::wstring script_path;
    std::wstring code;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--list") list = true;
        else if (a == L"--name" && i + 1 < argc) name = argv[++i];
        else if (a == L"--pid" && i + 1 < argc) pid = (DWORD)_wtoi(argv[++i]);
        else if (a == L"--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == L"--verify" && i + 1 < argc) verify = argv[++i];
        else if (a == L"--method" && i + 1 < argc) method = argv[++i];
        else if (a == L"--dump" && i + 1 < argc) dump = argv[++i];
        else if (a == L"--dump-merge" && i + 2 < argc) {
            dump = argv[++i];
            merge_passes = _wtoi(argv[++i]);
        }
        else if (a == L"--run") run_script = true;
        else if (a == L"--raw") run_raw = true;
        else if (a == L"--search") run_search = true;
        else if (a == L"--state" && i + 1 < argc)
            g_force_state = wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--no-probe") run_noprobe = true;
        else if (a == L"--abi-probe") run_abi = true;
        else if (a == L"--ping") run_ping = true;
        else if (a == L"--idle" && i + 1 < argc) idle_ms = _wtoi(argv[++i]);
        else if (a == L"--threads") survey_threads = true;
        else if (a == L"--capture-load" && i + 1 < argc) capture_out = argv[++i];
        else if (a == L"--capture-rva" && i + 1 < argc)
            capture_rva = (uintptr_t)wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--capture-len" && i + 1 < argc)
            capture_len = (size_t)wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--script" && i + 1 < argc) script_path = argv[++i];
        else if (a == L"--code" && i + 1 < argc) code = argv[++i];
        else if (a == L"--find-vm") find_vm = true;
        else if (a == L"--vm-diag") find_vm = true, vm_diag = true;
        else if (a == L"--vm-out" && i + 1 < argc) vm_out = argv[++i];
        else if (a == L"--dry") g_dry = true;
        else if (a == L"--cave") g_cave = true;
        else if (a == L"--cave-jump") g_cave_jump = true;
        else if (a == L"--no-cave") g_no_cave = true;
        else if (a == L"--watch" && i + 1 < argc)
            g_watch_ms = wcstoull(argv[++i], nullptr, 10);
        else if (a == L"--fake-mod") g_fake_mod = true;
        else if (a == L"--stomp") g_stomp = true;
        else if (a == L"--cave-only") g_cave_only = true;
        else if (a == L"--stomp-text") {
            g_stomp = true;
            g_stomp_text = true;
        }
        else if (a == L"--dance") g_dance = true;
        else if (a == L"--gate-first" && i + 1 < argc)
            g_gate_first = wcstod(argv[++i], nullptr);
        else if (a == L"--gate-period" && i + 1 < argc)
            g_gate_period = wcstod(argv[++i], nullptr);
        else if (a == L"--dance-lead" && i + 1 < argc)
            g_dance_lead = wcstod(argv[++i], nullptr);
        else if (a == L"--dance-hold" && i + 1 < argc)
            g_dance_hold = wcstod(argv[++i], nullptr);
        else if (a == L"--scan-sig") {
            // Dump genuine signed Luau blobs out of the client heap: the only
            // ground truth for the bytecode format the loader accepts.
            g_scan_sig = true;
        }
        else if (a == L"--poke-text") {
            // Control probe: 16 bytes into a never-executed .text page, no code
            // and no thread. Measures the page hash, nothing else.
            g_poke_text = true;
            g_stomp_text = true;
        }
        else if (a == L"--patch-rva" && i + 1 < argc) {
            g_patch_rva_at = wcstoull(argv[++i], nullptr, 16);
            g_patch_rva = true;
        }
        else if (a == L"--patch-bytes" && i + 1 < argc) {
            const std::wstring h = argv[++i];
            for (size_t k = 0; k + 1 < h.size();) {
                while (k < h.size() && (h[k] == L' ' || h[k] == L',')) ++k;
                if (k + 1 >= h.size()) break;
                const wchar_t pair[3] = {h[k], h[k + 1], 0};
                g_patch_rva_bytes.push_back((uint8_t)wcstoul(pair, nullptr, 16));
                k += 2;
            }
        }
        else if (a == L"--stomp-mod" && i + 1 < argc) g_stomp_mod = argv[++i];
        else if (a == L"--write-probe" && i + 1 < argc) g_write_probe = argv[++i];
        else if (a == L"--probe-size" && i + 1 < argc)
            g_write_probe_size = (size_t)wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--probe-rva" && i + 1 < argc) {
            g_write_probe_rva = (uintptr_t)wcstoull(argv[++i], nullptr, 16);
            g_write_probe_rva_set = true;
        }
        else if (a == L"--probe-rva2" && i + 1 < argc) {
            g_write_probe_rva2 = (uintptr_t)wcstoull(argv[++i], nullptr, 16);
            g_write_probe_rva2_set = true;
        }
        else if (a == L"--probe-size2" && i + 1 < argc)
            g_write_probe_size2 = (size_t)wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--probe-fill" && i + 1 < argc)
            g_write_probe_fill = (int)wcstoull(argv[++i], nullptr, 16);
        else if (a == L"--probe-restore-at" && i + 1 < argc)
            g_probe_restore_at = wcstod(argv[++i], nullptr);
        else if (a == L"--probe-reapply-at" && i + 1 < argc)
            g_probe_reapply_at = wcstod(argv[++i], nullptr);
        else if (a == L"--cave-export" && i + 1 < argc) {
            std::wstring w = argv[++i];
            g_cave_export.assign(w.begin(), w.end());
        }
        else if (a == L"--probe" && i + 1 < argc) probe = argv[++i];
        else if (a == L"--exe" && i + 1 < argc) exe = argv[++i];
        else if (a == L"--suspended") suspended = true;
        else if (a == L"--token") token = true;
        else if (a == L"--peek" && i + 1 < argc) {
            peek_addr = wcstoull(argv[++i], nullptr, 16);
            peek = true;
        }
        else if (a == L"--help" || a == L"-h") { usage(); return 0; }
        else {
            wprintf(L"unknown argument: %ls\n", a.c_str());
            usage();
            return 2;
        }
    }

    if (suspended) {
        if (exe.empty()) {
            wprintf(L"--suspended needs --exe <full path to client>\n");
            return 2;
        }
        if (dll.empty()) dll = exe_dir() + L"\\rbxexec.dll";
        wchar_t full[MAX_PATH]{};
        if (GetFullPathNameW(dll.c_str(), MAX_PATH, full, nullptr)) dll = full;
        if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
            wprintf(L"dll not found: %ls\n", dll.c_str());
            return 1;
        }
        return run_suspended(exe, dll) ? 0 : 1;
    }

    if (list) {        bool any = false;
        for (auto& t : processes()) {
            std::wstring n = lower(t.name);
            if (n.find(L"roblox") == std::wstring::npos) continue;
            wprintf(L"%6lu  %ls\n", t.pid, t.name.c_str());
            any = true;
        }
        if (!any) wprintf(L"no Roblox processes running\n");
        return 0;
    }

    enable_debug_privilege();

    if (!pid) pid = find_by_name(name);
    if (!pid) {
        wprintf(L"process '%ls' not found - run --list\n", name.c_str());
        return 1;
    }
    for (auto& t : processes()) {
        if (t.pid == pid) {
            name = t.name;
            break;
        }
    }

    if (run_script) {
        std::string src;
        if (!script_path.empty()) {
            std::vector<uint8_t> raw = read_file(script_path);
            if (raw.empty()) {
                wprintf(L"cannot read script: %ls\n", script_path.c_str());
                return 1;
            }
            size_t off = 0;
            if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) off = 3;
            src.assign((const char*)raw.data() + off, raw.size() - off);
        } else if (!code.empty()) {
            src.assign(code.begin(), code.end());
        } else {
            wprintf(L"--run needs --script <file> or --code <lua>\n");
            return 2;
        }
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        return run_external(pid, name, src, run_raw, run_search, run_noprobe, run_abi,
                            capture_out, capture_rva, capture_len, run_ping, idle_ms);
    }

    if (token) {
        HANDLE tp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!tp) {
            wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
            return 1;
        }
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        report_token(tp);
        CloseHandle(tp);
        return 0;
    }

    if (survey_threads) {
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        std::vector<ModRange> mods = module_ranges(pid);
        std::vector<ThreadRip> rs = thread_rips(pid);
        wprintf(L"%zu thread(s):\n", rs.size());
        for (auto& t : rs) wprintf(L"  tid %-6lu rip %ls\n", t.tid, where_in(mods, t.rip).c_str());
        return 0;
    }

    if (!dump.empty()) {
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        if (merge_passes > 0) return dump_merge(pid, name, dump, merge_passes) ? 0 : 1;
        return dump_image(pid, name, dump) ? 0 : 1;
    }

    if (find_vm) {
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        HANDLE hp = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hp) {
            wprintf(L"OpenProcess failed (%lu)\n", GetLastError());
            return 1;
        }
        vmfind::Hit hit;
        uint64_t scanned = 0;
        int regions = 0, candidates = 0;
        std::vector<vmfind::Hit> hits;
        ULONGLONG t0 = GetTickCount64();
        bool ok = vmfind::find(hp, hit, scanned, regions, candidates, &hits);
        ULONGLONG took = GetTickCount64() - t0;
        CloseHandle(hp);
        if (!ok) {
            wprintf(L"no lua_State found: %.1f MB over %d regions, %d stack-shaped, %llu ms\n",
                    (double)scanned / (1024.0 * 1024.0), regions, candidates,
                    (unsigned long long)took);
            return 1;
        }
        for (auto& h : hits) {
            wprintf(L"  state 0x%llX g=0x%llX stack=0x%llX span=0x%llX base=0x%llX top=0x%llX\n",
                    (unsigned long long)h.mainthread, (unsigned long long)h.global,
                    (unsigned long long)h.stack,
                    (unsigned long long)(h.stack_last - h.stack), (unsigned long long)h.base,
                    (unsigned long long)h.top);
        }
        ModuleRef m = module_in(pid, name);
        if (vm_out.empty()) vm_out = default_vm_path();
        if (!write_vm_file(vm_out, pid, m.base, hit, hits, scanned, regions, took)) return 1;
        wprintf(L"mainthread 0x%llX  global 0x%llX\n",
                (unsigned long long)hit.mainthread, (unsigned long long)hit.global);
        wprintf(L"stack 0x%llX base 0x%llX top 0x%llX last 0x%llX ci 0x%llX\n",
                (unsigned long long)hit.stack, (unsigned long long)hit.base,
                (unsigned long long)hit.top, (unsigned long long)hit.stack_last,
                (unsigned long long)hit.ci);
        wprintf(L"stacksize %u (decoded), mainthread back-pointer at global+0x%X\n", hit.stacksize,
                hit.mainthread_off);
        wprintf(L"gt 0x%llX  registry 0x%llX  reg_tag %u  tt_off %d\n",
                (unsigned long long)hit.gt, (unsigned long long)hit.registry, hit.tag,
                hit.tt_off);
        wprintf(L"scanned %.1f MB over %d regions, %d stack-shaped, %llu ms\n",
                (double)scanned / (1024.0 * 1024.0), regions, candidates,
                (unsigned long long)took);
        wprintf(L"wrote %ls\n", vm_out.c_str());
        return 0;
    }

    if (!probe.empty()) {
        DWORD prot = PAGE_EXECUTE_READWRITE;
        if (probe == L"rw") prot = PAGE_READWRITE;
        else if (probe == L"exec") prot = PAGE_EXECUTE_READ;
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        return probe_alloc(pid, prot) ? 0 : 1;
    }

    if (peek) {
        wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
        return peek_qwords(pid, peek_addr, 8) ? 0 : 1;
    }

    // One resident controller per client. A second --dance for the same pid maps
    // a second image over the first; the client dies within seconds (seen twice:
    // 01:45 and 02:04, both times a second --dance started while one was live).
    // The named mutex exists for as long as the first controller holds it, so a
    // dead controller frees the name for the next start.
    HANDLE dance_guard = nullptr;
    if (g_dance) {
        wchar_t mname[64];
        swprintf_s(mname, L"Local\\rbxexec-dance-%lu", (unsigned long)pid);
        dance_guard = CreateMutexW(nullptr, TRUE, mname);
        if (!dance_guard || GetLastError() == ERROR_ALREADY_EXISTS) {
            wprintf(L"dance: controller already resident for pid %lu - refusing to map a second image\n",
                    (unsigned long)pid);
            if (dance_guard) CloseHandle(dance_guard);
            return 0;
        }
    }

    if (dll.empty()) dll = exe_dir() + L"\\rbxexec.dll";
    wchar_t full[MAX_PATH]{};
    if (GetFullPathNameW(dll.c_str(), MAX_PATH, full, nullptr)) dll = full;
    if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"dll not found: %ls\n", dll.c_str());
        return 1;
    }
    if (verify.empty()) {
        auto slash = dll.find_last_of(L"\\/");
        verify = slash == std::wstring::npos ? dll : dll.substr(slash + 1);
    }

    wprintf(L"target pid %lu (%ls)\n", pid, name.c_str());
    wprintf(L"dll    %ls\n", dll.c_str());
    wprintf(L"method %ls\n", method.c_str());

    if (method == L"map") {
        if (!inject_map(pid, dll)) return 1;
        wprintf(L"log: %%LOCALAPPDATA%%\\rbxexec\\rbxexec.log\n");
        wprintf(L"pipe: \\\\.\\pipe\\rbxexec\n");
        return 0;
    }

    if (!inject_loader(pid, dll, method, verify)) return 1;

    ModuleRef loaded;
    for (int i = 0; i < 10; ++i) {
        loaded = module_in(pid, verify);
        if (loaded.base) break;
        Sleep(100);
    }
    if (!loaded.base) {
        wprintf(L"injection reported, but %ls is not in the target's module list\n", verify.c_str());
        wprintf(L"  treat this as a failed injection (protection or loader policy).\n");
        return 3;
    }
    wprintf(L"module loaded: %ls (base 0x%llX)\n", loaded.path.c_str(),
            (unsigned long long)loaded.base);
    wprintf(L"pipe: \\\\.\\pipe\\rbxexec\n");
    return 0;
}
