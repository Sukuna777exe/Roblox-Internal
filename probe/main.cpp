// file: probe/main.cpp - execution-path probe for a live target
// rbxexec — author: ＳＵＫＵＮＡ
//
// Answers the only question that matters before any injection work: can
// foreign code run inside this process at all?
//
//   rbxprobe --selftest
//       Hijacks one of our own threads, writes a marker, restores the thread
//       with NtContinue. Validates the stub, the SSN parse and the context
//       round-trip with zero risk to any target.
//
//   rbxprobe --pid 3808 --mode apc
//       Queues an APC that writes a marker to every thread, then reads the
//       marker back. DELIVERED means foreign APC code ran.
//
//   rbxprobe --pid 3808 --mode hijack
//       Suspends a waiting thread, points RIP at a marker stub, resumes, then
//       reads the marker. DELIVERED means SetThreadContext survives the
//       protection. NtContinue puts the thread back where it was.
//
//   rbxprobe --pid 3808 --mode load --dll C:\path\rbxexec.dll --seconds 10
//       Same hijack, but the stub calls LoadLibraryExW. Success is the module
//       appearing in the target's module list, not a thread exit code.
#include <windows.h>
#include <tlhelp32.h>

#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <cwctype>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------- nt layout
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

// SystemProcessInformation thread entry (x64, Win10/11 stable layout).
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

// ---------------------------------------------------------------- small bits
std::wstring lower(std::wstring s) {
    for (auto& c : s) c = (wchar_t)towlower(c);
    return s;
}

DWORD find_by_name(const std::wstring& name) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    DWORD pid = 0;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (lower(pe.szExeFile) == lower(name)) {
                pid = pe.th32ProcessID;
                break;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return pid;
}

struct ModuleRef {
    uintptr_t base = 0;
    std::wstring path;
};

ModuleRef module_in(DWORD pid, const std::wstring& want) {
    ModuleRef out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;
    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            if (_wcsicmp(me.szModule, want.c_str()) == 0) {
                out.base = (uintptr_t)me.modBaseAddr;
                out.path = me.szExePath;
                break;
            }
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

// NtContinue's syscall number, read from the local ntdll stub. The target runs
// the same OS build, so the number is identical there. Parsing it beats
// guessing: the number moves between Windows releases.
uint32_t nt_ssn(const char* name) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    const uint8_t* p = (const uint8_t*)GetProcAddress(ntdll, name);
    if (!p) return 0;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
        return *(const uint32_t*)(p + 4);
    return 0;
}

// ---------------------------------------------------------------- stub bytes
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
    void mov_r8d(uint32_t v) { u8(0x41); u8(0xB8); u32(v); }
    void store_rax_rcx() { u8(0x48); u8(0x89); u8(0x08); }  // mov [rax], rcx
    void xor_edx() { u8(0x31); u8(0xD2); }
    void call_rax() { u8(0xFF); u8(0xD0); }
    void syscall() { u8(0x0F); u8(0x05); }
    void int3() { u8(0xCC); }
};

// mov [marker], magic ; ret   (APC stub: the dispatcher needs the thread back)
std::vector<uint8_t> apc_stub(uint64_t marker, uint64_t magic) {
    Code c;
    c.mov_rax(marker);
    c.mov_rcx(magic);
    c.store_rax_rcx();
    c.u8(0xC3);
    return c.b;
}

// mov [marker], magic ; NtContinue(ctx, FALSE)
std::vector<uint8_t> marker_stub(uint64_t marker, uint64_t magic, uint64_t ctx, uint32_t ssn) {
    Code c;
    c.mov_rax(marker);
    c.mov_rcx(magic);
    c.store_rax_rcx();
    c.mov_r10(ctx);
    c.xor_edx();
    c.mov_eax(ssn);
    c.syscall();
    c.int3();
    return c.b;
}

// LoadLibraryExW(path, nullptr, LOAD_WITH_ALTERED_SEARCH_PATH) ; NtContinue
std::vector<uint8_t> load_stub(uint64_t path, uint64_t fn, uint64_t ctx, uint32_t ssn) {
    Code c;
    c.mov_rcx(path);
    c.xor_edx();
    c.mov_r8d(8);  // LOAD_WITH_ALTERED_SEARCH_PATH
    c.mov_rax(fn);
    c.call_rax();
    c.mov_r10(ctx);
    c.xor_edx();
    c.mov_eax(ssn);
    c.syscall();
    c.int3();
    return c.b;
}

// ---------------------------------------------------------------- memory
void* xalloc(HANDLE proc, size_t n, DWORD prot) {
    return VirtualAllocEx(proc, nullptr, n, MEM_COMMIT | MEM_RESERVE, prot);
}
bool xwrite(HANDLE proc, void* dst, const void* src, size_t n) {
    return WriteProcessMemory(proc, dst, src, n, nullptr) != FALSE;
}
bool xread(HANDLE proc, const void* src, void* dst, size_t n) {
    return ReadProcessMemory(proc, src, dst, n, nullptr) != FALSE;
}
void xfree(HANDLE proc, void* p) {
    if (p) VirtualFreeEx(proc, p, 0, MEM_RELEASE);
}

// ---------------------------------------------------------------- thread pick
// A thread in ThreadState 5 (Waiting) with the largest WaitTime is the least
// dangerous host: it is parked in a kernel wait, not holding user locks.
DWORD pick_waiting_thread(DWORD pid, ULONG* wait_reason) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto qsi = ntdll ? (PFN_QSI)GetProcAddress(ntdll, "NtQuerySystemInformation") : nullptr;
    if (!qsi) return 0;

    ULONG size = 1u << 20;
    std::vector<uint8_t> buf;
    NTSTATUS st = -1;
    for (int i = 0; i < 8; ++i) {
        buf.resize(size);
        st = qsi(5 /*SystemProcessInformation*/, buf.data(), size, &size);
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
            ULONG best_reason = 0;
            for (ULONG i = 0; i < sp->NumberOfThreads; ++i) {
                SThread& t = sp->Threads[i];
                if (t.ThreadState != 5) continue;  // Waiting
                if (t.WaitTime >= best_wait) {
                    best_wait = t.WaitTime;
                    best_reason = t.WaitReason;
                    best = (DWORD)(uintptr_t)t.ClientId.UniqueThread;
                }
            }
            if (best) {
                if (wait_reason) *wait_reason = best_reason;
                return best;
            }
            return 0;
        }
        if (!sp->NextEntryOffset) break;
        p += sp->NextEntryOffset;
    }
    return 0;
}

// ---------------------------------------------------------------- hijack run
struct HijackResult {
    bool opened = false;
    bool suspended = false;
    bool context_read = false;
    bool context_set = false;
    bool resumed = false;
    DWORD last_error = 0;
    void* stub = nullptr;
};

HijackResult hijack_into(HANDLE proc, DWORD tid, const std::vector<uint8_t>& code,
                         void* ctx_remote, void* stack_top) {
    HijackResult r;
    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                               THREAD_QUERY_INFORMATION,
                           FALSE, tid);
    if (!th) {
        r.last_error = GetLastError();
        return r;
    }
    r.opened = true;

    if (SuspendThread(th) == (DWORD)-1) {
        r.last_error = GetLastError();
        CloseHandle(th);
        return r;
    }
    r.suspended = true;

    CONTEXT c{};
    c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &c)) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    r.context_read = true;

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
    n.Rsp = (DWORD64)(uintptr_t)stack_top;
    if (!SetThreadContext(th, &n)) {
        r.last_error = GetLastError();
        ResumeThread(th);
        CloseHandle(th);
        return r;
    }
    r.context_set = true;

    ResumeThread(th);
    r.resumed = true;
    CloseHandle(th);
    return r;
}

int g_failures = 0;
void check(bool ok, const char* what) {
    wprintf(L"  [%ls] %hs\n", ok ? L"ok" : L"FAIL", what);
    if (!ok) ++g_failures;
}

// ---------------------------------------------------------------- selftest
volatile LONG64 g_marker = 0;
volatile LONG g_ticks = 0;

DWORD WINAPI tick_thread(void*) {
    for (;;) {
        InterlockedIncrement(&g_ticks);
        Sleep(5);
    }
    return 0;
}

int run_selftest() {
    const uint32_t ssn = nt_ssn("NtContinue");
    wprintf(L"selftest: NtContinue ssn = 0x%X\n", ssn);
    check(ssn != 0, "NtContinue syscall number parsed");

    HANDLE th = CreateThread(nullptr, 0, tick_thread, nullptr, 0, nullptr);
    if (!th) {
        wprintf(L"selftest: CreateThread failed: %lu\n", GetLastError());
        return 1;
    }
    Sleep(50);
    const LONG64 magic = 0x1122334455667788ll;

    HANDLE proc = GetCurrentProcess();
    void* ctx = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* stack = xalloc(proc, 0x10000, PAGE_READWRITE);
    void* marker = (void*)&g_marker;
    void* stack_top = (uint8_t*)stack + 0x10000 - 0x80;
    check(ctx && stack, "local context and stack pages");

    std::vector<uint8_t> code =
        marker_stub((uint64_t)(uintptr_t)marker, (uint64_t)magic,
                    (uint64_t)(uintptr_t)ctx, ssn);
    HijackResult r = hijack_into(proc, GetThreadId(th), code, ctx, stack_top);
    wprintf(L"selftest: opened=%d suspended=%d ctx_read=%d ctx_set=%d resumed=%d err=%lu\n",
            r.opened, r.suspended, r.context_read, r.context_set, r.resumed, r.last_error);
    check(r.context_set, "SetThreadContext on our own thread");

    Sleep(400);
    check(g_marker == magic, "marker written by hijacked thread");
    check(InterlockedCompareExchange(&g_ticks, 0, 0) > 30, "hijacked thread resumed its loop");

    DWORD exit_code = 0;
    GetExitCodeThread(th, &exit_code);
    check(exit_code == STILL_ACTIVE, "thread still alive after NtContinue");

    TerminateThread(th, 0);
    CloseHandle(th);
    xfree(proc, r.stub);
    xfree(proc, ctx);
    xfree(proc, stack);
    wprintf(L"selftest: %ls\n", g_failures == 0 ? L"PASS" : L"FAIL");
    return g_failures == 0 ? 0 : 1;
}

// ---------------------------------------------------------------- apc mode
int run_apc(DWORD pid, int seconds) {
    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                  PROCESS_QUERY_INFORMATION,
                              FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed: %lu\n", GetLastError());
        return 1;
    }

    const uint64_t magic = 0x1122334455667788ull;
    void* marker = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* code = xalloc(proc, 0x1000, PAGE_EXECUTE_READWRITE);
    if (!marker || !code) {
        wprintf(L"VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }

    uint64_t zero = 0;
    std::vector<uint8_t> stub = apc_stub((uint64_t)(uintptr_t)marker, magic);
    if (!xwrite(proc, marker, &zero, sizeof(zero)) ||
        !xwrite(proc, code, stub.data(), stub.size())) {
        wprintf(L"WriteProcessMemory failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto alert = ntdll ? reinterpret_cast<intptr_t(NTAPI*)(HANDLE)>(
                             GetProcAddress(ntdll, "NtAlertThread"))
                       : nullptr;

    std::vector<DWORD> threads;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        THREADENTRY32 te{};
        te.dwSize = sizeof(te);
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == pid) threads.push_back(te.th32ThreadID);
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
    }

    int opened = 0, denied = 0, queued = 0, alerted = 0;
    for (DWORD tid : threads) {
        HANDLE th = OpenThread(THREAD_SET_CONTEXT | THREAD_QUERY_INFORMATION, FALSE, tid);
        if (!th) {
            if (GetLastError() == ERROR_ACCESS_DENIED) ++denied;
            continue;
        }
        ++opened;
        if (QueueUserAPC(reinterpret_cast<PAPCFUNC>(code), th, 0)) ++queued;
        if (alert && alert(th) == 0) ++alerted;
        CloseHandle(th);
    }

    wprintf(L"threads=%zu opened=%d denied=%d apc_queued=%d alerts=%d\n", threads.size(), opened,
            denied, queued, alerted);

    Sleep((DWORD)seconds * 1000);

    uint64_t readback = 0;
    if (!xread(proc, marker, &readback, sizeof(readback)))
        wprintf(L"ReadProcessMemory failed: %lu\n", GetLastError());

    wprintf(L"marker=0x%016llX expected=0x%016llX\n", (unsigned long long)readback,
            (unsigned long long)magic);
    wprintf(L"APC delivery: %ls\n", readback == magic ? L"DELIVERED (foreign code ran)"
                                                      : L"NOT DELIVERED");

    xfree(proc, code);
    xfree(proc, marker);
    CloseHandle(proc);
    return readback == magic ? 0 : 1;
}

// ---------------------------------------------------------------- hijack mode
int run_hijack_marker(DWORD pid, int seconds) {
    const uint32_t ssn = nt_ssn("NtContinue");
    if (!ssn) {
        wprintf(L"NtContinue SSN parse failed\n");
        return 1;
    }

    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                  PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed: %lu\n", GetLastError());
        return 1;
    }

    ULONG reason = 0;
    DWORD tid = pick_waiting_thread(pid, &reason);
    if (!tid) {
        wprintf(L"no waiting thread found\n");
        CloseHandle(proc);
        return 1;
    }
    wprintf(L"hijack: pid %lu thread %lu (wait reason %lu) ssn 0x%X\n", pid, tid, reason, ssn);

    const uint64_t magic = 0x1122334455667788ull;
    void* marker = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* ctx = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* stack = xalloc(proc, 0x10000, PAGE_READWRITE);
    if (!marker || !ctx || !stack) {
        wprintf(L"VirtualAllocEx failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }
    uint64_t zero = 0;
    xwrite(proc, marker, &zero, sizeof(zero));

    std::vector<uint8_t> code = marker_stub((uint64_t)(uintptr_t)marker, magic,
                                            (uint64_t)(uintptr_t)ctx, ssn);
    HijackResult r =
        hijack_into(proc, tid, code, ctx, (uint8_t*)stack + 0x10000 - 0x80);
    wprintf(L"hijack: opened=%d suspended=%d ctx_read=%d ctx_set=%d resumed=%d err=%lu\n",
            r.opened, r.suspended, r.context_read, r.context_set, r.resumed, r.last_error);
    if (!r.context_set) {
        xfree(proc, r.stub);
        xfree(proc, ctx);
        xfree(proc, stack);
        xfree(proc, marker);
        CloseHandle(proc);
        return 1;
    }

    Sleep((DWORD)seconds * 1000);

    uint64_t readback = 0;
    xread(proc, marker, &readback, sizeof(readback));
    wprintf(L"marker=0x%016llX expected=0x%016llX\n", (unsigned long long)readback,
            (unsigned long long)magic);
    wprintf(L"hijack delivery: %ls\n", readback == magic ? L"DELIVERED (foreign code ran)"
                                                         : L"NOT DELIVERED");
    wprintf(L"target alive: %ls\n",
            WaitForSingleObject(proc, 0) == WAIT_TIMEOUT ? L"yes" : L"no");

    xfree(proc, r.stub);
    xfree(proc, ctx);
    xfree(proc, stack);
    xfree(proc, marker);
    CloseHandle(proc);
    return readback == magic ? 0 : 1;
}

// ---------------------------------------------------------------- load mode
int run_hijack_load(DWORD pid, const std::wstring& dll, int seconds) {
    const uint32_t ssn = nt_ssn("NtContinue");
    if (!ssn) {
        wprintf(L"NtContinue SSN parse failed\n");
        return 1;
    }

    HANDLE proc = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ |
                                  PROCESS_QUERY_INFORMATION | SYNCHRONIZE,
                              FALSE, pid);
    if (!proc) {
        wprintf(L"OpenProcess failed: %lu\n", GetLastError());
        return 1;
    }

    ModuleRef local_k = module_in(GetCurrentProcessId(), L"kernel32.dll");
    ModuleRef remote_k = module_in(pid, L"kernel32.dll");
    if (!local_k.base || !remote_k.base) {
        wprintf(L"kernel32 not found locally=%llX remotely=%llX\n",
                (unsigned long long)local_k.base, (unsigned long long)remote_k.base);
        CloseHandle(proc);
        return 1;
    }
    FARPROC local_fn = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryExW");
    uint64_t fn = remote_k.base + ((uintptr_t)local_fn - local_k.base);

    ULONG reason = 0;
    DWORD tid = pick_waiting_thread(pid, &reason);
    if (!tid) {
        wprintf(L"no waiting thread found\n");
        CloseHandle(proc);
        return 1;
    }
    wprintf(L"load: pid %lu thread %lu (wait reason %lu) LoadLibraryExW=0x%llX\n", pid, tid,
            reason, (unsigned long long)fn);

    size_t bytes = (dll.size() + 1) * sizeof(wchar_t);
    void* path = xalloc(proc, bytes, PAGE_READWRITE);
    void* ctx = xalloc(proc, 0x1000, PAGE_READWRITE);
    void* stack = xalloc(proc, 0x10000, PAGE_READWRITE);
    if (!path || !ctx || !stack || !xwrite(proc, path, dll.c_str(), bytes)) {
        wprintf(L"setup failed: %lu\n", GetLastError());
        CloseHandle(proc);
        return 1;
    }

    std::vector<uint8_t> code =
        load_stub((uint64_t)(uintptr_t)path, fn, (uint64_t)(uintptr_t)ctx, ssn);
    HijackResult r =
        hijack_into(proc, tid, code, ctx, (uint8_t*)stack + 0x10000 - 0x80);
    wprintf(L"load: opened=%d suspended=%d ctx_read=%d ctx_set=%d resumed=%d err=%lu\n",
            r.opened, r.suspended, r.context_read, r.context_set, r.resumed, r.last_error);
    if (!r.context_set) {
        xfree(proc, r.stub);
        xfree(proc, path);
        xfree(proc, ctx);
        xfree(proc, stack);
        CloseHandle(proc);
        return 1;
    }

    auto slash = dll.find_last_of(L"\\/");
    std::wstring verify = slash == std::wstring::npos ? dll : dll.substr(slash + 1);

    ModuleRef loaded;
    for (int i = 0; i < seconds * 10; ++i) {
        loaded = module_in(pid, verify);
        if (loaded.base) break;
        Sleep(100);
    }
    if (loaded.base) {
        wprintf(L"module loaded: %ls (base 0x%llX)\n", loaded.path.c_str(),
                (unsigned long long)loaded.base);
        wprintf(L"load delivery: DELIVERED\n");
    } else {
        wprintf(L"load delivery: NOT DELIVERED (module absent after %d s)\n", seconds);
    }

    Sleep(100);
    xfree(proc, r.stub);
    xfree(proc, path);
    xfree(proc, ctx);
    xfree(proc, stack);
    CloseHandle(proc);
    return loaded.base ? 0 : 1;
}

void usage() {
    wprintf(L"rbxprobe - execution path probe\n");
    wprintf(L"  --selftest          hijack an own thread and restore it (safe)\n");
    wprintf(L"  --pid <n>           target process id\n");
    wprintf(L"  --name <exe>        resolve pid by image (default RobloxPlayerBeta.exe)\n");
    wprintf(L"  --mode <m>          apc | hijack | load (default apc)\n");
    wprintf(L"  --dll <path>        dll for load mode\n");
    wprintf(L"  --seconds <n>       wait budget (default 4, load default 10)\n");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring mode = L"apc";
    std::wstring name = L"RobloxPlayerBeta.exe";
    std::wstring dll;
    DWORD pid = 0;
    int seconds = 0;
    bool selftest = false;

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--selftest") selftest = true;
        else if (a == L"--pid" && i + 1 < argc) pid = (DWORD)_wtoi(argv[++i]);
        else if (a == L"--name" && i + 1 < argc) name = argv[++i];
        else if (a == L"--mode" && i + 1 < argc) mode = argv[++i];
        else if (a == L"--dll" && i + 1 < argc) dll = argv[++i];
        else if (a == L"--seconds" && i + 1 < argc) seconds = _wtoi(argv[++i]);
        else if (a == L"--help" || a == L"-h") { usage(); return 0; }
        else {
            wprintf(L"unknown argument: %ls\n", a.c_str());
            return 2;
        }
    }

    if (selftest) return run_selftest();

    if (!pid) pid = find_by_name(name);
    if (!pid) {
        wprintf(L"target not running: %ls\n", name.c_str());
        return 1;
    }

    if (!seconds) seconds = mode == L"load" ? 10 : 4;

    if (mode == L"apc") return run_apc(pid, seconds);
    if (mode == L"hijack") return run_hijack_marker(pid, seconds);
    if (mode == L"load") {
        if (dll.empty()) {
            wprintf(L"load mode needs --dll\n");
            return 2;
        }
        wchar_t full[MAX_PATH]{};
        if (GetFullPathNameW(dll.c_str(), MAX_PATH, full, nullptr)) dll = full;
        return run_hijack_load(pid, dll, seconds);
    }

    wprintf(L"unknown mode: %ls\n", mode.c_str());
    return 2;
}
