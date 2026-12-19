// file: tools/fftest.cpp — self-debug fastfail delivery probe
// language: C++17 · target: Windows 10/11 x64 · toolchain: MSVC 19xx (VS 2022 BuildTools)
//
// Measured question: when a process executes __fastfail (int 29h), does a debugger
// blocked in NtWaitForDebugEvent receive an EXCEPTION_DEBUG_EVENT for
// STATUS_STACK_BUFFER_OVERRUN (0xC0000409) *before* EXIT_PROCESS_DEBUG_EVENT, and
// is that event first- or second-chance?
//
//   fftest.exe                     parent — spawns itself with --child, debugs it
//   fftest.exe --child <mode> ...  child  — installs VEH/UEF/SEH, then trips
//   modes: int29 (__fastfail) | raise (RaiseFailFastException) | gs (/GS) | exit
//
// *NtWaitForDebugEvent is the raw wait; DbgUiConvertStateChangeStructure is the same
//  decoder kernel32!WaitForDebugEvent uses, so both the native state word and the
//  documented DEBUG_EVENT land in the log. If the fastfail arrives with
//  dwFirstChance == 0, the kernel handed the debugger a second-chance-only event —
//  which is why no user-mode VEH/SEH/UEF in the child ever sees it.*
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winternl.h>  // NTSTATUS, CLIENT_ID
#include <intrin.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace {

// ---------------------------------------------------------------- logging ---

FILE* g_log = nullptr;

void out(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fflush(g_log);
    }
    fflush(stdout);
}

// ----------------------------------------------------------------- timing ---

LARGE_INTEGER g_freq{};
LARGE_INTEGER g_t0{};

void clock_start() {
    QueryPerformanceFrequency(&g_freq);
    QueryPerformanceCounter(&g_t0);
}

double ms_now() {
    LARGE_INTEGER n;
    QueryPerformanceCounter(&n);
    return double(n.QuadPart - g_t0.QuadPart) * 1000.0 / double(g_freq.QuadPart);
}

// ------------------------------------------------------------------ names ---

const char* exception_name(DWORD c) {
    switch (c) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000409: return "STATUS_STACK_BUFFER_OVERRUN (__fastfail)";
        case 0xC0000602: return "STATUS_FAIL_FAST_EXCEPTION";
        case 0xC0000135: return "DLL_NOT_FOUND";
        case 0x80000003: return "BREAKPOINT";
        case 0x80000004: return "SINGLE_STEP";
        case 0xE06D7363: return "CPP_EXCEPTION";
        default: return "?";
    }
}

// Values straight from the SDK's winnt.h (10.0.26100.0) — the watch.cpp table
// in this repo is off: 30 is INVALID_NEXT_THREAD there, not the return-address
// check (which is 57).
const char* fastfail_name(unsigned long long sub) {
    switch (sub) {
        case 0: return "LEGACY_GS_VIOLATION";
        case 1: return "VTGUARD_CHECK_FAILURE";
        case 2: return "STACK_COOKIE_CHECK_FAILURE";
        case 3: return "CORRUPT_LIST_ENTRY";
        case 4: return "INCORRECT_STACK";
        case 5: return "INVALID_ARG";
        case 6: return "GS_COOKIE_INIT";
        case 7: return "FATAL_APP_EXIT";
        case 8: return "RANGE_CHECK_FAILURE";
        case 9: return "UNSAFE_REGISTRY_ACCESS";
        case 10: return "GUARD_ICALL_CHECK_FAILURE";
        case 11: return "GUARD_WRITE_CHECK_FAILURE";
        case 12: return "INVALID_FIBER_SWITCH";
        case 13: return "INVALID_SET_OF_CONTEXT";
        case 14: return "INVALID_REFERENCE_COUNT";
        case 18: return "INVALID_JUMP_BUFFER";
        case 19: return "MRDATA_MODIFIED";
        case 20: return "CERTIFICATION_FAILURE";
        case 21: return "INVALID_EXCEPTION_CHAIN";
        case 22: return "CRYPTO_LIBRARY";
        case 23: return "INVALID_CALL_IN_DLL_CALLOUT";
        case 24: return "INVALID_IMAGE_BASE";
        case 25: return "DLOAD_PROTECTION_FAILURE";
        case 26: return "UNSAFE_EXTENSION_CALL";
        case 27: return "DEPRECATED_SERVICE_INVOKED";
        case 28: return "INVALID_BUFFER_ACCESS";
        case 29: return "INVALID_BALANCED_TREE";
        case 30: return "INVALID_NEXT_THREAD";
        case 31: return "GUARD_ICALL_CHECK_SUPPRESSED";
        case 32: return "APCS_DISABLED";
        case 33: return "INVALID_IDLE_STATE";
        case 34: return "MRDATA_PROTECTION_FAILURE";
        case 35: return "UNEXPECTED_HEAP_EXCEPTION";
        case 36: return "INVALID_LOCK_STATE";
        case 37: return "GUARD_JUMPTABLE";
        case 38: return "INVALID_LONGJUMP_TARGET";
        case 39: return "INVALID_DISPATCH_CONTEXT";
        case 40: return "INVALID_THREAD";
        case 41: return "INVALID_SYSCALL_NUMBER";
        case 42: return "INVALID_FILE_OPERATION";
        case 43: return "LPAC_ACCESS_DENIED";
        case 44: return "GUARD_SS_FAILURE";
        case 45: return "LOADER_CONTINUITY_FAILURE";
        case 46: return "GUARD_EXPORT_SUPPRESSION_FAILURE";
        case 47: return "INVALID_CONTROL_STACK";
        case 48: return "SET_CONTEXT_DENIED";
        case 49: return "INVALID_IAT";
        case 50: return "HEAP_METADATA_CORRUPTION";
        case 51: return "PAYLOAD_RESTRICTION_VIOLATION";
        case 52: return "LOW_LABEL_ACCESS_DENIED";
        case 53: return "ENCLAVE_CALL_FAILURE";
        case 54: return "UNHANDLED_LSS_EXCEPTON";
        case 55: return "ADMINLESS_ACCESS_DENIED";
        case 56: return "UNEXPECTED_CALL";
        case 57: return "CONTROL_INVALID_RETURN_ADDRESS";
        case 58: return "UNEXPECTED_HOST_BEHAVIOR";
        case 59: return "FLAGS_CORRUPTION";
        case 60: return "VEH_CORRUPTION";
        case 61: return "ETW_CORRUPTION";
        case 62: return "RIO_ABORT";
        case 63: return "INVALID_PFN";
        case 64: return "GUARD_ICALL_CHECK_FAILURE_XFG";
        case 65: return "CAST_GUARD";
        case 66: return "HOST_VISIBILITY_CHANGE";
        case 67: return "KERNEL_CET_SHADOW_STACK_ASSIST";
        case 68: return "PATCH_CALLBACK_FAILED";
        case 69: return "NTDLL_PATCH_FAILED";
        case 70: return "INVALID_FLS_DATA";
        case 71: return "ASAN_ERROR";
        case 72: return "CLR_EXCEPTION_AOT";
        case 73: return "POINTER_AUTH_INVALID_RETURN_ADDRESS";
        case 74: return "INVALID_THREAD_STATE";
        case 75: return "CORRUPT_WOW64_STATE";
        case 76: return "INVALID_EXTENDED_STATE";
        case 77: return "KERNEL_POINTER_EXPECTED";
        case 0xFFFFFFFF: return "INVALID_FAST_FAIL_CODE";
        default: return "?";
    }
}

// --------------------------------------------------------- native layout ---
//
// DBGUI_WAIT_STATE_CHANGE as ntdll lays it out on x64: state word, client id,
// then the union. Only the exception member is read; the buffer is oversized so
// a build that grows the union cannot overrun it. The converter below is the
// authoritative decoder — this struct exists so the raw state word is printable.

struct DBGUI_STATE {
    ULONG NewState;  // DBG_STATE: 6 = exception, 2 = create process, 5 = exit process
    ULONG Pad;
    CLIENT_ID ClientId;
    union {
        struct {
            EXCEPTION_RECORD64 Record;
            ULONG FirstChance;
        } Exception;
        BYTE Raw[0x300];
    } Info;
};

// 4-arg form, as this build's ntdll actually calls it. Verified from
// DbgUiWaitStateChange bytes on 2026-12-16:
//   65 48 8B 04 25 30 00 00 00   mov rax, gs:[30h]          ; TEB
//   4C 8B C9                     mov r9, rcx                ; arg4 = state
//   4C 8B C2                     mov r8, rdx                ; arg3 = timeout
//   B2 01                        mov dl, 1                  ; arg2 = alertable TRUE
//   48 8B 88 A8 16 00 00         mov rcx, [rax+16A8h]       ; arg1 = TEB.DbgSsReserved[0]
//   E9 ...                       jmp NtWaitForDebugEvent
using NtWaitFn = NTSTATUS(NTAPI*)(HANDLE, BOOLEAN, PLARGE_INTEGER, PVOID);
using ConvertFn = NTSTATUS(NTAPI*)(PVOID, LPDEBUG_EVENT);

// ------------------------------------------------------------------ child ---

FILE* g_child = nullptr;

void child_note(const char* fmt, ...) {
    char line[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf_s(line, sizeof(line), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (g_child) {
        fprintf(g_child, "%s\n", line);
        fflush(g_child);
    }
    OutputDebugStringA(line);
    OutputDebugStringA("\n");
}

LONG CALLBACK child_veh(EXCEPTION_POINTERS* ep) {
    child_note("veh: code=0x%08lX at %p (first chance only)",
               ep->ExceptionRecord->ExceptionCode, ep->ExceptionRecord->ExceptionAddress);
    return EXCEPTION_CONTINUE_SEARCH;
}

LONG WINAPI child_uef(EXCEPTION_POINTERS* ep) {
    child_note("uef: code=0x%08lX at %p", ep->ExceptionRecord->ExceptionCode,
               ep->ExceptionRecord->ExceptionAddress);
    return EXCEPTION_CONTINUE_SEARCH;
}

#if defined(_M_X64) || defined(_M_ARM64)
[[noreturn]] void trip_int29(unsigned code) {
    __fastfail(code);
    __assume(0);
}
#else
[[noreturn]] void trip_int29(unsigned) {
    RaiseFailFastException(nullptr, nullptr, 0);
    __assume(0);
}
#endif

// __fastfail inside __try: proves the SEH dispatch never runs for int 29h.
__declspec(noinline) void trip_int29_seh(unsigned code) {
    __try {
        trip_int29(code);
    } __except (child_note("seh: filter saw 0x%08lX", GetExceptionCode()),
                EXCEPTION_EXECUTE_HANDLER) {
        child_note("seh: handler ran");
    }
}

// A real /GS trip: 48 bytes written into a 16-byte volatile local, cookie check
// on return fires __report_gsfailure -> __fastfail(0). The pointer/size pair is
// passed in so the compiler cannot prove the overrun at compile time.
__declspec(noinline) void trip_gs(const char* src, size_t n) {
    volatile char buf[16];
    for (size_t i = 0; i < n; ++i) buf[i] = src[i];
    (void)buf[0];
}

int run_child(const std::wstring& mode, unsigned subcode, const std::wstring& goName,
              const std::wstring& logPath) {
    _wfopen_s(&g_child, logPath.c_str(), L"w");
    if (!g_child) return 4;

    child_note("child: pid=%lu mode=%ls subcode=%u", GetCurrentProcessId(), mode.c_str(),
               subcode);

    AddVectoredExceptionHandler(1, child_veh);
    SetUnhandledExceptionFilter(child_uef);
    child_note("child: veh installed, uef installed");

    if (!goName.empty()) {
        HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, goName.c_str());
        if (go) {
            child_note("child: waiting for debugger go-signal");
            WaitForSingleObject(go, 10000);
            CloseHandle(go);
        } else {
            child_note("child: go event missing (%lu), sleeping", GetLastError());
            Sleep(300);
        }
    }

    child_note("child: tripping");
    if (mode == L"exit") {
        child_note("child: normal exit");
        return 0;
    }
    if (mode == L"raise") {
        child_note("child: RaiseFailFastException(flags=0)");
        RaiseFailFastException(nullptr, nullptr, 0);
    } else if (mode == L"gs") {
        child_note("child: /GS cookie overrun");
        trip_gs("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnop", 48);
    } else {
        child_note("child: __fastfail(%u)", subcode);
        trip_int29_seh(subcode);
    }

    // Only reachable if the trip was somehow swallowed.
    child_note("child: SURVIVED the trip");
    return 3;
}

// ----------------------------------------------------------------- parent ---

struct RunResult {
    bool saw_exception = false;
    DWORD first_chance = 1;
    DWORD exception_code = 0;
    unsigned long long subcode = 0;
    double t_exception = 0;
    double t_exit = 0;
    DWORD exit_code = 0;
    bool alive_while_held = false;
    bool convert_ok = true;
    int events = 0;
    bool child_veh_fired = false;
};

int run_parent(const std::wstring& self, const std::wstring& mode, unsigned subcode,
               int holdMs, bool docwait, bool useDbgUiWait) {
    clock_start();
    RunResult r;

    wchar_t goName[160];
    swprintf_s(goName, L"Local\\rbxff_go_%lu_%llu", GetCurrentProcessId(), GetTickCount64());
    HANDLE go = CreateEventW(nullptr, TRUE, FALSE, goName);
    if (!go) {
        out("CreateEventW failed: %lu\n", GetLastError());
        return 2;
    }

    std::wstring childLog = L"fftest_child.log";
    std::wstring cmd = L"\"" + self + L"\" --child " + mode + L" --subcode " +
                       std::to_wstring(subcode) + L" --go \"" + goName +
                       L"\" --childlog \"" + childLog + L"\"";
    std::vector<wchar_t> cmdBuf(cmd.begin(), cmd.end());
    cmdBuf.push_back(0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(self.c_str(), cmdBuf.data(), nullptr, nullptr, FALSE,
                        DEBUG_ONLY_THIS_PROCESS, nullptr, nullptr, &si, &pi)) {
        out("CreateProcessW failed: %lu\n", GetLastError());
        return 2;
    }
    out("fftest: launched pid %lu under DEBUG_ONLY_THIS_PROCESS (mode=%ls subcode=%u)\n",
        pi.dwProcessId, mode.c_str(), subcode);

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    auto NtWait = reinterpret_cast<NtWaitFn>(GetProcAddress(ntdll, "NtWaitForDebugEvent"));
    auto DbgUiWait =
        reinterpret_cast<NTSTATUS(NTAPI*)(PVOID, PLARGE_INTEGER)>(GetProcAddress(ntdll, "DbgUiWaitStateChange"));
    auto DbgUiConnect = reinterpret_cast<NTSTATUS(NTAPI*)()>(GetProcAddress(ntdll, "DbgUiConnectToDbg"));
    if (!docwait && DbgUiConnect) {
        NTSTATUS cs = DbgUiConnect();
        out("fftest: DbgUiConnectToDbg -> 0x%08lX\n", static_cast<unsigned long>(cs));
    }
    auto Convert =
        reinterpret_cast<ConvertFn>(GetProcAddress(ntdll, "DbgUiConvertStateChangeStructure"));
    if (!NtWait) {
        out("ntdll!NtWaitForDebugEvent not resolvable\n");
        return 2;
    }
    out("fftest: NtWaitForDebugEvent=%p DbgUiConvertStateChangeStructure=%p\n",
        reinterpret_cast<void*>(NtWait), reinterpret_cast<void*>(Convert));
    {
        const BYTE* p = reinterpret_cast<const BYTE*>(NtWait);
        out("fftest: NtWaitForDebugEvent bytes:");
        for (int i = 0; i < 12; ++i) out(" %02X", p[i]);
        out("\n");
    }
    if (DbgUiWait) {
        const BYTE* p = reinterpret_cast<const BYTE*>(DbgUiWait);
        out("fftest: DbgUiWaitStateChange=%p bytes:", reinterpret_cast<void*>(DbgUiWait));
        for (int i = 0; i < 48; ++i) out(" %02X", p[i]);
        out("\n");
    }

    // The debug object handle CreateProcess(DEBUG_ONLY_THIS_PROCESS) connected
    // lives in TEB64.DbgSsReserved[0] at 0x16A8 (Win10/11 x64) — the same slot
    // DbgUiWaitStateChange reads. DbgUiConnectToDbg above guarantees it is set.
    const HANDLE dbgObj =
        *reinterpret_cast<HANDLE*>(reinterpret_cast<BYTE*>(NtCurrentTeb()) + 0x16A8);
    out("fftest: TEB64.DbgSsReserved[0] @ TEB+0x16A8 = %p\n", dbgObj);

    alignas(16) BYTE raw[0x400];
    bool goSent = false;
    bool holding = false;

    for (;;) {
        const double t = ms_now();
        auto* state = reinterpret_cast<DBGUI_STATE*>(raw);
        DEBUG_EVENT ev{};
        NTSTATUS st = 0;
        NTSTATUS cv = 0;
        if (docwait) {
            if (!WaitForDebugEvent(&ev, INFINITE)) {
                out("[%9.3f ms] WaitForDebugEvent failed: %lu\n", t, GetLastError());
                break;
            }
        } else {
            ZeroMemory(raw, sizeof(raw));
            if (useDbgUiWait && DbgUiWait)
                st = DbgUiWait(raw, nullptr);
            else
                st = NtWait(dbgObj, FALSE, nullptr, raw);
            cv = Convert ? Convert(raw, &ev) : (NTSTATUS)-1;
        }
        if (st < 0) {
            out("[%9.3f ms] NtWaitForDebugEvent st=0x%08lX — loop end\n", t,
                static_cast<unsigned long>(st));
            break;
        }
        ++r.events;

        char desc[512];
        desc[0] = 0;

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT:
                snprintf(desc, sizeof(desc),
                         "CREATE_PROCESS pid=%lu hProcess=%p hThread=%p",
                         ev.dwProcessId, reinterpret_cast<void*>(ev.u.CreateProcessInfo.hProcess),
                         reinterpret_cast<void*>(ev.u.CreateProcessInfo.hThread));
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                if (!goSent) {
                    SetEvent(go);  // child leaves its gate only now
                    goSent = true;
                }
                break;

            case CREATE_THREAD_DEBUG_EVENT:
                snprintf(desc, sizeof(desc), "CREATE_THREAD tid=%lu", ev.dwThreadId);
                break;

            case EXIT_THREAD_DEBUG_EVENT:
                snprintf(desc, sizeof(desc), "EXIT_THREAD tid=%lu code=0x%lX",
                         ev.dwThreadId, ev.u.ExitThread.dwExitCode);
                break;

            case LOAD_DLL_DEBUG_EVENT:
                snprintf(desc, sizeof(desc), "LOAD_DLL base=%p",
                         ev.u.LoadDll.lpBaseOfDll);
                if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
                break;

            case UNLOAD_DLL_DEBUG_EVENT:
                snprintf(desc, sizeof(desc), "UNLOAD_DLL base=%p", ev.u.UnloadDll.lpBaseOfDll);
                break;

            case OUTPUT_DEBUG_STRING_EVENT: {
                char buf[512] = {0};
                SIZE_T got = 0;
                HANDLE proc = pi.hProcess;
                if (ev.u.DebugString.nDebugStringLength < sizeof(buf) - 1 &&
                    ReadProcessMemory(proc, ev.u.DebugString.lpDebugStringData, buf,
                                      ev.u.DebugString.nDebugStringLength, &got)) {
                    if (ev.u.DebugString.fUnicode) {
                        buf[got] = 0;
                        for (size_t i = 0; i + 1 < got; i += 2) buf[i / 2] = buf[i];
                        buf[got / 2] = 0;
                    }
                    for (char* p = buf; *p; ++p)
                        if (*p == '\n' || *p == '\r') *p = ' ';
                    snprintf(desc, sizeof(desc), "DEBUG_STRING \"%s\"", buf);
                } else {
                    snprintf(desc, sizeof(desc), "DEBUG_STRING (unreadable)");
                }
                break;
            }

            case EXCEPTION_DEBUG_EVENT: {
                auto& rec = ev.u.Exception.ExceptionRecord;
                const DWORD first = ev.u.Exception.dwFirstChance;
                const unsigned long long p0 =
                    rec.NumberParameters > 0 ? (unsigned long long)rec.ExceptionInformation[0] : 0;
                if (rec.ExceptionCode == 0xC0000409) {
                    r.saw_exception = true;
                    r.first_chance = first;
                    r.exception_code = rec.ExceptionCode;
                    r.subcode = p0;
                    r.t_exception = t;
                    holding = true;
                    snprintf(desc, sizeof(desc),
                             "EXCEPTION 0x%08lX %s at %p tid=%lu first=%lu subcode=%llu (%s)",
                             rec.ExceptionCode, exception_name(rec.ExceptionCode),
                             rec.ExceptionAddress, ev.dwThreadId, first, p0,
                             fastfail_name(p0));
                } else {
                    snprintf(desc, sizeof(desc),
                             "EXCEPTION 0x%08lX %s at %p tid=%lu first=%lu nparams=%lu",
                             rec.ExceptionCode, exception_name(rec.ExceptionCode),
                             rec.ExceptionAddress, ev.dwThreadId, first,
                             rec.NumberParameters);
                }
                break;
            }

            case EXIT_PROCESS_DEBUG_EVENT:
                r.t_exit = t;
                r.exit_code = ev.u.ExitProcess.dwExitCode;
                snprintf(desc, sizeof(desc), "EXIT_PROCESS code=0x%lX",
                         ev.u.ExitProcess.dwExitCode);
                break;

            default:
                snprintf(desc, sizeof(desc), "event code=%lu", ev.dwDebugEventCode);
                break;
        }

        if (!cv) {
            out("[%9.3f ms] state=%2lu  %s\n", t, state->NewState, desc);
        } else {
            r.convert_ok = false;
            out("[%9.3f ms] state=%2lu conv=0x%08lX  raw: ", t, state->NewState,
                static_cast<unsigned long>(cv));
            const BYTE* p = raw;
            for (int i = 0; i < 24; ++i) out("%02X", p[i]);
            out("  %s\n", desc);
        }

        DWORD contPid = ev.dwProcessId ? ev.dwProcessId : pi.dwProcessId;
        DWORD contTid = ev.dwThreadId
                            ? ev.dwThreadId
                            : static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(state->ClientId.UniqueThread));
        DWORD contStatus = DBG_CONTINUE;

        if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            auto& rec = ev.u.Exception.ExceptionRecord;
            if (rec.ExceptionCode == 0xC0000409) {
                // The event is in hand and the debuggee is frozen in the kernel.
                // Sample it before replying: alive here == exception delivered
                // before process death.
                DWORD code = 0;
                DWORD wait = WaitForSingleObject(pi.hProcess, 0);
                GetExitCodeProcess(pi.hProcess, &code);
                out("           -> process wait=0x%lX (0x102=still running) exit=0x%lX\n",
                    wait, code);
                r.alive_while_held = (wait == WAIT_TIMEOUT);
                if (holdMs > 0) {
                    out("           -> holding event %d ms before reply\n", holdMs);
                    Sleep(holdMs);
                    wait = WaitForSingleObject(pi.hProcess, 0);
                    GetExitCodeProcess(pi.hProcess, &code);
                    out("           -> after hold: wait=0x%lX exit=0x%lX\n", wait, code);
                }
                contStatus = DBG_EXCEPTION_NOT_HANDLED;
            } else if (!ev.u.Exception.dwFirstChance) {
                contStatus = DBG_EXCEPTION_NOT_HANDLED;
            }
        }

        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            ContinueDebugEvent(contPid, contTid, DBG_CONTINUE);
            break;
        }
        if (!ContinueDebugEvent(contPid, contTid, contStatus)) {
            out("           ContinueDebugEvent(%lu,%lu,0x%lX) failed: %lu\n", contPid, contTid,
                contStatus, GetLastError());
        }
        (void)holding;
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(go);

    // Did the child's own user-mode handlers ever run?
    if (FILE* f = nullptr; _wfopen_s(&f, childLog.c_str(), L"r") == 0 && f) {
        char line[512];
        while (fgets(line, sizeof(line), f)) {
            if (strstr(line, "veh:") || strstr(line, "seh:") || strstr(line, "uef:"))
                r.child_veh_fired = true;
        }
        fclose(f);
    }

    const bool before = r.saw_exception && r.t_exception <= r.t_exit;
    out("\n--- verdict ---\n");
    out("exception 0xC0000409 seen : %s\n", r.saw_exception ? "YES" : "NO");
    if (r.saw_exception) {
        out("delivered as              : %s chance (dwFirstChance=%lu)\n",
            r.first_chance ? "FIRST" : "SECOND", r.first_chance);
        out("subcode                   : %llu (%s)\n", r.subcode, fastfail_name(r.subcode));
        out("exception at              : %.3f ms\n", r.t_exception);
        out("before EXIT_PROCESS       : %s (exit at %.3f ms)\n",
            before ? "YES" : "NO", r.t_exit);
        out("process alive while held  : %s\n", r.alive_while_held ? "YES" : "NO");
    }
    out("child user-mode handler   : %s\n",
        r.child_veh_fired ? "RAN (VEH/SEH/UEF saw it)" : "never ran");
    out("exit code                 : 0x%08lX\n", r.exit_code);
    out("events                    : %d\n", r.events);
    out("converter                 : %s\n", r.convert_ok ? "ok" : "FAILED");

    if (FILE* j = nullptr; _wfopen_s(&j, L"fftest_result.json", L"w") == 0 && j) {
        char modeNarrow[64] = {0};
        for (size_t i = 0; i < mode.size() && i < 63; ++i)
            modeNarrow[i] = mode[i] < 128 ? (char)mode[i] : '?';
        fprintf(j,
                "{\n"
                "  \"mode\": \"%s\",\n"
                "  \"subcode\": %u,\n"
                "  \"exception_seen\": %s,\n"
                "  \"first_chance\": %lu,\n"
                "  \"exception_code\": \"0x%08lX\",\n"
                "  \"exception_ms\": %.3f,\n"
                "  \"exit_ms\": %.3f,\n"
                "  \"exception_before_exit\": %s,\n"
                "  \"alive_while_held\": %s,\n"
                "  \"child_handler_ran\": %s,\n"
                "  \"exit_code\": \"0x%08lX\",\n"
                "  \"events\": %d,\n"
                "  \"converter_ok\": %s\n"
                "}\n",
                modeNarrow, subcode, r.saw_exception ? "true" : "false", r.first_chance,
                r.exception_code, r.t_exception, r.t_exit, before ? "true" : "false",
                r.alive_while_held ? "true" : "false", r.child_veh_fired ? "true" : "false",
                r.exit_code, r.events, r.convert_ok ? "true" : "false");
        fclose(j);
    }

    return before ? 0 : 1;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring self = argv[0];
    std::wstring mode = L"int29";
    std::wstring goName;
    std::wstring childLog = L"fftest_child.log";
    unsigned subcode = 57;  // FAST_FAIL_CONTROL_INVALID_RETURN_ADDRESS
    int holdMs = 500;
    bool child = false;
    bool docwait = false;
    bool useDbgUiWait = false;

    for (int i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--child")) {
            child = true;
            if (i + 1 < argc) mode = argv[++i];
        } else if (!wcscmp(argv[i], L"--mode") && i + 1 < argc) {
            mode = argv[++i];
        } else if (!wcscmp(argv[i], L"--subcode") && i + 1 < argc) {
            subcode = (unsigned)_wtoi(argv[++i]);
        } else if (!wcscmp(argv[i], L"--go") && i + 1 < argc) {
            goName = argv[++i];
        } else if (!wcscmp(argv[i], L"--childlog") && i + 1 < argc) {
            childLog = argv[++i];
        } else if (!wcscmp(argv[i], L"--hold") && i + 1 < argc) {
            holdMs = _wtoi(argv[++i]);
        } else if (!wcscmp(argv[i], L"--docwait")) {
            docwait = true;
        } else if (!wcscmp(argv[i], L"--dbguiwait")) {
            useDbgUiWait = true;
        } else {
            wprintf(L"usage: fftest [--mode int29|raise|gs|exit] [--subcode N] [--hold ms]\n");
            return 2;
        }
    }

    if (child) return run_child(mode, subcode, goName, childLog);

    _wfopen_s(&g_log, L"fftest.log", L"a");
    out("\n=== fftest run %llu mode=%ls subcode=%u ===\n", GetTickCount64(), mode.c_str(),
        subcode);
    const int rc = run_parent(self, mode, subcode, holdMs, docwait, useDbgUiWait);
    if (g_log) fclose(g_log);
    return rc;
}
