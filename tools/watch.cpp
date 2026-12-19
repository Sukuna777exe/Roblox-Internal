// file: tools/watch.cpp — minimal debugger for the protected client
//
// The client dies with exit 0xC0000409 (__fastfail) and leaves no dump: Crashpad
// eats the unhandled exception and fail-fast never reaches WER. A debugger does
// see it, and the exception record carries the subcode that names the exact
// check that fired (CFG, stack cookie, invalid return address, ...).
//
//   rbxwatch --exe <RobloxPlayerBeta.exe>   launch under the debugger
//   rbxwatch --pid <pid>                    attach to a running client
//
// Everything is printed to stdout; the process is never kept alive artificially.
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace {

const char* code_name(DWORD c) {
    switch (c) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000409: return "STACK_BUFFER_OVERRUN/__fastfail";
        case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0x80000003: return "BREAKPOINT";
        case 0x80000004: return "SINGLE_STEP";
        case 0xC0000135: return "DLL_NOT_FOUND";
        case 0xC0000602: return "FAIL_FAST_EXCEPTION";
        case 0xE06D7363: return "CPP_EXCEPTION";
        default: return "?";
    }
}

// FAST_FAIL subcodes that matter for a foreign-code investigation.
const char* fail_name(unsigned long long sub) {
    switch (sub) {
        case 0: return "LEGACY_GS_VIOLATION (stack cookie)";
        case 1: return "VTGUARD_CHECK_FAILURE";
        case 2: return "CFG / guard icall check";
        case 3: return "CORRUPT_LIST_ENTRY (heap)";
        case 4: return "INCORRECT_STACK";
        case 5: return "INVALID_ARG";
        case 6: return "GS_COOKIE_INIT";
        case 7: return "FATAL_APP_EXIT (abort)";
        case 8: return "RANGE_CHECK_FAILURE";
        case 9: return "UNSAFE_REGISTRY_ACCESS";
        case 10: return "GUARD_ICALL_CHECK_FAILURE (CFG indirect call)";
        case 11: return "GUARD_WRITE_CHECK_FAILURE (CFG write)";
        case 12: return "INVALID_FIBER_SWITCH";
        case 13: return "INVALID_SET_OF_CONTEXT";
        case 16: return "INVALID_REFERENCE_COUNT";
        case 17: return "INVALID_JUMP_BUFFER";
        case 18: return "MRDATA_MODIFIED";
        case 22: return "CERTIFICATION_FAILURE";
        case 23: return "INVALID_EXCEPTION_CHAIN";
        case 30: return "CONTROL_INVALID_RETURN_ADDRESS (return not in a module)";
        case 31: return "CONTROL_STACK_COOKIE_CHECK_FAILURE";
        case 32: return "CONTROL_INVALID_JUMP_TARGET";
        case 33: return "CONTROL_INVALID_INDIRECT_CALL_TARGET";
        case 34: return "CONTROL_PROTECTED_RETURN";
        case 35: return "CONTROL_INVALID_CALL";
        case 36: return "CONTROL_INVALID_STACK";
        default: return "?";
    }
}

std::string leaf(const std::wstring& p) {
    size_t at = p.find_last_of(L"\\/");
    std::wstring n = at == std::wstring::npos ? p : p.substr(at + 1);
    std::string out;
    for (wchar_t c : n) out.push_back(c < 128 ? (char)c : '?');
    return out;
}

std::wstring module_path(HANDLE file) {
    wchar_t buf[MAX_PATH * 2]{};
    DWORD n = GetFinalPathNameByHandleW(file, buf, MAX_PATH * 2 - 1, FILE_NAME_NORMALIZED);
    if (!n) return L"?";
    std::wstring s(buf, n);
    if (s.rfind(L"\\\\?\\", 0) == 0) s = s.substr(4);
    return s;
}

void print_module(const wchar_t* tag, const std::wstring& path, unsigned long long base) {
    std::wstring noext = path;
    size_t dot = noext.find_last_of(L'.');
    (void)dot;
    wprintf(L"%-5ls %-28hs base=%llX\n", tag, leaf(path).c_str(), base);
    fflush(stdout);
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    DWORD pid = 0;
    std::wstring exe;
    for (int i = 1; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--pid") && i + 1 < argc) pid = (DWORD)_wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--exe") && i + 1 < argc) exe = argv[++i];
        else {
            wprintf(L"usage: rbxwatch (--exe <path> | --pid <pid>)\n");
            return 2;
        }
    }
    if (exe.empty() && !pid) {
        wprintf(L"usage: rbxwatch (--exe <path> | --pid <pid>)\n");
        return 2;
    }

    if (!exe.empty()) {
        wchar_t dir[MAX_PATH]{};
        wcscpy_s(dir, exe.c_str());
        wchar_t* slash = wcsrchr(dir, L'\\');
        if (slash) *slash = 0;
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::wstring cmd = L"\"" + exe + L"\"";
        if (!CreateProcessW(exe.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                            DEBUG_ONLY_THIS_PROCESS, nullptr, dir, &si, &pi)) {
            wprintf(L"CreateProcess failed: %lu\n", GetLastError());
            return 1;
        }
        wprintf(L"launched pid %lu (debugging)\n", pi.dwProcessId);
        fflush(stdout);
        pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        if (!DebugActiveProcess(pid)) {
            wprintf(L"DebugActiveProcess(%lu) failed: %lu\n", pid, GetLastError());
            return 1;
        }
        DebugSetProcessKillOnExit(FALSE);
        wprintf(L"attached to pid %lu\n", pid);
        fflush(stdout);
    }

    std::set<std::pair<DWORD, unsigned long long>> seen;
    HANDLE proc = nullptr;
    int events = 0;
    DEBUG_EVENT ev{};
    while (WaitForDebugEvent(&ev, INFINITE)) {
        DWORD cont = DBG_CONTINUE;
        switch (ev.dwDebugEventCode) {
            case EXCEPTION_DEBUG_EVENT: {
                auto& r = ev.u.Exception.ExceptionRecord;
                unsigned long long info0 =
                    r.NumberParameters > 0 ? (unsigned long long)r.ExceptionInformation[0] : 0;
                unsigned long long info1 =
                    r.NumberParameters > 1 ? (unsigned long long)r.ExceptionInformation[1] : 0;
                bool fatal = ev.u.Exception.dwFirstChance == 0;
                bool noisy = r.ExceptionCode == 0x80000003 || r.ExceptionCode == 0x80000004 ||
                             r.ExceptionCode == 0xC000001D;
                auto key = std::make_pair(r.ExceptionCode, (unsigned long long)r.ExceptionAddress);
                bool first_of_kind = seen.insert(key).second;
                if (fatal || first_of_kind || !noisy) {
                    wprintf(L"exc%ls 0x%08lX %-30hs at %p thread=%lu n=%lu i0=0x%llX i1=0x%llX\n",
                            fatal ? L"*" : L" ", r.ExceptionCode, code_name(r.ExceptionCode),
                            r.ExceptionAddress, ev.dwThreadId, r.NumberParameters, info0, info1);
                    if (r.ExceptionCode == 0xC0000409)
                        wprintf(L"     fastfail subcode %llu: %hs\n", info0, fail_name(info0));
                    fflush(stdout);
                }
                if (fatal) cont = DBG_EXCEPTION_NOT_HANDLED;
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT:
                wprintf(L"thread+ %lu\n", ev.dwThreadId);
                fflush(stdout);
                break;
            case EXIT_THREAD_DEBUG_EVENT:
                wprintf(L"thread- %lu exit=0x%lX\n", ev.dwThreadId, ev.u.ExitThread.dwExitCode);
                fflush(stdout);
                break;
            case CREATE_PROCESS_DEBUG_EVENT: {
                auto& de = ev.u.CreateProcessInfo;
                proc = de.hProcess;  // kept open: OUTPUT_DEBUG_STRING needs it
                if (de.lpImageName) print_module(L"proc", module_path(de.hFile), 0);
                if (de.hFile) CloseHandle(de.hFile);
                break;
            }
            case LOAD_DLL_DEBUG_EVENT: {
                auto& de = ev.u.LoadDll;
                std::wstring path = de.hFile ? module_path(de.hFile) : L"?";
                std::string l = leaf(path);
                if (l.find(".dll") != std::string::npos) {
                    wprintf(L"dll+  %-28hs base=%p\n", l.c_str(), de.lpBaseOfDll);
                    fflush(stdout);
                }
                if (de.hFile) CloseHandle(de.hFile);
                break;
            }
            case UNLOAD_DLL_DEBUG_EVENT:
                break;
            case OUTPUT_DEBUG_STRING_EVENT: {
                auto& de = ev.u.DebugString;
                // The string lives in the debuggee, not here.
                std::vector<char> buf((size_t)de.nDebugStringLength + 2, 0);
                SIZE_T got = 0;
                if (proc && ReadProcessMemory(proc, de.lpDebugStringData, buf.data(),
                                              (SIZE_T)de.nDebugStringLength, &got)) {
                    if (de.fUnicode) {
                        buf.resize(got + 2);
                        wprintf(L"dbg   %ls\n", (const wchar_t*)buf.data());
                    } else {
                        wprintf(L"dbg   %hs\n", buf.data());
                    }
                    fflush(stdout);
                }
                break;
            }
            case RIP_EVENT:
                wprintf(L"rip   error=%lu type=%lu\n", ev.u.RipInfo.dwError,
                        ev.u.RipInfo.dwType);
                fflush(stdout);
                break;
            case EXIT_PROCESS_DEBUG_EVENT:
                wprintf(L"EXIT  code=0x%lX (%ld)\n", ev.u.ExitProcess.dwExitCode,
                        (long)ev.u.ExitProcess.dwExitCode);
                if (ev.u.ExitProcess.dwExitCode == 0xC0000409)
                    wprintf(L"      terminated by __fastfail\n");
                fflush(stdout);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                return 0;
            default:
                break;
        }
        ++events;
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
    wprintf(L"debug loop ended after %d events\n", events);
    return 0;
}
