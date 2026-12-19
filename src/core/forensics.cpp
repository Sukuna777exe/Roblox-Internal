// file: src/core/forensics.cpp - exception and exit-path capture for a protected target
//
// Why this exists: the client dies seconds after the mapped image starts running
// and leaves nothing behind - Crashpad uploads its dump and deletes the local
// copy, and the player log simply stops. Without the faulting code and address
// every "it died" observation is a guess. This module writes the exception
// record, the faulting address resolved to a module, and a raw return-address
// stack to %LOCALAPPDATA%\rbxexec\forensics.log using only CreateFileW/WriteFile
// (no CRT mutex, no heap) so it still works from inside a handler.
#include "core/forensics.hpp"

#include "hook/detour.hpp"

#include <windows.h>
#include <winternl.h>

#include <cstdio>
#include <string>

namespace rbx::forensics {
namespace {

HANDLE g_out = INVALID_HANDLE_VALUE;
volatile LONG g_busy = 0;
PVOID g_veh = nullptr;

void* g_orig_nttp = nullptr;
void* g_orig_exit = nullptr;

// A single preallocated buffer: a handler must not call into the CRT.
char g_buf[4096];

int append(char* p, int left, const char* s) {
    int n = 0;
    while (s[n] && n < left - 1) {
        p[n] = s[n];
        ++n;
    }
    p[n] = 0;
    return n;
}

int append_hex(char* p, int left, unsigned long long v, int width = 0) {
    char tmp[24];
    int n = 0;
    if (!v) tmp[n++] = '0';
    while (v) {
        tmp[n++] = "0123456789ABCDEF"[v & 0xF];
        v >>= 4;
    }
    while (n < width) tmp[n++] = '0';
    int out = 0;
    while (n > 0 && out < left - 1) p[out++] = tmp[--n];
    p[out] = 0;
    return out;
}

void raw_write(const char* text) {
    if (g_out == INVALID_HANDLE_VALUE) return;
    DWORD n = 0;
    size_t len = 0;
    while (text[len]) ++len;
    WriteFile(g_out, text, (DWORD)len, &n, nullptr);
    FlushFileBuffers(g_out);
}

const char* module_of(void* addr, char* name, int name_len, unsigned long long* offset) {
    HMODULE mod = nullptr;
    *offset = 0;
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                                GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (LPCWSTR)addr, &mod) ||
        !mod) {
        return "unbacked";
    }
    wchar_t wide[MAX_PATH]{};
    DWORD got = GetModuleFileNameW(mod, wide, MAX_PATH);
    if (!got) return "?";
    int i = 0;
    for (; wide[i] && i < name_len - 1; ++i) name[i] = (char)wide[i];
    name[i] = 0;
    *offset = (unsigned long long)addr - (unsigned long long)mod;
    return name;
}

void stack_line(const char* tag, void** frames, USHORT count) {
    char line[512];
    int n = append(line, sizeof(line), tag);
    for (USHORT i = 0; i < count && n < (int)sizeof(line) - 40; ++i) {
        char name[MAX_PATH];
        unsigned long long off = 0;
        const char* m = module_of(frames[i], name, MAX_PATH, &off);
        n += append(line + n, (int)sizeof(line) - n, m);
        n += append(line + n, (int)sizeof(line) - n, "+0x");
        n += append_hex(line + n, (int)sizeof(line) - n, off, 0);
        n += append(line + n, (int)sizeof(line) - n, " ");
    }
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);
}

const char* exception_name(DWORD code) {
    switch (code) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000409: return "STACK_BUFFER_OVERRUN/__fastfail";
        case 0xC0000096: return "PRIVILEGED_INSTRUCTION";
        case 0xC0000094: return "INT_DIVIDE_BY_ZERO";
        case 0x80000003: return "BREAKPOINT";
        case 0xC0000135: return "DLL_NOT_FOUND";
        case 0xC0000139: return "ENTRYPOINT_NOT_FOUND";
        case 0xC0000420: return "ASSERTION_FAILURE";
        case 0xC0000602: return "FAIL_FAST_EXCEPTION";
        default: return "?";
    }
}

LONG CALLBACK on_exception(EXCEPTION_POINTERS* info) {
    if (InterlockedExchange(&g_busy, 1)) return EXCEPTION_CONTINUE_SEARCH;
    char line[512];
    int n = append(line, sizeof(line), "EXCEPTION code=0x");
    n += append_hex(line + n, (int)sizeof(line) - n, info->ExceptionRecord->ExceptionCode, 8);
    n += append(line + n, (int)sizeof(line) - n, " ");
    n += append(line + n, (int)sizeof(line) - n,
                exception_name(info->ExceptionRecord->ExceptionCode));
    n += append(line + n, (int)sizeof(line) - n, " at 0x");
    n += append_hex(line + n, (int)sizeof(line) - n,
                    (unsigned long long)info->ExceptionRecord->ExceptionAddress, 0);
    n += append(line + n, (int)sizeof(line) - n, " thread=");
    n += append_hex(line + n, (int)sizeof(line) - n, GetCurrentThreadId(), 0);
    if (info->ExceptionRecord->ExceptionCode == 0xC0000005) {
        n += append(line + n, (int)sizeof(line) - n,
                    (info->ExceptionRecord->ExceptionInformation[0] ? " write" : " read"));
        n += append(line + n, (int)sizeof(line) - n, " addr=0x");
        n += append_hex(line + n, (int)sizeof(line) - n,
                        info->ExceptionRecord->ExceptionInformation[1], 0);
    }
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);

    char name[MAX_PATH];
    unsigned long long off = 0;
    const char* m = module_of(info->ExceptionRecord->ExceptionAddress, name, MAX_PATH, &off);
    n = append(line, sizeof(line), "  faulting in ");
    n += append(line + n, (int)sizeof(line) - n, m);
    n += append(line + n, (int)sizeof(line) - n, "+0x");
    n += append_hex(line + n, (int)sizeof(line) - n, off, 0);
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);

    void* frames[24]{};
    USHORT got = RtlCaptureStackBackTrace(0, 24, frames, nullptr);
    stack_line("  stack: ", frames, got);

    InterlockedExchange(&g_busy, 0);
    return EXCEPTION_CONTINUE_SEARCH;
}

NTSTATUS NTAPI detour_nt_terminate(HANDLE proc, NTSTATUS status) {
    using Fn = NTSTATUS(NTAPI*)(HANDLE, NTSTATUS);
    char line[512];
    int n = append(line, sizeof(line), "EXIT NtTerminateProcess handle=0x");
    n += append_hex(line + n, (int)sizeof(line) - n, (unsigned long long)proc, 0);
    n += append(line + n, (int)sizeof(line) - n, " status=0x");
    n += append_hex(line + n, (int)sizeof(line) - n, (unsigned long long)status, 8);
    n += append(line + n, (int)sizeof(line) - n, " thread=");
    n += append_hex(line + n, (int)sizeof(line) - n, GetCurrentThreadId(), 0);
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);

    void* frames[24]{};
    USHORT got = RtlCaptureStackBackTrace(0, 24, frames, nullptr);
    stack_line("  caller: ", frames, got);
    return ((Fn)g_orig_nttp)(proc, status);
}

void NTAPI detour_exit_user(UINT code) {
    using Fn = void(NTAPI*)(UINT);
    char line[512];
    int n = append(line, sizeof(line), "EXIT RtlExitUserProcess code=");
    n += append_hex(line + n, (int)sizeof(line) - n, code, 0);
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);
    void* frames[24]{};
    USHORT got = RtlCaptureStackBackTrace(0, 24, frames, nullptr);
    stack_line("  caller: ", frames, got);
    ((Fn)g_orig_exit)(code);
}

}  // namespace

bool open_log() {
    if (g_out != INVALID_HANDLE_VALUE) return true;  // idempotent: DllMain and boot both call
    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
    if (!n || n >= MAX_PATH) return false;
    std::wstring path = dir;
    path += L"\\rbxexec\\forensics.log";
    g_out = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE,
                        nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_out == INVALID_HANDLE_VALUE) return false;

    char head[256];
    int h = append(head, sizeof(head), "\n===== forensics session pid=");
    h += append_hex(head + h, (int)sizeof(head) - h, GetCurrentProcessId(), 0);
    h += append(head + h, (int)sizeof(head) - h, " =====\n");
    raw_write(head);
    return true;
}

void install() {
    if (!open_log()) return;

    g_veh = AddVectoredExceptionHandler(1, &on_exception);

    // MinHook has to be up before attach() is legal. Without this the exit
    // detours were dead on arrival ("attach(...) before init") and every death
    // looked like an ordinary process exit.
    bool ready = hook::init();

    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    if (nt) {
        void* target = (void*)GetProcAddress(nt, "NtTerminateProcess");
        if (target)
            hook::attach(target, (void*)&detour_nt_terminate, &g_orig_nttp, "NtTerminateProcess");
        void* exitp = (void*)GetProcAddress(nt, "RtlExitUserProcess");
        if (exitp)
            hook::attach(exitp, (void*)&detour_exit_user, &g_orig_exit, "RtlExitUserProcess");
    }
    raw_write(ready ? "forensics: armed (VEH + exit detours)\n"
                    : "forensics: armed (VEH only, hook init failed)\n");
}

void heartbeat(unsigned long long ticks) {
    if (g_out == INVALID_HANDLE_VALUE) return;
    char line[128];
    int n = append(line, sizeof(line), "tick ");
    n += append_hex(line + n, (int)sizeof(line) - n, ticks, 0);
    n += append(line + n, (int)sizeof(line) - n, " thread=");
    n += append_hex(line + n, (int)sizeof(line) - n, GetCurrentThreadId(), 0);
    n += append(line + n, (int)sizeof(line) - n, "\n");
    raw_write(line);
}

}  // namespace rbx::forensics
