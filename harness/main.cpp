// file: harness/main.cpp — offline validation host
// rbxexec — author: ＳＵＫＵＮＡ
//
// Loads rbxexec.dll, exposes a Luau VM whose C API is exported (Luau.VM.dll),
// installs a DataModel-shaped `game` global, then pumps a coroutine so the
// executor's postresume safepoint fires exactly like it does on the engine's
// game thread. Scripts arrive over \\.\pipe\rbxexec like on a real target.
//
//   rbxtarget [--dll path\rbxexec.dll] [--seconds N]
#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <string>

extern "C" {
#include "lua.h"
#include "lualib.h"
}

#include "datamodel.hpp"

namespace {

std::wstring exe_dir() {
    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path, n);
    auto slash = s.find_last_of(L"\\/");
    return slash == std::wstring::npos ? s : s.substr(0, slash);
}

// Yield once per resume, so each pump iteration passes through lua_resume and
// the executor's chained postresume callback runs on this thread. A Luau C
// function must return lua_yield's result — continuing after it corrupts the
// coroutine.
int pump_body(lua_State* S) {
    lua_pushnumber(S, 1);
    return lua_yield(S, 1);
}

}  // namespace

int main(int argc, char** argv) {
    std::wstring dll = exe_dir() + L"\\rbxexec.dll";
    int seconds = 0;
    bool load_dll = true;
    HMODULE self = nullptr;

    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--no-dll") {
            load_dll = false;
        } else if (a == "--dll" && i + 1 < argc) {
            const char* p = argv[++i];
            int need = MultiByteToWideChar(CP_UTF8, 0, p, -1, nullptr, 0);
            std::wstring w((size_t)need, L'\0');
            MultiByteToWideChar(CP_UTF8, 0, p, -1, w.data(), need);
            if (!w.empty() && w.back() == L'\0') w.pop_back();
            dll = w;
        } else if (a == "--seconds" && i + 1 < argc) {
            seconds = std::atoi(argv[++i]);
        }
    }

    if (load_dll) {
        if (GetFileAttributesW(dll.c_str()) == INVALID_FILE_ATTRIBUTES) {
            wprintf(L"rbxtarget: %ls not found\n", dll.c_str());
            return 1;
        }

        self = LoadLibraryExW(dll.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
        if (!self) {
            wprintf(L"rbxtarget: LoadLibraryExW failed (%lu)\n", GetLastError());
            return 1;
        }
        wprintf(L"rbxtarget: rbxexec loaded at %p\n", (void*)self);
        fflush(stdout);

        // Give the boot thread time to bind symbols and install capture hooks
        // before the first state exists.
        Sleep(800);
    } else {
        printf("rbxtarget: --no-dll, VM selftest only\n");
    }

    lua_State* L = luaL_newstate();
    if (!L) {
        printf("rbxtarget: luaL_newstate failed\n");
        return 1;
    }
    luaL_openlibs(L);
    dm::install(L);

    // Hand the state to the executor. rbxtarget allocated it, so boot has no way
    // to discover it: the graph lives on this thread's stack, not in any module's
    // writable data, and the probe safepoint is opt-in. One call settles it.
    if (self) {
        using CaptureFn = int (*)(void*);
        auto capture = reinterpret_cast<CaptureFn>(GetProcAddress(self, "rbxexec_capture_state"));
        if (!capture) {
            printf("rbxtarget: rbxexec_capture_state missing from the DLL\n");
        } else {
            int ok = capture(L);
            printf("rbxtarget: rbxexec_capture_state -> %d\n", ok);
            fflush(stdout);
        }
    }

    wprintf(L"rbxtarget: Luau state %p ready, pumping safepoints\n", (void*)L);
    fflush(stdout);

    ULONGLONG deadline = seconds > 0 ? GetTickCount64() + (ULONGLONG)seconds * 1000ull : 0;
    unsigned long long ticks = 0;
    while (!deadline || GetTickCount64() < deadline) {
        int base = lua_gettop(L);
        lua_State* co = lua_newthread(L);
        lua_pushcclosure(co, pump_body, "pump", 0);
        int rc = lua_resume(co, nullptr, 0);
        if (rc != LUA_YIELD && rc != 0) {
            const char* err = lua_tostring(co, -1);
            printf("rbxtarget: pump error: %s\n", err ? err : "unknown");
            fflush(stdout);
            lua_settop(L, base);
            break;
        }
        lua_settop(L, base);  // drop the thread; it is collected by the VM
        ++ticks;
        // One engine frame per pump iteration: RunService signals fire, movers
        // integrate, timers due. Runs here so callbacks execute on this thread,
        // the same place the executor runs jobs.
        dm::tick(L, 0.02);
        Sleep(20);
    }

    printf("rbxtarget: %llu safepoint ticks\n", ticks);

    lua_close(L);
    printf("rbxtarget: state closed, exiting\n");
    return 0;
}
