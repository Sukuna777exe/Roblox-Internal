// file: src/core/cave.cpp - arm the timer against a stub that lives in a module
//
// Measured on 0.751: a timer-queue callback whose address is inside the mapped
// image keeps the process alive for 6-11 s of wall clock, independent of period
// and tick count, and only while callbacks are still being delivered (delete the
// timer at 2 s and the client survives). A window timer on the client's own UI
// thread survives but stops being dispatched after ~20 ticks, so it is not a
// vehicle. The remaining variable is the "address belongs to a signed module"
// property the callback lacks.
//
// The image cannot build that address itself: VirtualProtect on the current
// client returns 1655 (ERROR_DYNAMIC_CODE_BLOCKED) from in-process, while a
// cross-process VirtualProtectEx works. So the stub is written by rbxinject
// before the entry point runs, and this file only reads the address it left in
// %LOCALAPPDATA%\rbxexec\cave.txt and arms the timer.
//
// The stub is 14 bytes:  mov rax, <counter>; inc qword [rax]; ret
// It touches no TLS, no CRT, no heap. The counter is the evidence and is read
// from outside with `rbxinject --peek <counter>`.
#include "core/cave.hpp"

#include "common/log.hpp"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

namespace rbx::core::cave {
namespace {

HANDLE g_queue = nullptr;
HANDLE g_timer = nullptr;
void* g_stub = nullptr;
unsigned long long g_counter = 0;

bool g_dance_loaded = false;
bool g_dance_active = false;
uintptr_t g_dance_box = 0;

std::wstring state_file() {
    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", dir, MAX_PATH);
    std::wstring p = n ? std::wstring(dir, n) : std::wstring(L".");
    return p + L"\\rbxexec\\cave.txt";
}

// One "key=0x..." line, value parsed as hex.
bool read_slot(const char* text, const char* key, unsigned long long& out) {
    size_t klen = std::strlen(key);
    const char* p = text;
    while (p && *p) {
        if (std::strncmp(p, key, klen) == 0 && p[klen] == '=') {
            out = _strtoui64(p + klen + 1, nullptr, 0);
            return true;
        }
        p = std::strchr(p, '\n');
        if (p) ++p;
    }
    return false;
}

void load_dance_state() {
    if (g_dance_loaded) return;
    g_dance_loaded = true;
    g_dance_active = false;
    g_dance_box = 0;

    HANDLE f = CreateFileW(state_file().c_str(), GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0,
                           nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    char buf[1024]{};
    DWORD got = 0;
    ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr);
    CloseHandle(f);
    std::string text(buf, got);

    unsigned long long pid = 0, dance = 0, box = 0;
    read_slot(text.c_str(), "pid", pid);
    if (pid && pid != (unsigned long long)GetCurrentProcessId()) return;
    if (!read_slot(text.c_str(), "dance", dance) || !dance) return;
    g_dance_active = true;
    if (read_slot(text.c_str(), "parkbox", box) && box) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (VirtualQuery((void*)(uintptr_t)box, &mbi, sizeof(mbi)) &&
            mbi.State == MEM_COMMIT && (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) == 0)
            g_dance_box = (uintptr_t)box;
    }
}

}  // namespace

bool arm() {
    std::string text;
    HANDLE f = CreateFileW(state_file().c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) {
        rbx::log::write("rbxexec: cave state missing (%lu) - inject with --cave", GetLastError());
        return false;
    }
    char buf[1024]{};
    DWORD got = 0;
    ReadFile(f, buf, sizeof(buf) - 1, &got, nullptr);
    CloseHandle(f);
    text.assign(buf, got);

    unsigned long long pid = 0;
    read_slot(text.c_str(), "pid", pid);
    if (pid && pid != (unsigned long long)GetCurrentProcessId()) {
        rbx::log::write("rbxexec: cave state is from pid %llu (this pid is %llu) - ignoring",
                        pid, (unsigned long long)GetCurrentProcessId());
        return false;
    }

    unsigned long long stub = 0;
    if (!read_slot(text.c_str(), "stub", stub) || !stub) {
        rbx::log::write("rbxexec: cave state has no stub address");
        return false;
    }
    read_slot(text.c_str(), "counter", g_counter);

    // The stub must still live in a mapped image: a stale cave.txt from an
    // earlier launch would otherwise arm a timer into a recycled address.
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQuery((void*)(uintptr_t)stub, &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) {
        rbx::log::write("rbxexec: cave stub %llx is not inside a mapped image - ignoring",
                        stub);
        return false;
    }

    wchar_t ms[16]{};
    unsigned long period = 20;
    if (GetEnvironmentVariableW(L"RBXEXEC_CAVEMS", ms, 16) > 0) {
        unsigned long v = wcstoul(ms, nullptr, 10);
        if (v >= 1 && v <= 5000) period = v;
    }

    g_queue = CreateTimerQueue();
    if (!g_queue) {
        rbx::log::write("rbxexec: cave CreateTimerQueue failed (%lu)", GetLastError());
        return false;
    }
    g_stub = (void*)(uintptr_t)stub;
    if (!CreateTimerQueueTimer(&g_timer, g_queue, (WAITORTIMERCALLBACK)g_stub, nullptr, 80,
                               period, WT_EXECUTEINTIMERTHREAD)) {
        rbx::log::write("rbxexec: cave CreateTimerQueueTimer failed (%lu)", GetLastError());
        CloseHandle(g_queue);
        g_queue = nullptr;
        return false;
    }

    rbx::log::write("rbxexec: cave armed stub=%p counter=%p period=%lu", g_stub,
                    (void*)(uintptr_t)g_counter, period);
    return true;
}

bool dance_mode() {
    load_dance_state();
    return g_dance_active;
}

volatile LONG* dance_inflight() {
    load_dance_state();
    if (!g_dance_active || !g_dance_box) return nullptr;
    return reinterpret_cast<volatile LONG*>(g_dance_box + 4);
}

volatile LONG* dance_parked() {
    load_dance_state();
    if (!g_dance_active || !g_dance_box) return nullptr;
    return reinterpret_cast<volatile LONG*>(g_dance_box + 0);
}

long long dance_park_runway_ms() {
    load_dance_state();
    if (!g_dance_active || !g_dance_box) return -1;

    // Schedule fields are written once by the injector before the image runs;
    // volatile qword loads keep the compiler from caching them across reads.
    const auto* sched = reinterpret_cast<volatile LONG64*>(g_dance_box + 0x30);
    const unsigned long long first = static_cast<unsigned long long>(sched[0]);
    const unsigned long long period = static_cast<unsigned long long>(sched[1]);
    const unsigned long long lead = static_cast<unsigned long long>(sched[2]);
    if (!first || !period || !lead || first < lead) return -1;

    FILETIME c{}, e{}, k{}, u{}, now{};
    if (!GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u)) return -1;
    GetSystemTimePreciseAsFileTime(&now);
    auto ft64 = [](const FILETIME& f) -> unsigned long long {
        return (static_cast<unsigned long long>(f.dwHighDateTime) << 32) |
               static_cast<unsigned long long>(f.dwLowDateTime);
    };
    const unsigned long long created = ft64(c);
    const unsigned long long cur = ft64(now);
    if (cur < created) return -1;
    const unsigned long long up = (cur - created) / 10000ull;  // ms of uptime

    // Park windows open at (first - lead) + period*n. If that moment already
    // passed (inside or after a window), report the next one.
    unsigned long long park = first - lead;
    if (up >= park) {
        const unsigned long long n = (up - park) / period + 1;
        park += n * period;
    }
    return static_cast<long long>(park - up);
}

uintptr_t dance_box() {
    load_dance_state();
    return g_dance_active ? g_dance_box : 0;
}

}  // namespace rbx::core::cave
