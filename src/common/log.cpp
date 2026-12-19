// file: src/common/log.cpp - raw Win32 append log; no CRT stdio, no user-mode lock
//
// Why not _wfsopen + fprintf:
//   The client terminates foreign threads. A thread killed while it holds the
//   CRT's per-FILE critical section leaves that section owned forever, and the
//   next fprintf on the same FILE blocks inside the CRT with no timeout - with
//   the client still alive, the pump silent and every vehicle wedged behind it
//   (measured 14:36:28: engine callbacks stopped at tick 2100, process alive,
//   pipe unserviceable). FILE_APPEND_DATA + one WriteFile per line has no
//   user-mode lock to inherit: if the thread dies inside the call, the next
//   writer simply appends its own line.
#include "common/log.hpp"

#include <cstdio>

namespace rbx::log {
namespace {

HANDLE g_file = INVALID_HANDLE_VALUE;
std::wstring g_path;

void raw_write(const char* data, DWORD len) {
    HANDLE h = g_file;
    if (h == INVALID_HANDLE_VALUE || len == 0) return;
    DWORD written = 0;
    WriteFile(h, data, len, &written, nullptr);
}

}  // namespace

bool init(const std::wstring& file) {
    g_path = file;
    // FILE_APPEND_DATA: every WriteFile lands at the current end of file, even
    // with several processes appending to the same log, and the handle cannot
    // be used to truncate or seek over another session's lines.
    g_file = CreateFileW(file.c_str(), FILE_APPEND_DATA,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (g_file == INVALID_HANDLE_VALUE) return false;

    SYSTEMTIME st;
    GetLocalTime(&st);
    char hdr[160];
    int n = snprintf(hdr, sizeof(hdr),
                     "\n===== rbxexec session %04d-%02d-%02d %02d:%02d:%02d =====\n",
                     st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (n > 0) raw_write(hdr, (DWORD)n);
    return true;
}

void shutdown() {
    if (g_file != INVALID_HANDLE_VALUE) {
        CloseHandle(g_file);
        g_file = INVALID_HANDLE_VALUE;
    }
}

void vwrite(const char* fmt, va_list ap) {
    char body[4096];
    int n = vsnprintf(body, sizeof(body), fmt, ap);
    if (n < 0) return;
    if (n >= (int)sizeof(body)) n = (int)sizeof(body) - 1;

    SYSTEMTIME st;
    GetLocalTime(&st);

    char line[4200];
    int len = snprintf(line, sizeof(line), "[%02d:%02d:%02d.%03d] %.*s\n",
                       st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, n, body);
    if (len <= 0) return;
    if (len > (int)sizeof(line)) len = (int)sizeof(line);
    raw_write(line, (DWORD)len);

    // Console mirror only for a host build that allocated one; the client runs
    // console=0 and never reaches the CRT here.
    if (GetConsoleWindow() != nullptr) {
        printf("[%02d:%02d:%02d] %.*s\n", st.wHour, st.wMinute, st.wSecond, n, body);
        fflush(stdout);
    }
}

const std::wstring& file_path() { return g_path; }

void write(const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vwrite(fmt, ap);
    va_end(ap);
}

}  // namespace rbx::log
