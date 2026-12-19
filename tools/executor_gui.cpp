// file: tools/executor_gui.cpp - rbxexec.exe: attach to Roblox, paste Lua, execute
// rbxexec — author: ＳＵＫＵＮＡ
// target: Windows 10/11 x64, MSVC; must sit beside rbxinject.exe + rbxexec.dll
//
// Attach -> newest RobloxPlayerBeta.exe -> gate-safe window -> rbxinject
// --find-vm -> rbxinject --dance detached -> wait for installed=1 on the pipe.
// Execute (F5 / Ctrl+Enter) -> writes %LOCALAPPDATA%\rbxexec\editor.lua and
// sends `.exec "<path>"` over \\.\pipe\rbxexec -> reply in the output pane.
// The dance controller is created with CREATE_NO_WINDOW and no job binding:
// closing the UI leaves the executor attached for the rest of the session.
//
// CLI automation:
//   rbxexec.exe --auto <script.lua> [--result <file>]
//   attaches, runs the script, writes "exec=ok|fail + reply" to <file>, quits.

#include <windows.h>
#include <commdlg.h>
#include <tlhelp32.h>
#include <shellapi.h>

#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <functional>
#include <string>
#include <thread>

namespace {

constexpr double kGateFirst = 50.95;  // gate 1 dump time, seconds of uptime
constexpr double kGatePeriod = 48.2;  // gate interval
// find-vm is ~5 s of bulk reads and controller boot is ~3 s; both must fit
// inside the upcoming scan's 10 s park lead.
constexpr double kFindVmLead = 22.0;
constexpr double kInjectLead = 15.0;

constexpr int IDC_EXEC = 1001;
constexpr int IDC_CLEAR = 1002;
constexpr int IDC_OPEN = 1003;
constexpr int IDC_SAVE = 1004;
constexpr int IDC_COPY = 1005;
constexpr int IDC_ATTACH = 1006;
constexpr int IDC_EDITOR = 1007;
constexpr int IDC_OUTPUT = 1008;
constexpr int IDC_CARET = 1009;
constexpr int IDC_STATE = 1010;

constexpr UINT WM_APP_LOG = WM_APP + 1;
constexpr UINT WM_APP_STATUS = WM_APP + 2;
constexpr UINT WM_APP_ATTACHED = WM_APP + 3;
constexpr UINT WM_APP_OUTPUT = WM_APP + 4;

constexpr COLORREF kClrWindow = RGB(24, 24, 28);
constexpr COLORREF kClrEditorBg = RGB(18, 18, 22);
constexpr COLORREF kClrEditText = RGB(230, 230, 235);
constexpr COLORREF kClrOutBg = RGB(13, 13, 17);
constexpr COLORREF kClrOutText = RGB(190, 195, 205);
constexpr COLORREF kClrBorder = RGB(52, 52, 62);
constexpr COLORREF kClrButton = RGB(36, 36, 44);
constexpr COLORREF kClrAccent = RGB(0, 210, 125);
constexpr COLORREF kClrTextDim = RGB(150, 152, 165);

HWND g_hwnd = nullptr;
HWND g_editor = nullptr;
HWND g_output = nullptr;
HWND g_caret = nullptr;
HWND g_state = nullptr;
HWND g_btns[6]{};
HFONT g_fontUi = nullptr;
HFONT g_fontMono = nullptr;
HBRUSH g_brushWindow = nullptr;
HBRUSH g_brushEditor = nullptr;
HBRUSH g_brushOut = nullptr;
std::wstring g_exeDir;
std::wstring g_dataDir;
std::wstring g_log;  // UI thread only
std::atomic<bool> g_attached{false};
std::atomic<bool> g_busy{false};

const int kBtnIds[6] = {IDC_EXEC, IDC_CLEAR, IDC_OPEN, IDC_SAVE, IDC_COPY, IDC_ATTACH};
const wchar_t* kBtnLabels[6] = {L"Execute", L"Clear", L"Open", L"Save", L"Copy", L"Attach"};

static std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    std::wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

static std::string wide_to_utf8(const std::wstring& s) {
    if (s.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0, nullptr, nullptr);
    std::string a((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), (int)s.size(), a.data(), n, nullptr, nullptr);
    return a;
}

static std::wstring crlf(const std::wstring& s) {
    std::wstring out;
    out.reserve(s.size() + 16);
    for (wchar_t c : s) {
        if (c == L'\r') continue;
        if (c == L'\n') out += L"\r\n"; else out.push_back(c);
    }
    return out;
}

static std::string read_file_bytes(const std::wstring& path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (32LL << 20)) {
        CloseHandle(h);
        return {};
    }
    std::string out((size_t)sz.QuadPart, '\0');
    DWORD got = 0;
    BOOL ok = ReadFile(h, out.data(), (DWORD)out.size(), &got, nullptr);
    CloseHandle(h);
    if (!ok) return {};
    out.resize(got);
    return out;
}

static std::wstring read_file_wide(const std::wstring& path) {
    std::string b = read_file_bytes(path);
    if (b.size() >= 3 && (unsigned char)b[0] == 0xEF && (unsigned char)b[1] == 0xBB &&
        (unsigned char)b[2] == 0xBF)
        b.erase(0, 3);
    return utf8_to_wide(b);
}

static bool write_file_bytes(const std::wstring& path, const std::string& data) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD wrote = 0;
    BOOL ok = WriteFile(h, data.data(), (DWORD)data.size(), &wrote, nullptr);
    CloseHandle(h);
    return ok && wrote == (DWORD)data.size();
}

static std::wstring one_line(const std::string& reply) {
    std::wstring w = utf8_to_wide(reply), out;
    bool sp = false;
    for (wchar_t c : w) {
        if (c == L'\r' || c == L'\n' || c == L'\t') c = L' ';
        if (c == L' ') {
            if (sp) continue;
            sp = true;
        } else {
            sp = false;
        }
        out.push_back(c);
    }
    while (!out.empty() && out.back() == L' ') out.pop_back();
    return out;
}

// ---------------------------------------------------------------------------
// Pipe client (same protocol tools/console.ps1 speaks)
// ---------------------------------------------------------------------------
static std::wstring trim_w(std::wstring s) {
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == L' ' || s[a] == L'\t' || s[a] == L'\r' || s[a] == L'\n')) ++a;
    while (b > a && (s[b - 1] == L' ' || s[b - 1] == L'\t' || s[b - 1] == L'\r' || s[b - 1] == L'\n')) --b;
    return s.substr(a, b - a);
}

static std::wstring pipe_request(const std::wstring& cmd, int timeout_ms) {
    const DWORD start = GetTickCount();
    HANDLE h = INVALID_HANDLE_VALUE;
    for (;;) {
        h = CreateFileW(L"\\\\.\\pipe\\rbxexec", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
        if (h != INVALID_HANDLE_VALUE) break;
        if ((int)(GetTickCount() - start) >= timeout_ms) return L"";
        Sleep(60);
    }
    std::string line = wide_to_utf8(cmd) + "\r\n";
    DWORD wrote = 0;
    WriteFile(h, line.data(), (DWORD)line.size(), &wrote, nullptr);

    std::string acc;
    bool done = false;
    while (!done) {
        DWORD avail = 0;
        if (!PeekNamedPipe(h, nullptr, 0, nullptr, &avail, nullptr)) break;
        if (avail > 0) {
            char buf[4096];
            DWORD got = 0;
            DWORD want = avail < sizeof(buf) ? avail : (DWORD)sizeof(buf);
            if (!ReadFile(h, buf, want, &got, nullptr) || got == 0) break;
            acc.append(buf, got);
            if (acc.find(".__END__") != std::string::npos) { done = true; break; }
        } else {
            if ((int)(GetTickCount() - start) >= timeout_ms) break;
            Sleep(15);
        }
        if ((int)(GetTickCount() - start) >= timeout_ms) break;
    }
    CloseHandle(h);
    size_t end = acc.find(".__END__");
    if (end != std::string::npos) {
        size_t ls = acc.rfind('\n', end);
        acc.erase(ls == std::string::npos ? 0 : ls);
    }
    return trim_w(utf8_to_wide(acc));
}

// ---------------------------------------------------------------------------
// Process helpers
// ---------------------------------------------------------------------------
static ULONGLONG now_ft() {
    FILETIME f{};
    GetSystemTimeAsFileTime(&f);
    return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime;
}

static bool process_start_ft(DWORD pid, ULONGLONG* ft) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    FILETIME c{}, e{}, k{}, u{};
    BOOL ok = GetProcessTimes(h, &c, &e, &k, &u);
    CloseHandle(h);
    if (!ok) return false;
    *ft = ((ULONGLONG)c.dwHighDateTime << 32) | c.dwLowDateTime;
    return true;
}

struct Target {
    DWORD pid = 0;
    ULONGLONG start_ft = 0;
};

static Target find_newest_roblox() {
    Target best;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return best;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    for (BOOL ok = Process32FirstW(snap, &pe); ok; ok = Process32NextW(snap, &pe)) {
        if (_wcsicmp(pe.szExeFile, L"RobloxPlayerBeta.exe") != 0) continue;
        ULONGLONG ft = 0;
        if (!process_start_ft(pe.th32ProcessID, &ft)) continue;
        if (!best.pid || ft > best.start_ft) {
            best.pid = pe.th32ProcessID;
            best.start_ft = ft;
        }
    }
    CloseHandle(snap);
    return best;
}

static bool pid_alive(DWORD pid) {
    HANDLE h = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return false;
    DWORD w = WaitForSingleObject(h, 0);
    CloseHandle(h);
    return w == WAIT_TIMEOUT;
}

static double uptime_of(ULONGLONG start_ft) {
    ULONGLONG now = now_ft();
    if (now <= start_ft) return 0.0;
    return (double)(now - start_ft) / 10000000.0;
}

static double next_gate(double up) {
    double k = std::floor((up - kGateFirst) / kGatePeriod) + 1.0;
    if (k < 1.0) k = 1.0;
    double T = kGateFirst + kGatePeriod * (k - 1.0);
    while (T <= up + 0.2) T += kGatePeriod;
    return T;
}

static std::wstring fmt1(double v) {
    wchar_t b[32];
    swprintf_s(b, L"%.1f", v);
    return b;
}

static std::wstring join_path(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    wchar_t last = a.back();
    if (last == L'\\' || last == L'/') return a + b;
    return a + L"\\" + b;
}

static std::wstring dir_of(const std::wstring& p) {
    size_t s = p.find_last_of(L"\\/");
    return s == std::wstring::npos ? std::wstring() : p.substr(0, s);
}

static std::wstring now_clock() {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    wchar_t b[16];
    swprintf_s(b, L"%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return b;
}

static bool has(const std::wstring& s, const wchar_t* needle) {
    return s.find(needle) != std::wstring::npos;
}

// Run a child process to completion with stdout/stderr redirected to files.
static bool run_child_capture(const std::wstring& exe, const std::wstring& args, const std::wstring& cwd,
                              const std::wstring& outPath, const std::wstring& errPath, int timeout_ms,
                              DWORD* exit_code) {
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hOut = CreateFileW(outPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE hErr = CreateFileW(errPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE || hErr == INVALID_HANDLE_VALUE) {
        if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
        if (hErr != INVALID_HANDLE_VALUE) CloseHandle(hErr);
        return false;
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hOut;
    si.hStdError = hErr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring cl = L"\"" + exe + L"\" " + args;
    BOOL ok = CreateProcessW(exe.c_str(), cl.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                             cwd.c_str(), &si, &pi);
    CloseHandle(hOut);
    CloseHandle(hErr);
    if (!ok) return false;
    DWORD wait = WaitForSingleObject(pi.hProcess, (DWORD)timeout_ms);
    if (wait == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (exit_code) *exit_code = code;
    return wait != WAIT_TIMEOUT;
}

// Start the resident --dance controller with no console window and no job
// binding: it must outlive this UI process.
static bool spawn_dance(DWORD pid, std::wstring* err) {
    std::wstring inj = join_path(g_exeDir, L"rbxinject.exe");
    if (GetFileAttributesW(inj.c_str()) == INVALID_FILE_ATTRIBUTES) {
        if (err) *err = L"rbxinject.exe not found beside rbxexec.exe";
        return false;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hOut = CreateFileW(join_path(g_dataDir, L"dance.out").c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    HANDLE hErr = CreateFileW(join_path(g_dataDir, L"dance.err").c_str(), GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, CREATE_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hOut == INVALID_HANDLE_VALUE || hErr == INVALID_HANDLE_VALUE) {
        if (hOut != INVALID_HANDLE_VALUE) CloseHandle(hOut);
        if (hErr != INVALID_HANDLE_VALUE) CloseHandle(hErr);
        if (err) *err = L"cannot open dance.out/dance.err";
        return false;
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = hOut;
    si.hStdError = hErr;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    PROCESS_INFORMATION pi{};
    std::wstring cl = L"\"" + inj + L"\" --pid " + std::to_wstring(pid) + L" --dance";
    BOOL ok = CreateProcessW(inj.c_str(), cl.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr,
                             g_exeDir.c_str(), &si, &pi);
    CloseHandle(hOut);
    CloseHandle(hErr);
    if (!ok) {
        if (err) *err = L"CreateProcess(rbxinject --dance) failed";
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

static std::wstring tail_of_file(const std::wstring& path, size_t maxLines = 4) {
    std::wstring t = read_file_wide(path);
    std::wstring out;
    size_t start = 0;
    int lines = 0;
    for (size_t i = 0; i < t.size(); ++i) {
        if (t[i] == L'\n') {
            ++lines;
            out = t.substr(start, i - start + 1) + out;
            start = i + 1;
            if (lines >= (int)maxLines) break;
        }
    }
    return trim_w(out);
}

// Shared attach flow. Returns true once the pipe reports installed=1.
static bool attach_flow(DWORD pid, ULONGLONG start_ft,
                        const std::function<void(const std::wstring&)>& log, std::wstring* err,
                        bool logSteps = true) {
    auto fail = [&](const std::wstring& s) {
        if (err) *err = s;
        if (logSteps) log(L"[x] " + s);
        return false;
    };
    auto info = [&](const std::wstring& s) {
        if (logSteps) log(s);
    };

    // Already attached from an earlier UI run? The pipe answers only while the
    // controller pump is awake (it parks ~12 s per gate).
    std::wstring st = pipe_request(L".state", 1500);
    if (has(st, L"installed=1") && has(st, L"done=1")) {
        info(L"[ok] executor already attached to a client");
        return true;
    }

    // 1. Gate-safe window: find-vm (~5 s) + boot (~3 s) must start inside the
    //    next future scan's 10 s park lead.
    for (;;) {
        if (!pid_alive(pid)) return fail(L"Roblox exited before attach");
        double u = uptime_of(start_ft);
        double T = next_gate(u);
        if (T - u >= kFindVmLead) break;
        info(L"[..] survival gate at " + fmt1(T) + L"s (uptime " + fmt1(u) +
             L"s) too close - waiting for it to pass");
        double until = T + 2.6;
        while (uptime_of(start_ft) < until) {
            if (!pid_alive(pid)) return fail(L"Roblox exited while waiting for the gate");
            Sleep(100);
        }
    }

    info(L"[..] capturing Lua state (--find-vm)...");
    std::wstring inj = join_path(g_exeDir, L"rbxinject.exe");
    if (GetFileAttributesW(inj.c_str()) == INVALID_FILE_ATTRIBUTES)
        return fail(L"rbxinject.exe not found beside rbxexec.exe");

    DWORD rc = 1;
    bool finished = run_child_capture(inj, L"--pid " + std::to_wstring(pid) + L" --find-vm", g_exeDir,
                                      join_path(g_dataDir, L"findvm.out"),
                                      join_path(g_dataDir, L"findvm.err"), 30000, &rc);
    std::wstring vm = read_file_wide(join_path(g_dataDir, L"vm.txt"));
    std::wstring pidTag = L"pid=" + std::to_wstring(pid);
    if (!finished || rc != 0 || !has(vm, pidTag.c_str())) {
        std::wstring detail = tail_of_file(join_path(g_dataDir, L"findvm.out"));
        std::wstring derr = tail_of_file(join_path(g_dataDir, L"findvm.err"));
        return fail(L"find-vm failed (rc=" + std::to_wstring(rc) + (finished ? L"" : L", timeout") +
                    L"): " + detail + (derr.empty() ? L"" : L" | " + derr));
    }
    info(L"[ok] Lua state captured (uptime " + fmt1(uptime_of(start_ft)) + L"s)");

    // 2. find-vm may have eaten the window: let this gate pass uninjected first.
    double u = uptime_of(start_ft);
    double T = next_gate(u);
    if (T - u < kInjectLead) {
        info(L"[..] window shortened (gate " + fmt1(T) + L"s, rem " + fmt1(T - u) +
             L"s) - waiting for it to pass");
        double until = T + 2.6;
        while (uptime_of(start_ft) < until) {
            if (!pid_alive(pid)) return fail(L"Roblox exited while waiting for the gate");
            Sleep(100);
        }
    }

    // 3. Resident controller.
    info(L"[..] starting resident controller (--dance)...");
    std::wstring serr;
    if (!spawn_dance(pid, &serr)) return fail(serr);

    // 4. Wait for the mapped image to come up on the pipe.
    DWORD t0 = GetTickCount();
    std::wstring last;
    for (;;) {
        if (!pid_alive(pid)) return fail(L"Roblox exited during boot");
        last = pipe_request(L".state", 2500);
        // done=1: the candidate selection has finished and the bound state is
        // final. installed=1 alone can be a candidate still being probed. The
        // 75 s ceiling covers up to two injector gate parks during selection.
        if (has(last, L"installed=1") && has(last, L"done=1")) break;
        if ((int)(GetTickCount() - t0) > 75000) {
            std::wstring terr = tail_of_file(join_path(g_dataDir, L"dance.err"));
            return fail(L"boot timeout; last state: " +
                        (last.empty() ? std::wstring(L"(no reply)") : last) +
                        (terr.empty() ? std::wstring() : L" | " + terr));
        }
        Sleep(250);
    }
    info(L"[ok] controller resident, pipe installed (uptime " + fmt1(uptime_of(start_ft)) + L"s)");
    return true;
}

// ---------------------------------------------------------------------------
// GUI-side messaging + workers
// ---------------------------------------------------------------------------
std::atomic<bool> g_monitor{false};
std::atomic<DWORD> g_target_pid{0};
std::wstring g_last_code;  // UI thread only
WNDPROC g_editor_orig = nullptr;

static void post_output(const std::wstring& s) {
    if (!g_hwnd || !IsWindow(g_hwnd)) return;
    auto* p = new std::wstring(s);
    if (!PostMessageW(g_hwnd, WM_APP_OUTPUT, 0, (LPARAM)p)) delete p;
}

static void post_log(const std::wstring& s) {
    post_output(now_clock() + L"  " + s);
}

static void post_status(const std::wstring& s) {
    if (!g_hwnd || !IsWindow(g_hwnd)) return;
    auto* p = new std::wstring(s);
    if (!PostMessageW(g_hwnd, WM_APP_STATUS, 0, (LPARAM)p)) delete p;
}

static void post_attached(bool on) {
    if (g_hwnd && IsWindow(g_hwnd)) PostMessageW(g_hwnd, WM_APP_ATTACHED, on ? 1 : 0, 0);
}

static std::wstring attached_status() {
    return L"Attached  |  pid " + std::to_wstring(g_target_pid.load()) + L"  |  identity 8";
}

static void start_monitor() {
    if (g_monitor.exchange(true)) return;
    std::thread([] {
        while (g_attached.load()) {
            Sleep(4000);
            if (!g_attached.load()) break;
            if (g_busy.load()) continue;
            DWORD pid = g_target_pid.load();
            if (pid && !pid_alive(pid)) {
                g_attached = false;
                post_log(L"[x] Roblox client closed");
                post_attached(false);
                post_status(L"Not attached");
                break;
            }
        }
        g_monitor = false;
    }).detach();
}

// Returns true when attached (attaches first if needed). Called on a worker.
static bool do_attach(std::wstring* err) {
    Target t = find_newest_roblox();
    if (!t.pid) {
        if (err) *err = L"RobloxPlayerBeta.exe not found - open Roblox first";
        return false;
    }
    post_log(L"[..] target pid " + std::to_wstring(t.pid) + L"  uptime " +
             fmt1(uptime_of(t.start_ft)) + L"s");
    bool ok = attach_flow(t.pid, t.start_ft, post_log, err, true);
    if (ok) {
        g_target_pid = t.pid;
        g_attached = true;
        post_attached(true);
        post_status(attached_status());
        start_monitor();
    } else {
        post_attached(false);
    }
    return ok;
}

static void attach_worker() {
    std::wstring err;
    post_status(L"Attaching...");
    if (!do_attach(&err)) {
        post_log(L"[x] " + err);
        post_status(L"Attach failed  |  " + err);
    }
    g_busy = false;
}

static void execute_worker(std::wstring code) {
    if (!g_attached.load()) {
        post_log(L"[..] not attached - attaching first");
        post_status(L"Attaching...");
        std::wstring err;
        if (!do_attach(&err)) {
            post_log(L"[x] attach failed: " + err);
            post_status(L"Attach failed");
            g_busy = false;
            return;
        }
    }
    post_status(L"Executing...");
    std::wstring path = join_path(g_dataDir, L"editor.lua");
    std::string utf8 = wide_to_utf8(code);
    if (utf8.empty() || utf8.back() != '\n') utf8 += "\n";
    if (!write_file_bytes(path, utf8)) {
        post_log(L"[x] cannot write " + path);
        post_status(L"Error  |  cannot write editor.lua");
        g_busy = false;
        return;
    }
    post_log(L"[exec] " + path);
    std::wstring reply = pipe_request(L".exec \"" + path + L"\"", 25000);
    if (reply.empty()) {
        post_log(L"[x] no reply from executor (timeout - client busy or closed?)");
        post_status(L"Exec timeout");
    } else {
        post_output(reply);
        if (has(reply, L"[status] ok"))
            post_status(L"Executed  |  " + (g_attached.load() ? attached_status() : std::wstring(L"detached")));
        else if (has(reply, L"[status] timeout"))
            post_status(L"Exec timeout (script yielded)");
        else
            post_status(L"Script error");
    }
    g_busy = false;
}

// Editor subclass: F5 / Ctrl+Enter = Execute, Ctrl+A = select all.
static LRESULT CALLBACK editor_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    static bool swallow = false;
    if (msg == WM_KEYDOWN) {
        bool ctrl = (GetKeyState(VK_CONTROL) & 0x8000) != 0;
        if (w == VK_F5 || (w == VK_RETURN && ctrl)) {
            SendMessageW(GetParent(h), WM_COMMAND, IDC_EXEC, 0);
            return 0;
        }
        if (w == 'A' && ctrl) {
            SendMessageW(h, EM_SETSEL, 0, -1);
            swallow = true;
            return 0;
        }
    }
    if (msg == WM_CHAR && swallow) {
        swallow = false;
        return 0;
    }
    return CallWindowProcW(g_editor_orig, h, msg, w, l);
}

// ---------------------------------------------------------------------------
// CLI mode: rbxexec.exe --auto <script.lua> [--result <file>]
// ---------------------------------------------------------------------------
static void out_line(const std::wstring& s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h == nullptr || h == INVALID_HANDLE_VALUE) return;
    std::string b = wide_to_utf8(s) + "\r\n";
    DWORD w = 0;
    WriteFile(h, b.data(), (DWORD)b.size(), &w, nullptr);
}

static int run_auto(const std::wstring& script, const std::wstring& resultPath) {
    auto log = [](const std::wstring& s) { out_line(s); };
    Target t;
    DWORD t0 = GetTickCount();
    for (;;) {
        t = find_newest_roblox();
        if (t.pid) break;
        if ((int)(GetTickCount() - t0) > 45000) break;
        Sleep(250);
    }
    std::wstring err;
    std::wstring reply;
    bool ok = false;
    if (!t.pid) {
        err = L"RobloxPlayerBeta.exe not found";
        log(L"[x] " + err);
    } else if (attach_flow(t.pid, t.start_ft, log, &err, true)) {
        ok = true;
        reply = pipe_request(L".exec \"" + script + L"\"", 25000);
    } else if (!err.empty()) {
        log(L"[x] " + err);
    }
    bool execOk = ok && has(reply, L"[status] ok");
    std::string res;
    if (!ok) {
        res = "exec=fail\nattach_error: " + wide_to_utf8(err) + "\n";
    } else {
        res = std::string("exec=") + (execOk ? "ok" : "fail") + "\n" + wide_to_utf8(reply) + "\n";
    }
    if (!resultPath.empty()) write_file_bytes(resultPath, res);
    out_line(utf8_to_wide(res));
    return execOk ? 0 : 1;
}

// ---------------------------------------------------------------------------
// UI helpers
// ---------------------------------------------------------------------------
static std::wstring editor_text() {
    int n = GetWindowTextLengthW(g_editor);
    if (n <= 0) return L"";
    std::wstring s((size_t)n + 1, L'\0');
    GetWindowTextW(g_editor, s.data(), n + 1);
    s.resize((size_t)n);
    return s;
}

static void set_editor_text(const std::wstring& s) {
    SetWindowTextW(g_editor, crlf(s).c_str());
}

static void append_output(const std::wstring& text) {
    if (!g_output) return;
    std::wstring add = crlf(text);
    if (add.empty()) return;
    if (add.size() < 2 || add.compare(add.size() - 2, 2, L"\r\n") != 0) add += L"\r\n";
    int len = GetWindowTextLengthW(g_output);
    if (len > 180000) {
        SetWindowTextW(g_output, L"");
        len = 0;
    }
    std::wstring payload = len > 0 ? (L"\r\n" + add) : add;
    SendMessageW(g_output, EM_SETSEL, len, len);
    SendMessageW(g_output, EM_REPLACESEL, FALSE, (LPARAM)payload.c_str());
    SendMessageW(g_output, EM_SCROLLCARET, 0, 0);
}

static void copy_editor_to_clipboard() {
    std::wstring t = editor_text();
    if (!OpenClipboard(g_hwnd)) return;
    EmptyClipboard();
    SIZE_T bytes = (t.size() + 1) * sizeof(wchar_t);
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (h) {
        void* p = GlobalLock(h);
        if (p) {
            memcpy(p, t.c_str(), bytes);
            GlobalUnlock(h);
            if (!SetClipboardData(CF_UNICODETEXT, h)) GlobalFree(h);
        } else {
            GlobalFree(h);
        }
    }
    CloseClipboard();
}

static void open_file_dialog() {
    wchar_t buf[MAX_PATH * 4] = L"";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"Luau scripts (*.lua;*.txt)\0*.lua;*.txt\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = _countof(buf);
    ofn.lpstrDefExt = L"lua";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetOpenFileNameW(&ofn)) {
        std::wstring t = read_file_wide(buf);
        set_editor_text(t);
        post_log(std::wstring(L"[open] ") + buf);
    }
}

static void save_file_dialog() {
    wchar_t buf[MAX_PATH * 4] = L"script.lua";
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hwnd;
    ofn.lpstrFilter = L"Luau scripts (*.lua)\0*.lua\0All files (*.*)\0*.*\0";
    ofn.lpstrFile = buf;
    ofn.nMaxFile = _countof(buf);
    ofn.lpstrDefExt = L"lua";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_EXPLORER;
    if (GetSaveFileNameW(&ofn)) {
        bool ok = write_file_bytes(buf, wide_to_utf8(editor_text()));
        post_log(ok ? (std::wstring(L"[saved] ") + buf) : (std::wstring(L"[x] save failed: ") + buf));
    }
}

static void draw_button(const DRAWITEMSTRUCT* d) {
    bool isExec = d->CtlID == IDC_EXEC;
    bool isAttach = d->CtlID == IDC_ATTACH;
    bool pressed = (d->itemState & ODS_SELECTED) != 0;
    bool hot = isExec || (isAttach && !g_attached.load());
    COLORREF bg;
    if (isExec)
        bg = pressed ? RGB(0, 130, 80) : RGB(0, 165, 100);
    else if (hot)
        bg = pressed ? RGB(0, 130, 80) : RGB(0, 145, 90);
    else
        bg = pressed ? RGB(20, 20, 26) : kClrButton;
    COLORREF fg = hot ? RGB(255, 255, 255) : kClrEditText;

    HBRUSH br = CreateSolidBrush(bg);
    FillRect(d->hDC, &d->rcItem, br);
    DeleteObject(br);
    HPEN pen = CreatePen(PS_SOLID, 1, hot ? bg : kClrBorder);
    HGDIOBJ oldPen = SelectObject(d->hDC, pen);
    HGDIOBJ oldBrush = SelectObject(d->hDC, GetStockObject(NULL_BRUSH));
    Rectangle(d->hDC, d->rcItem.left, d->rcItem.top, d->rcItem.right, d->rcItem.bottom);
    SelectObject(d->hDC, oldBrush);
    SelectObject(d->hDC, oldPen);
    DeleteObject(pen);

    wchar_t label[64]{};
    GetWindowTextW(d->hwndItem, label, 64);
    HGDIOBJ oldFont = SelectObject(d->hDC, g_fontUi);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, fg);
    RECT r = d->rcItem;
    DrawTextW(d->hDC, label, -1, &r, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    SelectObject(d->hDC, oldFont);
}

static void layout_children(int cw, int ch) {
    const int M = 10;
    const int bh = 30;
    const int y = 10;
    const int widths[6] = {96, 70, 70, 70, 70, 96};
    int x = M;
    for (int i = 0; i < 5; ++i) {
        if (g_btns[i]) MoveWindow(g_btns[i], x, y, widths[i], bh, TRUE);
        x += widths[i] + 6;
    }
    if (g_btns[5]) MoveWindow(g_btns[5], cw - M - widths[5], y, widths[5], bh, TRUE);
    const int statusH = 22;
    const int outH = 170;
    const int top = y + bh + 8;
    const int statusY = ch - statusH - 4;
    int outY = statusY - outH - 6;
    int editH = outY - 8 - top;
    if (editH < 60) {
        editH = 60;
        outY = top + editH + 8;
    }
    if (g_editor) MoveWindow(g_editor, M, top, cw - 2 * M, editH, TRUE);
    if (g_output) MoveWindow(g_output, M, outY, cw - 2 * M, outH, TRUE);
    if (g_state) MoveWindow(g_state, M + 2, statusY, cw - 2 * M - 4, statusH, TRUE);
}

// ---------------------------------------------------------------------------
// Window proc
// ---------------------------------------------------------------------------
static LRESULT CALLBACK wnd_proc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    switch (msg) {
    case WM_CREATE: {
        g_hwnd = h;
        g_brushEditor = CreateSolidBrush(kClrEditorBg);
        g_brushOut = CreateSolidBrush(kClrOutBg);
        g_fontUi = CreateFontW(-16, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                               DEFAULT_PITCH | FF_DONTCARE, L"Segoe UI");
        g_fontMono = CreateFontW(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                                 OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                 FIXED_PITCH | FF_MODERN, L"Consolas");

        for (int i = 0; i < 6; ++i) {
            g_btns[i] = CreateWindowExW(0, L"BUTTON", kBtnLabels[i],
                                        WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                        0, 0, 10, 10, h, (HMENU)(INT_PTR)kBtnIds[i], nullptr, nullptr);
            SendMessageW(g_btns[i], WM_SETFONT, (WPARAM)g_fontUi, TRUE);
        }

        g_editor = CreateWindowExW(0, L"EDIT", L"",
                                   WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | WS_BORDER |
                                       ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL | ES_WANTRETURN |
                                       ES_NOHIDESEL,
                                   0, 0, 10, 10, h, (HMENU)(INT_PTR)IDC_EDITOR, nullptr, nullptr);
        SendMessageW(g_editor, WM_SETFONT, (WPARAM)g_fontMono, TRUE);
        SendMessageW(g_editor, EM_SETLIMITTEXT, 0, 0);
        g_editor_orig = (WNDPROC)SetWindowLongPtrW(g_editor, GWLP_WNDPROC, (LONG_PTR)editor_proc);

        // No ES_AUTOHSCROLL here: a multiline edit without it word-wraps, so
        // log lines and script output never scroll out of view sideways.
        g_output = CreateWindowExW(0, L"EDIT", L"",
                                   WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_BORDER |
                                       ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY,
                                   0, 0, 10, 10, h, (HMENU)(INT_PTR)IDC_OUTPUT, nullptr, nullptr);
        SendMessageW(g_output, WM_SETFONT, (WPARAM)g_fontMono, TRUE);
        SendMessageW(g_output, EM_SETLIMITTEXT, 0, 0);

        g_state = CreateWindowExW(0, L"STATIC", L"Not attached  |  open Roblox, then press Attach",
                                  WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE,
                                  0, 0, 10, 10, h, (HMENU)(INT_PTR)IDC_STATE, nullptr, nullptr);
        SendMessageW(g_state, WM_SETFONT, (WPARAM)g_fontUi, TRUE);

        set_editor_text(
            L"-- rbxexec Luau executor\n"
            L"-- Paste any script here.  F5 / Ctrl+Enter = Execute (auto-attaches).\n"
            L"-- Attach once, then every script runs in the live game.\n"
            L"\n"
            L"print(\"hello from rbxexec - identity\", getidentity())\n");

        RECT rc{};
        GetClientRect(h, &rc);
        layout_children(rc.right - rc.left, rc.bottom - rc.top);
        return 0;
    }
    case WM_SIZE:
        layout_children(LOWORD(l), HIWORD(l));
        return 0;
    case WM_SETFOCUS:
        if (g_editor) SetFocus(g_editor);
        return 0;
    case WM_GETMINMAXINFO: {
        MINMAXINFO* mm = (MINMAXINFO*)l;
        mm->ptMinTrackSize.x = 700;
        mm->ptMinTrackSize.y = 480;
        return 0;
    }
    case WM_ERASEBKGND: {
        RECT rc{};
        GetClientRect(h, &rc);
        FillRect((HDC)w, &rc, g_brushWindow);
        return 1;
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)w;
        if ((HWND)l == g_editor) {
            SetTextColor(dc, kClrEditText);
            SetBkColor(dc, kClrEditorBg);
            return (LRESULT)g_brushEditor;
        }
        SetTextColor(dc, kClrOutText);
        SetBkColor(dc, kClrOutBg);
        return (LRESULT)g_brushOut;
    }
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)w;
        if ((HWND)l == g_output) {
            SetTextColor(dc, kClrOutText);
            SetBkColor(dc, kClrOutBg);
            return (LRESULT)g_brushOut;
        }
        SetTextColor(dc, kClrTextDim);
        SetBkColor(dc, kClrWindow);
        return (LRESULT)g_brushWindow;
    }
    case WM_DRAWITEM: {
        const DRAWITEMSTRUCT* d = (const DRAWITEMSTRUCT*)l;
        if (d && d->CtlType == ODT_BUTTON) draw_button(d);
        return TRUE;
    }
    case WM_COMMAND: {
        int id = LOWORD(w);
        if (id == IDC_EXEC) {
            if (g_busy.exchange(true)) {
                post_log(L"[..] busy - wait for the current operation");
                break;
            }
            std::wstring code = editor_text();
            std::thread([code] { execute_worker(code); }).detach();
            break;
        }
        if (id == IDC_ATTACH) {
            if (g_attached.load()) {
                post_log(L"[ok] already attached");
                post_status(attached_status());
                break;
            }
            if (g_busy.exchange(true)) {
                post_log(L"[..] busy - wait for the current operation");
                break;
            }
            std::thread(attach_worker).detach();
            break;
        }
        if (id == IDC_CLEAR) {
            SetWindowTextW(g_output, L"");
            break;
        }
        if (id == IDC_OPEN) {
            open_file_dialog();
            break;
        }
        if (id == IDC_SAVE) {
            save_file_dialog();
            break;
        }
        if (id == IDC_COPY) {
            copy_editor_to_clipboard();
            post_log(L"[ok] editor copied to clipboard");
            break;
        }
        break;
    }
    case WM_APP_OUTPUT: {
        std::wstring* p = (std::wstring*)l;
        if (p) {
            append_output(*p);
            delete p;
        }
        return 0;
    }
    case WM_APP_STATUS: {
        std::wstring* p = (std::wstring*)l;
        if (p) {
            if (g_state) {
                SetWindowTextW(g_state, p->c_str());
                InvalidateRect(g_state, nullptr, TRUE);
            }
            delete p;
        }
        return 0;
    }
    case WM_APP_ATTACHED: {
        if (g_btns[5]) {
            SetWindowTextW(g_btns[5], w ? L"Attached" : L"Attach");
            InvalidateRect(g_btns[5], nullptr, TRUE);
        }
        if (w && g_state) SetWindowTextW(g_state, attached_status().c_str());
        return 0;
    }
    case WM_CLOSE:
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        if (g_fontUi) DeleteObject(g_fontUi);
        if (g_fontMono) DeleteObject(g_fontMono);
        if (g_brushEditor) DeleteObject(g_brushEditor);
        if (g_brushOut) DeleteObject(g_brushOut);
        g_hwnd = nullptr;
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, msg, w, l);
}

}  // namespace

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------
int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, PWSTR, int nShow) {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);

    wchar_t mod[MAX_PATH]{};
    GetModuleFileNameW(nullptr, mod, MAX_PATH);
    g_exeDir = dir_of(mod);

    wchar_t* lad = nullptr;
    size_t ladLen = 0;
    _wdupenv_s(&lad, &ladLen, L"LOCALAPPDATA");
    std::wstring local = lad ? lad : L"";
    if (lad) free(lad);
    g_dataDir = join_path(local, L"rbxexec");
    CreateDirectoryW(g_dataDir.c_str(), nullptr);

    std::wstring autoScript, resultPath;
    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--auto" && i + 1 < argc) {
            autoScript = argv[++i];
        } else if (a == L"--result" && i + 1 < argc) {
            resultPath = argv[++i];
        }
    }
    if (!autoScript.empty()) {
        int rc = run_auto(autoScript, resultPath);
        LocalFree(argv);
        return rc;
    }

    g_brushWindow = CreateSolidBrush(kClrWindow);

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = hInst;
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));  // IDC_ARROW
    wc.hbrBackground = g_brushWindow;
    wc.lpszClassName = L"RbxExecGui";
    wc.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512));  // IDI_APPLICATION
    wc.hIconSm = wc.hIcon;
    if (!RegisterClassExW(&wc)) {
        LocalFree(argv);
        return 1;
    }

    HWND hwnd = CreateWindowExW(0, L"RbxExecGui", L"rbxexec  -  Luau Executor",
                                WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1020, 760,
                                nullptr, nullptr, hInst, nullptr);
    if (!hwnd) {
        LocalFree(argv);
        return 1;
    }

    // Dark title bar on Win10 20H1+/Win11; harmless if the attribute is absent.
    BOOL dark = TRUE;
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm) {
        auto set_attr = (HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD))GetProcAddress(dwm, "DwmSetWindowAttribute");
        if (set_attr) set_attr(hwnd, 20, &dark, sizeof(dark));
    }

    ShowWindow(hwnd, nShow ? nShow : SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    if (g_editor) SetFocus(g_editor);

    MSG m{};
    while (GetMessageW(&m, nullptr, 0, 0) > 0) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    LocalFree(argv);
    return (int)m.wParam;
}
