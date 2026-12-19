// file: src/core/console.cpp — AllocConsole REPL and \\.\pipe\<pipe_name> server
//
// Pipe protocol (line text in, text out):
//   client -> ".exec C:\path\script.lua\r\n"
//   server -> "[status] ok\r\n[output]\r\n...\r\n.__END__\r\n"
#include "core/console.hpp"

#include "common/log.hpp"
#include "common/scan.hpp"
#include "core/executor.hpp"
#include "core/boot.hpp"
#include "core/identity.hpp"
#include "core/scheduler.hpp"

#include <windows.h>

#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace rbx::core::console {
namespace {

std::atomic<bool> g_stop{false};
std::atomic<bool> g_pumping{false};  // constant-init: safe in a mapped image
cfg::Config g_cfg;
std::thread g_reader;
std::thread g_pipe_thread;

std::string trim(std::string s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t' || s[b - 1] == '\r' || s[b - 1] == '\n'))
        --b;
    return s.substr(a, b - a);
}

std::string format(const Result& r, bool include_output) {
    std::string s = std::string("[status] ") +
                    (r.timed_out ? "timeout" : (r.ok ? "ok" : "error")) + "\n";
    if (include_output && !r.output.empty()) {
        s += "[output]\n";
        s += r.output;
        if (s.back() != '\n') s += '\n';
    }
    if (!r.returns.empty() && r.returns != r.output) {
        s += "[returns] ";
        s += r.returns;
        s += "\n";
    }
    if (!r.error.empty()) {
        s += "[error]\n";
        s += r.error;
        if (s.back() != '\n') s += '\n';
    }
    return s;
}

// The wrapper shadows print/warn into the chunk's return string (see
// wrap_source), so the lines never reach c_print's log::write. Mirror them here
// on the console path: a pipe client that disconnects still leaves the script
// output in rbxexec.log as [lua] lines, which is the live-proof acceptance
// trail in docs/METHODS.md section 6.
void log_output(const Result& r) {
    size_t pos = 0;
    while (pos < r.output.size()) {
        size_t nl = r.output.find('\n', pos);
        if (nl == std::string::npos) nl = r.output.size();
        if (nl > pos)
            log::write("[lua] %.*s", (int)(nl - pos), r.output.data() + pos);
        pos = nl + 1;
    }
}

std::string help_text() {
    return
        "[ok] commands\n"
        "  .help                 this text\n"
        "  .state                executor state\n"
        "  .rebind               re-read vm.txt and bind the state that answers as the game\n"
        "  .exec <path>          run a .lua file\n"
        "  .lua <code>           run a source line\n"
        "  .identity <n>         set identity level for new scripts\n"
        "  .dumpstate            dump first 0x200 bytes of lua_State\n"
        "  .dumpcode             dump the decrypted host image to image.bin\n"
        "  .dumpimage            alias for .dumpcode\n"
        "  .readtest <rva>       compare direct load vs RPM at an image rva\n"
        "  .scanpat <hex|??>     RPM-only masked pattern scan of executable sections\n"
        "  .vmap                 protection map of the host image\n"
        "  .quit                 stop console/pipe\n"
        "Any other line is executed as Lua.\n";
}

std::string unquote(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && s.front() == '"' && s.back() == '"') s = s.substr(1, s.size() - 2);
    return s;
}

const char* sched_mode();

}  // namespace

namespace {

// Hyperion leaves most of .text encrypted and decodes a page when it is
// touched. NtReadVirtualMemory never faults, so it returns ciphertext-or-error;
// a plain load does fault, and the image's own handler decrypts the page before
// the instruction is retried. This reads the way running code would.
__declspec(noinline) bool direct_read(void* dst, const void* src, size_t n) {
    __try {
        volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
        const volatile uint8_t* s = reinterpret_cast<const volatile uint8_t*>(src);
        for (size_t i = 0; i < n; ++i) d[i] = s[i];
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

}  // namespace

std::string dispatch(const std::string& raw, bool include_output) {
    std::string line = trim(raw);
    if (line.empty()) return "";

    if (line[0] != '.') {
        auto& ex = Executor::get();
        Result r = ex.run_blocking(line, "=console", 15000);
        log_output(r);
        return format(r, include_output);
    }

    std::string cmd = line;
    std::string arg;
    auto sp = line.find(' ');
    if (sp != std::string::npos) {
        cmd = line.substr(0, sp);
        arg = trim(line.substr(sp + 1));
    }

    auto& ex = Executor::get();

    if (cmd == ".help") return help_text();

    if (cmd == ".state") {
        char buf[384];
        int pct = core::boot::progress();
        snprintf(buf, sizeof(buf),
                 "[status] ok\n[state] installed=%d ready=%d mode=%s identity=%d main=%p\n"
                 "[boot] stage=%s done=%d sweep=%d%%\n",
                 ex.installed() ? 1 : 0, ex.ready() ? 1 : 0,
                 sched_mode(), ex.identity_level(), (void*)ex.main_state(),
                 core::boot::stage_name(), core::boot::done() ? 1 : 0, pct);
        return buf;
    }

    if (cmd == ".rebind") {
        return core::boot::rebind_from_vm();
    }

    if (cmd == ".exec") {
        std::string path = unquote(arg);
        if (path.empty()) {
            Result r;
            r.error = "usage: .exec <path>";
            return format(r, include_output);
        }
        Result r = ex.run_file(path, 30000);
        log_output(r);
        return format(r, include_output);
    }

    if (cmd == ".lua") {
        if (arg.empty()) {
            Result r;
            r.error = "usage: .lua <code>";
            return format(r, include_output);
        }
        Result r = ex.run_blocking(arg, "=console", 15000);
        log_output(r);
        return format(r, include_output);
    }

    if (cmd == ".identity") {
        int level = std::atoi(arg.c_str());
        ex.set_identity(level);
        char buf[128];
        snprintf(buf, sizeof(buf), "[status] ok\n[identity] %d\n", level);
        return buf;
    }

    if (cmd == ".dumpstate") {
        ex.dump_state();
        return "[status] ok\n[dump] state.bin written to rbxexec data dir\n";
    }

    if (cmd == ".vmap") {
        // Protection map of the host image: tells whether .text is committed,
        // execute-only, guarded, or simply absent. Needed before any dump can
        // be trusted.
        auto module = rbx::scan::find(L"RobloxPlayerBeta.exe");
        if (!module) module = rbx::scan::host();
        if (!module || !module->base) return "[status] error\n[error] no module\n";

        auto* base = reinterpret_cast<uint8_t*>(module->base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(
            base + reinterpret_cast<IMAGE_DOS_HEADER*>(base)->e_lfanew);
        size_t size = nt->OptionalHeader.SizeOfImage;

        std::string out = "[status] ok\n";
        char line[256];
        size_t at = 0;
        int regions = 0;
        while (at < size && regions < 64) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQuery(base + at, &mbi, sizeof(mbi))) break;
            auto off = (size_t)(reinterpret_cast<uint8_t*>(mbi.BaseAddress) - base);
            snprintf(line, sizeof(line),
                     "[vmap] rva=0x%zX size=0x%zX state=%s prot=0x%X type=0x%X\n", off,
                     (size_t)mbi.RegionSize,
                     mbi.State == MEM_COMMIT ? "commit"
                                             : (mbi.State == MEM_RESERVE ? "reserve" : "free"),
                     mbi.Protect, mbi.Type);
            out += line;
            ++regions;
            size_t step = (size_t)mbi.RegionSize;
            if (!step) break;
            at = off + step;
        }
        return out;
    }

    if (cmd == ".readtest") {
        // Does a plain load decrypt the page? Compare a direct read against
        // ReadProcessMemory on the same bytes.
        auto module = rbx::scan::find(L"RobloxPlayerBeta.exe");
        if (!module) module = rbx::scan::host();
        if (!module || !module->base) return "[status] error\n[error] no module\n";
        unsigned long long rva = strtoull(arg.c_str(), nullptr, 0);
        auto* at = reinterpret_cast<uint8_t*>(module->base) + rva;

        uint8_t direct[32]{};
        bool dok = direct_read(direct, at, sizeof(direct));

        uint8_t via_rpm[32]{};
        SIZE_T got = 0;
        BOOL rok = ReadProcessMemory(GetCurrentProcess(), at, via_rpm, sizeof(via_rpm), &got);

        char buf[512];
        std::string out;
        snprintf(buf, sizeof(buf), "[status] ok\n[direct] ok=%d ", dok ? 1 : 0);
        out += buf;
        for (int i = 0; dok && i < 32; ++i) {
            snprintf(buf, sizeof(buf), "%02X", direct[i]);
            out += buf;
        }
        snprintf(buf, sizeof(buf), "\n[rpm] ok=%d got=%zu ", rok ? 1 : 0, (size_t)got);
        out += buf;
        for (int i = 0; rok && i < 32; ++i) {
            snprintf(buf, sizeof(buf), "%02X", via_rpm[i]);
            out += buf;
        }
        out += "\n";
        return out;
    }

    if (cmd == ".scanpat") {
        // Scan the host image for a masked byte pattern using ReadProcessMemory
        // only. Hyperion decrypts a page when something runs it, so this answers
        // "is the function I need plaintext *right now*" without ever raising the
        // fault that a plain load would (that fault is fatal in-process).
        //   .scanpat 48 8B 41 ?? 48 2B 41 ?? 48 C1 F8 04 C3
        std::vector<uint8_t> pb, pm;
        {
            const char* s = arg.c_str();
            while (*s) {
                while (*s == ' ' || *s == '\t') ++s;
                if (!*s) break;
                auto hex = [](char c) -> int {
                    if (c >= '0' && c <= '9') return c - '0';
                    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
                    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
                    return -1;
                };
                if (s[0] == '?' && s[1] == '?') {
                    pb.push_back(0);
                    pm.push_back(0);
                    s += 2;
                } else {
                    int hi = hex(s[0]), lo = hex(s[1]);
                    if (hi < 0 || lo < 0) return "[status] error\n[error] bad pattern\n";
                    pb.push_back((uint8_t)(hi * 16 + lo));
                    pm.push_back(0xFF);
                    s += 2;
                }
            }
        }
        if (pb.size() < 4) return "[status] error\n[error] usage: .scanpat <hex .. | ??>\n";

        auto module = rbx::scan::find(L"RobloxPlayerBeta.exe");
        if (!module) module = rbx::scan::host();
        if (!module || !module->base) return "[status] error\n[error] no module\n";

        auto* base = reinterpret_cast<uint8_t*>(module->base);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        auto* sec = IMAGE_FIRST_SECTION(nt);

        const size_t chunk = 1u << 20;
        const size_t keep = pb.size() - 1;
        std::vector<uint8_t> buf(chunk + keep);
        std::string out = "[status] ok\n";
        char line[256];
        size_t total_hits = 0;

        for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
            uint32_t vsize = sec[i].Misc.VirtualSize;
            if (!vsize) vsize = sec[i].SizeOfRawData;
            if (!(sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) &&
                !(sec[i].Characteristics & IMAGE_SCN_CNT_CODE))
                continue;

            uint32_t start = sec[i].VirtualAddress;
            size_t readable = 0;
            unsigned hits = 0;

            for (size_t off = 0; off < vsize; off += chunk) {
                // Overlap by (pattern-1) so a hit straddling two chunks is still seen.
                size_t want = vsize - off < chunk + keep ? vsize - off : chunk + keep;
                memset(buf.data(), 0, buf.size());
                SIZE_T got = 0;
                ReadProcessMemory(GetCurrentProcess(), base + start + off, buf.data(), want, &got);
                readable += got < chunk ? got : chunk;
                if (got < pb.size()) continue;

                for (size_t k = 0; k + pb.size() <= got; ++k) {
                    bool ok = true;
                    for (size_t j = 0; j < pb.size(); ++j) {
                        if (pm[j] && buf[k + j] != pb[j]) { ok = false; break; }
                    }
                    if (ok) {
                        ++hits;
                        ++total_hits;
                        if (hits <= 8) {
                            snprintf(line, sizeof(line), "[hit] rva=0x%X\n",
                                     (unsigned)(start + off + k));
                            out += line;
                        }
                    }
                }
            }

            snprintf(line, sizeof(line), "[section] %s vsize=0x%X readable=0x%zX hits=%u\n",
                     sec[i].Name, vsize, readable, hits);
            out += line;
        }

        snprintf(line, sizeof(line), "[total] hits=%zu pattern=%zu\n", total_hits, pb.size());
        out += line;
        return out;
    }

    if (cmd == ".quit") {
        g_stop = true;
        return "[status] ok\n[quit] shutting down\n";
    }

    if (cmd == ".dumpcode" || cmd == ".dumpimage") {
        // Hyperion ships .text encrypted; the decrypted image exists only in
        // memory. Dump the mapped image so signatures can be derived from code
        // that actually runs.
        auto module = rbx::scan::find(L"RobloxPlayerBeta.exe");
        if (!module) module = rbx::scan::host();
        if (!module || !module->base) return "[status] error\n[error] no module to dump\n";

        auto* base = reinterpret_cast<uint8_t*>(module->base);
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        if (dos->e_magic != IMAGE_DOS_SIGNATURE)
            return "[status] error\n[error] bad DOS header\n";
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE)
            return "[status] error\n[error] bad NT header\n";

        size_t size = nt->OptionalHeader.SizeOfImage;
        if (size < 0x1000 || size > (size_t)0x40000000)
            return "[status] error\n[error] implausible image size\n";

        std::wstring path = cfg::data_dir() + L"\\" +
                            (arg.empty() ? std::wstring(L"image.bin") : std::wstring(arg.begin(), arg.end()));
        HANDLE f = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                               FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f == INVALID_HANDLE_VALUE) {
            char buf[160];
            snprintf(buf, sizeof(buf), "[status] error\n[error] create %ls failed (%lu)\n",
                     path.c_str(), GetLastError());
            return buf;
        }

        const size_t chunk = 64u << 10;
        std::vector<uint8_t> buf(chunk, 0);
        size_t done = 0;
        DWORD err = 0;
        size_t faults = 0;
        size_t unlocks = 0;
        HANDLE self = GetCurrentProcess();
        while (done < size) {
            size_t n = size - done < chunk ? size - done : chunk;
            // ReadProcessMemory on self never raises: an inaccessible page
            // (guard page, discarded section) reports FALSE and we keep the
            // zero fill, so the dump stays a faithful SizeOfImage blob.
            SIZE_T got = 0;
            if (!ReadProcessMemory(self, base + done, buf.data(), n, &got)) got = 0;

            // Encrypted pages decode on fault, so a plain load is the only read
            // that gets plaintext: it raises the fault the image's handler
            // expects, the page is decrypted, and the retried load succeeds.
            if (got < n && direct_read(buf.data(), base + done, n)) got = n;

            // Hyperion maps .text execute-only: the CPU may run it but a read
            // faults. Ask for read access for the length of the copy and put
            // the original protection back immediately.
            if (got < n) {
                DWORD old = 0;
                if (VirtualProtect(base + done, n, PAGE_EXECUTE_READ, &old)) {
                    SIZE_T got2 = 0;
                    if (ReadProcessMemory(self, base + done, buf.data(), n, &got2)) got = got2;
                    DWORD ignored = 0;
                    VirtualProtect(base + done, n, old, &ignored);
                    ++unlocks;
                }
            }
            if (got < n) {
                memset(buf.data() + got, 0, n - got);
                ++faults;
            }
            DWORD written = 0;
            if (!WriteFile(f, buf.data(), (DWORD)n, &written, nullptr) || written != n) {
                err = GetLastError();
                break;
            }
            done += n;
        }
        CloseHandle(f);

        char buf2[384];
        snprintf(buf2, sizeof(buf2),
                 "[status] %s\n[image] base=0x%llX size=0x%zX written=0x%zX unlocks=%zu faults=%zu path=%ls\n",
                 err ? "error" : "ok", (unsigned long long)module->base, size, done, unlocks, faults,
                 path.c_str());
        log::write("console: image dump base=0x%llX size=0x%zX written=0x%zX unlocks=%zu faults=%zu err=%lu",
                   (unsigned long long)module->base, size, done, unlocks, faults, err);
        return buf2;
    }

    return "[status] error\n[error] unknown command " + cmd + "\n";
}

namespace {

bool read_script_file(const std::string& path, std::string& out) {
    std::ifstream f(std::wstring(path.begin(), path.end()).c_str(), std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    if (out.size() >= 3 && (unsigned char)out[0] == 0xEF && (unsigned char)out[1] == 0xBB &&
        (unsigned char)out[2] == 0xBF)
        out.erase(0, 3);
    return true;
}

}  // namespace

// Non-blocking Lua dispatch for the pipe and file channels. pump() runs inside
// vehicle hooks - including detours on the very thread that has to drain the
// executor's job queue - so waiting for a job there (run_blocking) deadlocks
// that thread until the request times out. Worse, if the block straddles a
// gate park the controller cannot restore the host image and the client dies.
// submit() queues the job; the executor's own callback hands the reply back.
bool dispatch_async(const std::string& raw, std::function<void(std::string)> done) {
    std::string line = trim(raw);
    if (line.empty()) return false;
    auto& ex = Executor::get();

    if (line[0] != '.') {
        if (!ex.installed()) {
            Result r;
            r.error = "no lua state captured (inject, then open a place)";
            done(format(r, true));
            return true;
        }
        ex.submit(line, "=console", [done](Result r) { log_output(r); done(format(r, true)); });
        return true;
    }

    std::string cmd = line;
    std::string arg;
    auto sp = line.find(' ');
    if (sp != std::string::npos) {
        cmd = line.substr(0, sp);
        arg = trim(line.substr(sp + 1));
    }
    if (cmd != ".exec" && cmd != ".lua") return false;

    if (!ex.installed()) {
        Result r;
        r.error = "no lua state captured (inject, then open a place)";
        done(format(r, true));
        return true;
    }

    if (cmd == ".exec") {
        std::string path = unquote(arg);
        if (path.empty()) {
            Result r;
            r.error = "usage: .exec <path>";
            done(format(r, true));
            return true;
        }
        std::string source;
        if (!read_script_file(path, source)) {
            Result r;
            r.error = "cannot read " + path;
            done(format(r, true));
            return true;
        }
        std::string name = path;
        auto slash = name.find_last_of("\\/");
        if (slash != std::string::npos) name = name.substr(slash + 1);
        ex.submit(std::move(source), "@" + name, [done](Result r) { log_output(r); done(format(r, true)); });
        return true;
    }

    if (arg.empty()) {
        Result r;
        r.error = "usage: .lua <code>";
        done(format(r, true));
        return true;
    }
    ex.submit(arg, "=console", [done](Result r) { log_output(r); done(format(r, true)); });
    return true;
}

namespace {

const char* sched_mode() {
    return core::sched::callbacks_mode() ? "postresume" : "own-thread";
}

void reader_thread() {
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    if (h == INVALID_HANDLE_VALUE || !h) return;

    char buf[4096];
    DWORD n = 0;
    while (!g_stop.load()) {
        if (!ReadConsoleA(h, buf, (DWORD)sizeof(buf) - 1, &n, nullptr) || n == 0) {
            if (g_stop.load()) break;
            continue;
        }
        std::string line(buf, n);
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
        if (line.empty()) continue;
        std::string resp = dispatch(line, false);
        if (!resp.empty()) {
            printf("%s", resp.c_str());
            fflush(stdout);
        }
    }
}

// Overlapped named-pipe server. A protected client terminates any thread created
// from inside the mapped image, so the pipe cannot own a thread: it is polled
// from the game's message loop and every wait below uses a zero timeout.
//
// NOWAIT is the trap. With PIPE_NOWAIT, ConnectNamedPipe returns
// ERROR_PIPE_LISTENING without putting the instance into a listening state, so a
// client never connects and times out - measured on this client, every
// console.ps1 call hung. OVERLAPPED arms a real listener and stays pollable.
HANDLE g_pipe = INVALID_HANDLE_VALUE;
HANDLE g_connect_event = nullptr;
HANDLE g_io_event = nullptr;
OVERLAPPED g_connect_ov{};
OVERLAPPED g_io_ov{};
bool g_listening = false;     // ConnectNamedPipe returned ERROR_IO_PENDING
bool g_pipe_enabled = true;   // RBXEXEC_NOPIPE turns the server off entirely
bool g_pipe_name_forced = false;  // set_pipe_name() override survives console::start
bool g_connected = false;
bool g_read_pending = false;
bool g_draining = false;      // reply written, waiting for the client to take it
DWORD g_drain_at = 0;
DWORD g_conn_at = 0;          // last time the client said anything
std::string g_line;
char g_read_buf[4096];

// Async Lua reply slot. phase: 0 idle, 1 job queued, 2 reply ready. The slot
// is reserved under the lock before submit() so a fast drain callback cannot
// race the caller; close_instance() bumps the epoch so a late callback from a
// dead connection is discarded instead of answering the next client.
SRWLOCK g_async_srw = SRWLOCK_INIT;
std::string g_async_reply;
int g_async_phase = 0;
unsigned long long g_pipe_epoch = 0;
// When the queued async job was accepted (phase 1). The 45 s expiry sits below
// the GUI's 55 s client wait and above a slow-but-real script (an HTTP fetch is
// bounded to 4.5 s in the bridge). A job whose VM was replaced or wedged never
// calls back; without the expiry the pipe would answer nothing forever.
DWORD g_async_at = 0;
constexpr DWORD kAsyncTimeoutMs = 45000;

void close_instance() {
    {
        AcquireSRWLockExclusive(&g_async_srw);
        ++g_pipe_epoch;
        g_async_phase = 0;
        g_async_at = 0;
        g_async_reply.clear();
        ReleaseSRWLockExclusive(&g_async_srw);
    }
    if (g_pipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(g_pipe, nullptr);
        DisconnectNamedPipe(g_pipe);
        CloseHandle(g_pipe);
        g_pipe = INVALID_HANDLE_VALUE;
    }
    g_listening = false;
    g_connected = false;
    g_read_pending = false;
    g_draining = false;
    g_line.clear();
}

// A write on a connected pipe normally completes inline; the loop exists so a
// slow client cannot wedge the game's message thread.
bool write_all(const std::string& data) {
    size_t off = 0;
    while (off < data.size()) {
        DWORD chunk = (DWORD)(data.size() - off);
        if (chunk > 0x8000) chunk = 0x8000;
        DWORD written = 0;
        ResetEvent(g_io_event);
        ZeroMemory(&g_io_ov, sizeof(g_io_ov));
        g_io_ov.hEvent = g_io_event;
        BOOL ok = WriteFile(g_pipe, data.data() + off, chunk, &written, &g_io_ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING) return false;
            for (int spin = 0; spin < 200; ++spin) {
                if (GetOverlappedResult(g_pipe, &g_io_ov, &written, FALSE)) break;
                if (GetLastError() != ERROR_IO_INCOMPLETE) return false;
                SwitchToThread();
                ::Sleep(1);
            }
            if (written == 0) return false;
        }
        off += written;
    }
    return true;
}

void poll_pipe() {
    if (g_pipe == INVALID_HANDLE_VALUE) {
        std::wstring name = L"\\\\.\\pipe\\" + g_cfg.pipe_name;
        if (!g_connect_event) g_connect_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!g_io_event) g_io_event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        g_pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE,
                                  PIPE_UNLIMITED_INSTANCES, 1 << 16, 1 << 16, 0, nullptr);
        if (g_pipe == INVALID_HANDLE_VALUE) {
            log::write("console: CreateNamedPipe failed (%lu)", GetLastError());
            return;
        }
        log::write("console: pipe %ls listening", name.c_str());
        g_connected = false;
        g_listening = false;
    }

    // A reply written and then disconnected in the same tick is lost: the
    // client has not read the buffer yet and DisconnectNamedPipe drops it.
    // Keep the instance until the client closes its end (or a short timeout).
    if (g_draining) {
        DWORD avail = 0;
        if (!PeekNamedPipe(g_pipe, nullptr, 0, nullptr, &avail, nullptr)) {
            close_instance();  // client took the reply and hung up
            return;
        }
        if (GetTickCount() - g_drain_at > 3000) close_instance();
        return;
    }

    // Async Lua reply: never wait for the executor job on a vehicle thread.
    // While the job runs keep the instance and return immediately; once the
    // callback stores the formatted reply, write it and enter drain.
    int async_phase = 0;
    std::string async_reply;
    bool async_expired = false;
    {
        AcquireSRWLockExclusive(&g_async_srw);
        async_phase = g_async_phase;
        if (async_phase == 2) {
            async_reply.swap(g_async_reply);
            g_async_phase = 0;
            g_async_at = 0;
        } else if (async_phase == 1 && g_async_at &&
                   GetTickCount() - g_async_at > kAsyncTimeoutMs) {
            // The job never called back (state replaced or wedged). Bump the
            // epoch so a late callback cannot answer the next client, free the
            // slot, and answer this request with a timeout below.
            ++g_pipe_epoch;
            g_async_phase = 0;
            g_async_at = 0;
            async_expired = true;
            log::write("console: async job timed out after %lu ms", (unsigned long)kAsyncTimeoutMs);
        }
        ReleaseSRWLockExclusive(&g_async_srw);
    }
    if (async_phase == 1 && !async_expired) return;
    if (async_expired) {
        async_reply = "[status] timeout\n[error]\nasync job timed out (lua state replaced or wedged)\n";
        async_phase = 2;
    }
    if (async_phase == 2) {
        async_reply += ".__END__\r\n";
        if (!write_all(async_reply)) {
            close_instance();
            return;
        }
        g_draining = true;
        g_drain_at = GetTickCount();
        return;
    }

    if (!g_connected) {
        if (!g_listening) {
            ResetEvent(g_connect_event);
            ZeroMemory(&g_connect_ov, sizeof(g_connect_ov));
            g_connect_ov.hEvent = g_connect_event;
            BOOL ok = ConnectNamedPipe(g_pipe, &g_connect_ov);
            DWORD err = ok ? ERROR_SUCCESS : GetLastError();
            if (ok || err == ERROR_PIPE_CONNECTED) {
                g_connected = true;
            } else if (err == ERROR_IO_PENDING) {
                g_listening = true;  // real listener armed; client may arrive
            } else {
                log::write("console: ConnectNamedPipe failed (%lu)", err);
                close_instance();
                return;
            }
        } else {
            if (WaitForSingleObject(g_connect_event, 0) != WAIT_OBJECT_0) return;
            DWORD bytes = 0;
            GetOverlappedResult(g_pipe, &g_connect_ov, &bytes, FALSE);
            g_listening = false;
            g_connected = true;
        }
        if (g_connected) {
            g_conn_at = GetTickCount();
            log::write("console: pipe client connected");
        }
    }

    // Nothing to read until a client is actually on the instance.
    if (!g_connected) return;

    // A client that connects and then says nothing (or dies mid-handshake) would
    // otherwise hold the only instance forever and make every later connect look
    // like a dead server.
    if (g_line.empty() && g_conn_at && GetTickCount() - g_conn_at > 20000) {
        log::write("console: client silent for 20s - dropping instance");
        close_instance();
        return;
    }

    // A read issued on a previous tick that has now completed.
    if (g_read_pending) {
        DWORD got = 0;
        if (!GetOverlappedResult(g_pipe, &g_io_ov, &got, FALSE)) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_INCOMPLETE) return;
            close_instance();
            return;
        }
        g_read_pending = false;
        if (got) {
            g_line.append(g_read_buf, got);
            g_conn_at = GetTickCount();
        }
    }

    DWORD avail = 0;
    if (!PeekNamedPipe(g_pipe, nullptr, 0, nullptr, &avail, nullptr)) {
        DWORD err = GetLastError();
        if (err != ERROR_NO_DATA) close_instance();  // client gone
        return;
    }
    if (avail == 0) return;

    DWORD want = avail < (DWORD)sizeof(g_read_buf) ? avail : (DWORD)sizeof(g_read_buf);
    DWORD got = 0;
    ResetEvent(g_io_event);
    ZeroMemory(&g_io_ov, sizeof(g_io_ov));
    g_io_ov.hEvent = g_io_event;
    BOOL rok = ReadFile(g_pipe, g_read_buf, want, &got, &g_io_ov);
    if (!rok) {
        DWORD err = GetLastError();
        if (err == ERROR_IO_PENDING) {
            g_read_pending = true;
            return;
        }
        if (err == ERROR_NO_DATA || err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED)
            close_instance();
        return;
    }
    if (got) {
        g_line.append(g_read_buf, got);
        g_conn_at = GetTickCount();
    }

    auto nl = g_line.find('\n');
    if (nl == std::string::npos) {
        if (g_line.size() > (1u << 20)) {
            if (write_all("[status] error\n[error] request line too long\n.__END__\r\n")) {
                g_draining = true;
                g_drain_at = GetTickCount();
            } else {
                close_instance();
            }
        }
        return;
    }

    std::string line = g_line.substr(0, nl);
    g_line.clear();
    if (!line.empty() && line.back() == '\r') line.pop_back();

    // Reserve the async slot before submitting: the drain callback may run on
    // another thread and set phase 2 before submit() even returns here.
    unsigned long long epoch = 0;
    {
        AcquireSRWLockExclusive(&g_async_srw);
        g_async_phase = 1;
        g_async_at = GetTickCount();
        epoch = g_pipe_epoch;
        ReleaseSRWLockExclusive(&g_async_srw);
    }
    bool async_started = dispatch_async(line, [epoch](std::string reply) {
        AcquireSRWLockExclusive(&g_async_srw);
        if (epoch == g_pipe_epoch) {
            g_async_reply = std::move(reply);
            g_async_phase = 2;
            g_async_at = 0;
        }
        ReleaseSRWLockExclusive(&g_async_srw);
    });
    if (async_started) return;
    {
        AcquireSRWLockExclusive(&g_async_srw);
        g_async_phase = 0;
        g_async_at = 0;
        ReleaseSRWLockExclusive(&g_async_srw);
    }

    std::string resp = dispatch(line, true);
    resp += ".__END__\r\n";
    if (!write_all(resp)) {
        close_instance();
        return;
    }
    g_draining = true;
    g_drain_at = GetTickCount();
}

}  // namespace

// Interactive stdin reader. Only used when console=1 (off-target debug builds):
// a protected client refuses threads created inside the mapped image, and the
// in-game path drives the pipe through pump() instead.
DWORD WINAPI reader_work(PVOID) {
    reader_thread();
    return 0;
}

namespace {

// File command channel. The named pipe is the nicer transport, but it depends on
// a pipe object surviving the client's own security policy and on a second
// process connecting at the right moment; when either fails there is no way to
// talk to the image at all. Two files cannot fail that way:
//
//   %LOCALAPPDATA%\rbxexec\in.txt    one command per line, written by the operator
//   %LOCALAPPDATA%\rbxexec\out.txt   appended responses, newest last
//
// in.txt is truncated after every drained batch, so appending a line to it is a
// complete transaction. Polling is throttled to 200 ms and runs on whichever
// vehicle already drives pump(), so it costs the client nothing.
std::wstring file_path(const wchar_t* leaf) { return cfg::data_dir() + L"\\" + leaf; }

bool read_whole(const std::wstring& path, std::string& out) {
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(f, &size) || size.QuadPart <= 0 || size.QuadPart > (1ll << 22)) {
        CloseHandle(f);
        return false;
    }

    out.assign((size_t)size.QuadPart, '\0');
    DWORD got = 0;
    bool ok = ReadFile(f, &out[0], (DWORD)out.size(), &got, nullptr) != 0;
    out.resize(ok ? got : 0);
    SetFilePointer(f, 0, nullptr, FILE_BEGIN);
    SetEndOfFile(f);  // drained: the next append is a fresh transaction
    CloseHandle(f);
    return ok && !out.empty();
}

void append_text(const std::wstring& path, const std::string& text) {
    HANDLE f = CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(f, text.data(), (DWORD)text.size(), &written, nullptr);
    CloseHandle(f);
}

void poll_files() {
    static uint64_t last = 0;
    const uint64_t now = GetTickCount64();
    if (last && now - last < 200) return;
    last = now;

    std::string batch;
    if (!read_whole(file_path(L"in.txt"), batch)) return;

    size_t at = 0;
    while (at < batch.size()) {
        size_t nl = batch.find('\n', at);
        if (nl == std::string::npos) nl = batch.size();
        std::string line = batch.substr(at, nl - at);
        at = nl + 1;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ')) line.pop_back();
        if (line.empty()) continue;

        std::string header = "$ " + line + "\n";
        bool queued = dispatch_async(line, [header](std::string resp) {
            std::string o = header + resp;
            if (o.empty() || o.back() != '\n') o += "\n";
            o += "[done] " + std::to_string((unsigned long long)GetTickCount64()) + "\n";
            append_text(file_path(L"out.txt"), o);
        });
        if (!queued) {
            std::string o = header + dispatch(line, true);
            if (o.empty() || o.back() != '\n') o += "\n";
            o += "[done] " + std::to_string((unsigned long long)GetTickCount64()) + "\n";
            append_text(file_path(L"out.txt"), o);
        }
    }

    // Heartbeat: the boot stage and executor state on disk, so a run that cannot
    // use the pipe still leaves evidence of exactly how far it got.
    static uint64_t last_state = 0;
    if (!last_state || now - last_state >= 1000) {
        last_state = now;
        char line[256];
        std::snprintf(line, sizeof line, "stage=%s installed=%d progress=%d tick=%llu\n",
                      boot::stage_name(), Executor::get().installed() ? 1 : 0, boot::progress(),
                      (unsigned long long)now);
        HANDLE f = CreateFileW(file_path(L"state.txt").c_str(), GENERIC_WRITE, FILE_SHARE_READ,
                               nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            WriteFile(f, line, (DWORD)std::strlen(line), &written, nullptr);
            CloseHandle(f);
        }
    }
}

}  // namespace

void start(const cfg::Config& config, bool external_pump) {
    // A pipe name forced through set_pipe_name() (RBXEXEC_PIPE at DLL load)
    // must survive console::start: overwriting g_cfg with the INI copy reset
    // the name after the first client disconnected (measured 2026-12-17:
    // first listen on the override, every re-listen on "rbxexec").
    const std::wstring forced = g_pipe_name_forced ? g_cfg.pipe_name : std::wstring();
    g_cfg = config;
    if (g_pipe_name_forced) g_cfg.pipe_name = forced;
    g_stop = false;

    if (config.console && !GetConsoleWindow()) {
        if (AllocConsole()) {
            SetConsoleTitleW(L"rbxexec");
            SetConsoleOutputCP(CP_UTF8);
        }
    }

    if (config.console) {
        if (g_reader.joinable()) g_reader.join();
        g_reader = std::thread(reader_thread);
    }

    // A mapped image has no legal way to own a thread on a protected client, so
    // the host's message loop calls pump(). Every other host (harness, loader
    // path, debug build) gets a poller here.
    if (config.pipe && !external_pump) {
        if (g_pipe_thread.joinable()) g_pipe_thread.join();
        g_pipe_thread = std::thread([] {
            while (!g_stop.load()) {
                pump();
                Sleep(10);
            }
        });
    }

    log::write("console: console=%d pipe=%d pump=%s (%ls)", config.console ? 1 : 0,
               config.pipe ? 1 : 0, external_pump ? "host" : "own", config.pipe_name.c_str());
}

void pump() {
    if (g_stop.load()) return;

    // Two vehicles (a client hook and our own driver thread) can reach this at
    // the same time. Two concurrent poll_pipe() calls would each think they own
    // the instance; one guarded entry is enough to service the channel.
    //
    // Lease, not a latch: a vehicle thread can be killed by the client in the
    // middle of poll_pipe(), and a plain "busy" flag held by a dead thread
    // silences the pipe for the life of the process. An expired lease lets the
    // next vehicle take over.
    static std::atomic<unsigned long long> g_pump_since{0};
    unsigned long long now = GetTickCount64();
    unsigned long long prev = g_pump_since.load(std::memory_order_relaxed);
    if (prev && now - prev < 500) return;
    if (!g_pump_since.compare_exchange_strong(prev, now, std::memory_order_acq_rel)) return;

    // The file channel runs first and always: it is the transport that does not
    // depend on the pipe object, the client's ACLs, or a second process
    // connecting at all. A build with pipe=0 still takes commands here.
    poll_files();

    if (g_cfg.pipe && g_pipe_enabled) poll_pipe();
    g_pump_since.store(0, std::memory_order_release);
}

void reset_instance() {
    close_instance();
}

void set_pipe_enabled(bool on) {
    g_pipe_enabled = on;
}

void set_pipe_name(const std::wstring& name) {
    g_cfg.pipe_name = name;
    g_pipe_name_forced = true;
}

void stop() {
    g_stop = true;
    if (g_pipe != INVALID_HANDLE_VALUE) close_instance();
    if (g_reader.joinable()) g_reader.join();
    if (g_pipe_thread.joinable() && g_pipe_thread.get_id() != std::this_thread::get_id())
        g_pipe_thread.join();
}

}  // namespace rbx::core::console
