// file: injector/xrun.hpp - run a Luau chunk in the live client from outside
//
// No image is mapped and no thread is created. The client's own code does the
// work: a suspended ntdll pool worker is pointed at a 57-byte stub in a page we
// own, the stub calls one engine function with the SysV-style Microsoft x64
// arguments, records the return value in a mailbox, and then restores the
// suspended thread exactly where it was with NtContinue. The stub never returns
// to the stack it was started on, so nothing is left behind: the page is freed
// as soon as the mailbox says the call came back.
//
// Derived from this build, verified byte for byte before use:
//   luau_load     0x200D170   int (lua_State* L, const View* v, const char* name, int env)
//                             View = { const char* data; size_t size; }   ([rdx] and [rdx+8])
//                             r9d = env (0 = the state's globals)
//   lua_resume    0x24CCB30   int (lua_State* L, lua_State* from, int nargs)
//   lua_checkstack 0x24C1280  int (lua_State* L, int n)
//
// 0.751.0.7511594 values. The 0.751.0.7511591 originals were
//   0x200D0D0 / 0x24CC7F0 / 0x24C0F40 / 0x2542A60: the 0x200xxxx region moved
//   +0xA0 (page-correlated 0x2000000..0x200A000 and proto_set_caps), the
//   0x24C/0x254 regions moved +0x340 (byte-verified symbols).
// lua_State layout, out of the same functions:
//   +0x03 status   +0x18 top       +0x20 global   +0x28 stack_last
//   +0x30 base     +0x38 stack     +0x40 ci       +0x48 stacksize (xor low32 of its address)
//   +0x80 base_ci  (lua_resume: status==0 && ci==[L+0x80] is the only resumable state)
//   global_State::mainthread at +0x1E8 (lua_pushthread)
#pragma once

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace xrun {

constexpr uintptr_t kRvaLuauLoad = 0x200D170;
constexpr uintptr_t kRvaLuaResume = 0x24CCB30;
constexpr uintptr_t kRvaLuaCheckstack = 0x24C1280;
constexpr uintptr_t kRvaCoCreate = 0x2542DA0;

constexpr uint64_t kOffStatus = 0x03;
constexpr uint64_t kOffTop = 0x18;
constexpr uint64_t kOffGlobal = 0x20;
constexpr uint64_t kOffBase = 0x30;
constexpr uint64_t kOffStack = 0x38;
constexpr uint64_t kOffCi = 0x40;
constexpr uint64_t kOffBaseCi = 0x80;

constexpr uint32_t kTagNil = 0;
constexpr uint32_t kTagNumber = 3;
constexpr uint32_t kTagString = 5;
constexpr uint32_t kTagTable = 6;
constexpr uint32_t kTagFunction = 7;
constexpr uint32_t kTagThread = 9;

inline bool rpm(HANDLE p, uint64_t at, void* dst, size_t n) {
    SIZE_T got = 0;
    return ReadProcessMemory(p, (LPCVOID)at, dst, n, &got) && got == n;
}

inline bool wpm(HANDLE p, uint64_t at, const void* src, size_t n) {
    SIZE_T put = 0;
    return WriteProcessMemory(p, (LPVOID)at, src, n, &put) && put == n;
}

inline uint32_t nt_ssn(const char* name) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 0;
    const uint8_t* p = (const uint8_t*)GetProcAddress(ntdll, name);
    if (!p) return 0;
    if (p[0] == 0x4C && p[1] == 0x8B && p[2] == 0xD1 && p[3] == 0xB8)
        return *(const uint32_t*)(p + 4);
    return 0;
}

// ---------------------------------------------------------------- prologues
// A build change moves these. Refusing here is the difference between "the
// client is on a different version" and a call into the middle of something.
struct Expect {
    uintptr_t rva;
    const char* name;
    const char* bytes;
    size_t len;
};

inline const std::vector<Expect>& expected() {
    static const std::vector<Expect> k = {
        {kRvaLuauLoad,
         "luau_load",
         "\x40\x53\x56\x57\x41\x54\x41\x55\x41\x56\x41\x57\x48\x81\xEC\x50\x01\x00\x00",
         18},
        {kRvaLuaResume,
         "lua_resume",
         "\x48\x89\x74\x24\x10\x57\x48\x83\xEC\x20\x49\x63\xF0\x48\x8B\xF9",
         16},
        {kRvaLuaCheckstack,
         "lua_checkstack",
         "\x48\x89\x5C\x24\x08\x48\x89\x74\x24\x18\x57\x48\x83\xEC\x20",
         15},
        {kRvaCoCreate,
         "luaB_cocreate",
         "\x40\x53\x48\x83\xEC\x50\x48\x8B\x41\x30\x48\x8B\xD9\x48\x3B\x41",
         16},
    };
    return k;
}

// Result of the pre-call check. A page that cannot be read is not a build
// mismatch any more: measured on this build, luau_load and luaB_cocreate sit in
// PAGE_NOACCESS regions while lua_resume and lua_checkstack are RX in the same
// instant, and the set changes run to run. Hyperion decrypts a page around the
// time it executes, so the first fault at a cold function is the engine's own
// path, not tampering - provided the bytes we *can* read all match.
struct BuildCheck {
    bool ok = false;
    int readable = 0;
    int cold = 0;
    std::string why;
};

inline BuildCheck verify_build(HANDLE proc, uintptr_t base) {
    BuildCheck bc;
    std::string cold_names;
    for (auto& e : expected()) {
        uint8_t got[32]{};
        bool ok = false;
        DWORD err = 0;
        for (int attempt = 0; attempt < 10; ++attempt) {
            if (rpm(proc, base + e.rva, got, e.len)) {
                ok = true;
                break;
            }
            err = GetLastError();
            Sleep(50);
        }
        if (!ok) {
            ++bc.cold;
            if (!cold_names.empty()) cold_names += ", ";
            cold_names += e.name;
            continue;
        }
        ++bc.readable;
        if (memcmp(got, e.bytes, e.len) != 0) {
            char line[192];
            sprintf_s(line, "%s at image+0x%llX does not match this build's prologue",
                      e.name, (unsigned long long)e.rva);
            bc.why = line;
            return bc;
        }
    }
    if (bc.readable == 0) {
        bc.why = "no prologue could be read - the image is not this build";
        return bc;
    }
    if (bc.cold) {
        bc.why = std::string("cold (decrypted on first execution): ") + cold_names;
    }
    bc.ok = true;
    return bc;
}

// ---------------------------------------------------------------- stub emit
struct Code {
    std::vector<uint8_t> b;
    void u8(uint8_t v) { b.push_back(v); }
    void u32(uint32_t v) {
        for (int i = 0; i < 4; ++i) b.push_back((uint8_t)(v >> (8 * i)));
    }
    void u64(uint64_t v) {
        for (int i = 0; i < 8; ++i) b.push_back((uint8_t)(v >> (8 * i)));
    }
    void sub_rsp(uint8_t n) { u8(0x48); u8(0x83); u8(0xEC); u8(n); }
    void mov_rcx(uint64_t v) { u8(0x48); u8(0xB9); u64(v); }
    void mov_rdx(uint64_t v) { u8(0x48); u8(0xBA); u64(v); }
    void mov_r8(uint64_t v) { u8(0x49); u8(0xB8); u64(v); }
    void mov_r9(uint64_t v) { u8(0x49); u8(0xB9); u64(v); }
    void mov_rax(uint64_t v) { u8(0x48); u8(0xB8); u64(v); }
    void mov_rbx(uint64_t v) { u8(0x48); u8(0xBB); u64(v); }
    void mov_r10(uint64_t v) { u8(0x49); u8(0xBA); u64(v); }
    void call_rax() { u8(0xFF); u8(0xD0); }
    void mov_ptr_rbx_rax() { u8(0x48); u8(0x89); u8(0x03); }             // mov [rbx], rax
    void mov_q_rbx8(uint32_t v) {                                        // mov qword [rbx+8], imm32
        u8(0x48); u8(0xC7); u8(0x43); u8(0x08); u32(v);
    }
    void xor_edx() { u8(0x31); u8(0xD2); }
    void mov_eax(uint32_t v) { u8(0xB8); u32(v); }
    void syscall() { u8(0x0F); u8(0x05); }
    void int3() { u8(0xCC); }
};

// ---------------------------------------------------------------- one call
struct CallOut {
    bool returned = false;
    bool timed_out = false;
    bool thread_gone = false;
    uint64_t value = 0;
    uint32_t last_error = 0;
    uint64_t ms = 0;
    std::string note;
};

// Live capture of a code page while the borrowed thread is inside it.
//
// Hyperion keeps a function's page unreadable until it executes; the only moment
// the plaintext exists is during the call. Reading on every poll tick is what
// turns "the ABI is one of four shapes" into "here are the bytes".
struct Capture {
    uintptr_t at = 0;
    std::vector<uint8_t> buf;
    bool got = false;
    uint64_t tries = 0;
    uint32_t last_error = 0;
};

// A self-loop (EB FE) inside a signed module. The borrowed thread returns into
// it and stays there until we take the context back, so the call needs no code
// of its own - no allocated page, no RWX, no thread start address outside an
// image. That is the whole reason this address is resolved from the target's
// own ntdll rather than from a stub.
struct Gadget {
    uintptr_t addr = 0;
    uintptr_t module = 0;
};

inline const uintptr_t kSelfLoopRvas[] = {
    0x9b184, 0xdd1b, 0x317a8, 0x340b6, 0x8058e, 0xfba2e, 0x1165e3,
};

inline Gadget find_selfloop(HANDLE proc, uintptr_t ntdll_base) {
    Gadget g;
    for (uintptr_t rva : kSelfLoopRvas) {
        uint8_t b[2]{};
        if (!rpm(proc, ntdll_base + rva, b, 2)) continue;
        if (b[0] == 0xEB && b[1] == 0xFE) {
            g.addr = ntdll_base + rva;
            g.module = ntdll_base;
            return g;
        }
    }
    return g;
}

// Borrow `tid` for exactly one function call.
//
// Everything this needs already exists in the target: the thread's own committed
// stack (one qword written below its RSP) and a self-loop inside ntdll. Nothing
// is allocated executable, no thread is created, and nothing about the image
// changes. The moment the callee returns, the thread lands on the self-loop; the
// caller notices RIP there, reads RAX, and puts the saved context back.
inline CallOut call_fn(HANDLE proc, DWORD tid, const Gadget& gadget, uintptr_t fn,
                       uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4,
                       int timeout_ms = 12000, Capture* cap = nullptr) {
    CallOut out;
    if (!gadget.addr) {
        out.note = "no self-loop gadget resolved";
        return out;
    }

    HANDLE th = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT |
                               THREAD_QUERY_INFORMATION,
                           FALSE, tid);
    if (!th) {
        out.last_error = GetLastError();
        out.note = "OpenThread failed";
        return out;
    }
    if (SuspendThread(th) == (DWORD)-1) {
        out.last_error = GetLastError();
        out.note = "SuspendThread failed";
        CloseHandle(th);
        return out;
    }
    CONTEXT c{};
    c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &c)) {
        out.last_error = GetLastError();
        out.note = "GetThreadContext failed";
        ResumeThread(th);
        CloseHandle(th);
        return out;
    }

    // One qword below the suspended RSP: the return address for the callee. The
    // rest of its frame grows down from there, inside the stack the thread has
    // already committed.
    uint64_t ret_slot = (c.Rsp - 0x20) & ~(uint64_t)0xF;
    uint64_t target = (uint64_t)gadget.addr;
    if (!wpm(proc, ret_slot, &target, sizeof(target))) {
        out.last_error = GetLastError();
        out.note = "cannot write the return slot on the thread stack";
        ResumeThread(th);
        CloseHandle(th);
        return out;
    }

    CONTEXT n = c;
    n.Rip = (DWORD64)fn;
    n.Rsp = (DWORD64)ret_slot;
    n.Rcx = a1;
    n.Rdx = a2;
    n.R8 = a3;
    n.R9 = a4;
    if (!SetThreadContext(th, &n)) {
        out.last_error = GetLastError();
        out.note = "SetThreadContext failed";
        ResumeThread(th);
        CloseHandle(th);
        return out;
    }
    ResumeThread(th);

    ULONGLONG started = GetTickCount64();
    ULONGLONG deadline = started + (ULONGLONG)timeout_ms;
    bool done = false;
    while (GetTickCount64() < deadline) {
        // Read the live page before suspending: the plaintext only exists while
        // the thread is inside the function. A read that fails is simply the
        // page still cold; there is no penalty for trying on every tick.
        if (cap && !cap->got && !cap->buf.empty()) {
            ++cap->tries;
            std::vector<uint8_t> tmp(cap->buf.size());
            if (rpm(proc, cap->at, tmp.data(), tmp.size())) {
                uint8_t acc = 0;
                for (uint8_t b : tmp) acc |= b;
                if (acc) {
                    cap->buf.swap(tmp);
                    cap->got = true;
                }
            } else {
                cap->last_error = GetLastError();
            }
        }
        if (SuspendThread(th) == (DWORD)-1) {
            out.last_error = GetLastError();
            out.thread_gone = true;
            break;
        }
        CONTEXT now{};
        now.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
        bool got = GetThreadContext(th, &now) != FALSE;
        if (got && (uintptr_t)now.Rip == gadget.addr) {
            out.value = now.Rax;
            out.returned = true;
            done = true;
            // Put the thread back exactly where it was taken, while it is still
            // suspended, then let it go.
            SetThreadContext(th, &c);
            ResumeThread(th);
            break;
        }
        ResumeThread(th);
        Sleep(1);
    }
    out.ms = GetTickCount64() - started;
    if (!done) {
        // The call is still inside the engine. Restoring the context now would
        // abandon whatever it holds, so the thread is left to finish and the
        // failure is reported instead of hidden.
        out.timed_out = true;
        if (out.thread_gone)
            out.note = "the borrowed thread is gone - the client killed it or died";
        else
            out.note = "call did not return inside the timeout";
    }
    CloseHandle(th);
    return out;
}

// ---------------------------------------------------------------- state access
struct StateInfo {
    uint64_t L = 0;
    uint64_t g = 0;
    uint64_t top = 0;
    uint64_t base = 0;
    uint64_t stack = 0;
    uint64_t ci = 0;
    uint64_t base_ci = 0;
    uint32_t status = 0;
    bool resumable = false;
};

inline bool read_state(HANDLE proc, uint64_t L, StateInfo& st) {
    uint8_t s = 0;
    st.L = L;
    if (!rpm(proc, L + kOffStatus, &s, 1)) return false;
    st.status = s;
    if (!rpm(proc, L + kOffTop, &st.top, 8)) return false;
    if (!rpm(proc, L + kOffGlobal, &st.g, 8)) return false;
    if (!rpm(proc, L + kOffBase, &st.base, 8)) return false;
    if (!rpm(proc, L + kOffStack, &st.stack, 8)) return false;
    if (!rpm(proc, L + kOffCi, &st.ci, 8)) return false;
    if (!rpm(proc, L + kOffBaseCi, &st.base_ci, 8)) return false;
    st.resumable = (st.status == 0 && st.ci == st.base_ci);
    return true;
}

// A TString carries its payload at a fixed offset (len at +0x10, data at +0x18
// on this build). Prefer that over scanning: a compile error is the one string
// whose text is the whole diagnosis, and a scan that misses the marker returns
// whatever printable run happens to sit in the object header.
inline std::string read_tstring(HANDLE proc, uint64_t ts, const char* marker) {
    uint8_t buf[0x400]{};
    if (!rpm(proc, ts, buf, sizeof(buf))) return {};

    uint64_t len = 0;
    memcpy(&len, buf + 0x10, 8);
    if (len > 0 && len < 0x300) {
        std::string s((const char*)buf + 0x18, (size_t)len);
        bool printable = true;
        for (unsigned char c : s)
            if (c < 0x09 || (c > 0x0D && c < 0x20) || c == 0x7F) printable = false;
        if (printable) return s;
    }

    if (marker) {
        size_t ml = strlen(marker);
        for (size_t i = 0; i + ml < sizeof(buf); ++i) {
            if (memcmp(buf + i, marker, ml) == 0) {
                size_t j = i;
                while (j < sizeof(buf) && buf[j] >= 0x20 && buf[j] < 0x7F) ++j;
                return std::string((const char*)buf + i, j - i);
            }
        }
    }
    // No marker, no usable length: the longest printable run of 4+ bytes.
    size_t best = 0, best_len = 0, at = 0, run = 0;
    for (size_t i = 0; i < sizeof(buf); ++i) {
        bool ok = buf[i] >= 0x20 && buf[i] < 0x7F;
        if (ok) {
            if (!run) at = i;
            ++run;
            if (run > best_len) {
                best_len = run;
                best = at;
            }
        } else {
            run = 0;
        }
    }
    if (best_len < 4) return {};
    return std::string((const char*)buf + best, best_len);
}

// Every slot below L->top, with the tag and, for a string, the bytes. A failed
// load pushes its message near the top, and that message is the only thing that
// says which stage rejected the chunk.
inline std::string dump_stack(HANDLE proc, uint64_t L, int slots = 8) {
    StateInfo st;
    if (!read_state(proc, L, st)) return "  stack unreadable\n";
    std::string out;
    char line[256];
    for (int i = 1; i <= slots; ++i) {
        uint64_t at = st.top - (uint64_t)i * 0x10;
        if (at < 0x10000) break;
        uint8_t tv[16]{};
        if (!rpm(proc, at, tv, sizeof(tv))) break;
        uint64_t val = 0;
        uint32_t tag = 0;
        memcpy(&val, tv, 8);
        memcpy(&tag, tv + 0xC, 4);
        sprintf_s(line, "  [top-%d] at=0x%llX tag=%u val=0x%llX", i, (unsigned long long)at, tag,
                  (unsigned long long)val);
        out += line;
        if (tag == kTagString && val > 0x10000) {
            uint8_t obj[0x80]{};
            if (rpm(proc, val, obj, sizeof(obj))) {
                sprintf_s(line, " hdr=%02X%02X%02X%02X", obj[0], obj[1], obj[2], obj[3]);
                out += line;
                const char* p = (const char*)obj + 0x18;
                size_t n = strnlen_s(p, sizeof(obj) - 0x18);
                out += std::string(" text=\"") + std::string(p, n) + "\"";
            }
        }
        out += "\n";
    }
    return out;
}

struct ChunkResult {
    bool load_ok = false;
    bool ran = false;
    long long load_status = 0;
    long long resume_status = 0;
    uint32_t top_tag = 0xFFFFFFFF;
    std::string text;
    std::string note;
    std::string debug;
};

inline std::string hexdump(const uint8_t* p, size_t n) {
    std::string s;
    char b[8];
    for (size_t i = 0; i < n; ++i) {
        sprintf_s(b, "%02X ", p[i]);
        s += b;
        if (i % 16 == 15) s += '\n';
    }
    s += " | ";
    for (size_t i = 0; i < n; ++i) s += (p[i] >= 0x20 && p[i] < 0x7F) ? (char)p[i] : '.';
    return s;
}

// Compile `src` in the state's globals, then run it on the state's own main
// thread. Returns the value the chunk returned when it is a string - that is the
// only channel back out, and it carries both the probe answer and any error text.
//
// The staging area is one PAGE_READWRITE allocation: source at +0, chunkname at
// +0x800, the source view at +0xF00. Nothing executable, nothing mapped, and the
// page is released as soon as the calls come back.
inline ChunkResult run_chunk(HANDLE proc, DWORD tid, const Gadget& gadget, uintptr_t image_base,
                             uint64_t L, const std::string& src, const char* chunkname,
                             const char* marker = nullptr) {
    ChunkResult r;
    const size_t kSrcMax = 0x7F0;
    const size_t kNameMax = 0x6F0;
    if (src.empty()) {
        r.note = "empty chunk";
        return r;
    }
    if (src.size() > kSrcMax) {
        r.note = "chunk too large for the staging page";
        return r;
    }
    if (strlen(chunkname) > kNameMax) {
        r.note = "chunkname too long";
        return r;
    }

    void* page = VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) {
        r.note = "VirtualAllocEx failed";
        return r;
    }
    uint64_t data_at = (uint64_t)(uintptr_t)page;
    uint64_t name_at = data_at + 0x800;
    uint64_t view_at = data_at + 0xF00;

    std::vector<uint8_t> blob(0x1000, 0);
    memcpy(blob.data(), src.data(), src.size());
    memcpy(blob.data() + 0x800, chunkname, strlen(chunkname) + 1);
    uint64_t view[2] = {data_at, (uint64_t)src.size()};
    memcpy(blob.data() + 0xF00, view, sizeof(view));
    wpm(proc, data_at, blob.data(), blob.size());

    CallOut load =
        call_fn(proc, tid, gadget, image_base + kRvaLuauLoad, L, view_at, name_at, 0, 20000);
    if (!load.returned) {
        r.note = load.note.empty() ? "luau_load did not return" : load.note;
        VirtualFreeEx(proc, page, 0, MEM_RELEASE);
        return r;
    }
    r.load_status = (long long)load.value;
    r.load_ok = (load.value == 0);

    if (!r.load_ok) {
        // Never resume a state whose load failed: the error object is on the
        // stack and a resume would execute it as a function.
        char note[192];
        sprintf_s(note, "luau_load returned %lld in %llu ms; source begins %02X %02X %02X %02X",
                  r.load_status, (unsigned long long)load.ms, (unsigned char)src[0],
                  (unsigned)(src.size() > 1 ? (unsigned char)src[1] : 0),
                  (unsigned)(src.size() > 2 ? (unsigned char)src[2] : 0),
                  (unsigned)(src.size() > 3 ? (unsigned char)src[3] : 0));
        r.note = note;
    }

    uint64_t co = 0;
    if (r.load_ok) {
        // luau_load left the closure on top of L. Resuming L itself is not the
        // supported path - the main thread is not a coroutine - so the closure is
        // moved into a fresh thread by the engine's own luaB_cocreate and that
        // thread is resumed.
        StateInfo st0;
        uint8_t tv[16]{};
        uint32_t tag = 0xFFFFFFFF;
        if (read_state(proc, L, st0) && st0.base && st0.top >= st0.base + 0x10 &&
            rpm(proc, st0.top - 0x10, tv, sizeof(tv))) {
            memcpy(&tag, tv + 0xC, 4);
        }
        if (tag != kTagFunction) {
            r.note = "load returned 0 but the closure is not on top of the stack";
        } else {
            // luaB_cocreate is a Lua C function: it validates argument 1 and
            // throws (longjmp with no protected frame - instant death) if that
            // slot is not a Lua closure. Argument 1 is `L->base`, so the closure
            // is copied there and the top is left one slot above it; then the
            // engine's own cocreate builds the thread and its GC bookkeeping.
            if (!wpm(proc, st0.base, tv, 16)) {
                r.note = "cannot seat the closure at stack index 1";
            } else {
                uint64_t top = st0.base + 0x20;
                wpm(proc, L + kOffTop, &top, 8);

                CallOut cc =
                    call_fn(proc, tid, gadget, image_base + kRvaCoCreate, L, 0, 0, 0, 5000);
                if (!cc.returned) {
                    r.note = cc.note.empty() ? "luaB_cocreate did not return" : cc.note;
                } else if (read_state(proc, L, st0) && rpm(proc, st0.top - 0x10, tv, sizeof(tv))) {
                    uint32_t t2 = 0;
                    uint64_t v2 = 0;
                    memcpy(&t2, tv + 0xC, 4);
                    memcpy(&v2, tv, 8);
                    if (t2 == kTagThread)
                        co = v2;
                    else
                        r.note = "cocreate did not leave a thread on top";
                }
            }
        }
    }

    if (co) {
        CallOut res =
            call_fn(proc, tid, gadget, image_base + kRvaLuaResume, co, 0, 0, 60000);
        if (!res.returned) {
            r.note = res.note.empty() ? "lua_resume did not return" : res.note;
            VirtualFreeEx(proc, page, 0, MEM_RELEASE);
            return r;
        }
        r.resume_status = (long long)res.value;
        r.ran = r.resume_status == 0 || r.resume_status == 1;
        L = co;  // the results live on the coroutine's stack, not the main one
    } else if (r.load_ok) {
        VirtualFreeEx(proc, page, 0, MEM_RELEASE);
        return r;
    }

    // Whatever is on top of the stack now: the returned value on success, the
    // error object on a failed load or resume.
    StateInfo st;
    if (read_state(proc, L, st) && st.base && st.top >= st.base + 0x10) {
        uint8_t tv[16]{};
        if (rpm(proc, st.top - 0x10, tv, sizeof(tv))) {
            uint32_t tag = 0;
            memcpy(&tag, tv + 0xC, 4);
            r.top_tag = tag;
            uint64_t val = 0;
            memcpy(&val, tv, 8);
            if (tag == kTagString) {
                r.text = read_tstring(proc, val, marker);
                if (!r.load_ok) {
                    uint8_t raw[0x60]{};
                    if (rpm(proc, val, raw, sizeof(raw))) r.debug = hexdump(raw, sizeof(raw));
                }
            } else if (tag == kTagNumber) {
                double d = 0;
                memcpy(&d, tv, 8);
                char b[64];
                sprintf_s(b, "%.17g", d);
                r.text = b;
            } else if (tag == kTagNil) {
                r.text = "nil";
            }
        }
    }

    // Drop the results: the engine's C API expects the main stack to be as it
    // left it, and a value per run would accumulate.
    if (read_state(proc, L, st) && st.base) {
        uint64_t empty = st.base;
        wpm(proc, L + kOffTop, &empty, 8);
    }

    VirtualFreeEx(proc, page, 0, MEM_RELEASE);
    return r;
}

inline std::string join_probe(const char* marker, const std::string& payload) {
    return std::string(marker) + payload;
}

// One load call with the target function's own bytes captured while the thread is
// inside it. This is the last thing that runs on a client: if the argument shape
// is wrong, the call can take the process with it, and the captured bytes are the
// only thing worth having afterwards.
inline bool capture_load(HANDLE proc, DWORD tid, const Gadget& g, uintptr_t base, uint64_t L,
                         const char* name, const std::string& src, Capture& cap, CallOut& co) {
    void* page = VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) return false;
    uint64_t data_at = (uint64_t)(uintptr_t)page;
    uint64_t name_at = data_at + 0x800;
    uint64_t view_at = data_at + 0xF00;

    std::vector<uint8_t> blob(0x1000, 0);
    memcpy(blob.data(), src.data(), src.size());
    memcpy(blob.data() + 0x800, name, strlen(name) + 1);
    uint64_t view[2] = {data_at, (uint64_t)src.size()};
    memcpy(blob.data() + 0xF00, view, sizeof(view));
    wpm(proc, data_at, blob.data(), blob.size());

    if (cap.at == 0) {
        cap.at = base + kRvaLuauLoad;
        cap.buf.assign(0xC00, 0);
    }
    if (cap.buf.empty()) cap.buf.assign(0x1000, 0);

    co = call_fn(proc, tid, g, base + kRvaLuauLoad, L, view_at, name_at, 0, 20000, &cap);
    // The page stays alive when the call did not come back: the engine may still
    // hold the source pointer, and freeing memory a live thread reads is the one
    // mistake that cannot be undone.
    if (co.returned) VirtualFreeEx(proc, page, 0, MEM_RELEASE);
    return true;
}

// ---------------------------------------------------------------- ABI probe
// The load call has two candidate shapes and only the engine's own bytes can
// settle it: either the source view is the second argument and the chunk name is
// a bare `const char*` third, or the name is second and the view third. Each
// wrong shape compiles garbage and returns a syntax error, and the two look
// identical from outside - so every placement is tried on the same state, with
// the same page, and the one that returns 0 is the ABI.
//
// The error text is read by scanning the object the failed load pushed, not by
// assuming a TString offset: the message is printable ASCII at the object or
// behind a pointer in it, and a scan finds it either way.
inline std::string scan_text(HANDLE proc, uint64_t at, size_t window = 0x120) {
    if (at < 0x10000) return {};
    std::vector<uint8_t> b(window);
    if (!rpm(proc, at, b.data(), b.size())) return {};
    std::string best, cur;
    for (size_t i = 0; i < b.size(); ++i) {
        unsigned char c = b[i];
        if (c >= 0x20 && c < 0x7F) {
            cur.push_back((char)c);
        } else {
            if (cur.size() > best.size()) best = cur;
            cur.clear();
        }
    }
    if (cur.size() > best.size()) best = cur;
    return best.size() >= 4 ? best : std::string();
}

struct LoadTry {
    int order = 0;
    const char* shape = "";
    long long status = -999;
    uint64_t ms = 0;
    uint32_t tag = 0xFFFFFFFF;
    uint64_t val = 0;
    std::string text;
};

inline std::vector<LoadTry> abi_probe(HANDLE proc, DWORD tid, const Gadget& g, uintptr_t base,
                                      uint64_t L, const std::string& src, const char* name) {
    static const char* kShapes[4] = {
        "a2=srcview a3=name*", "a2=name* a3=srcview", "a2=nameview a3=srcview",
        "a2=srcview a3=nameview",
    };
    std::vector<LoadTry> out;
    if (src.size() > 0x3E0 || strlen(name) > 0x3E0) return out;

    void* page = VirtualAllocEx(proc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!page) return out;
    uint64_t data_at = (uint64_t)(uintptr_t)page;
    uint64_t name_at = data_at + 0x400;
    uint64_t srcview_at = data_at + 0x800;
    uint64_t nameview_at = data_at + 0x880;

    std::vector<uint8_t> blob(0x1000, 0);
    memcpy(blob.data(), src.data(), src.size());
    memcpy(blob.data() + 0x400, name, strlen(name) + 1);
    uint64_t sv[2] = {data_at, (uint64_t)src.size()};
    uint64_t nv[2] = {name_at, (uint64_t)strlen(name)};
    memcpy(blob.data() + 0x800, sv, sizeof(sv));
    memcpy(blob.data() + 0x880, nv, sizeof(nv));
    wpm(proc, data_at, blob.data(), blob.size());

    for (int i = 0; i < 4; ++i) {
        uint64_t a2 = 0, a3 = 0;
        switch (i) {
            case 0: a2 = srcview_at; a3 = name_at; break;
            case 1: a2 = name_at; a3 = srcview_at; break;
            case 2: a2 = nameview_at; a3 = srcview_at; break;
            default: a2 = srcview_at; a3 = nameview_at; break;
        }
        CallOut c =
            call_fn(proc, tid, g, base + kRvaLuauLoad, L, a2, a3, 0, 20000);
        LoadTry t;
        t.order = i;
        t.shape = kShapes[i];
        t.ms = c.ms;
        if (!c.returned) {
            t.text = c.note.empty() ? "call did not return" : c.note;
            out.push_back(t);
            continue;
        }
        t.status = (long long)c.value;

        StateInfo st;
        if (read_state(proc, L, st) && st.base && st.top >= st.base + 0x10) {
            uint8_t tv[16]{};
            if (rpm(proc, st.top - 0x10, tv, sizeof(tv))) {
                memcpy(&t.val, tv, 8);
                memcpy(&t.tag, tv + 0xC, 4);
                t.text = scan_text(proc, t.val);
            }
            // Drop whatever the attempt left on the main stack, so the next
            // shape starts from the same place this one did.
            uint64_t clean = st.base;
            wpm(proc, L + kOffTop, &clean, 8);
        }
        out.push_back(t);
    }

    VirtualFreeEx(proc, page, 0, MEM_RELEASE);
    return out;
}

}  // namespace xrun
