// file: tools/dumpread.cpp — read a Crashpad minidump without a debugger
//
//   build\bin\rbxdump.exe path\to\report.dmp
//
// The client dies with a silent process exit and no Application Error event,
// because Roblox's own Crashpad handler catches the exception first. The dump
// it writes still carries the exception record, the crashing thread's context
// and its stack, so this prints the three facts that matter: the exception code,
// the address that faulted resolved against the dump's module list, and the
// return addresses on the stack - which is what identifies the caller when the
// fault itself lands in system code.
//
// Only the streams that are needed are parsed: module list, exception, and the
// memory-64 list (Crashpad uses full-memory dumps).

#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

namespace {

constexpr uint32_t kSig = 0x504D444DU;  // 'MDMP'
constexpr uint32_t kThreadList = 3;
constexpr uint32_t kModuleList = 4;
constexpr uint32_t kException = 6;
constexpr uint32_t kMemory64List = 9;

struct Dir {
    uint32_t type = 0;
    uint32_t size = 0;
    uint32_t rva = 0;
};

struct Module {
    uint64_t base = 0;
    uint32_t size = 0;
    std::wstring name;
};

struct Mem64 {
    uint64_t start = 0;
    uint64_t size = 0;
    uint64_t rva = 0;
};

class Dump {
public:
    std::vector<uint8_t> d;

    bool load(const wchar_t* path) {
        FILE* f = nullptr;
        if (_wfopen_s(&f, path, L"rb") != 0 || !f) return false;
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (n <= 0) {
            fclose(f);
            return false;
        }
        d.resize((size_t)n);
        size_t got = fread(d.data(), 1, d.size(), f);
        fclose(f);
        d.resize(got);
        return got > 128;
    }

    template <typename T>
    bool at(uint32_t rva, T& out) const {
        if ((size_t)rva + sizeof(T) > d.size()) return false;
        memcpy(&out, d.data() + rva, sizeof(T));
        return true;
    }

    const uint8_t* ptr(uint32_t rva, size_t n) const {
        if ((size_t)rva + n > d.size()) return nullptr;
        return d.data() + rva;
    }
};

std::wstring read_md_string(const Dump& dump, uint32_t rva) {
    uint32_t len = 0;
    if (!dump.at(rva, len)) return L"";
    if (len == 0 || len > 4096) return L"";
    const uint8_t* p = dump.ptr(rva + 4, len);
    if (!p) return L"";
    return std::wstring(reinterpret_cast<const wchar_t*>(p), len / sizeof(wchar_t));
}

std::wstring leaf_of(const std::wstring& path) {
    size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? path : path.substr(slash + 1);
}

const char* exception_name(uint32_t code) {
    switch (code) {
        case 0xC0000005: return "ACCESS_VIOLATION";
        case 0xC000001D: return "ILLEGAL_INSTRUCTION";
        case 0xC0000025: return "NONCONTINUABLE_EXCEPTION";
        case 0xC0000094: return "INTEGER_DIVIDE_BY_ZERO";
        case 0xC00000FD: return "STACK_OVERFLOW";
        case 0xC0000409: return "STACK_BUFFER_OVERRUN / __fastfail";
        case 0xC0000420: return "ASSERTION_FAILURE";
        case 0x80000003: return "BREAKPOINT";
        case 0xE06D7363: return "__cxa_throw (C++ exception)";
        default: return "?";
    }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        wprintf(L"usage: rbxdump <dump.dmp>\n");
        return 2;
    }

    Dump dump;
    if (!dump.load(argv[1])) {
        wprintf(L"cannot read %ls\n", argv[1]);
        return 1;
    }

    struct Header {
        uint32_t sig;
        uint32_t version;
        uint32_t streams;
        uint32_t dir_rva;
        uint32_t checksum;
        uint32_t timestamp;
        uint64_t flags;
    } h{};
    if (!dump.at(0, h) || h.sig != kSig) {
        wprintf(L"not a minidump\n");
        return 1;
    }

    std::vector<Module> modules;
    std::vector<Mem64> mem;
    uint32_t exc_thread = 0;
    uint32_t exc_code = 0;
    uint64_t exc_addr = 0;
    uint64_t exc_info[15]{};
    uint32_t exc_params = 0;
    uint32_t ctx_rva = 0;

    for (uint32_t i = 0; i < h.streams; ++i) {
        Dir dir{};
        if (!dump.at(h.dir_rva + i * 12, dir)) break;
        if (dir.type == kException) {
            struct Rec {
                uint32_t code;
                uint32_t flags;
                uint64_t record;
                uint64_t address;
                uint32_t params;
                uint32_t unused;
                uint64_t info[15];
            } r{};
            struct Stream {
                uint32_t thread_id;
                uint32_t alignment;
                Rec rec;
                uint32_t ctx_size;
                uint32_t ctx_rva;
            } s{};
            if (dump.at(dir.rva, s)) {
                exc_thread = s.thread_id;
                exc_code = s.rec.code;
                exc_addr = s.rec.address;
                exc_params = s.rec.params;
                memcpy(exc_info, s.rec.info, sizeof(exc_info));
                ctx_rva = s.ctx_rva;
            }
        } else if (dir.type == kModuleList) {
            uint32_t count = 0;
            if (!dump.at(dir.rva, count)) continue;
            for (uint32_t m = 0; m < count && m < 4096; ++m) {
                struct Raw {
                    uint64_t base;
                    uint32_t size;
                    uint32_t checksum;
                    uint32_t stamp;
                    uint32_t name_rva;
                } rm{};
                if (!dump.at(dir.rva + 4 + m * 108, rm)) break;
                Module mod;
                mod.base = rm.base;
                mod.size = rm.size;
                mod.name = leaf_of(read_md_string(dump, rm.name_rva));
                modules.push_back(std::move(mod));
            }
        } else if (dir.type == kMemory64List) {
            uint64_t count = 0, base_rva = 0;
            if (!dump.at(dir.rva, count) || !dump.at(dir.rva + 8, base_rva)) continue;
            if (count > 100000) continue;
            for (uint64_t m = 0; m < count; ++m) {
                struct Raw {
                    uint64_t start;
                    uint64_t size;
                } rm{};
                if (!dump.at(dir.rva + 16 + (uint32_t)m * 16, rm)) break;
                Mem64 md;
                md.start = rm.start;
                md.size = rm.size;
                md.rva = base_rva;  // BaseRva walks forward as ranges are laid out
                base_rva += rm.size;
                mem.push_back(md);
            }
        }
    }

    if (modules.empty()) modules.push_back({0, 0, L""});
    std::sort(modules.begin(), modules.end(),
              [](const Module& a, const Module& b) { return a.base < b.base; });

    auto resolve = [&](uint64_t a) -> std::wstring {
        for (const auto& m : modules) {
            if (a >= m.base && a < m.base + m.size) {
                wchar_t buf[160];
                swprintf_s(buf, L"%ls!0x%llX", m.name.c_str(),
                           (unsigned long long)(a - m.base));
                return buf;
            }
        }
        wchar_t buf[64];
        swprintf_s(buf, L"<not a module> 0x%llX", (unsigned long long)a);
        return buf;
    };

    wprintf(L"dump      %ls\n", argv[1]);
    wprintf(L"exception 0x%08X  %hs\n", exc_code, exception_name(exc_code));
    wprintf(L"fault     %ls\n", resolve(exc_addr).c_str());
    wprintf(L"thread    %lu\n", (unsigned long)exc_thread);
    if (exc_params) {
        wprintf(L"params    %lu:", (unsigned long)exc_params);
        for (uint32_t i = 0; i < exc_params && i < 15; ++i) {
            wprintf(L" 0x%llX", (unsigned long long)exc_info[i]);
        }
        wprintf(L"\n");
        if (exc_code == 0xC0000409 && exc_params >= 1) {
            static const char* kFast[] = {
                "LEGACY_GS_VIOLATION", "VTGUARD_CHECK_FAILURE", "STACK_COOKIE_CHECK_FAILURE",
                "CORRUPT_LIST_ENTRY",  "INCORRECT_STACK",       "INVALID_ARG",
                "GS_COOKIE_INIT",      "FATAL_APP_EXIT",       "RANGE_CHECK_FAILURE",
                "UNSAFE_REGION_ACCESS", "INVALID_FUNCTION_POINTER", "STACK_COOKIE_CHECK",
            };
            uint64_t sub = exc_info[0];
            wprintf(L"failfast  %llu  %hs\n", (unsigned long long)sub,
                    sub < _countof(kFast) ? kFast[sub] : "?");
        }
    }

    // Module list, largest first: the interesting rows are the ones that are not
    // Windows DLLs.
    wprintf(L"\nmodules containing the fault, plus every non-system module:\n");
    for (const auto& m : modules) {
        if (m.base == 0) continue;
        bool hit = exc_addr >= m.base && exc_addr < m.base + m.size;
        bool system = !m.name.empty() && m.name[0] == L'\\';
        if (!hit && system) continue;
        wprintf(L"  %016llX +0x%08X  %ls%ls\n", (unsigned long long)m.base, m.size,
                m.name.c_str(), hit ? L"   <= fault" : L"");
    }

    if (!ctx_rva) {
        wprintf(L"\nno thread context in the dump\n");
        return 0;
    }

    struct Ctx {
        uint64_t p1[6];      // P1Home..P6Home
        uint32_t context_flags;
        uint32_t mx_csr;
        uint16_t cs, ds, es, fs, gs, ss;
        uint32_t eflags;
        uint64_t dr0, dr1, dr2, dr3, dr6, dr7;
        uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi;
        uint64_t r8, r9, r10, r11, r12, r13, r14, r15;
        uint64_t rip;
    } ctx{};
    if (!dump.at(ctx_rva, ctx)) {
        wprintf(L"thread context unreadable\n");
        return 0;
    }
    wprintf(L"\nrip %016llX  %ls\n", (unsigned long long)ctx.rip, resolve(ctx.rip).c_str());
    wprintf(L"rsp %016llX  rbp %016llX\n", (unsigned long long)ctx.rsp,
            (unsigned long long)ctx.rbp);

    // Walk the stack bytes out of the memory-64 ranges and print the first two
    // pages of plausible return addresses.
    const Mem64* range = nullptr;
    for (const auto& m : mem) {
        if (ctx.rsp >= m.start && ctx.rsp < m.start + m.size) {
            range = &m;
            break;
        }
    }
    if (!range) {
        wprintf(L"stack range for rsp not present in the dump\n");
        return 0;
    }
    uint64_t at = range->rva + (ctx.rsp - range->start);
    size_t avail = (size_t)(range->size - (ctx.rsp - range->start));
    size_t bytes = avail < 0x800 ? avail : 0x800;
    const uint8_t* raw = dump.ptr((uint32_t)at, bytes);
    if (!raw) {
        wprintf(L"stack bytes unreadable\n");
        return 0;
    }
    wprintf(L"\nreturn addresses on the stack (nearest first):\n");
    int shown = 0;
    for (size_t off = 0; off + 8 <= bytes && shown < 20; off += 8) {
        uint64_t v = 0;
        memcpy(&v, raw + off, 8);
        if (v < 0x10000) continue;
        for (const auto& m : modules) {
            if (v >= m.base && v < m.base + m.size) {
                wprintf(L"  +0x%03zX  %016llX  %ls\n", off, (unsigned long long)v,
                        resolve(v).c_str());
                ++shown;
                break;
            }
        }
    }
    return 0;
}
