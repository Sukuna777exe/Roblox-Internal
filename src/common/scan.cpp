// file: src/common/scan.cpp — implementation of module/export/pattern resolution
#include "common/scan.hpp"

#include "common/log.hpp"

#include <windows.h>

#include <atomic>
#include <cctype>
#include <cstring>
#include <cwctype>
#include <mutex>
#include <new>
#include <tlhelp32.h>
#include <unordered_map>

namespace rbx::scan {
namespace {

bool iequal(std::wstring_view a, std::wstring_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::towlower(a[i]) != std::towlower(b[i])) return false;
    }
    return true;
}

std::wstring stem_of(std::wstring_view leaf) {
    auto dot = leaf.find_last_of(L'.');
    return std::wstring(leaf.substr(0, dot));
}

bool ident_boundary(const char* name, size_t pos, size_t len) {
    unsigned char left = pos == 0 ? 0 : (unsigned char)name[pos - 1];
    unsigned char right = (unsigned char)name[pos + len];
    auto word = [](unsigned char c) { return std::isalnum(c) || c == '_'; };
    return !word(left) && !word(right);
}

struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;
};

int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

std::optional<Pattern> parse_pattern(std::string_view sig) {
    Pattern p;
    size_t i = 0;
    while (i < sig.size()) {
        while (i < sig.size() && std::isspace((unsigned char)sig[i])) ++i;
        if (i >= sig.size()) break;
        size_t j = i;
        while (j < sig.size() && !std::isspace((unsigned char)sig[j])) ++j;
        std::string_view tok = sig.substr(i, j - i);
        i = j;
        if (tok == "?" || tok == "??") {
            p.bytes.push_back(0);
            p.mask.push_back(0);
            continue;
        }
        if (tok.size() != 2) return std::nullopt;
        int hi = hex_digit(tok[0]);
        int lo = hex_digit(tok[1]);
        if (hi < 0 || lo < 0) return std::nullopt;
        p.bytes.push_back((uint8_t)((hi << 4) | lo));
        p.mask.push_back(0xFF);
    }
    if (p.bytes.empty()) return std::nullopt;
    return p;
}

}  // namespace

namespace {

// One snapshot, taken on demand. Kept separate from modules() so refresh can
// build the replacement without holding the lock across a kernel call.
std::vector<Module> snapshot_modules() {
    std::vector<Module> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32,
                                           GetCurrentProcessId());
    if (snap == INVALID_HANDLE_VALUE) return out;

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            Module m;
            m.base = me.hModule;
            m.size = me.modBaseSize;
            m.path = me.szExePath;
            m.leaf = me.szModule;
            out.push_back(std::move(m));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

// Parsed export table, one entry per module base. The old code re-walked the
// whole name table on every lookup, which is O(symbols x modules x exports) --
// on a client with ~150 modules and a 40-symbol bind that is tens of millions of
// string comparisons and the reason boot appeared to hang.
struct ExportIndex {
    std::unordered_map<std::string, uintptr_t> exact;
    std::vector<std::string> names;  // insertion order, for the substring fallback
};

// A manually mapped image never runs namespace-scope dynamic initializers. A
// zero-filled std::vector happens to be a valid empty vector; a zero-filled
// std::unordered_map is not a valid empty map - its bucket array and size were
// never constructed, and the first insert walks a null header. Everything with a
// real constructor lives behind this accessor so the compiler's thread-safe
// first-use guard builds it instead of the (never-run) CRT init.
struct Caches {
    std::mutex mod_mu;
    std::vector<Module> mods;
    bool mods_ready = false;
    std::mutex exp_mu;
    std::unordered_map<uintptr_t, ExportIndex> exports;
};

// A function-local `static Caches c;` compiles into a call to the CRT's
// thread-safe-static guard (_Init_thread_mutex), which a manually mapped image
// never initializes - the first call jumps through a null guard pointer and the
// client dies inside our own frame. Constant-initialized storage plus an atomic
// tri-state flag constructs the object explicitly, with no CRT help at all.
alignas(Caches) unsigned char g_caches_storage[sizeof(Caches)];
std::atomic<int> g_caches_state{0};  // 0 empty, 1 building, 2 ready

Caches& caches() {
    int s = g_caches_state.load(std::memory_order_acquire);
    if (s != 2) {
        int expected = 0;
        if (g_caches_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            new (g_caches_storage) Caches();
            g_caches_state.store(2, std::memory_order_release);
        } else {
            while (g_caches_state.load(std::memory_order_acquire) != 2) YieldProcessor();
        }
    }
    return *reinterpret_cast<Caches*>(g_caches_storage);
}

ExportIndex build_exports(const Module& m) {
    ExportIndex idx;
    auto base = reinterpret_cast<uint8_t*>(m.base);
    if (!base) return idx;

    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return idx;

    auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return idx;

    auto& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || !dir.Size) return idx;

    auto exp = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base + dir.VirtualAddress);
    auto names = reinterpret_cast<DWORD*>(base + exp->AddressOfNames);
    auto ordinals = reinterpret_cast<WORD*>(base + exp->AddressOfNameOrdinals);
    auto funcs = reinterpret_cast<DWORD*>(base + exp->AddressOfFunctions);

    auto usable = [&](DWORD rva) {
        if (!rva || rva >= m.size) return false;
        if (rva >= dir.VirtualAddress && rva < dir.VirtualAddress + dir.Size) return false;
        return true;
    };

    idx.names.reserve(exp->NumberOfNames);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        auto name = reinterpret_cast<const char*>(base + names[i]);
        if (!name) continue;
        DWORD rva = funcs[ordinals[i]];
        if (!usable(rva)) continue;
        idx.exact.emplace(name, reinterpret_cast<uintptr_t>(base) + rva);
        idx.names.emplace_back(name);
    }
    return idx;
}

}  // namespace

std::vector<Module> modules() {
    Caches& c = caches();
    std::lock_guard lk(c.mod_mu);
    if (!c.mods_ready) {
        c.mods = snapshot_modules();
        c.mods_ready = true;
    }
    return c.mods;
}

void refresh_modules() {
    auto fresh = snapshot_modules();
    Caches& c = caches();
    {
        std::lock_guard lk(c.mod_mu);
        c.mods = std::move(fresh);
        c.mods_ready = true;
    }
    // A reloaded module can reuse its old base address, so stale export entries
    // are not merely useless, they are wrong. Drop the whole table.
    std::lock_guard lk(c.exp_mu);
    c.exports.clear();
}

std::optional<Module> find(std::wstring_view name) {
    std::wstring want(name);
    bool has_ext = want.find(L'.') != std::wstring::npos;
    for (auto& m : modules()) {
        if (iequal(m.leaf, want)) return m;
        if (!has_ext && iequal(stem_of(m.leaf), want)) return m;
    }
    return std::nullopt;
}

std::optional<Module> host() {
    HMODULE base = GetModuleHandleW(nullptr);
    if (!base) return std::nullopt;

    wchar_t path[MAX_PATH]{};
    DWORD n = GetModuleFileNameW(base, path, MAX_PATH);
    if (!n) return std::nullopt;

    Module m;
    m.base = base;
    m.path.assign(path, n);
    auto slash = m.path.find_last_of(L"\\/");
    m.leaf = slash == std::wstring::npos ? m.path : m.path.substr(slash + 1);

    auto dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
    if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
        auto nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(reinterpret_cast<uint8_t*>(base) + dos->e_lfanew);
        if (nt->Signature == IMAGE_NT_SIGNATURE) m.size = nt->OptionalHeader.SizeOfImage;
    }
    if (!m.size) m.size = 0x1000;
    return m;
}

bool readable(uintptr_t address, size_t size) {    uintptr_t end = address + size;
    if (end < address) return false;
    uintptr_t p = address;
    while (p < end) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((LPCVOID)p, &mbi, sizeof(mbi))) return false;
        if (mbi.State != MEM_COMMIT) return false;
        if (mbi.Protect == PAGE_NOACCESS || (mbi.Protect & PAGE_GUARD)) return false;
        uintptr_t region_end = (uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (region_end <= p) return false;
        p = region_end;
    }
    return true;
}

std::optional<uintptr_t> export_contains(const Module& m, std::string_view needle) {
    if (!m.base) return std::nullopt;

    const ExportIndex* idx = nullptr;
    {
        Caches& c = caches();
        std::lock_guard lk(c.exp_mu);
        auto it = c.exports.find(reinterpret_cast<uintptr_t>(m.base));
        if (it == c.exports.end()) {
            it = c.exports.emplace(reinterpret_cast<uintptr_t>(m.base), build_exports(m)).first;
        }
        idx = &it->second;
    }
    if (idx->names.empty()) return std::nullopt;

    // Exact hit: the overwhelmingly common case, and one hash lookup.
    auto exact = idx->exact.find(std::string(needle));
    if (exact != idx->exact.end()) return exact->second;

    // Substring fallback for mangled names, on an identifier boundary.
    for (const auto& name : idx->names) {
        std::string_view sv(name);
        size_t pos = 0;
        while ((pos = sv.find(needle, pos)) != std::string_view::npos) {
            if (ident_boundary(name.c_str(), pos, needle.size())) {
                auto hit = idx->exact.find(name);
                if (hit != idx->exact.end()) return hit->second;
                break;
            }
            ++pos;
        }
    }
    return std::nullopt;
}

std::optional<uintptr_t> pattern(const Module& m, std::string_view sig) {
    auto parsed = parse_pattern(sig);
    if (!parsed) {
        log::write("scan: bad pattern '%s'", std::string(sig).c_str());
        return std::nullopt;
    }
    const auto& bytes = parsed->bytes;
    const auto& mask = parsed->mask;

    size_t anchor = 0;
    while (anchor < mask.size() && !mask[anchor]) ++anchor;
    if (anchor == mask.size()) return std::nullopt;

    uintptr_t base = reinterpret_cast<uintptr_t>(m.base);
    uintptr_t limit = base + m.size;
    uintptr_t p = base;

    while (p < limit) {
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQuery((LPCVOID)p, &mbi, sizeof(mbi))) break;
        uintptr_t region = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        uintptr_t region_end = region + mbi.RegionSize;
        if (region_end <= p) break;

        bool committed = mbi.State == MEM_COMMIT;
        bool readable_prot = mbi.Protect != PAGE_NOACCESS && !(mbi.Protect & PAGE_GUARD);
        if (committed && readable_prot) {
            uintptr_t start = p;
            uintptr_t stop = region_end > limit ? limit : region_end;
            if (stop >= start + bytes.size()) {
                uintptr_t q = start;
                while (q + bytes.size() <= stop) {
                    size_t avail = (size_t)(stop - q - bytes.size() + 1);
                    auto hit = static_cast<const uint8_t*>(
                        std::memchr(reinterpret_cast<const void*>(q + anchor), bytes[anchor], avail));
                    if (!hit) break;
                    uintptr_t match = reinterpret_cast<uintptr_t>(hit) - anchor;
                    bool ok = true;
                    auto ptr = reinterpret_cast<const uint8_t*>(match);
                    for (size_t k = 0; k < bytes.size(); ++k) {
                        if (mask[k] && ptr[k] != bytes[k]) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok && readable(match, bytes.size())) return match;
                    q = reinterpret_cast<uintptr_t>(hit) + 1;
                }
            }
        }
        p = region_end;
    }
    return std::nullopt;
}

}  // namespace rbx::scan
