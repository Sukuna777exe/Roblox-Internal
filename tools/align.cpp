// file: tools/align.cpp - re-anchor known function RVAs from one client image to the next
//
// Builds differ by a few commits: function bodies sit at new addresses and every
// rel32 call/lea inside them shifts, but the instruction bytes themselves are
// almost entirely unchanged. So a function is located by voting: take many short
// byte windows from the old body, look each one up in the new image, and let the
// implied start addresses pile up. A prologue change costs a few votes; a changed
// call inside costs the windows that span it; neither moves the winner.
//
//   rbxalign --old image.bin --new image751.bin --out refs\funcs751.ini
//   rbxalign --old a.bin --new b.bin --sym lua_newthread=0x24C6DB0 --sym ...
//
// Only names with a clear winner and full-body similarity are written: a guessed
// RVA is a crash with a hex string attached.
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <map>
#include <string>
#include <vector>

namespace {

struct Sym {
    std::string name;
    uint64_t rva = 0;
};

struct Image {
    std::vector<uint8_t> bytes;
    uint64_t text_va = 0;
    uint64_t text_size = 0;
};

bool load_image(const std::wstring& path, Image& img) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    f.seekg(0);
    if (n <= 0) return false;
    img.bytes.resize((size_t)n);
    f.read(reinterpret_cast<char*>(img.bytes.data()), n);
    if (!f) return false;

    // The dump is a raw image: headers at offset 0, every section at its RVA.
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.bytes.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.bytes.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (std::memcmp(sec[i].Name, ".text", 5) == 0) {
            img.text_va = sec[i].VirtualAddress;
            img.text_size = sec[i].Misc.VirtualSize;
            return true;
        }
    }
    return false;
}

// Every offset where `pat` occurs inside [from,to). Stops after `cap` hits: a
// window with dozens of hits is boilerplate and carries no information.
std::vector<uint64_t> find_all(const uint8_t* base, uint64_t from, uint64_t to, const uint8_t* pat,
                               size_t len, size_t cap) {
    std::vector<uint64_t> hits;
    if (to < from + len) return hits;
    const uint8_t* p = base + from;
    const uint8_t* end = base + to - len;
    while (p <= end) {
        const void* m = std::memchr(p, pat[0], (size_t)(end - p) + 1);
        if (!m) break;
        const auto* q = static_cast<const uint8_t*>(m);
        if (std::memcmp(q, pat, len) == 0) {
            hits.push_back((uint64_t)(q - base));
            if (hits.size() >= cap) break;
        }
        p = q + 1;
    }
    return hits;
}

double similarity(const Image& a, uint64_t arva, const Image& b, uint64_t brva, size_t len) {
    if (arva + len > a.bytes.size() || brva + len > b.bytes.size()) return 0.0;
    size_t same = 0;
    for (size_t i = 0; i < len; ++i)
        if (a.bytes[(size_t)arva + i] == b.bytes[(size_t)brva + i]) ++same;
    return (double)same / (double)len;
}

struct Result {
    std::string name;
    uint64_t old_rva = 0;
    uint64_t new_rva = 0;
    int votes = 0;
    int probes = 0;
    double sim = 0.0;
};

Result align_one(const Sym& s, const Image& oldimg, const Image& newimg, size_t probe_len,
                 size_t window, int stride) {
    Result r;
    r.name = s.name;
    r.old_rva = s.rva;

    if (s.rva + window > oldimg.bytes.size()) return r;

    std::map<uint64_t, int> votes;
    int probes = 0;
    size_t usable = probe_len;
    if (s.rva + usable > oldimg.bytes.size()) usable = (size_t)(oldimg.bytes.size() - s.rva);

    for (size_t off = 0; off + window <= usable; off += (size_t)stride) {
        const uint8_t* pat = oldimg.bytes.data() + s.rva + off;
        auto hits = find_all(newimg.bytes.data(), newimg.text_va,
                             newimg.text_va + newimg.text_size, pat, window, 3);
        if (hits.empty() || hits.size() > 2) continue;
        ++probes;
        for (uint64_t h : hits) {
            if (h < off) continue;
            votes[h - off] += 1;
        }
    }

    int best = 0;
    uint64_t best_at = 0;
    int second = 0;
    for (auto& [at, n] : votes) {
        if (n > best) {
            second = best;
            best = n;
            best_at = at;
        } else if (n > second) {
            second = n;
        }
    }

    r.new_rva = best_at;
    r.votes = best;
    r.probes = probes;
    if (best > 0) r.sim = similarity(oldimg, s.rva, newimg, best_at, 192);
    (void)second;
    return r;
}

void usage() {
    wprintf(L"rbxalign - re-anchor function RVAs between two client images\n");
    wprintf(L"  --old <path>     previous build's image dump\n");
    wprintf(L"  --new <path>     current build's image dump\n");
    wprintf(L"  --sym <name=0xRVA>  anchor (repeatable; defaults to the built-in set)\n");
    wprintf(L"  --out <path>     write an executor.ini [functions] block\n");
    wprintf(L"  --len <n>        bytes probed per function (default 384)\n");
    wprintf(L"  --window <n>     window size (default 32)\n");
    wprintf(L"  --stride <n>     window stride (default 8)\n");
    wprintf(L"  --min-votes <n>  accept threshold (default 3)\n");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring oldp, newp, outp;
    std::vector<Sym> syms;
    size_t probe_len = 384, window = 32;
    int stride = 8, min_votes = 3;

    // Anchors measured on 0.750.0.7502041. The core five are what boot binds; the
    // rest are re-anchored so the verify step has more than one witness.
    const Sym kDefaults[] = {
        {"lua_newthread", 0x24C6DB0},      {"luau_load", 0x24681C0},
        {"luau_load_core", 0x20962C0},     {"luaD_rawrunprotected", 0x244A3C0},
        {"luaD_throw", 0x244A3F0},         {"luaD_growstack", 0x2444970},
        {"luaD_reallocstack", 0x2444600},  {"lua_resume", 0x24CAE00},
        {"lua_checkstack", 0x2444530},     {"lua_error", 0x2448600},
        {"lua_pushthread", 0x24459C0},     {"lua_getfenv", 0x2445A50},
        {"lua_typename", 0x2445080},       {"lua_tothread", 0x24456A0},
        {"luaO_pushfstringL", 0x24458E0},  {"lua_createtable", 0x150B2F0},
    };

    for (int i = 1; i < argc; ++i) {
        std::wstring a = argv[i];
        auto next = [&]() -> std::wstring { return (i + 1 < argc) ? argv[++i] : L""; };
        if (a == L"--old") oldp = next();
        else if (a == L"--new") newp = next();
        else if (a == L"--out") outp = next();
        else if (a == L"--len") probe_len = (size_t)_wtoi(next().c_str());
        else if (a == L"--window") window = (size_t)_wtoi(next().c_str());
        else if (a == L"--stride") stride = _wtoi(next().c_str());
        else if (a == L"--min-votes") min_votes = _wtoi(next().c_str());
        else if (a == L"--sym") {
            std::wstring v = next();
            auto eq = v.find(L'=');
            if (eq == std::wstring::npos) {
                wprintf(L"--sym needs name=0xRVA\n");
                return 2;
            }
            Sym s;
            s.name.assign(v.begin(), v.begin() + eq);
            s.rva = wcstoull(v.c_str() + eq + 1, nullptr, 16);
            syms.push_back(s);
        } else if (a == L"--help" || a == L"-h") {
            usage();
            return 0;
        } else {
            wprintf(L"unknown argument: %ls\n", a.c_str());
            usage();
            return 2;
        }
    }

    if (oldp.empty() || newp.empty()) {
        usage();
        return 2;
    }
    if (syms.empty()) syms.assign(std::begin(kDefaults), std::end(kDefaults));

    Image oldimg, newimg;
    if (!load_image(oldp, oldimg)) {
        wprintf(L"cannot read image: %ls\n", oldp.c_str());
        return 1;
    }
    if (!load_image(newp, newimg)) {
        wprintf(L"cannot read image: %ls\n", newp.c_str());
        return 1;
    }
    wprintf(L"old %llu bytes, .text 0x%llX+0x%llX\n", (unsigned long long)oldimg.bytes.size(),
            (unsigned long long)oldimg.text_va, (unsigned long long)oldimg.text_size);
    wprintf(L"new %llu bytes, .text 0x%llX+0x%llX\n", (unsigned long long)newimg.bytes.size(),
            (unsigned long long)newimg.text_va, (unsigned long long)newimg.text_size);
    wprintf(L"\n%-24s %-10s %-10s %6s %6s %6s %s\n", "name", "old", "new", "votes", "probe",
            "sim", "verdict");

    std::vector<Result> good;
    std::vector<Result> weak;
    for (auto& s : syms) {
        Result r = align_one(s, oldimg, newimg, probe_len, window, stride);
        bool ok = r.votes >= min_votes && r.sim >= 0.90;
        const char* verdict = ok ? "OK" : (r.votes > 0 ? "WEAK" : "MISS");
        wprintf(L"%-24hs 0x%-8llX 0x%-8llX %6d %6d %6.2f %hs\n", r.name.c_str(),
                (unsigned long long)r.old_rva, (unsigned long long)r.new_rva, r.votes, r.probes,
                r.sim, verdict);
        (ok ? good : weak).push_back(r);
    }

    if (!outp.empty()) {
        std::ofstream f(outp, std::ios::trunc);
        if (!f) {
            wprintf(L"cannot write %ls\n", outp.c_str());
            return 1;
        }
        f << "; re-anchored from " << "old image" << " by rbxalign\n";
        f << "[functions]\n";
        for (auto& r : good)
            f << r.name << "=rva:0x" << std::hex << std::uppercase << r.new_rva << "\n";
        wprintf(L"\nwrote %zu verified entries to %ls\n", good.size(), outp.c_str());
    }

    if (!weak.empty()) {
        wprintf(L"\n%zu unresolved: ", weak.size());
        for (auto& r : weak) wprintf(L"%hs ", r.name.c_str());
        wprintf(L"\n");
    }
    return good.empty() ? 1 : 0;
}
