// file: tools/find.cpp - locate one function from a reference build inside a
// client image dump
//
// The client links Luau statically, so its lua_* functions have no symbol and,
// on this build, most code pages are ciphertext in a single snapshot. What is
// available is a reference build of the same library compiled with the same
// code generator: a local Luau.VM.dll whose lua_checkstack differs from the
// client's only where a struct offset moved (verified byte-for-byte otherwise).
//
// So: take the function's bytes from the reference DLL, and search the client
// .text for windows that match except at the handful of places where the client
// patch level changed an immediate or a displacement. Exact search cannot do
// that, so the tool searches for several short exact grams (which never land on
// a relocation), then scores the full window around each hit.
//
//   rbxfind <ref.dll> <image> <rva-hex> [len] [--min 0.80] [--top 5]
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

struct Section {
    uint32_t va = 0, vsize = 0, raw = 0, rawsize = 0;
};

struct PeImage {
    std::vector<uint8_t> bytes;  // virtual layout, index == rva
    std::vector<Section> sections;
};

bool load_mapped(const std::wstring& path, PeImage& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    size_t n = (size_t)f.tellg();
    f.seekg(0);
    std::vector<uint8_t> raw(n);
    f.read(reinterpret_cast<char*>(raw.data()), (std::streamsize)n);
    if (!f) return false;

    auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(raw.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(raw.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;

    out.bytes.assign(nt->OptionalHeader.SizeOfImage, 0);
    size_t hdr = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, raw.size());
    std::memcpy(out.bytes.data(), raw.data(), hdr);

    const auto* sec = IMAGE_FIRST_SECTION(nt);
    for (int i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        Section s;
        s.va = sec[i].VirtualAddress;
        s.vsize = sec[i].Misc.VirtualSize;
        s.raw = sec[i].PointerToRawData;
        s.rawsize = sec[i].SizeOfRawData;
        out.sections.push_back(s);
        if (s.raw + s.rawsize > raw.size() || s.va + s.vsize > out.bytes.size()) continue;
        std::memcpy(out.bytes.data() + s.va, raw.data() + s.raw,
                    std::min<size_t>(s.vsize, s.rawsize));
    }
    return true;
}

struct Image {
    std::vector<uint8_t> b;
    uint64_t text_va = 0, text_size = 0;
};

bool load_raw(const std::wstring& path, Image& img) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    std::streamoff n = f.tellg();
    f.seekg(0);
    img.b.resize((size_t)n);
    f.read(reinterpret_cast<char*>(img.b.data()), n);
    if (!f) return false;
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(img.b.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(img.b.data() + dos->e_lfanew);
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

// Linear substring search; memchr for the anchor byte keeps this near memcpy
// speed on a 170 MB image.
std::vector<size_t> find_all(const uint8_t* hay, size_t hayLen, const uint8_t* needle,
                             size_t needleLen, size_t limit) {
    std::vector<size_t> hits;
    if (needleLen == 0 || hayLen < needleLen) return hits;
    const uint8_t* p = hay;
    size_t left = hayLen;
    while (left >= needleLen) {
        const uint8_t* c = static_cast<const uint8_t*>(
            std::memchr(p, needle[0], left - needleLen + 1));
        if (!c) break;
        if (std::memcmp(c, needle, needleLen) == 0) {
            hits.push_back((size_t)(c - hay));
            if (hits.size() >= limit) break;
        }
        size_t adv = (size_t)(c - p) + 1;
        p += adv;
        left -= adv;
    }
    return hits;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 4) {
        wprintf(L"usage: rbxfind <ref.dll> <image> <rva-hex> [len] [--min 0.80] [--top 5]\n");
        return 2;
    }
    std::wstring refPath = argv[1], imgPath = argv[2];
    uint64_t rva = wcstoull(argv[3], nullptr, 16);
    size_t len = 64;
    double minScore = 0.80;
    int top = 5;
    for (int i = 4; i < argc; ++i) {
        std::wstring a = argv[i];
        if (a == L"--min" && i + 1 < argc) minScore = _wtof(argv[++i]);
        else if (a == L"--top" && i + 1 < argc) top = _wtoi(argv[++i]);
        else if (!a.empty() && a[0] != L'-') len = (size_t)_wtoi(a.c_str());
    }
    if (len < 24) len = 24;

    // Coverage mode: <image> coverage. Hyperion leaves a page decrypted only
    // around the time it executes, so this map says which 4 KB windows a dump
    // actually holds, and whether a merge pass is worth it.
    if (!refPath.empty() && imgPath == L"coverage") {
        Image cov;
        if (!load_raw(refPath, cov)) {
            wprintf(L"cannot read %ls\n", refPath.c_str());
            return 1;
        }
        uint64_t end = cov.text_va + cov.text_size;
        if (end > cov.b.size()) end = cov.b.size();
        const size_t kPage = 0x1000, kSpan = 1 << 20;
        size_t spanPages = 0, spanPlain = 0;
        wprintf(L"span          plain/pages\n");
        for (uint64_t a = cov.text_va; a + kPage <= end; a += kPage) {
            int high = 0;
            for (size_t i = 0; i < kPage; ++i)
                if (cov.b[(size_t)a + i] >= 0x80) ++high;
            ++spanPages;
            // Same rule as the merge: decrypted code sits near 40% high bytes,
            // ciphertext near 50%, empty pages near 0%.
            if (high >= 1180 && high <= 2020) ++spanPlain;
            if ((a + kPage) % kSpan == 0) {
                wprintf(L"0x%08llX   %4zu/%4zu\n", (unsigned long long)(a + kPage - kSpan),
                        spanPlain, spanPages);
                spanPages = spanPlain = 0;
            }
        }
        if (spanPages) wprintf(L"tail       %4zu/%4zu\n", spanPlain, spanPages);
        return 0;
    }

    PeImage ref;
    if (!load_mapped(refPath, ref)) {
        wprintf(L"cannot read reference image %ls\n", refPath.c_str());
        return 1;
    }
    if (rva + len > ref.bytes.size()) {
        wprintf(L"reference rva out of range\n");
        return 1;
    }
    Image img;
    if (!load_raw(imgPath, img)) {
        wprintf(L"cannot read client image %ls\n", imgPath.c_str());
        return 1;
    }
    uint64_t from = img.text_va;
    uint64_t to = img.text_va + img.text_size;
    if (to > img.b.size()) to = img.b.size();
    if (to < from + len) {
        wprintf(L"client .text too small\n");
        return 1;
    }

    const uint8_t* pat = ref.bytes.data() + rva;
    wprintf(L"reference 0x%llX len %zu, scanning %llu MB of .text\n", (unsigned long long)rva, len,
            (unsigned long long)(to - from) / (1024 * 1024));

    struct Cand {
        size_t at;
        double score;
    };
    std::vector<Cand> cands;

    // Every 8-byte gram in the pattern is a potential anchor. Displacements make
    // some of them useless (they differ in the client), so each is tried and the
    // ones with the fewest hits win the right to be scored.
    for (size_t g = 0; g + 8 <= len && g < 40; g += 4) {
        auto hits = find_all(img.b.data() + from, (size_t)(to - from), pat + g, 8, 256);
        if (hits.empty()) continue;
        for (size_t h : hits) {
            if (h < g) continue;
            size_t start = h - g;
            if (start + len > (size_t)(to - from)) continue;
            const uint8_t* w = img.b.data() + from + start;
            size_t same = 0;
            for (size_t i = 0; i < len; ++i)
                if (w[i] == pat[i]) ++same;
            double score = (double)same / (double)len;
            if (score < minScore) continue;
            bool known = false;
            for (auto& c : cands)
                if (c.at == from + start) known = true;
            if (!known) cands.push_back({(size_t)(from + start), score});
        }
    }

    std::sort(cands.begin(), cands.end(),
              [](const Cand& a, const Cand& b) { return a.score > b.score; });
    if (cands.empty()) {
        wprintf(L"no window scored >= %.2f\n", minScore);
        return 1;
    }
    for (int i = 0; i < top && i < (int)cands.size(); ++i) {
        wprintf(L"0x%08llX  score %.3f%s\n", (unsigned long long)cands[i].at, cands[i].score,
                i == 0 ? L"  <- best" : L"");
    }
    return 0;
}
