// file: tools/sigscan.cpp - host-side PE signature deriver for rbxexec
//
// The shipping client exports no Luau symbols, so every address rbxexec needs
// has to be located by pattern. This tool takes the function bytes of a known
// Luau VM (our own 0.750 build), masks the operands that move with layout
// (rel32 call/jump targets, RIP-relative displacements), and scans a target
// image for the masked pattern. A function that resolves to exactly one match
// in the client gets written into [functions] of executor.ini.
//
// A pattern that matches nothing means the codegen differs; a pattern that
// matches many means it is too short and must be extended with --len.
//
// build: part of the normal cmake run (target rbxscan)
// usage:
//   rbxscan <image> exports
//   rbxscan <image> strings <text>
//   rbxscan <image> xref <rva>
//   rbxscan <image> dump <rva> [len]
//   rbxscan <image> scan <pattern>
//   rbxscan <source.dll> match <image> [--len N] [name ...]
#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace {

struct Section {
    std::string name;
    uint32_t rva = 0;
    uint32_t vsize = 0;
    uint64_t raw = 0;
    uint32_t rawsize = 0;
    uint32_t characteristics = 0;

    bool executable() const {
        // The shipping client clears IMAGE_SCN_MEM_EXECUTE on .text
        // (Hyperion), so code is identified by CNT_CODE as well.
        return (characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE)) != 0;
    }
    bool readable() const {
        return (characteristics & (IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_EXECUTE)) != 0;
    }
};

struct Image {
    std::vector<uint8_t> data;  // whole file, plus section slack
    std::vector<Section> sections;
    PIMAGE_NT_HEADERS64 nt = nullptr;
    uint32_t size_of_image = 0;

    uint8_t* rva_ptr(uint32_t rva) {
        if (rva >= data.size()) return nullptr;
        return data.data() + rva;
    }

    // RVAs past the headers are laid out at their virtual address in `data`
    // because the file is expanded to SizeOfImage on load.
    std::optional<uint32_t> file_to_rva(uint64_t off) const {
        for (auto& s : sections) {
            if (off >= s.raw && off < s.raw + s.rawsize) return s.rva + (uint32_t)(off - s.raw);
        }
        if (off < data.size()) return (uint32_t)off;
        return std::nullopt;
    }
};

bool load_image(const wchar_t* path, Image& img) {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        wprintf(L"error: cannot open %ls\n", path);
        return false;
    }
    std::vector<uint8_t> file((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;

    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) return false;

    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    img.size_of_image = nt->OptionalHeader.SizeOfImage;
    img.data.assign(img.size_of_image, 0);
    size_t hdr = std::min<size_t>(nt->OptionalHeader.SizeOfHeaders, file.size());
    memcpy(img.data.data(), file.data(), hdr);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        Section s;
        s.name.assign(reinterpret_cast<const char*>(sec[i].Name), strnlen((const char*)sec[i].Name, 8));
        s.rva = sec[i].VirtualAddress;
        s.vsize = sec[i].Misc.VirtualSize;
        s.raw = sec[i].PointerToRawData;
        s.rawsize = sec[i].SizeOfRawData;
        s.characteristics = sec[i].Characteristics;
        img.sections.push_back(s);

        if (!s.rawsize || !s.raw) continue;
        size_t n = std::min<size_t>(s.rawsize, s.vsize ? s.vsize : s.rawsize);
        if (s.raw + n > file.size()) continue;
        n = std::min<size_t>(n, img.data.size() - std::min<size_t>(s.rva, img.data.size()));
        if (s.rva >= img.data.size()) continue;
        memcpy(img.data.data() + s.rva, file.data() + s.raw, n);
    }

    img.nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(img.data.data() + dos->e_lfanew);
    return true;
}

// A dump taken from a live process is already laid out at virtual addresses:
// the file length equals SizeOfImage and section raw offsets are meaningless.
// Read it straight in, keeping the section table for the scan predicate.
bool load_flat(const wchar_t* path, Image& img) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) {
        wprintf(L"error: cannot open %ls\n", path);
        return false;
    }
    auto len = (size_t)f.tellg();
    f.seekg(0);
    std::vector<uint8_t> file(len);
    f.read(reinterpret_cast<char*>(file.data()), (std::streamsize)len);

    if (file.size() < sizeof(IMAGE_DOS_HEADER)) return false;
    auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(file.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return false;
    if ((size_t)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > file.size()) return false;
    auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(file.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return false;
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return false;

    img.size_of_image = nt->OptionalHeader.SizeOfImage;
    img.data = std::move(file);

    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        Section s;
        s.name.assign(reinterpret_cast<const char*>(sec[i].Name), strnlen((const char*)sec[i].Name, 8));
        s.rva = sec[i].VirtualAddress;
        s.vsize = sec[i].Misc.VirtualSize;
        s.raw = sec[i].PointerToRawData;
        s.rawsize = sec[i].SizeOfRawData;
        s.characteristics = sec[i].Characteristics;
        img.sections.push_back(s);
    }
    img.nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(img.data.data() + dos->e_lfanew);
    return true;
}

// Flat dumps are detected by length: a mapped image on disk is exactly
// SizeOfImage, a file image never is (section alignment padding differs).
bool looks_flat(const wchar_t* path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    auto len = (uint64_t)f.tellg();
    f.seekg(0);
    IMAGE_DOS_HEADER dos{};
    f.read(reinterpret_cast<char*>(&dos), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) return false;
    f.seekg(dos.e_lfanew);
    IMAGE_NT_HEADERS64 nt{};
    f.read(reinterpret_cast<char*>(&nt), sizeof(nt));
    if (nt.Signature != IMAGE_NT_SIGNATURE) return false;
    return len == nt.OptionalHeader.SizeOfImage;
}

// ---------------------------------------------------------------- x64 length

constexpr size_t kNoRel = SIZE_MAX;

bool is_prefix(uint8_t b) {
    switch (b) {
        case 0xF0: case 0xF2: case 0xF3: case 0x2E: case 0x36: case 0x3E:
        case 0x26: case 0x64: case 0x65: case 0x66: case 0x67:
            return true;
        default:
            return false;
    }
}

using Hole = std::pair<size_t, size_t>;  // (offset, length) inside the instruction

// Decode one instruction. Returns 0 on an opcode this tool does not model.
// `rel` receives the offset of a 4-byte relative operand inside the
// instruction (masked during signature generation) or kNoRel. When `holes` is
// given, every displacement byte that moves with struct layout is recorded so a
// signature can ignore it: two builds of the same source differ in offsets long
// before they differ in instruction selection.
size_t decode(const uint8_t* c, size_t avail, size_t& rel, std::vector<Hole>* disp_holes = nullptr,
              std::vector<Hole>* imm_holes = nullptr) {
    rel = kNoRel;
    if (!avail) return 0;

    size_t i = 0;
    bool rex_w = false;
    bool opsize = false;
    while (i < avail && (is_prefix(c[i]) || (c[i] & 0xF0) == 0x40)) {
        if ((c[i] & 0xF0) == 0x40) rex_w = (c[i] & 0x08) != 0;
        if (c[i] == 0x66) opsize = true;
        ++i;
    }
    if (i >= avail) return 0;

    uint8_t op = c[i++];
    auto imm = [&](size_t n) -> bool {
        if (i + n > avail) return false;
        if (imm_holes) imm_holes->push_back({i, n});  // immediates move between builds
        i += n;
        return true;
    };

    auto modrm = [&](bool rip_relative_is_rel) -> bool {
        if (i >= avail) return false;
        uint8_t m = c[i++];
        uint8_t mod = m >> 6;
        uint8_t rm = m & 7;
        if (mod != 3) {
            if (rm == 4) {
                if (i >= avail) return false;
                uint8_t sib = c[i++];
                if ((sib & 7) == 5 && mod == 0) {
                    if (disp_holes) disp_holes->push_back({i, 4});
                    i += 4;
                }
            }
            if (mod == 0 && rm == 5) {
                if (i + 4 > avail) return false;
                if (rip_relative_is_rel) rel = i;
                if (disp_holes) disp_holes->push_back({i, 4});
                i += 4;
            } else if (mod == 1) {
                if (disp_holes) disp_holes->push_back({i, 1});
                i += 1;
            } else if (mod == 2) {
                if (disp_holes) disp_holes->push_back({i, 4});
                i += 4;
            }
        }
        return i <= avail;
    };

    if (op == 0x0F) {
        if (i >= avail) return 0;
        uint8_t op2 = c[i++];
        if (op2 >= 0x80 && op2 <= 0x8F) {  // jcc rel32
            if (i + 4 > avail) return 0;
            rel = i;
            i += 4;
            return i;
        }
        if (op2 == 0x05 || op2 == 0x0B || op2 == 0x31 || op2 == 0xA2 || op2 == 0x34 || op2 == 0x35)
            return i;
        if (op2 >= 0xC8 && op2 <= 0xCF) return i;  // bswap
        if (op2 == 0x70 || op2 == 0x71 || op2 == 0x72 || op2 == 0x73 || op2 == 0xBA || op2 == 0xA4 ||
            op2 == 0xAC || op2 == 0xC2 || op2 == 0xC4 || op2 == 0xC5 || op2 == 0xC6) {
            if (!modrm(true)) return 0;
            return imm(1) ? i : 0;
        }
        // Everything else in the 0F map used by compiled C/C++ takes a modrm.
        if (!modrm(true)) return 0;
        return i;
    }

    // One-byte map.
    switch (op) {
        case 0x50: case 0x51: case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57:
        case 0x58: case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F:
        case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95: case 0x96: case 0x97:
        case 0x98: case 0x99: case 0x9B: case 0x9C: case 0x9D: case 0x9E: case 0x9F:
        case 0xA4: case 0xA5: case 0xA6: case 0xA7: case 0xAA: case 0xAB: case 0xAC: case 0xAD:
        case 0xAE: case 0xAF:
        case 0xC3: case 0xC9: case 0xCB: case 0xCC: case 0xCE: case 0xCF:
        case 0xD7: case 0xEC: case 0xED: case 0xEE: case 0xEF:
        case 0xF1: case 0xF4: case 0xF5: case 0xF8: case 0xF9: case 0xFA: case 0xFB: case 0xFC:
        case 0xFD:
            return i;
        case 0x68: return imm(opsize ? 2u : 4u) ? i : 0;
        case 0x6A: return imm(1) ? i : 0;
        case 0x69:
            if (!modrm(false)) return 0;
            return imm(opsize ? 2u : 4u) ? i : 0;
        case 0x6B:
            if (!modrm(false)) return 0;
            return imm(1) ? i : 0;
        case 0xA8: return imm(1) ? i : 0;
        case 0xA9: return imm(opsize ? 2u : 4u) ? i : 0;
        case 0xC2: return imm(2) ? i : 0;
        case 0xCA: return imm(2) ? i : 0;
        case 0xCD: return imm(1) ? i : 0;
        case 0xE4: case 0xE5: case 0xE6: case 0xE7: return imm(1) ? i : 0;
        case 0xC8: return imm(3) ? i : 0;
        default: break;
    }

    if (op >= 0x70 && op <= 0x7F) return imm(1) ? i : 0;   // jcc rel8
    if (op == 0xEB || op == 0xE0 || op == 0xE1 || op == 0xE2 || op == 0xE3)
        return imm(1) ? i : 0;
    if (op == 0xE8 || op == 0xE9) {
        if (i + 4 > avail) return 0;
        rel = i;
        i += 4;
        return i;
    }
    if (op >= 0xB0 && op <= 0xB7) return imm(1) ? i : 0;
    if (op >= 0xB8 && op <= 0xBF) return imm(rex_w ? 8u : 4u) ? i : 0;
    if (op >= 0xA0 && op <= 0xA3) return imm(8) ? i : 0;  // moffs64

    // modrm forms
    uint8_t modrm_opcodes[] = {0x00, 0x01, 0x02, 0x03, 0x08, 0x09, 0x0A, 0x0B, 0x10, 0x11, 0x12,
                               0x13, 0x18, 0x19, 0x1A, 0x1B, 0x20, 0x21, 0x22, 0x23, 0x28, 0x29,
                               0x2A, 0x2B, 0x30, 0x31, 0x32, 0x33, 0x38, 0x39, 0x3A, 0x3B, 0x62,
                               0x63, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8A, 0x8B, 0x8C, 0x8D,
                               0x8E, 0x8F};
    for (uint8_t m : modrm_opcodes) {
        if (op == m) {
            if (!modrm(true)) return 0;
            return i;
        }
    }
    if (op == 0x80 || op == 0x83) {
        if (!modrm(false)) return 0;
        return imm(1) ? i : 0;
    }
    if (op == 0x81) {
        if (!modrm(false)) return 0;
        return imm(opsize ? 2u : 4u) ? i : 0;
    }
    if (op == 0xC0 || op == 0xC1 || op == 0xC6) {
        if (!modrm(false)) return 0;
        return imm(1) ? i : 0;
    }
    if (op == 0xC7) {
        if (!modrm(false)) return 0;
        return imm(opsize ? 2u : 4u) ? i : 0;
    }
    if (op == 0xD0 || op == 0xD1 || op == 0xD2 || op == 0xD3) {
        if (!modrm(false)) return 0;
        return i;
    }
    if (op >= 0xD8 && op <= 0xDF) {
        if (!modrm(false)) return 0;
        return i;
    }
    if (op == 0xF6) {
        if (i >= avail) return 0;
        uint8_t m = c[i];
        if (!modrm(false)) return 0;
        if (((m >> 3) & 7) <= 1) return imm(1) ? i : 0;
        return i;
    }
    if (op == 0xF7) {
        if (i >= avail) return 0;
        uint8_t m = c[i];
        if (!modrm(false)) return 0;
        if (((m >> 3) & 7) <= 1) return imm(opsize ? 2u : 4u) ? i : 0;
        return i;
    }
    if (op == 0xFE || op == 0xFF) {
        if (!modrm(false)) return 0;
        return i;
    }
    return 0;
}

// --------------------------------------------------------------- signatures

struct Pattern {
    std::vector<uint8_t> bytes;
    std::vector<uint8_t> mask;  // 0xFF = must match, 0x00 = wildcard
};

Pattern build_signature(const uint8_t* code, size_t limit, bool mask_disp = false,
                        bool mask_imm = false) {
    Pattern p;
    std::vector<Hole> disp_holes, imm_holes;
    size_t at = 0;
    while (at < limit) {
        size_t rel = kNoRel;
        disp_holes.clear();
        imm_holes.clear();
        size_t n = decode(code + at, limit - at, rel, mask_disp ? &disp_holes : nullptr,
                          mask_imm ? &imm_holes : nullptr);
        if (!n) break;
        for (size_t k = 0; k < n; ++k) {
            p.bytes.push_back(code[at + k]);
            p.mask.push_back(0xFF);
        }
        if (rel != kNoRel) {
            for (size_t k = 0; k < 4; ++k) p.mask[at + rel + k] = 0x00;
        }
        for (auto& h : disp_holes) {
            for (size_t k = 0; k < h.second; ++k) p.mask[at + h.first + k] = 0x00;
        }
        for (auto& h : imm_holes) {
            for (size_t k = 0; k < h.second; ++k) p.mask[at + h.first + k] = 0x00;
        }
        at += n;
    }
    return p;
}

std::string pattern_text(const Pattern& p) {
    std::string s = "pattern:";
    char buf[8];
    for (size_t i = 0; i < p.bytes.size(); ++i) {
        if (i) s += ' ';
        if (!p.mask[i]) {
            s += "??";
        } else {
            snprintf(buf, sizeof(buf), "%02X", p.bytes[i]);
            s += buf;
        }
    }
    return s;
}

bool parse_pattern(const std::string& text, Pattern& out) {
    std::string s = text;
    if (s.rfind("pattern:", 0) == 0) s = s.substr(8);
    size_t i = 0;
    while (i < s.size()) {
        while (i < s.size() && isspace((unsigned char)s[i])) ++i;
        if (i >= s.size()) break;
        if (s[i] == '?') {
            out.bytes.push_back(0);
            out.mask.push_back(0);
            while (i < s.size() && s[i] == '?') ++i;
            continue;
        }
        if (i + 2 > s.size()) return false;
        auto hex = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        int hi = hex(s[i]), lo = hex(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.bytes.push_back((uint8_t)((hi << 4) | lo));
        out.mask.push_back(0xFF);
        i += 2;
    }
    return !out.bytes.empty();
}

std::vector<uint32_t> scan_pattern(Image& img, const Pattern& p) {
    std::vector<uint32_t> hits;
    for (auto& s : img.sections) {
        if (!s.executable()) continue;
        uint32_t start = s.rva;
        uint32_t end = s.rva + (s.vsize ? s.vsize : s.rawsize);
        if (end > img.data.size()) end = (uint32_t)img.data.size();
        if (end < start + p.bytes.size()) continue;

        const uint8_t* base = img.data.data() + start;
        size_t span = end - start;
        size_t anchor = 0;
        while (anchor < p.mask.size() && !p.mask[anchor]) ++anchor;
        if (anchor == p.mask.size()) continue;

        for (size_t i = 0; i + p.bytes.size() <= span; ++i) {
            const uint8_t* c = base + i;
            if (c[anchor] != p.bytes[anchor]) continue;
            bool ok = true;
            for (size_t k = 0; k < p.bytes.size(); ++k) {
                if (p.mask[k] && c[k] != p.bytes[k]) {
                    ok = false;
                    break;
                }
            }
            if (ok) hits.push_back(start + (uint32_t)i);
        }
    }
    return hits;
}

// ------------------------------------------------------------------ exports

struct ExportEntry {
    std::string name;
    uint32_t rva = 0;
    WORD ordinal = 0;
};

std::vector<ExportEntry> exports_of(Image& img) {
    std::vector<ExportEntry> out;
    auto& dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress) return out;

    auto* ed = reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(img.rva_ptr(dir.VirtualAddress));
    if (!ed) return out;
    auto* funcs = reinterpret_cast<DWORD*>(img.rva_ptr(ed->AddressOfFunctions));
    auto* names = reinterpret_cast<DWORD*>(img.rva_ptr(ed->AddressOfNames));
    auto* ords = reinterpret_cast<WORD*>(img.rva_ptr(ed->AddressOfNameOrdinals));
    if (!funcs || !names || !ords) return out;

    for (DWORD i = 0; i < ed->NumberOfNames; ++i) {
        auto* name = reinterpret_cast<const char*>(img.rva_ptr(names[i]));
        if (!name) continue;
        WORD ord = ords[i];
        if (ord >= ed->NumberOfFunctions) continue;
        ExportEntry e;
        e.name = name;
        e.rva = funcs[ord];
        e.ordinal = (WORD)(ed->Base + ord);
        out.push_back(std::move(e));
    }
    return out;
}

// ---------------------------------------------------------------- commands

int cmd_strings(Image& img, const char* text) {
    std::string needle(text);
    std::wstring wide(needle.begin(), needle.end());
    int found = 0;
    for (auto& s : img.sections) {
        uint32_t start = s.rva;
        uint32_t end = s.rva + s.vsize;
        if (end > img.data.size()) end = (uint32_t)img.data.size();
        if (end <= start) continue;
        const uint8_t* p = img.data.data() + start;
        size_t span = end - start;

        for (size_t i = 0; i + needle.size() <= span; ++i) {
            if (memcmp(p + i, needle.data(), needle.size()) == 0) {
                printf("%-8s rva=0x%X  (utf-8)\n", s.name.c_str(), start + (uint32_t)i);
                ++found;
            }
        }
        std::vector<uint8_t> w;
        for (wchar_t ch : wide) {
            w.push_back((uint8_t)(ch & 0xFF));
            w.push_back(0);
        }
        for (size_t i = 0; i + w.size() <= span; ++i) {
            if (memcmp(p + i, w.data(), w.size()) == 0) {
                printf("%-8s rva=0x%X  (utf-16)\n", s.name.c_str(), start + (uint32_t)i);
                ++found;
            }
        }
    }
    printf("found %d\n", found);
    return found ? 0 : 1;
}

int cmd_xref(Image& img, uint32_t target) {
    int found = 0;
    for (auto& s : img.sections) {
        if (!s.executable()) continue;
        uint32_t start = s.rva;
        uint32_t end = s.rva + s.vsize;
        if (end > img.data.size()) end = (uint32_t)img.data.size();
        const uint8_t* p = img.data.data() + start;
        size_t span = end > start ? end - start : 0;

        for (size_t i = 0; i + 7 <= span; ++i) {
            // REX.W lea/mov r64, [rip+disp32]: any register, so accept 48-4F.
            uint8_t rex = p[i];
            if ((rex & 0xF8) != 0x48) continue;
            uint8_t op = p[i + 1];
            if (op != 0x8D && op != 0x8B) continue;
            if ((p[i + 2] & 0xC7) != 0x05) continue;
            int32_t disp = *(int32_t*)(p + i + 3);
            uint32_t at = start + (uint32_t)i + 7 + disp;
            if (at == target) {
                printf("%s   xref rva=0x%X\n", op == 0x8D ? "lea " : "mov ", start + (uint32_t)i);
                ++found;
            }
        }
        // Non-REX lea (32-bit form) with rip-relative addressing.
        for (size_t i = 0; i + 7 <= span; ++i) {
            if (p[i] != 0x8D) continue;
            if ((p[i + 1] & 0xC7) != 0x05) continue;
            int32_t disp = *(int32_t*)(p + i + 2);
            uint32_t at = start + (uint32_t)i + 6 + disp;
            if (at == target) {
                printf("lea32 xref rva=0x%X\n", start + (uint32_t)i);
                ++found;
            }
        }
    }
    printf("found %d\n", found);
    return found ? 0 : 1;
}

int cmd_dump(Image& img, uint32_t rva, uint32_t len) {
    auto* p = img.rva_ptr(rva);
    if (!p) return 1;
    for (uint32_t i = 0; i < len; i += 16) {
        printf("%08X  ", rva + i);
        for (uint32_t k = 0; k < 16 && i + k < len; ++k) printf("%02X ", p[i + k]);
        printf(" ");
        for (uint32_t k = 0; k < 16 && i + k < len; ++k) {
            uint8_t c = p[i + k];
            putchar(c >= 32 && c < 127 ? c : '.');
        }
        putchar('\n');
    }
    return 0;
}

int cmd_sig(Image& img, uint32_t rva, uint32_t len) {
    auto* p = img.rva_ptr(rva);
    if (!p) return 1;
    Pattern pat = build_signature(p, len);
    printf("rva=0x%X bytes=%zu\n%s\n", rva, pat.bytes.size(), pattern_text(pat).c_str());
    auto hits = scan_pattern(img, pat);
    printf("hits=%zu\n", hits.size());
    for (auto h : hits) printf("  0x%X\n", h);
    return 0;
}

int cmd_match(Image& source, Image& target, const std::vector<std::string>& names, uint32_t len) {
    auto exps = exports_of(source);
    int matched = 0;
    for (auto& e : exps) {
        if (!names.empty() &&
            std::find(names.begin(), names.end(), e.name) == names.end())
            continue;
        auto* code = source.rva_ptr(e.rva);
        if (!code) continue;
        Pattern pat = build_signature(code, len);
        if (pat.bytes.size() < 8) {
            printf("%-28s skip (undecodable)\n", e.name.c_str());
            continue;
        }
        auto hits = scan_pattern(target, pat);
        printf("%-28s %s hits=%zu", e.name.c_str(), hits.size() == 1 ? "UNIQUE" : "     ", hits.size());
        if (hits.size() == 1) {
            printf("  rva=0x%X", hits[0]);
            ++matched;
        }
        printf("\n");
        for (size_t i = 0; i < hits.size() && i < 4; ++i) printf("      0x%X\n", hits[i]);
    }
    printf("matched %d\n", matched);
    return 0;
}

// ---------------------------------------------------------------- functions

struct FuncRange {
    uint32_t begin = 0;
    uint32_t end = 0;
};

// x64 SEH data: one RUNTIME_FUNCTION (begin, end, unwind) per non-leaf
// function, sorted by begin. This is the authoritative function table — no
// heuristics on prologues needed.
std::vector<FuncRange> functions_of(Image& img) {
    std::vector<FuncRange> out;
    auto& dir = img.nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (!dir.VirtualAddress || !dir.Size) return out;
    auto* base = img.rva_ptr(dir.VirtualAddress);
    if (!base) return out;

    size_t count = dir.Size / 12;
    auto* p = reinterpret_cast<const uint32_t*>(base);
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        FuncRange f;
        f.begin = p[i * 3 + 0];
        f.end = p[i * 3 + 1];
        if (f.end > f.begin && f.end < img.data.size()) out.push_back(f);
    }
    return out;
}

std::optional<FuncRange> function_at(Image& img, uint32_t rva) {
    for (auto& f : functions_of(img)) {
        if (rva >= f.begin && rva < f.end) return f;
    }
    return std::nullopt;
}

int cmd_pd(Image& img, size_t limit) {
    auto fns = functions_of(img);
    printf("functions: %zu\n", fns.size());
    for (size_t i = 0; i < fns.size() && i < limit; ++i)
        printf("  rva=0x%-8X end=0x%-8X size=%u\n", fns[i].begin, fns[i].end,
               fns[i].end - fns[i].begin);
    return 0;
}

// Direct call targets (E8 rel32) and rip-relative lea targets inside one
// function: the two features that identify a Luau API wrapper without needing
// its bytes to line up with another build.
int cmd_fn(Image& img, uint32_t rva) {
    auto f = function_at(img, rva);
    if (!f) {
        printf("no pdata entry covers 0x%X\n", rva);
        return 1;
    }
    printf("function 0x%X..0x%X size=%u\n", f->begin, f->end, f->end - f->begin);

    auto* p = img.rva_ptr(f->begin);
    if (!p) return 1;
    size_t span = f->end - f->begin;

    int calls = 0, leas = 0;
    for (size_t i = 0; i + 5 <= span; ++i) {
        if (p[i] == 0xE8 && i + 5 <= span) {
            int32_t rel = *(int32_t*)(p + i + 1);
            uint32_t t = f->begin + (uint32_t)i + 5 + rel;
            if (t >= f->begin && t < f->end) continue;  // self-recursion noise
            printf("  call 0x%-8X -> 0x%X\n", f->begin + (uint32_t)i, t);
            ++calls;
        }
        if ((p[i] & 0xF8) == 0x48 && i + 7 <= span) {
            uint8_t op = p[i + 1];
            if ((op == 0x8D || op == 0x8B) && (p[i + 2] & 0xC7) == 0x05) {
                int32_t disp = *(int32_t*)(p + i + 3);
                uint32_t t = f->begin + (uint32_t)i + 7 + disp;
                printf("  %s  0x%-8X -> 0x%X\n", op == 0x8D ? "lea " : "mov ",
                       f->begin + (uint32_t)i, t);
                ++leas;
            }
        }
    }
    printf("calls=%d refs=%d\n", calls, leas);
    return 0;
}

int cmd_qword(Image& img, uint64_t v) {
    int found = 0;
    for (auto& s : img.sections) {
        uint32_t start = s.rva;
        uint32_t end = s.rva + s.vsize;
        if (end > img.data.size()) end = (uint32_t)img.data.size();
        if (end <= start + 8) continue;
        auto* p = img.data.data() + start;
        size_t span = end - start;
        for (size_t i = 0; i + 8 <= span; i += 8) {
            if (*(uint64_t*)(p + i) == v) {
                printf("%-8s rva=0x%X\n", s.name.c_str(), start + (uint32_t)i);
                ++found;
            }
        }
    }
    printf("found %d\n", found);
    return found ? 0 : 1;
}

uint32_t extent_at(Image& img, uint32_t rva, uint32_t maxlen);

// Match by whole-function skeleton: every displacement byte ignored, so a build
// with different struct offsets still lines up. This is the matcher that finds
// anonymous Luau functions in the client.
int cmd_match2(Image& source, Image& target, const std::vector<std::string>& names,
               uint32_t cap, bool relax) {
    auto exps = exports_of(source);
    int unique = 0, multi = 0, none = 0;

    for (auto& e : exps) {
        if (!names.empty() && std::find(names.begin(), names.end(), e.name) == names.end())
            continue;

        uint32_t len = extent_at(source, e.rva, cap ? cap : 512);
        if (!len) len = cap ? cap : 64;

        auto* code = source.rva_ptr(e.rva);
        if (!code) continue;

        Pattern pat = build_signature(code, len, true, relax);
        if (pat.bytes.size() < 10) {
            printf("%-26s skip (%zu bytes)\n", e.name.c_str(), pat.bytes.size());
            continue;
        }

        auto hits = scan_pattern(target, pat);
        if (hits.size() == 1) {
            printf("%-26s rva=0x%-8X len=%u\n", e.name.c_str(), hits[0], (unsigned)pat.bytes.size());
            ++unique;
        } else if (hits.empty()) {
            printf("%-26s MISS          len=%u\n", e.name.c_str(), (unsigned)pat.bytes.size());
            ++none;
        } else {
            printf("%-26s %zu hits      len=%u\n", e.name.c_str(), hits.size(),
                   (unsigned)pat.bytes.size());
            for (size_t i = 0; i < hits.size() && i < 4; ++i) printf("       0x%X\n", hits[i]);
            ++multi;
        }
    }

    printf("unique=%d ambiguous=%d missing=%d\n", unique, multi, none);
    return unique ? 0 : 1;
}

// Which parts of .text are actually plaintext? A page that decodes cleanly from
// its first byte is code the client has already run; a page that does not is
// still encrypted. Hyperion decodes on demand, so this map says exactly how much
// of the image we can derive from.
int cmd_codemap(Image& img) {
    for (auto& s : img.sections) {
        if (!s.executable()) continue;
        uint32_t end = s.rva + (s.vsize ? s.vsize : s.rawsize);
        if (end > img.data.size()) end = (uint32_t)img.data.size();

        uint32_t run_start = 0;
        size_t run_pages = 0;
        auto flush = [&]() {
            if (run_pages)
                printf("  code 0x%-8X .. 0x%-8X  pages=%zu (%.1f MB)\n", run_start,
                       run_start + (uint32_t)(run_pages * 0x1000), run_pages,
                       run_pages * 0x1000 / 1048576.0);
            run_pages = 0;
        };

        for (uint32_t page = s.rva; page + 0x1000 <= end; page += 0x1000) {
            const uint8_t* p = img.data.data() + page;
            size_t at = 0, ok = 0;
            int guard = 0;
            while (at < 0x1000 && guard++ < 4096) {
                size_t rel = kNoRel;
                size_t n = decode(p + at, 0x1000 - at, rel, nullptr, nullptr);
                if (!n) break;
                at += n;
                ++ok;
            }
            bool code = at > 0xF00;  // decodes through nearly the whole page
            if (code) {
                if (!run_pages) run_start = page;
                ++run_pages;
            } else {
                flush();
            }
        }
        flush();
    }
    return 0;
}

// Compare two dumps page by page. Hyperion decodes a page when it runs; if the
// plaintext set is stable across dumps it accumulates and a full dump is only a
// matter of exercising more code. If it rotates, static derivation is dead.
int cmd_pagediff(Image& a, Image& b) {
    size_t page = 0x1000;
    size_t n = std::min(a.data.size(), b.data.size());
    size_t same = 0, diff = 0;
    uint32_t first_diff = 0;
    for (size_t off = 0; off + page <= n; off += page) {
        if (memcmp(a.data.data() + off, b.data.data() + off, page) == 0) {
            ++same;
        } else {
            if (!diff) first_diff = (uint32_t)off;
            ++diff;
        }
    }
    printf("pages=%zu identical=%zu changed=%zu first_changed=0x%X\n", same + diff, same, diff,
           first_diff);
    return 0;
}

// Extent of the function at rva. .pdata covers anything with a stack frame;
// leaf functions (lua_gettop is four instructions long) have no unwind entry at
// all, so decode to the first return instead of reading into the neighbours.
uint32_t extent_at(Image& img, uint32_t rva, uint32_t maxlen) {
    if (auto f = function_at(img, rva)) return f->end - rva;

    auto* p = img.rva_ptr(rva);
    if (!p) return 0;
    size_t at = 0;
    while (at < maxlen) {
        size_t rel = kNoRel;
        size_t n = decode(p + at, maxlen - at, rel, nullptr, nullptr);
        if (!n) break;
        size_t before = at;
        at += n;
        if (p[before] == 0xC3) break;                        // ret
        if (p[before] == 0xC2 && n == 3) break;              // ret imm16
        if (p[before] == 0xCC) { at = before; break; }       // padding reached
    }
    return (uint32_t)at;
}

// Build the masked skeleton of one function in a reference image and scan a
// different image for it. The one-off version of match2, used to answer "is this
// function's page plaintext yet" without sweeping every export.
int cmd_sigfor(Image& source, Image& target, uint32_t rva, uint32_t len, bool relax) {
    auto* code = source.rva_ptr(rva);
    if (!code) {
        printf("rva 0x%X is not in the reference image\n", rva);
        return 1;
    }
    if (!len) len = extent_at(source, rva, 512);
    if (!len) len = 64;

    Pattern pat = build_signature(code, len, true, relax);
    printf("pattern(%zu bytes from 0x%X):\n%s\n", pat.bytes.size(), rva,
           pattern_text(pat).c_str());

    auto hits = scan_pattern(target, pat);
    for (auto h : hits) printf("rva=0x%X\n", h);
    printf("hits=%zu\n", hits.size());
    return hits.size() ? 0 : 1;
}

void usage() {
    printf(
        "usage:\n"
        "  rbxscan <image> exports\n"
        "  rbxscan <image> strings <text>\n"
        "  rbxscan <image> xref <rva>\n"
        "  rbxscan <image> dump <rva> [len]\n"
        "  rbxscan <image> scan <pattern>\n"
        "  rbxscan <image> sig <rva> [len]\n"
        "  rbxscan <image> pd [limit]\n"
        "  rbxscan <image> fn <rva>\n"
        "  rbxscan <image> qword <hex>\n"
        "  rbxscan <source.dll> match <image> [--len N] [names...]\n");
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        usage();
        return 1;
    }

    Image img;
    bool ok = looks_flat(argv[1]) ? load_flat(argv[1], img) : load_image(argv[1], img);
    if (!ok) {
        wprintf(L"error: %ls is not a readable x64 PE\n", argv[1]);
        return 1;
    }

    std::string cmd;
    for (const wchar_t* p = argv[2]; *p; ++p) cmd.push_back((char)*p);

    if (cmd == "exports") {
        for (auto& e : exports_of(img)) printf("%-34s rva=0x%-8X ord=%u\n", e.name.c_str(), e.rva, e.ordinal);
        return 0;
    }
    if (cmd == "sections") {
        printf("image size 0x%X\n", img.size_of_image);
        for (auto& s : img.sections)
            printf("%-8s rva=0x%-9X vsize=0x%-8X raw=0x%-8llX rawsize=0x%-8X flags=0x%08X%s\n",
                   s.name.c_str(), s.rva, s.vsize, (unsigned long long)s.raw, s.rawsize,
                   s.characteristics, s.executable() ? " X" : "");
        return 0;
    }
    if (cmd == "strings" && argc >= 4) {
        std::string text;
        for (const wchar_t* p = argv[3]; *p; ++p) text.push_back((char)*p);
        return cmd_strings(img, text.c_str());
    }
    if (cmd == "xref" && argc >= 4) return cmd_xref(img, (uint32_t)wcstoul(argv[3], nullptr, 0));
    if (cmd == "dump" && argc >= 4) {
        uint32_t len = argc >= 5 ? (uint32_t)wcstoul(argv[4], nullptr, 0) : 64;
        return cmd_dump(img, (uint32_t)wcstoul(argv[3], nullptr, 0), len);
    }
    if (cmd == "sig" && argc >= 4) {
        uint32_t len = argc >= 5 ? (uint32_t)wcstoul(argv[4], nullptr, 0) : 32;
        return cmd_sig(img, (uint32_t)wcstoul(argv[3], nullptr, 0), len);
    }
    if (cmd == "scan" && argc >= 4) {
        std::string text;
        for (const wchar_t* p = argv[3]; *p; ++p) text.push_back((char)*p);
        Pattern pat;
        if (!parse_pattern(text, pat)) {
            printf("bad pattern\n");
            return 1;
        }
        auto hits = scan_pattern(img, pat);
        for (auto h : hits) printf("rva=0x%X\n", h);
        printf("hits=%zu\n", hits.size());
        return 0;
    }
    if (cmd == "match" && argc >= 4) {
        Image target;
        bool tok = looks_flat(argv[3]) ? load_flat(argv[3], target) : load_image(argv[3], target);
        if (!tok) return 1;
        uint32_t len = 32;
        std::vector<std::string> names;
        for (int i = 4; i < argc; ++i) {
            std::string a;
            for (const wchar_t* p = argv[i]; *p; ++p) a.push_back((char)*p);
            if (a == "--len" && i + 1 < argc) {
                len = (uint32_t)wcstoul(argv[++i], nullptr, 0);
            } else {
                names.push_back(a);
            }
        }
        return cmd_match(img, target, names, len);
    }

    if (cmd == "pd") {
        size_t limit = argc >= 4 ? (size_t)wcstoul(argv[3], nullptr, 0) : 20;
        return cmd_pd(img, limit);
    }
    if (cmd == "fn" && argc >= 4) return cmd_fn(img, (uint32_t)wcstoul(argv[3], nullptr, 0));
    if (cmd == "qword" && argc >= 4)
        return cmd_qword(img, (uint64_t)_wcstoui64(argv[3], nullptr, 0));
    if (cmd == "match2" && argc >= 4) {
        Image target;
        bool tok = looks_flat(argv[3]) ? load_flat(argv[3], target) : load_image(argv[3], target);
        if (!tok) return 1;
        uint32_t cap = 0;
        bool relax = false;
        std::vector<std::string> names;
        for (int i = 4; i < argc; ++i) {
            std::string a;
            for (const wchar_t* p = argv[i]; *p; ++p) a.push_back((char)*p);
            if (a == "--len" && i + 1 < argc) cap = (uint32_t)wcstoul(argv[++i], nullptr, 0);
            else if (a == "--relax") relax = true;
            else names.push_back(a);
        }
        return cmd_match2(img, target, names, cap, relax);
    }

    if (cmd == "sigfor" && argc >= 5) {
        Image target;
        bool tok = looks_flat(argv[3]) ? load_flat(argv[3], target) : load_image(argv[3], target);
        if (!tok) return 1;
        uint32_t rva = (uint32_t)wcstoul(argv[4], nullptr, 0);
        uint32_t len = 0;
        bool relax = false;
        for (int i = 5; i < argc; ++i) {
            std::string a;
            for (const wchar_t* p = argv[i]; *p; ++p) a.push_back((char)*p);
            if (a == "--len" && i + 1 < argc) len = (uint32_t)wcstoul(argv[++i], nullptr, 0);
            else if (a == "--relax") relax = true;
        }
        return cmd_sigfor(img, target, rva, len, relax);
    }

    if (cmd == "codemap") return cmd_codemap(img);
    if (cmd == "pagediff" && argc >= 4) {
        Image other;
        bool ok2 = looks_flat(argv[3]) ? load_flat(argv[3], other) : load_image(argv[3], other);
        if (!ok2) return 1;
        return cmd_pagediff(img, other);
    }

    usage();
    return 1;
}
