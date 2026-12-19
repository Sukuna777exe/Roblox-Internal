// file: tools/sign751.cpp - offline body -> 0.751 signed blob
//
//   sign751 <body.bin> <out.blob> [--magic <16 hex>] [--no-magic]
//
// body.bin is bcgen output: the opcode-encoded Luau payload with no magic and no
// trailer. The tool runs the same rbx::sign::sign_body the DLL embeds (tables
// from RBXEXEC_TABLES, else %LOCALAPPDATA%\rbxexec\tables), then prefixes the
// 8-byte build magic so the file has the exact shape of a captured blob:
//   [8 magic][body][16 sig][4 sig^key][4 sig^marker]
// The default magic is the 0.751 value read from image+0x6BC2378
// (52 7a 10 4a 5b 32 09 e0); pass --magic to override for another build.
#include "luau/sign.hpp"

#include <cstdio>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

namespace {

const unsigned char kDefaultMagic[8] = {0x52, 0x7a, 0x10, 0x4a, 0x5b, 0x32, 0x09, 0xe0};

bool read_file(const wchar_t* path, std::string& out) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f) return false;
    std::streamoff n = f.tellg();
    if (n < 0) return false;
    f.seekg(0);
    out.resize(static_cast<size_t>(n));
    if (n && !f.read(&out[0], n)) return false;
    return true;
}

bool parse_hex(const wchar_t* s, std::vector<unsigned char>& out) {
    size_t len = std::wcslen(s);
    if (len == 0 || len % 2) return false;
    out.clear();
    for (size_t i = 0; i < len; i += 2) {
        int hi = -1, lo = -1;
        for (int k = 0; k < 2; ++k) {
            wchar_t c = s[i + k];
            int v = -1;
            if (c >= L'0' && c <= L'9') v = c - L'0';
            else if (c >= L'a' && c <= L'f') v = c - L'a' + 10;
            else if (c >= L'A' && c <= L'F') v = c - L'A' + 10;
            if (v < 0) return false;
            if (k == 0) hi = v; else lo = v;
        }
        out.push_back(static_cast<unsigned char>((hi << 4) | lo));
    }
    return true;
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
    if (argc < 3) {
        wprintf(L"usage: sign751 <body.bin> <out.blob> [--magic <16 hex>] [--no-magic]\n");
        return 2;
    }
    const wchar_t* bodyPath = argv[1];
    const wchar_t* outPath = argv[2];
    std::vector<unsigned char> magic(kDefaultMagic, kDefaultMagic + 8);
    bool withMagic = true;
    for (int i = 3; i < argc; ++i) {
        if (!wcscmp(argv[i], L"--no-magic")) withMagic = false;
        else if (!wcscmp(argv[i], L"--magic") && i + 1 < argc) {
            if (!parse_hex(argv[++i], magic) || magic.size() != 8) {
                wprintf(L"--magic needs exactly 16 hex digits\n");
                return 2;
            }
        } else {
            wprintf(L"unknown arg %ls\n", argv[i]);
            return 2;
        }
    }

    std::string body;
    if (!read_file(bodyPath, body)) {
        wprintf(L"cannot read %ls\n", bodyPath);
        return 1;
    }
    wprintf(L"body: %zu bytes (first byte %02x)\n", body.size(),
            body.empty() ? 0 : (unsigned char)body[0]);

    std::string signedBody, err;
    if (!rbx::sign::sign_body(body, signedBody, err)) {
        wprintf(L"sign_body failed: %hs\n", err.c_str());
        return 1;
    }
    wprintf(L"signed: body %zu + trailer %zu\n", body.size(),
            signedBody.size() - body.size());

    std::string blob;
    if (withMagic) blob.append(reinterpret_cast<const char*>(magic.data()), magic.size());
    blob += signedBody;

    std::ofstream f(outPath, std::ios::binary | std::ios::trunc);
    if (!f || !f.write(blob.data(), static_cast<std::streamsize>(blob.size()))) {
        wprintf(L"cannot write %ls\n", outPath);
        return 1;
    }
    wprintf(L"wrote %ls (%zu bytes%s)\n", outPath, blob.size(),
            withMagic ? L", magic prefixed" : L"");
    return 0;
}
