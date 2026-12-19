// file: src/luau/sign.cpp - opcode *227 encoding and 24-byte trailer signing for
// the 0.751 client's bytecode loader.
//
// Trailer layout (verified live on 0.751.0.7511591 against the client's own
// verifier and by a genuine captured payload passing the loader):
//   [16]  signature = Solve(BLAKE3(body)[4..16])
//   [4]   sig[0..3] ^ key     key    = 0x74171870  -> bytes 70 18 17 74
//   [4]   sig[0..3] ^ marker  marker = 32 c4 6a 01
// The 96-bit target is the 12 bytes at hash offset 4, packed little-endian:
// bytes 0..7 -> Bits::Low, bytes 8..11 -> Bits::High.
//
// No C++ exceptions on this path: the image is manually mapped, so a throw
// cannot be unwound. Every failure returns false with `err`.
#include "luau/sign.hpp"

#include "common/log.hpp"
#include "luau/signer/solver.h"
#include "luau/signer/blake3/blake3.h"

#include <Luau/Bytecode.h>
#include <Luau/BytecodeUtils.h>

#include <array>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <new>
#include <string>

namespace rbx::sign {

namespace {

constexpr uint32_t kTrailerKey = 0x74171870u;  // 70 18 17 74 little-endian
constexpr std::array<uint8_t, 4> kTrailerMarker{0x32, 0xc4, 0x6a, 0x01};
constexpr int kEncodeMul = 227;

// Constant-initialized: no dynamic static init and no thread-safe-static guard
// inside a manually mapped image.
std::mutex g_sign_mu;
xsig::Solver* g_solver = nullptr;

struct Cursor {
    const uint8_t* p = nullptr;
    size_t n = 0;
    size_t off = 0;
    bool bad = false;

    uint8_t u8() {
        if (off + 1 > n) {
            bad = true;
            return 0;
        }
        return p[off++];
    }
    uint32_t varint() {
        uint32_t r = 0;
        int shift = 0;
        uint8_t c = 0;
        do {
            c = u8();
            if (bad) return 0;
            r |= uint32_t(c & 127) << shift;
            shift += 7;
            if (shift > 35) {
                bad = true;
                return 0;
            }
        } while (c & 128);
        return r;
    }
    void skip(size_t k) {
        if (k > n - off) {
            off = n;
            bad = true;
        } else {
            off += k;
        }
    }
};

std::string narrow(const wchar_t* w) {
    if (!w) return std::string();
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (need <= 1) return std::string();
    std::string s(static_cast<size_t>(need - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], need - 1, nullptr, nullptr);
    return s;
}

}  // namespace

bool encode_opcodes(std::string& body, std::string& err) {
    if (body.empty()) {
        err = "empty bytecode body";
        return false;
    }
    Cursor c{reinterpret_cast<const uint8_t*>(body.data()), body.size()};
    uint8_t version = c.u8();
    if (c.bad || version < 12 || version > 14) {
        err = "unsupported bytecode version";
        return false;
    }
    uint8_t typesversion = c.u8();
    if (c.bad) {
        err = "truncated header";
        return false;
    }
    uint32_t stringCount = c.varint();
    for (uint32_t i = 0; i < stringCount && !c.bad; ++i) {
        uint32_t len = c.varint();
        c.skip(len);
    }
    if (c.bad) {
        err = "truncated string table";
        return false;
    }
    if (typesversion == 3) {
        uint8_t index = c.u8();
        while (!c.bad && index != 0) {
            c.varint();
            index = c.u8();
        }
    }
    if (c.bad) {
        err = "truncated userdata remap";
        return false;
    }
    uint32_t protoCount = c.varint();
    if (c.bad) {
        err = "truncated proto count";
        return false;
    }
    for (uint32_t pi = 0; pi < protoCount; ++pi) {
        uint32_t protoSize = c.varint();
        size_t protoStart = c.off;
        if (c.bad) {
            err = "truncated proto size";
            return false;
        }
        // maxstacksize, numparams, nups, is_vararg, flags (version >= 4)
        c.skip(5);
        uint32_t typesize = c.varint();
        c.skip(typesize);
        uint32_t sizecode = c.varint();
        if (c.bad || static_cast<size_t>(sizecode) * 4 > body.size() - c.off) {
            err = "truncated code array";
            return false;
        }
        const size_t codeOff = c.off;
        uint32_t pc = 0;
        while (pc < sizecode) {
            uint32_t word = 0;
            std::memcpy(&word, body.data() + codeOff + static_cast<size_t>(pc) * 4, 4);
            const uint8_t op = static_cast<uint8_t>(word & 0xff);
            if (op >= LOP__COUNT) {
                err = "instruction opcode out of range";
                return false;
            }
            const int len = Luau::getOpLength(static_cast<LuauOpcode>(op));
            if (pc + static_cast<uint32_t>(len) > sizecode) {
                err = "opcode overruns code array";
                return false;
            }
            // Low byte of the little-endian instruction word is the opcode.
            body[codeOff + static_cast<size_t>(pc) * 4] =
                static_cast<char>(static_cast<uint8_t>(op * kEncodeMul));
            pc += static_cast<uint32_t>(len);
        }
        c.off = protoStart + protoSize;
        if (c.off > body.size()) {
            err = "proto size overruns blob";
            return false;
        }
    }
    c.varint();  // main proto id
    if (c.bad) {
        err = "truncated main id";
        return false;
    }
    if (c.off != body.size()) {
        err = "trailing bytes after main id";
        return false;
    }
    return true;
}

bool ensure_tables(std::string& err) {
    if (g_solver) return true;

    wchar_t dir[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"RBXEXEC_TABLES", dir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) {
        wchar_t local[MAX_PATH]{};
        DWORD m = GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH);
        if (m == 0 || m >= MAX_PATH) {
            err = "LOCALAPPDATA unavailable";
            return false;
        }
        std::wstring path = local;
        path += L"\\rbxexec\\tables";
        if (path.size() >= MAX_PATH) {
            err = "tables path too long";
            return false;
        }
        std::memcpy(dir, path.c_str(), (path.size() + 1) * sizeof(wchar_t));
    }

    auto* solver = new (std::nothrow) xsig::Solver();
    if (!solver) {
        err = "out of memory";
        return false;
    }
    std::string loadErr;
    if (!solver->Load(dir, loadErr)) {
        delete solver;
        err = loadErr + " in " + narrow(dir);
        return false;
    }
    g_solver = solver;
    log::write("api: signer ready (tables=%s)", narrow(dir).c_str());
    return true;
}

bool sign_body(const std::string& body, std::string& out, std::string& err) {
    if (body.empty() || body[0] == 0) {
        err = "not compiled bytecode";
        return false;
    }

    std::lock_guard lock(g_sign_mu);
    if (!ensure_tables(err)) return false;

    std::array<uint8_t, 32> hash{};
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, body.data(), body.size());
    blake3_hasher_finalize(&h, hash.data(), hash.size());

    xsig::Bits target{};
    for (int i = 0; i < 8; ++i) target.Low |= uint64_t(hash[4 + i]) << (i * 8);
    for (int i = 0; i < 4; ++i) target.High |= uint64_t(hash[12 + i]) << (i * 8);

    xsig::Bits sig{};
    if (!g_solver->Solve(target, sig, err)) return false;

    // The signature is all 128 bits of the preimage: Low -> bytes 0..7 and
    // High -> bytes 8..15. The target only pins 96 bits, but the top 32 bits
    // are NOT free to drop - Evaluate() reads all 16 input bytes, so zeroing
    // bytes 12..15 yields a trailer the client rejects as corrupted.
    std::array<uint8_t, 16> sb{};
    for (int i = 0; i < 8; ++i) sb[i] = uint8_t(sig.Low >> (i * 8));
    for (int i = 0; i < 8; ++i) sb[8 + i] = uint8_t(sig.High >> (i * 8));

    out = body;
    out.reserve(body.size() + 24);
    out.append(reinterpret_cast<const char*>(sb.data()), sb.size());
    for (int i = 0; i < 4; ++i)
        out.push_back(static_cast<char>(sb[i] ^ uint8_t(kTrailerKey >> (i * 8))));
    for (int i = 0; i < 4; ++i) out.push_back(static_cast<char>(sb[i] ^ kTrailerMarker[i]));
    return true;
}

}  // namespace rbx::sign
