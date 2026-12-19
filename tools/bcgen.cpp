// language: C++, file: tools/bcgen.cpp, target: Windows x64, links rbxluau (static compiler)
// *The 0.751 client's loader expects the low byte of every instruction word
//  to be the opcode multiplied by 227 (mod 256). The bundled 0.750 compiler
//  has no BytecodeEncoder hook, so this tool compiles, walks each proto's
//  code array with Luau::getOpLength, and rewrites the opcode bytes itself.*
//
// Modes:
//   bcgen <src.lua> <out.bin>            compile + encode -> body file
//   bcgen --decode-check <body.bin>      parse an encoded body and verify the walk
//   bcgen --no-encode <src.lua> <out>    plain compile (diagnostic)
//
// Body file is the raw Luau payload (header + strings + protos + main id).
// The 8-byte magic and the 24-byte signature trailer are added by sign751.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"
#include "Luau/Compiler.h"

namespace {

// 227 * 203 == 1 (mod 256), so decoding is byte * 203.
constexpr int kEncodeMul = 227;
constexpr int kDecodeMul = 203;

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

bool transform(std::vector<uint8_t>& blob, bool encode, std::string& err, int& nproto,
               int& ninsn) {
    Cursor c{blob.data(), blob.size()};
    uint8_t version = c.u8();
    if (c.bad || version < 12 || version > 14) {
        err = "unsupported bytecode version " + std::to_string((int)version);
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
        // userdata type remapping: u8 index (0 terminates), varint string id each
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
    nproto = (int)protoCount;
    ninsn = 0;
    for (uint32_t pi = 0; pi < protoCount; ++pi) {
        uint32_t protoSize = c.varint();
        size_t protoStart = c.off;
        if (c.bad) {
            err = "truncated protoSize at proto " + std::to_string(pi);
            return false;
        }
        // maxstacksize, numparams, nups, is_vararg, flags
        c.skip(5);
        uint32_t typesize = c.varint();
        c.skip(typesize);
        uint32_t sizecode = c.varint();
        if (c.bad || (size_t)sizecode * 4 > blob.size() - c.off) {
            err = "truncated code array in proto " + std::to_string(pi);
            return false;
        }
        size_t codeOff = c.off;
        uint32_t pc = 0;
        while (pc < sizecode) {
            uint32_t word = 0;
            std::memcpy(&word, blob.data() + codeOff + (size_t)pc * 4, 4);
            uint8_t raw = (uint8_t)(word & 0xff);
            int op = encode ? (int)raw : (int)((raw * kDecodeMul) & 0xff);
            if (op >= LOP__COUNT) {
                char buf[160];
                std::snprintf(buf, sizeof buf, "proto %u pc %u: bad %s opcode 0x%02x", pi, pc,
                              encode ? "raw" : "decoded", raw);
                err = buf;
                return false;
            }
            int len = Luau::getOpLength((LuauOpcode)op);
            if (pc + (uint32_t)len > sizecode) {
                char buf[160];
                std::snprintf(buf, sizeof buf, "proto %u pc %u: opcode %d length %d overruns sizecode %u",
                              pi, pc, op, len, sizecode);
                err = buf;
                return false;
            }
            // Encode writes op*227; decode writes the plain opcode back so the
            // round-trip check can compare the decoded stream byte for byte.
            blob[codeOff + (size_t)pc * 4] = (uint8_t)(encode ? (op * kEncodeMul) : op);
            pc += (uint32_t)len;
            ++ninsn;
        }
        // Jump straight to the end: constants, nested protos, lineinfo, debuginfo,
        // feedback vector and cost all live inside protoSize (version >= 12).
        c.off = protoStart + protoSize;
        if (c.off > blob.size()) {
            err = "protoSize overruns blob in proto " + std::to_string(pi);
            return false;
        }
    }
    c.varint();  // main proto id
    if (c.bad) {
        err = "truncated main id";
        return false;
    }
    if (c.off != blob.size()) {
        err = "trailing " + std::to_string(blob.size() - c.off) + " bytes after main id";
        return false;
    }
    return true;
}

std::vector<uint8_t> slurp(const char* path) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return {};
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
}

void hex(const uint8_t* p, size_t n) {
    for (size_t i = 0; i < n; ++i) std::printf("%02x", p[i]);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: bcgen <src.lua> <out.bin> | bcgen --decode-check <body.bin> | bcgen --no-encode <src.lua> <out.bin>\n");
        return 2;
    }

    if (std::strcmp(argv[1], "--decode-check") == 0 && argc >= 3) {
        auto body = slurp(argv[2]);
        if (body.empty()) {
            std::printf("cannot read %s\n", argv[2]);
            return 2;
        }
        std::string err;
        int nproto = 0, ninsn = 0;
        if (!transform(body, false, err, nproto, ninsn)) {
            std::printf("decode-check FAILED: %s\n", err.c_str());
            return 1;
        }
        std::printf("decode-check ok: %zu bytes, %d protos, %d instructions\n", body.size(), nproto, ninsn);
        return 0;
    }

    bool encode = true;
    int arg = 1;
    if (std::strcmp(argv[1], "--no-encode") == 0) {
        encode = false;
        arg = 2;
    }
    if (argc < arg + 2) {
        std::printf("usage: bcgen <src.lua> <out.bin>\n");
        return 2;
    }
    const char* srcPath = argv[arg];
    const char* outPath = argv[arg + 1];
    auto raw = slurp(srcPath);
    std::string source(raw.begin(), raw.end());

    Luau::CompileOptions opt;
    opt.optimizationLevel = 1;
    opt.debugLevel = 2;  // client compiles with debugLevel=2 (integration/native.cpp)
    std::string blob = Luau::compile(source, opt);
    if (blob.empty()) {
        std::printf("compile returned nothing\n");
        return 1;
    }
    if ((unsigned char)blob[0] == 0) {
        std::printf("compile error:%s\n", blob.c_str() + 1);
        return 1;
    }

    std::vector<uint8_t> body(blob.begin(), blob.end());
    std::vector<uint8_t> original = body;
    std::string err;
    int nproto = 0, ninsn = 0;
    if (!transform(body, encode, err, nproto, ninsn)) {
        std::printf("%s FAILED: %s\n", encode ? "encode" : "walk", err.c_str());
        return 1;
    }
    if (encode) {
        // Round-trip: decode the encoded body and require the exact pre-encoded bytes.
        std::vector<uint8_t> back = body;
        std::string derr;
        int dp = 0, di = 0;
        if (!transform(back, false, derr, dp, di) || back != original) {
            std::printf("round-trip FAILED: %s\n", derr.c_str());
            return 1;
        }
    }

    std::ofstream o(outPath, std::ios::binary);
    if (!o) {
        std::printf("cannot write %s\n", outPath);
        return 1;
    }
    o.write(reinterpret_cast<const char*>(body.data()), (std::streamsize)body.size());
    std::printf("compiled %zu bytes -> %s (%zu bytes, version %u types %u, %d protos, %d insns, encode=%d)\n",
                raw.size(), outPath, body.size(), (unsigned)body[0], (unsigned)body[1], nproto, ninsn,
                encode ? 1 : 0);
    std::printf("head ");
    hex(body.data(), body.size() < 24 ? body.size() : 24);
    std::printf("\n");
    return 0;
}
