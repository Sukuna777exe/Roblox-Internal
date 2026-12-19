// language: C++, file: tools/bcprobe.cpp, target: Windows x64, links Luau.VM.dll
// *luau_load pushes a result or an error string on every attempt, so the stack
//  must be cleared between tries or the next parse reads a frame that already
//  holds a previous error object.*
//
// Purpose: answer two questions offline, where a malformed stream costs a
// process exit instead of a live client crash.
//   1. Is a given compiler output a stream this Luau parses at its exact length?
//   2. For a bytecode body captured out of a heap (length unknown), what is the
//      shortest prefix length the parser accepts? That length is the real blob
//      size, and it is the only size worth handing to the live loader.

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// The VM DLL is built with `LUA_API=extern "C" __declspec(dllexport)`, but the
// shipped headers declare plain C++ linkage. Without this wrapper every symbol
// links as a mangled name and the link fails on all five calls.
extern "C" {
#include "lua.h"
#include "lualib.h"
}

namespace {

std::vector<char> slurp(const char* path, bool& ok) {
    ok = false;
    std::vector<char> out;
    FILE* f = nullptr;
    if (fopen_s(&f, path, "rb") != 0 || !f) return out;
    std::fseek(f, 0, SEEK_END);
    const long n = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (n > 0) {
        out.resize(static_cast<size_t>(n));
        if (std::fread(out.data(), 1, out.size(), f) != out.size()) out.clear();
    }
    std::fclose(f);
    ok = !out.empty();
    return out;
}

// One parse attempt on a private lua_State. Returns the loader status; on
// failure `err` holds the message the VM raised.
int try_body(const char* data, size_t size, const char* chunkname, std::string& err) {
    lua_State* L = luaL_newstate();
    if (!L) {
        err = "<no state>";
        return -1;
    }
    const int st = luau_load(L, chunkname, data, size, 0);
    if (st != 0) {
        const char* msg = lua_tostring(L, -1);
        err = msg ? msg : "<no message>";
    } else {
        const int t = lua_type(L, -1);
        err = t == LUA_TFUNCTION ? "function" : ("type " + std::to_string(t));
    }
    lua_close(L);
    return st;
}

void hexdump(const std::vector<char>& b, size_t n) {
    for (size_t i = 0; i < n && i < b.size(); ++i) std::printf("%02X", (unsigned char)b[i]);
    std::printf("\n");
}

// Structural measurer. Luau's own reader does no bounds checking at all
// (`memcpy(&result, data + offset, sizeof(T))` in lvmload.cpp), so a truncated
// buffer parses "successfully" by reading whatever follows it in the heap. That
// is why the local parser accepted an 8-byte body and why the live client died
// on truncated sweeps. This walks the container format instead, where every
// length is explicit:
//   header | string table | userdata remap (types 3) | proto table (size per
//   proto) | main proto id
struct Reader {
    const unsigned char* d = nullptr;
    size_t n = 0, o = 0;
    bool bad = false;

    bool need(size_t k) {
        if (o + k < o || o + k > n) {
            bad = true;
            return false;
        }
        return true;
    }
    unsigned char u8() {
        if (!need(1)) return 0;
        return d[o++];
    }
    uint32_t varint() {
        uint32_t r = 0;
        unsigned shift = 0;
        for (int i = 0; i < 5; ++i) {
            const unsigned char b = u8();
            if (bad) return 0;
            r |= static_cast<uint32_t>(b & 127) << shift;
            shift += 7;
            if (!(b & 128)) break;
        }
        return r;
    }
};

bool measure(const std::vector<char>& b, size_t& end, std::string& why) {
    Reader r{reinterpret_cast<const unsigned char*>(b.data()), b.size()};
    const unsigned ver = r.u8();
    if (r.bad) { why = "truncated in header"; return false; }
    if (ver == 0) { why = "version 0: error blob, not bytecode"; return false; }
    unsigned tv = 0;
    if (ver >= 4) tv = r.u8();
    const uint32_t strings = r.varint();
    if (r.bad) { why = "truncated at string count"; return false; }
    if (strings > (1u << 20)) { why = "insane string count"; return false; }
    for (uint32_t i = 0; i < strings; ++i) {
        const uint32_t len = r.varint();
        if (r.bad) { why = "truncated at string length"; return false; }
        if (!r.need(len)) { why = "string past end"; return false; }
        r.o += len;
    }
    if (tv == 3) {
        for (;;) {
            const unsigned idx = r.u8();
            if (r.bad) { why = "truncated in userdata remap"; return false; }
            if (idx == 0) break;
            const uint32_t len = r.varint();
            if (!r.need(len)) { why = "userdata name past end"; return false; }
            r.o += len;
        }
    }
    if (ver < 12) { why = "pre-v12 blobs carry no proto size"; return false; }
    const uint32_t protos = r.varint();
    if (r.bad) { why = "truncated at proto count"; return false; }
    if (protos > (1u << 16)) { why = "insane proto count"; return false; }
    for (uint32_t i = 0; i < protos; ++i) {
        const uint32_t psize = r.varint();
        if (r.bad) { why = "truncated at proto size"; return false; }
        if (!r.need(psize)) { why = "proto body past end"; return false; }
        r.o += psize;
    }
    const uint32_t mainid = r.varint();
    if (r.bad) { why = "truncated at main id"; return false; }
    if (mainid >= protos) { why = "main proto id out of range"; return false; }
    end = r.o;
    std::printf("layout: version=%u types=%u strings=%u protos=%u main=%u end=%zu\n",
                ver, tv, strings, protos, mainid, end);
    return true;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::printf("usage: bcprobe <file> [--strip N] [--at N] [--sweep LO HI [--step K]] [--quiet]\n");
        return 2;
    }
    bool ok = false;
    std::vector<char> file = slurp(argv[1], ok);
    if (!ok) {
        std::printf("read failed: %s\n", argv[1]);
        return 2;
    }

    size_t strip = 0, at = 0, lo = 0, hi = 0, step = 1;
    bool do_at = false, do_sweep = false, quiet = false, do_measure = false;
    for (int i = 2; i < argc; ++i) {
        const char* a = argv[i];
        auto next = [&]() -> size_t {
            if (i + 1 >= argc) return 0;
            return static_cast<size_t>(std::strtoull(argv[++i], nullptr, 0));
        };
        if (!std::strcmp(a, "--strip")) strip = next();
        else if (!std::strcmp(a, "--at")) { at = next(); do_at = true; }
        else if (!std::strcmp(a, "--sweep")) { lo = next(); hi = next(); do_sweep = true; }
        else if (!std::strcmp(a, "--step")) { const size_t s = next(); step = s ? s : 1; }
        else if (!std::strcmp(a, "--quiet")) quiet = true;
        else if (!std::strcmp(a, "--measure")) do_measure = true;
    }
    if (strip > file.size()) {
        std::printf("strip %zu > file %zu\n", strip, file.size());
        return 2;
    }

    const char* body = file.data() + strip;
    const size_t body_size = file.size() - strip;
    std::printf("file %s size=%zu strip=%zu body=%zu\n", argv[1], file.size(), strip, body_size);
    if (body_size >= 8) {
        std::printf("body[0..16] ");
        hexdump(std::vector<char>(body, body + 16), 16);
    }

    if (do_measure) {
        size_t end = 0;
        std::string why;
        if (measure(std::vector<char>(body, body + body_size), end, why)) {
            std::printf("measured body length %zu (file body %zu, slack %zu)\n", end, body_size,
                        body_size >= end ? body_size - end : 0);
            if (end < body_size) {
                std::printf("tail[%zu..%zu] ", end, end + 16);
                hexdump(std::vector<char>(body + end, body + body_size), 16);
            }
        } else {
            std::printf("measure failed: %s\n", why.c_str());
        }
    }

    if (do_at) {
        std::string err;
        const int st = try_body(body, at, "=probe", err);
        std::printf("at %zu -> st=%d  %s\n", at, st, err.c_str());
    }

    if (do_sweep) {
        if (hi == 0 || hi > body_size) hi = body_size;
        std::printf("sweep %zu..%zu step %zu\n", lo, hi, step ? step : 1);
        size_t first_ok = 0, last_ok = 0;
        int ok_count = 0;
        std::string first_err;
        for (size_t n = lo; n <= hi; n += (step ? step : 1)) {
            std::string err;
            const int st = try_body(body, n, "=probe", err);
            if (st == 0) {
                if (!first_ok) { first_ok = n; first_err = err; }
                last_ok = n;
                ++ok_count;
            } else if (!quiet && n <= lo + 8) {
                std::printf("  n=%zu st=%d %s\n", n, st, err.c_str());
            }
        }
        if (first_ok) {
            std::printf("first accepted length %zu (%s)", first_ok, first_err.c_str());
            std::printf(", last accepted %zu, accepted count %d\n", last_ok, ok_count);
        } else {
            std::printf("nothing accepted in %zu..%zu\n", lo, hi);
        }
    }

    if (!do_at && !do_sweep) {
        std::string err;
        const int st = try_body(body, body_size, "=probe", err);
        std::printf("exact %zu -> st=%d  %s\n", body_size, st, err.c_str());
    }
    return 0;
}
