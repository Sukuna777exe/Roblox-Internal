// file: src/luau/api.cpp — export/pattern/RVA resolution for every Luau symbol used
#include "luau/api.hpp"

#include "common/mem.hpp"
#include "common/log.hpp"
#include "core/vm_gc.hpp"
#include "core/vm_hash.hpp"
#include "core/vm_proto.hpp"
#include "core/vm_stack.hpp"
#include "luau/sign.hpp"

#include <Luau/Compiler.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <unordered_set>
#include <vector>

namespace rbx::luau {

Types types;
int GLOBALSINDEX = -10002;
int REGISTRYINDEX = -10000;

lua_State* (RBX_CALL* lua_newstate)(lua_Alloc, void*) = nullptr;
lua_State* (RBX_CALL* lua_newthread)(lua_State*) = nullptr;
lua_State* (RBX_CALL* lua_mainthread)(lua_State*) = nullptr;
void (RBX_CALL* lua_close)(lua_State*) = nullptr;

int (RBX_CALL* lua_gettop)(lua_State*) = nullptr;
void (RBX_CALL* lua_settop)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_type)(lua_State*, int) = nullptr;
const char* (RBX_CALL* lua_typename)(lua_State*, int) = nullptr;
const char* (RBX_CALL* lua_tolstring)(lua_State*, int, size_t*) = nullptr;
const char* (RBX_CALL* luaL_tolstring)(lua_State*, int, size_t*) = nullptr;
int (RBX_CALL* lua_toboolean)(lua_State*, int) = nullptr;
void* (RBX_CALL* lua_touserdata)(lua_State*, int) = nullptr;
lua_State* (RBX_CALL* lua_tothread)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_isnumber)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_isstring)(lua_State*, int) = nullptr;

void (RBX_CALL* lua_pushnil)(lua_State*) = nullptr;
void (RBX_CALL* lua_pushboolean)(lua_State*, int) = nullptr;
void (RBX_CALL* lua_pushinteger)(lua_State*, int) = nullptr;
void (RBX_CALL* lua_pushnumber)(lua_State*, double) = nullptr;
void (RBX_CALL* lua_pushvector)(lua_State*, float, float, float) = nullptr;
void (RBX_CALL* lua_pushlightuserdata)(lua_State*, void*) = nullptr;
void (RBX_CALL* lua_pushlstring)(lua_State*, const char*, size_t) = nullptr;
const char* (RBX_CALL* lua_pushfstring)(lua_State*, const char*, ...) = nullptr;
const char* (RBX_CALL* lua_pushvfstring)(lua_State*, const char*, char*) = nullptr;
void (RBX_CALL* lua_pushvalue)(lua_State*, int) = nullptr;
void (RBX_CALL* lua_remove)(lua_State*, int) = nullptr;
void (RBX_CALL* lua_replace)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_setfenv)(lua_State*, int) = nullptr;
void* (RBX_CALL* luaH_new)(lua_State*) = nullptr;
int (RBX_CALL* lua_tointegerx)(lua_State*, int, int*) = nullptr;
void (RBX_CALL* lua_pushcclosurek)(lua_State*, lua_CFunction, const char*, int,
                                   lua_Continuation) = nullptr;

int (RBX_CALL* lua_getfield)(lua_State*, int, const char*) = nullptr;
void (RBX_CALL* lua_setfield)(lua_State*, int, const char*) = nullptr;
int (RBX_CALL* lua_rawgeti)(lua_State*, int, int) = nullptr;
void (RBX_CALL* lua_rawseti)(lua_State*, int, int) = nullptr;
void (RBX_CALL* lua_createtable)(lua_State*, int, int) = nullptr;
int (RBX_CALL* lua_setmetatable)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_next)(lua_State*, int) = nullptr;

int (RBX_CALL* lua_pcall)(lua_State*, int, int, int) = nullptr;
int (RBX_CALL* lua_resume)(lua_State*, lua_State*, int) = nullptr;
int (RBX_CALL* lua_status)(lua_State*) = nullptr;
int (RBX_CALL* lua_ref)(lua_State*, int) = nullptr;
int (RBX_CALL* lua_unref)(lua_State*, int) = nullptr;

int (RBX_CALL* luau_load)(lua_State*, const char*, const char*, size_t, int) = nullptr;
char* (RBX_CALL* luau_compile)(const char*, size_t, void*, size_t*) = nullptr;

int (RBX_CALL* cocreate)(lua_State*) = nullptr;
void (RBX_CALL* proto_set_caps)(void* proto, const void* mask_ptr) = nullptr;
int (RBX_CALL* luau_load_core)(lua_State*, const char*, const char*, size_t, int) = nullptr;
int (RBX_CALL* rawrunprotected)(lua_State*, Pfunc, void*) = nullptr;
int (RBX_CALL* lua_checkstack)(lua_State*, int) = nullptr;

void (RBX_CALL* luaL_sandboxthread)(lua_State*) = nullptr;
void (RBX_CALL* luaL_traceback)(lua_State*, lua_State*, const char*, int) = nullptr;
const char* (RBX_CALL* lua_debugtrace)(lua_State*) = nullptr;
lua_Callbacks* (RBX_CALL* lua_callbacks)(lua_State*) = nullptr;

namespace {

// luau_load is the one symbol no public dump and no pattern in this image
// settles: the loader core is only reachable through the protected call it
// wraps, so its RVA is either supplied by the probe's report (executor.ini
// [functions] luau_load = rva:0x...) or it is a guess. A guessed RVA is a jump
// into the middle of an instruction, so execution stays refused until the key
// is present. Overridable is not the same as known.
bool g_load_confirmed = false;

// Set when bind() resolved a complete published C API. The execution path then
// runs on real symbols and never touches the client RVA table.
bool g_public_api = false;

// Set by verify_primitives() when the client's lua_pushfstring/lua_tolstring
// pair round-tripped a known payload. to_string only trusts lua_tolstring for
// strings after that check, so a stale RVA degrades to the offset scan instead
// of turning every string into "<string>".
bool g_strings_verified = false;

// The real loader takes its payload as a 16-byte {data, size} view, not as five
// scalar arguments: at 0x200D1B0 (0.751.1602) the second parameter is read as [rdx] = data and
// [rdx+8] = size, the third is stored into LoadContext+0x30 as the chunk name and
// the fourth (r9d) into +0x48 as the environment index. The five-argument shape
// this project assumed is not this build's ABI, so the call is wrapped once here
// and the rest of the executor keeps its (L, name, data, size, env) signature.
using LoadRawFn = int(RBX_CALL*)(lua_State*, const void*, const char*, int);
LoadRawFn g_load_raw = nullptr;

// 0.751.1602 loader shape (RVA 0x200D1B0), read out of the client itself:
//
//   0x200D217  cmp rcx, 8                ; 1594: 0x200D1DB (branch grew 4B)
//   0x200D221  mov rdx, [rdx]            ; rdx = the {data,size} view
//   0x200D224  mov rax, [rdx]            ; first qword of the blob
//   0x200D227  cmp rax, cs:qword +0x6BC2388
//   0x200D22E  jnz <error path>          ; status 3, no parse attempted
//   0x200D234  lea r15, [rcx-8]          ; size - 8
//   0x200D238  lea r13, [rdx+8]          ; data + 8
//
// So the client's luau_load does not take a bare Luau blob: an eight-byte,
// build-pinned signature sits in .rdata and the payload is re-based past it.
// Upstream Luau (the bundled compiler) emits no such prefix, which is exactly
// why every load returned LUA_ERRSYNTAX (3) while the blob itself was valid.
//
// The constant is derived from that comparison at bind time, never hardcoded:
// it moves with the build, and a stale bitting is a rejected chunk at best.
unsigned char g_load_sig[8]{};
bool g_load_sig_ok = false;

void derive_load_signature(uintptr_t load_addr, uintptr_t module_base, size_t module_size) {
    // Hyperion answers ReadProcessMemory on the client's own code pages with a
    // fault even for the calling process, so mem::read returns false there
    // while the page is plainly mapped and about to be executed. The compare
    // constant lives in .rdata, not in those code pages: read the code when it
    // is readable (derivation), otherwise read the build-pinned data address
    // (fallback). Nothing here is written.
    auto inside = [&](uintptr_t at, size_t n) {
        return module_base && at >= module_base && at + n <= module_base + module_size;
    };
    auto read_at = [&](uintptr_t at, void* out, size_t n) {
        if (mem::read(at, out, n)) return true;
        if (!inside(at, n) || !mem::readable(at, n)) return false;
        std::memcpy(out, reinterpret_cast<const void*>(at), n);
        return true;
    };

    auto take = [&](uintptr_t at, const char* how) {
        unsigned char sig[8]{};
        if (!read_at(at, sig, sizeof sig)) return false;
        static const unsigned char zero[8]{};
        if (std::memcmp(sig, zero, sizeof sig) == 0) return false;
        std::memcpy(g_load_sig, sig, sizeof sig);
        g_load_sig_ok = true;
        log::write("api: load signature %02x%02x%02x%02x%02x%02x%02x%02x from 0x%llx (%s)",
                   sig[0], sig[1], sig[2], sig[3], sig[4], sig[5], sig[6], sig[7],
                   (unsigned long long)at, how);
        return true;
    };

    unsigned char code[0x200]{};
    const bool code_ok = read_at(load_addr, code, sizeof code);
    if (!code_ok) {
        MEMORY_BASIC_INFORMATION mbi{};
        const SIZE_T vq = VirtualQuery(reinterpret_cast<const void*>(load_addr), &mbi, sizeof mbi);
        log::write("api: loader bytes unreadable (vq=%zu state=0x%lx protect=0x%lx) - pinned constant path",
                   (size_t)vq, vq == sizeof(mbi) ? (unsigned long)mbi.State : 0ul,
                   vq == sizeof(mbi) ? (unsigned long)mbi.Protect : 0ul);
    }

    // Two passes: first require the compare to be followed by a long
    // conditional branch (the documented shape), then accept any qword compare
    // whose target reads as a non-zero constant.
    if (code_ok) {
        for (int pass = 0; pass < 2 && !g_load_sig_ok; ++pass) {
            for (size_t i = 0; i + 13 <= sizeof code; ++i) {
                const bool cmp_rax = code[i] == 0x48 && code[i + 1] == 0x3B && code[i + 2] == 0x05;
                const bool cmp_mem = code[i] == 0x48 && code[i + 1] == 0x39 && code[i + 2] == 0x05;
                if (!cmp_rax && !cmp_mem) continue;
                if (pass == 0 && (code[i + 7] != 0x0F || (code[i + 8] & 0xF0) != 0x80)) continue;

                int32_t disp = 0;
                std::memcpy(&disp, code + i + 3, 4);
                const uintptr_t target = load_addr + i + 7 + static_cast<intptr_t>(disp);
                if (take(target, "derived")) break;
            }
        }
    }

    // 0.751.0.7511602: the qword compared at luau_load+0x77 (RVA 0x200D227)
    // sits at image+0x6BC2388, unchanged from 1594 (its code disp moved). That
    // data page is build-pinned and the only copy that stays reachable when
    // the code read is refused.
    if (!g_load_sig_ok) {
        constexpr uintptr_t kPinnedSigRva = 0x6BC2388;
        if (!take(module_base + kPinnedSigRva, "pinned rva")) {
            log::write("api: load signature unavailable - chunks pass through unprefixed");
        }
    }
}

int RBX_CALL luau_load_thunk(lua_State* L, const char* chunkname, const char* data, size_t size,
                             int env) {
    if (!g_load_raw) return -1;

    struct View {
        const char* data;
        size_t size;
    };
    const char* name = chunkname ? chunkname : "=script";

    if (g_load_sig_ok && data && size &&
        (size < 8 || std::memcmp(data, g_load_sig, 8) != 0)) {
        // Prefix once, here: env prelude, user scripts and loadstring all
        // arrive through this one door, and a blob that already carries the
        // signature is passed through untouched.
        std::vector<char> blob;
        blob.reserve(size + 8);
        blob.insert(blob.end(), g_load_sig, g_load_sig + 8);
        blob.insert(blob.end(), data, data + size);
        View view{blob.data(), blob.size()};
        const int st = g_load_raw(L, &view, name, env);
        if (st != 0 && st != 1) {
            const size_t n = size < 8 ? size : 8;
            char head[24]{};
            for (size_t k = 0; k < n; ++k) std::snprintf(head + k * 3, 4, "%02x ", (unsigned char)data[k]);
            log::write("api: luau_load status=%d after signature (size=%zu head=%s)", st, size, head);
        }
        // 0.751 returns 0 on success - verified against the client's own call
        // site at 0x7FF71D213637: `mov edi, eax; test edi, edi; jnz error`.
        // The old `st == 1 ? 0 : st` normalisation turned every parse failure
        // (status 1) into a reported success and hid this defect for days.
        return st;
    }

    View view{data, size};
    return g_load_raw(L, &view, name, env);
}

uintptr_t parse_hex(std::string_view s) {
    if (s.rfind("0x", 0) == 0 || s.rfind("0X", 0) == 0) s.remove_prefix(2);
    return (uintptr_t)std::strtoull(std::string(s).c_str(), nullptr, 16);
}

std::string trim(std::string_view s) {
    size_t a = 0;
    while (a < s.size() && (s[a] == ' ' || s[a] == '\t')) ++a;
    size_t b = s.size();
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) --b;
    return std::string(s.substr(a, b - a));
}

struct Resolver {
    const scan::Module& module;
    const cfg::Config& config;
    std::vector<std::string> missing;
    int bound = 0;
    int optional_bound = 0;

    std::optional<uintptr_t> from_config(const std::string& name) {
        auto it = config.functions.find(name);
        if (it == config.functions.end()) return std::nullopt;
        const std::string& v = it->second;
        if (v.rfind("rva:", 0) == 0) return (uintptr_t)module.base + parse_hex(trim(v.substr(4)));
        if (v.rfind("abs:", 0) == 0) return parse_hex(trim(v.substr(4)));
        if (v.rfind("pattern:", 0) == 0) return scan::pattern(module, trim(v.substr(8)));
        if (v.find('?') != std::string::npos || v.find(' ') != std::string::npos)
            return scan::pattern(module, trim(v));
        return (uintptr_t)module.base + parse_hex(v);
    }

    template <typename T>
    bool bind_one(T& out, const char* name, bool required) {
        if (auto addr = from_config(name)) {
            out = reinterpret_cast<T>(*addr);
            log::write("api: %-26s = %p (config)", name, (void*)*addr);
            ++bound;
            return true;
        }
        if (auto addr = scan::export_contains(module, name)) {
            out = reinterpret_cast<T>(*addr);
            log::write("api: %-26s = %p (export %ls)", name, (void*)*addr, module.leaf.c_str());
            ++bound;
            return true;
        }
        for (const auto& m : scan::modules()) {
            if (m.base == module.base) continue;
            if (auto addr = scan::export_contains(m, name)) {
                out = reinterpret_cast<T>(*addr);
                log::write("api: %-26s = %p (export %ls)", name, (void*)*addr, m.leaf.c_str());
                ++bound;
                return true;
            }
        }
        if (required) {
            missing.push_back(name);
            log::write("api: %-26s MISSING", name);
        } else {
            log::write("api: %-26s unavailable (optional)", name);
        }
        return false;
    }
};

}  // namespace

bool bind(const scan::Module& module, const cfg::Config& config, std::string& err) {
    GLOBALSINDEX = config.globals_index;
    REGISTRYINDEX = config.registry_index;

    Resolver r{module, config, {}, 0, 0};

    r.bind_one(lua_newstate, "lua_newstate", false);
    r.bind_one(lua_newthread, "lua_newthread", true);
    r.bind_one(lua_mainthread, "lua_mainthread", false);
    r.bind_one(lua_close, "lua_close", false);

    r.bind_one(lua_gettop, "lua_gettop", true);
    r.bind_one(lua_settop, "lua_settop", true);
    r.bind_one(lua_type, "lua_type", true);
    r.bind_one(lua_typename, "lua_typename", true);
    r.bind_one(lua_tolstring, "lua_tolstring", true);
    r.bind_one(luaL_tolstring, "luaL_tolstring", false);
    r.bind_one(lua_toboolean, "lua_toboolean", false);
    r.bind_one(lua_touserdata, "lua_touserdata", false);
    r.bind_one(lua_tothread, "lua_tothread", true);

    r.bind_one(lua_pushnil, "lua_pushnil", true);
    r.bind_one(lua_pushboolean, "lua_pushboolean", true);
    r.bind_one(lua_pushinteger, "lua_pushinteger", true);
    r.bind_one(lua_pushnumber, "lua_pushnumber", false);
    r.bind_one(lua_pushlstring, "lua_pushlstring", true);
    r.bind_one(lua_pushvalue, "lua_pushvalue", true);
    r.bind_one(lua_remove, "lua_remove", true);
    r.bind_one(lua_replace, "lua_replace", false);
    r.bind_one(lua_tointegerx, "lua_tointegerx", false);
    r.bind_one(lua_pushcclosurek, "lua_pushcclosurek", true);

    // Optional extensions: a host that publishes these gets exact string reads,
    // a real vector push and the raw table constructor. Absent is fine - every
    // call site below checks the pointer first.
    r.bind_one(lua_isnumber, "lua_isnumber", false);
    r.bind_one(lua_isstring, "lua_isstring", false);
    r.bind_one(lua_pushvector, "lua_pushvector", false);
    r.bind_one(lua_pushlightuserdata, "lua_pushlightuserdata", false);
    r.bind_one(lua_pushfstring, "lua_pushfstring", false);
    r.bind_one(lua_setfenv, "lua_setfenv", false);

    r.bind_one(lua_getfield, "lua_getfield", true);
    r.bind_one(lua_setfield, "lua_setfield", true);
    r.bind_one(lua_rawgeti, "lua_rawgeti", true);
    r.bind_one(lua_rawseti, "lua_rawseti", true);
    r.bind_one(lua_createtable, "lua_createtable", true);
    r.bind_one(lua_setmetatable, "lua_setmetatable", true);
    r.bind_one(lua_next, "lua_next", false);

    r.bind_one(lua_pcall, "lua_pcall", true);
    r.bind_one(lua_resume, "lua_resume", true);
    r.bind_one(lua_status, "lua_status", true);
    r.bind_one(lua_ref, "lua_ref", true);
    r.bind_one(lua_unref, "lua_unref", true);

    r.bind_one(luau_load, "luau_load", true);
    r.bind_one(luau_compile, "luau_compile", false);

    r.bind_one(luaL_sandboxthread, "luaL_sandboxthread", false);
    r.bind_one(luaL_traceback, "luaL_traceback", false);
    r.bind_one(lua_debugtrace, "lua_debugtrace", false);
    r.bind_one(lua_callbacks, "lua_callbacks", false);

    log::write("api: bound %d symbols from %ls", r.bound, module.leaf.c_str());
    if (!r.missing.empty()) {
        err = "missing:";
        for (auto& m : r.missing) err += " " + m;
        log::write("api: %s", err.c_str());
        return false;
    }
    if (!luaL_tolstring) log::write("api: warning: luaL_tolstring absent, printing is limited");

    // The whole required set is present, so this process publishes the Luau C
    // API. That decides the execution path: luau_load IS the loader here, and
    // luaD_rawrunprotected does not exist to wrap it.
    g_public_api = lua_newthread != nullptr && luau_load != nullptr && lua_resume != nullptr;
    if (g_public_api) {
        luau_load_core = luau_load;
        g_load_raw = nullptr;
        g_load_confirmed = true;
        cocreate = nullptr;         // coroutine.create is Lua-side only
        rawrunprotected = nullptr;  // not exported by the public VM
        log::write("api: public execution path armed (newthread=%p load=%p resume=%p)",
                   (void*)lua_newthread, (void*)luau_load, (void*)lua_resume);
    }
    return true;
}

void set_types_from_table_tag(int tag) {
    if (tag != 5 && tag != 6) {
        log::write("api: registry tag %d is not a known LUA_TTABLE value", tag);
        return;
    }
    Types t;
    if (tag == 6) {
        // Vector build: the Value union is 12 bytes and LUA_TVECTOR sits at 4,
        // which is why the client's TValue carries its tag at +0xC.
        t = Types{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, true};
    } else {
        t = Types{0, 1, 2, 3, -1, 4, 5, 6, 7, 8, true};
    }
    types = t;
    log::write("api: types from registry tag %d (table=%d function=%d thread=%d vector=%d)", tag,
               types.table, types.function, types.thread, types.vector);
}

bool exec_ready() {
    if (g_public_api)
        return lua_newthread != nullptr && luau_load_core != nullptr && lua_resume != nullptr;
    return g_load_confirmed && cocreate != nullptr && luau_load_core != nullptr &&
           lua_resume != nullptr && rawrunprotected != nullptr;
}

bool public_api() { return g_public_api; }

void resolve_types(lua_State* L) {
    if (types.resolved || !L || !lua_typename) return;

    // lua_typename(L, t) takes a *tag*, not a stack index. Luau's table covers
    // 0..LUA_NUMTAGS-1 and answers "userdata" for anything past the end, so the
    // second time a name appears the walk is done: taking the last match would
    // stamp userdata = 12 on a vector build, and every later tag comparison
    // against types.userdata would be wrong.
    Types t{};
    int found = 0;
    const char* seen[16]{};
    int nseen = 0;
    for (int i = 0; i <= 15; ++i) {
        const char* n = lua_typename(L, i);
        if (!n) continue;

        bool dup = false;
        for (int k = 0; k < nseen; ++k) {
            if (!std::strcmp(seen[k], n)) {
                dup = true;
                break;
            }
        }
        if (dup) break;  // past LUA_NUMTAGS: the table is repeating
        if (nseen < 16) seen[nseen++] = n;

        if (!std::strcmp(n, "nil")) t.nil = i;
        else if (!std::strcmp(n, "boolean")) t.boolean = i;
        else if (!std::strcmp(n, "lightuserdata")) t.lightuserdata = i;
        else if (!std::strcmp(n, "number")) t.number = i;
        else if (!std::strcmp(n, "vector")) t.vector = i;
        else if (!std::strcmp(n, "string")) t.string = i;
        else if (!std::strcmp(n, "table")) t.table = i;
        else if (!std::strcmp(n, "function")) t.function = i;
        else if (!std::strcmp(n, "userdata")) t.userdata = i;
        else if (!std::strcmp(n, "thread")) t.thread = i;
        else continue;  // buffer or a tag this build added: not modelled
        ++found;
    }

    // Nothing was named the way Luau names it: leave the registry-derived map
    // (or the defaults) in place rather than installing a half-filled one.
    if (!found || t.table == 0 || t.string == 0) {
        log::write("api: lua_typename did not name the tag map (found=%d) - keeping current", found);
        return;
    }

    t.resolved = true;
    types = t;
    log::write("api: types nil=%d bool=%d num=%d str=%d table=%d fn=%d ud=%d thread=%d "
               "lightud=%d vector=%d",
               types.nil, types.boolean, types.number, types.string, types.table, types.function,
               types.userdata, types.thread, types.lightuserdata, types.vector);
}

bool push_globals(lua_State* L) {
    if (!L) return false;
    // Public API: LUA_GLOBALSINDEX resolves to the thread's own globals table,
    // which is the object getrenv() is supposed to hand back.
    if (g_public_api && lua_pushvalue) {
        lua_pushvalue(L, GLOBALSINDEX);
        return true;
    }
    auto gt = *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kGtOffset);
    if (!gt) return false;
    if (lua_checkstack && !lua_checkstack(L, 2)) return false;

    // Push the globals table as a TValue: value at +0, tag at +0xC. No C API is
    // exported by this client, so the push is written straight through L->top.
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    *reinterpret_cast<uintptr_t*>(*top) = gt;
    *reinterpret_cast<int32_t*>(*top + 0xC) = types.table;
    *top += 0x10;
    return true;
}

std::string compile_to_bytecode(const std::string& source) {
    // Set RBXEXEC_DUMP_BC=<path> to write the compiled body to disk. The loader
    // only says "corrupted"; the only way to argue with it is to have the bytes
    // it refused, side by side with a blob it accepted.
    auto dump = [](const std::string& blob) {
        const char* path = std::getenv("RBXEXEC_DUMP_BC");
        if (!path || !*path) return;
        std::ofstream f(path, std::ios::binary | std::ios::trunc);
        if (f) f.write(blob.data(), static_cast<std::streamsize>(blob.size()));
    };
    // Preferred path: the engine's own compiler, so bytecode always matches the
    // target VM exactly. Most shipping builds do not export luau_compile, so the
    // bundled Luau compiler (pinned in CMakeLists.txt) is the working fallback.
    if (luau_compile) {
        // Opaque, generously sized options blob: optimizationLevel=1, debugLevel=1,
        // rest zero. Avoids depending on the engine's libc or struct layout.
        alignas(16) unsigned char options[256]{};
        *reinterpret_cast<int*>(options) = 1;
        *reinterpret_cast<int*>(options + 4) = 1;

        size_t out_size = 0;
        char* buf = luau_compile(source.data(), source.size(), options, &out_size);
        if (buf) {
            std::string out(buf, out_size);
            std::free(buf);
            dump(out);
            return out;
        }
    }

    Luau::CompileOptions options;
    options.optimizationLevel = 1;
    options.debugLevel = 2;  // the client compiles with debugLevel=2 (integration/native.cpp)
    std::string body = Luau::compile(source, options);

    // The 0.751 loader decodes every opcode low byte as byte * 203 (the
    // compiler writes opcode * 227) and verifies a 24-byte trailer signature
    // over the payload before parsing. Without both transforms a compiled
    // body is rejected before the first instruction runs. luau_load_thunk
    // adds the 8-byte magic; here the body gets encoded, then signed.
    //
    // Public-API host (stock Luau.VM.dll, offline rbxtarget): its luau_load is
    // the raw loader and expects the compiler's own output. Encoding/signing
    // there crashes the host with an access violation on the first resume
    // (measured 2026-12-17 02:58:37: rbxtarget 0xc0000005 right after
    // "compiled payload encoded+signed body=3980"). The container belongs to
    // the protected client loader only.
    if (g_public_api) {
        dump(body);
        return body;
    }

    std::string err;
    if (!sign::encode_opcodes(body, err)) {
        log::write("api: opcode encode failed: %s", err.c_str());
        dump(body);
        return body;
    }
    std::string signedBody;
    if (!sign::sign_body(body, signedBody, err)) {
        log::write("api: trailer sign failed: %s", err.c_str());
        dump(body);
        return body;
    }
    log::write("api: compiled payload encoded+signed (body=%zu total=%zu)", body.size(),
               signedBody.size());
    dump(signedBody);
    return signedBody;
}

namespace {

// Every value read here comes out of the live VM. __try/__except is inert in a
// manually mapped image (no module-list entry, so no UNWIND_INFO), so each read
// is validated against the page map first. A stale index or a tag this build
// numbers differently must read as "unknown", never take the process down.
bool safe_read(uintptr_t at, void* out, size_t n) { return mem::read(at, out, n); }

uintptr_t tv_address(lua_State* L, int index) {
    uintptr_t base = 0, top = 0;
    if (!safe_read(reinterpret_cast<uintptr_t>(L) + kBaseOffset, &base, sizeof(base))) return 0;
    if (!safe_read(reinterpret_cast<uintptr_t>(L) + kTopOffset, &top, sizeof(top))) return 0;
    if (top < base) return 0;

    uintptr_t tv = 0;
    if (index > 0) tv = base + static_cast<uintptr_t>(index - 1) * 0x10;
    else if (index < 0) tv = top - static_cast<uintptr_t>(-index) * 0x10;
    else return 0;

    if (tv < base || tv + 0x10 > top) return 0;
    return tv;
}

// TString layout is derived, not assumed: for a candidate data offset, the
// dword immediately before it must equal the distance to the terminating NUL.
// Luau allocates one byte of terminator and stores len right before data, so a
// wrong offset fails both checks. The winning offset is cached for the session.
bool try_string_at(uintptr_t ts, uintptr_t off, std::string& out) {
    uint32_t len = 0;
    if (!safe_read(ts + off - 4, &len, 4)) return false;
    if (len > (1u << 24)) return false;

    char term = 0;
    if (!safe_read(ts + off + len, &term, 1) || term != 0) return false;

    out.assign(len, '\0');
    if (len && !safe_read(ts + off, &out[0], len)) return false;
    return true;
}

bool read_tstring(uintptr_t ts, std::string& out) {
    if (!ts) return false;

    // One page-map walk covers every candidate offset below; after that the
    // probes are plain loads inside a span already known to be readable.
    if (!mem::readable(ts + 0x10, 0x90)) return false;

    static uintptr_t known_off = 0;
    if (known_off && try_string_at(ts, known_off, out)) return true;

    for (uintptr_t off = 0x10; off <= 0x80; ++off) {
        if (try_string_at(ts, off, out)) {
            known_off = off;
            return true;
        }
    }
    return false;
}

}  // namespace

std::string to_string(lua_State* L, int index) {
    // Public API: ask the VM. The raw TValue walk below depends on the client's
    // 0.751 stack geometry (top 0x18 / base 0x30 / tag +0xC) and is wrong for a
    // stock 0.750 host, whose stack frame is laid out differently.
    if (g_public_api) {
        if (!L) return "<no state>";
        if (lua_tolstring) {
            size_t len = 0;
            const char* s = lua_tolstring(L, index, &len);
            if (s) return std::string(s, len);
        }
        if (lua_type && lua_typename) {
            const char* tn = lua_typename(L, lua_type(L, index));
            if (tn) return std::string("<") + tn + ">";
        }
        return "<value>";
    }

    uintptr_t tv = tv_address(L, index);
    if (!tv) return "<no slot>";

    int32_t tag = -1;
    if (!safe_read(tv + 0xC, &tag, 4)) return "<unreadable>";

    // Exact read through the client's own lua_tolstring for string values. The
    // raw TString offset scan below is only a fallback for a build whose RVA did
    // not hold; a string TValue is already on the stack, so tolstring's string
    // branch is a pure header read (no allocation, no throw). Validate the
    // returned span and terminator before trusting it.
    if (tag == 5 && index != 0 && lua_tolstring) {
        size_t len = 0;
        const char* s = lua_tolstring(L, index, &len);
        if (s && len <= (1u << 24) && mem::readable(reinterpret_cast<uintptr_t>(s), len + 1) &&
            s[len] == '\0') {
            if (!g_strings_verified) {
                g_strings_verified = true;
                log::write("api: lua_tolstring live read ok (len=%zu)", len);
            }
            return std::string(s, len);
        }
    }

    switch (tag) {
        case 0:
            return "nil";
        case 1: {
            int32_t b = 0;
            safe_read(tv, &b, 4);
            return b ? "true" : "false";
        }
        case 3: {
            double d = 0;
            if (!safe_read(tv, &d, 8)) return "<bad number>";
            char buf[64];
            if (d == static_cast<double>(static_cast<long long>(d)) && d < 1e15 && d > -1e15)
                std::snprintf(buf, sizeof buf, "%lld", static_cast<long long>(d));
            else
                std::snprintf(buf, sizeof buf, "%.14g", d);
            return buf;
        }
        case 5: {
            // The verified C-API read is exact (embedded NULs, no offset scan).
            // The raw TString walk below stays as the fallback for a build whose
            // lua_tolstring RVA did not round-trip the self-test.
            if (g_strings_verified && lua_tolstring && index != 0) {
                size_t len = 0;
                const char* s = lua_tolstring(L, index, &len);
                if (s) return std::string(s, len);
            }
            uintptr_t ts = 0;
            safe_read(tv, &ts, 8);
            std::string s;
            if (read_tstring(ts, s)) return s;
            return "<string>";
        }
        case 6: {
            uintptr_t p = 0;
            safe_read(tv, &p, 8);
            char buf[40];
            std::snprintf(buf, sizeof buf, "table: 0x%llx", (unsigned long long)p);
            return buf;
        }
        case 7: {
            uintptr_t p = 0;
            safe_read(tv, &p, 8);
            char buf[40];
            std::snprintf(buf, sizeof buf, "function: 0x%llx", (unsigned long long)p);
            return buf;
        }
        case 9: {
            uintptr_t p = 0;
            safe_read(tv, &p, 8);
            char buf[40];
            std::snprintf(buf, sizeof buf, "thread: 0x%llx", (unsigned long long)p);
            return buf;
        }
        default: {
            char buf[40];
            std::snprintf(buf, sizeof buf, "<tag %d>", tag);
            return buf;
        }
    }
}

void stack_pop(lua_State* L, int n) {
    if (!L || n <= 0) return;
    if (g_public_api && lua_settop && lua_gettop) {
        int top = lua_gettop(L);
        lua_settop(L, top - n);
        return;
    }
    auto top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    *top -= (uintptr_t)n * 0x10;
}

int top_index(lua_State* L) {
    if (!L) return 0;
    if (g_public_api && lua_gettop) return lua_gettop(L);

    uintptr_t base = 0, top = 0;
    if (!safe_read(reinterpret_cast<uintptr_t>(L) + kBaseOffset, &base, 8)) return 0;
    if (!safe_read(reinterpret_cast<uintptr_t>(L) + kTopOffset, &top, 8)) return 0;
    if (top < base) return 0;
    const uintptr_t delta = top - base;
    if (delta % 0x10) return 0;  // not a TValue-aligned frame: do not guess an index
    const int count = static_cast<int>(delta / 0x10);
    return count > 0 ? count : 0;
}

bool push_string(lua_State* L, const char* s, size_t n) {
    if (!L) return false;
    if (!s) n = 0;
    if (lua_pushlstring) {
        lua_pushlstring(L, s ? s : "", n);
        return true;
    }
    if (!lua_pushvfstring) return false;
    // 0.751 ABI: rdx=fmt, r8=char* va_list. luaO_pushvfstring formats into a
    // 512-byte buffer (LUA_BUFFERSIZE=512) and truncates at 511 bytes, so this
    // single-push form only handles payloads up to kPushChunkMax.
    if (n > kPushChunkMax) return false;
    // The client formatter is a C-string call: an embedded NUL cannot survive.
    for (size_t i = 0; i < n; ++i) {
        if (s[i] == '\0') return false;
    }
    // luaO_pushvfstring reads its %s argument with strlen and truncates at 511
    // bytes, so the payload must be NUL-terminated at exactly n bytes. Callers
    // that slice a larger buffer (the bridge's HTTP body chunks) hand over a
    // pointer that is not terminated at n; passing it straight through lets
    // pushvfstring read to the end of the buffer and truncate, duplicating
    // bytes at every slice boundary (measured: 1318 B body arrived as 1380 B).
    char slice[kPushChunkMax + 1];
    if (n) std::memcpy(slice, s, n);
    slice[n] = '\0';
    const char* q = slice;
    char* va = reinterpret_cast<char*>(&q);
    lua_pushvfstring(L, "%s", va);
    return true;
}

bool push_string(lua_State* L, const std::string& s) { return push_string(L, s.data(), s.size()); }

bool push_string_chunks(lua_State* L, const char* s, size_t n, int& chunks_out) {
    chunks_out = 0;
    if (!L) return false;
    if (!s) n = 0;
    if (lua_pushlstring) {
        lua_pushlstring(L, s ? s : "", n);
        chunks_out = 1;
        return true;
    }
    if (!lua_pushvfstring) return false;
    for (size_t i = 0; i < n; ++i) {
        if (s[i] == '\0') return false;
    }
    const char* p = s ? s : "";
    size_t off = 0;
    do {
        size_t len = n - off;
        if (len > kPushChunkMax) len = kPushChunkMax;
        // Each slice is NUL-terminated inside the source buffer only if we copy;
        // luaO_pushvfstring reads with strlen, so hand it a temporary slice.
        char slice[kPushChunkMax + 1];
        if (len) std::memcpy(slice, p + off, len);
        slice[len] = '\0';
        const char* q = slice;
        char* va = reinterpret_cast<char*>(&q);
        lua_pushvfstring(L, "%s", va);
        ++chunks_out;
        off += len;
    } while (off < n);
    return true;
}

bool push_string_chunks(lua_State* L, const std::string& s, int& chunks_out) {
    return push_string_chunks(L, s.data(), s.size(), chunks_out);
}

bool push_nil(lua_State* L) {
    if (!L) return false;
    if (lua_pushnil) {
        lua_pushnil(L);
        return true;
    }
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    const uintptr_t top_slot = reinterpret_cast<uintptr_t>(L) + kTopOffset;
    uintptr_t top = 0;
    if (!safe_read(top_slot, &top, sizeof(top))) return false;
    unsigned char zero[0x10]{};
    if (!mem::write(top, zero, sizeof(zero))) return false;
    top += 0x10;
    if (!mem::write(top_slot, &top, sizeof(top))) return false;
    return true;
}

bool push_number(lua_State* L, double v) {
    if (!L) return false;
    if (lua_pushnumber) {
        lua_pushnumber(L, v);
        return true;
    }
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    const uintptr_t top_slot = reinterpret_cast<uintptr_t>(L) + kTopOffset;
    uintptr_t top = 0;
    if (!safe_read(top_slot, &top, sizeof(top))) return false;
    unsigned char raw[0x10]{};
    std::memcpy(raw, &v, sizeof(v));
    *reinterpret_cast<uint32_t*>(raw + 0xC) = static_cast<uint32_t>(types.number);
    if (!mem::write(top, raw, sizeof(raw))) return false;
    top += 0x10;
    if (!mem::write(top_slot, &top, sizeof(top))) return false;
    return true;
}

bool push_bool(lua_State* L, bool v) {
    if (!L) return false;
    if (lua_pushboolean) {
        lua_pushboolean(L, v ? 1 : 0);
        return true;
    }
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    const uintptr_t top_slot = reinterpret_cast<uintptr_t>(L) + kTopOffset;
    uintptr_t top = 0;
    if (!safe_read(top_slot, &top, sizeof(top))) return false;
    unsigned char raw[0x10]{};
    *reinterpret_cast<int32_t*>(raw) = v ? 1 : 0;
    *reinterpret_cast<uint32_t*>(raw + 0xC) = static_cast<uint32_t>(types.boolean);
    if (!mem::write(top, raw, sizeof(raw))) return false;
    top += 0x10;
    if (!mem::write(top_slot, &top, sizeof(top))) return false;
    return true;
}

bool read_number(lua_State* L, int index, double& out) {
    if (!L) return false;
    const uintptr_t tv = tv_address(L, index);
    if (!tv) return false;
    int32_t tag = -1;
    if (!safe_read(tv + 0xC, &tag, 4)) return false;
    if (tag == types.number) {
        double d = 0;
        if (!safe_read(tv, &d, 8)) return false;
        out = d;
        return true;
    }
    if (tag == types.string) {
        const std::string s = to_string(L, index);
        if (s.empty()) return false;
        char* end = nullptr;
        const double d = std::strtod(s.c_str(), &end);
        if (end == s.c_str()) return false;
        out = d;
        return true;
    }
    return false;
}

bool push_value(lua_State* L, int index) {
    if (!L) return false;
    if (lua_pushvalue) {
        lua_pushvalue(L, index);
        return true;
    }
    const uintptr_t tv = tv_address(L, index);
    if (!tv) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;

    unsigned char raw[0x10]{};
    if (!safe_read(tv, raw, sizeof(raw))) return false;
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    std::memcpy(reinterpret_cast<void*>(*top), raw, sizeof(raw));
    *top += 0x10;
    return true;
}

bool push_table(lua_State* L) {
    if (!L) return false;
    if (lua_createtable) {
        lua_createtable(L, 0, 0);
        return true;
    }
    if (!luaH_new) return false;
    void* table = luaH_new(L);
    if (!table) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;

    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    auto* value = reinterpret_cast<uintptr_t*>(*top);
    value[0] = reinterpret_cast<uintptr_t>(table);
    value[1] = 0;
    *reinterpret_cast<uint32_t*>(*top + 0xC) = static_cast<uint32_t>(types.table);
    *top += 0x10;
    return true;
}

bool verify_primitives(lua_State* L) {
    if (!L) return false;

    // A numeric round-trip is the safe probe on a captured state: lua_pushnumber
    // advances top (measurable), lua_tolstring converts the number in place and
    // returns its TString data. That one call proves the tolstring RVA that the
    // string scanner depends on.
    //
    // Measured 14:16:33: the bound lua_pushfstring returns *without* pushing
    // (top unchanged, then a fixed two-slot pop walked top below base and
    // corrupted the frame). So never count pops here - restore top to the exact
    // value read before the probe, once, at the end.
    uintptr_t before = 0;
    const uintptr_t top_slot = reinterpret_cast<uintptr_t>(L) + kTopOffset;
    if (!safe_read(top_slot, &before, sizeof(before))) {
        log::write("api: self-test skipped (top unreadable)");
        return false;
    }

    bool good = false;
    if (lua_pushnumber && lua_tolstring) {
        lua_pushnumber(L, 6.0);
        size_t len = 0;
        const char* back = lua_tolstring(L, -1, &len);
        good = back && len == 1 && back[0] == '6';
        log::write("api: self-test pushnumber/read = %s (back=%p len=%zu)",
                   good ? "ok" : "FAILED", (const void*)back, len);
    } else {
        log::write("api: self-test skipped (pushnumber %p tolstring %p)",
                   (void*)lua_pushnumber, (void*)lua_tolstring);
    }

    uintptr_t after = 0;
    if (safe_read(top_slot, &after, sizeof(after)) && after != before) {
        mem::write(top_slot, &before, sizeof(before));
        log::write("api: probe top restored %p -> %p", (void*)after, (void*)before);
    }

    g_strings_verified = good;
    return good;
}

std::string read_last(lua_State* L) {    if (!L) return "<no state>";
    if (g_public_api) {
        if (!lua_gettop) return "<no state>";
        if (lua_gettop(L) <= 0) return "<empty>";
        return to_string(L, -1);
    }
    auto top = *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    auto base = *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kBaseOffset);
    if (top <= base) return "<empty>";
    return to_string(L, -1);
}

int native_call(lua_State* L, const char* name, int argbase, int nargs);

namespace {

// Module base captured by bind_core so the Batch 2 closure layer can reach the
// verified 0.751 RVAs (luaF_newLclosure, the page allocator, the GC gate).
uintptr_t g_image_base = 0;

void* closure_at(lua_State* L, int index) {
    const uintptr_t tv = tv_address(L, index);
    if (!tv) return nullptr;
    uint32_t tt = 0;
    if (!mem::read(tv + 0xc, &tt, 4)) return nullptr;
    if (tt != static_cast<uint32_t>(types.function)) return nullptr;
    uint64_t cl = 0;
    if (!mem::read(tv, &cl, 8)) return nullptr;
    return reinterpret_cast<void*>(cl);
}

bool push_function(lua_State* L, void* cl) {
    if (!L || !cl) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    auto* slot = reinterpret_cast<uintptr_t*>(*top);
    slot[0] = reinterpret_cast<uintptr_t>(cl);
    slot[1] = 0;
    *reinterpret_cast<uint32_t*>(reinterpret_cast<char*>(*top) + 0xC) =
        static_cast<uint32_t>(types.function);
    *top += 0x10;
    return true;
}

bool push_table_ptr(lua_State* L, void* table) {
    if (!L || !table) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    auto* slot = reinterpret_cast<uintptr_t*>(*top);
    slot[0] = reinterpret_cast<uintptr_t>(table);
    slot[1] = 0;
    *reinterpret_cast<uint32_t*>(reinterpret_cast<char*>(*top) + 0xC) =
        static_cast<uint32_t>(types.table);
    *top += 0x10;
    return true;
}

// A new L closure sharing the source's Proto, env and upvalue cells, built by
// the client's own luaF_newLclosure (0x25522D0). Everything the builder fills
// in is left alone; only the two header bytes it derives from the Proto and the
// upref array are copied from the source so the clone is field-identical.
void* new_l_clone(lua_State* L, uintptr_t src) {
    uint8_t nup = 0;
    uint64_t proto = 0, env = 0;
    if (!mem::read(src + kClosureNup, &nup, 1)) return nullptr;
    if (!mem::read(src + kClosureProto, &proto, 8) || !proto) return nullptr;
    if (!mem::read(src + kClosureEnv, &env, 8)) return nullptr;

    using NewLFn = void* (RBX_CALL*)(lua_State*, int, void*, void*);
    void* cl = reinterpret_cast<NewLFn>(g_image_base + kRvaNewLClosure)(
        L, static_cast<int>(nup), reinterpret_cast<void*>(env), reinterpret_cast<void*>(proto));
    if (!cl) return nullptr;

    uint8_t sp[2] = {0, 0};
    if (mem::read(src + 3, sp, 2))
        mem::write(reinterpret_cast<uintptr_t>(cl) + 3, sp, 2);
    if (nup) {
        const size_t n = static_cast<size_t>(nup) * 0x10;
        uint8_t buf[0x10 * 255];
        if (mem::read(src + kClosureUprefs, buf, n))
            mem::write(reinterpret_cast<uintptr_t>(cl) + kClosureUprefs, buf, n);
    }
    return cl;
}

// A new C closure carrying the source's f, env, cont, debugname and upvals.
// Allocated through the client's page allocator with the exact recipe the
// inlined nup=0 builder at 0x1f5a410 uses (docs/CLOSURE_RVE.md section 6).
void* new_c_clone(lua_State* L, uintptr_t src) {
    uint8_t nup = 0, memcat = 0, stacksize = 0x14;
    if (!mem::read(src + kClosureNup, &nup, 1)) return nullptr;
    if (!mem::read(src + kClosureStackSize, &stacksize, 1)) return nullptr;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + 4, &memcat, 1)) return nullptr;
    const size_t objSize = 0x30 + static_cast<size_t>(nup) * 0x10;

    uint64_t gp = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + kGlobalOffset, &gp, 8) || !gp) return nullptr;
    const uintptr_t g = static_cast<uintptr_t>(gp);

    // GC gate, exactly as the client's own builder runs it before allocating.
    {
        uint64_t thresh = 0, bytes = 0;
        if (mem::read(g, &thresh, 8) && mem::read(g + 8, &bytes, 8) && bytes >= thresh) {
            using GateFn = void (RBX_CALL*)(lua_State*, int);
            reinterpret_cast<GateFn>(g_image_base + kRvaGcStep)(L, 1);
        }
    }
    // Thread barrier: relink L into the grayagain list when its bit is set.
    {
        uint8_t flags = 0;
        if (mem::read(reinterpret_cast<uintptr_t>(L) + 2, &flags, 1) && (flags & 4)) {
            flags = static_cast<uint8_t>(flags & ~4);
            mem::write(reinterpret_cast<uintptr_t>(L) + 2, &flags, 1);
            uint64_t grayagain = 0;
            if (mem::read(g + 0x28, &grayagain, 8)) {
                const uintptr_t self = reinterpret_cast<uintptr_t>(L);
                mem::write(self + 0x60, &grayagain, 8);
                mem::write(g + 0x28, &self, 8);
            }
        }
    }
    if (lua_checkstack && !lua_checkstack(L, 1)) return nullptr;

    using AllocFn = void* (RBX_CALL*)(lua_State*, void*, uint32_t, uint32_t, uint32_t);
    void* page = reinterpret_cast<AllocFn>(g_image_base + kRvaAllocChunk)(
        L, reinterpret_cast<void*>(g + 0x1b8), static_cast<uint32_t>(0x40 + objSize),
        static_cast<uint32_t>(objSize), 1);
    if (!page) return nullptr;
    const uintptr_t page_addr = reinterpret_cast<uintptr_t>(page);
    const uintptr_t obj = page_addr + 0x40;
    {
        uint32_t osz = 0, off = 0, used = 0;
        if (mem::read(page_addr + 0x24, &osz, 4) && mem::read(page_addr + 0x30, &off, 4)) {
            off -= osz;
            mem::write(page_addr + 0x30, &off, 4);
        }
        if (mem::read(page_addr + 0x34, &used, 4)) {
            used += 1;
            mem::write(page_addr + 0x34, &used, 4);
        }
    }

    // Accounting the standalone path does right after the allocation.
    {
        uint64_t bytes = 0;
        if (mem::read(g + 8, &bytes, 8)) {
            bytes += objSize;
            mem::write(g + 8, &bytes, 8);
        }
        const uintptr_t acc = g + static_cast<size_t>(memcat) * 8 + 0x3848;
        uint64_t cur = 0;
        if (mem::read(acc, &cur, 8)) {
            cur += objSize;
            mem::write(acc, &cur, 8);
        }
    }
    {
        uint64_t obs = 0;
        if (mem::read(g + 0x6d0, &obs, 8) && obs) {
            using ObsFn = void (RBX_CALL*)(lua_State*, void*, uint32_t, uint32_t, uint8_t,
                                           uint32_t, uint32_t);
            reinterpret_cast<ObsFn>(obs)(L, reinterpret_cast<void*>(obj), 0,
                                         static_cast<uint32_t>(objSize), memcat, 7, 0);
        }
    }

    uint8_t colour = 3;
    {
        uint8_t m = 0;
        if (mem::read(g + 0x12, &m, 1)) colour = static_cast<uint8_t>(m & 3);
    }
    uint8_t hdr[8] = {static_cast<uint8_t>(types.function), memcat, colour, stacksize, 0, 1, nup, 0};
    if (!mem::write(obj, hdr, 8)) return nullptr;
    uint64_t zero = 0;
    mem::write(obj + 8, &zero, 8);  // gclist

    uint64_t env = 0, dbgname = 0, srcCont = 0, fn = 0;
    if (!mem::read(src + kClosureEnv, &env, 8) ||
        !mem::read(src + kClosureProto, &dbgname, 8) ||
        !mem::read(src + kClosureCont, &srcCont, 8) ||
        !mem::read(src + kClosureFn, &fn, 8))
        return nullptr;
    // cont is encoded as (cl+0x20) - fnptr and equals cl+0x20 when null, so the
    // field has to be re-encoded for the clone's own address.
    const uint64_t fnptr = src + 0x20 - srcCont;
    const uint64_t newCont = obj + 0x20 - fnptr;

    mem::write(obj + kClosureEnv, &env, 8);
    mem::write(obj + kClosureProto, &dbgname, 8);
    mem::write(obj + kClosureCont, &newCont, 8);
    mem::write(obj + kClosureFn, &fn, 8);
    if (nup) {
        const size_t n = static_cast<size_t>(nup) * 0x10;
        uint8_t buf[0x10 * 256];
        if (!mem::read(src + kClosureUpvals, buf, n)) return nullptr;
        if (!mem::write(obj + kClosureUpvals, buf, n)) return nullptr;
    }
    return reinterpret_cast<void*>(obj);
}

bool push_tvalue_bytes(lua_State* L, const uint8_t* raw) {
    if (!L || !raw) return false;
    uint8_t tmp[16];
    if (!mem::read(reinterpret_cast<uintptr_t>(raw), tmp, 16)) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    if (!mem::write(*top, tmp, 16)) return false;
    *top += 0x10;
    return true;
}

// Write barrier for a value stored into a GC object. Follows the 0.750
// luaC_barrier macro gate: collectable value, black container, white value.
void barrier_obj(lua_State* L, uintptr_t container, uint32_t vtag, uintptr_t vobj) {
    if (!L || !container || !vobj || !g_image_base) return;
    if (vtag < static_cast<uint32_t>(types.string)) return;
    uint8_t cm = 0, vm = 0;
    if (!mem::read(container + 2, &cm, 1) || !(cm & 4)) return;
    if (!mem::read(vobj + 2, &vm, 1) || (vm & 3) == 0) return;
    using BarrierFn = void (RBX_CALL*)(lua_State*, void*, void*);
    reinterpret_cast<BarrierFn>(g_image_base + kRvaBarrierF)(
        L, reinterpret_cast<void*>(container), reinterpret_cast<void*>(vobj));
}

// Builds a nup=0 C closure through the verified 0.751 builder recipe (page
// allocator, accounting, observer hook, header +0x00010014). Returns the raw
// closure object; the caller pushes it with push_function.
void* build_cfunction(lua_State* L, lua_CFunction fn) {
    if (!L || !fn || !g_image_base) return nullptr;
    uint64_t gp = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + kGlobalOffset, &gp, 8) || !gp) return nullptr;
    const uintptr_t g = static_cast<uintptr_t>(gp);
    uint8_t memcat = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + 4, &memcat, 1)) return nullptr;
    const size_t objSize = 0x30;

    {
        uint64_t thresh = 0, bytes = 0;
        if (mem::read(g, &thresh, 8) && mem::read(g + 8, &bytes, 8) && bytes >= thresh) {
            using GateFn = void (RBX_CALL*)(lua_State*, int);
            reinterpret_cast<GateFn>(g_image_base + kRvaGcStep)(L, 1);
        }
    }
    {
        uint8_t flags = 0;
        if (mem::read(reinterpret_cast<uintptr_t>(L) + 2, &flags, 1) && (flags & 4)) {
            flags = static_cast<uint8_t>(flags & ~4);
            mem::write(reinterpret_cast<uintptr_t>(L) + 2, &flags, 1);
            uint64_t grayagain = 0;
            if (mem::read(g + 0x28, &grayagain, 8)) {
                const uintptr_t self = reinterpret_cast<uintptr_t>(L);
                mem::write(self + 0x60, &grayagain, 8);
                mem::write(g + 0x28, &self, 8);
            }
        }
    }
    if (lua_checkstack && !lua_checkstack(L, 1)) return nullptr;

    uint64_t env = 0;
    {
        uint64_t ci = 0, base_ci = 0;
        mem::read(reinterpret_cast<uintptr_t>(L) + kCiOffset, &ci, 8);
        mem::read(reinterpret_cast<uintptr_t>(L) + 0x80, &base_ci, 8);
        if (ci == base_ci) {
            mem::read(reinterpret_cast<uintptr_t>(L) + kGtOffset, &env, 8);
        } else if (ci) {
            uint64_t func = 0, cl = 0;
            if (mem::read(static_cast<uintptr_t>(ci) + 8, &func, 8) && func &&
                mem::read(static_cast<uintptr_t>(func), &cl, 8) && cl)
                mem::read(static_cast<uintptr_t>(cl) + kClosureEnv, &env, 8);
        }
        if (!env) mem::read(reinterpret_cast<uintptr_t>(L) + kGtOffset, &env, 8);
    }

    using AllocFn = void* (RBX_CALL*)(lua_State*, void*, uint32_t, uint32_t, uint32_t);
    void* page = reinterpret_cast<AllocFn>(g_image_base + kRvaAllocChunk)(
        L, reinterpret_cast<void*>(g + 0x1b8), static_cast<uint32_t>(0x40 + objSize),
        static_cast<uint32_t>(objSize), 1);
    if (!page) return nullptr;
    const uintptr_t obj = reinterpret_cast<uintptr_t>(page) + 0x40;
    {
        uint32_t osz = 0, off = 0, used = 0;
        if (mem::read(reinterpret_cast<uintptr_t>(page) + 0x24, &osz, 4) &&
            mem::read(reinterpret_cast<uintptr_t>(page) + 0x30, &off, 4)) {
            off -= osz;
            mem::write(reinterpret_cast<uintptr_t>(page) + 0x30, &off, 4);
        }
        if (mem::read(reinterpret_cast<uintptr_t>(page) + 0x34, &used, 4)) {
            used += 1;
            mem::write(reinterpret_cast<uintptr_t>(page) + 0x34, &used, 4);
        }
    }
    {
        uint64_t bytes = 0;
        if (mem::read(g + 8, &bytes, 8)) {
            bytes += objSize;
            mem::write(g + 8, &bytes, 8);
        }
        const uintptr_t acc = g + static_cast<size_t>(memcat) * 8 + 0x3848;
        uint64_t cur = 0;
        if (mem::read(acc, &cur, 8)) {
            cur += objSize;
            mem::write(acc, &cur, 8);
        }
    }
    {
        uint64_t obs = 0;
        if (mem::read(g + 0x6d0, &obs, 8) && obs) {
            using ObsFn = void (RBX_CALL*)(lua_State*, void*, uint32_t, uint32_t, uint8_t,
                                           uint32_t, uint32_t);
            reinterpret_cast<ObsFn>(obs)(L, reinterpret_cast<void*>(obj), 0,
                                         static_cast<uint32_t>(objSize), memcat, 7, 0);
        }
    }

    uint8_t colour = 3;
    {
        uint8_t m = 0;
        if (mem::read(g + 0x12, &m, 1)) colour = static_cast<uint8_t>(m & 3);
    }
    uint8_t hdr[8] = {static_cast<uint8_t>(types.function), memcat, colour, 0x14, 0, 1, 0, 0};
    if (!mem::write(obj, hdr, 8)) return nullptr;
    uint64_t zero = 0;
    mem::write(obj + 8, &zero, 8);
    mem::write(obj + kClosureEnv, &env, 8);
    mem::write(obj + kClosureProto, &zero, 8);  // C debugname = NULL
    const uint64_t self = obj + kClosureCont;
    mem::write(obj + kClosureCont, &self, 8);
    const uint64_t fptr = reinterpret_cast<uintptr_t>(fn);
    mem::write(obj + kClosureFn, &fptr, 8);
    return reinterpret_cast<void*>(obj);
}

int native_dispatch_cfn(lua_State* L) {
    if (!L) return 0;
    uintptr_t base = 0, top = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(L) + kBaseOffset, &base, 8) ||
        !mem::read(reinterpret_cast<uintptr_t>(L) + kTopOffset, &top, 8))
        return 0;
    if (top < base || ((top - base) & 0xF) != 0) return 0;
    const int nargs = static_cast<int>((top - base) >> 4);
    if (nargs < 1) return 0;
    const uintptr_t opv = tv_address(L, 1);
    uint32_t optag = 0;
    if (!opv || !mem::read(opv + 0xC, &optag, 4) ||
        optag != static_cast<uint32_t>(types.string))
        return 0;
    const std::string op = to_string(L, 1);
    const int pushed = native_call(L, op.c_str(), 2, nargs - 1);
    if (pushed < 0) return push_nil(L) ? 1 : 0;
    return pushed;
}

bool upvalue_cell(uintptr_t cl, double nval, uintptr_t& cell) {
    if (!cl) return false;
    uint8_t isC = 1, nup = 0;
    if (!mem::read(cl + kClosureIsC, &isC, 1) || !mem::read(cl + kClosureNup, &nup, 1))
        return false;
    if (!(nval >= 1.0 && nval <= static_cast<double>(nup))) return false;
    const int64_t n = static_cast<int64_t>(nval);
    if (static_cast<double>(n) != nval) return false;
    if (isC) {
        cell = cl + kClosureUpvals + static_cast<size_t>(n - 1) * 0x10;
        return true;
    }
    const uintptr_t slot = cl + kClosureUprefs + static_cast<size_t>(n - 1) * 0x10;
    uint32_t tag = 0;
    if (!mem::read(slot + 0xC, &tag, 4)) return false;
    if (tag == kTagUpval) {
        uint64_t up = 0;
        if (!mem::read(slot, &up, 8) || !up) return false;
        uint64_t v = 0;
        if (!mem::read(static_cast<uintptr_t>(up) + kUpValV, &v, 8) || !v) return false;
        cell = static_cast<uintptr_t>(v);
    } else {
        cell = slot;
    }
    return true;
}

bool push_upvalue_value(lua_State* L, uintptr_t cl, double nval) {
    uintptr_t cell = 0;
    if (!upvalue_cell(cl, nval, cell)) return false;
    uint8_t raw[16];
    if (!mem::read(cell, raw, 16)) return false;
    return push_tvalue_bytes(L, raw);
}

bool set_upvalue_value(lua_State* L, uintptr_t cl, double nval, int vIndex) {
    uintptr_t cell = 0;
    if (!upvalue_cell(cl, nval, cell)) return false;
    const uintptr_t tv = tv_address(L, vIndex);
    if (!tv) return false;
    uint8_t raw[16];
    if (!mem::read(tv, raw, 16)) return false;
    if (!mem::write(cell, raw, 16)) return false;
    uint32_t vtag = 0;
    uint64_t vobj = 0;
    std::memcpy(&vtag, raw + 0xC, 4);
    std::memcpy(&vobj, raw, 8);
    barrier_obj(L, cl, vtag, static_cast<uintptr_t>(vobj));
    return true;
}

bool push_raw_metatable(lua_State* L, int index) {
    const uintptr_t tv = tv_address(L, index);
    if (!tv) return push_nil(L);
    uint32_t tag = 0;
    uint64_t obj = 0;
    if (!mem::read(tv + 0xC, &tag, 4) || !mem::read(tv, &obj, 8) || !obj) return push_nil(L);
    uint64_t mt = 0;
    if (tag == static_cast<uint32_t>(types.table)) {
        if (!mem::read(static_cast<uintptr_t>(obj) + kTableMetatable, &mt, 8)) return push_nil(L);
    } else if (tag == static_cast<uint32_t>(types.userdata)) {
        uint64_t stored = 0;
        if (!mem::read(static_cast<uintptr_t>(obj) + kUserdataMt, &stored, 8)) return push_nil(L);
        const uintptr_t field = static_cast<uintptr_t>(obj) + kUserdataMt;
        mt = stored - field;
    } else {
        return push_nil(L);
    }
    if (!mt) return push_nil(L);
    return push_table_ptr(L, reinterpret_cast<void*>(mt));
}

bool set_raw_metatable(lua_State* L, int tIndex, int mtIndex) {
    const uintptr_t ttv = tv_address(L, tIndex);
    const uintptr_t mtv = tv_address(L, mtIndex);
    if (!ttv || !mtv) return false;
    uint32_t ttag = 0, mttag = 0;
    uint64_t tobj = 0, mtobj = 0;
    if (!mem::read(ttv + 0xC, &ttag, 4) || !mem::read(ttv, &tobj, 8) || !tobj) return false;
    if (!mem::read(mtv + 0xC, &mttag, 4) || !mem::read(mtv, &mtobj, 8)) return false;
    if (mttag != 0 && mttag != static_cast<uint32_t>(types.table)) return false;
    if (mttag == 0) mtobj = 0;
    if (ttag == static_cast<uint32_t>(types.table)) {
        const uintptr_t field = static_cast<uintptr_t>(tobj) + kTableMetatable;
        if (!mem::write(field, &mtobj, 8)) return false;
        if (mtobj)
            barrier_obj(L, static_cast<uintptr_t>(tobj),
                        static_cast<uint32_t>(types.table), static_cast<uintptr_t>(mtobj));
        return true;
    }
    if (ttag == static_cast<uint32_t>(types.userdata)) {
        const uintptr_t field = static_cast<uintptr_t>(tobj) + kUserdataMt;
        const uint64_t stored = field + static_cast<uintptr_t>(mtobj);
        if (!mem::write(field, &stored, 8)) return false;
        if (mtobj)
            barrier_obj(L, static_cast<uintptr_t>(tobj),
                        static_cast<uint32_t>(types.table), static_cast<uintptr_t>(mtobj));
        return true;
    }
    return false;
}

// Pushes a raw 16-byte TValue built in local memory. Used by the Batch 3
// object/Proto/stack readers to hand a value from engine memory to Lua without
// needing the unbound Lua C API.
bool push_raw16(lua_State* L, const uint8_t raw[16]) {
    if (!L || !raw) return false;
    if (lua_checkstack && !lua_checkstack(L, 1)) return false;
    auto* top = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    if (!mem::write(*top, raw, 16)) return false;
    *top += 0x10;
    return true;
}

bool push_obj_tvalue(lua_State* L, uintptr_t obj, uint32_t tag) {
    uint8_t raw[16]{};
    std::memcpy(raw, &obj, sizeof(obj));
    std::memcpy(raw + 0xC, &tag, sizeof(tag));
    return push_raw16(L, raw);
}

// Reads a decoded debugname candidate out of Proto at `field`. +0x40 stores
// (target - field) per docs/B3_PROTO.md, so target = field + stored.
bool proto_name_at(uintptr_t proto, uintptr_t field, bool encoded_add, std::string& out) {
    uint64_t stored = 0;
    if (!mem::read(proto + field, &stored, 8) || stored == 0) return false;
    uintptr_t ts = static_cast<uintptr_t>(stored);
    if (encoded_add) ts += proto + field;
    if (!ts || (ts & 7) != 0) return false;
    return read_tstring(ts, out);
}

// Pushes the Proto metadata every debug.* proxy needs: name@0x40, name@0xE0,
// source, linedefined, numparams, is_vararg, nups, maxstack, sizecode, sizek,
// sizep. Eleven values; returns 11 or -1 when `proto` is not a Proto.
int push_proto_meta(lua_State* L, uintptr_t proto) {
    vmproto::Geometry g{};
    if (!vmproto::geometry(reinterpret_cast<const void*>(proto), g)) {
        uint8_t tag = 0;
        rbx::mem::read(proto, &tag, 1);
        log::write("protoinfo: geometry failed proto=0x%llx tag=0x%02x", (unsigned long long)proto, (unsigned)tag);
        return -1;
    }
    log::write("protoinfo: proto=0x%llx sc=%d k=%d p=%d line=%d src=0x%llx", (unsigned long long)proto,
               g.sizecode, g.sizek, g.sizep, g.linedefined, (unsigned long long)g.source);
    uint8_t flags = 0, numparams = 0, nups = 0, maxstack = 0, vararg = 0;
    mem::read(proto + vmproto::off::kFlags, &flags, 1);
    mem::read(proto + vmproto::off::kNumParams, &numparams, 1);
    mem::read(proto + vmproto::off::kNups, &nups, 1);
    mem::read(proto + vmproto::off::kMaxStackSize, &maxstack, 1);
    mem::read(proto + vmproto::off::kIsVararg, &vararg, 1);

    std::string name40, nameE0, source;
    bool has40 = proto_name_at(proto, vmproto::off::kDebugName, true, name40);
    bool hasE0 = false;
    if (flags & 8) hasE0 = proto_name_at(proto, vmproto::off::kTypeInfo, false, nameE0);
    bool hasSrc = g.source && read_tstring(g.source, source);

    int pushed = 0;
    auto done = [&]() -> int { return pushed; };
    auto fail_at = [&](const char* what) -> int {
        log::write("protoinfo: push failed at %s (lua_pushboolean=%p lua_pushlstring=%p lua_pushnil=%p "
                   "lua_pushnumber=%p checkstack=%p)", what, (void*)lua_pushboolean, (void*)lua_pushlstring,
                   (void*)lua_pushnil, (void*)lua_pushnumber, (void*)lua_checkstack);
        return -1;
    };
    if (has40) { if (!push_string(L, name40)) return fail_at("name40"); } else if (!push_nil(L)) return fail_at("nil40");
    ++pushed;
    if (hasE0) { if (!push_string(L, nameE0)) return fail_at("nameE0"); } else if (!push_nil(L)) return fail_at("nilE0");
    ++pushed;
    if (hasSrc) { if (!push_string(L, source)) return fail_at("source"); } else if (!push_nil(L)) return fail_at("nilSrc");
    ++pushed;
    if (!push_number(L, static_cast<double>(g.linedefined))) return fail_at("line"); ++pushed;
    if (!push_number(L, static_cast<double>(numparams))) return fail_at("numparams"); ++pushed;
    if (!push_bool(L, vararg != 0)) return fail_at("vararg"); ++pushed;
    if (!push_number(L, static_cast<double>(nups))) return fail_at("nups"); ++pushed;
    if (!push_number(L, static_cast<double>(maxstack))) return fail_at("maxstack"); ++pushed;
    if (!push_number(L, static_cast<double>(g.sizecode))) return fail_at("sizecode"); ++pushed;
    if (!push_number(L, static_cast<double>(g.sizek))) return fail_at("sizek"); ++pushed;
    if (!push_number(L, static_cast<double>(g.sizep))) return fail_at("sizep"); ++pushed;
    log::write("protoinfo: pushed=%d", pushed);
    return done();
}

bool closure_proto(lua_State* L, int index, uintptr_t& cl_out, uintptr_t& proto_out, bool& isC_out) {
    void* cl = closure_at(L, index);
    if (!cl) return false;
    const uintptr_t c = reinterpret_cast<uintptr_t>(cl);
    uint8_t isC = 1;
    if (!mem::read(c + kClosureIsC, &isC, 1)) return false;
    if (isC) return false;
    uint64_t proto = 0;
    if (!mem::read(c + kClosureProto, &proto, 8) || !proto) return false;
    cl_out = c;
    proto_out = static_cast<uintptr_t>(proto);
    isC_out = false;
    return true;
}

bool proto_const_addr(uintptr_t proto, int idx1, uintptr_t& addr) {
    const int n = vmproto::sizek(reinterpret_cast<const void*>(proto));
    if (idx1 < 1 || idx1 > n) return false;
    uint64_t k = 0;
    if (!mem::read(proto + vmproto::off::kConstants, &k, 8) || !k) return false;
    addr = static_cast<uintptr_t>(k) + static_cast<uintptr_t>(idx1 - 1) * 0x10;
    return true;
}

int count_gc_mode(lua_State* L, bool includeTables) {
    struct Ctx { bool tables; size_t n = 0; } ctx{includeTables};
    vmgc::for_each(L, [](void* p, uintptr_t, int tt) {
        auto* c = static_cast<Ctx*>(p);
        if (tt == vmgc::layout::kTagFunction || tt == vmgc::layout::kTagUserData ||
            (c->tables && tt == vmgc::layout::kTagTable)) ++c->n;
    }, &ctx);
    return static_cast<int>(ctx.n);
}

}  // namespace

bool push_clone(lua_State* L, int index) {
    void* src = closure_at(L, index);
    if (!src) return false;
    const uintptr_t s = reinterpret_cast<uintptr_t>(src);
    uint8_t isC = 0;
    if (!mem::read(s + kClosureIsC, &isC, 1)) return false;
    void* cl = isC ? new_c_clone(L, s) : new_l_clone(L, s);
    if (!cl) return false;
    return push_function(L, cl);
}

bool push_nups(lua_State* L, int index) {
    void* src = closure_at(L, index);
    if (!src) return false;
    uint8_t nup = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(src) + kClosureNup, &nup, 1)) return false;
    return push_number(L, static_cast<double>(nup));
}

bool morph_hook(lua_State* L, int index, int wrapperIndex, int envIndex) {
    void* target = closure_at(L, index);
    void* wrapper = closure_at(L, wrapperIndex);
    if (!target || !wrapper) return false;
    const uintptr_t w = reinterpret_cast<uintptr_t>(wrapper);
    const uintptr_t t = reinterpret_cast<uintptr_t>(target);

    uint8_t wIsC = 1;
    if (!mem::read(w + kClosureIsC, &wIsC, 1) || wIsC) return false;
    uint64_t proto = 0;
    if (!mem::read(w + kClosureProto, &proto, 8) || !proto) return false;
    uint8_t stacksize = 0;
    if (!mem::read(w + kClosureStackSize, &stacksize, 1)) return false;

    const uintptr_t etv = tv_address(L, envIndex);
    if (!etv) return false;
    uint64_t env = 0;
    if (!mem::read(etv, &env, 8) || !env) return false;

    uint8_t tIsC = 0;
    if (!mem::read(t + kClosureIsC, &tIsC, 1)) return false;
    // A C closure's upvals[] are plain TValues; read as an L closure the GC
    // would walk them as LUA_TUPVAL uprefs, so the count goes to zero first.
    if (tIsC) {
        uint8_t zero = 0;
        mem::write(t + kClosureNup, &zero, 1);
    }
    uint8_t notC = 0;
    mem::write(t + kClosureIsC, &notC, 1);
    mem::write(t + kClosureStackSize, &stacksize, 1);
    uint8_t nopreload = 0;
    mem::write(t + kClosurePreload, &nopreload, 1);
    mem::write(t + kClosureProto, &proto, 8);
    mem::write(t + kClosureEnv, &env, 8);
    // Target may already be black: the freshly created proxy env table has
    // to go on the gray list or the next GC cycle collects it from under the
    // morphed closure.
    barrier_obj(L, t, static_cast<uint32_t>(types.table), static_cast<uintptr_t>(env));
    return true;
}

int push_envs(lua_State* L) {
    struct Ctx {
        std::vector<uintptr_t> envs;
        std::vector<uintptr_t> samples;
        std::unordered_set<uintptr_t> seen;
    } ctx;

    // Memory has no allgc linked list on 0.751: replay the client's page walk
    // through vmgc::for_each (main, cage and tagged pagesets, indirect pages
    // included) instead of the old flat scan, which missed closure pages and
    // left every script env invisible.
    vmgc::for_each(L, [](void* p, uintptr_t obj, int tt) {
        auto* c = static_cast<Ctx*>(p);
        if (tt != vmgc::layout::kTagFunction || c->envs.size() >= 6000) return;
        uint8_t isC = 1;
        if (!mem::read(obj + kClosureIsC, &isC, 1) || isC != 0) return;
        uint64_t env = 0;
        if (!mem::read(obj + kClosureEnv, &env, 8) || !env) return;
        if (!c->seen.insert(static_cast<uintptr_t>(env)).second) return;
        if (vmgc::tt_of(static_cast<uintptr_t>(env)) != vmgc::layout::kTagTable) return;
        c->envs.push_back(static_cast<uintptr_t>(env));
        c->samples.push_back(obj);
    }, &ctx);

    log::write("envs: scanned closures -> %zu env tables", ctx.envs.size());
    if (lua_checkstack && !lua_checkstack(L, static_cast<int>(ctx.envs.size()) * 2 + 8)) return -1;
    int pushed = 0;
    if (!push_number(L, static_cast<double>(ctx.envs.size()))) return -1;
    ++pushed;
    for (size_t i = 0; i < ctx.envs.size(); ++i) {
        if (!push_table_ptr(L, reinterpret_cast<void*>(ctx.envs[i]))) return -1;
        if (!push_function(L, reinterpret_cast<void*>(ctx.samples[i]))) return -1;
        pushed += 2;
    }
    return pushed;
}

bool restore_closure(lua_State* L, int targetIndex, int origIndex) {
    void* target = closure_at(L, targetIndex);
    void* orig = closure_at(L, origIndex);
    if (!target || !orig) return false;
    const uintptr_t t = reinterpret_cast<uintptr_t>(target);
    const uintptr_t o = reinterpret_cast<uintptr_t>(orig);

    uint8_t isC = 0, nup = 0, stacksize = 0, preload = 0;
    if (!mem::read(o + kClosureIsC, &isC, 1)) return false;
    if (!mem::read(o + kClosureNup, &nup, 1)) return false;
    if (!mem::read(o + kClosureStackSize, &stacksize, 1)) return false;
    if (!mem::read(o + kClosurePreload, &preload, 1)) return false;
    uint64_t env = 0, x18 = 0;
    if (!mem::read(o + kClosureEnv, &env, 8)) return false;
    if (!mem::read(o + kClosureProto, &x18, 8)) return false;

    mem::write(t + kClosureStackSize, &stacksize, 1);
    mem::write(t + kClosurePreload, &preload, 1);
    mem::write(t + kClosureEnv, &env, 8);
    mem::write(t + kClosureProto, &x18, 8);
    if (isC) {
        uint64_t cont = 0, fn = 0;
        if (!mem::read(o + kClosureCont, &cont, 8)) return false;
        if (!mem::read(o + kClosureFn, &fn, 8)) return false;
        const uint64_t fnptr = o + 0x20 - cont;
        const uint64_t newCont = t + 0x20 - fnptr;
        mem::write(t + kClosureCont, &newCont, 8);
        mem::write(t + kClosureFn, &fn, 8);
        // C upvals are inline plain TValues at 0x30; the L-closure wrapper
        // that occupied this slot between hook and restore only stores one
        // upref at 0x20, so the original values must be restored verbatim or
        // a hooked C closure loses its captured state on restore.
        if (nup > 0) {
            std::vector<uint8_t> up(static_cast<size_t>(nup) * 0x10);
            if (!mem::read(o + kClosureUpvals, up.data(), up.size())) return false;
            if (!mem::write(t + kClosureUpvals, up.data(), up.size())) return false;
        }
    }
    mem::write(t + kClosureNup, &nup, 1);
    mem::write(t + kClosureIsC, &isC, 1);
    return true;
}

int native_call(lua_State* L, const char* name, int argbase, int nargs) {
    if (!L || !name) return -1;
    auto* topp = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(L) + kTopOffset);
    const uintptr_t saved_top = *topp;
    const std::string op(name);

    auto fail = [&]() -> int {
        *topp = saved_top;
        return -1;
    };

    if (op == "nups") {
        if (nargs < 1) return fail();
        return push_nups(L, argbase) ? 1 : fail();
    }
    if (op == "makefn") {
        void* cl = build_cfunction(L, native_dispatch_cfn);
        if (!cl || !push_function(L, cl)) return fail();
        return 1;
    }
    if (op == "clone") {
        if (nargs < 1) return fail();
        return push_clone(L, argbase) ? 1 : fail();
    }
    if (op == "morph") {
        if (nargs < 3) return fail();
        if (!morph_hook(L, argbase, argbase + 1, argbase + 2)) return fail();
        return push_function(L, closure_at(L, argbase)) ? 1 : fail();
    }
    if (op == "restore") {
        if (nargs < 2) return fail();
        if (!restore_closure(L, argbase, argbase + 1)) return fail();
        return push_function(L, closure_at(L, argbase)) ? 1 : fail();
    }
    if (op == "envpairs") {
        return push_envs(L);
    }
    if (op == "getuv") {
        if (nargs < 2) return fail();
        void* cl = closure_at(L, argbase);
        double n = 0;
        bool ok = cl && read_number(L, argbase + 1, n) &&
                  push_upvalue_value(L, reinterpret_cast<uintptr_t>(cl), n);
        if (!ok) {
            *topp = saved_top;
            if (!push_nil(L)) return -1;
            return 1;
        }
        return 1;
    }
    if (op == "setupv") {
        if (nargs < 3) return fail();
        void* cl = closure_at(L, argbase);
        double n = 0;
        bool ok = cl && read_number(L, argbase + 1, n) &&
                  set_upvalue_value(L, reinterpret_cast<uintptr_t>(cl), n, argbase + 2);
        if (!push_number(L, ok ? 1.0 : 0.0)) return fail();
        return 1;
    }
    if (op == "getmt") {
        if (nargs < 1) return fail();
        return push_raw_metatable(L, argbase) ? 1 : fail();
    }
    if (op == "setmt") {
        if (nargs < 2) return fail();
        const uintptr_t tv = tv_address(L, argbase);
        uint8_t copy[16];
        if (!tv || !mem::read(tv, copy, 16)) return fail();
        const bool ok = set_raw_metatable(L, argbase, argbase + 1);
        if (!ok) {
            *topp = saved_top;
            return push_nil(L) ? 1 : -1;
        }
        return push_tvalue_bytes(L, copy) ? 1 : fail();
    }
    if (op == "isro") {
        if (nargs < 1) return fail();
        const uintptr_t tv = tv_address(L, argbase);
        uint32_t tag = 0;
        uint64_t obj = 0;
        int ro = 0;
        if (tv && mem::read(tv + 0xC, &tag, 4) && mem::read(tv, &obj, 8) && obj &&
            tag == static_cast<uint32_t>(types.table)) {
            uint8_t b = 0;
            if (mem::read(static_cast<uintptr_t>(obj) + kTableReadonly, &b, 1) && b) ro = 1;
        }
        return push_number(L, static_cast<double>(ro)) ? 1 : fail();
    }
    if (op == "setro") {
        if (nargs < 2) return fail();
        const uintptr_t tv = tv_address(L, argbase);
        uint32_t tag = 0;
        uint64_t obj = 0;
        double en = 0;
        if (!tv || !mem::read(tv + 0xC, &tag, 4) || !mem::read(tv, &obj, 8) || !obj ||
            tag != static_cast<uint32_t>(types.table) ||
            !read_number(L, argbase + 1, en))
            return fail();
        if (g_image_base) {
            using SetRoFn = void (RBX_CALL*)(lua_State*, void*, uint8_t);
            reinterpret_cast<SetRoFn>(g_image_base + kRvaSetReadonly)(
                L, reinterpret_cast<void*>(obj), en != 0.0 ? 1 : 0);
        }
        return 0;
    }
    if (op == "gcstat") {
        size_t counts[16]{};
        vmgc::for_each(L, [](void* p, uintptr_t, int tt) {
            auto* c = static_cast<size_t*>(p);
            if (tt >= 0 && tt < 16) ++c[tt];
        }, counts);
        for (int i = 0; i < 16; ++i) {
            if (!push_number(L, static_cast<double>(counts[i]))) return fail();
        }
        return 16;
    }
    if (op == "gcpage") {
        double cur_d = 0, lim_d = 0, tab_d = 0;
        if (nargs < 3 || !read_number(L, argbase, cur_d) ||
            !read_number(L, argbase + 1, lim_d) || !read_number(L, argbase + 2, tab_d))
            return fail();
        if (cur_d < 0 || lim_d < 1 || lim_d > 16384) return fail();
        const uint64_t cursor = static_cast<uint64_t>(cur_d);
        const size_t limit = static_cast<size_t>(lim_d);
        const bool tables = tab_d != 0.0;
        struct PageCtx {
            uint64_t cursor = 0, seen = 0;
            size_t limit = 0;
            bool tables = false;
            std::vector<std::pair<uintptr_t, int>> out;
        } pc{cursor, 0, limit, tables, {}};
        vmgc::for_each(L, [](void* p, uintptr_t obj, int tt) {
            auto* c = static_cast<PageCtx*>(p);
            if (c->out.size() >= c->limit) return;
            const bool keep = tt == vmgc::layout::kTagFunction ||
                              tt == vmgc::layout::kTagUserData ||
                              (c->tables && tt == vmgc::layout::kTagTable);
            if (!keep) return;
            if (c->seen++ < c->cursor) return;
            c->out.emplace_back(obj, tt);
        }, &pc);
        if (lua_checkstack && !lua_checkstack(L, static_cast<int>(pc.out.size()) + 8)) return fail();
        if (!push_number(L, static_cast<double>(cursor + pc.out.size()))) return fail();
        if (!push_number(L, static_cast<double>(pc.out.size()))) return fail();
        int pushed = 2;
        for (const auto& [obj, tt] : pc.out) {
            if (!push_obj_tvalue(L, obj, static_cast<uint32_t>(tt))) return fail();
            ++pushed;
        }
        return pushed;
    }
    if (op == "protoinfo") {
        if (nargs < 1) return fail();
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!closure_proto(L, argbase, cl, proto, isC)) return fail();
        return push_proto_meta(L, proto);
    }
    if (op == "protoat") {
        if (nargs < 2) return fail();
        double idx_d = 0;
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!read_number(L, argbase + 1, idx_d) || !closure_proto(L, argbase, cl, proto, isC))
            return fail();
        if (idx_d < 1 || idx_d != static_cast<double>(static_cast<int64_t>(idx_d))) return fail();
        const int idx = static_cast<int>(idx_d);
        if (idx > vmproto::sizep(reinterpret_cast<const void*>(proto))) return fail();
        const uintptr_t child = vmproto::child_proto(reinterpret_cast<const void*>(proto), idx - 1);
        if (!child) return fail();
        if (!push_number(L, static_cast<double>(child))) return fail();
        const int meta = push_proto_meta(L, child);
        if (meta < 0) return fail();
        return 1 + meta;
    }
    if (op == "activeprotos") {
        if (nargs < 2) return fail();
        double idx_d = 0;
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!read_number(L, argbase + 1, idx_d) || !closure_proto(L, argbase, cl, proto, isC))
            return fail();
        if (idx_d < 1 || idx_d != static_cast<double>(static_cast<int64_t>(idx_d))) return fail();
        const int idx = static_cast<int>(idx_d);
        if (idx > vmproto::sizep(reinterpret_cast<const void*>(proto))) return fail();
        const uintptr_t child = vmproto::child_proto(reinterpret_cast<const void*>(proto), idx - 1);
        if (!child) return fail();
        struct PCtx { uintptr_t child; std::vector<uintptr_t> out; } ac{child, {}};
        vmgc::for_each(L, [](void* p, uintptr_t obj, int tt) {
            auto* c = static_cast<PCtx*>(p);
            if (tt != vmgc::layout::kTagFunction || c->out.size() >= 256) return;
            uint8_t isCb = 1;
            uint64_t cp = 0;
            if (!mem::read(obj + kClosureIsC, &isCb, 1) || isCb != 0) return;
            if (!mem::read(obj + kClosureProto, &cp, 8) || cp != c->child) return;
            c->out.push_back(obj);
        }, &ac);
        if (!push_number(L, static_cast<double>(ac.out.size()))) return fail();
        int pushed = 1;
        for (uintptr_t fn : ac.out) {
            if (!push_function(L, reinterpret_cast<void*>(fn))) return fail();
            ++pushed;
        }
        return pushed;
    }
    if (op == "protoconstants") {
        if (nargs < 1) return fail();
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!closure_proto(L, argbase, cl, proto, isC)) return fail();
        const int n = vmproto::sizek(reinterpret_cast<const void*>(proto));
        if (n < 0) return fail();
        if (lua_checkstack && !lua_checkstack(L, n + 8)) return fail();
        if (!push_number(L, static_cast<double>(n))) return fail();
        int pushed = 1;
        for (int i = 1; i <= n; ++i) {
            uintptr_t addr = 0;
            if (!proto_const_addr(proto, i, addr) || !push_tvalue_bytes(L, reinterpret_cast<const uint8_t*>(addr)))
                return fail();
            ++pushed;
        }
        return pushed;
    }
    if (op == "protoconstant") {
        if (nargs < 2) return fail();
        double idx_d = 0;
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!read_number(L, argbase + 1, idx_d) || !closure_proto(L, argbase, cl, proto, isC))
            return fail();
        if (idx_d != static_cast<double>(static_cast<int64_t>(idx_d))) return fail();
        uintptr_t addr = 0;
        if (!proto_const_addr(proto, static_cast<int>(idx_d), addr)) return fail();
        if (!push_tvalue_bytes(L, reinterpret_cast<const uint8_t*>(addr))) return fail();
        return 1;
    }
    if (op == "setprotoconstant") {
        if (nargs < 3) return fail();
        double idx_d = 0;
        uintptr_t cl = 0, proto = 0;
        bool isC = false;
        if (!read_number(L, argbase + 1, idx_d) || !closure_proto(L, argbase, cl, proto, isC))
            return fail();
        if (idx_d != static_cast<double>(static_cast<int64_t>(idx_d))) return fail();
        uintptr_t addr = 0;
        if (!proto_const_addr(proto, static_cast<int>(idx_d), addr)) return fail();
        const uintptr_t vtv = tv_address(L, argbase + 2);
        uint8_t raw[16];
        if (!vtv || !mem::read(vtv, raw, 16)) return fail();
        uint32_t vtag = 0;
        uint64_t vobj = 0;
        std::memcpy(&vtag, raw + 0xC, 4);
        std::memcpy(&vobj, raw, 8);
        if (!mem::write(addr, raw, 16)) return fail();
        barrier_obj(L, proto, vtag, static_cast<uintptr_t>(vobj));
        return push_number(L, 1.0) ? 1 : fail();
    }
    if (op == "stackslot") {
        if (nargs < 2) return fail();
        double level_d = 0, slot_d = 0;
        if (!read_number(L, argbase, level_d) || !read_number(L, argbase + 1, slot_d))
            return fail();
        if (level_d < 0 || level_d > 0x4E1F || level_d != static_cast<double>(static_cast<int>(level_d)))
            return fail();
        if (slot_d < 1 || slot_d > 0x10000 || slot_d != static_cast<double>(static_cast<int>(slot_d)))
            return fail();
        uint64_t raw16[2]{};
        if (!vmstack::slot(L, static_cast<int>(level_d), static_cast<int>(slot_d), raw16))
            return fail();
        if (!push_raw16(L, reinterpret_cast<const uint8_t*>(raw16))) return fail();
        return 1;
    }
    if (op == "closures_env") {
        if (nargs < 1) return fail();
        const uintptr_t tv = tv_address(L, argbase);
        uint32_t tag = 0;
        uint64_t env = 0;
        if (!tv || !mem::read(tv + 0xC, &tag, 4) || tag != static_cast<uint32_t>(types.table) ||
            !mem::read(tv, &env, 8) || !env)
            return fail();
        struct ECtx { uintptr_t env; std::vector<uintptr_t> out; } ec{static_cast<uintptr_t>(env), {}};
        vmgc::for_each(L, [](void* p, uintptr_t obj, int tt) {
            auto* c = static_cast<ECtx*>(p);
            if (tt != vmgc::layout::kTagFunction || c->out.size() >= 512) return;
            uint8_t isCb = 1;
            uint64_t ce = 0;
            if (!mem::read(obj + kClosureIsC, &isCb, 1) || isCb != 0) return;
            if (!mem::read(obj + kClosureEnv, &ce, 8) || ce != c->env) return;
            c->out.push_back(obj);
        }, &ec);
        if (!push_number(L, static_cast<double>(ec.out.size()))) return fail();
        int pushed = 1;
        for (uintptr_t fn : ec.out) {
            if (!push_function(L, reinterpret_cast<void*>(fn))) return fail();
            ++pushed;
        }
        return pushed;
    }
    if (op == "stackall") {
        if (nargs < 1) return fail();
        double level_d = 0;
        if (!read_number(L, argbase, level_d)) return fail();
        if (level_d < 0 || level_d > 0x4E1F ||
            level_d != static_cast<double>(static_cast<int>(level_d)))
            return fail();
        uintptr_t base = 0, limit = 0;
        if (!vmstack::range(L, static_cast<int>(level_d), base, limit)) return fail();
        const size_t count = (limit - base) / vmstack::layout::kTValueSize;
        if (count == 0 || count > 4096) return fail();
        if (lua_checkstack && !lua_checkstack(L, static_cast<int>(count) + 8)) return fail();
        if (!push_number(L, static_cast<double>(count))) return fail();
        int pushed = 1;
        for (size_t i = 0; i < count; ++i) {
            if (!push_tvalue_bytes(L, reinterpret_cast<const uint8_t*>(base + i * 16)))
                return fail();
            ++pushed;
        }
        return pushed;
    }
    if (op == "setstackslot") {
        if (nargs < 3) return fail();
        double level_d = 0, slot_d = 0;
        if (!read_number(L, argbase, level_d) || !read_number(L, argbase + 1, slot_d))
            return fail();
        if (level_d < 0 || level_d > 0x4E1F ||
            level_d != static_cast<double>(static_cast<int>(level_d)))
            return fail();
        if (slot_d < 1 || slot_d > 0x10000 ||
            slot_d != static_cast<double>(static_cast<int>(slot_d)))
            return fail();
        const uintptr_t tv = tv_address(L, argbase + 2);
        uint8_t raw[16];
        if (!tv || !mem::read(tv, raw, 16)) return fail();
        if (!vmstack::write_slot(L, static_cast<int>(level_d), static_cast<int>(slot_d), raw))
            return fail();
        return push_number(L, 1.0) ? 1 : fail();
    }
    if (op == "fnhash") {
        if (nargs < 1) return fail();
        void* cl = closure_at(L, argbase);
        if (!cl) return fail();
        std::string hex;
        if (!vmhash::hash_closure(cl, hex)) return fail();
        return push_string(L, hex) ? 1 : fail();
    }
    if (op == "ping") {
        return push_number(L, 1.0) ? 1 : fail();
    }
    return fail();
}

bool bind_core(const scan::Module& module, const cfg::Config& config, std::string& err) {
    if (!module.base) {
        err = "no module base";
        return false;
    }
    g_image_base = reinterpret_cast<uintptr_t>(module.base);

    // Types carries default member initializers, i.e. a CRT static-init
    // constructor that a mapped image never runs. Restore the live (vector
    // build) tag order explicitly before anything compares a tag.
    types = Types{};

    // The loader RVA is derived from the client's own call site and tail, so
    // the key is present by evidence rather than by config. A [functions]
    // luau_load entry still overrides the address.
    g_load_confirmed = true;
    log::write("api: luau_load confirmed rva=0x%llx (region-correlated)",
               (unsigned long long)kRvaLoadCore);

    auto resolve = [&](const char* name, uintptr_t rva) -> uintptr_t {
        auto it = config.functions.find(name);
        if (it != config.functions.end()) {
            const std::string& v = it->second;
            if (v.rfind("rva:", 0) == 0) return (uintptr_t)module.base + parse_hex(trim(v.substr(4)));
            if (v.rfind("abs:", 0) == 0) return parse_hex(trim(v.substr(4)));
        }
        return (uintptr_t)module.base + rva;
    };

    cocreate = reinterpret_cast<decltype(cocreate)>(resolve("lua_newthread", kRvaNewThread));
    g_load_raw = reinterpret_cast<LoadRawFn>(resolve("luau_load", kRvaLoadCore));
    luau_load_core = &luau_load_thunk;
    derive_load_signature(reinterpret_cast<uintptr_t>(g_load_raw),
                          reinterpret_cast<uintptr_t>(module.base), module.size);
    rawrunprotected =
        reinterpret_cast<decltype(rawrunprotected)>(resolve("luaD_rawrunprotected", kRvaRawProtected));
    lua_resume = reinterpret_cast<decltype(lua_resume)>(resolve("lua_resume", kRvaResume));
    proto_set_caps = reinterpret_cast<decltype(proto_set_caps)>(
        resolve("proto_set_caps", kRvaProtoSetCaps));
    lua_checkstack =
        reinterpret_cast<decltype(lua_checkstack)>(resolve("lua_checkstack", kRvaCheckstack));

    // The raw-stack layer. Each of these is an RVA into this client, so a
    // process that publishes nothing still ends up with a working push/read/
    // ref/status surface. They are all optional in the sense that a missing one
    // degrades a feature, never install: every consumer checks the pointer.
    struct Opt {
        const char* name;
        uintptr_t rva;
        void** slot;
    };
    // Only RVAs verified against the 0.751 image. The old table bound
    // 0x24C0BD0 as "lua_pushfstring" (a std::string formatter wrapper that
    // pushes nothing and corrupted top) and 0x24C17E0 as "lua_pushvalue" (wrong
    // function). Both are gone; their slots stay null and push_value/push_string
    // take the raw TValue / pushvfstring paths instead.
    const Opt kOpts[] = {
        {"lua_replace", kRvaReplace, reinterpret_cast<void**>(&lua_replace)},
        {"lua_ref", kRvaRef, reinterpret_cast<void**>(&lua_ref)},
        {"lua_unref", kRvaUnref, reinterpret_cast<void**>(&lua_unref)},
        {"lua_typename", kRvaTypename, reinterpret_cast<void**>(&lua_typename)},
        {"lua_isnumber", kRvaIsNumber, reinterpret_cast<void**>(&lua_isnumber)},
        {"lua_isstring", kRvaIsString, reinterpret_cast<void**>(&lua_isstring)},
        {"lua_pushinteger", kRvaPushInteger, reinterpret_cast<void**>(&lua_pushinteger)},
        {"lua_pushvector", kRvaPushVector, reinterpret_cast<void**>(&lua_pushvector)},
        {"lua_pushvfstring", kRvaPushVFString, reinterpret_cast<void**>(&lua_pushvfstring)},
        {"lua_pushlightuserdata", kRvaPushLightUd, reinterpret_cast<void**>(&lua_pushlightuserdata)},
        {"lua_setfenv", kRvaSetFenv, reinterpret_cast<void**>(&lua_setfenv)},
        {"lua_status", kRvaStatus, reinterpret_cast<void**>(&lua_status)},
        {"luaH_new", kRvaTableNew, reinterpret_cast<void**>(&luaH_new)},
        {"lua_tointegerx", kRvaToIntegerX, reinterpret_cast<void**>(&lua_tointegerx)},
        {"lua_tolstring", kRvaTolstring, reinterpret_cast<void**>(&lua_tolstring)},
    };
    int opt_bound = 0;
    for (const Opt& o : kOpts) {
        *o.slot = reinterpret_cast<void*>(resolve(o.name, o.rva));
        ++opt_bound;
    }
    log::write("api: client raw-stack layer %d bound (ref=%p typename=%p tolstring=%p "
               "status=%p table_new=%p pushvfstring=%p pushinteger=%p)",
               opt_bound, (void*)lua_ref, (void*)lua_typename,
               (void*)lua_tolstring, (void*)lua_status, (void*)luaH_new,
               (void*)lua_pushvfstring, (void*)lua_pushinteger);

    log::write("api: core cocreate=%p load_core=%p protected=%p resume=%p checkstack=%p",
               (void*)cocreate, (void*)luau_load_core, (void*)rawrunprotected, (void*)lua_resume,
               (void*)lua_checkstack);

    if (!exec_ready()) {
        err = "core execution symbols unresolved";
        return false;
    }
    return true;
}

}  // namespace rbx::luau

