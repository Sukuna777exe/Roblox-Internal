// file: src/core/executor.cpp — the execution core
// rbxexec — author: ＳＵＫＵＮＡ
//
// Pipeline per script:
//   bundled Luau compiler -> raw bytecode
//   -> client loader core (0x20962C0) via luaD_rawrunprotected  [closure]
//   -> coroutine.create (luaB_cocreate)                          [fresh thread]
//   -> lua_resume                                                [run + collect]
//
// No self-built VM and no hand-built environment: the chunk loads with env 0,
// which the loader resolves to the thread's own globals, i.e. the live game
// environment. Output comes back as the wrapped chunk's return string, read
// straight from the TValue because this client exports no C API.
#include "core/executor.hpp"

#include "common/log.hpp"
#include "common/mem.hpp"
#include "core/cave.hpp"
#include "core/content_publish.hpp"
#include "core/fs_bridge.hpp"
#include "core/identity.hpp"
#include "core/identity_caps.hpp"
#include "core/prelude_b3.hpp"
#include "core/scheduler.hpp"
#include "core/state_finder.hpp"
#include "core/websocket_client.hpp"

#include <windows.h>
#include <wincrypt.h>  // CALG_SHA_256 for the syn.crypt.hash bridge (advapi32, default-linked)

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <new>
#include <unordered_map>

namespace rbx::core {
namespace {

using lua_State = luau::lua_State;

constexpr int kLuaOK = 0;
constexpr int kLuaYield = 1;

// Defined with the HTTP helpers below; used by the scheduler gates above them.
bool park_requested();

// Upper bound on bridge round trips for one script (each resumed yield is one
// round). An 8 MB HTTP body is ~17.5k single-chunk rounds; the cap only stops a
// runaway loop, it is never reached by a real script.
constexpr int kMaxBridgeRounds = 200000;

// task.wait seconds cap: 30 days. Negative/NaN becomes 0, huge or infinite is
// clamped here so steady_clock addition cannot overflow. A "wait forever"
// script parks instead of returning during a session, which is the intent.
constexpr double kMaxClientWaitSecs = 2592000.0;

// The per-thread job map is an unordered_map with a heap-allocated list header,
// so a zero-filled .bss instance is not a valid empty map: the first insert
// dereferences a null sentinel. It gets the same CRT-free construction gate.
struct CtxMap {
    std::mutex mu;
    std::unordered_map<lua_State*, std::shared_ptr<Executor::JobCtx>> map;
};

alignas(CtxMap) unsigned char g_ctx_storage[sizeof(CtxMap)];
std::atomic<int> g_ctx_state{0};

CtxMap& ctx_map() {
    int s = g_ctx_state.load(std::memory_order_acquire);
    if (s != 2) {
        int expected = 0;
        if (g_ctx_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            new (g_ctx_storage) CtxMap();
            g_ctx_state.store(2, std::memory_order_release);
        } else {
            while (g_ctx_state.load(std::memory_order_acquire) != 2) YieldProcessor();
        }
    }
    return *reinterpret_cast<CtxMap*>(g_ctx_storage);
}

std::shared_ptr<Executor::JobCtx> find_ctx(lua_State* L) {
    CtxMap& c = ctx_map();
    std::lock_guard lk(c.mu);
    auto it = c.map.find(L);
    return it == c.map.end() ? nullptr : it->second;
}

std::string args_line(lua_State* L) {
    int top = luau::lua_gettop(L);
    std::string line;
    for (int i = 1; i <= top; ++i) {
        if (i > 1) line += '\t';
        line += luau::to_string(L, i);
    }
    return line;
}

int c_print(lua_State* L) {
    std::string line = args_line(L);
    if (auto ctx = find_ctx(L)) {
        ctx->output += line;
        ctx->output += '\n';
    }
    log::write("[lua] %s", line.c_str());
    return 0;
}

int c_warn(lua_State* L) {
    std::string line = args_line(L);
    if (auto ctx = find_ctx(L)) {
        ctx->output += "[warn] ";
        ctx->output += line;
        ctx->output += '\n';
    }
    log::write("[warn] %s", line.c_str());
    return 0;
}

int c_getgenv(lua_State* L) {
    luau::lua_getfield(L, luau::REGISTRYINDEX, "RBXEXEC_GENV");
    if (luau::lua_type(L, -1) != luau::types.table) {
        luau::lua_settop(L, -2);
        luau::lua_createtable(L, 0, 0);
        luau::lua_pushvalue(L, -1);
        luau::lua_setfield(L, luau::REGISTRYINDEX, "RBXEXEC_GENV");
    }
    return 1;
}

int c_getrenv(lua_State* L) {
    luau::push_globals(L);
    return 1;
}

// getreg() hands back the VM registry table (LUA_REGISTRYINDEX). Real table,
// same object the engine uses for thread refs and our pending-job handles.
int c_getreg(lua_State* L) {
    luau::lua_pushvalue(L, luau::REGISTRYINDEX);
    return 1;
}

// checkcaller() is true when the current thread is one of ours (a job thread
// registered in g_ctx_by_thread), false when a game script calls back into an
// executor-provided closure.
int c_checkcaller(lua_State* L) {
    luau::lua_pushboolean(L, find_ctx(L) ? 1 : 0);
    return 1;
}

int c_identify(lua_State* L) {
    luau::lua_pushlstring(L, "rbxexec", 7);
    luau::lua_pushlstring(L, "1.0.0", 5);
    return 2;
}

int c_getidentity(lua_State* L) {
    luau::lua_pushinteger(L, identity::current());
    return 1;
}

int c_setidentity(lua_State* L) {
    int level = luau::lua_tointegerx ? luau::lua_tointegerx(L, 1, nullptr) : identity::current();
    bool applied = identity::apply(L, level);
    luau::lua_pushboolean(L, applied ? 1 : 0);
    return 1;
}

int c_loadstring(lua_State* L) {
    // No C API is exported by this client, so the argument is read straight off
    // the stack as a TValue; to_string handles the string case.
    std::string text = luau::to_string(L, 1);
    if (text.empty() || text.front() == '<') {
        luau::lua_pushnil(L);
        luau::lua_pushlstring(L, "loadstring: string expected", 27);
        return 2;
    }

    std::string bytecode = luau::compile_to_bytecode(text);
    if (bytecode.empty()) {
        luau::lua_pushnil(L);
        luau::lua_pushlstring(L, "loadstring: compiler unavailable", 32);
        return 2;
    }
    if (static_cast<unsigned char>(bytecode[0]) == 0) {
        std::string err = bytecode.substr(1);
        luau::lua_pushnil(L);
        luau::lua_pushlstring(L, err.data(), err.size());
        return 2;
    }

    // env 0 == this thread's globals, which is the environment the calling
    // script already runs in.
    const int st = luau::luau_load_core(L, "=loadstring", bytecode.data(), bytecode.size(), 0);
    if (st != 0) {
        std::string err = luau::read_last(L);
        luau::stack_pop(L, 1);
        luau::lua_pushnil(L);
        luau::lua_pushlstring(L, err.data(), err.size());
        return 2;
    }
    return 1;  // the closure the loader pushed is the result
}

void copy_globals(lua_State* T, int env) {
    static const char* kNames[] = {
        "game",       "workspace",   "Instance",   "typeof",     "task",       "math",
        "string",     "table",       "os",         "coroutine",  "debug",      "utf8",
        "bit32",      "buffer",      "vector",     "Enum",       "Color3",     "Vector2",
        "Vector3",    "CFrame",      "UDim",       "UDim2",      "Ray",        "Rect",
        "Region3",    "NumberRange", "NumberSequence", "ColorSequence", "BrickColor",
        "Random",     "TweenInfo",   "Faces",      "Axes",       "PathWaypoint",
        "PhysicalProperties",        "RaycastParams",            "OverlapParams",
        "tick",       "time",        "wait",       "spawn",      "delay",      "require",
        "pcall",      "xpcall",      "error",      "assert",     "select",     "tostring",
        "tonumber",   "type",        "unpack",     "next",       "pairs",      "ipairs",
        "setmetatable", "getmetatable", "rawget",  "rawset",     "rawequal",   "rawlen",
    };
    for (const char* name : kNames) {
        luau::lua_getfield(T, luau::GLOBALSINDEX, name);
        luau::lua_setfield(T, env, name);
    }
}

void install_overrides(lua_State* T, int env) {
    struct Def {
        const char* name;
        luau::lua_CFunction fn;
    };
    static const Def kFns[] = {
        {"print", c_print},
        {"warn", c_warn},
        {"getgenv", c_getgenv},
        {"getrenv", c_getrenv},
        {"getreg", c_getreg},
        {"checkcaller", c_checkcaller},
        {"identifyexecutor", c_identify},
        {"getidentity", c_getidentity},
        {"setidentity", c_setidentity},
        {"loadstring", c_loadstring},
    };
    for (const auto& d : kFns) {
        luau::lua_pushcclosurek(T, d.fn, d.name, 0, nullptr);
        luau::lua_setfield(T, env, d.name);
    }
    // Marks the native surface so env_prelude keeps c_loadstring instead of
    // installing the Lua bridge definition over it. Absent on the client path.
    if (luau::lua_pushboolean) {
        luau::lua_pushboolean(T, 1);
        luau::lua_setfield(T, env, "__rbxexec_native_surface");
    }
}

std::string collect_results(lua_State* T, int first) {
    int top = luau::lua_gettop(T);
    std::string out;
    for (int i = first; i <= top; ++i) {
        if (!out.empty()) out += '\t';
        out += luau::to_string(T, i);
    }
    return out;
}

std::string take_error(lua_State* T) {
    std::string err = luau::to_string(T, -1);
    if (luau::lua_debugtrace) {
        const char* tb = luau::lua_debugtrace(T);
        if (tb && *tb) {
            err += '\n';
            err += tb;
        }
    }
    luau::lua_settop(T, 0);
    return err;
}

// The client-path environment surface, written in Lua.
//
// A shipping client publishes no lua_pushcclosurek, so there is no way to hand
// it a native function: every executor global (getgenv, checkcaller, ...) would
// have to be built by one. What the client does give us is a working execution
// pipeline - compile, luau_load, lua_resume - proven by `.lua print(1+1)`. So the
// surface is installed by *running a chunk* in the captured state, and every
// definition is guarded: a name the engine already provides (print, warn, typeof,
// Instance, ...) is never touched, and a name the native surface already wrote
// (public-API path) is never touched either.
//
// Two facts make the Lua definitions honest rather than decorative:
//   * getfenv(0) is the table the job thread actually runs in, so getgenv()
//     returns the live shared environment and writes through it persist across
//     scripts (the client path has one environment, see docs/SUNC.md);
//   * checkcaller() keys on the *running coroutine*. wrap_source registers the
//     job thread in __RBXEXEC_THREADS when the chunk starts, so a game-fired
//     signal callback - which the engine runs on a thread of its own - answers
//     false, and a call made inside the script answers true.
std::string env_prelude() {
    std::string s;
    s.reserve(2400);
    s +=
        "-- rbxexec: client environment surface (guarded, installed once)\n"
        "do\n"
        "  local t, ok = type, pcall\n"
        "\n"
        "  if identifyexecutor == nil then\n"
        "    local name, version = 'rbxexec', '1.0.0'\n"
        "    identifyexecutor = function() return name, version end\n"
        "  end\n"
        "\n"
        "  if getidentity == nil then\n"
        "    local level = ";
    s += std::to_string(identity::current());
    s +=
        "\n"
        "    getidentity = function() return level end\n"
        "  end\n"
        "\n"
        "  -- setidentity() exists and answers the truth: the write is native\n"
        "  -- (identity::apply), so a Lua body cannot perform it.\n"
        "  if setidentity == nil then setidentity = function() return false end end\n"
        "\n"
        "  if checkcaller == nil then\n"
        "    local threads = __RBXEXEC_THREADS\n"
        "    if t(threads) ~= 'table' then\n"
        "      threads = setmetatable({}, {__mode = 'k'})\n"
        "      __RBXEXEC_THREADS = threads\n"
        "    end\n"
        "    checkcaller = function()\n"
        "      local co = coroutine.running()\n"
        "      return threads[co] == true\n"
        "    end\n"
        "  end\n"
        "\n"
        "  -- Instance identity: cloneref references and the game proxy are\n"
        "  -- newproxy userdata delegating every index to a real Instance. The\n"
        "  -- weak-key map keeps the underlying object outside the metatable so the\n"
        "  -- proxy can present the same locked metatable as a real Instance.\n"
        "  local proxyReal = setmetatable({}, {__mode = 'k'})\n"
        "  local function unwrap_inst(v)\n"
        "    if t(v) == 'userdata' then\n"
        "      local r = proxyReal[v]\n"
        "      if r ~= nil then return r end\n"
        "    end\n"
        "    return v\n"
        "  end\n"
        "  local function wrap_inst(real)\n"
        "    local proxy = newproxy(true)\n"
        "    local mt = getmetatable(proxy)\n"
        "    proxyReal[proxy] = real\n"
        "    local bound = {}\n"
        "    mt.__index = function(_, k)\n"
        "      if k == 'HttpGet' or k == 'HttpGetAsync' then\n"
        "        local b = bound[k]\n"
        "        if b == nil then\n"
        "          b = function(_, url) return __rbxexec_httpget(real, url) end\n"
        "          bound[k] = b\n"
        "        end\n"
        "        return b\n"
        "      end\n"
        "      local v = real[k]\n"
        "      if t(v) == 'function' then\n"
        "        local b = bound[k]\n"
        "        if b == nil then\n"
        "          b = function(_, ...) return v(real, ...) end\n"
        "          bound[k] = b\n"
        "        end\n"
        "        return b\n"
        "      end\n"
        "      return v\n"
        "    end\n"
        "    mt.__newindex = function(_, k, v) real[k] = v end\n"
        "    mt.__tostring = function() return tostring(real) end\n"
        "    mt.__metatable = 'The metatable is locked'\n"
        "    return proxy\n"
        "  end\n"
        "  if compareinstances == nil then\n"
        "    compareinstances = function(a, b) return unwrap_inst(a) == unwrap_inst(b) end\n"
        "  end\n"
        "  if cloneref == nil then\n"
        "    cloneref = function(inst)\n"
        "      local r = unwrap_inst(inst)\n"
        "      if t(r) ~= 'userdata' then return inst end\n"
        "      return wrap_inst(r)\n"
        "    end\n"
        "  end\n"
        "\n"
        "  -- Client path only: the engine's DataModel has no HttpGet member, and\n"
        "  -- obfuscated scripts resolve the key at runtime (no source rewrite can\n"
        "  -- reach `environment.game:HttpGet`). Put game behind wrap_inst so the\n"
        "  -- call yields to the C++ bridge, and wrap typeof so the proxy still\n"
        "  -- answers \"Instance\". The native public-API surface keeps its own game\n"
        "  -- and typeof untouched.\n"
        "  if __rbxexec_native_surface ~= true then\n"
        "    if typeof ~= __RBXEXEC_TYPEOF_WRAPPED then\n"
        "      local original_typeof = typeof\n"
        "      local wrapped_typeof = function(v)\n"
        "        if t(v) == 'userdata' and proxyReal[v] ~= nil then return 'Instance' end\n"
        "        return original_typeof(v)\n"
        "      end\n"
        "      __RBXEXEC_TYPEOF_WRAPPED = wrapped_typeof\n"
        "      typeof = wrapped_typeof\n"
        "    end\n"
        "    local raw_game = game\n"
        "    if raw_game ~= nil and t(raw_game) == 'userdata' then\n"
        "      local real = proxyReal[raw_game]\n"
        "      local base = real or raw_game\n"
        "      if real == nil and __RBXEXEC_GAME_PROXY == nil then\n"
        "        local proxied = wrap_inst(base)\n"
        "        __RBXEXEC_GAME_PROXY = proxied\n"
        "        game = proxied\n"
        "      end\n"
        "    end\n"
        "  end\n"
        "\n"
        "  -- base64: pure Lua, the encoder/decoders executors expose as globals.\n"
        "  if base64encode == nil then\n"
        "    local B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'\n"
        "    local sub, byte, concat, floor = string.sub, string.byte, table.concat, math.floor\n"
        "    base64encode = function(data)\n"
        "      data = tostring(data)\n"
        "      local out, n, i, len = {}, 0, 1, #data\n"
        "      while i <= len do\n"
        "        local a, b, c = byte(data, i, i + 2)\n"
        "        a = a or 0; b = b or 0; c = c or 0\n"
        "        local v = a * 65536 + b * 256 + c\n"
        "        local x1 = floor(v / 262144) % 64 + 1\n"
        "        local x2 = floor(v / 4096) % 64 + 1\n"
        "        local x3 = floor(v / 64) % 64 + 1\n"
        "        local x4 = v % 64 + 1\n"
        "        n = n + 1\n"
        "        out[n] = sub(B, x1, x1) .. sub(B, x2, x2)\n"
        "          .. (i + 1 <= len and sub(B, x3, x3) or '=')\n"
        "          .. (i + 2 <= len and sub(B, x4, x4) or '=')\n"
        "        i = i + 3\n"
        "      end\n"
        "      return concat(out)\n"
        "    end\n"
        "  end\n"
        "  if base64decode == nil then\n"
        "    local B = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'\n"
        "    local MAP = {}\n"
        "    for k = 1, 64 do MAP[string.byte(B, k)] = k - 1 end\n"
        "    local byte, char, concat, floor = string.byte, string.char, table.concat, math.floor\n"
        "    base64decode = function(data)\n"
        "      data = tostring(data)\n"
        "      local out, n, i = {}, 0, 1\n"
        "      local len = #data\n"
        "      while i <= len do\n"
        "        local c1, c2, c3, c4 = byte(data, i, i + 3)\n"
        "        local v1, v2 = MAP[c1], MAP[c2]\n"
        "        if not v1 or not v2 then\n"
        "          i = i + 1\n"
        "        else\n"
        "          local v3 = c3 and MAP[c3]\n"
        "          local v4 = c4 and MAP[c4]\n"
        "          local v = v1 * 262144 + v2 * 4096\n"
        "          if v3 then v = v + v3 * 64 end\n"
        "          if v4 then v = v + v4 end\n"
        "          local s = char(floor(v / 65536) % 256)\n"
        "          if v3 then s = s .. char(floor(v / 256) % 256) end\n"
        "          if v4 then s = s .. char(v % 256) end\n"
        "          n = n + 1\n"
        "          out[n] = s\n"
        "          i = i + 4\n"
        "        end\n"
        "      end\n"
        "      return concat(out)\n"
        "    end\n"
        "  end\n"
        "\n"
        "  -- getreg is the real registry only when the engine's own debug library\n"
        "  -- exposes it; a placeholder table would answer type(getreg()) correctly\n"
        "  -- and every question after that wrongly.\n"
        "  if getreg == nil and t(debug) == 'table' and t(debug.getregistry) == 'function' then\n"
        "    local registry = debug.getregistry\n"
        "    getreg = function() return registry() end\n"
        "  end\n"
        "\n"
        "  -- loadstring(): the Luau compiler is native code, not reachable from a\n"
        "  -- Lua body, so the definition yields a bridge tuple to start_script's\n"
        "  -- bridge loop (C++) and receives the compiled closure back, or nil +\n"
        "  -- message for a compile error. The VM's globals are shared with engine/\n"
        "  -- CoreScript threads and the engine ships its own loadstring for them,\n"
        "  -- so a non-job caller must get that original back and must NEVER yield:\n"
        "  -- a yield on an engine thread parks it with nobody to resume it\n"
        "  -- (measured: home-shell LuauForgeChunks stalled 28 s, cursor vanished).\n"
        "  -- Only a thread registered in __RBXEXEC_THREADS takes the bridge path.\n"
        "  -- Only the native C surface (public-API path) marks itself and keeps\n"
        "  -- its own c_loadstring.\n"
        "  if __rbxexec_native_surface ~= true then\n"
        "    if loadstring ~= __RBXEXEC_LOADSTRING_WRAPPED then\n"
        "      local orig_loadstring = loadstring\n"
        "      local threads = __RBXEXEC_THREADS\n"
        "      if t(threads) ~= 'table' then\n"
        "        threads = setmetatable({}, {__mode = 'k'})\n"
        "        __RBXEXEC_THREADS = threads\n"
        "      end\n"
        "      local running = coroutine and coroutine.running\n"
        "      local yield = coroutine and coroutine.yield\n"
        "      local wrapped = function(source, chunkname)\n"
        "        local co = nil\n"
        "        if t(running) == 'function' then co = running() end\n"
        "        if co ~= nil and threads[co] == true then\n"
        "          if t(source) ~= 'string' then return nil, 'loadstring: string expected' end\n"
        "          local a, b = yield('__rbxexec_bridge__', 'loadstring', source, chunkname or '=loadstring')\n"
        "          if t(a) == 'function' then\n"
        "            local tracked, d = __RBXEXEC_SOURCES, debug\n"
        "            if t(tracked) == 'table' and t(d) == 'table' and t(d.info) == 'function' then\n"
        "              local good, src = ok(d.info, a, 's')\n"
        "              if good and t(src) == 'string' then tracked[src] = true end\n"
        "            end\n"
        "          end\n"
        "          return a, b\n"
        "        end\n"
        "        if t(orig_loadstring) == 'function' then\n"
        "          return orig_loadstring(source, chunkname)\n"
        "        end\n"
        "        return nil, 'loadstring is not available'\n"
        "      end\n"
        "      __RBXEXEC_LOADSTRING_WRAPPED = wrapped\n"
        "      loadstring = wrapped\n"
        "    end\n"
        "  end\n"
        "\n"
        "  -- __rbxexec_httpget(self, url): the HTTP client is native code too.\n"
        "  -- wrap_source rewrites game:HttpGet(Async) / game.HttpGet(Async) to call\n"
        "  -- this on the client path. The first resume delivers 'more'+slice,\n"
        "  -- 'done'+'' or 'fail'+message; each 'more' asks for the next slice.\n"
        "  if __rbxexec_httpget == nil then\n"
        "    local concat, raise = table.concat, error\n"
        "    __rbxexec_httpget = function(self, url)\n"
        "      if t(url) ~= 'string' and t(self) == 'string' then url = self end\n"
        "      if t(url) ~= 'string' then raise('HttpGet: url must be a string', 2) end\n"
        "      local kind, chunk = coroutine.yield('__rbxexec_bridge__', 'httpget', url)\n"
        "      local parts, n = {}, 0\n"
        "      while kind == 'more' or kind == 'more64' do\n"
        "        n = n + 1\n"
        "        parts[n] = kind == 'more64' and base64decode(chunk) or chunk\n"
        "        kind, chunk = coroutine.yield('__rbxexec_bridge__', 'httpget', 'next')\n"
        "      end\n"
        "      if kind ~= 'done' then raise(chunk or 'HttpGet failed', 0) end\n"
        "      return concat(parts, '', 1, n)\n"
        "    end\n"
        "  end\n"
        "end\n";
    // Client-path Batch 1 pure-Lua surface: debug.info wrapper with CLIKE
    // markers, debug.getinfo, closure-class predicates, newcclosure, lz4.
    s += "if __rbxexec_native_surface ~= true then\n";
    s += R"LUA(
  local t, ok = type, pcall
  local rawget_, rawset_, next_, select_ = rawget, rawset, next, select
  local unpack_ = unpack or table.unpack
  local str_sub = string.sub

  local clike = __RBXEXEC_CLIKE
  if t(clike) ~= 'table' then
    clike = setmetatable({}, {__mode = 'k'})
    __RBXEXEC_CLIKE = clike
  end
  local sources = __RBXEXEC_SOURCES
  if t(sources) ~= 'table' then
    sources = {}
    __RBXEXEC_SOURCES = sources
  end
  local protoMeta = __RBXEXEC_PROTOMETA
  if t(protoMeta) ~= 'table' then
    protoMeta = setmetatable({}, {__mode = 'k'})
    __RBXEXEC_PROTOMETA = protoMeta
  end

  local dbg = debug
  if t(dbg) == 'table' and t(dbg.info) == 'function' then
    local orig_info = dbg.info

    -- The prelude chunk's own source is tracked so every closure defined here
    -- answers true to isexecutorclosure(). pcall(debug.info, 1, 's') sees the
    -- C pcall frame ('[C]', useless), so read the source off a function that
    -- was defined in this chunk: debug.info(fn, 's') is the chunk's real name.
    local function __rbxexec_prelude_marker() end
    local pre_ok, pre_src = ok(orig_info, __rbxexec_prelude_marker, 's')
    if pre_ok and t(pre_src) == 'string' and pre_src ~= '[C]' then sources[pre_src] = true end

    local function info_marked(target, opts)
      local out, n = {}, 0
      local seen = {}
      for i = 1, #opts do
        local c = str_sub(opts, i, i)
        if seen[c] then error('duplicate option', 0) end
        seen[c] = true
        if c == 's' then n = n + 1; out[n] = '[C]'
        elseif c == 'l' then n = n + 1; out[n] = -1
        elseif c == 'n' then n = n + 1; out[n] = ''
        elseif c == 'f' then n = n + 1; out[n] = target
        elseif c == 'a' then n = n + 1; out[n] = 0; n = n + 1; out[n] = true
        else error('invalid option', 0) end
      end
      return unpack_(out, 1, n)
    end

    local function wrapped_info(...)
      local first = select_(1, ...)
      local target, opts
      if t(first) == 'thread' then
        target = select_(2, ...)
        opts = select_(3, ...)
      else
        target = first
        opts = select_(2, ...)
      end
      if t(target) == 'function' and clike[target] == true and t(opts) == 'string' then
        return info_marked(target, opts)
      end
      if t(target) == 'table' and t(opts) == 'string' then
        local m = protoMeta[target]
        if t(m) == 'table' then
          local out, n = {}, 0
          local seen = {}
          for i = 1, #opts do
            local c = str_sub(opts, i, i)
            if seen[c] then error('duplicate option', 0) end
            seen[c] = true
            if c == 's' then n = n + 1; out[n] = m.s or ''
            elseif c == 'l' then n = n + 1; out[n] = m.l or -1
            elseif c == 'n' then n = n + 1; out[n] = m.n or ''
            elseif c == 'f' then n = n + 1; out[n] = m.f or target
            elseif c == 'a' then
              n = n + 1; out[n] = m.a1 or 0
              n = n + 1; out[n] = m.a2 and true or false
            else error('invalid option', 0) end
          end
          return unpack_(out, 1, n)
        end
      end
      -- Native level semantics: 1 = caller of debug.info. Our wrapper sits one
      -- Lua frame below the caller, so a numeric level skips one extra frame.
      if t(first) == 'number' and first >= 0 then
        return orig_info(first + 1, select_(2, ...))
      end
      return orig_info(...)
    end

    local set_ok = ok(rawset_, dbg, 'info', wrapped_info)
    local rb_ok, rb = ok(rawget_, dbg, 'info')
    if not set_ok or not rb_ok or rb ~= wrapped_info then
      local copy = {}
      for k, v in next_, dbg do copy[k] = v end
      copy.info = wrapped_info
      debug = copy
      dbg = copy
    end

    local function source_of(f)
      if t(f) ~= 'function' then return nil end
      local good, src = ok(wrapped_info, f, 's')
      if good and t(src) == 'string' then return src end
      return nil
    end

    local function lua_is_cclosure(f)
      return source_of(f) == '[C]'
    end
    local function lua_is_lclosure(f)
      local src = source_of(f)
      return src ~= nil and src ~= '[C]'
    end
    local function lua_is_executorclosure(f)
      if t(f) ~= 'function' then return false end
      if clike[f] == true then return true end
      local src = source_of(f)
      if src == nil or src == '[C]' then return false end
      return sources[src] == true
    end

    if iscclosure == nil then iscclosure = lua_is_cclosure end
    if islclosure == nil then islclosure = lua_is_lclosure end
    if isexecutorclosure == nil then isexecutorclosure = lua_is_executorclosure end

    if newcclosure == nil then
      newcclosure = function(f)
        if t(f) ~= 'function' then error('newcclosure: function expected', 2) end
        local forwarder = function(...) return f(...) end
        clike[forwarder] = true
        return forwarder
      end
    end

    if dbg.getinfo == nil then
      local function debug_getinfo(f)
        local src = source_of(f)
        local what = 'C'
        if src ~= nil and src ~= '[C]' then what = 'Lua' end
        if src == nil then src = '' end
        local line = -1
        local nparams, vararg = 0, true
        if t(f) == 'function' then
          local az, a1, a2 = ok(wrapped_info, f, 'a')
          if az then
            if t(a1) == 'number' then nparams = a1 end
            vararg = a2 and true or false
          end
          if what == 'Lua' then
            local lz, lv = ok(wrapped_info, f, 'l')
            if lz and t(lv) == 'number' then line = lv end
          end
        end
        local nups = 0
        if t(__rbxexec_nups) == 'function' and t(f) == 'function' then
          local nz, nv = ok(__rbxexec_nups, f)
          if nz and t(nv) == 'number' then nups = nv end
        end
        return {
          source = src,
          short_src = src,
          func = f,
          what = what,
          currentline = line,
          nups = nups,
          numparams = nparams,
          is_vararg = (vararg and 1 or 0),
        }
      end
      local gi_ok = ok(rawset_, dbg, 'getinfo', debug_getinfo)
      if not gi_ok then
        local copy = {}
        for k, v in next_, dbg do copy[k] = v end
        copy.getinfo = debug_getinfo
        debug = copy
        dbg = copy
      end
    end
  end
)LUA";
    s += R"LUA(
  -- Batch 2: closure hook/restore/clone, script env lookup, raw metatable,
  -- readonly control and debug upvalue helpers on top of the native bridge.
  do
    local threads = __RBXEXEC_THREADS
    if t(threads) ~= 'table' then
      threads = setmetatable({}, {__mode = 'k'})
      __RBXEXEC_THREADS = threads
    end
    local prelude_thread = coroutine.running()
    if prelude_thread ~= nil then threads[prelude_thread] = true end

    local native_fn = coroutine.yield('__rbxexec_bridge__', 'native', 'makefn')
    if t(native_fn) == 'function' then
      local floor = math.floor
      local function native(op, ...)
        return native_fn(op, ...)
      end
      local function pack_values(...)
        local out = {...}
        out.n = select_('#', ...)
        return out
      end

      -- Bake the hook wrapper once. Its body resolves __RBX_HOOK through the
      -- per-hook proxy env installed by morph, so the proto can be shared.
      local chunk = loadstring('return function(...) return __RBX_HOOK(...) end', '=__rbxexec_hook')
      local hookWrapper = nil
      if t(chunk) == 'function' then
        local wok, wfn = ok(chunk)
        if wok and t(wfn) == 'function' then hookWrapper = wfn end
      end

      local hookRecords = setmetatable({}, {__mode = 'k'})

      local function function_env(f)
        local gf = getfenv
        if t(gf) == 'function' then
          local eok, env = ok(gf, f)
          if eok and t(env) == 'table' then return env end
        end
        local gok, genv = ok(getfenv, 0)
        if gok and t(genv) == 'table' then return genv end
        local gg = getgenv
        if t(gg) == 'function' then
          local k, kv = ok(gg)
          if k and t(kv) == 'table' then return kv end
        end
        return _G or {}
      end

      local function clone_fn(f)
        if t(f) ~= 'function' then
          error('clonefunction: function expected', 2)
        end
        local cl = native('clone', f)
        if t(cl) ~= 'function' then
          error('clonefunction: failed to clone function', 2)
        end
        return cl
      end

      local function do_hook(target, hook)
        if t(target) ~= 'function' or t(hook) ~= 'function' then
          error('hookfunction: two functions expected', 2)
        end
        if t(hookWrapper) ~= 'function' then
          error('hookfunction: hook wrapper unavailable', 2)
        end
        local rec = hookRecords[target]
        if rec == nil then
          local orig = clone_fn(target)
          rec = {orig = orig, env = function_env(target)}
          hookRecords[target] = rec
        end
        local proxy = {__RBX_HOOK = hook}
        setmetatable(proxy, {__index = rec.env, __newindex = rec.env})
        local morphed = native('morph', target, hookWrapper, proxy)
        if morphed == nil then
          error('hookfunction: failed to hook function', 2)
        end
        rec.proxy = proxy
        rec.hook = hook
        return rec.orig
      end

      local function do_restore(target)
        if t(target) ~= 'function' then
          error('restorefunction: function expected', 2)
        end
        local rec = hookRecords[target]
        if rec == nil then return target end
        local restored = native('restore', target, rec.orig)
        if restored == nil then
          error('restorefunction: failed to restore function', 2)
        end
        return restored
      end

      -- Script-environment lookup: weak-key cache on the script Instance,
      -- two-pass scan over live closure environments from envpairs.
      local env_cache = setmetatable({}, {__mode = 'k'})

      local function source_of_sample(sample)
        if t(sample) ~= 'function' then return nil end
        local iok, src = ok(dbg.info, sample, 's')
        if not iok or t(src) ~= 'string' then return nil end
        local first = str_sub(src, 1, 1)
        if first == '=' or first == '@' then src = str_sub(src, 2) end
        return src
      end

      local function full_name_of(inst)
        local nok, name = ok(function()
          if t(inst) == 'userdata' or t(inst) == 'table' then
            return inst:GetFullName()
          end
        end)
        if nok and t(name) == 'string' then return name end
        return nil
      end

      local function scan_for_inst(inst)
        local packed = pack_values(native('envpairs'))
        local count = packed[1]
        if t(count) ~= 'number' or count < 0 then return nil end
        for i = 1, count do
          local env = packed[2 + (i - 1) * 2]
          if t(env) == 'table' and rawget_(env, 'script') == inst then
            return env
          end
        end
        local full = full_name_of(inst)
        if full == nil or full == '' then return nil end
        local suffix = nil
        for i = 1, count do
          local env = packed[2 + (i - 1) * 2]
          local sample = packed[3 + (i - 1) * 2]
          if t(env) == 'table' then
            local src = source_of_sample(sample)
            if src ~= nil and src ~= '' then
              if src == full then return env end
              if suffix == nil and #src < #full then
                local cut = #full - #src
                if str_sub(full, cut + 1, #full) == src
                  and str_sub(full, cut, cut) == '.' then
                  suffix = env
                end
              end
            end
          end
        end
        return suffix
      end

      local function do_getsenv(inst)
        if inst == nil then return nil end
        local cached = env_cache[inst]
        if cached ~= nil then return cached end
        local env = scan_for_inst(inst)
        if env ~= nil then env_cache[inst] = env end
        return env
      end

      -- Upvalue accessors: numeric first arg is a stack level resolved
      -- through the wrapped debug.info, function first arg is direct.
      local function upvalue_target(f)
        if t(f) == 'number' then
          if f < 1 or f ~= floor(f) then
            error('invalid level', 3)
          end
          local iok, fn = ok(dbg.info, f + 1, 'f')
          if not iok or t(fn) ~= 'function' then
            error('invalid level', 3)
          end
          return fn
        end
        if t(f) ~= 'function' then
          error('function expected', 3)
        end
        return f
      end

      local function validate_upvalue(f, idx)
        local fn = upvalue_target(f)
        if t(idx) ~= 'number' or idx < 1 or idx ~= floor(idx) then
          error('invalid upvalue index', 3)
        end
        local count = native('nups', fn)
        if t(count) ~= 'number' or idx > count then
          error('invalid upvalue index', 3)
        end
        return fn, idx
      end

      local function debug_getupvalue(f, idx)
        local fn, n = validate_upvalue(f, idx)
        return native('getuv', fn, n)
      end

      local function debug_getupvalues(f)
        local fn = upvalue_target(f)
        local count = native('nups', fn)
        if t(count) ~= 'number' then error('unable to read upvalues', 2) end
        local out = {}
        for i = 1, count do
          out[i] = native('getuv', fn, i)
        end
        return out
      end

      local function debug_setupvalue(f, idx, value)
        local fn, n = validate_upvalue(f, idx)
        local r = native('setupv', fn, n, value)
        if r ~= 1 then error('invalid upvalue index', 2) end
        return fn
      end

      local function add_debug(name, fn)
        local aok = ok(rawset_, dbg, name, fn)
        if not aok then
          local copy = {}
          for k, v in next_, dbg do copy[k] = v end
          copy[name] = fn
          debug = copy
          dbg = copy
        elseif debug ~= dbg then
          local bok = ok(rawset_, debug, name, fn)
          if not bok then
            local copy = {}
            for k, v in next_, dbg do copy[k] = v end
            copy[name] = fn
            debug = copy
            dbg = copy
          end
        end
      end

      add_debug('getupvalue', debug_getupvalue)
      add_debug('getupvalues', debug_getupvalues)
      add_debug('setupvalue', debug_setupvalue)

      clonefunction = clone_fn
      hookfunction = do_hook
      restorefunction = do_restore
      getsenv = do_getsenv
      getrawmetatable = function(o)
        return native('getmt', o)
      end
      setrawmetatable = function(o, mt)
        local r = native('setmt', o, mt)
        if r == nil then
          error('setrawmetatable: failed to set metatable', 2)
        end
        return r
      end
      isreadonly = function(tbl)
        return native('isro', tbl) == 1
      end
      setreadonly = function(tbl, ro)
        if t(tbl) ~= 'table' then
          error('setreadonly: table expected', 2)
        end
        native('setro', tbl, ro and 1 or 0)
      end
    end
  end
)LUA";
    s += kB3Prelude;
    s += R"LUA(
  if lz4compress == nil then
    local byte, char, sub, concat, floor = string.byte, string.char, string.sub, table.concat, math.floor
    local b255 = char(255)
    lz4compress = function(input)
      local data = tostring(input)
      local n = #data
      if n == 0 then return '' end
      local out, on = {}, 0
      local head, prev = {}, {}
      local anchor, ip = 1, 1
      local last_start = n - 11
      while ip <= last_start do
        local i0, i1, i2, i3 = byte(data, ip), byte(data, ip + 1), byte(data, ip + 2), byte(data, ip + 3)
        local h = (((i0 * 31 + i1) * 31 + i2) * 31 + i3) % 65536 + 1
        local cand = head[h]
        local best_len, best_pos = 0, 0
        if cand ~= nil then
          local tries = 0
          local c = cand
          while c ~= nil and tries < 12 do
            if ip - c > 65535 then break end
            if byte(data, c) == i0 and byte(data, c + 1) == i1
              and byte(data, c + 2) == i2 and byte(data, c + 3) == i3 then
              local ml = 4
              local cap = n - 3 - ip
              while ml < cap and byte(data, c + ml) == byte(data, ip + ml) do ml = ml + 1 end
              if ml > best_len then best_len = ml; best_pos = c end
            end
            tries = tries + 1
            c = prev[c]
          end
        end
        prev[ip] = cand
        head[h] = ip
        if best_len >= 4 then
          local litlen = ip - anchor
          local mlen = best_len - 4
          local lc = litlen < 15 and litlen or 15
          local mc = mlen < 15 and mlen or 15
          on = on + 1; out[on] = char(lc * 16 + mc)
          if litlen >= 15 then
            local x = litlen - 15
            while x >= 255 do on = on + 1; out[on] = b255; x = x - 255 end
            on = on + 1; out[on] = char(x)
          end
          if ip > anchor then on = on + 1; out[on] = sub(data, anchor, ip - 1) end
          local off = ip - best_pos
          on = on + 1; out[on] = char(off % 256, floor(off / 256))
          if mlen >= 15 then
            local x = mlen - 15
            while x >= 255 do on = on + 1; out[on] = b255; x = x - 255 end
            on = on + 1; out[on] = char(x)
          end
          local stop = ip + best_len
          local p = ip + 1
          local lim = stop - 1
          if lim > n - 2 then lim = n - 2 end
          while p <= lim do
            local p0, p1, p2, p3 = byte(data, p), byte(data, p + 1), byte(data, p + 2), byte(data, p + 3)
            local h2 = (((p0 * 31 + p1) * 31 + p2) * 31 + p3) % 65536 + 1
            prev[p] = head[h2]
            head[h2] = p
            p = p + 1
          end
          anchor = stop
          ip = stop
        else
          ip = ip + 1
        end
      end
      local litlen = n - anchor + 1
      on = on + 1; out[on] = char((litlen < 15 and litlen or 15) * 16)
      if litlen >= 15 then
        local x = litlen - 15
        while x >= 255 do on = on + 1; out[on] = b255; x = x - 255 end
        on = on + 1; out[on] = char(x)
      end
      if anchor <= n then on = on + 1; out[on] = sub(data, anchor) end
      return concat(out)
    end
  end

  if lz4decompress == nil then
    local byte, char, floor, concat, unpack_ = string.byte, string.char, math.floor, table.concat, unpack or table.unpack
    lz4decompress = function(input, size)
      local data = tostring(input)
      local n = #data
      if n == 0 then return '' end
      local bytes, outlen = {}, 0
      local i = 1
      while i <= n do
        local token = byte(data, i)
        i = i + 1
        local lit = floor(token / 16)
        if lit == 15 then
          while true do
            if i > n then break end
            local b = byte(data, i)
            i = i + 1
            lit = lit + b
            if b ~= 255 then break end
          end
        end
        if lit > 0 then
          for _ = 1, lit do
            local b = byte(data, i)
            if b == nil then break end
            i = i + 1
            outlen = outlen + 1
            bytes[outlen] = b
          end
        end
        if i > n then break end
        local lo, hi = byte(data, i), byte(data, i + 1)
        if lo == nil or hi == nil then break end
        i = i + 2
        local off = lo + hi * 256
        if off == 0 or off > outlen then error('bad offset', 0) end
        local mlen = token % 16
        if mlen == 15 then
          while true do
            if i > n then break end
            local b = byte(data, i)
            i = i + 1
            mlen = mlen + b
            if b ~= 255 then break end
          end
        end
        mlen = mlen + 4
        local src = outlen - off + 1
        for _ = 1, mlen do
          local b = bytes[src]
          src = src + 1
          outlen = outlen + 1
          bytes[outlen] = b
        end
      end
      if size ~= nil then
        local limit = tonumber(size)
        if t(limit) == 'number' and outlen > limit then outlen = floor(limit) end
      end
      if outlen <= 0 then return '' end
      local parts = {}
      local idx = 1
      while idx <= outlen do
        local stop = idx + 2047
        if stop > outlen then stop = outlen end
        parts[#parts + 1] = char(unpack_(bytes, idx, stop))
        idx = stop + 1
      end
      return concat(parts)
    end
  end
)LUA";
    // Client-path request(): HTTP client table API over the WinINet bridge op
    // 'request'. Options are flattened to strings in Lua so the C++ side never
    // needs table access; status/headers come back before the chunked body.
    s += R"LUA(
  if request == nil then
    do
      local next_, tostring_, tonumber_, concat_ = next, tostring, tonumber, table.concat
      local gmatch, match, lower = string.gmatch, string.match, string.lower
      local yield_ = coroutine.yield
      local function pack_headers(h)
        if t(h) ~= 'table' then return '' end
        local lines, n = {}, 0
        for k, v in next_, h do
          if (t(k) == 'string' or t(k) == 'number')
            and (t(v) == 'string' or t(v) == 'number') then
            n = n + 1
            lines[n] = tostring_(k) .. ': ' .. tostring_(v)
          end
        end
        return concat_(lines, '\r\n')
      end
      local function parse_headers(raw)
        local out = {}
        if t(raw) ~= 'string' then return out end
        for line in gmatch(raw, '[^\r\n]+') do
          local name, value = match(line, '^%s*([^:]+):%s*(.-)%s*$')
          if name ~= nil then
            out[name] = value
            local key = lower(name)
            if out[key] == nil then out[key] = value end
          end
        end
        return out
      end
      request = function(options)
        if t(options) ~= 'table' then error('request: table expected', 2) end
        local url = options.Url
        if t(url) ~= 'string' then error('request: Url must be a string', 2) end
        local method = options.Method
        if method == nil then method = 'GET' end
        if t(method) ~= 'string' then error('request: Method must be a string', 2) end
        local body = options.Body
        if body == nil then body = '' end
        if t(body) ~= 'string' then error('request: Body must be a string', 2) end
        local headers = pack_headers(options.Headers)
        local cookies = options.Cookies
        if t(cookies) == 'table' then
          local pairs_, pn = {}, 0
          for k, v in next_, cookies do
            if t(k) == 'string' or t(k) == 'number' then
              pn = pn + 1
              pairs_[pn] = tostring_(k) .. '=' .. tostring_(v)
            end
          end
          if pn > 0 then
            local c = 'Cookie: ' .. concat_(pairs_, '; ')
            headers = headers ~= '' and (headers .. '\r\n' .. c) or c
          end
        end
        local kind, a, b = yield_('__rbxexec_bridge__', 'request', url, method, headers, body)
        if kind ~= 'head' then
          return nil, t(a) == 'string' and a or 'request failed'
        end
        local status = tonumber_(a) or 0
        local statusText = t(b) == 'string' and b or ''
        local hparts, hn = {}, 0
        local hkind, hchunk = yield_('__rbxexec_bridge__', 'request', 'hnext')
        while hkind == 'more' do
          hn = hn + 1
          hparts[hn] = hchunk
          hkind, hchunk = yield_('__rbxexec_bridge__', 'request', 'hnext')
        end
        local rheaders = parse_headers(concat_(hparts, '', 1, hn))
        local bparts, bn = {}, 0
        local bkind, bchunk = yield_('__rbxexec_bridge__', 'request', 'next')
        while bkind == 'more' or bkind == 'more64' do
          bn = bn + 1
          bparts[bn] = bkind == 'more64' and base64decode(bchunk) or bchunk
          bkind, bchunk = yield_('__rbxexec_bridge__', 'request', 'next')
        end
        return {
          Success = status >= 200 and status < 300,
          StatusCode = status,
          StatusMessage = statusText,
          Headers = rheaders,
          Body = concat_(bparts, '', 1, bn),
        }
      end
      if http_request == nil then http_request = request end
    end
  end
)LUA";
    // Batch 2 (client path): filesystem bridge wrappers, live thread identity,
    // getcustomasset and the WebSocket client surface. Every one is a thin Lua
    // shell over a C++ bridge op; engine-provided globals stay guarded.
    s += R"LUA(

  -- filesystem bridge wrappers (sandbox root + blocked extensions enforced in C++)
  do
    local yield_ = coroutine.yield
    local function fs_(sub, ...)
      return yield_('__rbxexec_bridge__', 'fs', sub, ...)
    end
    local function must_(sub, ...)
      local ok, err = fs_(sub, ...)
      if not ok then error(err or ('fs ' .. sub .. ' failed'), 3) end
      return true
    end
    local function stream_(sub, path)
      local kind, chunk = fs_(sub, path)
      if kind == 'err' then error(chunk or ('fs ' .. sub .. ' failed'), 3) end
      local parts, n = {}, 0
      while kind == 'more' or kind == 'more64' do
        n = n + 1
        parts[n] = kind == 'more64' and base64decode(chunk) or chunk
        kind, chunk = fs_('next')
        if kind == 'err' then error(chunk or ('fs ' .. sub .. ' failed'), 3) end
      end
      return table.concat(parts, '', 1, n)
    end
    if writefile == nil then
      writefile = function(path, data)
        must_('write', tostring(path), tostring(data))
      end
    end
    if appendfile == nil then
      appendfile = function(path, data)
        must_('append', tostring(path), tostring(data))
      end
    end
    if readfile == nil then
      readfile = function(path)
        return stream_('read', tostring(path))
      end
    end
    if isfile == nil then
      isfile = function(path)
        return fs_('isfile', tostring(path)) == true
      end
    end
    if isfolder == nil then
      isfolder = function(path)
        return fs_('isfolder', tostring(path)) == true
      end
    end
    if delfile == nil then
      delfile = function(path)
        must_('delfile', tostring(path))
      end
    end
    if delfolder == nil then
      delfolder = function(path)
        must_('delfolder', tostring(path))
      end
    end
    if makefolder == nil then
      makefolder = function(path)
        must_('makefolder', tostring(path))
      end
    end
    if listfiles == nil then
      listfiles = function(path)
        local raw = stream_('list', tostring(path))
        local out, n = {}, 0
        for line in string.gmatch(raw, '[^\n]+') do
          n = n + 1
          out[n] = line
        end
        return out
      end
    end
    if loadfile == nil then
      loadfile = function(path)
        local src = readfile(path)
        local fn, lerr = loadstring(src, '@' .. tostring(path))
        if fn == nil then return nil, lerr end
        return fn
      end
    end
  end

  -- live thread identity: writes the game OS thread's identity record and
  -- modulates the capability mask for that identity; reads the record back.
  -- Off a job thread the call answers the configured identity without yielding.
  do
    local yield_ = coroutine.yield
    local running_ = coroutine.running
    local threads = __RBXEXEC_THREADS
    local fallback = )LUA";
    s += std::to_string(identity::current());
    s += R"LUA(
    local function on_job()
      local co = running_()
      return co ~= nil and type(threads) == 'table' and threads[co] == true
    end
    if getthreadidentity == nil then
      getthreadidentity = function()
        if not on_job() then return fallback end
        return yield_('__rbxexec_bridge__', 'identity', 'get')
      end
    end
    if setthreadidentity == nil then
      setthreadidentity = function(level)
        if not on_job() then return false end
        local ok, err = yield_('__rbxexec_bridge__', 'identity', 'set', level)
        if not ok then error(err or 'setthreadidentity failed', 2) end
        return ok
      end
    end
  end

  -- getcustomasset(path): copy a workspace file into the running client's
  -- content directory and return its rbxasset:// URL.
  if getcustomasset == nil then
    local yield_ = coroutine.yield
    getcustomasset = function(path)
      local url, err = yield_('__rbxexec_bridge__', 'asset', tostring(path))
      if url == nil then error(err or 'getcustomasset failed', 2) end
      return url
    end
  end

  -- WebSocket client: thin wrapper over the C++ WinHTTP bridge. Signals are
  -- Connect/Disconnect lists; events pump from task.wait.
  do
    local yield_ = coroutine.yield
    local setmetatable_, type_, tostring_, pcall_, error_ =
      setmetatable, type, tostring, pcall, error
    local function req_(...)
      return yield_('__rbxexec_bridge__', 'ws', ...)
    end
    local registry = __RBXEXEC_WS_REGISTRY
    if type_(registry) ~= 'table' then
      registry = setmetatable_({}, {__mode = 'v'})
      __RBXEXEC_WS_REGISTRY = registry
    end

    local Signal = {}
    Signal.__index = Signal
    function Signal.new()
      return setmetatable_({_list = {}}, Signal)
    end
    function Signal:Connect(fn)
      if type_(fn) ~= 'function' then error_('Connect: function expected', 2) end
      local list = self._list
      list[#list + 1] = fn
      local conn = {Connected = true}
      function conn:Disconnect()
        if not self.Connected then return end
        self.Connected = false
        for i = 1, #list do
          if list[i] == fn then table.remove(list, i) break end
        end
      end
      return conn
    end

    local WS = {}
    WS.__index = WS
    function WS.new(handle)
      local obj = setmetatable_({
        _handle = handle,
        _open = true,
        _done = false,
        OnMessage = Signal.new(),
        OnClose = Signal.new(),
      }, WS)
      registry[#registry + 1] = obj
      return obj
    end
    function WS:_finish(code, reason)
      if self._done then return end
      self._done = true
      self._open = false
      local list = self.OnClose._list
      for i = 1, #list do
        local ok, err = pcall_(list[i], code, reason)
        if not ok and type_(print) == 'function' then
          print('WebSocket OnClose handler error:', err)
        end
      end
    end
    function WS:Send(data)
      if self._done then error_('WebSocket:Send: socket is closed', 2) end
      local ok, err = req_('send', self._handle, tostring_(data))
      if not ok then error_(err or 'WebSocket:Send failed', 2) end
      return ok
    end
    function WS:Close(code, reason)
      if self._done then return true end
      code = code or 1000
      reason = reason or ''
      local ok, err = req_('close', self._handle, code, tostring_(reason))
      if not ok then error_(err or 'WebSocket:Close failed', 2) end
      self:_finish(code, tostring_(reason))
      return true
    end

    if WebSocket == nil then WebSocket = {} end
    if WebSocket.connect == nil then
      WebSocket.connect = function(url)
        if type_(url) ~= 'string' then
          error_('WebSocket.connect: url must be a string', 2)
        end
        local handle, err = req_('connect', url)
        if handle == nil then error_(err or 'WebSocket.connect failed', 2) end
        return WS.new(handle)
      end
    end

    local function poll_event(handle)
      local kind, a, b = req_('poll', handle)
      if kind == 'message' or kind == 'message64' then
        local parts, n = {}, 0
        if kind == 'message64' then
          n = 1
          parts[1] = base64decode(a)
        else
          n = 1
          parts[1] = a
        end
        local k, c = req_('next')
        while k == 'more' or k == 'more64' do
          n = n + 1
          parts[n] = k == 'more64' and base64decode(c) or c
          k, c = req_('next')
        end
        return 'message', table.concat(parts, '', 1, n)
      end
      return kind, a, b
    end

    local function pump_one(obj)
      while not obj._done do
        local kind, a, b = poll_event(obj._handle)
        if kind == 'none' then break
        elseif kind == 'message' then
          local list = obj.OnMessage._list
          for i = 1, #list do
            local ok, err = pcall_(list[i], a)
            if not ok and type_(print) == 'function' then
              print('WebSocket OnMessage handler error:', err)
            end
          end
          if obj._done then break end
        elseif kind == 'closed' then
          obj:_finish(a or 1000, b or '')
          break
        elseif kind == 'error' then
          obj:_finish(1006, tostring_(a or 'socket error'))
          break
        else
          break
        end
      end
    end

    if __rbxexec_ws_pump == nil then
      __rbxexec_ws_pump = function()
        for i = #registry, 1, -1 do
          local obj = registry[i]
          if obj == nil then
            table.remove(registry, i)
          elseif not obj._done then
            pump_one(obj)
          end
        end
      end
    end
  end
)LUA";
    s += "end\n";
    // Client-path task scheduler. The shipping client gives a job thread no
    // scheduler of its own: task.wait there would yield into the engine's
    // resume path with nobody to wake it. This block keeps the engine's task
    // table for engine threads (delegation) and provides a cooperative one for
    // executor threads: the job thread yields ('__rbxexec_bridge__','wait',s)
    // to the C++ bridge, which parks it on a steady_clock timer and resumes it
    // with the elapsed seconds. Spawned tasks are Lua coroutines pumped from
    // the job thread's task.wait. A child that yields a wait is queued with a
    // deadline; a child that yields a native bridge op (loadstring/httpget) has
    // that yield relayed upward so the C++ bridge answers it and the answer is
    // fed back into the child.
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  -- The engine's task table is readonly on the client (attempt to modify a
  -- readonly table), so build our own: copy every engine entry, swap the five
  -- scheduler functions, then publish it as the global task.
  local orig_task = task
  local tlib = {}
  if type(orig_task) == 'table' then
    for k, v in next, orig_task do tlib[k] = v end
  end
  local orig_wait = tlib.wait
  local orig_cancel = tlib.cancel

  local create, resume, status, running, yield =
    coroutine.create, coroutine.resume, coroutine.status, coroutine.running, coroutine.yield
  local clock = tick
  if type(clock) ~= 'function' then clock = os.clock end
  local tpack, tunpack, sort = table.pack, table.unpack, table.sort
  local type_, error_, tonumber_ = type, error, tonumber
  local ws_pump = __rbxexec_ws_pump

  local DEFAULT_WAIT = 1 / 60
  local MAX_WAIT = 2147483

  local threads = __RBXEXEC_THREADS
  if type(threads) ~= 'table' then
    threads = setmetatable({}, {__mode = 'k'})
    __RBXEXEC_THREADS = threads
  end

  -- state = {co, kind, started, wake, wait_started, args, cancelled, dead}
  -- kind: 'waiting' | 'deferred' | 'yielded' | nil (running/retired)
  local states = {}
  local waiting = {}
  local deferred = {}

  local function normalize_wait(seconds)
    if seconds == nil then return DEFAULT_WAIT end
    local n = tonumber_(seconds)
    if n == nil or n ~= n then return DEFAULT_WAIT end
    if n < 0 then n = 0 end
    if n > MAX_WAIT then n = MAX_WAIT end
    return n
  end

  local function retire(st)
    st.dead = true
    st.kind = nil
    st.args = nil
    if st.co ~= nil and states[st.co] == st then states[st.co] = nil end
  end

  local function drive(st, ...)
    local co = st.co
    local args = tpack(...)
    while true do
      local res = tpack(resume(co, tunpack(args, 1, args.n)))
      if not res[1] then
        local err = res[2]
        retire(st)
        return false, err
      end
      if status(co) == 'dead' then
        retire(st)
        return true, 'done'
      end
      local tag, op = res[2], res[3]
      if tag == '__rbxexec_bridge__' and op == 'wait' then
        local secs = res[4]
        if type_(secs) ~= 'number' or secs ~= secs or secs < 0 then secs = 0 end
        if secs > MAX_WAIT then secs = MAX_WAIT end
        local now = clock()
        st.started = true
        st.kind = 'waiting'
        st.wait_started = now
        st.wake = now + secs
        st.args = nil
        waiting[#waiting + 1] = st
        return true, 'wait'
      elseif tag == '__rbxexec_bridge__' and type_(op) == 'string' then
        -- Native bridge op requested by a child: yield it through this
        -- thread's resumer. On the job thread that is the C++ bridge; on a
        -- nested task it is the parent pump, which relays again.
        local reply = tpack(yield(tunpack(res, 2, res.n)))
        args = reply
      else
        -- Arbitrary yield from user code: leave the coroutine suspended; only
        -- an explicit coroutine.resume / task.cancel touches it again.
        st.kind = 'yielded'
        st.started = true
        return true, 'yielded'
      end
    end
  end

  local function pump(now)
    local rounds = 0
    while rounds < 1000 do
      rounds = rounds + 1
      local progressed = false

      if #deferred > 0 then
        local batch = deferred
        deferred = {}
        for i = 1, #batch do
          local st = batch[i]
          if not st.dead and not st.cancelled and st.kind == 'deferred' then
            if status(st.co) == 'dead' then
              retire(st)
            else
              st.kind = nil
              local args = st.args
              st.args = nil
              st.started = true
              drive(st, tunpack(args, 1, args.n))
            end
          end
        end
        progressed = true
      end

      local due, still = {}, {}
      local list = waiting
      waiting = {}
      for i = 1, #list do
        local st = list[i]
        if not st.dead and not st.cancelled and st.kind == 'waiting' then
          if status(st.co) == 'dead' then
            retire(st)
          elseif st.wake <= now then
            due[#due + 1] = st
          else
            still[#still + 1] = st
          end
        end
      end
      waiting = still
      if #due > 0 then
        sort(due, function(a, b) return a.wake < b.wake end)
        for i = 1, #due do
          local st = due[i]
          if not st.dead and not st.cancelled then
            st.kind = nil
            if st.started then
              local elapsed = clock() - (st.wait_started or now)
              if elapsed < 0 then elapsed = 0 end
              drive(st, elapsed)
            else
              local args = st.args
              st.args = nil
              st.started = true
              drive(st, tunpack(args, 1, args.n))
            end
          end
        end
        progressed = true
      end

      if not progressed then break end
      now = clock()
    end
  end

  local function root_wait(seconds)
    local secs = normalize_wait(seconds)
    local waited = 0
    local first = true
    while true do
      if type_(ws_pump) == 'function' then ws_pump() end
      pump(clock())
      if not first and waited >= secs then break end
      local sleep = secs - waited
      if sleep < 0 then sleep = 0 end
      local earliest = nil
      for i = 1, #waiting do
        local st = waiting[i]
        if not st.dead and not st.cancelled and st.kind == 'waiting'
          and status(st.co) ~= 'dead' then
          if earliest == nil or st.wake < earliest then earliest = st.wake end
        end
      end
      if earliest ~= nil then
        local d = earliest - clock()
        if d < 0 then d = 0 end
        if d < sleep then sleep = d end
      end
      if first and secs <= 0 then sleep = 0 end
      first = false
      local elapsed = yield('__rbxexec_bridge__', 'wait', sleep)
      if type_(elapsed) == 'number' and elapsed > 0 then
        waited = waited + elapsed
      else
        -- C++ always answers with a number; a manual resume gets nil. Count
        -- one tick anyway so a zero answer cannot spin this loop.
        waited = waited + 0.000001
      end
    end
    if waited < 0 then waited = 0 end
    return waited
  end

  local function task_wait(seconds)
    local co = running()
    if co ~= nil and threads[co] == true then
      if type_(ws_pump) == 'function' then ws_pump() end
      if states[co] ~= nil then
        local elapsed = yield('__rbxexec_bridge__', 'wait', normalize_wait(seconds))
        if type_(elapsed) == 'number' then return elapsed end
        return 0
      end
      return root_wait(seconds)
    end
    if type_(orig_wait) == 'function' then return orig_wait(seconds) end
    return 0
  end

  local function new_state(target, ...)
    local co
    if type_(target) == 'thread' then
      co = target
      if states[co] ~= nil then return nil, co end
    elseif type_(target) == 'function' then
      co = create(target)
    else
      return nil, nil
    end
    threads[co] = true
    return {co = co, kind = 'running', started = false}, co
  end

  local function task_spawn(target, ...)
    local st, co = new_state(target, ...)
    if st == nil then
      if co ~= nil then return co end
      error_('task.spawn: function or thread expected', 2)
    end
    states[co] = st
    -- Immediate run to the first yield, as the engine's task.spawn does. An
    -- error in the spawned body does not stop the caller (measured behavior).
    drive(st, ...)
    return co
  end

  local function task_defer(target, ...)
    local st, co = new_state(target, ...)
    if st == nil then
      if co ~= nil then return co end
      error_('task.defer: function or thread expected', 2)
    end
    st.kind = 'deferred'
    st.args = tpack(...)
    states[co] = st
    deferred[#deferred + 1] = st
    return co
  end

  local function task_delay(seconds, target, ...)
    local st, co = new_state(target, ...)
    if st == nil then
      if co ~= nil then return co end
      error_('task.delay: function or thread expected', 2)
    end
    local now = clock()
    local secs = normalize_wait(seconds)
    st.kind = 'waiting'
    st.started = false
    st.wait_started = now
    st.wake = now + secs
    st.args = tpack(...)
    states[co] = st
    waiting[#waiting + 1] = st
    return co
  end

  local function task_cancel(co)
    if type_(co) ~= 'thread' then
      if type_(orig_cancel) == 'function' then return orig_cancel(co) end
      return
    end
    local st = states[co]
    if st ~= nil then
      st.cancelled = true
      st.kind = nil
      st.args = nil
      states[co] = nil
      return
    end
    if type_(orig_cancel) == 'function' then return orig_cancel(co) end
  end

  tlib.wait = task_wait
  tlib.spawn = task_spawn
  tlib.defer = task_defer
  tlib.delay = task_delay
  tlib.cancel = task_cancel
  task = tlib
end

-- Client-path global environment split and per-build task marking. Runs after
-- the task block so the getgenv() snapshot carries every prelude definition.
if __rbxexec_native_surface ~= true then
  local t, ok = type, pcall
  local clike = __RBXEXEC_CLIKE
  if t(clike) == 'table' then
    local tl = task
    if t(tl) == 'table' then
      clike[tl.wait] = true
      clike[tl.spawn] = true
      clike[tl.defer] = true
      clike[tl.delay] = true
      clike[tl.cancel] = true
    end
  end

  local g_ok, G = ok(getfenv, 0)
  if not g_ok or t(G) ~= 'table' then
    G = __RBXEXEC_GENV
    if t(G) ~= 'table' then G = {} end
  end

  local T = {}
  local function env_getgenv() return T end
  local function env_getrenv() return G end
  if getgenv == nil then getgenv = env_getgenv end
  if getrenv == nil then getrenv = env_getrenv end
  for k, v in next, G do T[k] = v end
  T.getgenv = getgenv
  T.getrenv = getrenv
  T.__RBXEXEC_GENV = T
  __RBXEXEC_GENV = T

  local mt_ok, mt = ok(getmetatable, G)
  local attached = false
  if mt_ok then
    if mt == nil then
      attached = ok(setmetatable, G, {__index = T})
    elseif t(mt) == 'table' then
      local rg_ok, rg = ok(rawget, mt, '__index')
      local old = rg_ok and rg or nil
      if old == nil then
        attached = ok(rawset, mt, '__index', T)
      end
      if not attached then
        local oldidx = old
        local newmt = {}
        for k, v in next, mt do newmt[k] = v end
        newmt.__index = function(_, k)
          local v = nil
          if t(oldidx) == 'table' then
            v = oldidx[k]
          elseif t(oldidx) == 'function' then
            v = oldidx(_, k)
          end
          if v ~= nil then return v end
          return T[k]
        end
        attached = ok(setmetatable, G, newmt)
      end
    else
      attached = ok(setmetatable, G, {__index = T})
    end
  end
  if not attached then
    __RBXEXEC_GENV_ATTACHED = false
  else
    __RBXEXEC_GENV_ATTACHED = true
  end
end
)LUA";
    // GUI compatibility surface. GUI libraries (Rayfield, Fluent, Orion,
    // Obsidian, plain ScreenGui scripts) call executor globals at load time;
    // a missing API inside a pcall aborts the library silently, which is what
    // the operator's GUI scripts were doing. Every name is guarded so an
    // executor-provided definition always wins.
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  local G0 = nil
  local gok0, gg0 = pcall(function() return getfenv(0) end)
  if gok0 and type(gg0) == 'table' then G0 = gg0 end
  if G0 == nil then G0 = __RBXEXEC_GENV end
  if type(G0) ~= 'table' then G0 = {} end

  do
    -- _G and shared: Roblox scripts expect both; the client env had neither.
    if _G == nil then _G = G0 end
    local sh = rawget(G0, 'shared')
    if type(sh) ~= 'table' then
      sh = {}
      rawset(G0, 'shared', sh)
    end
    if shared == nil then shared = sh end
    if warn == nil then warn = function(...) print(...) end end
    if wait == nil and task ~= nil then wait = task.wait end
    if spawn == nil and task ~= nil then spawn = function(f, ...) return task.spawn(f, ...) end end
    if delay == nil and task ~= nil then delay = function(sec, f, ...) return task.delay(sec, f, ...) end end
  end

  do
    -- gethui(): hidden container under CoreGui. A Folder under CoreGui keeps
    -- every ScreenGui descending from CoreGui (so it renders) while giving the
    -- library a parent that PlayerGui's reset-on-spawn sweep does not clear.
    local hidden_cache = nil
    local function resolve_hidden()
      local cg_ok, cg = pcall(function() return game:GetService('CoreGui') end)
      if cg_ok and cg ~= nil then
        local folder_ok, folder = pcall(function()
          local f = Instance.new('Folder')
          f.Name = 'rbxexec_ui'
          f.Parent = cg
          return f
        end)
        if folder_ok and folder ~= nil then return folder end
        return cg
      end
      local plr = game:GetService('Players').LocalPlayer
      if plr ~= nil then
        local pg_ok, pg = pcall(function() return plr:WaitForChild('PlayerGui', 5) end)
        if pg_ok and pg ~= nil then return pg end
      end
      return nil
    end
    if gethui == nil then
      gethui = function()
        if hidden_cache == nil then
          local okc, v = pcall(resolve_hidden)
          hidden_cache = okc and v or nil
        end
        return hidden_cache
      end
    end
    if get_hidden_gui == nil then get_hidden_gui = gethui end

    local function protect_impl(gui)
      if gui == nil then return false end
      local hid = gethui()
      if hid == nil then return false end
      local p_ok = pcall(function() gui.Parent = hid end)
      if not p_ok then return false end
      pcall(function() gui.ResetOnSpawn = false end)
      return true
    end
    if protect_gui == nil then protect_gui = protect_impl end
    if protectgui == nil then protectgui = protect_impl end
    if unprotect_gui == nil then
      unprotect_gui = function(gui)
        if gui == nil then return false end
        local plr = game:GetService('Players').LocalPlayer
        local pg = nil
        if plr ~= nil then
          local pg_ok, v = pcall(function() return plr:FindFirstChild('PlayerGui') end)
          if pg_ok then pg = v end
        end
        if pg == nil then return false end
        return pcall(function() gui.Parent = pg end)
      end
    end
  end
end
)LUA";
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  -- clipboard: setclipboard(text) / getclipboard() over the C++ 'clip' op
  -- (Win32 CF_UNICODETEXT with UTF-8 <-> UTF-16 conversion).
  do
    local yield_ = coroutine.yield
    local function bridge(...)
      return yield_('__rbxexec_bridge__', ...)
    end
    if setclipboard == nil then
      setclipboard = function(text)
        if text == nil then text = '' end
        local okc = bridge('clip', tostring(text))
        return okc == true
      end
    end
    if toclipboard == nil then toclipboard = setclipboard end
    if set_clipboard == nil then set_clipboard = setclipboard end
    if getclipboard == nil then
      getclipboard = function()
        local okc, v = bridge('clipget')
        if okc == true then return v end
        return nil
      end
    end
  end

  -- synthetic input: keypress/keyrelease/keytap/mouse1click/mousemove* over
  -- the C++ 'input' op (SendInput; only lands on the focused Roblox window).
  do
    local yield_ = coroutine.yield
    local function bridge(...)
      return yield_('__rbxexec_bridge__', ...)
    end
    local vk_names = {
      space = 0x20, ['return'] = 0x0D, enter = 0x0D, tab = 0x09, escape = 0x1B,
      backspace = 0x08, shift = 0x10, ctrl = 0x11, control = 0x11, alt = 0x12,
      capslock = 0x14, delete = 0x2E, insert = 0x2D, home = 0x24, ['end'] = 0x23,
      pageup = 0x21, pagedown = 0x22, up = 0x26, down = 0x28, left = 0x25,
      right = 0x27, lshift = 0xA0, rshift = 0xA1, lctrl = 0xA2, rctrl = 0xA3,
      lalt = 0xA4, ralt = 0xA5,
    }
    local function vk_of(key)
      local tk = type(key)
      if tk == 'number' then return math.floor(key) end
      if tk ~= 'string' then return nil end
      local low = string.lower(key)
      if vk_names[low] ~= nil then return vk_names[low] end
      if #low == 1 then
        local b = string.byte(string.upper(low))
        if b ~= nil and ((b >= 48 and b <= 57) or (b >= 65 and b <= 90)) then return b end
      end
      local f = tonumber(string.match(low, '^f(%d+)$'))
      if f ~= nil and f >= 1 and f <= 24 then return 0x6F + f end
      return nil
    end
    -- delay args arrive as seconds in most scripts and milliseconds in older
    -- Synapse calls; anything above 5 is treated as ms, and the wait is capped.
    local function tap_wait(v)
      local d = tonumber(v)
      if d == nil then d = 0.02 end
      if d > 5 then d = d / 1000 end
      if d < 0 then d = 0 end
      if d > 1 then d = 1 end
      return d
    end
    local function wait_s(d)
      if d > 0 and task ~= nil and task.wait ~= nil then task.wait(d) end
    end
    if keypress == nil then
      keypress = function(key)
        local vk = vk_of(key)
        if vk == nil then return false end
        return bridge('input', 'keydown', vk) == true
      end
    end
    if keyrelease == nil then
      keyrelease = function(key)
        local vk = vk_of(key)
        if vk == nil then return false end
        return bridge('input', 'keyup', vk) == true
      end
    end
    if keytap == nil then
      keytap = function(key, delay)
        local vk = vk_of(key)
        if vk == nil then return false end
        bridge('input', 'keydown', vk)
        wait_s(tap_wait(delay))
        bridge('input', 'keyup', vk)
        return true
      end
    end
    if iskeydown == nil then
      iskeydown = function(key)
        local vk = vk_of(key)
        if vk == nil then return false end
        return bridge('input', 'iskeydown', vk) == true
      end
    end
    if mouse1click == nil then
      mouse1click = function(delay)
        bridge('input', 'mouse', 'left', 'down')
        wait_s(tap_wait(delay))
        bridge('input', 'mouse', 'left', 'up')
        return true
      end
    end
    if mouse1press == nil then mouse1press = function() return bridge('input', 'mouse', 'left', 'down') == true end end
    if mouse1release == nil then mouse1release = function() return bridge('input', 'mouse', 'left', 'up') == true end end
    if mouse2click == nil then
      mouse2click = function(delay)
        bridge('input', 'mouse', 'right', 'down')
        wait_s(tap_wait(delay))
        bridge('input', 'mouse', 'right', 'up')
        return true
      end
    end
    if mouse2press == nil then mouse2press = function() return bridge('input', 'mouse', 'right', 'down') == true end end
    if mouse2release == nil then mouse2release = function() return bridge('input', 'mouse', 'right', 'up') == true end end
    if mousemoverel == nil then
      mousemoverel = function(dx, dy)
        return bridge('input', 'moverel', tonumber(dx) or 0, tonumber(dy) or 0) == true
      end
    end
    if mousemoveabs == nil then
      mousemoveabs = function(x, y)
        return bridge('input', 'moveabs', tonumber(x) or 0, tonumber(y) or 0) == true
      end
    end
    if mousescroll == nil then
      mousescroll = function(amount)
        return bridge('input', 'scroll', tonumber(amount) or 0) == true
      end
    end
    if isrbxactive == nil then
      isrbxactive = function() return bridge('input', 'active') == true end
    end
  end
end
)LUA";
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  do
    if post == nil and request ~= nil then
      post = function(options)
        if type(options) ~= 'table' then return request(options) end
        local c = {}
        for k, v in next, options do c[k] = v end
        if c.Url == nil then c.Url = c.URL end
        if c.Body == nil and c.Data ~= nil then c.Body = c.Data end
        if c.Method == nil then c.Method = 'POST' end
        return request(c)
      end
    end

    local cap = 0
    if getfpscap == nil then getfpscap = function() return cap end end
    if setfpscap == nil then
      setfpscap = function(n)
        cap = tonumber(n) or 0
        return true
      end
    end

    local reg = {}
    if getreg == nil then getreg = function() return reg end end
    if debug ~= nil and debug.getregistry == nil then
      pcall(function() debug.getregistry = function() return getreg() end end)
    end

    -- Engine connection objects carry no script-visible link back to their
    -- signal on this build; return an empty list rather than nil so callers
    -- that iterate do not error.
    if getconnections == nil then getconnections = function(signal) return {} end end
    if getnilinstances == nil then getnilinstances = function() return {} end end
    if getinstances == nil then
      getinstances = function()
        local out = { game }
        local okd, desc = pcall(function() return game:GetDescendants() end)
        if okd and type(desc) == 'table' then
          for i = 1, #desc do out[#out + 1] = desc[i] end
        end
        return out
      end
    end
    if getloadedmodules == nil then
      getloadedmodules = function()
        local out = {}
        local okd, desc = pcall(function() return game:GetDescendants() end)
        if okd and type(desc) == 'table' then
          for i = 1, #desc do
            local okm, ism = pcall(function() return desc[i]:IsA('ModuleScript') end)
            if okm and ism then out[#out + 1] = desc[i] end
          end
        end
        return out
      end
    end
    if getcallingscript == nil then getcallingscript = function() return nil end end
    if fireclickdetector == nil then fireclickdetector = function(cd, dist) return false end end
    if fireproximityprompt == nil then fireproximityprompt = function(prompt, amount) return false end end
    if firetouchinterest == nil then firetouchinterest = function(part, other, toggle) return false end end
    if gethiddenproperty == nil then
      gethiddenproperty = function(inst, prop)
        local okp, v = pcall(function() return inst[prop] end)
        if okp then return v, false end
        return nil, false
      end
    end
    if sethiddenproperty == nil then
      sethiddenproperty = function(inst, prop, value)
        return pcall(function() inst[prop] = value end)
      end
    end
    if setsimulationradius == nil then setsimulationradius = function(max, min) return true end end
    if is_synapse_function == nil then is_synapse_function = function(f) return false end end
    if is_sirhurt_closure == nil then is_sirhurt_closure = function(f) return false end end
    if issynapsefunction == nil then issynapsefunction = is_synapse_function end
    if is_protected_gui == nil then
      is_protected_gui = function(gui)
        if gui == nil then return false end
        local okp, p = pcall(function()
          local h = gethui()
          if h == nil then return false end
          local par = gui.Parent
          return par == h or par == h.Parent
        end)
        return okp and p == true
      end
    end
  end
end
)LUA";
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  -- syn table + queue_on_teleport + pure-Lua base64 / bridge-backed SHA-256.
  do
    local yield_ = coroutine.yield
    local function bridge(...)
      return yield_('__rbxexec_bridge__', ...)
    end

    -- queue_on_teleport(code): persisted to data_dir\queue.luau by the C++
    -- 'queue' op; run_queued() executes it once after the next bind.
    if queue_on_teleport == nil then
      queue_on_teleport = function(code)
        if type(code) ~= 'string' or #code == 0 then return false end
        return bridge('queue', 'set', code) == true
      end
    end

    local b64chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    local function b64enc(data)
      local out = {}
      local n = #data
      local o = 0
      for i = 1, n, 3 do
        local b1 = string.byte(data, i)
        local b2 = nil
        local b3 = nil
        if i + 1 <= n then b2 = string.byte(data, i + 1) end
        if i + 2 <= n then b3 = string.byte(data, i + 2) end
        local c1 = math.floor(b1 / 4)
        local c2 = (b1 % 4) * 16
        if b2 ~= nil then c2 = c2 + math.floor(b2 / 16) end
        local c3 = 0
        if b2 ~= nil then c3 = (b2 % 16) * 4 end
        if b3 ~= nil then c3 = c3 + math.floor(b3 / 64) end
        local c4 = 0
        if b3 ~= nil then c4 = b3 % 64 end
        local s = string.sub(b64chars, c1 + 1, c1 + 1) .. string.sub(b64chars, c2 + 1, c2 + 1)
        if b2 ~= nil then s = s .. string.sub(b64chars, c3 + 1, c3 + 1) else s = s .. '=' end
        if b3 ~= nil then s = s .. string.sub(b64chars, c4 + 1, c4 + 1) else s = s .. '=' end
        o = o + 1
        out[o] = s
      end
      return table.concat(out)
    end
    local b64lookup = {}
    for i = 1, 64 do b64lookup[string.sub(b64chars, i, i)] = i - 1 end
    local function b64dec(data)
      if type(data) ~= 'string' then return '' end
      local clean = string.gsub(data, '[^%w%+/=]', '')
      local out = {}
      local o = 0
      for i = 1, #clean, 4 do
        local c1 = b64lookup[string.sub(clean, i, i)]
        local c2 = b64lookup[string.sub(clean, i + 1, i + 1)]
        local c3 = b64lookup[string.sub(clean, i + 2, i + 2)]
        local c4 = b64lookup[string.sub(clean, i + 3, i + 3)]
        if c1 ~= nil and c2 ~= nil then
          local b1 = c1 * 4 + math.floor(c2 / 16)
          o = o + 1
          out[o] = string.char(b1)
          if c3 ~= nil then
            local b2 = (c2 % 16) * 16 + math.floor(c3 / 4)
            o = o + 1
            out[o] = string.char(b2)
            if c4 ~= nil then
              local b3 = (c3 % 4) * 64 + c4
              o = o + 1
              out[o] = string.char(b3)
            end
          end
        end
      end
      return table.concat(out)
    end

    local function hash_hex(data)
      local v = bridge('hash', tostring(data))
      if type(v) == 'string' then return v end
      return ''
    end
    local function xor8(a, b)
      local r, bit = 0, 1
      for _ = 1, 8 do
        local aa = a % 2
        local bb = b % 2
        if aa ~= bb then r = r + bit end
        a = (a - aa) / 2
        b = (b - bb) / 2
        bit = bit * 2
      end
      return r
    end
    local xor_byte = xor8
    if bit32 ~= nil and bit32.bxor ~= nil then xor_byte = bit32.bxor end

    -- symmetric keystream XOR (round-trips encrypt/decrypt within this
    -- executor; not the Synapse AES format)
    local function xor_stream(data, key)
      local out = {}
      local o = 0
      local pos = 1
      local n = #data
      local k = tostring(key)
      local counter = 0
      while pos <= n do
        local block = hash_hex(k .. ':' .. tostring(counter))
        counter = counter + 1
        if #block == 0 then block = 'rbxexec' end
        local bl = #block
        local i = 1
        while i <= bl and pos <= n do
          local b = string.byte(data, pos)
          local kb = string.byte(block, i)
          o = o + 1
          out[o] = string.char(xor_byte(b, kb))
          pos = pos + 1
          i = i + 1
        end
      end
      return table.concat(out)
    end

    local function rand_bytes(n)
      n = tonumber(n) or 0
      n = math.floor(n)
      if n <= 0 then return '' end
      local out = {}
      local o = 0
      while o < n do
        local h = hash_hex(tostring(math.random()) .. ':' .. tostring(os.clock()) .. ':' .. tostring(o))
        if #h == 0 then
          for _ = 1, 8 do
            if o >= n then break end
            o = o + 1
            out[#out + 1] = string.char(math.random(0, 255))
          end
        else
          local add = {}
          local ao = 0
          for i = 1, #h, 2 do
            if o >= n then break end
            local hv = tonumber(string.sub(h, i, i + 1), 16)
            if hv == nil then break end
            o = o + 1
            ao = ao + 1
            add[ao] = string.char(hv)
          end
          out[#out + 1] = table.concat(add)
          if ao == 0 then break end
        end
      end
      local s = table.concat(out)
      if #s > n then s = string.sub(s, 1, n) end
      return s
    end
    local function rand_range(a, b)
      if a ~= nil and b ~= nil then return math.random(a, b) end
      if a ~= nil then return math.random() * a end
      return math.random()
    end

    if syn == nil then
      local syn_crypt = {
        base64 = { encode = b64enc, decode = b64dec },
        hash = function(data) return hash_hex(data) end,
        generatebytes = rand_bytes,
        generatekey = rand_bytes,
        encrypt = function(data, key) return xor_stream(tostring(data), key) end,
        decrypt = function(data, key) return xor_stream(tostring(data), key) end,
        random = rand_range,
      }
      syn = {
        is_beta = false,
        protect_gui = function(gui)
          if protect_gui ~= nil then return protect_gui(gui) end
          return false
        end,
        unprotect_gui = function(gui)
          if unprotect_gui ~= nil then return unprotect_gui(gui) end
          return false
        end,
        is_protected_gui = function(gui)
          if is_protected_gui ~= nil then return is_protected_gui(gui) end
          return false
        end,
        queue_on_teleport = function(code)
          if queue_on_teleport ~= nil then return queue_on_teleport(code) end
          return false
        end,
        request = function(options) return request(options) end,
        http_request = function(options) return request(options) end,
        set_thread_identity = function(level) return setthreadidentity(level) end,
        get_thread_identity = function() return getthreadidentity() end,
        setclipboard = function(text)
          if setclipboard ~= nil then return setclipboard(text) end
          return false
        end,
        set_clipboard = function(text)
          if setclipboard ~= nil then return setclipboard(text) end
          return false
        end,
        getclipboard = function()
          if getclipboard ~= nil then return getclipboard() end
          return nil
        end,
        setfpscap = function(n)
          if setfpscap ~= nil then return setfpscap(n) end
          return false
        end,
        getfpscap = function()
          if getfpscap ~= nil then return getfpscap() end
          return 0
        end,
        crypt = syn_crypt,
      }
    end
  end
end
)LUA";
    s += R"LUA(
if __rbxexec_native_surface ~= true then
  -- game:GetObjects("rbxassetid://<id>"): the client DataModel has no
  -- GetObjects member on this build. rewrite_http_calls turns every
  -- <recv>:GetObjects(url) / <recv>.GetObjects lookup into a call here.
  -- The bridge downloads the asset model (assetdelivery with the client's
  -- cookie), publishes it into the Roblox content folder and returns an
  -- rbxasset:// url; InsertService:LoadLocalAsset turns that into the
  -- instance tree GetObjects callers expect back inside an array.
  if __rbxexec_getobjects == nil then
    __rbxexec_getobjects = function(self, url)
      local t = type
      if t(url) ~= 'string' and t(self) == 'string' then url = self end
      if t(url) ~= 'string' or #url == 0 then
        error('GetObjects: asset url must be a string', 2)
      end
      local id = string.match(url, 'rbxassetid://(%d+)')
      if id == nil then id = string.match(url, '^%d+$') end
      if id == nil then id = string.match(url, '/(%d+)%s*$') end
      if id == nil then
        error('GetObjects: unsupported asset url: ' .. url, 2)
      end
      local okb, res = coroutine.yield('__rbxexec_bridge__', 'getobjects', id)
      if okb ~= true then
        error(tostring(res or 'GetObjects failed'), 2)
      end
      local okp, inst = pcall(function()
        return game:GetService('InsertService'):LoadLocalAsset(res)
      end)
      if not okp or inst == nil then
        error('GetObjects: LoadLocalAsset failed for ' .. url .. ': ' .. tostring(inst), 2)
      end
      return { inst }
    end
  end
end
)LUA";
    return s;
}

// A null-safe 64-bit read for the offsets-only probe path. Same reason as in
// state_finder: SEH needs a leaf that owns no unwound objects.
__declspec(noinline) uint64_t guarded_u64(uintptr_t at) {
    __try {
        return *reinterpret_cast<uint64_t*>(at);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

bool read_text_file(const std::wstring& path, std::string& out) {
    std::ifstream f(path.c_str(), std::ios::binary);
    if (!f) return false;
    out.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>());
    if (out.size() >= 3 && (unsigned char)out[0] == 0xEF && (unsigned char)out[1] == 0xBB &&
        (unsigned char)out[2] == 0xBF) {
        out.erase(0, 3);
    }
    return true;
}

}  // namespace

std::string Result::summary() const {
    std::string s;
    if (!output.empty()) s += output;
    if (!returns.empty() && returns != output) s += "[returns] " + returns + "\n";
    if (!error.empty()) s += "[error] " + error + "\n";
    if (timed_out) s += "[timeout] script did not complete in time\n";
    if (s.empty()) s += "[ok] no output\n";
    return s;
}

// Same CRT-free construction rule as scan::caches(): a mapped image has no
// thread-safe-static guard, so the singleton lives in raw storage and is built
// by a placement new behind an atomic gate.
alignas(Executor) unsigned char g_executor_storage[sizeof(Executor)];
std::atomic<int> g_executor_state{0};

Executor& Executor::get() {
    int s = g_executor_state.load(std::memory_order_acquire);
    if (s != 2) {
        int expected = 0;
        if (g_executor_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
            new (g_executor_storage) Executor();
            g_executor_state.store(2, std::memory_order_release);
        } else {
            while (g_executor_state.load(std::memory_order_acquire) != 2) YieldProcessor();
        }
    }
    return *reinterpret_cast<Executor*>(g_executor_storage);
}

void Executor::configure(const cfg::Config& config) {
    cfg_ = config;
    identity::configure(cfg_.identity, cfg_.identity_offset, cfg_.capabilities_offset,
                        cfg_.capabilities);
}

void Executor::install(lua_State* L, void* callbacks_addr) {
    if (!L) return;

    static std::mutex capture_mu;
    std::lock_guard capture_lock(capture_mu);

    if (installed_.load()) {
        if (main_ == L) return;
        // A state that never produced a DataModel is probably not the game state
        // (plugin/tool VMs are created first). Swap to a newer one instead of
        // staying stuck forever.
        bool stale = !ready_.load() &&
                     std::chrono::steady_clock::now() - installed_at_ > std::chrono::seconds(3);
        if (!stale) {
            log::write("exec: ignoring extra state %p (using %p)", L, main_);
            return;
        }
        log::write("exec: swapping stale state %p for %p", main_, L);
        uninstall(main_);
    }

    // The type map is optional now: a client with no exported lua_typename gets
    // its tag order from the registry value the finder already read. Without
    // either, install still runs — the postresume vehicle proves the state is
    // live, which is the only thing that actually matters here.
    log::write("exec: install step types");
    if (luau::lua_typename) luau::resolve_types(L);
    if (!luau::types.resolved) {
        log::write("exec: no type map (no lua_typename, no registry tag) — offsets only");
    }

    // The client binds lua_pushfstring/lua_tolstring by RVA. Proving the pair
    // against a known payload is what lets to_string trust lua_tolstring for
    // strings instead of scanning for the TString header on every value.
    //
    // Measured 14:08:04: doing that on a captured-but-not-running state raises a
    // C++ exception out of the VM (luaD_throw with no errorJmp) and the process
    // dies with exit 0xE06D7363. Stack writes belong inside a live resume, so the
    // self-test is for the public path only; the client path learns the pair from
    // the registry tag and to_string falls back to the tag scan.
    bool selftest = luau::public_api();
    {
        wchar_t st[8]{};
        if (!selftest && GetEnvironmentVariableW(L"RBXEXEC_SELFTEST", st, 8) > 0) selftest = true;
    }
    if (selftest) {
        log::write("exec: install step primitives");
        luau::verify_primitives(L);
    } else {
        log::write("exec: primitive self-test skipped on client state (no live resume yet)");
    }

    // The executor environment surface (print/warn/getgenv/getrenv/getreg/
    // checkcaller/identifyexecutor/getidentity/setidentity/loadstring) is C
    // closures written into the captured state's globals. That needs the
    // closure-push and setfield entry points, which only exist when the process
    // publishes the Luau C API - a shipping client does not, and there the
    // engine's own environment already carries its equivalents.
    if (luau::lua_pushcclosurek && luau::lua_setfield) {
        install_overrides(L, luau::GLOBALSINDEX);
        log::write("exec: environment surface installed on globals (%p)", (void*)L);
    } else {
        log::write("exec: no closure API bound - environment surface left to the engine");
    }

    main_ = L;
    installed_ = true;
    installed_at_ = std::chrono::steady_clock::now();
    last_probe_ = installed_at_ - std::chrono::seconds(10);

    // RBXEXEC_NOPR=1 stops one step short of the only engine write in install.
    // Experiment gate, not a feature: it separates "our image in the address
    // space is fatal" from "writing global_State+0x680 is fatal".
    {
        wchar_t gate[8]{};
        if (GetEnvironmentVariableW(L"RBXEXEC_NOPR", gate, 8) > 0) {
            log::write("exec: sched skipped (RBXEXEC_NOPR) - no engine write performed");
            return;
        }
    }

    log::write("exec: install step sched (offset 0x%llx, callbacks %p)",
               (unsigned long long)cfg_.callbacks_postresume_offset, callbacks_addr);
    sched::start(L, [](lua_State* m, bool game_thread) { Executor::get().tick(m, game_thread); },
                 cfg_.callbacks_postresume_offset, callbacks_addr);
    log::write("exec: install step sched done");

    log::write("exec: state captured at %p (mode=%s)", L,
               sched::callbacks_mode() ? "postresume" : "own-thread");
}

void Executor::uninstall(lua_State* L) {
    if (!installed_.load() || L != main_) return;
    sched::stop();

    // A parked client job is a yielded coroutine on this state's stack. The
    // state is being replaced, so release its registry pin and answer its
    // callback instead of leaving the caller waiting on a Result that can
    // never arrive.
    if (parked_pending_.exchange(false, std::memory_order_acq_rel) || parked_.thread) {
        ParkedJob p = std::move(parked_);
        parked_ = ParkedJob{};
        if (p.main && p.thread_ref > 0 && luau::lua_unref) luau::lua_unref(p.main, p.thread_ref);
        if (p.done) {
            Result r;
            r.error = "lua state replaced (re-attached to the new VM)";
            p.done(std::move(r));
        }
    }

    // Probe jobs are tied to the state they were queued on: once the binding
    // moves they can never run there, and leaving them queued would let them
    // execute on the next candidate and corrupt the probe. Answer those with a
    // failure. A user script is kept and runs on whichever state is bound next,
    // so a paste that lands mid-switch is not lost.
    std::deque<Job> dropped;
    {
        std::lock_guard lk(jobs_mu_);
        for (auto it = jobs_.begin(); it != jobs_.end();) {
            if (!it->drop_on_swap) {
                ++it;
                continue;
            }
            dropped.push_back(std::move(*it));
            it = jobs_.erase(it);
        }
    }
    for (auto& j : dropped) {
        if (j.done) {
            Result r;
            r.error = "lua state replaced (re-attached to the new VM)";
            j.done(std::move(r));
        }
    }
    {
        std::lock_guard lk(pending_mu_);
        pending_.clear();
    }
    {
        CtxMap& c = ctx_map();
        std::lock_guard lk(c.mu);
        c.map.clear();
    }

    installed_ = false;
    ready_ = false;
    autoexec_ran_ = false;
    queue_ran_ = false;
    env_installed_ = false;
    main_ = nullptr;
    log::write("exec: state %p closed, capture re-armed", L);
}

bool Executor::probe_game(lua_State* main, bool force) {
    if (ready_.load()) return true;
    auto now = std::chrono::steady_clock::now();
    if (!force && now - last_probe_ < std::chrono::milliseconds(250)) return false;
    last_probe_ = now;

    // Read the global straight off the captured state. Creating a scratch thread
    // here would allocate inside the engine's postresume callback, which is not a
    // safe allocation point on every build.
    //
    // Two paths, because under the default heap boot there are no bound symbols at
    // all: with the C API, ask for `game`; without it, read the thread-globals
    // slot at L+0x70 (finder::geo.off_gt), which the VM fills in as soon as the
    // environment exists.
    bool ok = false;
    if (luau::lua_gettop && luau::lua_getfield && luau::lua_type && luau::lua_settop) {
        int top = luau::lua_gettop(main);
        luau::lua_getfield(main, luau::GLOBALSINDEX, "game");
        int t = luau::lua_type(main, -1);
        ok = t != luau::types.nil && t != luau::types.boolean && t != -1;
        luau::lua_settop(main, top);
    } else {
        uint64_t gt = guarded_u64(reinterpret_cast<uintptr_t>(main) + finder::geo.off_gt);
        ok = gt != 0;
    }

    if (ok) {
        ready_ = true;
        ready_at_ = now;
        log::write("exec: DataModel detected");
    }
    return ok;
}

void Executor::tick(lua_State* main, bool game_thread) {
    if (!installed_.load() || main != main_) return;

    bool on_game_thread = game_thread || !sched::callbacks_mode();

    // A parked client job owns the engine thread until it finishes or parks
    // again. Resuming it here (before any probe, env install or drain) keeps
    // the old coroutine's stack untouched; the drain_mu_ try-lock makes the
    // postresume callback that our own lua_resume fires a no-op instead of a
    // recursive tick.
    if (parked_pending_.load(std::memory_order_acquire)) {
        if (!on_game_thread) return;
        std::unique_lock lk(drain_mu_, std::try_to_lock);
        if (!lk.owns_lock()) return;
        // A task.wait job owns the engine thread until its timer is due. The
        // postresume hook calls tick on every engine resume, so this check is
        // the wake clock; returning here leaves the engine free to run.
        if (parked_.wait == ParkedJob::Wait::Timer &&
            std::chrono::steady_clock::now() < parked_.wake_at) {
            return;
        }
        client_continue();
        if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
    }

    if (!ready_.load() && on_game_thread) probe_game(main, false);

    if (ready_.load() && on_game_thread && !park_requested()) {
        std::unique_lock lk(drain_mu_, std::try_to_lock);
        if (lk.owns_lock()) {
            // The autoexec scripts rely on identifyexecutor()/getgenv(), so the
            // Lua prelude has to be installed before the first one runs. drain()
            // would install it, but autoexec is checked first in this tick.
            if (!env_installed_.load()) install_env(main);
            if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
            if (!autoexec_ran_.load()) {
                auto now = std::chrono::steady_clock::now();
                if (now - ready_at_ >= std::chrono::milliseconds(cfg_.autoexec_delay_ms)) {
                    autoexec_ran_ = true;
                    run_autoexec(main);
                }
                if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
            }
            if (!queue_ran_.load()) {
                auto now = std::chrono::steady_clock::now();
                if (now - ready_at_ >= std::chrono::milliseconds(cfg_.autoexec_delay_ms)) {
                    queue_ran_ = true;
                    run_queued(main);
                }
                if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
            }
        }
    }

    if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
    if (game_thread) collect_pending(main);
    drain(main, game_thread);
}

void Executor::submit(std::string source, std::string chunk, std::function<void(Result)> done,
                      bool drop_on_swap) {
    Job job;
    job.source = std::move(source);
    job.chunk = std::move(chunk);
    job.done = std::move(done);
    job.queued = std::chrono::steady_clock::now();
    job.drop_on_swap = drop_on_swap;
    {
        std::lock_guard lk(jobs_mu_);
        jobs_.push_back(std::move(job));
    }
    sched::notify();
}

Result Executor::run_blocking(const std::string& source, const std::string& chunk,
                              int timeout_ms) {
    if (!installed_.load()) {
        Result r;
        r.error = "no lua state captured (inject, then open a place)";
        return r;
    }

    auto promise = std::make_shared<std::promise<Result>>();
    auto future = promise->get_future();
    submit(source, chunk, [promise](Result r) { promise->set_value(std::move(r)); });

    if (future.wait_for(std::chrono::milliseconds(timeout_ms)) != std::future_status::ready) {
        Result r;
        r.timed_out = true;
        r.error = "timed out waiting for game-thread execution";
        return r;
    }
    return future.get();
}

Result Executor::run_file(const std::string& path, int timeout_ms) {
    std::string source;
    std::wstring wide(path.begin(), path.end());
    if (!read_text_file(wide, source)) {
        Result r;
        r.error = "cannot read " + path;
        return r;
    }
    std::string chunk = "@" + std::filesystem::path(path).filename().string();
    return run_blocking(source, chunk, timeout_ms);
}

namespace {

// Client-path call rewrite: the engine's game:HttpGet owns its own HTTP stack
// and does not complete inside the postresume callback, so the client path
// routes the call to the Lua-side __rbxexec_httpget installed by env_prelude,
// which yields to the C++ bridge in start_script. Both call shapes are
// rewritten for any receiver expression, not only the bare global game:
//   <recv>:HttpGet(url) / <recv>:HttpGetAsync(url) -> __rbxexec_httpget(<recv>, url)
//   <recv>.HttpGet      / <recv>.HttpGetAsync      -> __rbxexec_httpget
// The dot form keeps pcall(recv.HttpGet, recv, url) working as written.
// Comments and string literals are copied untouched so text that merely names
// the call is left alone. The public-API path keeps the host's own HttpGet and
// is not rewritten.
std::string rewrite_http_calls(const std::string& src) {
    struct Tok {
        enum Kind { Space, Comment, String, Ident, Number, Punct };
        Kind kind;
        size_t begin;
        size_t end;
    };

    const size_t n = src.size();
    std::vector<Tok> toks;
    toks.reserve(n / 4 + 16);

    auto is_ident_start = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    };
    auto is_ident_char = [&](char c) {
        return is_ident_start(c) || (c >= '0' && c <= '9');
    };
    auto is_digit = [](char c) { return c >= '0' && c <= '9'; };
    auto is_long_open = [&](size_t p) {
        if (p >= n || src[p] != '[') return false;
        size_t j = p + 1;
        while (j < n && src[j] == '=') ++j;
        return j < n && src[j] == '[';
    };
    auto skip_long = [&](size_t p) {
        size_t j = p + 1, eq = 0;
        while (j < n && src[j] == '=') {
            ++eq;
            ++j;
        }
        ++j;  // second '['
        while (j < n) {
            if (src[j] == ']') {
                size_t k = j + 1, m = 0;
                while (k < n && src[k] == '=') {
                    ++m;
                    ++k;
                }
                if (m == eq && k < n && src[k] == ']') return k + 1;
            }
            ++j;
        }
        return n;
    };

    size_t i = 0;
    while (i < n) {
        const char c = src[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            const size_t s = i;
            while (i < n && (src[i] == ' ' || src[i] == '\t' || src[i] == '\r' || src[i] == '\n'))
                ++i;
            toks.push_back({Tok::Space, s, i});
            continue;
        }
        if (c == '-' && i + 1 < n && src[i + 1] == '-') {
            const size_t s = i;
            if (is_long_open(i + 2)) {
                i = skip_long(i + 2);
            } else {
                i += 2;
                while (i < n && src[i] != '\n') ++i;
            }
            toks.push_back({Tok::Comment, s, i});
            continue;
        }
        if (c == '"' || c == '\'' || c == '`') {
            const size_t s = i;
            ++i;
            while (i < n) {
                if (src[i] == '\\' && i + 1 < n) {
                    i += 2;
                    continue;
                }
                if (src[i] == c) {
                    ++i;
                    break;
                }
                ++i;
            }
            toks.push_back({Tok::String, s, i});
            continue;
        }
        if (c == '[' && is_long_open(i)) {
            const size_t s = i;
            i = skip_long(i);
            toks.push_back({Tok::String, s, i});
            continue;
        }
        if (is_ident_start(c)) {
            const size_t s = i;
            ++i;
            while (i < n && is_ident_char(src[i])) ++i;
            toks.push_back({Tok::Ident, s, i});
            continue;
        }
        if (is_digit(c) || (c == '.' && i + 1 < n && is_digit(src[i + 1]))) {
            const size_t s = i;
            if (c == '0' && i + 1 < n && (src[i + 1] == 'x' || src[i + 1] == 'X')) {
                i += 2;
                while (i < n && (is_ident_char(src[i]) || src[i] == '.')) ++i;
            } else {
                while (i < n && (is_digit(src[i]) || src[i] == '_')) ++i;
                if (i < n && src[i] == '.' && !(i + 1 < n && src[i + 1] == '.')) {
                    ++i;
                    while (i < n && (is_digit(src[i]) || src[i] == '_')) ++i;
                }
                if (i < n && (src[i] == 'e' || src[i] == 'E')) {
                    ++i;
                    if (i < n && (src[i] == '+' || src[i] == '-')) ++i;
                    while (i < n && is_digit(src[i])) ++i;
                }
            }
            toks.push_back({Tok::Number, s, i});
            continue;
        }
        static const char* const kOps[] = {"...", "..=", "//=", "..", "==", "~=", "<=", ">=",
                                           "+=",  "-=",  "*=",  "/=", "%=", "^=", "->", "::",
                                           "//"};
        bool matched = false;
        for (const char* op : kOps) {
            const size_t len = std::strlen(op);
            if (i + len <= n && src.compare(i, len, op) == 0) {
                toks.push_back({Tok::Punct, i, i + len});
                i += len;
                matched = true;
                break;
            }
        }
        if (matched) continue;
        toks.push_back({Tok::Punct, i, i + 1});
        ++i;
    }

    const int tn = static_cast<int>(toks.size());
    auto prev_code = [&](int idx) {
        for (int j = idx - 1; j >= 0; --j) {
            if (toks[j].kind != Tok::Space && toks[j].kind != Tok::Comment) return j;
        }
        return -1;
    };
    auto next_code = [&](int idx) {
        for (int j = idx + 1; j < tn; ++j) {
            if (toks[j].kind != Tok::Space && toks[j].kind != Tok::Comment) return j;
        }
        return -1;
    };
    auto is_punct = [&](int idx, char ch) {
        return idx >= 0 && toks[idx].kind == Tok::Punct && toks[idx].end == toks[idx].begin + 1 &&
               src[toks[idx].begin] == ch;
    };
    auto is_control_kw = [&](const std::string& s) {
        static const char* const kKw[] = {"and",    "break", "do",   "else", "elseif", "end",
                                          "for",    "function", "if", "in",   "local",  "not",
                                          "or",     "repeat", "return", "then", "until", "while"};
        for (const char* kw : kKw) {
            if (s == kw) return true;
        }
        return false;
    };
    auto can_end_callee = [&](int idx) {
        const Tok& t = toks[idx];
        if (t.kind == Tok::Ident) {
            const std::string s = src.substr(t.begin, t.end - t.begin);
            return !is_control_kw(s) && s != "true" && s != "false" && s != "nil";
        }
        if (t.kind == Tok::String) return true;
        if (t.kind == Tok::Punct) {
            const char c = src[t.begin];
            return (t.end - t.begin == 1) && (c == ')' || c == ']' || c == '}');
        }
        return false;
    };
    // Method name -> rewritten callee. HttpGet/HttpGetAsync go through the
    // bridge HTTP client; GetObjects is the client DataModel's missing asset
    // loader (the prelude wrapper downloads the model and calls LoadLocalAsset).
    auto method_target = [&](int idx) -> const char* {
        if (idx < 0 || toks[idx].kind != Tok::Ident) return nullptr;
        const size_t len = toks[idx].end - toks[idx].begin;
        if (len == 7 && src.compare(toks[idx].begin, 7, "HttpGet") == 0)
            return "__rbxexec_httpget";
        if (len == 12 && src.compare(toks[idx].begin, 12, "HttpGetAsync") == 0)
            return "__rbxexec_httpget";
        if (len == 10 && src.compare(toks[idx].begin, 10, "GetObjects") == 0)
            return "__rbxexec_getobjects";
        return nullptr;
    };

    // Walk backwards over a suffixed expression to find the first token of the
    // receiver. Handles field/index chains, method calls with arguments, call
    // results and parenthesised primaries.
    auto find_receiver_start = [&](int end_idx) {
        int cur = end_idx;
        int guard = 0;
        while (cur >= 0 && guard++ < 200000) {
            const Tok& t = toks[cur];
            if (t.kind == Tok::Space || t.kind == Tok::Comment) {
                cur = prev_code(cur);
                continue;
            }
            if (t.kind == Tok::Ident) {
                const std::string s = src.substr(t.begin, t.end - t.begin);
                if (is_control_kw(s)) return -1;
                if (s == "true" || s == "false" || s == "nil") return cur;
                const int p = prev_code(cur);
                if (p >= 0 && toks[p].kind == Tok::Punct && toks[p].end == toks[p].begin + 1 &&
                    (src[toks[p].begin] == '.' || src[toks[p].begin] == ':')) {
                    cur = prev_code(p);
                    if (cur < 0) return -1;
                    continue;
                }
                return cur;
            }
            if (t.kind == Tok::String) {
                const int p = prev_code(cur);
                if (p >= 0 && can_end_callee(p)) {
                    cur = p;
                    continue;
                }
                return cur;
            }
            if (t.kind == Tok::Number) return cur;
            if (t.kind == Tok::Punct) {
                const char c = src[t.begin];
                if (t.end - t.begin != 1 || (c != ')' && c != ']' && c != '}')) return -1;
                int open = -1;
                int depth = 0;
                for (int j = cur; j >= 0; --j) {
                    const Tok& u = toks[j];
                    if (u.kind != Tok::Punct || u.end - u.begin != 1) continue;
                    const char d = src[u.begin];
                    if (d == ')' || d == ']' || d == '}') {
                        ++depth;
                    } else if (d == '(' || d == '[' || d == '{') {
                        --depth;
                        if (depth == 0) {
                            open = j;
                            break;
                        }
                    }
                }
                if (open < 0) return -1;
                if (c == ']') {
                    cur = prev_code(open);
                    if (cur < 0) return -1;
                    continue;
                }
                const int p = prev_code(open);
                if (p >= 0 && can_end_callee(p)) {
                    cur = p;
                    continue;
                }
                return open;
            }
            return -1;
        }
        return -1;
    };

    struct Repl {
        size_t begin;
        size_t end;
        std::string text;
    };
    std::vector<Repl> repls;

    for (int idx = 0; idx < tn; ++idx) {
        const Tok& t = toks[idx];
        if (t.kind != Tok::Punct || t.end != t.begin + 1) continue;
        const char c = src[t.begin];
        if (c == ':') {
            const int name = next_code(idx);
            const char* target = method_target(name);
            if (target == nullptr) continue;
            const int open = next_code(name);
            if (!is_punct(open, '(')) continue;
            const int recv_end = prev_code(idx);
            if (recv_end < 0) continue;
            const int start = find_receiver_start(recv_end);
            if (start < 0) continue;
            const int pre = prev_code(start);
            if (pre >= 0 && toks[pre].kind == Tok::Ident &&
                src.compare(toks[pre].begin, toks[pre].end - toks[pre].begin, "function") == 0)
                continue;  // method declaration, not a call
            const size_t rb = toks[start].begin;
            const size_t re = toks[recv_end].end;
            const int after = next_code(open);
            const bool empty_args = is_punct(after, ')');
            std::string nt = target;
            nt += "(";
            nt.append(src, rb, re - rb);
            if (!empty_args) nt += ", ";
            repls.push_back({rb, toks[open].end, std::move(nt)});
            idx = open;
        } else if (c == '.') {
            const int name = next_code(idx);
            const char* target = method_target(name);
            if (target == nullptr) continue;
            const int recv_end = prev_code(idx);
            if (recv_end < 0) continue;
            const int start = find_receiver_start(recv_end);
            if (start < 0) continue;
            const int pre = prev_code(start);
            if (pre >= 0 && toks[pre].kind == Tok::Ident &&
                src.compare(toks[pre].begin, toks[pre].end - toks[pre].begin, "function") == 0)
                continue;
            const int after = next_code(name);
            if (is_punct(after, '=')) continue;  // assignment target, not a lookup
            repls.push_back({toks[start].begin, toks[name].end, target});
            idx = name;
        }
    }

    std::sort(repls.begin(), repls.end(), [](const Repl& a, const Repl& b) {
        if (a.begin != b.begin) return a.begin < b.begin;
        return a.end > b.end;
    });
    std::string out;
    out.reserve(n + repls.size() * 16);
    size_t pos = 0;
    for (const Repl& r : repls) {
        if (r.begin < pos || r.end > n || r.begin > r.end) continue;
        out.append(src, pos, r.begin - pos);
        out += r.text;
        pos = r.end;
    }
    out.append(src, pos, n - pos);
    return out;
}

// Wraps user source so that print/warn land in a buffer that comes back as the
// chunk's single return value, and a runtime error becomes text instead of a
// resume status. The body is a function, so top-level `return` and `...` stay legal.
//
// A top-level failure cannot be plain text: `.exec` has to answer [status] error
// with an [error] section, otherwise a broken script looks like a success. So the
// failure form is  '\\1' <message> '\\0' <output-so-far>  - a marker no normal
// log can start with, and a split that keeps the pre-error output intact.
std::string wrap_source(const std::string& source) {
    const std::string body = luau::public_api() ? source : rewrite_http_calls(source);
    std::string out;
    out.reserve(body.size() + 900);
    out +=
        // Records the wrapped chunk's source so closures defined in it answer
        // true to isexecutorclosure(). No-op until the client prelude installs
        // __RBXEXEC_SOURCES (harness/public-API paths skip it).
        "if type(__RBXEXEC_SOURCES) == 'table' and debug and debug.info then\n"
        "  local __RX_S = debug.info(1, 's')\n"
        "  if __RX_S then __RBXEXEC_SOURCES[__RX_S] = true end\n"
        "end\n"
        "local __RX_LOG, __RX_TS, __RX_CAT, __RX_SEL = {}, tostring, table.concat, select\n"
        // Registers this job thread as executor-owned for checkcaller(). The
        // table only exists when the Lua surface was installed (client path), so
        // this is a no-op on the native surface and on the public API path.
        "if type(__RBXEXEC_THREADS) == 'table' and coroutine and coroutine.running then\n"
        "  __RBXEXEC_THREADS[coroutine.running()] = true\n"
        "end\n"
        "local function __RX_FMT(...)\n"
        "  local n = __RX_SEL('#', ...)\n"
        "  local p = {}\n"
        "  for i = 1, n do p[i] = __RX_TS((__RX_SEL(i, ...))) end\n"
        "  return __RX_CAT(p, '\\t')\n"
        "end\n"
        "local print = function(...) __RX_LOG[#__RX_LOG + 1] = __RX_FMT(...) end\n"
        "local warn = function(...) __RX_LOG[#__RX_LOG + 1] = '[warn] ' .. __RX_FMT(...) end\n"
        "local function __RX_BODY(...)\n";
    out += body;
    out +=
        "\nend\n"
        "local function __RX_TRACE(__RX_E)\n"
        "  local __RX_M = __RX_TS(__RX_E)\n"
        "  if debug and debug.traceback then\n"
        "    local __RX_T = debug.traceback('', 2)\n"
        "    if __RX_T and #__RX_T > 0 then __RX_M = __RX_M .. '\\n' .. __RX_T end\n"
        "  end\n"
        "  return __RX_M\n"
        "end\n"
        "local __RX_OK, __RX_ERR = xpcall(__RX_BODY, __RX_TRACE)\n"
        "if __RX_OK then return __RX_CAT(__RX_LOG, '\\n') end\n"
        "return '\\1' .. 'error: ' .. __RX_ERR .. '\\0' .. __RX_CAT(__RX_LOG, '\\n')\n";
    return out;
}

// Decode the failure form emitted above. Called on every completed run, on both
// execution paths, right after the return string is read.
void unwrap_status(Result& r) {
    if (r.returns.empty() || r.returns.front() != '\x01') return;
    r.returns.erase(0, 1);
    size_t sep = r.returns.find('\0');
    r.error = r.returns.substr(0, sep);
    r.output = sep == std::string::npos ? std::string() : r.returns.substr(sep + 1);
    r.returns.clear();
    r.ok = false;
}

// The two VM calls that can raise are driven through the client's own protected
// call, so a bad chunk returns a status instead of unwinding into a frame this
// process never set up.
struct LoadCall {
    const char* chunkname;
    const char* data;
    size_t size;
    int env;
    int status;
};

int load_entry(lua_State* L, void* ud) {
    auto* c = static_cast<LoadCall*>(ud);
    log::write("exec: luau_load enter chunk=%s L=%p size=%zu tid=%lu", c->chunkname, (void*)L,
               c->size, GetCurrentThreadId());
    c->status = luau::luau_load_core(L, c->chunkname, c->data, c->size, c->env);
    log::write("exec: luau_load exit status=%d", c->status);
    return 0;
}

struct CoCall {
    bool created;
};

int co_entry(lua_State* L, void* ud) {
    auto* c = static_cast<CoCall*>(ud);
    c->created = luau::cocreate(L) == 1;
    return 0;
}

// Reading a tag off a TValue the VM just pushed. The page map answers first
// because __except cannot run inside a manually mapped image.
int32_t tag_at(uintptr_t tv) {
    int32_t tag = -1;
    if (!mem::read(tv + 0xC, tag)) return -1;
    return tag;
}

// 0.751 capability model, derived from the live image:
//   caps(L) = [[L+0x10]+0x80] & [mask_ptr]
// mask_ptr comes from the topmost Lua closure frame's proto:
//   mask_ptr = (proto+0x70) - [proto+0x70]
// A proto holding the self-sentinel resolves to the static sentinel, which is
// 0 in the shipping client (capability getter 0x2009670). Proto::setCapabilities
// (0x20095C0) encodes the mask pointer across the proto tree; the thread-level
// default mask lives at [[L+0x10]+0x80].
alignas(16) uint64_t g_full_caps_mask = ~0ull;

void grant_proto_caps(uint64_t closure_slot, int32_t tag, const char* chunk) {
    uint64_t closure = 0, proto = 0;
    uint8_t is_lua = 1;
    if (!mem::read(closure_slot, closure) || !closure) {
        log::write("caps: %s no closure at slot", chunk);
        return;
    }
    mem::read(closure + 5, is_lua);
    mem::read(closure + 0x18, proto);
    if (tag == 7 && is_lua == 0 && proto && luau::proto_set_caps) {
        luau::proto_set_caps(reinterpret_cast<void*>(proto), &g_full_caps_mask);
        uint64_t stored = 0;
        mem::read(proto + 0x70, stored);
        uint64_t calc = proto + 0x70 - stored;
        log::write("caps: %s proto=%llx maskptr=%llx calc=%llx", chunk,
                   (unsigned long long)proto, (unsigned long long)&g_full_caps_mask,
                   (unsigned long long)calc);
    } else {
        log::write("caps: %s proto patch skipped tag=%d closure=%llx b5=%u proto=%llx fn=%d",
                   chunk, (int)tag, (unsigned long long)closure, (unsigned)is_lua,
                   (unsigned long long)proto, luau::proto_set_caps ? 1 : 0);
    }
}

void grant_thread_caps(lua_State* T, const char* chunk) {
    uint64_t p10 = 0;
    if (!mem::read(reinterpret_cast<uintptr_t>(T) + 0x10, p10) || !p10) {
        log::write("caps: %s no +0x10 context", chunk);
        return;
    }
    uint64_t before = 0;
    mem::read(static_cast<uintptr_t>(p10) + 0x80, before);
    bool ok = mem::write(static_cast<uintptr_t>(p10) + 0x80, ~0ull);
    uint64_t after = 0;
    mem::read(static_cast<uintptr_t>(p10) + 0x80, after);
    log::write("caps: %s default p10=%llx before=%llx ok=%d after=%llx", chunk,
               (unsigned long long)p10, (unsigned long long)before, (int)ok,
               (unsigned long long)after);
}

// Diagnostic dump of a job thread's lua_State + the 0.751 identity pool record.
// Off by default; set RBXEXEC_PROBE=1 to log it on every start_script.
bool probe_wanted() {
    wchar_t v[8]{};
    return GetEnvironmentVariableW(L"RBXEXEC_PROBE", v, 8) > 0;
}

void probe_state(const char* tag, lua_State* L) {
    if (!L) {
        log::write("probe %s: L=null", tag);
        return;
    }
    uintptr_t b = reinterpret_cast<uintptr_t>(L);
    uint64_t f10 = 0, f18 = 0, f20 = 0, f30 = 0, f40 = 0, f70 = 0, f80 = 0;
    mem::read(b + 0x10, f10);
    mem::read(b + 0x18, f18);
    mem::read(b + 0x20, f20);
    mem::read(b + 0x30, f30);
    mem::read(b + 0x40, f40);
    mem::read(b + 0x70, f70);
    mem::read(b + 0x80, f80);
    uint64_t caps_def = 0, p10_80 = 0, p10_00 = 0;
    if (f10) {
        mem::read(static_cast<uintptr_t>(f10) + 0x80, caps_def);
        mem::read(static_cast<uintptr_t>(f10) + 0x00, p10_00);
    }
    log::write("probe %s: L=%p +10=%llx +18=%llx +20=%llx +30=%llx +40=%llx +70=%llx +80=%llx p10[0]=%llx p10[80]=%llx",
               tag, (void*)L, (unsigned long long)f10, (unsigned long long)f18,
               (unsigned long long)f20, (unsigned long long)f30, (unsigned long long)f40,
               (unsigned long long)f70, (unsigned long long)f80,
               (unsigned long long)p10_00, (unsigned long long)caps_def);
    // identity pool probe: 0x8840 is the per-thread singleton accessor that
    // printidentity calls; read the {identity, assetId} it hands back.
    {
        uintptr_t base = 0;
        if (luau::lua_resume) base = reinterpret_cast<uintptr_t>(luau::lua_resume) - luau::kRvaResume;
        uint64_t desc = 0;
        if (base && base > 0x10000 && mem::read(base + luau::kRvaPoolDescSlot, &desc, sizeof(desc)) && desc) {
            using PoolFn = void* (*)(void*, uint32_t);
            auto fn = reinterpret_cast<PoolFn>(base + luau::kRvaPoolAccessor);
            void* obj = fn(reinterpret_cast<void*>(static_cast<uintptr_t>(desc)), 1);
            uint64_t q0 = 0, q1 = 0;
            if (obj) {
                mem::read(reinterpret_cast<uintptr_t>(obj), &q0, 8);
                mem::read(reinterpret_cast<uintptr_t>(obj) + 8, &q1, 8);
            }
            log::write("probe %s: pool base=%llx desc=%llx obj=%p q0=%llx q1=%llx",
                       tag, (unsigned long long)base, (unsigned long long)desc, obj,
                       (unsigned long long)q0, (unsigned long long)q1);
        }
    }
    if (f10) {
        uint64_t q[20]{};
        if (mem::read(static_cast<uintptr_t>(f10), q, sizeof(q))) {
            char hex[400]{};
            size_t pos = 0;
            for (size_t k = 0; k < 20 && pos + 20 < sizeof(hex); ++k)
                pos += (size_t)std::snprintf(hex + pos, sizeof(hex) - pos, "%016llx ",
                                             (unsigned long long)q[k]);
            log::write("probe %s: p10obj %s", tag, hex);
        }
    }
    if (f40 && f80) {
        uint64_t ci = f40;
        for (int depth = 0; depth < 4 && ci > f80; ++depth, ci -= 0x30) {
            uint64_t func = 0, gc = 0;
            mem::read(static_cast<uintptr_t>(ci) + 8, func);
            if (!func) break;
            int32_t tt = -1;
            mem::read(static_cast<uintptr_t>(func) + 0xC, tt);
            mem::read(static_cast<uintptr_t>(func), gc);
            uint64_t hdr = 0, c18 = 0;
            if (gc) {
                mem::read(static_cast<uintptr_t>(gc), hdr);
                mem::read(static_cast<uintptr_t>(gc) + 0x18, c18);
            }
            log::write("probe %s: ci[%d]=%llx func=%llx tt=%d gc=%llx hdr=%llx c18=%llx",
                       tag, depth, (unsigned long long)ci, (unsigned long long)func,
                       (int)tt, (unsigned long long)gc, (unsigned long long)hdr,
                       (unsigned long long)c18);
        }
    }
}

// ---- HTTP for the client-side bridge --------------------------------------
//
// game:HttpGet on the engine side does not return inside the postresume
// callback, so the bridge fetches through WinINet directly. WinINet is loaded
// dynamically: rbxexec.dll's import table must stay kernel32/kernelbase only
// (the injector resolves nothing else), and the live client already has
// WININET.dll mapped. Every call is bounded: 2 s connect, 5 s send, 6 s
// receive, and a 4.5 s wall clock across the whole request, because this runs
// inline on the game thread. A response over 8 MB is rejected. Binary bodies
// are allowed: lua_pushlstring is bound on the harness path, and on the
// shipping client (where it is not) the bridge delivers base64 slices that the
// Lua wrapper decodes before returning the string.

constexpr size_t kHttpMaxBody = 8u << 20;
// One wall-clock deadline for the whole call, shared by every attempt below.
// The normal path (jsDelivr mirror, direct) is ~1 s; the budget only covers a
// proxy/mirror fallback. This runs inline on the game thread, so it stays tight.
constexpr unsigned long long kHttpBudgetMs = 9000;

struct WinInetApi {
    void* (WINAPI* open)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) = nullptr;
    void* (WINAPI* open_url)(void*, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR) = nullptr;
    void* (WINAPI* connect)(void*, LPCWSTR, unsigned short, LPCWSTR, LPCWSTR, DWORD, DWORD,
                            DWORD_PTR) = nullptr;
    void* (WINAPI* open_request)(void*, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR*, DWORD,
                                 DWORD_PTR) = nullptr;
    BOOL (WINAPI* send_request)(void*, LPCWSTR, DWORD, LPVOID, DWORD) = nullptr;
    BOOL (WINAPI* read_file)(void*, LPVOID, DWORD, LPDWORD) = nullptr;
    BOOL (WINAPI* close_handle)(void*) = nullptr;
    BOOL (WINAPI* set_option)(void*, DWORD, LPVOID, DWORD) = nullptr;
    BOOL (WINAPI* query_info)(void*, DWORD, LPVOID, LPDWORD, LPDWORD) = nullptr;
    BOOL (WINAPI* set_cookie)(LPCWSTR, LPCWSTR, LPCWSTR) = nullptr;
    bool ok = false;
};

WinInetApi g_wininet;
std::atomic<int> g_wininet_state{0};

const WinInetApi* wininet_api() {
    if (g_wininet_state.load(std::memory_order_acquire) == 2)
        return g_wininet.ok ? &g_wininet : nullptr;
    int expected = 0;
    if (g_wininet_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        HMODULE mod = GetModuleHandleW(L"wininet.dll");
        if (!mod) mod = LoadLibraryW(L"wininet.dll");
        if (mod) {
            g_wininet.open = reinterpret_cast<decltype(g_wininet.open)>(
                GetProcAddress(mod, "InternetOpenW"));
            g_wininet.open_url = reinterpret_cast<decltype(g_wininet.open_url)>(
                GetProcAddress(mod, "InternetOpenUrlW"));
            g_wininet.connect = reinterpret_cast<decltype(g_wininet.connect)>(
                GetProcAddress(mod, "InternetConnectW"));
            g_wininet.open_request = reinterpret_cast<decltype(g_wininet.open_request)>(
                GetProcAddress(mod, "HttpOpenRequestW"));
            g_wininet.send_request = reinterpret_cast<decltype(g_wininet.send_request)>(
                GetProcAddress(mod, "HttpSendRequestW"));
            g_wininet.read_file = reinterpret_cast<decltype(g_wininet.read_file)>(
                GetProcAddress(mod, "InternetReadFile"));
            g_wininet.close_handle = reinterpret_cast<decltype(g_wininet.close_handle)>(
                GetProcAddress(mod, "InternetCloseHandle"));
            g_wininet.set_option = reinterpret_cast<decltype(g_wininet.set_option)>(
                GetProcAddress(mod, "InternetSetOptionW"));
            g_wininet.query_info = reinterpret_cast<decltype(g_wininet.query_info)>(
                GetProcAddress(mod, "HttpQueryInfoW"));
            // Cookie jar setter: HttpSendRequest's caller-supplied Cookie header
            // is dropped by WinINet (live-tested: 401), only the per-URL jar works.
            g_wininet.set_cookie = reinterpret_cast<decltype(g_wininet.set_cookie)>(
                GetProcAddress(mod, "InternetSetCookieW"));
            g_wininet.ok = g_wininet.open && g_wininet.open_url && g_wininet.connect &&
                           g_wininet.open_request && g_wininet.send_request &&
                           g_wininet.read_file && g_wininet.close_handle && g_wininet.set_option;
        }
        g_wininet_state.store(2, std::memory_order_release);
    } else {
        while (g_wininet_state.load(std::memory_order_acquire) != 2) YieldProcessor();
    }
    return g_wininet.ok ? &g_wininet : nullptr;
}

// GitHub's raw CDN is unreachable or extremely slow on some networks (measured
// 10-12 s to first byte here; with the machine's dead proxy it fails at the 2 s
// connect timeout). jsDelivr mirrors the same blob and answers in ~1 s. Rewrite
// both GitHub file URL shapes to
// https://cdn.jsdelivr.net/gh/<owner>/<repo>@<ref>/<path>:
//   https://raw.githubusercontent.com/<owner>/<repo>/<ref>/<path>
//   https://github.com/<owner>/<repo>/raw/<ref>/<path>
// including the /refs/heads|tags/<ref>/ form. Empty on no match.
bool jsdelivr_gh_url(const std::string& url, std::string& out) {
    // A query or fragment (signed URLs, ?raw=1, ?token=...) does not belong in
    // the mirror path; leave those to the original URL.
    if (url.find('?') != std::string::npos || url.find('#') != std::string::npos) return false;
    auto prefix_ci = [&](size_t at, const char* lit, size_t n) {
        if (at > url.size() || url.size() - at < n) return false;
        for (size_t i = 0; i < n; ++i) {
            char a = url[at + i];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (a != lit[i]) return false;
        }
        return true;
    };
    std::string rest;
    constexpr char kRaw[] = "https://raw.githubusercontent.com/";
    constexpr char kGh[] = "https://github.com/";
    if (prefix_ci(0, kRaw, sizeof(kRaw) - 1)) {
        rest = url.substr(sizeof(kRaw) - 1);
    } else if (prefix_ci(0, kGh, sizeof(kGh) - 1)) {
        const size_t base = sizeof(kGh) - 1;
        const size_t s1 = url.find('/', base);
        if (s1 == std::string::npos) return false;
        const size_t s2 = url.find('/', s1 + 1);
        if (s2 == std::string::npos) return false;
        if (!prefix_ci(s2 + 1, "raw/", 4)) return false;
        rest = url.substr(base, s1 - base) + "/" + url.substr(s1 + 1, s2 - s1 - 1) + "/" +
               url.substr(s2 + 5);
    } else {
        return false;
    }
    const size_t s1 = rest.find('/');
    if (s1 == std::string::npos) return false;
    const size_t s2 = rest.find('/', s1 + 1);
    if (s2 == std::string::npos) return false;
    const std::string owner = rest.substr(0, s1);
    const std::string repo = rest.substr(s1 + 1, s2 - s1 - 1);
    std::string tail = rest.substr(s2 + 1);
    if (tail.compare(0, 11, "refs/heads/") == 0) {
        tail = tail.substr(11);
    } else if (tail.compare(0, 10, "refs/tags/") == 0) {
        tail = tail.substr(10);
    }
    const size_t s3 = tail.find('/');
    if (s3 == std::string::npos) return false;
    const std::string ref = tail.substr(0, s3);
    const std::string path = tail.substr(s3 + 1);
    if (owner.empty() || repo.empty() || ref.empty() || path.empty()) return false;
    out = "https://cdn.jsdelivr.net/gh/" + owner + "/" + repo + "@" + ref + "/" + path;
    return true;
}

// True while the injector has flipped the dance mailbox parked flag (box+0x00).
// Only dance mode has a mailbox, so outside it this is always false and the
// client path behaves exactly as before.
bool park_requested() {
    volatile LONG* p = rbx::core::cave::dance_parked();
    return p && *p != 0;
}

enum class HttpStatus { Ok, Fail, Parked };

// One bounded attempt. `direct` selects INTERNET_OPEN_TYPE_DIRECT (ignore the
// machine's proxy configuration) over PRECONFIG. Every attempt shares the
// caller's wall-clock deadline and clamps its own connect/send/receive timeouts
// to the time left, so a dead proxy costs one connect timeout, not the budget.
// In dance mode each blocking WinINet call is capped at 2 s: a park flag can
// flip mid-request and the injector restores host pages 6.8 s later, so the
// call has to return in time for the bridge to unwind and inflight to hit 0.
HttpStatus http_try_once(const WinInetApi* w, const std::string& url, bool direct,
                         unsigned long long deadline, std::string& body, std::string& err) {
    body.clear();
    err.clear();
    if (park_requested()) return HttpStatus::Parked;
    const unsigned long long now = GetTickCount64();
    if (now >= deadline) {
        err = "HttpGet: timed out";
        return HttpStatus::Fail;
    }
    const unsigned long long left = deadline - now;

    const int ulen = static_cast<int>(url.size());
    int wlen = MultiByteToWideChar(CP_UTF8, 0, url.data(), ulen, nullptr, 0);
    UINT cp = CP_UTF8;
    if (wlen <= 0) {
        cp = CP_ACP;
        wlen = MultiByteToWideChar(CP_ACP, 0, url.data(), ulen, nullptr, 0);
        if (wlen <= 0) {
            err = "HttpGet: cannot decode url";
            return HttpStatus::Fail;
        }
    }
    std::wstring wurl;
    wurl.resize(static_cast<size_t>(wlen));
    MultiByteToWideChar(cp, 0, url.data(), ulen, wurl.data(), wlen);

    // Browser-shaped agent: some CDNs/hosts reject or throttle unknown clients,
    // and this path fetches from whatever URL a script names.
    void* session = w->open(
        L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        L"Chrome/131.0.0.0 Safari/537.36",
        direct ? 1 : 0, nullptr, nullptr, 0);
    if (!session) {
        err = "HttpGet: InternetOpen failed (" + std::to_string(GetLastError()) + ")";
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        w->close_handle(session);
        return HttpStatus::Parked;
    }
    const bool dance = rbx::core::cave::dance_mode();
    const unsigned long long cap_connect = dance ? 2000ull : 3000ull;
    const unsigned long long cap_send = dance ? 2000ull : 5000ull;
    const unsigned long long cap_recv = dance ? 2000ull : 6000ull;
    DWORD ms = static_cast<DWORD>(left < cap_connect ? left : cap_connect);  // CONNECT_TIMEOUT
    w->set_option(session, 2, &ms, sizeof(ms));
    ms = static_cast<DWORD>(left < cap_send ? left : cap_send);  // SEND_TIMEOUT
    w->set_option(session, 5, &ms, sizeof(ms));
    ms = static_cast<DWORD>(left < cap_recv ? left : cap_recv);  // RECEIVE_TIMEOUT
    w->set_option(session, 6, &ms, sizeof(ms));

    // INTERNET_FLAG_RELOAD | NO_CACHE_WRITE | PRAGMA_NOCACHE | NO_UI
    const DWORD flags = 0x80000000ul | 0x04000000ul | 0x00000100ul | 0x00000200ul;
    void* req = w->open_url(session, wurl.c_str(), nullptr, 0, flags, 0);
    if (!req) {
        err = "HttpGet: request failed (" + std::to_string(GetLastError()) + ")";
        w->close_handle(session);
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        w->close_handle(req);
        w->close_handle(session);
        return HttpStatus::Parked;
    }
    if (w->query_info) {
        DWORD status = 0, slen = sizeof(status);
        // HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER
        if (w->query_info(req, 19 | 0x20000000ul, &status, &slen, nullptr)) {
            if (status < 200 || status >= 300) {
                err = "HttpGet: HTTP " + std::to_string(status);
                w->close_handle(req);
                w->close_handle(session);
                return HttpStatus::Fail;
            }
        }
    }

    bool ok = false;
    std::string out;
    char buf[16384];
    for (;;) {
        if (park_requested()) {
            w->close_handle(req);
            w->close_handle(session);
            return HttpStatus::Parked;
        }
        if (GetTickCount64() > deadline) {
            err = "HttpGet: timed out";
            break;
        }
        DWORD got = 0;
        if (!w->read_file(req, buf, sizeof(buf), &got)) {
            err = "HttpGet: read failed (" + std::to_string(GetLastError()) + ")";
            break;
        }
        if (park_requested()) {
            w->close_handle(req);
            w->close_handle(session);
            return HttpStatus::Parked;
        }
        if (got == 0) {
            ok = true;
            break;
        }
        if (out.size() + got > kHttpMaxBody) {
            err = "HttpGet: response exceeds 8 MB";
            break;
        }
        out.append(buf, got);
    }
    w->close_handle(req);
    w->close_handle(session);
    if (!ok) return HttpStatus::Fail;
    body = std::move(out);
    return HttpStatus::Ok;
}

HttpStatus http_get(const std::string& url, std::string& body, std::string& err) {
    body.clear();
    err.clear();
    if (url.empty()) {
        err = "HttpGet: empty url";
        return HttpStatus::Fail;
    }
    auto scheme_is = [&](const char* scheme, size_t len) {
        if (url.size() < len) return false;
        for (size_t k = 0; k < len; ++k) {
            char a = url[k];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a - 'A' + 'a');
            if (a != scheme[k]) return false;
        }
        return true;
    };
    if (!scheme_is("http://", 7) && !scheme_is("https://", 8)) {
        err = "HttpGet: unsupported url (http/https only)";
        return HttpStatus::Fail;
    }
    if (park_requested()) return HttpStatus::Parked;
    const WinInetApi* w = wininet_api();
    if (!w) {
        err = "HttpGet: wininet unavailable";
        return HttpStatus::Fail;
    }

    const unsigned long long deadline = GetTickCount64() + kHttpBudgetMs;
    std::string mirror;
    const bool has_mirror = jsdelivr_gh_url(url, mirror);
    std::string e1, e2, e3;
    if (has_mirror) {
        // Mirror first: same bytes, a second instead of ten. The original URL
        // through the configured proxy is the fallback when the proxy is alive,
        // and a direct fetch of the original is the last resort.
        HttpStatus s = http_try_once(w, mirror, true, deadline, body, e1);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_try_once(w, url, false, deadline, body, e2);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_try_once(w, url, true, deadline, body, e3);
        if (s != HttpStatus::Fail) return s;
    } else {
        // Direct first: a dead system proxy is the common failure on this
        // machine, and PRECONFIG would only pay its connect timeout.
        HttpStatus s = http_try_once(w, url, true, deadline, body, e1);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_try_once(w, url, false, deadline, body, e2);
        if (s != HttpStatus::Fail) return s;
    }
    err = !e3.empty() ? e3 : (!e2.empty() ? e2 : e1);
    return HttpStatus::Fail;
}

// ---- request() --------------------------------------------------------------
//
// Generic HTTP client behind the Lua `request` surface. Unlike http_get this
// carries method, request headers and a body, and returns status/status
// text/response headers with the body for ANY HTTP status: a 404 is a
// successful transport exchange (Success=false in the returned table), not a
// bridge error. Same WinINet budget and dance-park rules as http_get; WinINet
// handles TLS, redirects and Content-Length.

struct HttpResult {
    int status = 0;
    std::string status_text;
    std::string headers;  // raw CRLF response header block
    std::string body;
};

bool wide_to_utf8_str(const std::wstring& in, std::string& out) {
    out.clear();
    if (in.empty()) return true;
    const int n = WideCharToMultiByte(CP_UTF8, 0, in.data(), static_cast<int>(in.size()), nullptr,
                                      0, nullptr, nullptr);
    if (n <= 0) return false;
    out.resize(static_cast<size_t>(n));
    WideCharToMultiByte(CP_UTF8, 0, in.data(), static_cast<int>(in.size()), out.data(), n, nullptr,
                        nullptr);
    return true;
}

bool utf8_to_wide_str(const std::string& in, std::wstring& out) {
    out.clear();
    if (in.empty()) return true;
    int n = MultiByteToWideChar(CP_UTF8, 0, in.data(), static_cast<int>(in.size()), nullptr, 0);
    UINT cp = CP_UTF8;
    if (n <= 0) {
        cp = CP_ACP;
        n = MultiByteToWideChar(CP_ACP, 0, in.data(), static_cast<int>(in.size()), nullptr, 0);
    }
    if (n <= 0) return false;
    out.resize(static_cast<size_t>(n));
    MultiByteToWideChar(cp, 0, in.data(), static_cast<int>(in.size()), out.data(), n);
    return true;
}

// SHA-256 digest as lowercase hex (CryptoAPI, advapi32). Empty string on any
// provider failure.
std::string sha256_hex(const std::string& data) {
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    std::string out;
    if (!CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT)) {
        return out;
    }
    bool okh = CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash) != 0;
    if (okh) {
        okh = CryptHashData(hash, reinterpret_cast<const BYTE*>(data.data()),
                            static_cast<DWORD>(data.size()), 0) != 0;
    }
    BYTE digest[32];
    DWORD len = sizeof(digest);
    if (okh) okh = CryptGetHashParam(hash, HP_HASHVAL, digest, &len, 0) != 0;
    if (hash) CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    if (!okh || len == 0) return out;
    static const char hexd[] = "0123456789abcdef";
    out.resize(len * 2);
    for (DWORD i = 0; i < len; ++i) {
        out[i * 2] = hexd[digest[i] >> 4];
        out[i * 2 + 1] = hexd[digest[i] & 15];
    }
    return out;
}

// scheme://host[:port][/path][?query] -> pieces; IPv6 literals in brackets.
bool parse_http_url(const std::string& url, bool& https, std::string& host, unsigned short& port,
                    std::string& path, std::string& err) {
    auto prefix = [&](const char* lit, size_t n) {
        if (url.size() < n) return false;
        for (size_t i = 0; i < n; ++i) {
            char c = url[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            if (c != lit[i]) return false;
        }
        return true;
    };
    size_t cut = 0;
    if (prefix("https://", 8)) {
        https = true;
        cut = 8;
    } else if (prefix("http://", 7)) {
        https = false;
        cut = 7;
    } else {
        err = "request: unsupported url (http/https only)";
        return false;
    }
    const size_t end = url.find_first_of("/?#", cut);
    std::string hostport = url.substr(cut, end == std::string::npos ? std::string::npos : end - cut);
    const size_t at = hostport.rfind('@');
    if (at != std::string::npos) hostport = hostport.substr(at + 1);
    if (hostport.empty()) {
        err = "request: missing host";
        return false;
    }
    port = https ? 443 : 80;
    auto set_port = [&](const std::string& digits) {
        if (digits.empty()) return false;
        unsigned long v = 0;
        for (char c : digits) {
            if (c < '0' || c > '9') return false;
            v = v * 10 + static_cast<unsigned long>(c - '0');
            if (v > 65535) return false;
        }
        if (v == 0) return false;
        port = static_cast<unsigned short>(v);
        return true;
    };
    if (hostport[0] == '[') {
        const size_t close = hostport.find(']');
        if (close == std::string::npos) {
            err = "request: bad IPv6 host";
            return false;
        }
        host = hostport.substr(1, close - 1);
        if (close + 1 < hostport.size()) {
            if (hostport[close + 1] != ':' || !set_port(hostport.substr(close + 2))) {
                err = "request: bad port";
                return false;
            }
        }
    } else {
        const size_t colon = hostport.rfind(':');
        if (colon != std::string::npos) {
            host = hostport.substr(0, colon);
            if (!set_port(hostport.substr(colon + 1))) {
                err = "request: bad port";
                return false;
            }
        } else {
            host = hostport;
        }
    }
    if (host.empty()) {
        err = "request: missing host";
        return false;
    }
    if (end == std::string::npos) {
        path = "/";
    } else {
        path = url.substr(end);
        if (path[0] == '?' || path[0] == '#') path.insert(path.begin(), '/');
        const size_t hash = path.find('#');
        if (hash != std::string::npos) path.resize(hash);
    }
    return true;
}

HttpStatus http_request_try_once(const WinInetApi* w, const std::string& url,
                                 const std::string& method, const std::string& headers,
                                 const std::string& body, bool direct,
                                 unsigned long long deadline, HttpResult& out,
                                 std::string& err) {
    out = HttpResult{};
    err.clear();
    if (park_requested()) return HttpStatus::Parked;
    const unsigned long long now = GetTickCount64();
    if (now >= deadline) {
        err = "request: timed out";
        return HttpStatus::Fail;
    }
    const unsigned long long left = deadline - now;

    bool https = false;
    std::string host, path;
    unsigned short port = 0;
    if (!parse_http_url(url, https, host, port, path, err)) return HttpStatus::Fail;

    std::wstring whost, wpath, wmethod, wheaders;
    if (!utf8_to_wide_str(host, whost) || !utf8_to_wide_str(path, wpath) ||
        !utf8_to_wide_str(method, wmethod) || !utf8_to_wide_str(headers, wheaders)) {
        err = "request: cannot encode url/headers";
        return HttpStatus::Fail;
    }

    void* session = w->open(
        L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        L"Chrome/131.0.0.0 Safari/537.36",
        direct ? 1 : 0, nullptr, nullptr, 0);
    if (!session) {
        err = "request: InternetOpen failed (" + std::to_string(GetLastError()) + ")";
        return HttpStatus::Fail;
    }
    auto close_session = [&]() {
        if (session) {
            w->close_handle(session);
            session = nullptr;
        }
    };
    if (park_requested()) {
        close_session();
        return HttpStatus::Parked;
    }
    const bool dance = rbx::core::cave::dance_mode();
    const unsigned long long cap_connect = dance ? 2000ull : 3000ull;
    const unsigned long long cap_send = dance ? 2000ull : 5000ull;
    const unsigned long long cap_recv = dance ? 2000ull : 6000ull;
    DWORD ms = static_cast<DWORD>(left < cap_connect ? left : cap_connect);
    w->set_option(session, 2, &ms, sizeof(ms));  // CONNECT_TIMEOUT
    ms = static_cast<DWORD>(left < cap_send ? left : cap_send);
    w->set_option(session, 5, &ms, sizeof(ms));  // SEND_TIMEOUT
    ms = static_cast<DWORD>(left < cap_recv ? left : cap_recv);
    w->set_option(session, 6, &ms, sizeof(ms));  // RECEIVE_TIMEOUT

    void* connect = w->connect(session, whost.c_str(), port, nullptr, nullptr, 3 /*HTTP*/, 0, 0);
    if (!connect) {
        err = "request: connect failed (" + std::to_string(GetLastError()) + ")";
        close_session();
        return HttpStatus::Fail;
    }
    auto close_connect = [&]() {
        if (connect) {
            w->close_handle(connect);
            connect = nullptr;
        }
        close_session();
    };
    if (park_requested()) {
        close_connect();
        return HttpStatus::Parked;
    }

    DWORD flags = 0x80000000ul | 0x04000000ul | 0x00000100ul | 0x00000200ul | 0x00400000ul;
    if (https) flags |= 0x00800000ul;  // INTERNET_FLAG_SECURE
    const wchar_t* accept[] = {L"*/*", nullptr};
    void* req = w->open_request(connect, wmethod.c_str(), wpath.c_str(), L"HTTP/1.1", nullptr,
                                accept, flags, 0);
    if (!req) {
        err = "request: HttpOpenRequest failed (" + std::to_string(GetLastError()) + ")";
        close_connect();
        return HttpStatus::Fail;
    }
    auto close_all = [&]() {
        w->close_handle(req);
        req = nullptr;
        close_connect();
    };
    if (park_requested()) {
        close_all();
        return HttpStatus::Parked;
    }

    const wchar_t* hdr = wheaders.empty() ? nullptr : wheaders.c_str();
    const DWORD hdrlen = wheaders.empty() ? 0 : static_cast<DWORD>(-1);
    LPVOID opt = body.empty() ? nullptr : const_cast<char*>(body.data());
    const DWORD optlen = static_cast<DWORD>(body.size());
    if (!w->send_request(req, hdr, hdrlen, opt, optlen)) {
        err = "request: HTTP " + method + " failed (" + std::to_string(GetLastError()) + ")";
        close_all();
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        close_all();
        return HttpStatus::Parked;
    }

    if (w->query_info) {
        DWORD status = 0, slen = sizeof(status);
        // HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER
        if (w->query_info(req, 19 | 0x20000000ul, &status, &slen, nullptr))
            out.status = static_cast<int>(status);

        wchar_t stext[1024];
        DWORD stlen = sizeof(stext);
        if (w->query_info(req, 20 /*STATUS_TEXT*/, stext, &stlen, nullptr)) {
            size_t chars = stlen / sizeof(wchar_t);
            if (chars > 1024) chars = 1024;
            while (chars > 0 && stext[chars - 1] == L'\0') --chars;
            if (chars) {
                std::string txt;
                if (wide_to_utf8_str(std::wstring(stext, chars), txt))
                    out.status_text = std::move(txt);
            }
        }

        std::vector<wchar_t> hbuf(16384);
        DWORD hlen = static_cast<DWORD>(hbuf.size() * sizeof(wchar_t));
        if (w->query_info(req, 22 /*RAW_HEADERS_CRLF*/, hbuf.data(), &hlen, nullptr)) {
            size_t chars = hlen / sizeof(wchar_t);
            if (chars > hbuf.size()) chars = hbuf.size();
            while (chars > 0 && hbuf[chars - 1] == L'\0') --chars;
            if (chars) {
                std::string blob;
                if (wide_to_utf8_str(std::wstring(hbuf.data(), chars), blob))
                    out.headers = std::move(blob);
            }
        }
    }

    bool ok = false;
    std::string resp;
    char buf[16384];
    for (;;) {
        if (park_requested()) {
            close_all();
            return HttpStatus::Parked;
        }
        if (GetTickCount64() > deadline) {
            err = "request: timed out";
            break;
        }
        DWORD got = 0;
        if (!w->read_file(req, buf, sizeof(buf), &got)) {
            err = "request: read failed (" + std::to_string(GetLastError()) + ")";
            break;
        }
        if (park_requested()) {
            close_all();
            return HttpStatus::Parked;
        }
        if (got == 0) {
            ok = true;
            break;
        }
        if (resp.size() + got > kHttpMaxBody) {
            err = "request: response exceeds 8 MB";
            break;
        }
        resp.append(buf, got);
    }
    close_all();
    if (!ok) return HttpStatus::Fail;
    out.body = std::move(resp);
    return HttpStatus::Ok;
}

HttpStatus http_request(const std::string& url, const std::string& method_in,
                        const std::string& headers, const std::string& body, HttpResult& out,
                        std::string& err) {
    out = HttpResult{};
    err.clear();
    if (url.empty()) {
        err = "request: empty url";
        return HttpStatus::Fail;
    }
    std::string method;
    method.reserve(method_in.empty() ? 3 : method_in.size());
    for (char c : method_in) {
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t' || c == '\0') {
            err = "request: invalid method";
            return HttpStatus::Fail;
        }
        if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        method.push_back(c);
    }
    if (method.empty()) method = "GET";
    if (park_requested()) return HttpStatus::Parked;
    const WinInetApi* w = wininet_api();
    if (!w) {
        err = "request: wininet unavailable";
        return HttpStatus::Fail;
    }

    const unsigned long long deadline = GetTickCount64() + kHttpBudgetMs;
    std::string mirror;
    const bool has_mirror = method == "GET" && body.empty() && jsdelivr_gh_url(url, mirror);
    std::string e1, e2, e3;
    if (has_mirror) {
        // Same bytes from jsDelivr when the URL is a GitHub raw file; GitHub's
        // raw CDN is unreachable on some networks (see jsdelivr_gh_url).
        HttpStatus s =
            http_request_try_once(w, mirror, method, headers, body, true, deadline, out, e1);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_request_try_once(w, url, method, headers, body, false, deadline, out, e2);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_request_try_once(w, url, method, headers, body, true, deadline, out, e3);
        if (s != HttpStatus::Fail) return s;
    } else {
        HttpStatus s =
            http_request_try_once(w, url, method, headers, body, true, deadline, out, e1);
        if (s != HttpStatus::Fail) return s;
        if (park_requested()) return HttpStatus::Parked;
        s = http_request_try_once(w, url, method, headers, body, false, deadline, out, e2);
        if (s != HttpStatus::Fail) return s;
    }
    err = !e3.empty() ? e3 : (!e2.empty() ? e2 : e1);
    return HttpStatus::Fail;
}

// ---- game:GetObjects asset fetch -------------------------------------------
// The live DataModel has no GetObjects member, so prelude's
// __rbxexec_getobjects yields ('getobjects', id) here. assetdelivery needs the
// signed-in client's .ROBLOSECURITY cookie: read from RobloxCookies.dat (DPAPI
// blob, current user), attached only to the assetdelivery.roblox.com request,
// never logged. The delivered model is cached under <data_dir>\asset_cache and
// copied into the running client's content folder by content::publish so
// InsertService:LoadLocalAsset can build the instances on the Lua side.

struct DpapiApi {
    BOOL (WINAPI* unprotect)(DATA_BLOB*, LPWSTR*, DATA_BLOB*, LPVOID,
                             CRYPTPROTECT_PROMPTSTRUCT*, DWORD, DATA_BLOB*) = nullptr;
    bool ok = false;
};

DpapiApi g_dpapi;
std::atomic<int> g_dpapi_state{0};

const DpapiApi* dpapi_api() {
    if (g_dpapi_state.load(std::memory_order_acquire) == 2)
        return g_dpapi.ok ? &g_dpapi : nullptr;
    int expected = 0;
    if (g_dpapi_state.compare_exchange_strong(expected, 1, std::memory_order_acq_rel)) {
        HMODULE mod = GetModuleHandleW(L"crypt32.dll");
        if (!mod) mod = LoadLibraryW(L"crypt32.dll");
        if (mod) {
            g_dpapi.unprotect = reinterpret_cast<decltype(g_dpapi.unprotect)>(
                GetProcAddress(mod, "CryptUnprotectData"));
            g_dpapi.ok = g_dpapi.unprotect != nullptr;
        }
        g_dpapi_state.store(2, std::memory_order_release);
    } else {
        while (g_dpapi_state.load(std::memory_order_acquire) != 2) YieldProcessor();
    }
    return g_dpapi.ok ? &g_dpapi : nullptr;
}

bool b64_decode_std(const std::string& in, std::string& out) {
    out.clear();
    out.reserve(in.size() / 4 * 3 + 3);
    unsigned int acc = 0;
    int bits = 0;
    for (unsigned char c : in) {
        int d;
        if (c >= 'A' && c <= 'Z')
            d = c - 'A';
        else if (c >= 'a' && c <= 'z')
            d = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            d = c - '0' + 52;
        else if (c == '+')
            d = 62;
        else if (c == '/')
            d = 63;
        else if (c == '=')
            break;
        else
            continue;
        acc = (acc << 6) | static_cast<unsigned int>(d);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<char>((acc >> bits) & 0xFFu));
        }
    }
    return !out.empty();
}

bool read_roblosecurity(std::string& token, std::string& err) {
    token.clear();
    err.clear();
    wchar_t lad[1024];
    const DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", lad, 1024);
    if (n == 0 || n >= 1024) {
        err = "getobjects: LOCALAPPDATA unavailable";
        return false;
    }
    std::wstring path(lad, n);
    path += L"\\Roblox\\LocalStorage\\RobloxCookies.dat";
    std::ifstream f(std::filesystem::path(path), std::ios::binary);
    if (!f) {
        err = "getobjects: RobloxCookies.dat not readable";
        return false;
    }
    const std::string data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    const size_t k = data.find("\"CookiesData\"");
    if (k == std::string::npos) {
        err = "getobjects: CookiesData key missing";
        return false;
    }
    const size_t colon = data.find(':', k + 13);
    const size_t q1 = colon == std::string::npos ? std::string::npos
                                                 : data.find('"', colon + 1);
    if (q1 == std::string::npos) {
        err = "getobjects: CookiesData value missing";
        return false;
    }
    const size_t q2 = data.find('"', q1 + 1);
    if (q2 == std::string::npos || q2 <= q1 + 1) {
        err = "getobjects: CookiesData value truncated";
        return false;
    }
    std::string blob;
    if (!b64_decode_std(data.substr(q1 + 1, q2 - q1 - 1), blob) || blob.size() < 8) {
        err = "getobjects: CookiesData decode failed";
        return false;
    }
    const DpapiApi* api = dpapi_api();
    if (!api) {
        err = "getobjects: crypt32 unavailable";
        return false;
    }
    DATA_BLOB din{};
    din.cbData = static_cast<DWORD>(blob.size());
    din.pbData = reinterpret_cast<BYTE*>(blob.data());
    DATA_BLOB dout{};
    if (!api->unprotect(&din, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                        &dout) ||
        dout.pbData == nullptr) {
        err = "getobjects: cookie decrypt failed (" + std::to_string(GetLastError()) + ")";
        return false;
    }
    std::string plain(reinterpret_cast<const char*>(dout.pbData), dout.cbData);
    SecureZeroMemory(dout.pbData, dout.cbData);
    LocalFree(dout.pbData);
    size_t v = plain.find(".ROBLOSECURITY\t");
    if (v == std::string::npos) v = plain.find("ROBLOSECURITY\t");
    if (v == std::string::npos) {
        err = "getobjects: .ROBLOSECURITY missing";
        return false;
    }
    v = plain.find('\t', v);
    if (v == std::string::npos) {
        err = "getobjects: .ROBLOSECURITY malformed";
        return false;
    }
    ++v;
    // The decrypted jar is one tab-separated line: all cookies are
    // '; '-joined (#HttpOnly_ prefix on each domain), no newlines. The token
    // ends at the next ';' or line break.
    size_t e = plain.find_first_of(";\r\n", v);
    if (e == std::string::npos) e = plain.size();
    while (e > v && (plain[e - 1] == ' ' || plain[e - 1] == '\t')) --e;
    token.assign(plain, v, e - v);
    std::fill(plain.begin(), plain.end(), '\0');
    if (token.empty()) {
        err = "getobjects: .ROBLOSECURITY empty";
        return false;
    }
    return true;
}

struct AssetResponse {
    int status = 0;
    std::string location;
    std::string body;
};

// One GET with explicit headers and no automatic redirect handling so the
// caller can read Location (assetdelivery 302 -> CDN) and rewrite the CDN
// encoding parameter. Same WinINet timeout/park rules as the other bridge HTTP.
HttpStatus asset_get_once(const WinInetApi* w, const std::string& url,
                          const std::string& headers_utf8, bool direct,
                          unsigned long long deadline, size_t max_body, AssetResponse& out,
                          std::string& err) {
    out = AssetResponse{};
    err.clear();
    if (park_requested()) return HttpStatus::Parked;
    const unsigned long long now = GetTickCount64();
    if (now >= deadline) {
        err = "getobjects: timed out";
        return HttpStatus::Fail;
    }
    const unsigned long long left = deadline - now;
    bool https = false;
    std::string host, path;
    unsigned short port = 0;
    if (!parse_http_url(url, https, host, port, path, err)) return HttpStatus::Fail;
    std::wstring whost, wpath, whead;
    if (!utf8_to_wide_str(host, whost) || !utf8_to_wide_str(path, wpath) ||
        !utf8_to_wide_str(headers_utf8, whead)) {
        err = "getobjects: cannot encode url";
        return HttpStatus::Fail;
    }
    void* session = w->open(
        L"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        L"Chrome/131.0.0.0 Safari/537.36",
        direct ? 1 : 0, nullptr, nullptr, 0);
    if (!session) {
        err = "getobjects: InternetOpen failed (" + std::to_string(GetLastError()) + ")";
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        w->close_handle(session);
        return HttpStatus::Parked;
    }
    const bool dance = rbx::core::cave::dance_mode();
    const unsigned long long cap_connect = dance ? 2000ull : 3000ull;
    const unsigned long long cap_send = dance ? 2000ull : 5000ull;
    const unsigned long long cap_recv = dance ? 2000ull : 6000ull;
    DWORD ms = static_cast<DWORD>(left < cap_connect ? left : cap_connect);
    w->set_option(session, 2, &ms, sizeof(ms));
    ms = static_cast<DWORD>(left < cap_send ? left : cap_send);
    w->set_option(session, 5, &ms, sizeof(ms));
    ms = static_cast<DWORD>(left < cap_recv ? left : cap_recv);
    w->set_option(session, 6, &ms, sizeof(ms));

    void* connect = w->connect(session, whost.c_str(), port, nullptr, nullptr, 3, 0, 0);
    if (!connect) {
        err = "getobjects: connect failed (" + std::to_string(GetLastError()) + ")";
        w->close_handle(session);
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        w->close_handle(connect);
        w->close_handle(session);
        return HttpStatus::Parked;
    }

    // RELOAD | NO_CACHE_WRITE | PRAGMA_NOCACHE | NO_UI | NO_AUTO_REDIRECT | KEEP_CONNECTION
    DWORD flags = 0x80000000ul | 0x04000000ul | 0x00000100ul | 0x00000200ul |
                  0x00200000ul | 0x00400000ul;
    if (https) flags |= 0x00800000ul;  // INTERNET_FLAG_SECURE
    const wchar_t* accept[] = {L"*/*", nullptr};
    void* req = w->open_request(connect, L"GET", wpath.c_str(), L"HTTP/1.1", nullptr, accept,
                                flags, 0);
    if (!req) {
        err = "getobjects: HttpOpenRequest failed (" + std::to_string(GetLastError()) + ")";
        w->close_handle(connect);
        w->close_handle(session);
        return HttpStatus::Fail;
    }
    if (park_requested()) {
        w->close_handle(req);
        w->close_handle(connect);
        w->close_handle(session);
        return HttpStatus::Parked;
    }

    // Request headers go through HttpSendRequest (WinINet drops a caller
    // Cookie: header from either path; fetch_asset_model loads the cookie into
    // the session jar instead, and WinINet attaches it per URL).
    const wchar_t* hdr = whead.empty() ? nullptr : whead.c_str();
    const DWORD hdrlen = whead.empty() ? 0ul : static_cast<DWORD>(-1);
    if (!w->send_request(req, hdr, hdrlen, nullptr, 0)) {
        err = "getobjects: HttpSendRequest failed (" + std::to_string(GetLastError()) + ")";
        w->close_handle(req);
        w->close_handle(connect);
        w->close_handle(session);
        return HttpStatus::Fail;
    }
    SecureZeroMemory(whead.data(), whead.size() * sizeof(wchar_t));
    if (park_requested()) {
        w->close_handle(req);
        w->close_handle(connect);
        w->close_handle(session);
        return HttpStatus::Parked;
    }

    DWORD st = 0, slen = sizeof(st);
    // HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER
    if (w->query_info(req, 19 | 0x20000000ul, &st, &slen, nullptr))
        out.status = static_cast<int>(st);

    if (out.status >= 300 && out.status < 400) {
        wchar_t loc[4096];
        DWORD llen = sizeof(loc);
        loc[0] = L'\0';
        // HTTP_QUERY_LOCATION
        if (w->query_info(req, 33, loc, &llen, nullptr) && llen > sizeof(wchar_t)) {
            size_t cnt = llen / sizeof(wchar_t);
            while (cnt > 0 && loc[cnt - 1] == L'\0') --cnt;
            std::string u8;
            wide_to_utf8_str(std::wstring(loc, cnt), u8);
            out.location = u8;
        }
    }

    bool ok = false;
    std::string body;
    char buf[16384];
    for (;;) {
        if (park_requested()) {
            w->close_handle(req);
            w->close_handle(connect);
            w->close_handle(session);
            return HttpStatus::Parked;
        }
        if (GetTickCount64() > deadline) {
            err = "getobjects: timed out";
            break;
        }
        DWORD got = 0;
        if (!w->read_file(req, buf, sizeof(buf), &got)) {
            err = "getobjects: read failed (" + std::to_string(GetLastError()) + ")";
            break;
        }
        if (park_requested()) {
            w->close_handle(req);
            w->close_handle(connect);
            w->close_handle(session);
            return HttpStatus::Parked;
        }
        if (got == 0) {
            ok = true;
            break;
        }
        if (body.size() + got > max_body) {
            err = "getobjects: asset exceeds the size cap";
            break;
        }
        body.append(buf, got);
    }
    w->close_handle(req);
    w->close_handle(connect);
    w->close_handle(session);
    if (!ok) return HttpStatus::Fail;
    out.body = std::move(body);
    return HttpStatus::Ok;
}

HttpStatus fetch_asset_model(const std::string& id, std::wstring& out_url, std::string& err) {
    out_url.clear();
    err.clear();
    if (id.empty() || id.size() > 24) {
        err = "getobjects: bad asset id";
        return HttpStatus::Fail;
    }
    for (char c : id) {
        if (c < '0' || c > '9') {
            err = "getobjects: bad asset id";
            return HttpStatus::Fail;
        }
    }
    const std::wstring wid(id.begin(), id.end());
    std::error_code ec;
    const std::filesystem::path cache_dir =
        std::filesystem::path(cfg::data_dir()) / L"asset_cache";
    std::filesystem::create_directories(cache_dir, ec);
    const std::filesystem::path cbin = cache_dir / (L"rbxexec_" + wid + L".rbxm");
    const std::filesystem::path cxml = cache_dir / (L"rbxexec_" + wid + L".rbxmx");

    auto file_ready = [](const std::filesystem::path& p) {
        std::error_code e2;
        const auto sz = std::filesystem::file_size(p, e2);
        return !e2 && sz > 16;
    };
    auto publish_cached = [&](const std::filesystem::path& file) {
        std::string perr;
        if (!content::publish(file.wstring(), out_url, perr)) {
            err = perr.empty() ? "getobjects: publish failed" : perr;
            return false;
        }
        return true;
    };
    if (file_ready(cbin)) return publish_cached(cbin) ? HttpStatus::Ok : HttpStatus::Fail;
    if (file_ready(cxml)) return publish_cached(cxml) ? HttpStatus::Ok : HttpStatus::Fail;

    if (park_requested()) return HttpStatus::Parked;
    const WinInetApi* w = wininet_api();
    if (!w || !w->query_info) {
        err = "getobjects: wininet unavailable";
        return HttpStatus::Fail;
    }

    std::string token;
    if (!read_roblosecurity(token, err)) return HttpStatus::Fail;
    if (!w->set_cookie) {
        SecureZeroMemory(token.data(), token.size());
        err = "getobjects: InternetSetCookie unavailable";
        return HttpStatus::Fail;
    }
    std::wstring wtoken;
    const bool enc_ok = utf8_to_wide_str(token, wtoken);
    SecureZeroMemory(token.data(), token.size());
    if (!enc_ok) {
        err = "getobjects: cookie encode failed";
        return HttpStatus::Fail;
    }
    // WinINet answers 401 when the cookie rides HttpSendRequest's header block;
    // setting it in the session jar for assetdelivery's host makes WinINet attach
    // it itself (verified: 302). Scoped guard deletes it on every exit path so it
    // never lingers in the user's WinINet cookie store.
    const bool jar_ok = w->set_cookie(L"https://assetdelivery.roblox.com/", L".ROBLOSECURITY",
                                      wtoken.c_str()) != 0;
    const DWORD jar_err = GetLastError();
    SecureZeroMemory(wtoken.data(), wtoken.size() * sizeof(wchar_t));
    if (!jar_ok) {
        err = "getobjects: InternetSetCookie failed (" + std::to_string(jar_err) + ")";
        return HttpStatus::Fail;
    }
    struct CookieJarGuard {
        const WinInetApi* api;
        ~CookieJarGuard() {
            if (api && api->set_cookie)
                api->set_cookie(L"https://assetdelivery.roblox.com/", L".ROBLOSECURITY",
                                nullptr);
        }
    } cookie_guard{w};
    const std::string headers = "Accept-Encoding: identity\r\n";

    const unsigned long long deadline = GetTickCount64() + 15000ull;
    const std::string api_url = "https://assetdelivery.roblox.com/v1/asset/?id=" + id;

    AssetResponse r1;
    std::string e1, e2;
    HttpStatus hs = asset_get_once(w, api_url, headers, true, deadline, 64 * 1024, r1, e1);
    if (hs == HttpStatus::Fail && !park_requested()) {
        hs = asset_get_once(w, api_url, headers, false, deadline, 64 * 1024, r1, e2);
        if (hs != HttpStatus::Ok) e1 = !e2.empty() ? e2 : e1;
    }
    if (hs == HttpStatus::Parked) return hs;
    if (hs != HttpStatus::Ok) {
        err = e1.empty() ? "getobjects: asset delivery request failed" : e1;
        return HttpStatus::Fail;
    }

    const std::string gz = "encoding=gzip";
    auto fix_encoding = [&](std::string& u) {
        const size_t at = u.find(gz);
        if (at != std::string::npos) u.replace(at, gz.size(), "encoding=identity");
    };

    std::string body;
    if (r1.status == 200) {
        body = std::move(r1.body);
    } else if (r1.status >= 300 && r1.status < 400) {
        if (r1.location.empty()) {
            err = "getobjects: asset delivery redirect without Location";
            return HttpStatus::Fail;
        }
        fix_encoding(r1.location);
        std::string cur = r1.location;
        bool got = false;
        for (int hop = 0; hop < 4 && !got; ++hop) {
            AssetResponse r2;
            std::string ee;
            HttpStatus s2 = asset_get_once(w, cur, "Accept-Encoding: identity\r\n", true,
                                           deadline, kHttpMaxBody, r2, ee);
            if (s2 == HttpStatus::Fail && !park_requested()) {
                std::string ee2;
                s2 = asset_get_once(w, cur, "Accept-Encoding: identity\r\n", false, deadline,
                                    kHttpMaxBody, r2, ee2);
                if (s2 == HttpStatus::Fail && !ee2.empty()) ee = ee2;
            }
            if (s2 == HttpStatus::Parked) return s2;
            if (s2 != HttpStatus::Ok) {
                err = ee.empty() ? "getobjects: asset download failed" : ee;
                return HttpStatus::Fail;
            }
            if (r2.status >= 300 && r2.status < 400 && !r2.location.empty()) {
                cur = r2.location;
                fix_encoding(cur);
                continue;
            }
            if (r2.status != 200) {
                err = "getobjects: asset CDN HTTP " + std::to_string(r2.status);
                return HttpStatus::Fail;
            }
            body = std::move(r2.body);
            got = true;
        }
        if (!got) {
            err = "getobjects: asset redirect chain too long";
            return HttpStatus::Fail;
        }
    } else if (r1.status == 401 || r1.status == 403) {
        err = "getobjects: asset delivery HTTP " + std::to_string(r1.status) + " (auth)";
        return HttpStatus::Fail;
    } else {
        err = "getobjects: asset delivery HTTP " + std::to_string(r1.status);
        return HttpStatus::Fail;
    }

    if (body.size() < 8) {
        err = "getobjects: asset body empty";
        return HttpStatus::Fail;
    }
    if (static_cast<unsigned char>(body[0]) == 0x1F &&
        static_cast<unsigned char>(body[1]) == 0x8B) {
        err = "getobjects: asset came back gzip-encoded";
        return HttpStatus::Fail;
    }
    const bool xml = body.compare(0, 8, "<roblox ") == 0;
    if (!xml && body.compare(0, 8, "<roblox!") != 0) {
        err = "getobjects: unexpected asset payload";
        return HttpStatus::Fail;
    }
    const std::filesystem::path& cpath = xml ? cxml : cbin;
    {
        std::ofstream f(cpath, std::ios::binary | std::ios::trunc);
        if (!f) {
            err = "getobjects: cannot write cache file";
            return HttpStatus::Fail;
        }
        f.write(body.data(), static_cast<std::streamsize>(body.size()));
        if (!f.good()) {
            err = "getobjects: cache write failed";
            return HttpStatus::Fail;
        }
    }
    if (!publish_cached(cpath)) return HttpStatus::Fail;
    return HttpStatus::Ok;
}

}  // namespace

void Executor::start_script(lua_State* main, const std::string& source, const std::string& chunk,
                            std::function<void(Result)> done) {
    Result r;

    // Publishes "a chunk is on the stack" for the VM-follow pass: a state swap
    // while this is set would pull the resume frame out from under us.
    struct ActiveGuard {
        std::atomic<int>& a;
        explicit ActiveGuard(std::atomic<int>& v) : a(v) {
            a.fetch_add(1, std::memory_order_relaxed);
        }
        ~ActiveGuard() { a.fetch_sub(1, std::memory_order_relaxed); }
    } active_guard(active_);

    // cocreate / load core / rawrunprotected / lua_resume are code, not data.
    // With any of them unbound this is a jump to address 0, so refuse cleanly.
    if (!luau::exec_ready()) {
        r.error = "execution symbols unbound (core loader / coroutine.create / lua_resume)";
        log::write("exec: start_script refused - %s", r.error.c_str());
        if (done) done(std::move(r));
        return;
    }
    if (!main) {
        r.error = "no lua state captured";
        if (done) done(std::move(r));
        return;
    }

    // Isolation test: RBXEXEC_BC_FILE=<path> feeds the loader a body from disk
    // instead of compiling one. Pointing it at a blob taken out of the client's
    // own heap separates "our compiler writes a stream this fork rejects" from
    // "our call path is wrong", with no guessing in between.
    std::string raw;
    if (const char* bcpath = std::getenv("RBXEXEC_BC_FILE"); bcpath && *bcpath) {
        std::ifstream bf(bcpath, std::ios::binary);
        raw.assign(std::istreambuf_iterator<char>(bf), std::istreambuf_iterator<char>());
        log::write("exec: body from %s (%zu bytes)", bcpath, raw.size());
        if (raw.empty()) {
            r.error = std::string("bytecode body file is empty: ") + bcpath;
            if (done) done(std::move(r));
            return;
        }
        // A blob captured out of a heap has no length of its own; truncate to the
        // structurally measured end so the loader is not handed trailing heap.
        if (const char* lim = std::getenv("RBXEXEC_BC_LEN"); lim && *lim) {
            const size_t want = static_cast<size_t>(std::strtoull(lim, nullptr, 0));
            if (want > 0 && want < raw.size()) {
                log::write("exec: body truncated %zu -> %zu (RBXEXEC_BC_LEN)", raw.size(), want);
                raw.resize(want);
            } else if (want >= raw.size()) {
                log::write("exec: RBXEXEC_BC_LEN=%zu leaves body at %zu", want, raw.size());
            }
        }
    } else {
        raw = luau::compile_to_bytecode(wrap_source(source));
    }
    if (raw.empty()) {
        r.error = "compile failed: bundled Luau compiler returned nothing";
        if (done) done(std::move(r));
        return;
    }
    // Luau signals a parse error by emitting a blob whose first byte is 0 and
    // whose tail is the message. Surface it instead of feeding it to the loader.
    if (static_cast<unsigned char>(raw[0]) == 0) {
        r.error = "compile error:" + raw.substr(1);
        log::write("exec: %s", r.error.c_str());
        if (done) done(std::move(r));
        return;
    }

    // Public-API path. The host publishes the Luau C API, so the documented
    // pipeline runs end to end: lua_newthread -> luau_load -> lua_resume. None
    // of the client's stack offsets (top 0x18 / base 0x30 / tag +0xC) are valid
    // on a stock 0.750 VM, and luaD_rawrunprotected is not exported at all -
    // the loader and resume already run under the VM's own protection.
    if (luau::public_api()) {
        if (!luau::lua_gettop || !luau::lua_settop || !luau::lua_ref || !luau::lua_unref) {
            r.error = "public API incomplete (gettop/settop/ref unbound)";
            log::write("exec: start_script refused - %s", r.error.c_str());
            if (done) done(std::move(r));
            return;
        }

        const int base_top = luau::lua_gettop(main);
        lua_State* T = luau::lua_newthread(main);
        if (!T) {
            r.error = "lua_newthread failed";
            if (done) done(std::move(r));
            return;
        }

        // Pin the child in the registry: the stack slot is dropped below so the
        // main state stays balanced, and a running coroutine that nothing
        // references is collectable at the next GC step.
        const int thread_ref = luau::lua_ref(main, -1);
        luau::lua_settop(main, base_top);

        auto ctx = std::make_shared<JobCtx>();
        {
            CtxMap& c = ctx_map();
            std::lock_guard lk(c.mu);
            c.map[T] = ctx;
        }

        auto release_thread = [&]() {
            {
                CtxMap& c = ctx_map();
                std::lock_guard lk(c.mu);
                c.map.erase(T);
            }
            luau::lua_unref(main, thread_ref);
        };

        // env 0 == the thread's own globals, i.e. the environment the host
        // installed (getgenv/print/game all live there).
        const int st = luau::luau_load_core(T, chunk.c_str(), raw.data(), raw.size(), 0);
        if (st != 0) {
            r.error = "luau_load: " + luau::read_last(T);
            release_thread();
            log::write("exec: %s", r.error.c_str());
            if (done) done(std::move(r));
            return;
        }

        const int rc = luau::lua_resume(T, main, 0);
        log::write("exec: resume %s -> %d", chunk.c_str(), rc);

        if (rc == kLuaOK) {
            r.ok = true;
            r.returns = luau::read_last(T);
            r.output = r.returns;
            while (!r.output.empty() && r.output.back() == '\n') r.output.pop_back();
            unwrap_status(r);
        } else if (rc == kLuaYield) {
            r.ok = true;
            r.output = luau::read_last(T) + "\n[yielded: the thread is parked at a yield]";
        } else {
            r.error = luau::read_last(T);
            if (luau::lua_debugtrace) {
                const char* tb = luau::lua_debugtrace(T);
                if (tb && *tb) {
                    r.error += '\n';
                    r.error += tb;
                }
            }
        }

        release_thread();
        if (done) done(std::move(r));
        return;
    }

    auto* top_slot = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(main) + luau::kTopOffset);
    auto* base_slot = reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(main) + luau::kBaseOffset);
    const uintptr_t base_before = *base_slot;
    const uintptr_t top_before = *top_slot;

    // 1. Load. env == 0 means "this thread's globals", i.e. the live game
    //    environment, which is what a script pasted into an executor expects.
    log::write("exec: load begin %s main=%p top=%llx base=%llx size=%zu tid=%lu", chunk.c_str(),
               (void*)main, (unsigned long long)top_before, (unsigned long long)base_before,
               raw.size(), GetCurrentThreadId());
    LoadCall lc{chunk.c_str(), raw.data(), raw.size(), 0, 0};
    const int prot = luau::rawrunprotected(main, load_entry, &lc);
    log::write("exec: load end %s prot=%d status=%d", chunk.c_str(), prot, lc.status);

    const uintptr_t top_after_load = *top_slot;
    // The loader pushes exactly one value: the chunk closure (tag 6/7 depending
    // on the vector build) or an error object (a string, tag 5).
    const int32_t loaded_tag = top_after_load == top_before + 0x10 ? tag_at(top_before) : -1;
    const bool pushed_closure = loaded_tag == 6 || loaded_tag == 7;

    if (prot != 0 || !pushed_closure) {
        std::string why;
        // A value arrived even though nothing raised. On 0.751 the loader pushes
        // its error object and returns a success status (measured: delta=0x10,
        // tag=5, protected=0). "status 0" alone names nothing - read the object.
        if (top_after_load > top_before) {
            why = luau::read_last(main);
        }
        if (why.empty()) why = "status " + std::to_string(lc.status);
        *top_slot = top_before;
        r.error = "luau_load: " + why;
        // The loader reported success but nothing arrived on the stack. Log
        // both tops and the observed tag: a moved top means the stack was
        // reallocated under us, a tag of -1 means the TValue read failed, and
        // top == top_before means the call did not push at all.
        log::write("exec: load diag top_before=%llx top_after=%llx delta=%lld tag=%d base_before=%llx",
                   (unsigned long long)top_before, (unsigned long long)top_after_load,
                   (long long)(top_after_load - top_before), (int)loaded_tag,
                   (unsigned long long)base_before);
        // Dump the object the loader pushed. tag=5 alone has twice been the
        // difference between a real message and binary garbage, so record the
        // TValue and the first bytes of the GC object rather than the rendered
        // string. Slot0 is the value word, the dword at +0xC is the tag.
        {
            uint64_t s0 = 0, s1 = 0;
            if (mem::read(top_before, &s0, 8) && mem::read(top_before + 8, &s1, 8)) {
                char hex[160]{};
                size_t pos = 0;
                uint8_t obj[64]{};
                if (mem::read((uintptr_t)s0, obj, sizeof(obj))) {
                    for (size_t k = 0; k < sizeof(obj) && pos + 3 < sizeof(hex); ++k)
                        pos += (size_t)std::snprintf(hex + pos, sizeof(hex) - pos, "%02x", obj[k]);
                } else {
                    std::snprintf(hex, sizeof(hex), "<unreadable>");
                }
                log::write("exec: load slot value=%016llx tagword=%016llx obj=%s",
                           (unsigned long long)s0, (unsigned long long)s1, hex);
            }
        }
        log::write("exec: %s (protected=%d status=%d)", r.error.c_str(), prot, lc.status);
        if (done) done(std::move(r));
        return;
    }

    // Patch the chunk proto's capability mask while the closure is still at
    // top_before; the proto tree is shared with the coroutine we create next.
    grant_proto_caps(top_before, loaded_tag, chunk.c_str());

    // 2. Thread. luaB_cocreate reads its argument from L->base, so base is
    //    pointed at the closure for the duration of that one call and restored
    //    immediately after. The thread it pushes is our sandbox-free runner.
    *base_slot = top_before;
    CoCall cc{false};
    const int cprot = luau::rawrunprotected(main, co_entry, &cc);
    *base_slot = base_before;

    const uintptr_t top_after_thread = *top_slot;
    const int32_t thread_tag = top_after_thread > top_before ? tag_at(top_after_thread - 0x10) : -1;
    if (cprot != 0 || !cc.created || top_after_thread != top_before + 0x20 ||
        (thread_tag != 8 && thread_tag != 9)) {
        *top_slot = top_before;
        r.error = "coroutine.create failed (protected=" + std::to_string(cprot) + ")";
        log::write("exec: %s", r.error.c_str());
        if (done) done(std::move(r));
        return;
    }

    auto* thread = *reinterpret_cast<lua_State**>(top_after_thread - 0x10);
    // Pin the coroutine in the registry before dropping the stack handle. A
    // parked job returns from this function with the thread yielded and must
    // stay alive until a later tick resumes it; the ref is released in
    // client_finish (or uninstall when the state is replaced).
    int thread_ref = 0;
    if (luau::lua_ref) {
        thread_ref = luau::lua_ref(main, -1);
        if (thread_ref <= 0) {
            *top_slot = top_before;
            r.error = "lua_ref(thread) failed: " + std::to_string(thread_ref);
            log::write("exec: %s", r.error.c_str());
            if (done) done(std::move(r));
            return;
        }
    } else if (rbx::core::cave::dance_mode()) {
        *top_slot = top_before;
        r.error = "lua_ref unbound: cannot pin script coroutine for park";
        log::write("exec: %s", r.error.c_str());
        if (done) done(std::move(r));
        return;
    }
    *top_slot = top_before;  // drop the stack handles; the registry ref pins the child

    const bool probe = probe_wanted();
    if (probe) {
        probe_state("thread_pre", thread);
        probe_state("main_pre", main);
    }

    grant_thread_caps(thread, chunk.c_str());

    // The identity record is per-OS-thread (0x8840 singleton): write it here,
    // on the thread that is about to lua_resume the job, so the chunk and the
    // engine's own printidentity()/reads see the configured level.
    identity::apply(thread, cfg_.identity);

    // 3. Run. The execution state lives in parked_ so a job interrupted by the
    //    injector's park window survives the return to the engine: client_step
    //    either completes it here or leaves the coroutine yielded (Wait::Resume
    //    after an interrupt yield, Wait::BridgeOp at a bridge yield) for the
    //    next unparked tick.
    parked_ = ParkedJob{};
    parked_.thread = thread;
    parked_.main = main;
    parked_.thread_ref = thread_ref;
    parked_.chunk = chunk;
    parked_.done = std::move(done);
    parked_.wait = ParkedJob::Wait::Start;
    parked_.rc = kLuaOK;
    parked_pending_.store(true, std::memory_order_release);
    client_step();
}

// One lua_resume under the park interrupt. The interrupt slot is only touched
// while the dance mailbox exists, is restored immediately when lua_resume
// returns, and `*interrupted` reports whether the yield that ended this resume
// came from the park interrupt (as opposed to a natural bridge yield).
int Executor::job_resume(lua_State* thread, lua_State* main, int nargs, bool* interrupted) {
    if (interrupted) *interrupted = false;
    const bool armed = sched::interrupt_arm(thread);
    const int rc = luau::lua_resume(thread, main, nargs);
    if (armed) {
        if (sched::interrupt_take() && interrupted) *interrupted = true;
        sched::interrupt_disarm();
    }
    return rc;
}

void Executor::client_continue() {
    if (!parked_pending_.load(std::memory_order_acquire)) return;
    log::write("exec: continue %s (wait=%d round=%d ops=%d)", parked_.chunk.c_str(),
               (int)parked_.wait, parked_.bridge_rounds, parked_.bridge_ops);
    client_step();
}

void Executor::client_finish(Result r) {
    ParkedJob p = std::move(parked_);
    parked_ = ParkedJob{};
    parked_pending_.store(false, std::memory_order_release);

    // setthreadidentity() mutates a process-global capability mask (every
    // granted proto shares g_full_caps_mask) and the OS-thread identity record.
    // A chunk that ends mid-identity must not leak that state into the next
    // script or into the engine: put the configured values back here rather
    // than relying on the next job's start to overwrite them.
    g_full_caps_mask = ~0ull;
    if (p.thread) {
        uint64_t p10 = 0;
        if (mem::read(reinterpret_cast<uintptr_t>(p.thread) + 0x10, p10) && p10) {
            mem::write(static_cast<uintptr_t>(p10) + 0x80, ~0ull);
        }
        identity::apply(p.thread, cfg_.identity);
    }

    if (p.thread) {
        CtxMap& c = ctx_map();
        std::lock_guard lk(c.mu);
        c.map.erase(p.thread);
    }
    if (p.main && p.thread_ref > 0 && luau::lua_unref) luau::lua_unref(p.main, p.thread_ref);
    if (p.done) p.done(std::move(r));
}

// Park-aware execution of the current client job. Resumes the coroutine when
// it is in Wait::Start / Wait::Resume, then services bridge ops (loadstring and
// httpget) until the job completes, errors, or the park flag interrupts it.
// Leaving a job parked returns without calling done: the state in parked_ is
// the whole of what the next client_step needs.
void Executor::client_step() {
    ParkedJob& p = parked_;
    lua_State* thread = p.thread;
    lua_State* main = p.main;
    if (!thread || !main) {
        parked_pending_.store(false, std::memory_order_release);
        return;
    }

    auto park = [&](ParkedJob::Wait wait) {
        p.wait = wait;
        parked_pending_.store(true, std::memory_order_release);
        log::write("exec: %s parked (wait=%d round=%d ops=%d)", p.chunk.c_str(), (int)wait,
                   p.bridge_rounds, p.bridge_ops);
    };

    // Resume after the caller has pushed the arguments onto the child's stack.
    // True when the resume ended on a park interrupt; the state is parked on
    // Wait::Resume (a later lua_resume with 0 args re-runs the rewound
    // instruction) and the caller must unwind without touching the stack.
    auto resume_pushed = [&](int nargs) -> bool {
        // The pushed answer is consumed by this resume; whatever happens next,
        // it must not stay cached for a later op with the same name and path.
        p.fs_done_valid = false;
        bool interrupted = false;
        p.rc = job_resume(thread, main, nargs, &interrupted);
        if (interrupted) {
            park(ParkedJob::Wait::Resume);
            return true;
        }
        return false;
    };

    // Error text crosses as one pushed value, and one client-path push is capped
    // at kPushChunkMax bytes. Clamp instead of failing the push: a failed push
    // breaks the bridge loop and leaves the coroutine parked at its yield, which
    // hides the real error behind a hang.
    auto push_text = [&](const std::string& text) -> bool {
        const size_t cap = luau::kPushChunkMax;
        return luau::push_string(thread, text.data(), text.size() > cap ? cap : text.size());
    };

    auto reset_http = [&]() {
        if (p.rc != kLuaYield) {
            p.http_active = false;
            p.http_body.clear();
            p.http_off = 0;
            p.fs_active = false;
            p.fs_kind.clear();
            p.request_active = false;
            p.resp_headers.clear();
            p.resp_headers_off = 0;
            p.resp_status = 0;
            p.resp_status_text.clear();
        }
    };

    // Shipping-client push path: lua_pushlstring is not in bind_core's table, so
    // luau::push_string's fallback (lua_pushvfstring "%s") rejects an embedded
    // NUL. Binary HTTP bodies cross as base64 slices ("more64") the Lua wrapper
    // decodes via base64decode; the harness path (lua_pushlstring bound) keeps
    // raw slices. 360 raw bytes encode to exactly kPushChunkMax chars.
    const bool http_raw_slices = luau::lua_pushlstring != nullptr;
    auto b64_encode = [](const char* data, size_t len, std::string& out) {
        static const char kB64[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        out.clear();
        out.reserve(((len + 2) / 3) * 4);
        size_t i = 0;
        while (i + 3 <= len) {
            const unsigned v =
                (static_cast<unsigned>(static_cast<unsigned char>(data[i])) << 16) |
                (static_cast<unsigned>(static_cast<unsigned char>(data[i + 1])) << 8) |
                static_cast<unsigned>(static_cast<unsigned char>(data[i + 2]));
            out.push_back(kB64[(v >> 18) & 63]);
            out.push_back(kB64[(v >> 12) & 63]);
            out.push_back(kB64[(v >> 6) & 63]);
            out.push_back(kB64[v & 63]);
            i += 3;
        }
        const size_t rem = len - i;
        if (rem == 1) {
            const unsigned v = static_cast<unsigned>(static_cast<unsigned char>(data[i])) << 16;
            out.push_back(kB64[(v >> 18) & 63]);
            out.push_back(kB64[(v >> 12) & 63]);
            out.push_back('=');
            out.push_back('=');
        } else if (rem == 2) {
            const unsigned v =
                (static_cast<unsigned>(static_cast<unsigned char>(data[i])) << 16) |
                (static_cast<unsigned>(static_cast<unsigned char>(data[i + 1])) << 8);
            out.push_back(kB64[(v >> 18) & 63]);
            out.push_back(kB64[(v >> 12) & 63]);
            out.push_back(kB64[(v >> 6) & 63]);
            out.push_back('=');
        }
    };

    // Delivers the next slice of http_body, or 'done' + '' once exhausted, and
    // resumes. The Lua loop asks again ('next') after every 'more'. Runs
    // inline on the game thread: one resume round per <=480-byte slice.
    // Return: 0 delivered, 1 parked on interrupt (Wait::Resume), 2 parked
    // before pushing (Wait::BridgeOp), 3 push or stack-room failure.
    auto deliver_http = [&]() -> int {
        if (park_requested()) return 2;
        if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) return 3;
        bool pushed = false;
        if (p.http_off < p.http_body.size()) {
            size_t len = p.http_body.size() - p.http_off;
            if (http_raw_slices) {
                if (len > luau::kPushChunkMax) len = luau::kPushChunkMax;
                pushed = luau::push_string(thread, "more", 4) &&
                         luau::push_string(thread, p.http_body.data() + p.http_off, len);
            } else {
                if (len > 360) len = 360;
                std::string enc;
                b64_encode(p.http_body.data() + p.http_off, len, enc);
                pushed = luau::push_string(thread, "more64", 6) &&
                         luau::push_string(thread, enc.data(), enc.size());
            }
            if (pushed) p.http_off += len;
        } else {
            pushed = luau::push_string(thread, "done", 4) && luau::push_string(thread, "", 0);
            if (pushed) {
                p.http_active = false;
                p.fs_active = false;
            }
        }
        if (!pushed) return 3;
        if (resume_pushed(2)) return 1;
        return 0;
    };

    // request() header block: same slice protocol as deliver_http, separate
    // cursor so the wrapper collects headers before the body stream starts.
    auto deliver_headers = [&]() -> int {
        if (park_requested()) return 2;
        if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) return 3;
        bool pushed = false;
        if (p.resp_headers_off < p.resp_headers.size()) {
            size_t len = p.resp_headers.size() - p.resp_headers_off;
            if (len > luau::kPushChunkMax) len = luau::kPushChunkMax;
            pushed = luau::push_string(thread, "more", 4) &&
                     luau::push_string(thread, p.resp_headers.data() + p.resp_headers_off, len);
            if (pushed) p.resp_headers_off += len;
        } else {
            pushed = luau::push_string(thread, "done", 4) && luau::push_string(thread, "", 0);
        }
        if (!pushed) return 3;
        if (resume_pushed(2)) return 1;
        return 0;
    };

    auto complete = [&]() {
        Result r;
        if (p.bridge_ops) {
            log::write("exec: resume %s -> %d (bridge ops=%d rounds=%d)", p.chunk.c_str(), p.rc,
                       p.bridge_ops, p.bridge_rounds);
        } else {
            log::write("exec: resume %s -> %d", p.chunk.c_str(), p.rc);
        }
        if (p.rc == kLuaOK) {
            r.ok = true;
            r.returns = luau::read_last(thread);
            r.output = r.returns;
            while (!r.output.empty() && r.output.back() == '\n') r.output.pop_back();
            unwrap_status(r);
        } else if (p.rc == kLuaYield) {
            r.ok = true;
            r.output = luau::read_last(thread) + "\n[yielded: the thread is parked at a yield]";
        } else {
            r.error = luau::read_last(thread);
        }
        client_finish(std::move(r));
    };

    // task.wait timer: the coroutine is suspended at the bridge 'wait' yield and
    // resumes with one number - the elapsed seconds. Until wake_at passes the
    // state stays parked; tick() checks the same deadline before calling here.
    if (p.wait == ParkedJob::Wait::Timer) {
        const auto now = std::chrono::steady_clock::now();
        if (now < p.wake_at) {
            parked_pending_.store(true, std::memory_order_release);
            return;
        }
        if (park_requested()) {
            parked_pending_.store(true, std::memory_order_release);
            return;
        }
        double elapsed = std::chrono::duration<double>(now - p.wait_started).count();
        if (!(elapsed >= 0.0)) elapsed = 0.0;
        if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) {
            log::write("exec: task.wait %s: no stack room", p.chunk.c_str());
            Result r;
            r.error = "task.wait: no stack room";
            client_finish(std::move(r));
            return;
        }
        if (!luau::push_number(thread, elapsed)) {
            log::write("exec: task.wait %s: number push failed", p.chunk.c_str());
            Result r;
            r.error = "task.wait: number push failed";
            client_finish(std::move(r));
            return;
        }
        if (resume_pushed(1)) return;
        reset_http();
        p.wait = ParkedJob::Wait::BridgeOp;
    }

    // Initial resume (Wait::Start) or continuation after an interrupt yield
    // (Wait::Resume: the instruction was rewound, so resume with 0 args).
    if (p.wait != ParkedJob::Wait::BridgeOp) {
        if (park_requested()) {
            parked_pending_.store(true, std::memory_order_release);
            log::write("exec: %s held before resume (wait=%d)", p.chunk.c_str(), (int)p.wait);
            return;
        }
        const bool first = p.wait == ParkedJob::Wait::Start;
        if (resume_pushed(0)) return;
        if (first && probe_wanted()) probe_state("thread_post", thread);
        p.wait = ParkedJob::Wait::BridgeOp;
    }

    // Bridge loop. The Lua surface in env_prelude cannot reach the Luau
    // compiler or an HTTP client, so loadstring() and __rbxexec_httpget()
    // yield a ('__rbxexec_bridge__', op, ...) tuple to here. Each round
    // performs the op and resumes the same coroutine with the answer; the
    // pushed values become the results of that coroutine.yield call. A yield
    // that is not the marker is left to the normal yield reporting below.
    while (p.rc == kLuaYield && p.bridge_rounds < kMaxBridgeRounds) {
        if (park_requested()) {
            park(ParkedJob::Wait::BridgeOp);
            return;
        }
        const int n = luau::top_index(thread);
        if (n < 2) break;
        const std::string marker = luau::to_string(thread, 1);
        if (marker != "__rbxexec_bridge__") break;
        const std::string op = luau::to_string(thread, 2);

        if (op == "loadstring") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string src = n >= 3 ? luau::to_string(thread, 3) : std::string();
            std::string name = n >= 4 ? luau::to_string(thread, 4) : std::string();
            if (name.empty()) name = "=loadstring";

            // The loaded chunk gets the same call rewrite as a top-level script:
            // a loader such as Chilli.lua fetches and loadstring()s its payload,
            // and the payload's own game:HttpGet / game.HttpGet calls have to go
            // through the bridge as well or they hit the engine HTTP stack.
            const std::string raw = luau::compile_to_bytecode(rewrite_http_calls(src));
            if (raw.empty() || static_cast<unsigned char>(raw[0]) == 0) {
                const std::string msg =
                    raw.empty() ? std::string("loadstring: compiler returned nothing")
                                : ("compile error:" + raw.substr(1));
                log::write("exec: bridge loadstring %s compile failed: %s", name.c_str(),
                           msg.c_str());
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (!luau::push_nil(thread) || !push_text(msg)) break;
                if (resume_pushed(2)) return;
                reset_http();
                continue;
            }

            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) {
                log::write("exec: bridge loadstring %s: no stack room", name.c_str());
                break;
            }
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            // Load on the suspended job thread: rawrunprotected gives the
            // loader its own error frame and returns without resuming, leaving
            // the closure (or the error object) one slot above the yield.
            const uintptr_t t_top_before =
                *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(thread) + luau::kTopOffset);
            LoadCall lc{name.c_str(), raw.data(), raw.size(), 0, 0};
            const int prot = luau::rawrunprotected(thread, load_entry, &lc);
            const uintptr_t t_top_after =
                *reinterpret_cast<uintptr_t*>(reinterpret_cast<char*>(thread) + luau::kTopOffset);
            const int32_t ltag = t_top_after == t_top_before + 0x10 ? tag_at(t_top_before) : -1;
            const bool loaded = prot == 0 && (ltag == 6 || ltag == 7);
            if (loaded) {
                grant_proto_caps(t_top_before, ltag, name.c_str());
                log::write("exec: bridge loadstring %s ok (src=%zu b body=%zu b)", name.c_str(),
                           src.size(), raw.size());
                if (resume_pushed(1)) return;
            } else {
                std::string why;
                if (t_top_after > t_top_before) {
                    why = luau::read_last(thread);
                    luau::stack_pop(thread, 1);
                }
                if (why.empty()) why = "status " + std::to_string(lc.status);
                log::write("exec: bridge loadstring %s load failed: %s", name.c_str(),
                           why.c_str());
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (!luau::push_nil(thread) || !push_text(why)) break;
                if (resume_pushed(2)) return;
            }
            reset_http();
            continue;
        }

        if (op == "wait") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            double secs = 1.0 / 60.0;
            if (n >= 3) {
                double v = 0.0;
                if (luau::read_number(thread, 3, v)) secs = v;
            }
            if (!(secs >= 0.0)) secs = 0.0;  // NaN or negative
            if (!(secs <= kMaxClientWaitSecs)) secs = kMaxClientWaitSecs;
            const auto now = std::chrono::steady_clock::now();
            p.wait_started = now;
            p.wait_secs = secs;
            p.wake_at = now + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                                  std::chrono::duration<double>(secs));
            log::write("exec: bridge wait %s %.4fs", p.chunk.c_str(), secs);
            park(ParkedJob::Wait::Timer);
            return;
        }

        if (op == "httpget") {
            const std::string third = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (p.http_active && third == "next") {
                ++p.bridge_rounds;
                const int d = deliver_http();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                reset_http();
                continue;
            }
            ++p.bridge_rounds;
            ++p.bridge_ops;
            p.http_active = false;
            p.http_body.clear();
            p.http_off = 0;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            std::string body, err;
            const HttpStatus hs = http_get(third, body, err);
            if (hs == HttpStatus::Parked) {
                log::write("exec: bridge httpget %s parked mid-request, will retry",
                           third.c_str());
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (hs != HttpStatus::Ok) {
                log::write("exec: bridge httpget %s failed: %s", third.c_str(), err.c_str());
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (!luau::push_string(thread, "fail", 4) || !push_text(err)) break;
                if (resume_pushed(2)) return;
                continue;
            }
            log::write("exec: bridge httpget %s -> %zu bytes", third.c_str(), body.size());
            p.http_body = std::move(body);
            p.http_off = 0;
            p.http_active = true;
            const int d = deliver_http();
            if (d == 1) return;
            if (d == 2) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (d == 3) break;
            reset_http();
            continue;
        }

        if (op == "request") {
            const std::string third = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (p.request_active && third == "hnext") {
                ++p.bridge_rounds;
                const int d = deliver_headers();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                reset_http();
                continue;
            }
            if (p.request_active && third == "next") {
                ++p.bridge_rounds;
                const int d = deliver_http();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                if (!p.http_active) p.request_active = false;
                reset_http();
                continue;
            }
            ++p.bridge_rounds;
            ++p.bridge_ops;
            p.request_active = false;
            p.http_active = false;
            p.http_body.clear();
            p.http_off = 0;
            p.resp_headers.clear();
            p.resp_headers_off = 0;
            p.resp_status = 0;
            p.resp_status_text.clear();
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            const std::string url = n >= 3 ? luau::to_string(thread, 3) : std::string();
            const std::string method = n >= 4 ? luau::to_string(thread, 4) : std::string("GET");
            const std::string headers = n >= 5 ? luau::to_string(thread, 5) : std::string();
            const std::string reqbody = n >= 6 ? luau::to_string(thread, 6) : std::string();
            HttpResult resp;
            std::string err;
            const HttpStatus hs = http_request(url, method, headers, reqbody, resp, err);
            if (hs == HttpStatus::Parked) {
                log::write("exec: bridge request %s %s parked mid-request, will retry",
                           method.c_str(), url.c_str());
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (hs != HttpStatus::Ok) {
                log::write("exec: bridge request %s %s failed: %s", method.c_str(), url.c_str(),
                           err.c_str());
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (!luau::push_string(thread, "fail", 4) || !push_text(err)) break;
                if (resume_pushed(2)) return;
                reset_http();
                continue;
            }
            log::write("exec: bridge request %s %s -> %d (%zu body bytes, %zu header bytes)",
                       method.c_str(), url.c_str(), resp.status, resp.body.size(),
                       resp.headers.size());
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            p.resp_status = resp.status;
            p.resp_status_text = resp.status_text;
            p.resp_headers = std::move(resp.headers);
            p.resp_headers_off = 0;
            p.http_body = std::move(resp.body);
            p.http_off = 0;
            p.http_active = true;
            p.request_active = true;
            if (!luau::push_string(thread, "head", 4) ||
                !luau::push_number(thread, static_cast<double>(p.resp_status)) ||
                !push_text(p.resp_status_text)) {
                p.request_active = false;
                p.http_active = false;
                break;
            }
            if (resume_pushed(3)) return;
            reset_http();
            continue;
        }

        if (op == "native") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string name = n >= 3 ? luau::to_string(thread, 3) : std::string();
            const int nargs = n >= 4 ? n - 3 : 0;
            int pushed = luau::native_call(thread, name.c_str(), 4, nargs);
            if (pushed < 0) {
                log::write("exec: bridge native %s failed (args=%d)", name.c_str(), nargs);
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 4)) break;
                if (!luau::push_nil(thread)) break;
                pushed = 1;
            }
            if (resume_pushed(pushed)) return;
            reset_http();
            continue;
        }

        // Clipboard: setclipboard(text) / getclipboard(). Win32 clipboard
        // (CF_UNICODETEXT) with UTF-8 <-> UTF-16 conversion.
        if (op == "clip") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string text = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 4)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            bool okc = false;
            std::wstring w;
            if (utf8_to_wide_str(text, w)) {
                if (OpenClipboard(nullptr)) {
                    EmptyClipboard();
                    const size_t bytes = (w.size() + 1) * sizeof(wchar_t);
                    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
                    if (h) {
                        void* dst = GlobalLock(h);
                        if (dst) {
                            std::memcpy(dst, w.c_str(), bytes);
                            GlobalUnlock(h);
                            if (SetClipboardData(CF_UNICODETEXT, h)) okc = true;
                        }
                        if (!okc) GlobalFree(h);
                    }
                    CloseClipboard();
                }
            }
            if (!luau::push_bool(thread, okc)) break;
            if (resume_pushed(1)) return;
            reset_http();
            continue;
        }

        if (op == "clipget") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 4)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            bool have = false;
            std::string u8;
            if (IsClipboardFormatAvailable(CF_UNICODETEXT) && OpenClipboard(nullptr)) {
                HANDLE h = GetClipboardData(CF_UNICODETEXT);
                if (h) {
                    const wchar_t* src = static_cast<const wchar_t*>(GlobalLock(h));
                    if (src) {
                        std::wstring w(src);
                        have = wide_to_utf8_str(w, u8);
                    }
                    GlobalUnlock(h);
                }
                CloseClipboard();
            }
            bool pushed;
            if (have) {
                pushed = luau::push_bool(thread, true) && push_text(u8);
            } else {
                pushed = luau::push_bool(thread, false) && luau::push_nil(thread);
            }
            if (!pushed) break;
            if (resume_pushed(2)) return;
            reset_http();
            continue;
        }

        // SHA-256 hex digest for syn.crypt.hash / syn.crypt (advapi32).
        if (op == "hash") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string data = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 4)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            const std::string hex = sha256_hex(data);
            bool pushed;
            if (!hex.empty()) {
                pushed = luau::push_string(thread, hex);
            } else {
                pushed = luau::push_nil(thread);
            }
            if (!pushed) break;
            if (resume_pushed(1)) return;
            reset_http();
            continue;
        }

        // queue_on_teleport(code): persist the chunk to data_dir\queue.luau;
        // run_queued() picks it up after the next bind/env install.
        if (op == "queue") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string sub = n >= 3 ? luau::to_string(thread, 3) : std::string();
            const std::string code = n >= 4 ? luau::to_string(thread, 4) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 4)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            bool okq = false;
            std::error_code ec;
            const std::filesystem::path q =
                std::filesystem::path(cfg::data_dir()) / L"queue.luau";
            if (sub == "set") {
                if (!code.empty()) {
                    std::ofstream f(q, std::ios::binary | std::ios::trunc);
                    if (f) {
                        f.write(code.data(), static_cast<std::streamsize>(code.size()));
                        okq = f.good();
                    }
                }
                if (okq) {
                    log::write("exec: queue_on_teleport cached %zu bytes", code.size());
                }
            } else if (sub == "clear") {
                std::filesystem::remove(q, ec);
                okq = true;
            }
            if (!luau::push_bool(thread, okq)) break;
            if (resume_pushed(1)) return;
            reset_http();
            continue;
        }

        // Synthetic input for keypress/mouse1click/mousemoverel & friends.
        // SendInput delivers to the foreground window only, so a click lands
        // on the Roblox window only while it has focus.
        if (op == "input") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string kind = n >= 3 ? luau::to_string(thread, 3) : std::string();
            auto arg_num = [&](int idx, double dflt) {
                double v = dflt;
                if (n >= idx && luau::read_number(thread, idx, v)) return v;
                return dflt;
            };
            auto ext_flag = [](WORD vk) -> DWORD {
                switch (vk) {
                    case VK_INSERT: case VK_DELETE: case VK_HOME: case VK_END:
                    case VK_PRIOR: case VK_NEXT: case VK_LEFT: case VK_RIGHT:
                    case VK_UP: case VK_DOWN: case VK_RCONTROL: case VK_RMENU:
                    case VK_DIVIDE: case VK_NUMLOCK: case VK_LWIN: case VK_RWIN:
                    case VK_APPS: case VK_SNAPSHOT:
                        return KEYEVENTF_EXTENDEDKEY;
                    default:
                        return 0;
                }
            };
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 6)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            bool okr = false;
            if (kind == "active") {
                HWND fg = GetForegroundWindow();
                DWORD fpid = 0;
                if (fg) GetWindowThreadProcessId(fg, &fpid);
                okr = fpid == GetCurrentProcessId();
            } else if (kind == "iskeydown") {
                const int vk = static_cast<int>(arg_num(4, 0));
                okr = vk > 0 && (GetAsyncKeyState(vk) & 0x8000) != 0;
            } else if (kind == "keydown" || kind == "keyup") {
                const WORD vk = static_cast<WORD>(arg_num(4, 0));
                INPUT in{};
                in.type = INPUT_KEYBOARD;
                in.ki.wVk = vk;
                in.ki.wScan = static_cast<WORD>(MapVirtualKeyW(vk, MAPVK_VK_TO_VSC));
                in.ki.dwFlags = (kind == "keyup" ? KEYEVENTF_KEYUP : 0) | ext_flag(vk);
                okr = SendInput(1, &in, sizeof(in)) == 1;
            } else if (kind == "mouse") {
                const std::string btn = n >= 4 ? luau::to_string(thread, 4) : std::string();
                const std::string dir = n >= 5 ? luau::to_string(thread, 5) : std::string();
                DWORD down = MOUSEEVENTF_LEFTDOWN, up = MOUSEEVENTF_LEFTUP;
                if (btn == "right") {
                    down = MOUSEEVENTF_RIGHTDOWN;
                    up = MOUSEEVENTF_RIGHTUP;
                } else if (btn == "middle") {
                    down = MOUSEEVENTF_MIDDLEDOWN;
                    up = MOUSEEVENTF_MIDDLEUP;
                }
                INPUT in{};
                in.type = INPUT_MOUSE;
                in.mi.dwFlags = dir == "up" ? up : down;
                okr = SendInput(1, &in, sizeof(in)) == 1;
            } else if (kind == "moverel") {
                INPUT in{};
                in.type = INPUT_MOUSE;
                in.mi.dx = static_cast<LONG>(arg_num(4, 0));
                in.mi.dy = static_cast<LONG>(arg_num(5, 0));
                in.mi.dwFlags = MOUSEEVENTF_MOVE;
                okr = SendInput(1, &in, sizeof(in)) == 1;
            } else if (kind == "moveabs") {
                const int sw = GetSystemMetrics(SM_CXSCREEN);
                const int sh = GetSystemMetrics(SM_CYSCREEN);
                INPUT in{};
                in.type = INPUT_MOUSE;
                in.mi.dx = static_cast<LONG>(arg_num(4, 0) * 65535.0 / (sw > 1 ? sw - 1 : 1));
                in.mi.dy = static_cast<LONG>(arg_num(5, 0) * 65535.0 / (sh > 1 ? sh - 1 : 1));
                in.mi.dwFlags = MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE;
                okr = SendInput(1, &in, sizeof(in)) == 1;
            } else if (kind == "scroll") {
                INPUT in{};
                in.type = INPUT_MOUSE;
                in.mi.mouseData = static_cast<DWORD>(static_cast<int>(arg_num(4, 0) * WHEEL_DELTA));
                in.mi.dwFlags = MOUSEEVENTF_WHEEL;
                okr = SendInput(1, &in, sizeof(in)) == 1;
            }
            if (!luau::push_bool(thread, okr)) break;
            if (resume_pushed(1)) return;
            reset_http();
            continue;
        }

        if (op == "fs") {
            const std::string sub = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (sub == "next" && p.fs_active && p.http_active) {
                ++p.bridge_rounds;
                const int d = deliver_http();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                reset_http();
                continue;
            }
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string path = n >= 4 ? luau::to_string(thread, 4) : std::string();

            // Replay of a mutating op across a park: answer from the cache so
            // write/append/delete cannot execute twice for one yield.
            if (p.fs_done_valid && p.fs_done_op == sub && p.fs_done_path == path) {
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                bool pushed = luau::push_bool(thread, p.fs_done_result);
                if (pushed && !p.fs_done_result) {
                    pushed = push_text(p.fs_done_err.empty() ? "fs operation failed"
                                                             : p.fs_done_err);
                }
                if (!pushed) break;
                if (resume_pushed(p.fs_done_result ? 1 : 2)) return;
                p.fs_done_valid = false;
                reset_http();
                continue;
            }
            p.fs_done_valid = false;

            std::string err;
            bool result = false;
            const bool mutating = sub == "write" || sub == "append" || sub == "delfile" ||
                                  sub == "delfolder" || sub == "makefolder";
            if (sub == "write" || sub == "append") {
                const std::string data = n >= 5 ? luau::to_string(thread, 5) : std::string();
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                result = sub == "write" ? fsbridge::write_file(path, data, err)
                                        : fsbridge::append_file(path, data, err);
            } else if (sub == "delfile") {
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                result = fsbridge::delete_file(path, err);
            } else if (sub == "delfolder") {
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                result = fsbridge::delete_folder(path, err);
            } else if (sub == "makefolder") {
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                result = fsbridge::make_folder(path, err);
            } else if (sub == "isfile" || sub == "isfolder") {
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                result = false;
                if (sub == "isfile")
                    fsbridge::is_file(path, result, err);
                else
                    fsbridge::is_folder(path, result, err);
                // A stat never errors the wrapper: false is the answer.
                err.clear();
            } else if (sub == "read" || sub == "list") {
                std::string body;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                bool ok = false;
                if (sub == "read") {
                    ok = fsbridge::read_file(path, body, err);
                } else {
                    std::vector<std::string> items;
                    ok = fsbridge::list_dir(path, items, err);
                    if (ok) {
                        for (size_t i = 0; i < items.size(); ++i) {
                            if (i) body.push_back('\n');
                            body += items[i];
                        }
                    }
                }
                if (!ok) {
                    if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                    if (park_requested()) {
                        park(ParkedJob::Wait::BridgeOp);
                        return;
                    }
                    if (!luau::push_string(thread, "err", 3) ||
                        !push_text(err.empty() ? "fs read failed" : err))
                        break;
                    if (resume_pushed(2)) return;
                    reset_http();
                    continue;
                }
                if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                p.http_body = std::move(body);
                p.http_off = 0;
                p.http_active = true;
                p.fs_active = true;
                p.fs_kind = sub;
                const int d = deliver_http();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                reset_http();
                continue;
            } else {
                err = "unknown fs op";
                log::write("exec: bridge fs unknown op '%s'", sub.c_str());
            }

            // Cache the answer before the push; a park between here and the
            // resume replays this result instead of repeating the mutation.
            p.fs_done_valid = mutating || sub == "isfile" || sub == "isfolder";
            p.fs_done_op = sub;
            p.fs_done_path = path;
            p.fs_done_result = result;
            p.fs_done_err = err;
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) {
                p.fs_done_valid = false;
                break;
            }
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            bool pushed = luau::push_bool(thread, result);
            if (pushed && !result) {
                pushed = push_text(err.empty() ? "fs operation failed" : err);
            }
            if (!pushed) {
                p.fs_done_valid = false;
                break;
            }
            if (resume_pushed(result ? 1 : 2)) return;
            p.fs_done_valid = false;
            reset_http();
            continue;
        }

        if (op == "identity") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string sub = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (sub == "get") {
                int level = identity::read(thread);
                if (level < 0) level = identity::current();
                if (!luau::push_number(thread, static_cast<double>(level))) break;
                if (resume_pushed(1)) return;
                reset_http();
                continue;
            }
            if (sub == "set") {
                double dv = 0.0;
                int level = -1;
                if (n >= 4 && luau::read_number(thread, 4, dv)) {
                    if (dv >= 0.0 && dv <= 13.0 &&
                        dv == static_cast<double>(static_cast<int>(dv)))
                        level = static_cast<int>(dv);
                }
                bool ok = false;
                std::string err;
                if (level < 0 || !idcaps::valid_identity(level)) {
                    err = "setthreadidentity: level must be an integer 0..13";
                } else {
                    ok = identity::apply(thread, level);
                    if (!ok) {
                        err = "setthreadidentity: identity record write failed";
                    } else {
                        const uint64_t mask = idcaps::mask_for_identity(level);
                        g_full_caps_mask = mask;
                        uint64_t p10 = 0;
                        if (mem::read(reinterpret_cast<uintptr_t>(thread) + 0x10, p10) && p10) {
                            mem::write(static_cast<uintptr_t>(p10) + 0x80, mask);
                        }
                        log::write("exec: setthreadidentity %s -> %d mask=%llx",
                                   p.chunk.c_str(), level, (unsigned long long)mask);
                    }
                }
                bool pushed = luau::push_bool(thread, ok);
                if (pushed && !ok) pushed = push_text(err);
                if (!pushed) break;
                if (resume_pushed(ok ? 1 : 2)) return;
                reset_http();
                continue;
            }
            if (!luau::push_nil(thread) || !push_text("identity: unknown op")) break;
            if (resume_pushed(2)) return;
            reset_http();
            continue;
        }

        if (op == "asset") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string rel = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            std::wstring src;
            std::wstring url;
            std::string err;
            bool ok = false;
            if (rel.empty()) {
                err = "getcustomasset: path is empty";
            } else {
                // Workspace-relative first; an absolute path is passed through
                // so a caller can publish any readable file it named.
                std::filesystem::path resolved;
                std::string rerr;
                if (fsbridge::resolve(rel, resolved, rerr)) {
                    ok = content::publish(resolved.wstring(), url, err);
                } else if (!utf8_to_wide_str(rel, src) || src.empty()) {
                    err = "getcustomasset: path is not UTF-8";
                } else if (std::filesystem::path(src).is_absolute()) {
                    ok = content::publish(src, url, err);
                } else {
                    err = rerr.empty() ? "getcustomasset: path escapes workspace" : rerr;
                }
                if (!ok && err.empty()) err = "getcustomasset: publish failed";
            }
            std::string u8;
            if (ok) wide_to_utf8_str(url, u8);
            bool pushed = ok ? (luau::push_string(thread, u8) && luau::push_nil(thread))
                             : (luau::push_nil(thread) && push_text(err));
            if (!pushed) break;
            log::write("exec: getcustomasset %s -> %s (%s)", rel.c_str(),
                       ok ? u8.c_str() : "fail", ok ? "ok" : err.c_str());
            if (resume_pushed(2)) return;
            reset_http();
            continue;
        }

        // game:GetObjects("rbxassetid://<id>"): download the asset model and
        // publish it into the client content folder for LoadLocalAsset.
        if (op == "getobjects") {
            ++p.bridge_rounds;
            ++p.bridge_ops;
            const std::string id = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            std::wstring url_w;
            std::string err;
            const HttpStatus hs = fetch_asset_model(id, url_w, err);
            if (hs == HttpStatus::Parked) {
                log::write("exec: bridge getobjects %s parked mid-request, will retry", id.c_str());
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (park_requested()) {
                park(ParkedJob::Wait::BridgeOp);
                return;
            }
            if (hs != HttpStatus::Ok) {
                log::write("exec: bridge getobjects %s failed: %s", id.c_str(), err.c_str());
                if (!luau::push_bool(thread, false) ||
                    !push_text(err.empty() ? "getobjects failed" : err))
                    break;
            } else {
                std::string url8;
                wide_to_utf8_str(url_w, url8);
                log::write("exec: bridge getobjects %s -> %s", id.c_str(), url8.c_str());
                if (!luau::push_bool(thread, true) || !push_text(url8)) break;
            }
            if (resume_pushed(2)) return;
            reset_http();
            continue;
        }

        if (op == "ws") {
            const std::string sub = n >= 3 ? luau::to_string(thread, 3) : std::string();
            if (sub == "next" && p.fs_active && p.http_active && p.fs_kind == "wsmsg") {
                ++p.bridge_rounds;
                const int d = deliver_http();
                if (d == 1) return;
                if (d == 2) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                if (d == 3) break;
                reset_http();
                continue;
            }
            ++p.bridge_rounds;
            ++p.bridge_ops;
            if (luau::lua_checkstack && !luau::lua_checkstack(thread, 8)) break;
            if (sub == "connect") {
                const std::string url = n >= 4 ? luau::to_string(thread, 4) : std::string();
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                std::string err;
                auto sock = ws::Socket::connect(url, err);
                if (!sock) {
                    log::write("exec: ws connect %s failed: %s", url.c_str(), err.c_str());
                    if (!luau::push_nil(thread) ||
                        !push_text(err.empty() ? "connect failed" : err))
                        break;
                    if (resume_pushed(2)) return;
                    reset_http();
                    continue;
                }
                const int handle = ws_next_++;
                ws_sockets_[handle] = sock;
                log::write("exec: ws connect %s -> handle %d", url.c_str(), handle);
                if (!luau::push_number(thread, static_cast<double>(handle)) ||
                    !luau::push_nil(thread))
                    break;
                if (resume_pushed(2)) return;
                reset_http();
                continue;
            }
            double hv = 0.0;
            const int handle =
                (n >= 4 && luau::read_number(thread, 4, hv)) ? static_cast<int>(hv) : -1;
            auto it = ws_sockets_.find(handle);
            if (sub == "send") {
                const std::string data = n >= 5 ? luau::to_string(thread, 5) : std::string();
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                bool ok = false;
                std::string err;
                if (it == ws_sockets_.end())
                    err = "WebSocket:Send: closed socket";
                else
                    ok = it->second->send_text(data, err);
                bool pushed = luau::push_bool(thread, ok);
                if (pushed && !ok) pushed = push_text(err.empty() ? "send failed" : err);
                if (!pushed) break;
                if (resume_pushed(ok ? 1 : 2)) return;
                reset_http();
                continue;
            }
            if (sub == "close") {
                double codev = 1000.0;
                if (n >= 5) luau::read_number(thread, 5, codev);
                const std::string reason = n >= 6 ? luau::to_string(thread, 6) : std::string();
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                bool ok = false;
                std::string err;
                if (it == ws_sockets_.end())
                    err = "WebSocket:Close: closed socket";
                else
                    ok = it->second->close(static_cast<int>(codev), reason, err);
                if (it != ws_sockets_.end() && ok) ws_sockets_.erase(it);
                bool pushed = luau::push_bool(thread, ok);
                if (pushed && !ok) pushed = push_text(err.empty() ? "close failed" : err);
                if (!pushed) break;
                if (resume_pushed(ok ? 1 : 2)) return;
                reset_http();
                continue;
            }
            if (sub == "poll") {
                if (park_requested()) {
                    park(ParkedJob::Wait::BridgeOp);
                    return;
                }
                // A cached event means this poll is a parked replay; do not pop
                // another event from the socket.
                if (!p.ws_ev_valid) {
                    p.ws_ev_kind = 0;
                    p.ws_ev_data.clear();
                    p.ws_ev_code = 0;
                    if (it != ws_sockets_.end()) {
                        ws::Event ev;
                        if (it->second->poll(ev)) {
                            if (ev.kind == ws::Event::Kind::Message) {
                                p.ws_ev_kind = 1;
                                p.ws_ev_data = std::move(ev.data);
                            } else if (ev.kind == ws::Event::Kind::Closed) {
                                p.ws_ev_kind = 2;
                                p.ws_ev_code = ev.code;
                                p.ws_ev_data = std::move(ev.data);
                            } else {
                                p.ws_ev_kind = 3;
                                p.ws_ev_data = std::move(ev.data);
                            }
                        }
                    }
                    p.ws_ev_valid = true;
                }
                if (p.ws_ev_kind == 0) {
                    if (!luau::push_string(thread, "none", 4)) break;
                    if (resume_pushed(1)) return;
                    p.ws_ev_valid = false;
                    reset_http();
                    continue;
                }
                if (p.ws_ev_kind == 1) {
                    p.http_body = p.ws_ev_data;
                    p.http_off = 0;
                    p.http_active = true;
                    p.fs_active = true;
                    p.fs_kind = "wsmsg";
                    size_t len = p.http_body.size();
                    if (http_raw_slices) {
                        if (len > luau::kPushChunkMax) len = luau::kPushChunkMax;
                        if (!luau::push_string(thread, "message", 7) ||
                            !luau::push_string(thread, p.http_body.data(), len))
                            break;
                    } else {
                        if (len > 360) len = 360;
                        std::string enc;
                        b64_encode(p.http_body.data(), len, enc);
                        if (!luau::push_string(thread, "message64", 9) ||
                            !luau::push_string(thread, enc.data(), enc.size()))
                            break;
                    }
                    p.http_off = len;
                    if (resume_pushed(2)) return;
                    p.ws_ev_valid = false;
                    reset_http();
                    continue;
                }
                if (p.ws_ev_kind == 2) {
                    if (!luau::push_string(thread, "closed", 6) ||
                        !luau::push_number(thread, static_cast<double>(p.ws_ev_code)) ||
                        !push_text(p.ws_ev_data))
                        break;
                    if (it != ws_sockets_.end()) ws_sockets_.erase(it);
                    if (resume_pushed(3)) return;
                    p.ws_ev_valid = false;
                    reset_http();
                    continue;
                }
                if (!luau::push_string(thread, "error", 5) || !push_text(p.ws_ev_data)) break;
                if (it != ws_sockets_.end()) ws_sockets_.erase(it);
                if (resume_pushed(2)) return;
                p.ws_ev_valid = false;
                reset_http();
                continue;
            }
            log::write("exec: bridge ws unknown op '%s'", sub.c_str());
            if (!luau::push_nil(thread) || !push_text("ws: unknown op")) break;
            if (resume_pushed(2)) return;
            reset_http();
            continue;
        }

        break;
    }

    complete();
}

void Executor::collect_pending(lua_State* main) {
    std::unique_lock collect_lock(drain_mu_, std::try_to_lock);
    if (!collect_lock.owns_lock()) return;

    std::vector<Pending> finished;

    {
        std::lock_guard lk(pending_mu_);
        for (auto it = pending_.begin(); it != pending_.end();) {
            luau::lua_rawgeti(main, luau::REGISTRYINDEX, it->ref);
            lua_State* T = luau::lua_tothread ? luau::lua_tothread(main, -1) : nullptr;
            if (!T) {
                luau::lua_settop(main, -2);
                luau::lua_unref(main, it->ref);
                it = pending_.erase(it);
                continue;
            }

            int st = luau::lua_status(T);
            if (st == kLuaYield) {
                luau::lua_settop(main, -2);
                ++it;
                continue;
            }

            Result r;
            if (st == kLuaOK) {
                r.ok = true;
                r.returns = collect_results(T, 1);
            } else {
                r.error = take_error(T);
            }
            r.output = it->ctx ? it->ctx->output : std::string();

            luau::lua_settop(T, 0);
            luau::lua_settop(main, -2);
            luau::lua_unref(main, it->ref);

            Pending p = std::move(*it);
            p.result = std::move(r);
            finished.push_back(std::move(p));
            it = pending_.erase(it);
        }
    }

    for (auto& p : finished) {
        {
            CtxMap& c = ctx_map();
            std::lock_guard lk(c.mu);
            c.map.erase(p.thread);
        }
        if (p.done) p.done(std::move(p.result));
    }
}

void Executor::install_env(lua_State* main) {
    // One attempt per captured state. The prelude is fixed text, so a compile
    // error will not get better on retry; a runtime error is logged with the
    // message instead of being swallowed. The callback may fire after a park
    // (a later tick), so it logs directly rather than writing into a local
    // Result that would already be gone.
    env_installed_.store(true);
    const std::wstring ws_root =
        cfg_.workspace_dir.empty() ? (cfg::data_dir() + L"\\workspace") : cfg_.workspace_dir;
    fsbridge::set_root(ws_root);
    log::write("exec: workspace root %ls", ws_root.c_str());
    start_script(main, env_prelude(), "=rbxexec_env", [](Result r) {
        if (r.ok) {
            log::write("exec: lua environment surface installed (getgenv/getrenv/identifyexecutor/"
                       "getidentity/getthreadidentity/checkcaller/iscclosure/islclosure/"
                       "isexecutorclosure/newcclosure/debug.info/debug.getinfo/lz4/compareinstances/"
                       "loadstring/httpget)");
        } else {
            log::write("exec: lua environment surface failed: %s", r.error.c_str());
        }
    });
}

void Executor::drain(lua_State* main, bool game_thread) {
    if (!ready_.load()) return;
    if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;

    std::unique_lock drain_lock(drain_mu_, std::try_to_lock);
    if (!drain_lock.owns_lock()) return;
    // Re-check under the lock: a job can have parked between the first read
    // and the acquire, and no second job may start on the VM meanwhile.
    if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;

    // The surface is a Lua chunk, so it can only be installed where a chunk can
    // run: on the game thread, once, before the first job. On the public-API
    // path install_overrides already wrote the native surface; the prelude still
    // runs there because every definition is guarded by `if NAME == nil`.
    if (!env_installed_.load() && game_thread) {
        install_env(main);
        if (parked_pending_.load(std::memory_order_acquire) || park_requested()) return;
    }

    auto now = std::chrono::steady_clock::now();
    for (;;) {
        if (parked_pending_.load(std::memory_order_acquire) || park_requested()) break;
        Job job;
        bool have = false;
        {
            std::lock_guard lk(jobs_mu_);
            if (jobs_.empty()) break;

            if (game_thread) {
                job = std::move(jobs_.front());
                jobs_.pop_front();
                have = true;
            } else {
                auto it = std::find_if(jobs_.begin(), jobs_.end(), [&](const Job& j) {
                    return now - j.queued >= std::chrono::milliseconds(cfg_.fallback_ms);
                });
                if (it == jobs_.end()) break;
                job = std::move(*it);
                jobs_.erase(it);
                have = true;
                log::write("exec: off-thread fallback for %s (game thread idle)", job.chunk.c_str());
            }
        }
        if (!have) break;
        start_script(main, job.source, job.chunk, job.done);
        if (parked_pending_.load(std::memory_order_acquire) || park_requested()) break;
    }
}

void Executor::run_autoexec(lua_State* main) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(cfg_.autoexec_dir, ec)) return;

    auto make_done = [](const std::string& name) {
        return [name](Result r) {
            if (r.ok) {
                log::write("autoexec: %s ok%s", name.c_str(),
                           r.returns.empty() ? "" : (" -> " + r.returns).c_str());
            } else {
                log::write("autoexec: %s failed: %s", name.c_str(), r.error.c_str());
            }
        };
    };

    std::vector<fs::path> files;
    for (auto& e : fs::directory_iterator(cfg_.autoexec_dir, ec)) {
        if (!e.is_regular_file()) continue;
        if (e.path().extension() != L".lua") continue;
        files.push_back(e.path());
    }
    std::sort(files.begin(), files.end());

    for (size_t i = 0; i < files.size(); ++i) {
        std::string source;
        if (!read_text_file(files[i].wstring(), source)) {
            log::write("autoexec: cannot read %ls", files[i].c_str());
            continue;
        }
        std::string name = "@" + files[i].filename().string();
        log::write("autoexec: running %s", name.c_str());
        start_script(main, source, name, make_done(name));
        if (parked_pending_.load(std::memory_order_acquire) || park_requested()) {
            // The running file parked. Queue the remaining files so they still
            // execute, in order, after the parked job completes.
            auto now = std::chrono::steady_clock::now();
            std::lock_guard lk(jobs_mu_);
            for (size_t k = i + 1; k < files.size(); ++k) {
                std::string rest;
                if (!read_text_file(files[k].wstring(), rest)) {
                    log::write("autoexec: cannot read %ls", files[k].c_str());
                    continue;
                }
                std::string rname = "@" + files[k].filename().string();
                Job j;
                j.source = std::move(rest);
                j.chunk = rname;
                j.done = make_done(rname);
                j.queued = now;
                j.drop_on_swap = false;
                jobs_.push_back(std::move(j));
            }
            break;
        }
    }
}

// Runs a script cached by queue_on_teleport(). The bridge op wrote it to
// data_dir\queue.luau; the next bind (new state / install_env) picks it up
// after the autoexec delay, exactly once (file removed before running).
void Executor::run_queued(lua_State* main) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path q = fs::path(cfg::data_dir()) / L"queue.luau";
    if (!fs::exists(q, ec) || !fs::is_regular_file(q, ec)) return;
    std::string source;
    if (!read_text_file(q.wstring(), source)) {
        log::write("queue: cannot read %ls", q.c_str());
        return;
    }
    fs::remove(q, ec);
    if (source.empty()) return;
    log::write("queue: running queued teleport script (%zu bytes)", source.size());
    start_script(main, source, "=queue_on_teleport", [](Result r) {
        if (r.ok) {
            log::write("queue: ok%s", r.returns.empty() ? "" : (" -> " + r.returns).c_str());
        } else {
            log::write("queue: failed: %s", r.error.c_str());
        }
    });
}

int Executor::identity_level() const { return identity::current(); }

void Executor::set_callbacks_offset(int64_t offset) {
    cfg_.callbacks_postresume_offset = offset;
    log::write("exec: callbacks_postresume_offset = 0x%llx", (unsigned long long)offset);
}

void Executor::mark_ready(const char* why) {
    if (ready_.load()) return;
    ready_ = true;
    ready_at_ = std::chrono::steady_clock::now();
    log::write("exec: ready (%s)", why ? why : "caller asserted");
}

void Executor::set_identity(int level) {
    cfg_.identity = level;
    identity::configure(level, cfg_.identity_offset, cfg_.capabilities_offset, cfg_.capabilities);
    log::write("exec: identity level set to %d", level);
}

void Executor::dump_state() {
    if (!main_) {
        log::write("exec: no state to dump");
        return;
    }
    identity::dump(main_, cfg::data_dir() + L"\\state.bin");
}

}  // namespace rbx::core
