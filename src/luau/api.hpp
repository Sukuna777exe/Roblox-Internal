// file: src/luau/api.hpp â€” dynamic binding of the Luau C API (no static Luau dependency)
// rbxexec — author: ＳＵＫＵＮＡ
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

#include "common/config.hpp"
#include "common/scan.hpp"

namespace rbx::luau {

using lua_State = void;
using lua_CFunction = int (*)(lua_State*);
using lua_Continuation = int (*)(lua_State*, int);
using lua_Alloc = void* (*)(void* ud, void* ptr, size_t osize, size_t nsize);

#define RBX_CALL __cdecl

// luau_load is 0x200D1B0 in 0.751.0.7511602 (0x200D170 in 0.751.0.7511594;
// 0x200D0D0 in 0.751.0.7511591; the whole 0x200xxxx Luau code region shifted
// +0x40 from 1594 to 1602: proto_set_caps 0x2009580 -> 0x20095C0, capability
// getter 0x2009630 -> 0x2009670, prologue bytes matched 24/24 and 0x200D1B0 is
// preceded by CC CC padding, its cmp at +0x67 and compare anchor at +0x77 still
// target image+0x6BC2388). Verified shape in IDA against the 0.751 memory image:
//   0x2150CD5  a live call site:  xor r9d,r9d / mov r8,rdi (chunkname)
//                                / lea rdx,[rbp+0xB0] (16-byte {data,size})
//                                / mov rcx,rbx (lua_State*) / call luau_load
//                                / test eax,eax / jne <error path>
//   0x7FF71D07F031 the tail of the function (0xCC filler run).
//   the body stores [rdx] -> LoadContext+0x30, [rdx+8] -> +0x38, r8 -> +0x28,
//   r9d -> +0x40, and pushes the compiled closure with tag 7.
// So the ABI is (L, const {data,size}*, const char* chunkname, int env) and the
// return value is 0 on success. No container, no signature check.
using Pfunc = int (*)(lua_State*, void*);

// lua_State field offsets for THIS build (0.751.0.7511594; layout unchanged
// from 0.751.0.7511591). Every one of them is
// read out of the client's own instructions, not borrowed from a neighbouring
// version:
//
//   lua_checkstack 0x24C1280 (0.7511591: 0x24C0F40, +0x340):
//       4c 8b 41 18        mov  r8,  [rcx+0x18]     <- top
//       48 2b 41 30        sub  rax, [rcx+0x30]     <- base
//       48 8b 49 28        mov  rcx, [rcx+0x28]     <- stack_last
//   lua_pushthread 0x24C2710 compares [g+0x1E8] against L (global->mainthread).
//
// The previous table (top 0x38 / base 0x20 / global 0x18 / gt 0x68) was the
// 0.750 layout and is wrong in every field, which is why C-API-free reads of the
// live stack returned garbage.
constexpr uintptr_t kGlobalOffset = 0x20;
constexpr uintptr_t kBaseOffset = 0x30;
constexpr uintptr_t kCiOffset = 0x40;
constexpr uintptr_t kTopOffset = 0x18;
constexpr uintptr_t kGtOffset = 0x70;  // lua_State::gt (luaB_cocreate copies parent +0x70 -> child +0x70)

// Remaining 0.751 lua_State fields read by the scheduler's park interrupt
// (armed only in dance mode on the live client, never on the stock 0.750
// harness): status byte +0x03 (LUA_YIELD = 1), nCcalls uint16 +0x58,
// baseCcalls uint16 +0x5A, verified from the 0.751 capmem dump.
constexpr uintptr_t kStatusOffset = 0x03;
constexpr uintptr_t kNCcallsOffset = 0x58;
constexpr uintptr_t kBaseCcallsOffset = 0x5A;

// 0.751.0.7511602 RVAs (0.751.0.7511594 = these minus 0x40 for the
// 0x24C/0x24D/0x24E/0x254/0x255/0x200 regions; the PoolAccessor 0x8840 is
// unchanged). Every value below is byte-verified in the 1602 in-process dump
// against the 1594 image prologues (24/24 or 23/24 where a rel32 call/data
// displacement moved) and overridable through [functions] in executor.ini.
// Verified: rawrunprotected and resume thunks read straight out of the client
// (lua_resume's body calls 0x24C71E0; lua_resume at 0x24CCB70).
constexpr uintptr_t kRvaNewThread = 0x2542DE0;     // luaB_cocreate (coroutine lib table)
constexpr uintptr_t kRvaLoadCore = 0x200D1B0;      // luau_load(L, {data,size}*, chunkname, env)
constexpr uintptr_t kRvaRawProtected = 0x24C71E0;  // luaD_rawrunprotected (verified, CC-padded)
constexpr uintptr_t kRvaResume = 0x24CCB70;        // lua_resume(L, from, narg)
constexpr uintptr_t kRvaCheckstack = 0x24C12C0;    // lua_checkstack (verified)
// Proto::setCapabilities(proto, mask_ptr): encodes (proto+0x70) -= mask_ptr on
// this Proto and every nested Proto in proto->p. The capability getter
// 0x2009670 (1594: 0x2009630) reads [proto+0x70] as target = (proto+0x70) -
// stored and ANDs the thread's default mask with [target]; the self-sentinel
// (stored == proto+0x70) falls back to a static word, which is 0 in the live
// client.
constexpr uintptr_t kRvaProtoSetCaps = 0x20095C0;
constexpr uintptr_t kRvaCapsGetter = 0x2009670;    // caps(L) getter (1594: 0x2009630)
// Per-OS-thread pool singleton: 0x8840(descriptor*, init) returns the thread's
// slot record. Unchanged at 0x8840 in 1602 (24/24 bytes at the same RVA). The
// descriptor pointer slot moved with the data section (+0x100): 1594 held the
// identity pool descriptor at 0x8A92608 (92 call sites), 1602 at 0x8A92708
// (112 call sites); 0x8A91308->0x8A91408 and 0x8AD0D48->0x8AD0E48 took the
// same +0x100, so 0x8A92608 in 1602 is a different pool's slot.
constexpr uintptr_t kRvaPoolAccessor = 0x8840;
constexpr uintptr_t kRvaPoolDescSlot = 0x8A92708;  // qword -> descriptor VA
constexpr uintptr_t kRvaTolstring = 0x24D2F40;     // lua_tolstring (0.751.1602)

// Remaining 0.751 lua_* entry points. These are the raw-stack layer the client
// path runs on: a shipping client publishes no C API, so every one of these is
// an address read out of its own instructions. Only RVAs verified against the
// 0.751 image belong here; an unverified slot stays unbound (null) so callers
// fall back to raw TValue writes instead of jumping into the middle of some
// other function.
constexpr uintptr_t kRvaReplace = 0x24C1C70;       // lua_replace
constexpr uintptr_t kRvaRef = 0x24C5B60;           // lua_ref(L, idx) -> int
constexpr uintptr_t kRvaUnref = 0x24C5CA0;         // lua_unref(L, ref)
constexpr uintptr_t kRvaTypename = 0x24C1E20;      // lua_typename(L, tag)
constexpr uintptr_t kRvaIsNumber = 0x24C1E40;      // lua_isnumber(L, idx)
constexpr uintptr_t kRvaIsString = 0x24C1EC0;      // lua_isstring(L, idx)
constexpr uintptr_t kRvaPushInteger = 0x24C24A0;   // lua_pushinteger(L, int)
constexpr uintptr_t kRvaPushVector = 0x24C2580;    // lua_pushvector(L, x, y, z)  [vector-3 build]
constexpr uintptr_t kRvaPushVFString = 0x24C2610;  // lua_pushvfstring(L, fmt, char* va)
constexpr uintptr_t kRvaPushLightUd = 0x24C26E0;   // lua_pushlightuserdata(L, p)
constexpr uintptr_t kRvaSetFenv = 0x24C2910;       // lua_setfenv(L, idx) -> int
constexpr uintptr_t kRvaStatus = 0x24C4050;        // lua_status(L)
constexpr uintptr_t kRvaTableNew = 0x24C4DB0;      // luaH_new(L) -> Table*  (creates, does not push)
constexpr uintptr_t kRvaToIntegerX = 0x24C2240;    // lua_tointegerx(L, idx, int* ok)

// Mirrors Luau's lua_Callbacks (VM/include/lua.h) for the exported/harness
// path. Layout matters for the postresume/interrupt slots; [api]
// callbacks_postresume_offset overrides the harness default per build.
// Shipping 0.751 client layout (reordered, read from the image): preresume
// global+0x678, postresume +0x680, interrupt +0x688 (VM_INTERRUPT at
// 0x250748D loads [global+0x688]), useratom +0x690, userthread +0x6C8,
// onallocate +0x6D0. scheduler.cpp uses these absolute offsets when no
// exported accessor exists.
struct lua_Callbacks {
    void* userdata;
    void (*interrupt)(lua_State*, int);
    void (*panic)(lua_State*, int);
    void (*userthread)(lua_State*, lua_State*);
    int16_t (*useratom)(lua_State*, const char*, size_t);
    void (*userfinalizer)(lua_State*, lua_State*);
    void (*debugbreak)(lua_State*, void*);
    void (*debugstep)(lua_State*, void*);
    void (*debuginterrupt)(lua_State*, void*);
    void (*debugprotectederror)(lua_State*);
    void (*onallocate)(lua_State*, void*, size_t, size_t, uint8_t, int, int);
    void (*preresume)(lua_State*);
    void (*postresume)(lua_State*);
    void (*onfree)(lua_State*, void*);
};

// Resolved from lua_typename at runtime: type tag order depends on LUA_VECTOR_SIZE.
// A build with no symbol at all gets the order derived from the registry table's
// own tag, which the heap sweep reads directly.
struct Types {
    int nil = 0;
    int boolean = 1;
    int lightuserdata = 2;
    int number = 3;
    int vector = 4;   // live build is LUA_VECTOR_SIZE=3: vector sits at 4
    int string = 5;
    int table = 6;
    int function = 7;
    int userdata = 8;
    int thread = 9;
    bool resolved = false;
};

extern Types types;
extern int GLOBALSINDEX;
extern int REGISTRYINDEX;

extern lua_State* (RBX_CALL* lua_newstate)(lua_Alloc, void*);
extern lua_State* (RBX_CALL* lua_newthread)(lua_State*);
extern lua_State* (RBX_CALL* lua_mainthread)(lua_State*);
extern void (RBX_CALL* lua_close)(lua_State*);

extern int (RBX_CALL* lua_gettop)(lua_State*);
extern void (RBX_CALL* lua_settop)(lua_State*, int);
extern int (RBX_CALL* lua_type)(lua_State*, int);
extern const char* (RBX_CALL* lua_typename)(lua_State*, int);
extern const char* (RBX_CALL* lua_tolstring)(lua_State*, int, size_t*);
extern const char* (RBX_CALL* luaL_tolstring)(lua_State*, int, size_t*);
extern int (RBX_CALL* lua_toboolean)(lua_State*, int);
extern void* (RBX_CALL* lua_touserdata)(lua_State*, int);
extern lua_State* (RBX_CALL* lua_tothread)(lua_State*, int);
extern int (RBX_CALL* lua_isnumber)(lua_State*, int);
extern int (RBX_CALL* lua_isstring)(lua_State*, int);

extern void (RBX_CALL* lua_pushnil)(lua_State*);
extern void (RBX_CALL* lua_pushboolean)(lua_State*, int);
extern void (RBX_CALL* lua_pushinteger)(lua_State*, int);
extern void (RBX_CALL* lua_pushnumber)(lua_State*, double);
extern void (RBX_CALL* lua_pushvector)(lua_State*, float, float, float);
extern void (RBX_CALL* lua_pushlightuserdata)(lua_State*, void*);
extern void (RBX_CALL* lua_pushlstring)(lua_State*, const char*, size_t);
extern const char* (RBX_CALL* lua_pushfstring)(lua_State*, const char*, ...);
// 0.751 real ABI: rcx=L, rdx=fmt, r8=va_list pointer (Windows x64 va_list is a
// char* into the caller's vararg slot). luaO_pushvfstring formats into a 512-byte
// stack buffer (LUA_BUFFERSIZE) and truncates at 511 bytes, so payloads larger
// than kPushChunkMax must be pushed in slices.
extern const char* (RBX_CALL* lua_pushvfstring)(lua_State*, const char*, char*);
extern void (RBX_CALL* lua_pushvalue)(lua_State*, int);
extern void (RBX_CALL* lua_remove)(lua_State*, int);
extern void (RBX_CALL* lua_replace)(lua_State*, int);
extern int (RBX_CALL* lua_setfenv)(lua_State*, int);
extern void* (RBX_CALL* luaH_new)(lua_State*);
extern int (RBX_CALL* lua_tointegerx)(lua_State*, int, int*);
extern void (RBX_CALL* lua_pushcclosurek)(lua_State*, lua_CFunction, const char*, int,
                                          lua_Continuation);

extern int (RBX_CALL* lua_getfield)(lua_State*, int, const char*);
extern void (RBX_CALL* lua_setfield)(lua_State*, int, const char*);
extern int (RBX_CALL* lua_rawgeti)(lua_State*, int, int);
extern void (RBX_CALL* lua_rawseti)(lua_State*, int, int);
extern void (RBX_CALL* lua_createtable)(lua_State*, int, int);
extern int (RBX_CALL* lua_setmetatable)(lua_State*, int);
extern int (RBX_CALL* lua_next)(lua_State*, int);

extern int (RBX_CALL* lua_pcall)(lua_State*, int, int, int);
extern int (RBX_CALL* lua_resume)(lua_State*, lua_State*, int);
extern int (RBX_CALL* lua_status)(lua_State*);
extern int (RBX_CALL* lua_ref)(lua_State*, int);
extern int (RBX_CALL* lua_unref)(lua_State*, int);

extern int (RBX_CALL* luau_load)(lua_State*, const char*, const char*, size_t, int);
extern char* (RBX_CALL* luau_compile)(const char*, size_t, void*, size_t*);

// The execution path, in this build's real ABIs.
extern int (RBX_CALL* cocreate)(lua_State*);  // luaB_cocreate: pushes a thread, returns 1
extern void (RBX_CALL* proto_set_caps)(void* proto, const void* mask_ptr);  // 0x20095C0
extern int (RBX_CALL* luau_load_core)(lua_State*, const char* chunkname, const char* data,
                                      size_t size, int env);
extern int (RBX_CALL* rawrunprotected)(lua_State*, Pfunc, void*);
extern int (RBX_CALL* lua_checkstack)(lua_State*, int);

bool bind_core(const scan::Module& module, const cfg::Config& config, std::string& err);

// Pops n TValues off L via the confirmed top offset. Needed because lua_settop
// may be unbound (no exports on the shipping client) while luaL_tolstring is not.
void stack_pop(lua_State* L, int n = 1);

// Pushes a C string as a Lua string with whichever primitive this process has:
// lua_pushlstring when the C API is published, lua_pushvfstring("%s", va) on the
// client, where luaS_newlstr is not bound. Returns false when neither is
// available, when the payload carries an embedded NUL (a C-string formatter
// cannot represent one), or when the payload exceeds the 511-byte formatter
// buffer - longer payloads go through push_string_chunks.
constexpr size_t kPushChunkMax = 480;
bool push_string(lua_State* L, const char* s, size_t n);
bool push_string(lua_State* L, const std::string& s);

// Pushes a payload of any length as kPushChunkMax-byte slices, one per stack
// slot, so the bridge can hand a multi-megabyte string to a suspended coroutine
// as lua_resume arguments (the Lua side joins them with table.concat). The caller
// must have reserved room with lua_checkstack(L, n / kPushChunkMax + 2) first.
// Returns false on embedded NUL or a failed push; chunks_out gets the slot count.
bool push_string_chunks(lua_State* L, const char* s, size_t n, int& chunks_out);
bool push_string_chunks(lua_State* L, const std::string& s, int& chunks_out);

// Pushes nil (a raw zero TValue) on the client path where lua_pushnil is not
// bound; uses lua_pushnil when the public API provides it.
bool push_nil(lua_State* L);

// Pushes a Lua number (double at +0, number tag at +0xC on the client path)
// where lua_pushnumber is unbound; uses lua_pushnumber when the public API
// provides it. Used to hand task.wait its elapsed seconds on resume.
bool push_number(lua_State* L, double v);

// Pushes a Lua boolean (int32 0/1 at +0, boolean tag at +0xC on the client
// path) where lua_pushboolean is unbound; uses lua_pushboolean when the public
// API provides it. Used by the fs/identity bridge replies.
bool push_bool(lua_State* L, bool v);

// Reads a Lua number from `index` (raw TValue tag number, or a numeric string
// parsed with strtod). Used by the client bridge's wait op.
bool read_number(lua_State* L, int index, double& out);

// Copies the value at `index` onto the top: lua_pushvalue when bound, otherwise
// a raw 16-byte TValue copy through the confirmed top offset.
bool push_value(lua_State* L, int index);

// Pushes a fresh empty table: lua_createtable when bound, otherwise luaH_new
// (confirmed RVA) plus a hand-written {Table*, tag} TValue at L->top - the same
// mechanism push_globals already uses for L->gt.
bool push_table(lua_State* L);

// Absolute (base-relative, 1-based) index of the top slot, i.e. the form
// luau_load's env argument and lua_setfield take. Returns 0 when the frame does
// not describe one (base above top, or a misaligned frame), so a caller can
// refuse to pass an index it cannot prove.
int top_index(lua_State* L);

// Converts the top stack value to text and pops it. Returns "<empty>" for an
// empty stack; never touches an unbound function pointer. Reads the TValue
// directly, because this client exports no C API at all.
std::string read_last(lua_State* L);


// ---------------------------------------------------------------------------
// Batch 2: closure-object layer (0.751 heap layout, see docs/CLOSURE_RVE.md)
//
// A shipping client publishes no lua_pushcclosurek, so a C closure is built
// with the client's own allocator + header recipe, and an L closure is built
// with the client's own luaF_newLclosure (0x25522D0). Everything below is a
// raw struct write into a GC object, which is why every offset here is a named
// constant with the evidence in the doc rather than a magic number at the use
// site.
// ---------------------------------------------------------------------------
constexpr uintptr_t kRvaNewLClosure = 0x2552310;  // luaF_newLclosure(L,nup,env,Proto*)
constexpr uintptr_t kRvaAllocChunk = 0x254D3B0;   // page allocator (L, head, total, obj, count)
constexpr uintptr_t kRvaGcStep = 0x24E1D40;       // checkGC/step gate helper

constexpr uintptr_t kClosureEnv = 0x10;          // LuaTable* (C and L)
constexpr uintptr_t kClosureProto = 0x18;        // L: Proto*  / C: debugname TString*
constexpr uintptr_t kClosureCont = 0x20;         // C: continuation (self-pointer == null)
constexpr uintptr_t kClosureFn = 0x28;           // C: lua_CFunction
constexpr uintptr_t kClosureUprefs = 0x20;       // L: uprefs[0] (LUA_TUPVAL TValues)
constexpr uintptr_t kClosureUpvals = 0x30;       // C: upvals[0] (plain TValues)
constexpr uintptr_t kClosureStackSize = 0x03;
constexpr uintptr_t kClosurePreload = 0x04;
constexpr uintptr_t kClosureIsC = 0x05;
constexpr uintptr_t kClosureNup = 0x06;
constexpr uintptr_t kClosureGclist = 0x08;
constexpr uintptr_t kUpValV = 0x08;          // UpVal::v (points at stack cell or own value)
constexpr uint32_t kTagUpval = 15;           // LUA_TUPVAL in a TValue's tag dword
constexpr uintptr_t kTableLsizenode = 0x04;
constexpr uintptr_t kTableSafenEnv = 0x05;
constexpr uintptr_t kTableReadonly = 0x06;
constexpr uintptr_t kTableMetatable = 0x10;
constexpr uintptr_t kUserdataMt = 0x08;      // encoded field: stored = field_addr + mt
// 0.751.1602 RVAs verified against capmem1602.bin/insider.bin (1594 = -0x40;
// see docs/CLOSURE_RVE.md):
constexpr uintptr_t kRvaBarrierF = 0x24E2370;      // luaC_barrierf(L, GCObject* o, GCObject* v)
constexpr uintptr_t kRvaBarrierTable = 0x24E23A0;  // luaC_barriertable(L, LuaTable*, GCObject*)
constexpr uintptr_t kRvaReallyMark = 0x24DE890;    // reallymarkobject(global_State*, GCObject*)
constexpr uintptr_t kRvaSetReadonly = 0x2550040;   // lua_setreadonly(L, LuaTable*, bool)

// Pushes a clone of the closure behind the function TValue at `index`: a new
// GC closure object sharing the Proto/env (L) or copying f/env/cont/debugname/
// upvals (C). The clone is independent of later in-place morphs of the source.
bool push_clone(lua_State* L, int index);

// Pushes the closure's upvalue count (the header byte) for the function at
// `index`. Returns false when the value is not a function.
bool push_nups(lua_State* L, int index);

// In-place polymorph: rewrites the closure at `index` into an L closure that
// executes `wrapperIndex`'s Proto with env = the table at `envIndex`. A C
// target's nupvalues is forced to 0 first, because its upvals[] are plain
// TValues and the GC would read them as LUA_TUPVAL uprefs otherwise.
bool morph_hook(lua_State* L, int index, int wrapperIndex, int envIndex);

// GC page walk: pushes (count, env1 .. envN) for every distinct closure
// environment reachable from the client's page list. Each env is validated as
// a table before it is pushed. Returns the number of values pushed, or -1.
int push_envs(lua_State* L);

// Dispatches one Batch 2 native request from the suspended job thread. The
// args are already on L's stack at absolute indices argbase .. argbase+nargs-1.
// Pushes the results and returns how many; -1 when the request is malformed
// (an error string is pushed).
int native_call(lua_State* L, const char* name, int argbase, int nargs);

extern void (RBX_CALL* luaL_sandboxthread)(lua_State*);
extern void (RBX_CALL* luaL_traceback)(lua_State*, lua_State*, const char*, int);
extern const char* (RBX_CALL* lua_debugtrace)(lua_State*);
extern lua_Callbacks* (RBX_CALL* lua_callbacks)(lua_State*);

bool bind(const scan::Module& module, const cfg::Config& config, std::string& err);
void resolve_types(lua_State* L);

// Self-test the client's push/read pair (lua_pushinteger + lua_tolstring) against
// a known payload and record the result for to_string. Public-API path only now:
// lua_pushnumber is not bound on the shipping client. Returns true when the
// round-trip matched.
bool verify_primitives(lua_State* L);

// Derive the whole tag map from the one tag we can read without a symbol: the
// registry value's TValue tag, which is LUA_TTABLE by definition. LUA_TTABLE is
// 6 in a build with vectors and 5 without, so a single 32-bit read from
// global_State::registry tells us which enum the client was compiled against.
void set_types_from_table_tag(int tag);

// True when the three calls that make up the execution path are all bound:
// lua_newthread, luau_load, lua_resume. Every other symbol can be replaced by a
// struct-offset read, but those three are code. Under the default heap boot no
// symbols are bound at all, and calling a null function pointer is a jump to 0 --
// so every execution entry point asks this first instead of assuming.
bool exec_ready();

// True when a process-wide Luau C API was bound out of the loaded modules
// (offline host, embedded VM). In that mode the execution path is the public
// one: lua_newthread + luau_load + lua_resume, with no client RVAs and no
// luaD_rawrunprotected, which is not exported at all.
bool public_api();

// Pushes the real globals table (getfenv(0)); falls back to an empty table.
bool push_globals(lua_State* L);

std::string compile_to_bytecode(const std::string& source);
std::string to_string(lua_State* L, int index);

}  // namespace rbx::luau

