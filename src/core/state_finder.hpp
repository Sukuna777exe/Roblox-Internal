// file: src/core/state_finder.hpp — locate the engine's Lua VM without any symbol
//
// Every previous attempt to reach a lua_State needed a code hook (lua_newstate /
// lua_newthread / lua_resume), and every hook needed MinHook, and MinHook cannot
// allocate a trampoline inside the protected client. That whole chain is
// unnecessary: the VM is a self-describing graph in the heap.
//
//   thread --[+0x18]--> global_State --[+0xa8]--> mainthread --[+0x18]--> global_State
//
// A three-hop pointer cycle that closes on itself plus a table-typed registry
// value is not something an unrelated allocation produces by accident. Finding
// it needs no code bytes at all, which is exactly why it works on a build whose
// .text is page-encrypted and whose Luau fork does not match any public dump.
#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace rbx::core::finder {

// Offsets are the client's own struct layout (lua_State / global_State for
// 0.750.0.7502041). They are overridable from executor.ini [api] so a new build
// can be re-pinned without a rebuild.
// These are not guesses. Every offset below was read out of the client's own
// instructions and survives a control-flow check:
//
//   lua_pushthread  0x24C23D0  setthvalue(L, L->top, L) + incr_top, then
//                              cmp [g+1E8h], L / sete al  -> mainthread +0x1E8
//   lua_resume      0x24CC7F0  loads L->global (+20h), global->cb.preresume
//                              (+678h), L->top (+18h), L->ci (+40h)
//   lua_checkstack  0x24C0F40  L->stack (+38h) .. L->base (+30h) .. L->top
//   lua_newthread   inline     cb.userthread (+6C8h) after incr_top
//
// The previous table (global 0x18 / base 0x20 / mainthread 0xa8 / registry 0x620)
// was wrong in every field, which is why every sweep "found" a self-consistent
// structure that was not the VM.
struct Geometry {
    uintptr_t off_top = 0x18;          // lua_State::top
    uintptr_t off_global = 0x20;       // lua_State::global
    uintptr_t off_stack_last = 0x28;   // lua_State::stack_last
    uintptr_t off_base = 0x30;         // lua_State::base
    uintptr_t off_stack = 0x38;        // lua_State::stack
    uintptr_t off_ci = 0x40;           // lua_State::ci
    uintptr_t off_stacksize = 0x48;    // lua_State::stacksize (32-bit)
    uintptr_t off_status = 0x03;       // lua_State::status (LUA_OK = 0)
    uintptr_t off_gt = 0x70;           // lua_State::gt (luaB_cocreate copies parent +0x70 -> child +0x70)
    uintptr_t off_mainthread = 0x1e8;  // global_State::mainthread
    uintptr_t off_registry = 0x620;    // global_State::registry TValue (index2addr case -10000: lea rax,[G+620h])
    uintptr_t off_registryfree = 0x630;// global_State::registryfree (lua_ref/lua_unref free-list head)
    uintptr_t off_cb = 0x678;          // global_State::cb.preresume (lua_resume reads G+0x678)
    uintptr_t off_postresume = 0x680;  // global_State::cb.postresume (absolute offset from global_State)
    uintptr_t sizeof_global = 22000;   // lower bound for the cb field to fit
    uintptr_t tv_tt = 0xc;             // TValue tag offset (12-byte Value union)
    uintptr_t tv_size = 0x10;          // sizeof(TValue)
};

extern Geometry geo;

// Runs the yaml-free defaults above. Must be called once from boot before any
// scan or validate: a mapped image never executes their static initializers.
void init_geometry();

struct Hit {
    void* thread = nullptr;    // mainthread
    void* global = nullptr;    // global_State*
    void* callbacks = nullptr; // base pointer handed to the scheduler: global_State* itself
    int registry_tag = -1;     // observed LUA_TTABLE tag (6 on the vector build)
    void* registry = nullptr;  // registry LuaTable* (global_State::registry TValue value)
};

// Full address-space sweep of the private heap. Returns every cycle that closes,
// strongest first. Cost is one pass over committed private memory; a run with a
// valid cache never calls this.
std::vector<Hit> scan(int max_hits = 8);

// Streaming version of scan(). begin() builds the region map, then step() does at
// most `budget_ms` of probing and returns true the moment it has a valid Hit.
// A caller on a thread the client cares about (its UI thread) uses this so the
// sweep is spread over many ticks instead of freezing the message loop.
//
// `code_base`/`code_size` describe the target image: the signature is a pair of
// in-image code pointers at global_State+0x678/+0x680, so the sweep has to know
// where that image lives. Pass 0 for the mainthread-cycle test alone.
void seek_begin(uintptr_t code_base = 0, size_t code_size = 0);
bool seek_step(int budget_ms, Hit& out, bool& finished);
int seek_percent();
void seek_cancel();

// Bounded alternative to the heap sweep: the client keeps the game's lua_State in
// a writable global, so scanning the image's own writable sections (tens of MB)
// finds the same graph the 1.4 GB heap sweep looks for, without walking the heap
// at all. Same Hit shape, same validate() at the end.
void seek_roots_begin(uintptr_t module_base);
bool seek_roots_step(int budget_ms, Hit& out, bool& finished);
int seek_roots_percent();
unsigned long long seek_roots_candidates();

// Validate one candidate global_State* without sweeping. Used to re-check the
// cached address at every boot, so a stale cache costs microseconds, not a scan.
bool validate(void* candidate_global, Hit& out);

// Whole graph recorded by `rbxinject --find-vm` in vm.txt. Returns false when the
// file is missing, was written against a different image base, or the pointers no
// longer close - a candidate, not a fact, until the caller has re-proved it.
bool prelocated_hit(uintptr_t module_base, Hit& out);

// Every candidate graph from vm.txt that still re-proves in this process, in the
// order the loader found them. A joined client keeps the pre-join home VM alive
// next to the game DataModel's VM, so one address is not enough: the caller
// asks each state which PlaceId it holds and binds the one that answers > 0.
bool prelocated_hits(uintptr_t module_base, std::vector<Hit>& out);

// Cache: the mainthread RVA relative to the target module, keyed by module size
// and time-date stamp so a client update invalidates it automatically.
void* cached_thread(uintptr_t module_base, uint32_t module_size, uint32_t module_stamp);
void store_cache(uintptr_t module_base, uint32_t module_size, uint32_t module_stamp, void* thread);

// Diagnostics: how much memory the last sweep covered, and how long it took.
struct ScanStats {
    uint64_t bytes = 0;
    uint64_t regions = 0;
    uint32_t millis = 0;
};
extern ScanStats last_stats;

}  // namespace rbx::core::finder
