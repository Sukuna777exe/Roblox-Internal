// file: src/luau/probe.hpp — live discovery of the VM's own call graph
//
// Every offset table published for this client stops at the FFlag / instance
// struct layer: none of them carry Luau VM function RVAs, because the VM is
// statically linked, stripped of its export table, and partly page-encrypted on
// disk. Guessing an RVA from a neighbouring build is how a jump lands in the
// middle of an instruction.
//
// The client can answer the question itself. luaD_rawrunprotected(L, f, ud) is
// the single choke point every protected VM call goes through, and the verified
// address (image + 0x24C71A0 on 0.751.0.7511594; 0x24C6E60 on 0.751.0.7511591,
// read out of lua_checkstack's own `call` at 0x24C12EA) makes it a hook that
// costs nothing to place:
//
//   - the first argument is a live lua_State, so the heap sweep is unnecessary
//   - the second argument is the Pfunc, and one of them is LoadContext::run,
//     which is only ever passed by luau_load
//   - the return address is inside the caller, so the caller's enclosing
//     function *is* luau_load / lua_resume / luaD_pcall
//
// So a single run of the client reports the RVAs this build actually uses, and
// those land in executor.ini [functions] without a rebuild.
#pragma once

#include <cstddef>
#include <cstdint>

namespace rbx::luau::probe {

// Installs the detour. `module_base` is the client image base; the target RVA
// comes from api.hpp (kRvaRawProtected), so a new build only needs that one
// number re-verified.
bool arm(uintptr_t module_base);

bool armed();

// First lua_State seen crossing the protected-call edge. Null until the client
// runs any protected VM call, which it does within milliseconds of loading a
// place (lua_checkstack itself routes through the same function).
void* captured();

// Diagnostics for the boot log and for the post-run report.
unsigned long long calls();
int distinct();

// Writes one line per distinct (Pfunc, call site) pair: the Pfunc value, the
// call site, the count, the enclosing-function guess for both, and the raw
// bytes so the offline disassembler has something to read.
void report();

}  // namespace rbx::luau::probe
