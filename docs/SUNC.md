# SUNC.md — client-path surface, measured against sUNC

This file records what the **shipping-client path** can actually do, what it
cannot, and the exact primitive each missing feature is waiting on. It is a
capability record, not a score. Every row marked *works* is exercised by the
harness or by a log line; every row marked *blocked* names the one thing that
would close it.

Two execution paths exist and they are not interchangeable:

| path | chosen when | symbol source | environment installation |
| --- | --- | --- | --- |
| public API | the host exports the Luau C API (`Luau.VM.dll`, the offline harness, a development build) | export walk, then `[functions]` overrides | native closures via `lua_pushcclosurek` + `lua_setfield` |
| client | a shipping image that exports nothing (`bind_core`) | RVAs derived from the image (`src/luau/api.hpp`, `[functions]` overrides) | a guarded Lua chunk executed in the captured state |

`boot.cpp` picks the path in `Stage::Bind` (`luau::bind` vs `luau::bind_core`).
Nothing in the client path invents a symbol: a feature that needs a primitive
not present in the RVA table is unavailable, not guessed.

## 1. Why the client surface is a Lua chunk

A shipping client publishes no `lua_pushcclosurek`, so **no `lua_CFunction`
value can be constructed**. Without a C function value there is no way to hand
Lua a pointer to native code, which is the mechanism every executor function
normally uses for `readfile`, `request`, `hookfunction`, `sethiddenproperty`,
`setidentity`, and the rest.

What the client does have is a proven execution pipeline: `luau_load` +
`luaB_cocreate` + `lua_resume` (the `.lua` command works). So
`Executor::install_env` runs `env_prelude()` once, on the game thread, before
the first job. The chunk is written defensively:

* every definition is `if NAME == nil` — an engine global (`print`, `warn`,
  `typeof`, `Instance`) and a native binding from the public path are never
  replaced;
* `getgenv()`/`getrenv()` resolve `getfenv(0)` **at install time**, i.e. the
  table the job thread actually runs in. Chunks are loaded with `env == 0`
  (the thread's globals), so this is the live shared table and writes through
  it persist across scripts;
* `checkcaller()` keys on `coroutine.running()`; `wrap_source` registers the
  job thread in `__RBXEXEC_THREADS` when the chunk starts, so a game-fired
  callback (a thread the engine owns) answers `false`;
* `islclosure` uses `debug.info(f, "s")` and treats `"[C]"` as native;
* `getreg` is only defined when the engine's own `debug.getregistry` exists —
  a placeholder table would answer `type(getreg()) == "table"` correctly and
  every question after that wrongly.

The install is one-shot (`env_installed_`) and logged:

```
exec: lua environment surface installed (getgenv/getrenv/identifyexecutor/getidentity/checkcaller/islclosure/compareinstances)
```

On the public path the same chunk runs (guards make it a no-op for everything
already bound natively), which is how the chunk itself is validated on every
harness run.

## 2. Works on the client path

| function | mechanism | notes |
| --- | --- | --- |
| `getgenv` | Lua, `getfenv(0)` captured at install | the job thread's global table; persistent |
| `getrenv` | Lua, same table | the executor does not sandbox, so executor env *is* the game env |
| `identifyexecutor` | Lua | returns `"rbxexec", "1.0.0"` |
| `getidentity` | Lua, literal baked from `identity::current()` at install | snapshot; see §5 |
| `checkcaller` | Lua, thread registration | `true` on the job thread, `false` on engine threads |
| `islclosure` | Lua, `debug.info` | exact for Lua vs C closures |
| `compareinstances` | Lua, `==` | userdata identity is the VM's own |
| `typeof`, `print`, `warn`, `Instance`, `game`, `task`, … | engine | untouched by the prelude |
| `loadstring` | public path only | client returns `nil, "no Luau compiler reachable from Lua"` |
| execution (`.lua`, `.exec`, pipe) | `luau_load` + cocreate + resume | verified by every harness test |

The **Instance bridge** works on the client for the ordinary case: chunks run
inside the game VM, so `Instance` userdata crosses the executor surface
unchanged (`typeof(game) == "Instance"`, `game == workspace.Parent`, parent
walks, `:GetService`). The harness proves the executor half of that contract
against its own fixture (`tests/01_env.lua`, `tests/02_instances.lua`). What
does **not** work is *enumerating* instances the DataModel does not expose
(`getinstances`, `getnilinstances`) — see §3.

## 3. Blocked, and the exact missing primitive

"Missing primitive" is the single lowest-level thing that would unblock the
row. Rows that share a primitive are grouped.

### 3.1 Blocked on `lua_pushcclosurek` (a C function value)

This is the highest-leverage gap: one RVA unlocks every native-backed function,
because each of them is "a C function installed into the environment".

| feature | additionally needs |
| --- | --- |
| `setidentity` | `identity::apply` already exists and is reachable from the console (`.identity`); only the Lua callable is missing |
| live `getidentity` | the same closure, or a C→Lua value store |
| `loadstring` | `compile_to_bytecode` + `luau_load_core` already exist in C |
| `readfile` / `writefile` / `appendfile` / `isfile` / `listfiles` / `delfile` | filesystem access (already in C via `std::filesystem`) |
| `request` / `http_request` / `syn.request` | WinHTTP/WinINet (already linked for the loader) |
| `setclipboard` | Win32 clipboard |
| `queue_on_teleport` | scheduler + teleport hook |
| `getcustomasset` | file bridge + `rbxasset://` path |
| `hookfunction` / `replaceclosure` / `hookmetamethod` | closure swap (`luaF_newLclosure`, call-site mutation) |
| `getconnections` | `RBXScriptSignal` connection-list walk |
| `firetouchinterest` | `Touched` signal fire routine |
| `fireclickdetector` | `ClickDetector::MouseClick` fire routine |
| `firesignal` | `RBXScriptSignal::Fire` internal |
| `sethiddenproperty` / `gethiddenproperty` | reflection property setter with the hidden flag |
| `cloneref` | `lua_newuserdata` + identity spoof |

Derivation note: `lua_pushcclosurek` is a `lua_State`-only function with a
distinctive shape (it pops `nup` values, allocates a `Closure`, writes
`env`, `nupvalues`, `preload`, `debugname`, `l.p`). Anchor it from
`lua_setfield`'s neighbourhood in `.text` (the C API block is clustered —
`lua_pushvalue` 0x24C17E0 … `lua_tolstring` 0x24D2BC0) and confirm by pushing
a trivial function with `nup = 0` in a throwaway state, then calling it.
Until that confirmation exists, it stays out of `api.hpp`; a wrong closure
builder is a jump to a garbage address on the first script that calls it.

### 3.2 Blocked on keyed table access from C (`luaH_get` / `luaH_set`)

`luaH_new` is bound (table *creation*), but there is no confirmed way to read or
write a key from C. With `luaH_get`/`luaH_set`, a **mailbox** becomes possible
without any C closure:

1. the Lua prelude defines `setidentity(level)` to write
   `__RBXEXEC_REQ = {op = "setidentity", level}`;
2. the executor's drain loop reads that table and performs `identity::apply`;
3. results are written back for `getidentity` to read live.

The same mailbox closes `getgc`-style request/response functions that do not
need to be called from inside a game callback. It does **not** replace a C
closure for anything the script must call synchronously with a return value
(`readfile`), so `lua_pushcclosurek` remains the primary target.

### 3.3 Blocked on engine-side layout (reflection / DataModel)

| feature | missing primitive |
| --- | --- |
| `getinstances`, `getnilinstances` | the instance registry / job list walked from the DataModel pointer (both a struct layout and a traversal routine) |
| `getscripts`, `getrunningscripts`, `getloadedmodules` | `ScriptContext` module list and its `ModuleScript` → closure map |
| `getscriptbytecode`, `getscripthash` | the same module record, plus the bytecode buffer field |
| `getsenv`, `getcallingscript` | `ScriptContext` script→environment map |
| `getrawmetatable`, `setrawmetatable` | `lua_getmetatable` / raw metatable slot (Luau exposes `lua_setmetatable`, not `lua_getmetatable`; the client table has neither) |
| `setreadonly`, `isreadonly`, `make_writeable` | the `readonly` bit in the `TValue`/`Table` header, and a way to flip it |

These are not "unknown offsets" to guess: each one is a named structure in the
client image, and `docs/ADAPTING.md` prescribes the derivation (string xref →
function → field, verified by readback). A row moves to §2 only when that
derivation lands in `src/luau/api.hpp` and a harness/console probe proves it.

## 4. Raw-stack layer added for the client path

Bound in `bind_core` (a `[functions]` entry overrides any of them). "Consumer"
is the only code path that touches the pointer today — a bound-but-unconsumed
address cannot crash a job, it is just available for the next feature:

| symbol | 0.751 RVA | consumer |
| --- | --- | --- |
| `lua_pushvalue` | 0x24C17E0 | `push_value` helper |
| `lua_replace` | 0x24C18F0 | — |
| `lua_ref` / `lua_unref` | 0x24C57E0 / 0x24C5920 | — (public path uses them via `bind`) |
| `lua_typename` | 0x24C1AA0 | `resolve_types` |
| `lua_isnumber` / `lua_isstring` | 0x24C1AC0 / 0x24C1B40 | — |
| `lua_pushnumber` / `lua_pushinteger` / `lua_pushvector` | 0x24C2120 / 0x24C2190 / 0x24C2200 | — |
| `lua_pushlightuserdata` | 0x24C2360 | — |
| `lua_setfenv` | 0x24C2590 | — |
| `lua_status` | 0x24C3CD0 | — |
| `luaH_new` | 0x24C4A30 | `push_table` (creation only; `luaH_new` does not push) |
| `lua_tointegerx` | 0x24C1EC0 | — |
| `lua_tolstring` | 0x24D2BC0 | `to_string`, `verify_primitives` |
| `lua_pushfstring` | 0x24C0BD0 | `push_string`, `verify_primitives` |

`verify_primitives()` pushes `"rbxexec-probe"` through
`lua_pushfstring`/`lua_tolstring` and reads it back immediately after the state
is captured. Only after that round-trips does `to_string` prefer
`lua_tolstring` for strings; otherwise it falls back to the `TString` header
scan. This is what keeps a stale RVA from silently turning every string into
`<string>`:

```
api: self-test push_string/read = ok (tolstring 00007FFE...)
```

On the public path the self-test reports `skipped` because `Luau.VM.dll`
0.750 does not export `lua_pushfstring`; that path reads strings through
`lua_tolstring` directly and never touches the RVA layer.

## 5. Known semantic deviations (client path)

These are deliberate and documented rather than papered over:

1. **`getgenv() == getrenv()`.** The executor runs chunks with `env == 0` and
   does not sandbox, so there is exactly one global table. A sandboxed executor
   would return two different tables.
2. **`checkcaller()` scope.** It is `true` on the job thread registered by
   `wrap_source`. A coroutine created by the script with `coroutine.create` is
   a new thread and answers `false` unless the surface also wraps
   `coroutine.create`/`wrap` (needs a C closure).
3. **`setidentity()` returns `false`.** It reports the truth: the write is
   native (`identity::apply`, used by `.identity`) and cannot be reached from a
   Lua body. It is not faked.
4. **`getidentity()` is a snapshot.** The level is baked into the prelude when
   it is installed; `.identity` later in the session does not update the Lua
   value until the surface is reinstalled (next capture) or a mailbox exists.
5. **`loadstring` returns `nil, reason`.** The compiler exists in C
   (`compile_to_bytecode`), but exposing it to Lua needs the closure primitive.

## 6. Verification

Client-path changes are validated two ways, because only one of them can run on
this machine:

1. `tools\build.bat` → exit 0.
2. `tools\harness.ps1 -Tag all` → `ALL TESTS PASS` (11 run). The harness
   exercises the public path, so this proves the prelude chunk parses and runs
   without disturbing the native surface, and that the raw-stack additions did
   not regress binding.
3. Client-path evidence is the log: the `api:` block names every bound RVA and
   its source, and `verify_primitives` records the string round-trip. A row in
   §2 without a log line or a harness assertion is a claim, not evidence.

The honest ceiling today is: **execution + environment surface work on the
client; every native-backed utility is blocked on the closure primitive.** That
is the correct shape for a client that ships no C API, and it is why §3.1 is
the next piece of work rather than a longer list of Lua shims.
---

*rbxexec — by ＳＵＫＵＮＡ*

