# ADAPTING.md — deriving per-build values

`rbxexec` binds Luau dynamically. On a host that exports the Luau C API
(`Luau.VM.dll`, a development build, the offline harness) nothing needs to be
derived. On a shipping Roblox image nothing is exported, so every symbol comes
from `[functions]` in `executor.ini`. This document is the derivation recipe.
It intentionally ships **no** RVAs — a value copied from another build is a
guessed bitting and will crash the target.

## 0. What must be resolved

Required (`rbxexec.dll` refuses to install execution without these):

```
lua_newthread  lua_gettop  lua_settop  lua_type  lua_typename  lua_tolstring
lua_tothread   lua_pushnil lua_pushboolean lua_pushinteger lua_pushlstring
lua_pushvalue  lua_remove  lua_pushcclosurek
lua_getfield   lua_setfield lua_rawgeti lua_rawseti lua_createtable lua_setmetatable
lua_pcall      lua_resume  lua_status  lua_ref  lua_unref
luau_load      lua_callbacks
```

Optional (features degrade, the DLL keeps running):

```
lua_newstate lua_mainthread lua_close luaL_tolstring lua_toboolean lua_touserdata
lua_pushnumber lua_replace lua_tointegerx lua_next luaL_sandboxthread
luaL_traceback lua_debugtrace luau_compile
```

Check the log after injection:

```
api: lua_newstate               = 00007FFFE806C7C0 (export Luau.VM.dll)
api: luau_load                  = 00007FFE...        (config)
api: lua_type                   = 00007FFE...        (config)
api: types nil=0 bool=1 num=3 str=5 table=6 fn=7 ud=8 thread=9
```

If a required name prints `MISSING`, that name needs a `[functions]` entry.

## 1. `[functions]` value formats

| form | example | meaning |
|---|---|---|
| `rva:0x...` | `rva:0x2A1B40` | file-relative virtual address, added to the module base |
| `abs:0x...` | `abs:0x7FF612340000` | absolute address (same value every launch only if the image is not ASLR-relocated — prefer RVA) |
| `pattern:...` | `pattern:48 89 5C 24 ?? 55 56 57` | byte pattern; `??` is a wildcard nibble/byte, matched module-wide |
| bare hex | `0x2A1B40` | treated as an RVA |
| raw pattern | `48 89 5C 24 ?? 55` | anything containing a space or `?` is treated as a pattern |

Resolution order: `[functions]` → target module exports (identifier-boundary
match) → every other loaded module's exports.

## 2. Finding the symbols

### 2.1 Exports first

```
dumpbin /exports C:\path\to\Luau.VM.dll
```

If `lua_*` names appear, stop: the export path handles everything, and this is
what `Luau.VM.dll` / the harness rely on.

Shipping Roblox images do not export Luau. Measured example:
`RobloxStudioBeta.exe` (version-7f4fdf0456f844a4, 226,212,304 bytes) exports
exactly two symbols, `AmdPowerXpressRequestHighPerformance` and
`NvOptimusEnablement`. Do not expect `lua_*` there.

### 2.2 Anchors for pattern work

Open the image in IDA/Ghidra with the Luau 0.750 sources beside it
(`build/luau-0.750/`). Good anchors, in increasing order of effort:

1. **`lua_callbacks`** — it returns `&L->global->cb`. Small, called from
   `lua_newstate` and from the engine's scheduler setup.
2. **`luau_load`** — references the strings `"luau_load"`-adjacent errors
   (`"bytecode version mismatch"`, `"cannot load"`), and reads the bytecode
   version header.
3. **`lua_resume`** — unique switch over `LUA_OK` / `LUA_YIELD` / error paths,
   calls `lua_callbacks(L)->preresume` and `postresume`.
4. **`lua_newstate`** — allocates the global state, initialises `L->gt`.

Practical pattern recipe:

1. Find a string that the function formats, e.g. `bytecode version mismatch`.
2. Cross-reference it; the only consumer is inside `luau_load`.
3. Take the function prologue bytes up to the first `E8` call and turn every
   byte that changes between two builds of the same version (relative
   displacements, immediates) into `??`.
4. Verify the pattern resolves to exactly one address in the target image:
   `rbxexec`'s scanner logs a warning when a pattern is ambiguous (it takes the
   first hit).
5. Put it in `[functions]`:
   `luau_load=pattern:48 89 5C 24 ?? 55 56 57 41 54 41 55 41 56 41 57 41 58`

A pattern that matches a different function is worse than no pattern: it binds
a random address into a required slot and the first `lua_resume` crashes. The
log line for a config-resolved symbol names the source (`config` or `pattern`
via the `(config)` suffix); if it is not the function you meant, stop and
re-derive.

### 2.3 Pseudo-indices

`globals_index` / `registry_index` depend on `LUAI_MAXCSTACK`:

```
LUA_REGISTRYINDEX = -LUAI_MAXCSTACK - 2000     -> -10000 at 8000
LUA_GLOBALSINDEX  = LUA_REGISTRYINDEX - 2      -> -10002 at 8000
```

If the engine was built with a different `LUAI_MAXCSTACK`, `lua_getfield` on
`"-10002"` reads out of bounds and the first probe crashes. Derive it from
`lua_gettop`/`lua_settop` disassembly (the constant is loaded in the
`api_check` paths) or from the `lua_State` stack layout, and set both keys.

## 3. Identity offset

`rbxexec` writes `level` to `lua_State + state_offset` and re-reads it. With
`state_offset=0` it logs once and runs at the inherited identity — it never
invents a value.

Derivation:

1. Set `state_offset` to a candidate, inject, run `.dumpstate`. The dump is the
   first `0x200` bytes of the captured `lua_State`
   (`%LOCALAPPDATA%\rbxexec\state.bin`).
2. Find the field that changes when you run `.identity 2` then `.identity 8`
   between dumps: the identity int lives near the thread/capability words and is
   a small integer (1, 2, 4, 5, 6, 7, 8).
3. Confirm with readback: `rbxexec` logs `identity: readback mismatch` when the
   write does not stick (wrong offset, or the field is overwritten by the
   scheduler before the next thread is created).
4. `capabilities_offset` is the adjacent 64-bit mask; the executor writes
   `capabilities` there when `capabilities_offset > 0` and the page is readable.

Because these are struct offsets they move with every engine refactor. Re-derive
on version bumps; a stale offset is a crash or a silent no-op, which is why the
readback check exists.

## 4. `callbacks_postresume_offset`

The stock Luau `lua_Callbacks` layout (pointer-sized fields):

| offset | field |
|---|---|
| `0x00` | `userdata` |
| `0x08` | `interrupt` |
| `0x10` | `panic` |
| `0x18` | `userthread` |
| `0x20` | `useratom` |
| `0x28` | `userfinalizer` |
| `0x30` | `debugbreak` |
| `0x38` | `debugstep` |
| `0x40` | `debuginterrupt` |
| `0x48` | `debugprotectederror` |
| `0x50` | `onallocate` |
| `0x58` | `preresume` |
| `0x60` | `postresume` |
| `0x68` | `onfree` |

`[api] callbacks_postresume_offset=-1` means "use this table". If a build
inserts a callback, the slot shifts; the scheduler logs the address it chained:

```
sched: postresume chained at 000001A58B99E028 (offset 0x60), prev=0000000000000000
```

A non-null `prev` is normal (the engine installs its own callback first); the
executor calls it before its own work.

## 5. Bytecode version

The compiler and the VM must agree. The bundled compiler is Luau `0.750`
(`LUAU_VERSION` in `CMakeLists.txt`). When the target ships a newer Luau:

1. Bump `LUAU_VERSION` to the matching tag, delete `build/`, rebuild.
2. If the engine exports `luau_compile`, the executor prefers it and bytecode
   always matches the live VM — the bundled compiler then only serves
   `loadstring` on hosts that do not export it.
3. A mismatch surfaces as `luau_load` returning non-zero with
   `bytecode version mismatch` in `[error]`; it is not silent.

## 6. Validation checklist

1. `tools\build.bat` → exit 0.
2. `tools\harness.ps1 -Tag any` → `ALL TESTS PASS`.
3. Inject into the target with the pipe console enabled.
4. Log contains: `boot`, `hook: init ok`, the `api:` block, `sched: postresume
   chained`, `exec: state captured`, `exec: DataModel detected`.
5. `.state` over the pipe reports `ready=1` and a `lua_State*`.
6. `.lua print(1+1)` → `[status] ok` with `2`.
7. Only then run scripts that touch identity/capabilities, and re-check the
   readback log lines.
---

*rbxexec — by ＳＵＫＵＮＡ*

