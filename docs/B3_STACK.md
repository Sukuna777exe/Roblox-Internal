# B3_STACK — 0.751.1594 CallInfo chain reader (debug.getstack)

Target image: `%LOCALAPPDATA%\rbxexec\capmem1594b.bin`
(0.751.0.7511594, file offset == RVA). 1591 `capmem.bin` addresses shift
`+0x340` in the `0x24C/0x24E/0x254/0x255` regions.

Shipped reader: `src/core/vm_stack.hpp` / `src/core/vm_stack.cpp`
(`rbx::vmstack`). Test: `tools/stack_selftest.cpp`. Interface: `rbx::vmstack::lua_State`
(alias of `void`, mirroring `rbx::luau::lua_State`), `rbx::vmstack::Frame{ci, func, base, nresults_flags}`,
`bool frame_at(lua_State* thread, int level, Frame& out)`,
`bool slot(lua_State* thread, int level, int slot1, uint64_t out16[2])`,
`int depth(lua_State* thread)`. All field access goes through
`rbx::mem::read`; a garbage `lua_State*` costs a false return / 0,
never a fault.

## 1. lua_State offsets

| lua_State+off | field | type | evidence (1594 image) |
|---|---|---|---|
| +0x03 | `status` | uint8 | CommonHeader bytes 0x00..0x02 (tt/marked/memcat) then `status`; struct shape from 0.750 `lstate.h` `struct lua_State` |
| +0x18 | `top` | StkId (`TValue*`) | `0x24C1280` lua_checkstack: `mov r8,[rcx+0x18]`; `0x2542DA0` lua_newthread: top compare |
| +0x20 | `global` | `global_State*` | `0x2542DA0` lua_newthread: `mov rcx,[rbx+0x20]` |
| +0x28 | `stack_last` | StkId | reader constant (no direct witness in this pass) |
| +0x30 | `base` | StkId (`TValue*`) | `0x24C1280`: `sub rax,[rcx+0x30]`; `0x2542DA0`: `[rcx+0x30]` |
| +0x38 | `stack` | StkId | reader constant (no direct witness in this pass) |
| +0x40 | `ci` | `CallInfo*` | `0x2009630` capability getter: `mov rax,[rcx+0x40]` |
| +0x58 | `nCcalls` | uint16 | reader constant (no direct witness in this pass) |
| +0x5A | `baseCcalls` | uint16 | reader constant (no direct witness in this pass) |
| +0x70 | `gt` | `LuaTable*` | `0x2542DA0`: `movups xmmword ptr [rdi+0x70],xmm0` (gt init) |
| +0x80 | `base_ci` | `CallInfo*` | `0x2009630`: `mov r8,[rcx+0x80]`; `0x2542DA0`: `[rdi+0x80]` store |

## 2. CallInfo layout

CallInfo is three `StkId` (8 bytes each: base, func, top), then `Proto*`,
then a union (`savedpc` / `errfunc`), then `int nresults`, then
`unsigned int flags`. Stride 0x30.

| CallInfo+off | field | type | evidence (1594 image) |
|---|---|---|---|
| +0x00 | `base` | StkId | 0.750 `lstate.h` `struct CallInfo` (base/func/top order) |
| +0x08 | `func` | StkId | `0x2009630`: `mov rcx,[rax+8]`; func tag check `[rcx+0xc]==7` (tag 7 = function) |
| +0x10 | `top` | StkId | 0.750 `lstate.h`; slot bound witness (ci->top clamp) |
| +0x18 | `p` (proto) | `Proto*` | 0.750 `lstate.h` (not read by the reader) |
| +0x20 | `savedpc` / `errfunc` union | — | 0.750 `lstate.h` (not read by the reader) |
| +0x28 | `nresults` | int32 | 0.750 `lstate.h` |
| +0x2C | `flags` | uint32 | `0x24C574F`: `mov eax,[r9+0x2c]` |
| stride | 0x30 | — | `0x2009630`: `sub rax,0x30` frame walk; selftest |

CallInfo flags (0.750 `lstate.h:78-82`): RETURN `1<<0`, HANDLE `1<<1`,
NATIVE `1<<2`, OPYIELD `1<<3`, PCALL `1<<4`. `Frame::nresults_flags`
carries `nresults` (int32 at `ci+0x28`); the paired flags word at
`ci+0x2C` is not packed into the Frame.

TValue: 16 bytes (slot stride 0x10); tag is int32 at `+0x0C`
(nil=0, string=5, table=6, function=7).

## 3. Frame / level / slot recipe

Chain invariants (all enforced by the reader before any frame read):
`ci >= base_ci`, `(ci - base_ci) % 0x30 == 0`, `depth = (ci - base_ci)/0x30 < 0x4e20`
(LUAI_MAXCALLS; growCI ceiling `0x24CACBF..0x24CACC7`).

- `depth(L) = depth`.
- Level `n`: 0 = current ci (`L->ci`); `n>=1` = `ci - n*0x30`.
  Valid iff `unsigned(level) < unsigned(depth)` (VM test at
  `0x24C573C`, `0x24D982C`). The `base_ci` sentinel itself is not
  addressable (level `depth-1` is `base_ci + 0x30`).
- Frame fields: `ci`, `func = ci->func`, `base = ci->base`,
  `nresults_flags = ci->nresults`. Frame read validates `base`/`func`/`top`
  as user pointers and `top >= base`.
- `slot(level, slot1)`: slot1 is 1-based; address =
  `frame.base + (slot1-1)*0x10`. Bound: start from `ci->top`; for
  level 0 also min with `L->top`; for level>0 also min with the callee's
  func slot at `ci + 0x30 + 0x08`. Slot valid iff
  `(limit - base) % 0x10 == 0` and
  `(slot1-1)*0x10 + 0x10 <= limit - base`.
- `out16[0]` = TValue value qword; `out16[1]` low dword = tag.

## 4. Evidence index

- `0x24C1280` lua_checkstack — top `[rcx+0x18]`, base `[rcx+0x30]`.
- `0x2542DA0` lua_newthread — global `[rbx+0x20]`, base `[rcx+0x30]`,
  top `[rcx+0x18]`; base_ci `[rdi+0x80]`, ci `[rdi+0x40]`;
  gt init `movups [rdi+0x70]`.
- `0x2009630` capability getter — ci `[rcx+0x40]`, base_ci `[rcx+0x80]`,
  func slot `[rax+8]`, stride `sub rax,0x30`, func tag `[rcx+0xc]==7`.
- `0x24C573C`, `0x24D982C` — `unsigned(level) < depth` bounds test.
- `0x24C574F` — flags dword `[r9+0x2c]`.
- `0x24CACBF..0x24CACC7` — growCI ceiling (LUAI_MAXCALLS = 0x4e20).
- 0.750 source `build\luau-0.750\VM\src\lstate.h` (CallInfo, lua_State),
  `lstate.h:78-82` (CallInfo flags), `lobject.h` (lua_TValue).

## 5. Uncertainties

- lua_State +0x28 (`stack_last`), +0x58 (`nCcalls`), +0x5A
  (`baseCcalls`), +0x70 (`gt`) have no direct witness in this pass; they
  are carried from the reader constants and the lua_newthread gt store.
- `status` at +0x03 comes from the CommonHeader byte layout.
- CallInfo `p` (+0x18) and the savedpc/errfunc union (+0x20) are not
  read by the reader.
- The caller-frame slot clamp (younger ci->func) is inferred from VM
  behavior, not directly witnessed.
- The 0.750 source lua_State field ordering does not reproduce the
  image offsets; the image disassembly is authoritative.

## Build and verify

```
cl /nologo /std:c++20 /I<src> <src>\core\vm_stack.cpp <src>\tools\stack_selftest.cpp /Fe:%TEMP%\b3_stack\stack_selftest.exe
%TEMP%\b3_stack\stack_selftest.exe
```

Selftest: 47 checks, 0 failed, `ALL PASS`, exit 0.
---

*rbxexec — by ＳＵＫＵＮＡ*

