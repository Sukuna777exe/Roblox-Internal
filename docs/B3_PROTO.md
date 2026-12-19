# B3 - Luau `Proto` layout, Roblox 0.751.1594

Target: `rbxexec` injecting into Roblox 0.751.1594 on Windows x64.
Reader: `src/core/vm_proto.{hpp,cpp}`; selftest: `tools/proto_selftest.cpp`.

## Method

RVAs are file offsets in the mapped image dumps (`capmem.bin` = 0.751.1591,
`capmem1594b.bin` = 0.751.1594). `capmem1594b.bin` has the `0x200Dxxx` Luau
region zero-filled, so the 1591 image is used for `0x200xxx` code and every
number is carried to 1594 with the documented region shifts:

- `0x24C..0x255` region: **1594 = 1591 + 0x340**
- `0x200xxx` region: **1594 = 1591 + 0xA0**

The +0x340 shift was re-verified in this pass on the Proto constructor:
1591 `0x2551623: 41 b9 f0 00 00 00` (objSize 0xf0) == 1594 `0x2551963`, and the
allocator it calls is `0x254D030` -> `0x254D370` (the RVA already recorded in
`src/luau/api.hpp`).

Every offset below is read out of an instruction that touches it. No offset is
copied from the 0.750 source tree; that tree's layout is different in almost
every pointer field.

## Functions that anchored the derivation

| role | 0.751.1591 | 0.751.1594 |
|---|---|---|
| `luaF_newproto` (constructor / field init) | `0x2551570` | `0x25518B0` |
| `luaU_*` undump (loads every field from the bytecode chunk) | `0x24E5000` (entry), per-proto body `0x24E6680..` | `0x24E5340` + same body offset |
| `Proto::setCapabilities` | `0x20094E0` | `0x2009580` |
| `reallymarkobject` (GC list link) | `0x24DE510` | `0x24DE850` |
| `luaF_newLclosure` (reads `Proto+4`) | `0x2551F90` | `0x25522D0` |

## Layout table

`Proto` is `0xF0` bytes (`luaF_newproto` 1591 `0x2551623`: `mov r9d, 0xf0`;
1594 `0x2551963`). Tag byte is `0x0E` (`0x25516B1`: `c6 03 0e`; 1594 `0x25519F1`).

Encodings: several fields store an obfuscated pointer. `sub` means
`stored = field_addr - target`; `add` means `stored = target - field_addr`;
`xor` means `stored = field_addr XOR target`. Fresh objects get a sentinel that
decodes to 0.

| off | size | field | conf | evidence (1591 VA, 1594 VA) |
|---|---|---|---|---|
| 0x00 | 1 | GC tag (`tt` = 0x0E) | high | constructor `0x25516B1 c6 03 0e` (1594: `0x25519F1`) |
| 0x03 | 1 | nups (byte) | low | undump `0x24E6782 41 88 4f 03` (4th header byte). Name not consumer-confirmed |
| 0x04 | 1 | maxstacksize | **high** | `luaF_newLclosure 0x2552110 41 0f b6 45 04` copies to Closure+3; undump `0x24E6743 41 88 4f 04` |
| 0x05 | 1 | numparams (byte) | low | undump `0x24E676D 41 88 4f 05` (3rd header byte) |
| 0x06 | 1 | flags (byte) | med | undump `0x24E67A0 41 88 4f 06` (version>=4); `0x24E95DB 41 f6 47 06 08` gates an optional TString load; `0x2559D03 41 f6 40 06 02` gates an import-path read |
| 0x07 | 1 | is_vararg (byte) | low | undump `0x24E6758 41 88 4f 07` (2nd header byte). Not consumer-confirmed |
| 0x18 | 8 | `Proto** p` | **high** | `setCapabilities 0x20095C0 48 8b 4e 18`; undump `0x24E8ECE 4d 89 77 18` |
| 0x20 | 8 | `LineInfo* lineinfo` (sub) | high | undump `0x24E9098 lea r10,[rax+0x20]` / `0x24E909F 48 2b ce` / `0x24E90A2 49 89 0a`; read as byte array by the lineinfo loop |
| 0x28 | 8 | unresolved (dword zeroed) | - | init `0x255173B 44 89 7b 28`; `luaV_getimport`-family reads `[proto+0x28] - 0x50` at `0x2559D0A` under `flags&2` |
| 0x30 | 8 | `AbsLineInfo* abslineinfo` (sub) | high | undump `0x24E90BE lea rax,[r15+0x30]` / `0x24E90C2 48 2b c1` / `0x24E90C5 49 89 47 30` |
| 0x38 | 8 | `gclist` (gray-list link) | high | `reallymarkobject` proto case `0x24DE628 48 8b 47 18` / `0x24DE62C 48 89 43 38` / `0x24DE63A 48 89 5f 18` |
| 0x40 | 8 | `TString*` candidate (add) | low | undump `0x24E8F8B lea rcx,[r15+0x40]` / `0x24E8F8F 48 2b c1` / `0x24E8F92 48 89 01` from `loadString` result |
| 0x48 | 8 | `TValue* k` | **high** | undump `0x24E6C91 4d 89 77 48`; constant loop writes 16-byte TValues through `[r15+0x48]` (`0x24E6D32`); LOADK patch loop `0x24E8D87 49 03 47 48` |
| 0x50 | 8 | `Instruction* code` | **high** | undump `0x24E8D37 49 8b 5f 50`; `0x24E8DF5 49 8b 47 50`; patch loop walks it |
| 0x58 | 8 | unresolved | - | init `0x255172F` |
| 0x60 | 1 | unresolved (byte) | - | init `0x255173F 44 88 7b 60` |
| 0x68 | 8 | `TString* source` (xor) | med-high | init self-sentinel `0x25516DD`; undump re-encodes `0x24E66EC..F4`; clone `0x24ED2BC..CA` re-encodes parent -> child, matching `runLazyBuild`'s `built->source = p->source` |
| 0x70 | 8 | capabilities (sub) | **high** | `setCapabilities 0x200958F 48 8d 41 70` / `0x2009595 48 2b c2` / `0x200959B 48 89 41 70`; getter decodes in `docs/IDENTITY_CAPS.md` |
| 0x78 | 8 | `LocVar* locvars` (add) | high | undump `0x24E9233 lea rbx,[r15+0x78]` / `0x24E923B 48 89 03`; 0x18-stride entries at `0x24E9290..` |
| 0x80 | 8 | exec/blob pointer (add) | med | undump `0x24E6896..A0`; init `0x2551708` negated sentinel; size at 0x98 |
| 0x88 | 8 | `TString** upvalues` (add) | high | undump `0x24E93ED lea rbx,[r15+0x88]` / `0x24E93F8 48 89 03`; names loaded in loop |
| 0x90 | 8 | unresolved pointer (add) | - | init `0x25516F3` negated sentinel |
| 0x98 | 4 | size of 0x80 blob | med | undump `0x24E68A3 44 89 a0 98 00 00 00` |
| 0x9C | 4 | `sizelocvars` | high | undump `0x24E923E 41 89 bf 9c 00 00 00`; loop bound `0x24E930D` |
| 0xA0 | 4 | candidate `linedefined` | low | undump `0x24E8F70 41 89 87 a0 00 00 00` from `loadInt` right before lineinfo |
| 0xA4 | 4 | `sizek` | **high** | undump `0x24E6C95 41 89 9f a4 00 00 00`; constant loop bound `0x24E6CBF` |
| 0xA8 | 4 | `sizelineinfo` | high | undump `0x24E90A5 44 89 b8 a8 00 00 00` |
| 0xAC | 4 | `bytecodeid` | med | undump `0x24E66FB 41 89 87 ac 00 00 00`; clone copies it `0x24ED2DD` |
| 0xB0 | 4 | `sizecode` | **high** | undump `0x24E8D3B 49 63 87 b0 00 00 00`; patch loop bound `0x24E8DEE`; lineinfo sizing `0x24E8FC3` |
| 0xB4 | 4 | `sizep` | **high** | `setCapabilities 0x20095A2 39 99 b4 00 00 00` / `0x20095D6`; undump `0x24E8ED2 41 89 9f b4 00 00 00` |
| 0xB8 | 4 | `sizeupvalues` | high | undump `0x24E93FB 41 89 bf b8 00 00 00` |
| 0xBC | 4 | `linegaplog2` | high | undump `0x24E8FBC 41 89 8f bc 00 00 00`; `0x24E8FCA 44 8d 6a ff` + `0x24E8FCE 41 d3 fd` shift `(sizecode-1)` by it |
| 0xC0 | 8 | `feedbackvec` | high | undump `0x24E955B 49 89 b7 c0 00 00 00`, 0x10-stride entries |
| 0xC8 | 4 | `feedbackvecsize` | high | undump `0x24E94B0 41 89 87 c8 00 00 00`; loop bound `0x24E95C6` |
| 0xCC | 4 | `funid` | med | undump `0x24E671F 41 89 8f cc 00 00 00` from `g->0x5588` counter |
| 0xE0 | 8 | `TString*` (typeinfo/debug candidate) | low | undump `0x24E95F2 49 89 87 e0 00 00 00` = `loadString` when `byte[+6]&8` |

Constructor init evidence (`luaF_newproto`, 1591 `0x25516BE..0x2551786`):
self-sentinels at `+0x20,+0x30,+0x68,+0x70,+0x78,+0x88`; negated
(`target - field`) sentinels at `+0x40,+0x80,+0x90`; plain zero at
`+8,+0x10,+0x18,+0x38,+0x48,+0x50,+0x58,+0x28,+0x60,+0xB0,+0x9C,+0xB8,+0xA4,
+0xAC,+0x98,+0xC0..+0xE8`.

## Sanity checks that agree

- `+0x04` maxstacksize = 20 is what a fresh LClosure gets (`Closure+3`), and
  `LUA_MINSTACK`-style 20 appears in the constructor path.
- `+0x18`/`+0xB4` are used together by `setCapabilities` (array + count) and
  by the undump (allocate array, set count) - two independent functions.
- `+0x48`/`+0xA4`: the constant table is written as 16-byte TValues with tags
  1/3/4/5 in the undump, and indexed as `k + opcode_index*16` by the LOADK
  patch loop.
- `+0x50`/`+0xB0`: the patch loop walks `code[0 .. sizecode-1]` as 4-byte
  instructions.

## Live verification notes for the main agent

1. Take any Lua closure `cl` (`TValue` tag 7, `byte[cl+5]==0`), read
   `proto = *(void**)(cl+0x18)`. `byte[proto]` must be `0x0E`, `byte[proto+4]`
   must equal `byte[cl+3]` (LClosure copies stacksize), and `byte[proto+4]`
   must be >= 1.
2. `p = *(Proto***)(proto+0x18)`, `sizep = *(int*)(proto+0xB4)`. For a script
   with N nested functions, `sizep` must equal N and each `p[i]` must itself
   have tag `0x0E`. Cross-check against how many times
   `Proto::setCapabilities` would recurse.
3. `code = *(Instruction**)(proto+0x50)`, `sizecode = *(int*)(proto+0xB0)`.
   Decode `code[i] & 0xFF` as opcodes: every opcode must be < 256 and the
   first instruction of a function is usually `LOP_PREPVARARGS` when
   `is_vararg`, `LOP_RETURN` must appear at the end. A wrong code offset
   produces opcodes > Luau's opcode count immediately.
4. `k = *(TValue**)(proto+0x48)`, `sizek = *(int*)(proto+0xA4)`. Every
   `k[i]` tag (`*(int*)(k+16*i+0xC)`) must be a legal TValue tag (0..15) and
   string constants (`tag 5`) must point at a readable TString.
5. `source` at `+0x68` is XOR-encoded: `src = (proto+0x68) ^ *(uint64_t*)(proto+0x68)`.
   `src` must be 0 or a readable TString whose byte data starts with `=`, `@`,
   or a plain chunkname. This is the strongest single check for the encoding.
6. `debugname` candidates: `+0x40` (add-encoded) and `+0xE0` (plain, only when
   `byte[proto+6]&8`). Whichever decodes to a readable TString with the
   function's name wins; log both on one known function and pick.

## Uncertainties / how to finish each

- **is_vararg (+0x07)**: assigned from the undump header order only. Derivation
  step: in `lua_getinfo` (0.751) the `'a'` option reads is_vararg and numparams;
  locate it by the `debug.info(f,"a")` path and record the two offsets.
- **source (+0x68)**: inferred from the clone re-encoding matching
  `runLazyBuild`'s `built->source = p->source`. The XOR decode check above
  confirms or refutes it in one read.
- **debugname (+0x40 vs +0xE0)**: both are TString loads in the undump. Compare
  against `debug.info(f,"n")` on the live client.
- **linedefined (+0xA0)**: candidate from the loadInt before lineinfo. Check
  against `debug.info(f,"l")` in the live client.
- **+0x28, +0x58, +0x60, +0x90, +0xD0..+0xD8, +0xE8**: not yet named. The
  +0x28 field is read as `[proto+0x28] - 0x50` by the import path, so it is
  another encoded pointer, not a scalar.

## Selftest

```
%TEMP%\b3_proto\proto_selftest.exe
proto_selftest: all checks passed
```

Built with vcvars64 + `cl /EHsc /std:c++17 /I src src\core\vm_proto.cpp
src\common\mem.cpp tools\proto_selftest.cpp` into `%TEMP%\b3_proto`.
---

*rbxexec — by ＳＵＫＵＮＡ*

