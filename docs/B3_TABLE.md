# B3 - Luau `LuaTable` layout, Roblox 0.751.1594

Target: `rbxexec` injecting into Roblox 0.751.1594 on Windows x64.
Reader: `src/core/vm_table.{hpp,cpp}`; selftest: `tools/table_selftest.cpp`.

## Method

RVAs are file offsets in the mapped image dump `capmem1594b.bin` (0.751.1594).
All code cited below is inside that image directly - no 1591->1594 region shift
was needed for this derivation, because every site landed in the
`0x24C..0x255` Luau region that is fully present in the 1594 dump.

Every offset below is read out of an instruction that touches it. Nothing is
inherited from the `build/luau-0.750` source tree: that tree's `LuaTable` field
order (`tmcache, readonly, safeenv, lsizenode, nodemask8, sizearray,
lastfree/aboundary, metatable, array, node, gclist`) does **not** match the
0.751 image, which places `sizearray` at `+0x08` and both `node`/`array`
pointers *after* `metatable`/`gclist`. Where the 0.750 source is quoted below it
is only as a name for a field the image already proved.

## Functions that anchored the derivation

| role | 0.751.1594 RVA |
|---|---|
| `luaH_new` (constructor / field init) | `0x24C4D70`, init body `0x24C4F26..0x24C4F65` |
| array element getter (1-based index -> `TValue*`) | `0x254F800` |
| `luaH_getn`-family length helper (reads `aboundary` + `sizearray`) | `0x254FA50` |
| `luaH_get` hash bucket + chain walk | `0x2514620..0x2514688` |
| node key/value copy (`getnodekey` + `setobj`) | `0x24F02FE..0x24F0316` |
| `reallymarkobject` jump table (tag enum + `gclist` links) | `0x24DE906`, table `0x24DE990` |
| `luaS_newlstr` call site (TString `len`/`data`) | `0x1F5A3E5` |
| string equality (`len` then `hash`) | `0x156A76A..0x156A788` |
| allocator object size for a Table | `r9d = 0x30` in the `luaH_new` observer call at `0x24C4F04..0x24C4F20` |

`dummynode` (the static all-zero node an empty table points at) is at RVA
`0x6C1B170`; its 64 bytes read as `00` in the dump, which is why an empty table
still walks safely.

## Layout table - `LuaTable` (0x30 bytes)

Constructor body, `luaH_new` at `0x24C4F26` (`rsi` = the new object, `r13` = 0):

```
0x24c4f26  48 8b 43 20                mov  rax,  [rbx+0x20]
0x24c4f2a  0f b6 48 12                movzx ecx, byte [rax+0x12]
0x24c4f2e  48 8d 05 3b 62 75 04       lea  rax,  [rip+0x475623b]   ; -> 0x6C1B170 dummynode
0x24c4f35  c6 06 06                   mov  byte [rsi], 6            ; tt
0x24c4f38  80 e1 03                   and  cl, 3
0x24c4f3b  88 4e 02                   mov  byte [rsi+2], cl         ; marked
0x24c4f3e  44 0f b6 63 04             movzx r12d, byte [rbx+4]
0x24c4f43  44 88 66 01                mov  byte [rsi+1], r12b       ; memcat
0x24c4f47  4c 89 6e 10                mov  qword [rsi+0x10], r13    ; metatable = NULL
0x24c4f4b  66 c7 46 06 00 ff          mov  word [rsi+6], 0xFF00     ; readonly=0, +0x07=0xFF
0x24c4f51  4c 89 6e 28                mov  qword [rsi+0x28], r13    ; array = NULL
0x24c4f55  4c 89 6e 08                mov  qword [rsi+8], r13       ; sizearray = 0
0x24c4f59  66 44 89 6e 03             mov  word [rsi+3], 0          ; flags + lsizenode = 0
0x24c4f5e  44 88 6e 05                mov  byte [rsi+5], r13b       ; safeenv = 0
0x24c4f62  48 89 46 20                mov  qword [rsi+0x20], rax    ; node = dummynode
```

| off | size | field | conf | evidence (1594 VA, bytes) |
|---|---|---|---|---|
| 0x00 | 1 | GC tag `tt` = 6 (`LUA_TTABLE`) | **high** | `0x24C4F35 c6 06 06` |
| 0x01 | 1 | `memcat` | high | `0x24C4F43 44 88 66 01` (source register `r12b` = the memcat argument) |
| 0x02 | 1 | `marked` (GC colour) | high | `0x24C4F3B 88 4e 02` (value is `cl`, masked `and cl,3` at `0x24C4F38`) |
| 0x03 | 1 | `flags` / `tmcache` | med | `0x24C4F59 66 44 89 6e 03` writes `word [+3] = 0`, so +0x03 and +0x04 are cleared together |
| 0x04 | 1 | `lsizenode` -> `nodecount = 1 << this` | **high** | zeroed by `0x24C4F59`; read as a shift count at `0x2514633 0f b6 4d 04` / `0x2514637 d3 e0` (`shl eax, cl`), and at `0x24DEB79 0f b6 4d 04` / `0x24DEB82 d3 e0` |
| 0x05 | 1 | `safeenv` | high | `0x24C4F5E 44 88 6e 05`; named by `api.hpp:308 kTableSafenEnv = 0x05` |
| 0x06 | 1 | `readonly` (nonzero = read-only) | **high** | written 0 by `0x24C4F4B 66 c7 46 06 00 ff`; read as the gate before every table write, e.g. `0x24F039C 80 7a 06 00` / `0x24F03A0 0f 85 01 0b 00 00` (`cmp byte [rdx+6],0; jne`); named by `api.hpp:309` and consumed at `api.cpp:1777` |
| 0x07 | 1 | written `0xFF` at init, purpose unverified | low | `0x24C4F4B` (`mov word [rsi+6], 0xFF00` sets byte +0x07 = 0xFF while byte +0x06 = 0x00). Never read back in this pass - see Uncertainties |
| 0x08 | 4 | `sizearray` (int32, array-part length) | **high** | written 0 by `0x24C4F55`; read as the bound at `0x254F813 3b 42 08` (`cmp eax,[rdx+8]`), at `0x254FA67 8b 51 08`, and at `0x254FA76 4c 63 59 08` |
| 0x0C | 4 | `aboundary` (signed array boundary; 0.750's `lastfree`/`aboundary` union) | high | `0x254FA54 44 8b 51 0c` (`mov r10d,[rcx+0xc]`), then `test r10d,r10d; jns` / `neg edx` at `0x254FA5B..0x254FA65` - the field is treated as signed and negated when negative |
| 0x10 | 8 | `metatable` (`LuaTable*`, 0 when unset) | **high** | `0x24C4F47 4c 89 6e 10` stores NULL; read at `api.cpp:1406 mem::read(obj + kTableMetatable, &mt, 8)` and `api.cpp:1430`; `api.hpp:310 kTableMetatable = 0x10` |
| 0x18 | 8 | `gclist` (gray-list link) | **high** | `reallymarkobject` table case `0x24DE954 48 8b 47 18` / `0x24DE958 48 89 43 18` / `0x24DE97A 48 89 5f 18` (jump-table index 2 == type 6 == table) |
| 0x20 | 8 | `node` (`LuaNode*`; `dummynode` when empty) | **high** | `0x24C4F62 48 89 46 20` stores the `dummynode` lea; read as the bucket base at `0x2514644 48 03 5d 20` and `0x25146AF 48 03 5d 20` |
| 0x28 | 8 | `array` (`TValue*`, NULL when `sizearray == 0`) | **high** | `0x24C4F51 4c 89 6e 28` stores NULL; read as the element base at `0x254F81E 48 03 42 28`; also `0x254FA7A 4c 8b 49 28` and `0x24C5FAE 49 8b 48 28` |
| 0x30 | - | allocator object size | **high** | `luaH_new` observer call `0x24C4F04..0x24C4F20` passes `r9d = 0x30`, type 6 |

Note the field order: `metatable (+0x10)`, `gclist (+0x18)`, `node (+0x20)`,
`array (+0x28)`. The 0.750 source orders them `metatable, array, node, gclist`,
so a source-derived reader would read the **node pointer out of the array slot**
and vice versa.

## Layout table - `LuaNode` (0x20 bytes)

The node is `TValue val` (16 bytes) followed by a `TKey` that is *not*
TValue-shaped: its tag lives in the low 4 bits of a dword that also carries the
chain link in the high 28.

| off | size | field | conf | evidence (1594 VA, bytes) |
|---|---|---|---|---|
| 0x00 | 8 | `val.value` (payload) | **high** | `0x24F0316 0f 10 01` (`movups xmm0,[rcx]`) copies the whole 16-byte value |
| 0x08 | 4 | `val.extra` | **high** | same `movups` covers `node+0x08`; written as a full TValue at `0x24F02EC 41 c7 41 0c 03 00 00 00` / `0x24F02F4 f2 41 0f 11 01` for a number slot |
| 0x0C | 4 | `val.tt` (full dword, no packing) | **high** | `0x24F033C 83 78 0c 03` (`cmp dword [rax+0xc],3`) and `0x24DE91F 83 78 0c 05`; array side `0x254FA84 41 83 7c c1 fc 00` reads `array[sizearray-1].tt` as a dword |
| 0x10 | 8 | `key.value` (payload) | **high** | `0x24F02FE 48 8b 41 10` / `0x24F0302 49 89 01` |
| 0x18 | 4 | `key.extra` | **high** | `0x24F0305 8b 41 18` / `0x24F0308 41 89 41 08` |
| 0x1C | 4 | `key.tt:4 \| key.next:28` (packed) | **high** | tag half: `0x24F030C 8b 41 1c` / `0x24F030F 83 e0 0f` / `0x24F0312 41 89 41 0c`; chain half: `0x251466E 48 63 43 1c` / `0x2514672 a9 f0 ff ff ff` / `0x251467D 48 c1 f8 04` / `0x2514681 48 c1 e0 05` / `0x2514685 48 03 d8` |
| 0x20 | - | stride | **high** | `0x2514640 48 c1 e3 05` (`shl rbx,5` = x32) before `0x2514644 add rbx,[rbp+0x20]`; `0x24DEB97 49 c1 e6 05` (`shl r14,5`) in the GC node walk; `0x24F0319 49 8d 41 20` (`lea rax,[r9+0x20]`) steps one key+value pair |

### The `next` chain

`next` is a **signed node index delta**, not a byte offset and not a mask:

```asm
0x251466E  48 63 43 1c       movsxd rax, dword [rbx+0x1c]   ; whole packed dword
0x2514672  a9 f0 ff ff ff    test   eax, 0xfffffff0          ; bits 31:4 all zero => end
0x2514677  0f 84 df 00 00 00 je     0x251475C
0x251467D  48 c1 f8 04       sar    rax, 4                   ; >> 4 arithmetic: next
0x2514681  48 c1 e0 05       shl    rax, 5                   ; * sizeof(LuaNode)
0x2514685  48 03 d8          add    rbx, rax                 ; node = node + next
0x2514688  eb c6             jmp    0x2514650
```

So the successor is `node + ((int32_t)packed >> 4) * 0x20`. The end-of-chain
test is `packed & 0xFFFFFFF0 == 0`, i.e. `next == 0`.

### Bucket selection

```asm
0x2514633  0f b6 4d 04       movzx  ecx, byte [rbp+4]   ; lsizenode
0x2514637  d3 e0             shl    eax, cl             ; 1 << lsizenode
0x2514639  ff c8             dec    eax                 ; mask = (1<<lsize) - 1
0x251463D  48 23 d8          and    rbx, rax            ; hash & mask
0x2514640  48 c1 e3 05       shl    rbx, 5              ; * 0x20
0x2514644  48 03 5d 20       add    rbx, [rbp+0x20]     ; + node
```

`nodecount = 1 << lsizenode` follows directly (`shl eax, cl` at `0x2514637`,
identical sequence at `0x24DEB7D..0x24DEB84`).

## Tag enum

`reallymarkobject` (`0x24DE850`) dispatches with `sub eax,4; cmp eax,0xb; jbe`
(`0x24DE903..0x24DE909`) over a 12-entry table at `0x24DE990`, so types 4..15
are contiguous. Two entries pin the numbering:

- index 2 (type 6) -> `0x24DE954` writes `gclist` at **`+0x18`** = the Table case
- index 10 (type 14) -> `0x24DE968 48 8b 47 18` / `0x24DE96C 48 89 43 38` writes
  `gclist` at **`+0x38`** = the Proto case (matches `docs/B3_PROTO.md`
  `kGclist = 0x38`)
- index 9 (type 13) -> `0x24DE97E` is the function epilogue (`pop`/`ret`), i.e. a
  **no-op**: `LUA_TDEADKEY` is not a GC object

Combined with `api.hpp`'s established `nil=0, bool=1, num=3, str=5, table=6,
fn=7`, the enum in this build is `LUA_VECTOR_DOUBLE == 0`:

| tag | type | | tag | type |
|---|---|---|---|---|
| 0 | nil | | 8 | userdata |
| 1 | boolean | | 9 | thread |
| 2 | light userdata | | 10 | buffer |
| 3 | number | | 11 | class (GC only) |
| 4 | vector (float, inline) | | 12 | object (GC only) |
| 5 | string | | 13 | **DEADKEY** (TKey only) |
| 6 | table | | 14 | proto (GC only) |
| 7 | function | | 15 | upvalue (GC only) |

`LUA_TDEADKEY` is how a node records "this key was dropped because its value
became nil" (0.750 `lua.h:104-106`). It never appears as a value tag.

## TValue notes

A `TValue` is 16 bytes: payload `+0x00` (8), `extra +0x08` (4), `tt` dword
`+0x0C` (4). Array-part values are plain TValues; node **values** are plain
TValues at `node+0x00`; node **keys** are `TKey`s whose tag is masked to 4 bits.

Consequences for a reader:

1. **Never read the key's tag dword raw.** `node+0x1C` also holds `next` in bits
   31:4. `vm_table` masks with `& 0xF`, exactly as the VM does at
   `0x24F030F 83 e0 0f`. The selftest packs `next = 2` into a string key
   (`0x25`) and asserts the decoded tag is still 5.
2. **Value tags are full dwords and are compared exactly.** The VM uses
   `cmp dword [reg+0xc], N` (`0x24F033C`, `0x24DE91F`), never a masked
   compare, so `vm_table` does the same.
3. **Liveness is a value test, not a key test.** `luaH_next` (0.750
   `ltable.cpp`) skips `!ttisnil(gval(n))` for the hash part and
   `ttisnil(&t->array[i])` for the array part. Because the GC sets
   `setttype(gkey(n), LUA_TDEADKEY)` *and* nils the value together (0.750
   `lgc.cpp:234`, asserted at `lgc.cpp:371`), `value tt != 0` covers empty
   slots, DEADKEY tombstones and live entries in one predicate. `node_at`'s
   `live` flag and `for_each_entry`'s skip both use it.

## Iteration recipe

`for_each_entry` reproduces `luaH_next`'s order exactly - array part first,
then hash part, both in index order:

1. `view(table)` - require `byte[+0] == 6`, `sizearray >= 0`,
   `lsizenode <= 24`; read `array/+0x28`, `sizearray/+0x08`, `node/+0x20`,
   `nodecount = 1 << lsizenode`, `readonly/+0x06`, `metatable/+0x10`.
2. **Array part.** Probe `mem::readable(array, sizearray * 0x10)`. For
   `i = 0 .. sizearray-1`, read 16 bytes at `array + i*0x10`; skip when the
   value tag dword is 0; emit key = `number(i+1)` (a 16-byte TValue with
   `tt = 3`), value = the slot. The getter this mirrors converts 1-based to
   0-based itself: `0x254F806 41 8d 40 ff` (`lea eax,[r8-1]`), bounds-checks
   against `sizearray` at `0x254F813`, scales by 16 at `0x254F81A
   48 c1 e0 04`, adds the base at `0x254F81E 48 03 42 28`.
3. **Hash part.** Probe `mem::readable(nodes, nodecount * 0x20)`. For
   `i = 0 .. nodecount-1`, `node = nodes + i*0x20`; read the 16-byte value at
   `node+0x00`; skip when its tag is 0; emit key =
   `{ *(u64*)(node+0x10), *(u32*)(node+0x18) | ((*(u32*)(node+0x1C) & 0xF) << 32) }`
   and value = the 16 bytes at `node+0x00`.
4. Abort silently on any failed read (a `break` inside the loop, a `return`
   before it). No write, no Lua call, no fault.

Both span probes matter. They run *before* the per-element loop so a
plausible-looking garbage header (right tag, wild `nodes` pointer) costs one
`VirtualQuery` walk instead of `nodecount` failed `ReadProcessMemory` calls.

`array_value` is the same step 2 for a single 1-based index: `idx1` must be in
`[1, sizearray]`, the slot must be non-nil, and `out16` is zeroed on failure.

## `TString` (for `read_string_value`)

Needed only to turn a tag-5 payload into bytes.

| off | size | field | conf | evidence (1594 VA, bytes) |
|---|---|---|---|---|
| 0x06 | 2 | `atom` (intern cache) | med | `0x1F5A3CC 0f b7 43 06` (`movzx eax,word [rbx+6]`), stored back at `0x1F5A3FD 66 89 43 06` after the intern call |
| 0x08 | 8 | `next` (bucket chain) | high | `0x156A783 48 8b 49 08` (`mov rcx,[rcx+8]`) walks the intern bucket |
| 0x10 | 4 | `hash` (uint32) | **high** | `0x156A776 8b 41 10` / `0x156A779 39 43 10` (equality compares `len` first, then `hash`) |
| 0x14 | 4 | `len` (uint32) | **high** | `0x156A76A 44 8b 43 14` / `0x156A770 44 3b 41 14`; `0x1F5A3E5 44 8b 43 14` |
| 0x18 | - | `data[]` inline | **high** | `0x1F5A3E9 48 8d 53 18` (`lea rdx,[rbx+0x18]`) passed as the source of `luaS_newlstr(L, str+0x18, str+0x14)` together with the `len` load above |

0.750 `lobject.h` puts `atom` at `+4` (3-byte `CommonHeader` + 1 pad); this
build reads it at `+6`, so two bytes sit between the header and `atom`. See
Uncertainties.

## Selftest

`tools/table_selftest.cpp` builds synthetic `LuaTable` (0x30), `LuaNode` (4 x
0x20), array (4 x 0x10) and `TString` buffers on the stack at the offsets above,
then checks: null/wrong-tag/negative-`sizearray`/absurd-`lsizenode` refusal,
every `view()` field, `array_value` in-range / nil-hole / out-of-range /
zero-and-negative, `node_at` for a live string key with `next = 2` packed into
its tag dword, an empty slot, a DEADKEY tombstone and an out-of-range index,
`for_each_entry` ordering (array keys 1,3,4 then nodes 0 and 3) and its
suppression of the nil hole and both dead nodes, an empty table, a table whose
`nodes` pointer is unmapped, and `read_string_value` for a real string, an
empty string, a wrong tag, a too-small pointer, an unmapped pointer and an
absurd length.

Build (all output under `%TEMP%\b3_table\`, never the repo root):

```bat
call "%VS%\VC\Auxiliary\Build\vcvars64.bat"
cl /nologo /std:c++20 /O2 /GS /EHsc /W3 /utf-8 /Zi ^
   /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS ^
   /I"<repo>\src" /Fd:"%TEMP%\b3_table\\" /Fo:"%TEMP%\b3_table\\" ^
   /Fe:"%TEMP%\b3_table\table_selftest.exe" ^
   "<repo>\tools\table_selftest.cpp" "<repo>\src\core\vm_table.cpp" "<repo>\src\common\mem.cpp"
```

`/Fd` is required: without it `/Zi` drops `vc140.pdb` in the working directory.

Result:

```
table_selftest: all checks passed
exit code: 0
```

## Uncertainties

- **`+0x07` (the `0xFF` byte).** `0x24C4F4B` writes `0xFF` there on every new
  table, but no read of `Table+0x07` was found in this pass. It may be the
  0.750 `nodemask8` (which 0.750 initialises differently) or a metamethod cache
  byte. `vm_table` does not expose it, so nothing depends on the guess.
- **`TString+0x04..+0x05`.** The 0.750 header is `tt, marked, memcat, pad,
  atom(2), pad(2)` -> `atom` at `+4` and `next` at `+8`. Here `atom` reads at
  `+6` (`0x1F5A3CC`) while `next` is still at `+8` (`0x156A783`), so two
  unidentified bytes precede `atom`. `len`/`data`/`hash` are unaffected and
  carry the reader.
- **Header byte order `tt/memcat/marked`.** `0x24C4F35` sets `+0 = tt`,
  `0x24C4F43` sets `+1` from the memcat argument register, `0x24C4F3B` sets
  `+2` from the colour value. 0.750's `CommonHeader` declares
  `tt, marked, memcat`, i.e. the opposite order for bytes 1 and 2. Not used by
  `vm_table` (it only reads `+0`), but worth flagging before anything reads
  `memcat` or `marked`.
- **`aboundary` semantics.** `0x254FA54..0x254FA65` proves `+0x0C` is a signed
  int that is negated when negative, and that the positive path falls back to
  `sizearray`. Whether the negative form means "array boundary" or "last free
  node" was not chased further; the reader ignores the field entirely and uses
  `sizearray`.
- **`nodes == dummynode` is not special-cased.** An empty table reports
  `nodecount = 1` pointing at the static all-zero node, so `for_each_entry`
  reads one dead node and emits nothing. That is correct but means `nodecount`
  is not a count of *live* entries - callers wanting occupancy must count
  `live` flags themselves.
- **Not verified against a live process.** Every offset comes from the image
  dump. The selftest proves the reader against synthetic buffers, not against a
  running Roblox heap; `tools/sunc_live.ps1` is where a live round-trip would go.
---

*rbxexec — by ＳＵＫＵＮＡ*

