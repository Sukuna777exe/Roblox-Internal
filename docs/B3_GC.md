# B3_GC — 0.751.1594 GC object enumeration (global_State page lists)

Target image: `%LOCALAPPDATA%\rbxexec\capmem1594b.bin`
(0.751.0.7511594, file offset == RVA). 1591 `capmem.bin` addresses shift
`+0x340` in the `0x24C/0x24E/0x254/0x255` regions. Shipped walker:
`src/core/vm_gc.hpp` / `src/core/vm_gc.cpp` (`rbx::vmgc`), test:
`tools/gc_selftest.cpp`.

## 1. Headline correction: there is no `allgc` GCObject list

Modern Luau (0.750 source in `build\luau-0.750\VM\src`, confirmed instruction-
for-instruction in the 1594 image) does **not** link GC objects through a
`global_State::allgc` head. Every GC object is carved from a `lua_Page`, and
the pages are linked from `global_State`. The only complete enumeration of
live GC objects is therefore a **page walk**, which is exactly what the
client's own sweep does (`sweepgcopage` at `0x24E17D0`) and what the shipped
`push_envs` already exploits (`src/luau/api.cpp:1513` walks `g+0x1b8` pages).

Consequences for the brief:

- (1) "allgc list head offset" → the page-list heads in §2. `GCObject+0x08`
  (`gclist`) links only the gray/grayagain/weak working lists, never all
  objects.
- (2) GCObject header layout (§3) is as briefed: tt `+0x00`, marked `+0x02`,
  link `+0x08`.
- (3) Tag values (§4): the brief's `proto=10, upval=11` is **wrong** for this
  build — it omits buffer/class/object/deadkey. Verified: proto=14, upval=15.
- (4) `global_State` from a thread: `[L+0x20]` is correct (§2).

## 2. global_State page lists

`g = *(void**)(L+0x20)` — every GC entry point loads it there with `rcx=L`:
`0x24E11C6 mov rbx,[rcx+0x20]` (atomic), `0x24E1AA2` (singlestep),
`0x24E20BA` (fullgc), `0x24E1889 mov rax,[r15+0x20]` (sweep, r15=L) in the
1594 image; also `luau::kGlobalOffset = 0x20` (`src/luau/api.hpp:50`), used
by `push_envs` (`api.cpp:1510`).

| global_State field | Offset | Evidence (1594) |
|---|---|---|
| `allgcopages` (main collectable-object page list) | `+0x1b8` | `0x24E2101 mov rax,[rbx+0x1b8]; 0x24E210A mov [rbx+0x70],rax` (sweep cursor init = 0.750 `g->sweepgcopage = g->allgcopages`); allocator slow paths pass `&g+0x1b8` as the page-list head: `lea r8,[rbp+0x1b8]` at `0x2552347` (newLclosure), `lea r8,[rbp+0x1b8]` at `0x24C4E52` (newtable); `api.cpp:1513` reads `[g+0x1b8]` |
| `sweepgcopage` cursor | `+0x70` | written at `0x24E210A`; singlestep tries it first (`0x24E1AF9 cmp qword [rbx+0x70],0; 0x24E1AFE lea rdx,[rbx+0x70]`) |
| `allgcopages_cage` | `+0x4b0` | `0x24E2115 mov [rbx+0x608],rax` with `rax=[rbx+0x4b0]` at `0x24E210E` (cage sweep cursor reset, mirroring main) |
| `sweepgcopage_cage` cursor | `+0x608` | singlestep fallback `0x24E1B0E lea rdx,[rbx+0x608]`, passed as `&cursor` to sweep helper at `0x24E1B5A` |
| `taggedpageset[8]` | base `+0x2f00`, stride `0x150` | reset loop `0x24E2122..0x24E218B`: `[g+0x2f08]=[g+0x2f00]`, `[g+0x3058]=[g+0x3050]`, … ×8 (allpages `+0x00` → sweeppage `+0x08`); singlestep `0x24E1B32 imul rcx,r8,0x150; 0x24E1B39 lea rdx,[rbx+0x2f08]`; counter dword `[g+0x3840]` bounds the index (`cmp r8d,8` at `0x24E1B2C`), and `memcatbytes` begins at `+0x3848` right after set 7 |
| `mainthread` | `+0x1e8` | atomic marks roots through it (`0x24E10A3 mov rdx,[rbx+0x1e8]`); also `api.hpp` pushthread note |

Tagged sets: `TAGGED_PAGESET_BASE = LUA_TSTRING(5)` (0.750 `lstate.h:84`), so
set *i* holds tag `i+5` allocations; the buffer set is index `10−5 = 5`
(head at `g+0x2f00+5·0x150 = g+0x3590`). The sweep helper only ever processes
types −1 (main/cage), 4 (double-vector) and 10 (buffer) — §5 — so in this
build only the buffer set is expected to be populated; the walker still reads
every set head at `+0x00` with full page validation, so a populated set is
walked rather than missed.

## 3. GCObject header (+0x00 tt, +0x02 marked, +0x08 gclist)

`reallymarkobject(g=rcx, o=rdx)` at `0x24DE850`, 1594 image:

```
024DE85A  and  byte ptr [rdx+2], 0xfc        ; marked at +0x02: clear white bits
024DE868  movzx eax, byte ptr [rbx]           ; tt at +0x00 (rbx=o)
024DE86B  sub  eax, 4 ; cmp eax, 0xb ; ja out ; switch over tt 4..15
024DE8D0  lea  rax, [rbx+8]                   ; &o->gclist
024DE8D4  mov  rbx, qword ptr [rbx+8]         ; follow link at +0x08
024DE8E5  sub  rbx, rax ; je done             ; self-pointer sentinel terminates
024DE940  or   byte ptr [rbx+2], 4            ; leaf handler: set black bit
```

Builder writes agree (`docs/CLOSURE_RVE.md` §2): C-closure builders store
`tt=7` at `obj+0`, `marked = byte[g+0x12]&3` at `obj+2`. `+0x08` is *reused*
as the page free-list link while a block is free (`kGCOLinkOffset` in 0.750
`lmem.cpp:152`; builder fast path `mov rax,[rdi+8]` at `0x1F5BEEA` in the
1591 doc) — a walker must therefore never follow `+0x08` as an object list.

**Link encoding (uncertainty):** the chain loop decodes
`next = stored − (o+8)` and stops when the result is 0, i.e. the stored link
appears to be relative-to-`&o->gclist` (or an equivalent encoding), not a
plain absolute pointer. This was not fully decoded; the shipped walker does
not use `gclist` at all, so nothing depends on it.

## 4. Tag values (verified)

| tag | name | class | evidence |
|---:|---|---|---|
| 0 | nil | value | `LUA_TNIL=0` (`lua.h:76`); LClosure nil-inits tag dword 0 (`0x2552130`); freed GC blocks have tt byte 0 (§5) |
| 1 | boolean | value | `lua.h:77`; `luau::Types` default (`api.hpp:137`) |
| 2 | lightuserdata | value | enum order between boolean/number (`lua.h:79-80`) |
| 3 | number | value | enum order (`lua.h:80`) |
| 4 | vector | value (this build) | `Types.vector=4` (`api.hpp:140`, live build note); reallymark switch still has a tt=4 case (double-vector builds) → leaf handler |
| 5 | string | GC | `mov dword [r13+0xc],5` TString push (CLOSURE_RVE §2); atomic upvalue scan `cmp dword [rax+0xc],5; jl skip` at `0x24E120E` — tag ≥5 ⟹ GC pointer (the iscollectable boundary, `lua.h:87` comment) |
| 6 | table | GC | registry-tag derivation: table=6 with vector present, 5 without (`api.cpp:402-414`, `set_types_from_table_tag`) |
| 7 | function | GC | `cmp dword [rsi+0xc],7` precall (CLOSURE_RVE §2); builder `mov byte [rdi],7` |
| 8 | userdata | GC | enum order after function (`lua.h:91`); reallymark case `0x24DE89E` (udatamark/`[g+0x4448]` per-tag table) |
| 9 | thread | GC | enum (`lua.h:92`); reallymark case → `0x24DE95E`; lua_State objects carry tt 9 |
| 10 | buffer | GC | enum (`lua.h:93`); sweep type test `cmp ecx,0xa` at `0x24E183D` (free via `0x256A200`, the tagged-free path) |
| 11 | class | GC | enum (`lua.h:94`); reallymark shares function handler `0x24DE972` with 7/12 |
| 12 | object | GC | enum (`lua.h:95`); shares `0x24DE972` |
| 13 | deadkey | GC-only | enum (`lua.h` after object); reallymark case → `0x24DE97E` (immediate bail — tombstones are never marked) |
| 14 | proto | GC-only | enum "may never show up in TValue tags" (`lua.h:109`); reallymark case → `0x24DE968` |
| 15 | upval | GC-only | enum (`lua.h:110`); `luau::kTagUpval = 15` (`api.hpp:306`) confirmed against closure morph code; reallymark case → `0x24DE91B` (chain loop §3) |

Jump-table decode (`reallymarkobject`, table at RVA `0x24DE990`, entries are
image-relative RVAs; index = tt−4, 12 entries for tt 4..15):
4→`0x24DE940`, 5→`0x24DE940`, 6→`0x24DE954`, 7→`0x24DE972`, 8→`0x24DE89E`,
9→`0x24DE95E`, 10→`0x24DE940`, 11→`0x24DE972`, 12→`0x24DE972`,
13→`0x24DE97E`, 14→`0x24DE968`, 15→`0x24DE91B`.
Leaf handler `0x24DE940` is just `or byte [rbx+2],4; ret` — strings, buffers
(and double-vectors) have no children.

## 5. Page walk recipe (what sweepgcopage does, what the walker does)

`sweepgcopage` at `0x24E17D0` (called from singlestep `0x24E1A90` with
`rdx=&cursor`, type id in the 5th-arg slot): `rdi=[rdx]` page,
`rax=[rdi+8]` saves `page->next` before any freeing (`0x24E1820`), advances
via `mov rdi,r11` at `0x24E1A3B`. Type dispatch at `0x24E182B`: `ecx==-1` →
generic walk `0x24E1968`; `ecx==4` → vector page `0x24E1907`;
`ecx==0xa` → buffer walk `0x24E1846` (same math, tagged free);
anything else → next page, no sweep.

Generic walk (`0x24E1968..0x24E19FC`, buffer walk identical at `0x24E1846`):

```
blockSize = i32 [page+0x24]                 ; 0x24E1968
rcx       = page+0x40                       ; data
count     = (i32 [page+0x20] − 0x40) / blockSize
if i32 [page+0x38] == 1: rcx = [rcx]        ; flags&1: indirect dataptr
start     = rcx + i32 [page+0x30] + blockSize   ; freeNext+blockSize
end       = rcx + count*blockSize
busy      = i32 [page+0x34]
for (p = start; p != end; p += blockSize) {
    if (byte [p] == 0) continue;            ; tt==LUA_TNIL: already freed
    marked = byte [p+2]; ...dead test...    ; sweep frees or re-whites here
}
```

Page header fields (allocator `0x254D370` init, 1594 = 1591 `0x254D030+0x340`;
`f_alloc.txt`): `[rax+0x20]=totalSize` (`0x254D3B4`), `[rax+0x24]=objSize`
(`0x254D3CA`), zeroed `+0x00/+0x08/+0x10/+0x18/+0x28`, `[page+0x30] =
(count−1)*objSize` then every carve does `page+0x30 −= objSize; page+0x34++`
(builder consume step), insert `[r9+8]=old; [rbx]=r9` (`0x254D3E6/0x254D3F2`,
rbx = the `&g+0x1b8`-style head passed by the caller). Pool wrapper is
`0x254DCD0` in 1594 (1591 `0x254D990+0x340`; verified head:
`0x254DCF6 mov r9d,[rax+rbx*4]` class→size table at `0x8729C20`,
`0x3FE8/0x7FE8` page targets) — note the brief's "pool `0x254D990` (verify)"
is the *1591* number; at `0x254D990` in 1594 sits mid-function debris.

Carve math the walker relies on: `freeNext` starts at `(count−1)*blockSize`,
each carve takes the block at `data+freeNext` and decrements, so after *k*
carves the carved region is `[data+freeNext+blockSize, data+count*blockSize)`
— the sweep region. A count=1 standalone page ends at `freeNext=−blockSize`
→ region starts exactly at `data`. Freed blocks keep their slot but with
tt byte reset to 0 by freeobj (`0x24E03A0` generic / `0x256A200` tagged),
which is why tt==0 is the skip test and no free-list traversal is needed.

### Walker (`rbx::vmgc`)

`for_each` walks, in order: main list `g+0x1b8`, cage list `g+0x4b0`, then
tagged pageset heads `g+0x2f00+i*0x150` (i=0..7). Per page it applies the
sweep math above with defensive clamps the sweep doesn't need (client-internal
callers can trust invariants; an injected reader cannot):

- page must be 16-aligned; `blockSize ∈ [16, 0x100000]`, multiple of 8;
  `pageSize ∈ (0x40, 0x400000]` and `≥ 0x40+blockSize`;
- `start_off = freeNext+blockSize` clamped to `[0, count*blockSize]`
  (a torn page can only shrink the walk, never aim below `data`);
- every read via `rbx::mem::read` (RPM on self — cannot fault); first failed
  read stops that list, already-visited objects stand;
- budgets: 20M objects, 250k pages total (cycle fall-back);
- `state_ok`: `[L+0x20]` readable + `g` readable through `+0x1b8` + main head
  null-or-readable. `tt_of`: byte at `obj+0x00` or −1. `count` = `for_each`
  with a counting callback (no allocation anywhere).

## 6. Live verification notes

1. On a job thread with a real `lua_State*`: `state_ok(L)` true;
   `count(L) > 0`. Histogram by `tt_of`: expect strings/tables/functions/
   threads/protos/upvals present; buffers only if the script made any.
2. Cross-check against `push_envs`: the set of tt==7 objects with
   `isC==0` (`byte[obj+5]==0`) found by `for_each` must be a superset of the
   envs `push_envs` reports (it caps at 1500 envs / 8192 pages — `api.cpp:1520`).
3. Tagged sets: read `[g+0x2f00+i*0x150]` for i=0..7 on the live client.
   Expect only set 5 (buffer, `g+0x3590`) non-null after `buffer.create`;
   if any other set head is non-null, the walker already covers it.
4. Cage list: `g+0x4b0` expected null/small unless caged allocations ran.
5. Sanity: every visited `obj` must satisfy `tt_of(obj) != 0` and
   `tag_name(tt)` non-null; tt>15 indicates a walk bug or a type added later.

## 7. Uncertainties

- **`gclist` encoding** (§3): relative-link decode observed, not fully
  derived. Walker-independent.
- **Tagged pageset layout order**: allpages at `+0x00` / sweeppage at `+0x08`
  is read from the reset copies (`0x24E2122ff`); the 0.750 header lists
  freepages first, so if 1594 kept that order the copies would be
  freepages[0]→freepages[1] — implausible. Live check §6.3 settles it; the
  walker's page validation rejects freelist-head garbage most of the time,
  but a freepage mistaken for an allpage could yield phantom visits.
- **Cage head `+0x4b0`**: single-copy evidence (`0x24E210E/0x24E2115`);
  label is by analogy to 0.750 `allgcopages_cage`. If the label is wrong the
  worst case is one extra bogus list walk, stopped by validation/readback.
- **`flags&1` indirect data**: `cmp dword [page+0x38],1` at `0x24E1980` then
  `mov rcx,[rcx]` — treated as dataptr for large-object pages. Which
  allocations set it was not traced.
- **Concurrency**: the walker does not park GC. A concurrent step can free
  or recycle a slot between the tt read and the callback; tt is re-read per
  slot and freed blocks read tt==0, which bounds the damage to at most
  visiting a just-recycled object under its new type. For a stable snapshot,
  run on the VM thread while GC is quiesced.
- **tt==4 in the switch**: present for double-vector builds; in this build
  vector is a TValue-only type (tag 4, never a GCObject header), so no
  visited object should report tt 4. If one does, suspect walk misalignment.
---

*rbxexec — by ＳＵＫＵＮＡ*

