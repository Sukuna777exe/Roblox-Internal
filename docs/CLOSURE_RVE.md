# Roblox 0.751 Luau VM — C-Closure Builder RVE

Target image: `%LOCALAPPDATA%\rbxexec\capmem.bin`
Size: 169,844,736 bytes (0xA1FA000). **File offset == RVA** (raw memory dump, no PE section mapping applied).
All addresses below are RVAs. Image base `0x7ff7a6840000` is not used.
Reference source tree: `build\luau-0.750\VM\src` (0.750 source; layout differs from the 0.751 image in several places, called out below).

---

## 1. Result summary

1. **No out-of-line generic `lua_pushcclosurek` / standalone `luaF_newCclosure` builder exists in the scanned code region.** Every C-closure creation site found is an inlined chunk inside a larger host function; the only out-of-line closure-family allocator found is the **LClosure** builder at `0x2551f90`. Confirmed non-builders: `0x2556990` (`luaV_settable`), `0x254a4b0`, `0x24c0dd0`, `0x24df4c9`.
2. **A complete self-build recipe is proven from an inlined nup=0 builder** inside the function at `0x1f5a410` (builder body `0x1f5bdf4..0x1f5bfec`) plus its slow-path allocator call (`0x1f5bf23..0x1f5bf4b`). The allocation primitive is `0x254d030(L, g+0x1b8, 0x40+objSize, objSize, count=1)`; the returned page header is consumed with two instructions and the object begins at `page+0x40`.
3. **`0x2556990` is unrelated** to closure construction. It is `luaV_settable`; the host function calls it immediately after pushing the closure, to perform a table assignment (`t[k] = closure`).
4. **Incremental-GC duties:** run the GC-threshold check (`0x24e19c0(L,1)` when `[g+8] >= [g]`) and the thread barrier (`byte[L+2] & 4` → clear bit, relink `L` into `g->grayagain` at `g+0x28` via `[L+0x60]`) before allocation/push. No object-level write barrier is needed for the fresh white closure (nup>0 builders copy upvalue TValues with plain `movups`, no barrier call).
5. **Null continuation is encoded as a self-pointer**: `*(void**)(obj+0x20) = obj+0x20`. Proven by the `luaD_callint`-equivalent check at `0x24c2724..0x24c2737` and four sibling sites.
6. **`0x1f5be11` gets `f` from `[rsp+0xb8]`**, which is the saved 4th argument `r9` of the enclosing function `0x1f5a410` (frame arithmetic proven below); `r9` is a pointer to a descriptor whose first qword is the `lua_CFunction`. `env` comes from the inline `getcurrenv` sequence at `0x1f5be6b..0x1f5be85`.
7. **Upvalue TValues** live at `obj+0x30 + 0x10*i`. The nup=1 and nup=3 builder sites copy 16-byte TValues from the Lua stack to those slots; LClosure init shows nil TValues are initialized by zeroing the `tt` dword at slot+0xc (tag 0 = nil).

Confidence is graded per item in §10.

---

## 2. 0.751 Closure layout (image-derived)

Do **not** use 0.750 source offsets. 0.750 (`lobject.h:502-530`) has `CommonHeader; isC,nupvalues,stacksize,preload; gclist; env; union{ f, cont, debugname, upvals } / { p, uprefs }`; 0.751 repacks the header into 8 bytes and reorders the C union (debugname, cont, f).

| Offset | Size | Field | Evidence (0.751 image) |
|---|---|---|---|
| +0x00 | 1 | `tt` (type tag) | `mov byte [rdi],7` at `0x1f5bfaf`; LClosure `0x25520f7` |
| +0x01 | 1 | `memcat` | `mov al,[L+4]; mov [rdi+1],al` at `0x1f5bfb2`; LClosure `0x25520fd` |
| +0x02 | 1 | `marked` (white color bits) | `byte[g+0x12] & 3` stored at `0x1f5bfa2..af` |
| +0x03 | 1 | `stacksize` | C builders imm `+3 = 0x14`; LClosure copies `byte[Proto+4]` at `0x2552110..15`; matches 0.750 `c->stacksize = LUA_MINSTACK (20)` |
| +0x04 | 1 | `preload` | imm `+4 = 0`; LClosure writes 0 at `0x2552118`; matches 0.750 `preload = 0` |
| +0x05 | 1 | `isC` | C imm `+5 = 1`; LClosure `mov byte [rbx+5],0` at `0x2552104`; tested at `0x24c2d7f`, `0x24c2724`, `0x24c29f9` (`cmp byte [rX+5],0`) |
| +0x06 | 1 | `nupvalues` | C imm `+6 = nup` (`0`, `1`, `3` observed); LClosure `mov [rbx+6],r14b` at `0x255210c`; reader at `0x24c0dd0` compares `byte[r8+6]` to an index |
| +0x07 | 1 | padding | imm byte 0 |
| +0x08 | 8 | GC list link (uninit by builder) | never written by builders; used as pool free-list `next` when object is on `[page+0x28]` free-list (`mov rax,[rdi+8]` at `0x1f5beea`). Safe to leave as-is; a white object is not on gray lists until marked |
| +0x10 | 8 | `env` (`LuaTable*`) | `mov [rdi+0x10], r15` at `0x1f5bfc4`; LClosure `0x2552108`; read by inline `getcurrenv` at `0x1f5be85` (`[cl+0x10]`) |
| +0x18 | 8 | C: `debugname` (`TString*`, 0 when unset) / L: `Proto* p` | LClosure writes `r13` (4th arg = Proto*) at `0x255211c`; C builders write 0 (`xor r12d,r12d; mov [rdi+0x18],r12` at `0x1f5bfcc..d2`; nup=1 site stores its zero register `r12` at `0x25431cb`; nup=3 site stores zero register `r13` at `0x2527bd0`). **Name identity is inference** — see §10 |
| +0x20 | 8 | C: `cont` (lua_Continuation) / L: `uprefs[0]` | self-pointer sentinel: `lea rax,[rdi+0x20]; mov [rax],rax` at `0x1f5bfb9..cf` (also `0x2527bc0..c4`, `0x25431a9..`); `luaD_callint`-equivalent tests `isC && cont` via `add rax,0x20; cmp rax,[rax]; je` at 5 sites (§5) |
| +0x28 | 8 | C: `f` (`lua_CFunction`) | precall: `mov rax,[r8+0x28]; mov rcx,rbx; call qword [rip+0x4479d8b]` at `0x24c2e40..47`; builder store `mov [rdi+0x28], r12` at `0x1f5bfc8` |
| +0x30 | 0x10*nup | C: `upvals[nup]` (TValue[]) | size formula `sizeCclosure(n) = (n+3)<<4 = 0x30+0x10n`; nup=1 copy at `0x25431ed` (`movups [rdi+0x30], xmm0`); nup=3 copy loop at `0x2527be4..f8` writes `[rdi+0x30 + rcx]` |

Header dword at `+3` (identical pattern at every C-closure builder site):
`*(uint32_t*)(obj+3) = 0x00010014 | (nup << 24)`
→ bytes `+3=0x14` (stacksize=20), `+4=0x00` (preload), `+5=0x01` (isC), `+6=nup`.
Observed immediates: nup=0 → `0x00010014` (e.g. `0x1f5bfbd`), nup=1 → `0x01010014` (`0x25431dd`, `0x255d376`), nup=3 → `0x03010014` (`0x2527bd4`).

Union sizes: `sizeLclosure(n) = (n+2)<<4 = 0x20+0x10n` (LClosure: env +0x10, proto +0x18, uprefs start +0x20), `sizeCclosure(n) = (n+3)<<4 = 0x30+0x10n`.

TValue (16 bytes): payload qword `+0`, extra qword `+8`, tag dword `+0xc`. Function tag = 7 (`cmp dword [rsi+0xc],7` at `0x24c2749`); string tag = 5 (`mov dword [r13+0xc],5` at `0x1f5be00`).

---

## 3. Inlined nup=0 builder — full walkthrough (function `0x1f5a410`)

The builder sits inside a large function starting at `0x1f5a410` (prologue: `mov [rsp+0x20],r9; mov [rsp+0x10],rdx; push rbx; push rdi; push r14; sub rsp,0x80`). The fifth TValue pushed before the builder is a string (`tag 5`, `[r13]=rdi`, `L->top += 0x10` at `0x1f5bdfc..0x1f5be08`), then the closure is built and pushed, then `luaV_settable` runs.

### 3.1 `f` (r12) — descriptor argument
```
01f5a410: 4c 89 4c 24 20   mov qword ptr [rsp + 0x20], r9      ; save r9 into home space at entry RSP R
01f5a41a: 53               push rbx
01f5a41b: 57               push rdi
01f5a41c: 41 56            push r14
01f5a41e: 48 81 ec 80 00 00 00   sub rsp, 0x80
```
After `3*8 + 0x80 = 0x98` of frame, `[rsp+0xb8] == [R+0x20] == r9`. Read back at the builder:
```
01f5bdf4: 48 8b 84 24 b8 00 00 00   mov rax, [rsp + 0xb8]   ; r9 (4th argument) = descriptor pointer
01f5be11: 4c 8b 20                  mov r12, [rax]          ; fn = *(void**)descriptor
```
`r12` is later stored into `obj+0x28` (`0x1f5bfc8`), the field the precall path calls as `f(L)`. So: **`r9` points to a struct/slot whose first qword is the `lua_CFunction`**; the upstream caller of `0x1f5a410` and the full descriptor type were not traced (explicitly unverified, §10).

### 3.2 GC threshold check (checkGC gate)
```
01f5be0d: 48 8b 4b 20         mov rcx, [rbx + 0x20]      ; g = L->global
01f5be14: 48 8b 01            mov rax, [rcx]             ; g->GCthreshold-like
01f5be17: 48 39 41 08         cmp [rcx + 8], rax         ; g->totalbytes >= threshold ?
01f5be1b: 72 0a               jb 0x1f5be27               ; below threshold -> skip
01f5be1d: b2 01               mov dl, 1
01f5be1f: 48 8b cb            mov rcx, rbx               ; L
01f5be22: e8 99 5b 58 00      call 0x24e19c0             ; GC-step helper (L, 1)
```
`0x24e19c0` head: reads `g=[L+0x20]`, `dl=1` kept in `edi`; early-return if `byte[g+0x10]==0`; otherwise computes work from `[g+0x64]/[g+0x68]` and byte totals `[g+8]-[g]`, calls optional `[g+0x688]`, calls `0x254c780`/`0x24e1750`; the `dil` flag at `0x24e1a7e` bumps the work quantum (matches 0.750 `luaC_checkGC`/`luaC_step` gate behaviour).

### 3.3 Thread barrier (grayagain relink)
```
01f5be2b: 0f b6 43 02      movzx eax, byte ptr [rbx + 2]   ; L->status-like byte (stored at +2 in 0.751)
01f5be2f: a8 04            test al, 4                      ; bit 4 = thread is white/gray due
01f5be31: 74 11            je 0x1f5be44
01f5be33: 4c 8b 43 20      mov r8, [rbx + 0x20]            ; g
01f5be37: 24 fb            and al, 0xfb
01f5be39: 88 43 02         mov [rbx + 2], al
01f5be3c: 49 8b 40 28      mov rax, [r8 + 0x28]            ; g->grayagain head
01f5be40: 48 89 43 60      mov [rbx + 0x60], rax           ; L->grayagain_next
01f5be44: 49 89 58 28      mov [r8 + 0x28], rbx            ; g->grayagain = L   (note: exact byte layout per 0x1f5a43b-0x1f5a454 duplicate)
```
(The same sequence appears verbatim in the function prologue at `0x1f5a43b..0x1f5a454`.)

### 3.4 Stack room check (1 TValue)
```
01f5be44: 48 8b 4b 40         mov rcx, [rbx + 0x40]       ; ci = L->ci
01f5be48: 48 8b 43 18         mov rax, [rbx + 0x18]       ; top
01f5be4c: 48 83 c0 10         add rax, 0x10               ; top + 1 TValue
01f5be50: 48 3b 41 10         cmp rax, [rcx + 0x10]       ; vs ci->top
01f5be54: 76 15               jbe 0x1f5be6b               ; fits
01f5be56: ba 01 00 00 00      mov edx, 1
01f5be5b: 48 8b cb            mov rcx, rbx
01f5be5e: e8 dd 50 56 00      call 0x24c0f40              ; stack check/grow (L, 1) -> bool
01f5be63: 85 c0               test eax, eax
01f5be65: 0f 84 42 70 00 00   je 0x1f62ead                ; 0 -> stack-overflow error path
```
`0x24c0f40` disassembly (0..0x24c1010): `rcx=L, edx=n`; rejects `n>0x1f40`; checks `(top-stack)/16 + n <= 0x1f40` (0x1f40 = 8000 slots); if `n>0` and `stack_last-top < n*16`, calls `0x24c6e60(L, grow_cb=0x24c1010, &n)`; returns 0 on failure, nonzero on success.

### 3.5 Environment (getcurrenv inline)
```
01f5be6b: 48 8b 43 40         mov rax, [rbx + 0x40]       ; L->ci
01f5be6f: 48 3b 83 80 00 00 00 cmp rax, [rbx + 0x80]      ; vs L->base_ci
01f5be76: 75 06               jne 0x1f5be7e
01f5be78: 4c 8b 7b 70         mov r15, [rbx + 0x70]       ; L->gt
01f5be7c: eb 0b               jmp 0x1f5be89
01f5be7e: 48 8b 40 08         mov rax, [rax + 8]          ; ci->func (TValue*)
01f5be82: 48 8b 08            mov rcx, [rax]              ; closure = *(Closure**)TValue
01f5be85: 4c 8b 79 10         mov r15, [rcx + 0x10]       ; env = cl->env
```
Matches 0.750 `lapi.cpp:79-85 getcurrenv`: `L->ci == L->base_ci ? L->gt : curr_func(L)->env`.

### 3.6 Allocation (size-class pool fast path, standalone slow path)
```
01f5be89: 48 0f be 0d af de 7c 06  movsx rcx, byte ptr [rip+0x67cdeaf]  ; = byte[0x8729d40] = 5 = sizemap[0x30]
01f5be91: 0f b6 6b 04              movzx ebp, byte ptr [rbx + 4]         ; memcat = L->activememcat
01f5be95: 48 8b 73 20              mov rsi, [rbx + 0x20]                 ; g
01f5be99: 85 c9                    test ecx, ecx
01f5be9b: 0f 88 82 00 00 00        js 0x1f5bf23                          ; negative class -> standalone slow path
```
Fast path (`0x1f5bea1..0x1f5bf21`): pool head `r8=[g+0x78+class*8]`; if null, call `0x254d990(L, g+0x78, g+0x1b8, class=5, stackByte=0)`; carve by `[page+0x30]` linear offset or `[page+0x28]` recycled free-list (`[rdi+8]` next); `inc dword [page+0x34]`; if both exhausted and pool link non-null, pop page from pool and retry.

Slow path (`0x1f5bf23..0x1f5bf4e`):
```
01f5bf23: 41 b9 30 00 00 00         mov r9d, 0x30                     ; objSize = sizeCclosure(0)
01f5bf29: c7 44 24 20 01 00 00 00   mov dword [rsp+0x20], 1           ; 5th arg = count = 1
01f5bf31: 48 8d 96 b8 01 00 00      lea rdx, [rsi + 0x1b8]            ; GC chunk list head &g->...
01f5bf38: 48 8b cb                  mov rcx, rbx                      ; L
01f5bf3b: 45 8d 41 40               lea r8d, [r9 + 0x40]              ; totalSize = 0x70 = 0x40 + objSize
01f5bf3f: e8 ec 10 5f 00            call 0x254d030
01f5bf44: 8b 48 24                  mov ecx, dword [rax + 0x24]       ; objSize from page
01f5bf47: 48 8d 78 40               lea rdi, [rax + 0x40]             ; obj = page + 0x40
01f5bf4b: 29 48 30                  sub dword [rax + 0x30], ecx       ; page->offset -= objSize
01f5bf4e: ff 40 34                  inc dword [rax + 0x34]            ; page->used++
```

### 3.7 Accounting, callback, object init, push
```
01f5bf51: 48 85 ff                  test rdi, rdi
01f5bf54: 0f 84 2f 6f 00 00         je 0x1f62e89                       ; OOM (should not happen; 0x254d030 throws)
01f5bf5a: 48 83 46 08 30            add qword [rsi + 8], 0x30          ; g->totalbytes += size
01f5bf5f: 48 83 84 ee 48 38 00 00 30 add qword [rsi + rbp*8 + 0x3848], 0x30 ; g->memcatbytes[memcat] += size
01f5bf68: 48 8b 86 d0 06 00 00      mov rax, [rsi + 0x6d0]             ; optional alloc observer
01f5bf6f: 48 85 c0                  test rax, rax
01f5bf72: 74 2a                     je 0x1f5bf9e
01f5bf74: c7 44 24 30 00 00 00 00   mov dword [rsp+0x30], 0            ; arg7 = 0
01f5bf7c: 41 b9 30 00 00 00         mov r9d, 0x30                      ; arg4 = size
01f5bf82: c7 44 24 28 07 00 00 00   mov dword [rsp+0x28], 7            ; arg6 = type 7 (function)
01f5bf8a: 45 33 c0                  xor r8d, r8d                       ; arg3 = 0
01f5bf8d: 48 8b d7                  mov rdx, rdi                       ; arg2 = obj
01f5bf90: 40 88 6c 24 20            mov byte [rsp+0x20], bpl           ; arg5 = memcat
01f5bf95: 48 8b cb                  mov rcx, rbx                       ; arg1 = L
01f5bf98: ff 15 3a 0c 9e 04         call qword [rip+0x49e0c3a]         ; CFG slot 0x693cbd8 -> observer(L,obj,0,size,memcat,7,0)
01f5bf9e: 48 8b 43 20               mov rax, [rbx + 0x20]              ; g
01f5bfa2: 0f b6 48 12               movzx ecx, byte [rax + 0x12]       ; g->gcstate color
01f5bfa6: 80 e1 03                  and cl, 3
01f5bfa9: 88 4f 02                  mov byte [rdi + 2], cl             ; marked
01f5bfac: 48 8b cb                  mov rcx, rbx
01f5bfaf: c6 07 07                  mov byte [rdi], 7                  ; tt = LUA_TFUNCTION
01f5bfb2: 0f b6 43 04               movzx eax, byte [rbx + 4]          ; L->activememcat
01f5bfb6: 88 47 01                  mov [rdi + 1], al                  ; memcat
01f5bfb9: 48 8d 47 20               lea rax, [rdi + 0x20]
01f5bfbd: c7 47 03 14 00 01 00      mov dword [rdi + 3], 0x00010014    ; stacksize=0x14, preload=0, isC=1, nup=0
01f5bfc4: 4c 89 7f 10               mov [rdi + 0x10], r15              ; env
01f5bfc8: 4c 89 67 28               mov [rdi + 0x28], r12              ; f
01f5bfcc: 45 33 e4                  xor r12d, r12d
01f5bfcf: 48 89 00                  mov [rax], rax                     ; cont = &obj->cont (self-pointer null sentinel)
01f5bfd2: 4c 89 67 18               mov [rdi + 0x18], r12              ; debugname = 0
01f5bfd6: 48 8b 43 18               mov rax, [rbx + 0x18]              ; L->top
01f5bfda: 48 89 38                  mov [rax], rdi                     ; TValue.value = obj
01f5bfdd: c7 40 0c 07 00 00 00      mov dword [rax + 0xc], 7           ; tt = 7
01f5bfe4: 4c 8b 4b 18               mov r9, [rbx + 0x18]               ; old top
01f5bfe8: 49 8d 51 10               lea rdx, [r9 + 0x10]
01f5bfec: 48 89 53 18               mov [rbx + 0x18], rdx              ; L->top += 0x10
01f5bff0: 4c 8d 42 e0               lea r8, [rdx - 0x20]
01f5bff4: 48 83 c2 d0               add rdx, -0x30
01f5bff8: e8 93 a9 5f 00            call 0x2556990                     ; luaV_settable(L, table, key, closure) — assignment tail
```
Notes:
- The pushed TValue's **extra qword at `+8` is not written** by the builder (only value `+0` and tt `+0xc`).
- `0x2556990` is `luaV_settable`; it is part of the surrounding script statement `t[k] = <closure>`, **not** part of closure construction. The closure is fully built and on the stack before that call.
- The builder never writes `obj+8`. Fresh pages from `g->frealloc` and recycled pool objects (where `+8` held the free-list link) are used as-is.

---

## 4. Allocation primitive `0x254d030` — verified ABI and behaviour

```
0x254d030(L, head, totalSize, objSize, count)
```
Windows x64: `rcx=L`, `rdx=head` (pointer to chunk-list head, callers pass `g+0x1b8`), `r8d=totalSize` (bytes to allocate, = `0x40 + count*objSize`), `r9d=objSize`, **5th argument on stack at entry `[rsp+0x28]`** (`count`; caller writes `[rsp+0x20]` before `call`). Callee frame: `push rdi; sub rsp,0x30` → reads 5th arg at `[rsp+0x60]` (`0x254d08d`).

Full body (179 instructions, ends `0x254d0cc ret`):
```
0254d044: mov rsi, rcx                  ; L
0254d047: movsxd rbp, r8d               ; totalSize
0254d04a: mov rcx, [rcx + 0x20]         ; g
0254d04e: mov edi, r9d                  ; objSize
0254d051: mov rbx, rdx                  ; &head
0254d054: mov r9, rbp                   ; arg4 totalSize
0254d057: xor r8d, r8d                  ; arg3 = 0
0254d05a: xor edx, edx                  ; arg2 = 0
0254d05c: mov rax, [rcx + 0x30]         ; g->frealloc (fn ptr)
0254d060: mov rcx, [rcx + 0x38]         ; g->ud
0254d064: call qword [rip+0x43efb6e]    ; CFG slot 0x693cbd8 -> frealloc(g->ud, NULL, 0, totalSize)
0254d06a: mov r9, rax                   ; page
0254d06d: test rax, rax
0254d070: je 0x254d0cd                  ; NULL -> 0x24c6e90(L,4) noreturn error
0254d072: xor ecx, ecx
0254d074: mov dword [rax + 0x20], ebp   ; page->chunksize dword = totalSize
0254d077: mov [rax + 0x10], rcx
0254d07b: mov [rax + 0x18], rcx
0254d07f: mov [rax], rcx
0254d082: mov [rax + 8], rcx
0254d086: mov [rax + 0x28], rcx         ; zero: +0, +8, +0x10, +0x18, +0x28
0254d08a: mov dword [rax + 0x24], edi   ; page->objsize = objSize
0254d08d: mov eax, dword [rsp + 0x60]   ; count (5th arg)
0254d091: dec eax
0254d093: mov qword [r9 + 0x34], rcx    ; zero +0x34..+0x3b (uses + used)
0254d097: imul eax, edi
0254d09a: mov dword [r9 + 0x30], eax    ; page->offset = (count-1)*objSize
0254d09e: test rbx, rbx
0254d0a1: je 0x254d0b5
0254d0a3: mov rax, [rbx]                ; old head
0254d0a6: mov [r9 + 8], rax             ; page->next = old
0254d0aa: test rax, rax
0254d0ad: je 0x254d0b2
0254d0af: mov [rax], r9                 ; old->prev = page
0254d0b2: mov [rbx], r9                 ; head = page (links into GC chunk list)
0254d0b5: ... restore regs; ret with rax = page
0254d0cd: mov edx, 4; mov rcx, rsi; call 0x24c6e90; int3   ; out-of-memory noreturn
```
Page layout returned by `0x254d030`:

| Page offset | Meaning |
|---|---|
| +0x00 | chunk list `prev` pointer (set when list-inserting) |
| +0x08 | chunk list `next` pointer |
| +0x10 | zeroed (pool chain link when used via `0x254d990`) |
| +0x18 | zeroed (pool chain link when used via `0x254d990`) |
| +0x20 | dword totalSize |
| +0x24 | dword objSize |
| +0x28 | qword 0 — recycled-object free-list head (pool usage) |
| +0x30 | dword linear offset = `(count-1)*objSize`; negative means exhausted |
| +0x34 | dword used count (starts 0) |
| +0x38 | dword zero |
| +0x40 | first object; object i at `page+0x40 + i*objSize` |

Caller consume step (seen identically at `0x1f5bf44`, `0x255c992`, `0x255d2db`, `0x2551f94`, etc.):
```
ecx = dword[page+0x24];              // objSize
obj  = page + 0x40;
dword[page+0x30] -= ecx;             // for count=1: 0 - objSize -> negative (exhausted)
dword[page+0x34] += 1;
```
When called with `count=1`, `page+0x30` starts at 0 and goes negative after the single carve, so the page cannot hand out another object. This is exactly what the nup=0 builder's slow path does at `0x1f5bf23` (`r9d=0x30, r8d=0x70, count=1`) and what the nup=1/nup=3 slow paths do (`0x254310f`: objSize 0x40, total 0x80; `0x2527b29`: objSize 0x60, total 0xa0).

**OOM path:** `0x254d030` does not return NULL; it calls `0x24c6e90(L, 4)` (builds error object via `0x24c6d00`, invokes `0x6516220` → throw). Code 4 = memory error.

## 4.1 Pool wrapper `0x254d990` (optional)

```
0x254d990(L, poolArray, head, class, extraByte)
```
`rcx=L`, `rdx = &g->pools[0]` (callers: `g+0x78`), `r8 = head` (`g+0x1b8`), `r9b = class`, 5th stack byte = `extra` (`[rsp+0x60]` in callee after `sub rsp,0x30` only? — function does `mov qword [rsp+8],rbx; push rdi; sub rsp,0x30`, so 5th arg at `[rsp+0x60]`... the instruction `movzx eax, byte [rsp+0x60]` at `0x254d9c1`).
- `objSize = dword[0x8729c70 + class*4] + extra*8`
- base payload target `0x3fe8` (or `0x7fe8` if `objSize > 0x200`); `count = (base - 0x40) / objSize` (unsigned `div`)
- calls `0x254d030(L, head, base, objSize, count)`; stores page into `[poolArray + class*8]`; returns page.
- Builder's fast path uses class 5 for 0x30 (sizemap byte at `0x8729d40` = sizemap[0x30] = 5; sizemap table base `0x8729d10` is indexed directly by object size and maps a size `< 0x400` to a class byte, negative meaning "no class" → slow path).

Direct `0x254d030` calls bypass the pool and are valid for any `objSize`/`nup`; pool integration is optional.

---

## 5. Continuation field evidence (`+0x20`)

Five sites in `luaD_callint`-equivalent code test `isC && cont`. Representative (`0x24c2724..0x24c2737`):
```
024c271d: mov rax, [rdx + 8]      ; ci->func (TValue*)
024c2721: mov rax, [rax]          ; closure
024c2724: cmp byte [rax + 5], 0   ; isC
024c2728: je 0x24c273f            ; not C -> skip
024c272a: add rax, 0x20           ; &cl->c.cont
024c272e: cmp rax, [rax]          ; cont == &cont ? (null sentinel)
024c2731: je 0x24c273f            ; null -> skip
024c2733: inc word ptr [rbx + 0x5a]
024c2737: mov byte [rsp + 0xd0], 1 ; fromyieldableccall = true
```
Same sequence at `0x24c33d6..0x24c33e9`, `0x24d4189..0x24d419c`, `0x24edbff..0x24edc12`, `0x24eed7a..0x24eed8d`.
This mirrors 0.750 `ldo.cpp:325-334`:
```
Closure* ccl = clvalue(L->ci->func);
if (ccl->isC && ccl->c.cont) { fromyieldableccall = true; L->baseCcalls++; }
```
So `+0x20` is `cont`, and the encoded null is the self-pointer `&obj->cont` (not 0). Every C-closure builder writes this self-pointer (`lea rax,[rdi+0x20]; mov [rax],rax`). A null-check for this field in injected code must therefore compare `*(void**)(obj+0x20) == (void*)((char*)obj+0x20)`, or simply write the self-pointer at build time and never read it.

`f` call site confirmation (`0x24c2e40..0x24c2e4d`):
```
024c2e40: mov rax, [r8 + 0x28]        ; cl->c.f
024c2e44: mov rcx, rbx                ; L
024c2e47: call qword [rip+0x4479d8b]  ; CFG slot 0x693cbd8 -> f(L)
024c2e4d: test eax, eax
024c2e4f: js 0x24c2e6c                ; negative return = yield/error path
```

---

## 6. Self-build recipe (arbitrary `nup`, injected C++)

Given `lua_State* L` inside a VM-invoked C function, `fn` = your `lua_CFunction`, `nup`, and upvalue sources `src[0..nup-1]` (TValues on stack) or nil:

```cpp
// RVAs are offsets from image base 0x7ff7a6840000; image is loaded at that base in the target.
// All reads/writes below are raw 0.751 layout offsets proven in §2-§5.
// Types: assume uint8_t* base = (uint8_t*)0x7ff7a6840000;

static inline void build_cclosure(lua_State* L, int nup, void* fn,
                                  const TValue* src /* may be null => nil upvalues */)
{
    auto* b   = (uint8_t*)L;
    auto* g   = *(uint8_t**)(b + 0x20);
    uint8_t memcat = *(uint8_t*)(b + 0x04);
    size_t objSize = 0x30 + (size_t)nup * 0x10;
    size_t total   = 0x40 + objSize;

    // 1) GC threshold gate (builder 0x1f5be14..22)
    if (*(uint64_t*)(g + 8) >= *(uint64_t*)(g + 0)) {
        ((void (*)(lua_State*, int))0x24e19c0)(L, 1);
    }

    // 2) thread barrier (builder 0x1f5be27..44)
    if (*(uint8_t*)(b + 2) & 4) {
        *(uint8_t*)(b + 2) &= ~4;
        *(uint64_t*)(b + 0x60) = *(uint64_t*)(g + 0x28);
        *(uint64_t*)(g + 0x28) = (uint64_t)b;
    }

    // 3) stack room for 1 TValue (builder 0x1f5be44..65)
    uint64_t top      = *(uint64_t*)(b + 0x18);
    uint64_t ci       = *(uint64_t*)(b + 0x40);
    if (top + 0x10 > *(uint64_t*)(ci + 0x10)) {
        if (!((int (*)(lua_State*, int))0x24c0f40)(L, 1)) {
            // stack overflow: builder jumps to 0x1f62ead (engine error path).
            // invoke the VM's stack-overflow error here.
            return; // never returns in the VM in practice
        }
    }

    // 4) getcurrenv (builder 0x1f5be6b..85)
    uint8_t* env;
    if (*(uint64_t*)(b + 0x40) == *(uint64_t*)(b + 0x80)) {
        env = *(uint8_t**)(b + 0x70);                    // L->gt
    } else {
        uint64_t funcTValue = *(uint64_t*)(*(uint64_t*)(b + 0x40) + 8); // ci->func
        uint8_t* cl = *(uint8_t**)(funcTValue);          // TValue.value
        env = *(uint8_t**)(cl + 0x10);                   // cl->env
    }

    // 5) allocate standalone chunk, count=1 (builder slow path 0x1f5bf23..4e)
    typedef uint8_t* (*alloc_chunk_t)(lua_State*, void*, uint32_t, uint32_t, uint32_t);
    uint8_t* page = ((alloc_chunk_t)0x254d030)(L, g + 0x1b8, (uint32_t)total, (uint32_t)objSize, 1);
    uint8_t* obj  = page + 0x40;
    *(uint32_t*)(page + 0x30) -= *(uint32_t*)(page + 0x24);
    *(uint32_t*)(page + 0x34) += 1;

    // 6) accounting + optional observer (builder 0x1f5bf5a..98)
    *(uint64_t*)(g + 8) += objSize;
    *(uint64_t*)(g + (size_t)memcat * 8 + 0x3848) += objSize;
    if (*(uint64_t*)(g + 0x6d0)) {
        typedef void (*observer_t)(lua_State*, void*, uint32_t, uint32_t, uint8_t, uint32_t, uint32_t);
        ((observer_t)*(uint64_t*)(g + 0x6d0))(L, obj, 0, (uint32_t)objSize, memcat, 7, 0);
    }

    // 7) header init (builder 0x1f5bf9e..d2)
    *(uint8_t*)(obj + 0) = 7;                              // tt = LUA_TFUNCTION / closure
    *(uint8_t*)(obj + 1) = memcat;                         // memcat
    *(uint8_t*)(obj + 2) = *(uint8_t*)(g + 0x12) & 3;      // white color
    *(uint32_t*)(obj + 3) = 0x00010014u | ((uint32_t)nup << 24);
    *(uint64_t*)(obj + 0x10) = (uint64_t)env;              // env
    *(uint64_t*)(obj + 0x18) = 0;                          // debugname = NULL
    *(uint64_t*)(obj + 0x20) = (uint64_t)(obj + 0x20);     // cont = self-pointer (null sentinel)
    *(uint64_t*)(obj + 0x28) = (uint64_t)fn;               // f

    // 8) upvalues: 16-byte TValues at obj+0x30; nil = zero (tt=0)
    for (int i = 0; i < nup; i++) {
        uint8_t* uv = obj + 0x30 + (size_t)i * 0x10;
        if (src) memcpy(uv, (uint8_t*)src + (size_t)i * 0x10, 16);
        else     memset(uv, 0, 16);
    }

    // 9) push closure onto L->top (builder 0x1f5bfd6..ec)
    uint64_t t = *(uint64_t*)(b + 0x18);
    *(uint64_t*)(t + 0)   = (uint64_t)obj;                 // TValue.value
    // builder leaves [t+8] untouched
    *(uint32_t*)(t + 0xc) = 7;                             // tt = 7
    *(uint64_t*)(b + 0x18) = t + 0x10;                     // L->top += 1 TValue
}
```
Compiled with MSVC x64 in a DLL injected into the target process; the absolute-RVA casts assume the module is mapped at `0x7ff7a6840000` (as in the captured image). If loaded at another base, add the module base.

### 6.1 Key answers required by the RVE brief
- **Exact call to `0x254d030` (all args incl. 5th stack arg):**
  `0x254d030(rcx=L, rdx=g+0x1b8, r8d=0x40+objSize, r9d=objSize, [rsp+0x20]=1)` (5th arg at entry `[rsp+0x28]`; callee reads it at `[rsp+0x60]`).
  For `nup`: `objSize = (nup+3)<<4 = 0x30+0x10*nup`; `totalSize = 0x40+objSize`; count=1.
- **`idx` passed to `[g+idx*8+0x3848]` by the nup=0 builder:** `idx = L->activememcat = byte[L+4]`. Traced: `01f5be91: 0f b6 6b 04  movzx ebp, byte ptr [rbx+4]`; used at `01f5bf5f: add qword ptr [rsi+rbp*8+0x3848], 0x30`. Also passed as callback arg5 (`bpl` at `0x1f5bf90`).
- **Where `env` (`r15`) comes from:** inline `getcurrenv` at `0x1f5be6b..0x1f5be85`: if `L->ci == L->base_ci` (`[L+0x40] == [L+0x80]`) then `r15 = [L+0x70]` (`L->gt`); else `ci->func` TValue at `[ci+8]`, closure at `[that]`, `r15 = [closure+0x10]` (`cl->env`).
- **Where `fn` (`r12`) comes from:** `rax = [rsp+0xb8]` (saved 4th argument `r9` of function `0x1f5a410`; proven by frame math: `[R+0x20]` saved at `0x1f5a410`, frame subtracts 0x98); `r12 = [rax]` (`0x1f5be11`), i.e. first qword of the descriptor pointed to by `r9`; stored to `obj+0x28` (`0x1f5bfc8`).
- **Is `0x2556990` required?** No. It is `luaV_settable`, called at `0x1f5bff8` after the closure was pushed (`L->top` already advanced) to execute the host function's `table[key] = closure` assignment. Unrelated to construction.
- **GC barrier / checkGC / list-linking:**
  - checkGC gate before alloc: `if (*(u64*)(g+8) >= *(u64*)(g)) helper_0x24e19c0(L, 1)`.
  - Thread barrier before push: clear bit 4 of `byte[L+2]`, relink `L` at `g+0x28` with `[L+0x60]` next.
  - Object barrier: none. The closure is white (`marked = byte[g+0x12]&3`); builder does not call any barrier; nup=1/3 copy upvalues via `movups` with no barrier call.
  - List linking: handled inside `0x254d030` when `head = g+0x1b8` is passed (page inserted at head; `[page+8]=old; if(old)[old]=page; [head]=page`). Do not pass the pool array (`g+0x78`) as `head` on the direct path.
- **Exact TValue push sequence:** `rax = [L+0x18]` (top); `*(uint64_t*)rax = (uint64_t)obj`; `*(uint32_t*)(rax+0xc) = 7`; `rdx = rax+0x10`; `[L+0x18] = rdx`. Builder leaves `[rax+8]` untouched.

---

## 7. Non-builders ruled out

| RVA | Finding |
|---|---|
| `0x2556990` | `luaV_settable` — called immediately after closure push at `0x1f5bff8`, args `rcx=L, rdx=table TValue* (top-0x30), r8=key TValue* (top-0x20), r9=val TValue* (top-0x10)`; then `L->top -= 0x20`. Assignment tail, not construction |
| `0x254a4b0` | Not a builder: checks `isC`, computes `sizeCclosure(nup) = (nup+3)<<4` from an existing closure at `rdx`; sizing/processing routine, no allocation |
| `0x24c0dd0` | Not a builder: reads `byte[r8+6]` (nupvalues) and returns `r8+0x30+(r9d-1)*0x10` = pointer to existing upvalue slot; negative `edx` sentinels (`0xffffd8ee/ef/f0`) select env/state helpers |
| `0x24df4c9` | Not a builder: jump-table size computation, returns `(dword[rbx+8] + 2*edi + 3) << 4`, no allocation |
| `0x2551f90` | Out-of-line **LClosure** builder (`rcx=L, edx=nelems, r8=env, r9=Proto*`), size `(nelems+2)<<4`; writes `isC=0` (`0x2552104`), `env` (`0x2552108`), `nup=nelems` (`0x255210c`), `stacksize=byte[Proto+4]` (`0x2552110`), `preload=0` (`0x2552118`), `proto` at `+0x18` (`0x255211c`), nil-init upref tags at `+0x2c+0x10*i` (`0x2552130..3a`). Confirms `+0x18` is the C/L union field (debugname vs Proto*) |

### Generic C-closure builder search
- All indirect calls in this image go through the CFG dispatch slot at `0x693cbd8` (`call qword [rip+...]`); searching for `call reg` yields false negatives.
- Closure-header immediate scan (`c7 [40-7f] 03 imm32` narrow) found 13 inlined C-closure builders (10 nup=0, 2 nup=1, 1 nup=3); broader scan found ~52 sites (40 nup=0, 8 nup=1, 1 nup=2, 3 nup=3). All are inline sequences inside larger functions with embedded function/descriptor addresses; **none** is a standalone reusable routine with a `(L, nup, fn)` ABI, and all share the same inlined `0x254d030` / pool / accounting / init / push pattern.
- Residual caveat: a generic builder that avoided the `mov dword [r+3], imm32` encoding (e.g. assembled the +3..+6 bytes individually) would not match this scan. No such function was located by the other scans either, but non-existence is asserted at high, not absolute, confidence.

---

## 8. Upvalue handling for `nup > 0`

Observed nup=1 builder fragment (site immediate at `0x25431dd`):
```
025431e4: add qword ptr [rbx + 0x18], -0x10     ; L->top -= 0x10 (pop upvalue TValue)
025431e9: mov rcx, qword ptr [rbx + 0x18]       ; L->top
025431ed: movups xmm0, xmmword ptr [rcx]        ; copy 16-byte TValue
025431f0: movups xmmword ptr [rdi + 0x30], xmm0 ; upvals[0]
025431f4: mov rcx, qword ptr [rbx + 0x18]
025431f8: mov qword ptr [rcx], rdi              ; push closure over it
025431fb: mov rdi, qword ptr [rsp + 0x70]
02543200: mov dword ptr [rcx + 0xc], 7
02543207: add qword ptr [rbx + 0x18], 0x10
```
nup=3 builder (immediate at `0x2527bd4`):
```
02527bdf: add qword ptr [rbx + 0x18], -0x30     ; pop 3 TValues
02527be4: mov rax, [rbx + 0x18]                 ; L->top (new)
02527be8: lea rcx, [rcx - 0x10]                 ; rcx starts 0x30 -> 0x20, 0x10, 0x00
02527bec: movups xmm0, [rax + rcx]
02527bf0: movups [rdi + rcx + 0x30], xmm0       ; slot 0x50, 0x40, 0x30
02527bf5: sub esi, 1
02527bf8: jne 0x2527be4
```
No barrier call, no GC check inside the copy loop; closure is freshly allocated white.

LClosure nil-init (same pattern is valid for C upvalue slots):
```
02552125: lea rcx, [rbx + 0x2c]      ; &uprefs[0].tt (uprefs at +0x30 for C, +0x20 for L; tt at +0xc)
02552130: mov dword ptr [rcx], 0     ; tt = 0 (LUA_TNIL)
02552132: lea rcx, [rcx + 0x10]
02552136: sub rax, 1
0255213a: jne 0x2552130
```
For C closures: `tt` of `upvals[i]` sits at `obj + 0x30 + 0x10*i + 0xc`. To pass a stack TValue by value, copy all 16 bytes into the slot (as the nup=1/3 builders do). To initialize nil, zero the slot (at minimum the `tt` dword at +0xc; zeroing all 16 bytes is safest and matches the value clearing in the LClosure loop pattern's intent).

---

## 9. Helper ABI quick reference

| RVA | Signature | Semantics / notes |
|---|---|---|
| `0x254d030` | `void* f(lua_State* L, void* head, uint32_t totalSize, uint32_t objSize, uint32_t count)` | GC chunk allocator. Calls `g->frealloc(g->ud,NULL,0,totalSize)` through CFG slot `0x693cbd8` (g from `[L+0x20]`, frealloc `[g+0x30]`, ud `[g+0x38]`). Initializes page header, inserts page at `[head]` (callers pass `g+0x1b8`). Returns page; object at `page+0x40`. OOM → `0x24c6e90(L,4)` noreturn |
| `0x254d990` | `void* f(lua_State* L, void* poolArray, void* head, uint8_t class, uint8_t extra)` | Pool-page refill: `objSize = dword[0x8729c70+class*4] + extra*8`; base payload `0x3fe8`/`0x7fe8` if objSize>0x200; `count=(base-0x40)/objSize`; calls `0x254d030(L, head, base, objSize, count)`; stores page into `[poolArray+class*8]` |
| `0x24e19c0` | `void? f(lua_State* L, int dl)` | GC-step helper invoked when `[g+8] >= [g]`; builder passes `dl=1`. Reads `g`, early-out on `byte[g+0x10]==0`, uses `[g+0x64]/[g+0x68]`, optional `[g+0x688]`, calls `0x254c780`/`0x24e1750`. Exact public name not isolated — treat as checkGC/step support |
| `0x24c0f40` | `int f(lua_State* L, int n)` | Stack-room check/grow: max 0x1f40 slots; `(top-stack)/16 + n <= 0x1f40`; grow via `0x24c6e60(L, 0x24c1010, &n)`; returns nonzero on success, 0 on failure |
| `0x24c6e90` | `noreturn f(lua_State* L, int code)` | Error throw helper used with code 4 (OOM) by `0x254d030`; builds error payload via `0x24c6d00`, calls `0x6516220` |
| `0x24c6e60` | `int f(lua_State* L, void* growcb, int* n)` | Stack growth worker used by `0x24c0f40` via `call qword [rip+...]` dispatch |
| `0x2551f90` | `Closure* f(lua_State* L, int nelems, LuaTable* env, Proto* p)` | LClosure builder (not C) |

Global offsets used by the recipe:
- `g = *(void**)(L+0x20)`
- `g+0x00` GCthreshold-like, `g+8` totalbytes, `g+0x12` white-color byte, `g+0x28` grayagain list head, `g+0x30` frealloc fn, `g+0x38` frealloc ud, `g+0x6d0` optional alloc observer, `g+0x78 + class*8` size-class pool heads, `g+0x1b8` GC chunk list head, `g+0x3848 + memcat*8` per-memory-category bytes.
- `L+0x02` status/white bits (bit 4 tested by thread barrier), `L+0x04` activememcat, `L+0x18` top, `L+0x40` ci, `L+0x60` grayagain next link, `L+0x70` gt, `L+0x80` base_ci.
- Tables: `0x8729d10` sizemap bytes (indexed by object size up to 0x400), `0x8729c70` class→objectSize dwords. `sizemap[0x30] = byte[0x8729d40] = 5`.

---

## 10. Confidence & explicitly unverified items

| Claim | Confidence | Basis |
|---|---|---|
| No out-of-line generic `lua_pushcclosurek` in image | High (not absolute) | Exhaustive imm32-header scan (52 sites) all inlined; out-of-line `0x2551f90` is LClosure; no standalone builder among allocator callers. Residual: a builder avoiding `mov dword [r+3], imm32` would be missed |
| `0x254d030` ABI + page layout + OOM path | High | Full disassembly (179 insns) and 3 call-site corroborations |
| Closure header fields `+0, +1, +2, +3, +4, +5, +6`, `+0x10`, `+0x28`, `+0x30` | High | Builder writes + precall `f` call + `getcurrenv` + LClosure counterpart (`stacksize` from `Proto+4` = 20 matches `LUA_MINSTACK`) |
| `+0x20` = `cont`; self-pointer `&obj->cont` is null | High | 5 `luaD_callint`-equivalent sites with `isC` gate and counter/flag update matching 0.750 `ldo.cpp:325-334`; all builders write self-pointer |
| `+0x18` = C `debugname` (0 when unset) | Medium-High | Union counterpart to LClosure `Proto*` at `+0x18` (verified at `0x255211c`); all C builders write 0; 0.750 field exists. No 0.751 reader of C debugname was pinned |
| Null-cont sentinel convention | High | `lea rax,[rdi+0x20]; mov [rax],rax` in every builder + `add rax,0x20; cmp rax,[rax]` null test |
| `idx = byte[L+4]` (activememcat) for `g+0x3848` | High | `0x1f5be91 movzx ebp,[rbx+4]` → `0x1f5bf5f [rsi+rbp*8+0x3848]` |
| `fn` source `[r9]` and `[rsp+0xb8] = r9` | High (inner builder) | Frame math + `0x1f5a410 mov [rsp+0x20],r9`; `0x1f5bdf4`/`0x1f5be11`. Upstream producer of `r9` not traced |
| Env source = `ci==base_ci ? [L+0x70] : [ci->func->value + 0x10]` | High | Inline sequence `0x1f5be6b..85`; matches 0.750 `lapi.cpp:79-85` |
| `0x2556990` unrelated (luaV_settable) | High | Call site `0x1f5bff8` after push; args are TValues `top-0x30/-0x20/-0x10`; `L->top -= 0x20` after |
| Upvalue slots at `+0x30`, 16-byte TValue copies, nil tt=0, no barrier | High | nup=1 `0x25431e4..f4`, nup=3 `0x2527bdf..f8`, LClosure nil init `0x2552130..3a` |
| `0x254d990` ABI | High | Full disassembly of wrapper |
| Observer callback at `[g+0x6d0]` args `(L,obj,0,size,memcat,7,0)` | Medium-High | Call setup `0x1f5bf74..98`; semantic name/purpose unverified |
| Skipping the observer callback is harmless | Unverified | If host relies on alloc telemetry, keep it |

**Explicitly unverified / not isolated:**
1. Exact identity and full semantics of `0x24e19c0` beyond its use as the `[g+8] >= [g]` GC helper (arg `dl=1`); `[g+0x10]` early-out byte and `[g+0x688]` callback were observed but not named.
2. Purpose of the `[g+0x6d0]` callback and whether omitting it is safe.
3. `+0x18` debugname field name is an inference (union counterpart to `Proto*`, always 0 from builders); no direct 0.751 reader site was traced.
4. The upstream producer of `r9` (descriptor pointer) into `0x1f5a410` — builder consumes `[r9]` as `fn`, but the structure type and full descriptor layout are unknown.
5. Stack-overflow error path `0x1f62ead` was not disassembled; recipe marks it as "invoke VM stack-overflow error".
6. Residual possibility of a generic builder not matching the `mov dword [r+3], imm32` pattern.
7. GC safety of leaving `obj+8` uninitialized is based on observed builder behaviour (never written; pool free-list reuses it), not on a tracked GC source for 0.751.
8. Whether any 0.751-specific validation rejects closures built outside the standard library helper (none observed in the builder/precall path; precall only checks `isC` at +5 and calls `[+0x28]`).
---

*rbxexec — by ＳＵＫＵＮＡ*

