# METHODS.md — what survives Hyperion on 0.751, and why

Evidence-tagged. `[A]` = primary: disassembly, pseudocode or a staff statement
naming the mechanism. `[B]` = secondary: credible analysis, no artifact shown.
`[M]` = measured on this machine, in this repo. `[C]` = claim with no artifact;
listed only to be excluded.

Every constant in this document rotates per build. Nothing here is carried
forward as a number — the derivation is carried, the number is re-derived.

## 0. What the thing actually is

Hyperion on Windows is **user mode only**. Roblox staff, twice, seven years
apart in project time:

- *"The current version of Hyperion operates solely in user mode."* — Bitdancer,
  Apr 2023 `[A]`
- *"Hyperion operates in user mode and therefore does not have an easy way to
  prevent memory manipulation. … a kernel driver … would be a more secure
  solution. However, this comes with the inconvenience of forcing users to allow
  installation of the driver."* — Bitdancer, Mar 2026 `[A]`

There is no ring-0 component to defeat, and no driver to fight. Every gate below
runs inside `RobloxPlayerBeta.dll`, which is why a usermode-only internal is not
categorically impossible — it is specifically constrained.

Verified on this machine rather than cited: no `hyperion*` or `byfron*` file
under `System32\drivers`, `Program Files*`, or `%LOCALAPPDATA%\Roblox`, and no
service by either name in a full `Win32_SystemDriver` sweep. A 2026 forum claim
that a `Hyperion.sys` driver loads at Windows start is `[C]` and contradicted by
that sweep — the same sweep that shows BlueStacks, MuMu and MSI drivers, so a
third-party driver would have appeared.

Four gates, each on its own clock:

| gate | mechanism | response | clock |
|-|-|-|-|
| thread provenance | instrumentation callback + `LdrInitializeThunk` dispatch, thread map insert on create | `0xC000071C` / `0xC000012A` terminate | immediate |
| CFG dispatch | `__guard_dispatch_icall_fptr` replaced; target must resolve into a loaded module | trap flag, forced crash | ~15 s |
| page hashing | 0x1000-byte custom hash over module pages, snapshot at init | deliberate random crash | variable |
| YARA sweep | executable regions ≥ 10 pages, 64 rulesets, VirusTotal engine | telemetry packet | seconds–minutes |

`[A]` for the first two (`blog.nestra.tech` via Wayback, `dx9.uk`), `[B]` for the
hash map (gist `sssssssthedev`, Sept 2025), `[A]` for the YARA sweep
(`blog.nestra.tech/everyones-detected-roblox-part-i`).

The critical structural fact is the fourth column. **"It didn't crash" is not a
result.** A technique can be detected and still run for fifteen seconds, and a
hash mismatch can run for longer than that. Only a full session on a live
experience, across a banwave, distinguishes "undetected" from "not yet
processed".

## 1. Our measurements, mapped to the gates

| vehicle | lifetime | exit | gate that explains it |
|-|-|-|-|
| manual map, private RWX | 0.5–7 s | `0xC0000005` `0xC000001D` `0x80000004` | private exec page + thread start outside a module → provenance/whitelist |
| `.rsrc` stomp (protection raised to RX) | **2.2 s** `[M]` | `0xC0000409` | protection-change hook → page not on the whitelist `[B]` |
| `.text` stomp, whole image into a signed DLL | **38.6 s** `[M]` | `0xC0000005` | either page hash mismatch `[B]` or a live call into overwritten code |
| 14-byte stub in `.text` padding, never called | 35 s+ `[M]` | none observed | consistent with the hash clock, not proof of survival |
| stub in `.text` that `jmp`s to a private page | 7 s `[M]` | `0xC0000005` | CFG dispatch → private target `[A]` |
| new thread, start outside every module | immediate `[M]` | kill | provenance gate `[A]` |
| unsigned / self-signed / locally-rooted proxy DLL | refused at load `[M]` | modal | module trust gate, publisher-pinned |

The `.text` row is the important one: **17× the `.rsrc` lifetime from the same
image, same injector, same launch path.** The difference is not the payload —
it is that `.text` was executable at boot and belongs to a signed module, so no
protection change occurred and no whitelist insert was needed. That is the
single most useful fact this repo has measured.

It is also not sufficient, because a page that is whitelisted can still be
hashed.

## 2. The decisive question the current data cannot answer

Did the 38.6 s death come from

- **(a)** the init-time page hash noticing our bytes, or
- **(b)** the host DLL's own code being overwritten and then called?

The experiments differ by one instruction, and the answer decides the whole
design:

**`--poke-text`**: write 16 `0x90` bytes into the *tail* of a section's last
page — never executed, never referenced — and do nothing else. Then watch.

- client dies on the same clock as the stomp → **(a)**, the hash map is live on
  0.751, and no amount of "put the code in a signed module" helps. The only
  surviving shape is signed code that is not modified.
- client lives past 60 s → **(b)**, and the fix is footprint: a section nobody
  calls, or a page whose modification is not observed.

That test is cheap, read-only in effect, and it is the next thing to run. Until
it runs, every claim about a shipping vehicle on this build is a guess wearing a
measurement's clothes.

### 2a. First poke results (measured, with one mistake on the record)

Two runs, both `--poke-text`, both landing in `windows.storage.dll!.text`
(section span `0x5A1531`, old protection `PAGE_EXECUTE_READ`):

| run | address | where | result |
|-|-|-|-|
| `pstore` | — | nothing written | `stomp: no non-exec section … in 9 modules` — the probe called `find_stomp_cave(0, …)` and pid `0` means *the calling process*; it enumerated the injector's own nine modules. No measurement. |
| `pstore2` | `0x7FFF1A721000` | **last full page of `.text`, inside `VirtualSize`** — live code, not padding | 16 bytes replaced by `0x90`, read back, survived **150 s** |
| `pad1` | `0x7FFF1A722531` = `section_va + 0x5A1531` | **padding past `VirtualSize`** — the bytes a 0x1000-chunk hash structurally cannot cover | 16 bytes replaced by `0x90`, read back, survived **180 s** |

The second run is a real result but not the intended one: the padding offset
arithmetic collapsed to zero, so the write hit a page-aligned offset inside the
declared section rather than the bytes past `VirtualSize`. The corrected probe
(`pad1`) writes at exactly `section_va + VirtualSize` and **survived 180 s** as
well.

Both runs together say the same thing: **a 16-byte edit inside a loaded module's
executable section is not what killed the stomp run.** Neither the page start
inside `VirtualSize` nor the padding outside it drew a kill inside three
minutes. So the 38.6 s `.text` stomp death was the host DLL executing
overwritten code, not a hash noticing the write — and a module-hosted vehicle is
limited by *what code it replaces*, not by the act of writing.

## 2b. The chunk gate: a signed container, not a broken parser

The loader accepts one exact blob shape:

```
[8-byte build magic][Luau payload][24-byte trailer]
```

The wrapper at RVA `0x200D0D0` checks `size > 8` and compares the first qword
with image+`0x6BC2378` (`52 7a 10 4a 5b 32 09 e0`, the build magic), strips 8
bytes, and passes a context `{chunkname, data, size, env}` through the
dispatcher (`sub_7FF71D536E60`) to the reader (`sub_7FF71D555000`). The reader
calls an 835-byte table-driven check (`sub_7FF71D174A00`) and compares its
verdict: `cmp eax, edi` at reader RVA `0x24E51EE` (`edi = 1`) takes the parse
path when the verifier does not return `1`; otherwise it raises
`"%s: bytecode corrupted"` as a TString.

Measured on this build:

| input | size | result |
|-|-|-|
| our compiler output (magic prefixed by the thunk), no trailer | 2 939 | `bytecode corrupted` |
| captured genuine heap buffer, raw | 65 536 | `bytecode corrupted` |
| captured genuine body cut at its structural end | 335 | `bytecode corrupted` |
| captured genuine blob padded to the 0x180 stride | 384 | `bytecode corrupted` |
| **captured genuine blob exactly `8 + 339 + 24`** (`signed1_exact.bc`) | **371** | **accepted; chunk executed; client alive** |

The 384-byte failure was the tell: the verifier reads the **last 24 bytes** as
the trailer, so any trailing pad displaces it and fails. The offline walk
(`tools/bcprobe.cpp --measure`) gives the 339-byte body, and `8 + 339 + 24`
gives the exact 371-byte blob.

### Trailer format

Recovered from captured blobs and confirmed against the public signer source
(`lfdyn/RobloxBytecodeSigner`, `src/signer.cpp`, pinned to 0.742):

```
trailer = sig[16] || sig[0..3] ^ key || sig[0..3] ^ marker
key     = 70 18 17 74        (public 0.742: 0x74171870)
marker  = 32 c4 6a 01        (public 0.742: {0x32, 0xc4, 0x6a, 0x01})
Evaluate(sig) == BLAKE3(payload)[4..16]
```

Both constants are identical on 0.751 (`version-dd5930ab197f4590`), so the
container format did not change. What is build-pinned is the `Evaluate`
mapping: the public `tables/` were solved for `cec3ad5889b447cf` (0.742), and
the repo states the method was patched in `7a0c6d10fcb34a2c`. A valid trailer
for 0.751 therefore requires this build's `Evaluate` tables — **derived
2026-12-17**: `tools/tabderive/extract.py` pulls the three tables from the
captured image (all three match `assets/tables/` byte for byte, SHA-256) into
`%LOCALAPPDATA%\rbxexec\tables\signature-*.bin`, and `src/luau/sign.cpp`
applies the opcode x227 body encoding plus the 24-byte trailer at runtime.
`tools/sign751.cpp` reproduces the captured blob's trailer exactly and passes
`evalcheck.py`; live, the executor logs
`api: compiled payload encoded+signed (body=... total=...)` and our own chunks
run (see §6 items 1-2).

### What the hardware-breakpoint test proved

Before the signed blob was completed, the plan was to force the verifier
branch: DR0 on the `cmp eax, edi`, VEH setting `RAX = RDI + 1`. Measured
(`hb2`):

- readback confirmed the breakpoint armed: `dr0=<cmp> dr7=0x401`;
- the VEH never logged a hit;
- the client died **2.3 s** after the load call, with no `api: verify-skip` line.

No image bytes were written and no protection changed, so this is not the page
hash. Either the debug registers are cleared/read inside the protected region
or the exception is swallowed by the engine's own handler. The route is
abandoned and the per-load DR/VEH code was removed from `src/luau/api.cpp`.

The one accepted load (`ge1`) used **no DR, no patch, verifier untouched**:

```
exec: body from ...\signed1_exact.bc (371 bytes)
exec: resume @hello.lua -> 2
autoexec: @hello.lua failed:
exec: lua environment surface failed: rbxexec_env:9: attempt to index nil with 'Parent'
[alive at the end of the 25 s watch; client kept running past 40 s]
```

The runtime error at line 9 proves the VM executed instructions from the blob.
The captured body is a Roblox script that indexes `.Parent` on an object this
environment does not expose; that is an environment mismatch, not a parse
failure.

### Corrections to the earlier record

- The loader wrapper (`0x200D0D0`) returns **0 on success**; the error path
  returns 1 with `"%s: bytecode corrupted"` as a stack TString (confirmed at the
  client call site `0x7FF71D213637`: `mov edi, eax; test edi, edi; jnz error`).
- "The verifier refuses a body it did not produce, including one from the
  client's own heap" was wrong in one direction: it refuses blobs without a
  valid 24-byte trailer and **accepts** a complete captured blob untouched.
- "Length is not the remaining variable" was wrong because the tested lengths
  (335 / 376 / 65 536) cut the trailer off or pushed it off the end.
- Client-side prefix sweeps remain the wrong instrument (unbounded `read<T>`,
  destructive at live addresses); the offline walk in `bcprobe` is the safe form.

## 3. Ranked methods

**Live status (0.751, this repo).** A complete genuine blob
(`signed1_exact.bc`, 371 bytes) passes the untouched verifier, reaches the Luau
parser, executes, and leaves the client alive — measured in `ge1` with no image
writes, no debug registers and no protection change. Since 2026-12-17 the
executor also produces that 24-byte BLAKE3-bound trailer for its own compiled
payload (`src/luau/sign.cpp` with the 0.751 `Evaluate` tables derived by
`tools/tabderive/`): every compiled payload is logged as
`api: compiled payload encoded+signed`, and the signed proof chunk ran live on
pid 19172 and pid 12228 (§6 items 1-2). The mapped-DLL vehicle holds across
gate cycles via `--dance` (gates 3-16 on pid 19172). The methods below remain
the map for removing the mapped-DLL vehicle entirely.

### A. Ride the client's own thread — `postresume` (`[M]`, running now)

The executor already chains `lua_Callbacks::postresume` at `global_State+0x680`
and executes on the client's own resume thread. **This already defeats the
provenance gate by construction**: the thread was created by the client, the
gate saw it, and the callback ran inside a legitimate resume.

That is why the boot reaches `luau_load` at all on a build where a new thread
does not survive a second. Keep this. Every other method below is about where
the *code* lives, not how the thread is obtained.

### B. Signed-code-only execution — the call gate (`[A]` shape, not built)

Place **no machine code at all**. Keep arguments in a private, non-executable
allocation (the whitelist only gates executable pages, and the YARA sweep only
scans exec regions ≥ 40 KB), and drive the client's own functions through a
sequence of real calls on the postresume thread:

```
luau_load(state, &view, chunkname, env)     // arguments in RW memory
lua_resume(thread, main, 0)
```

Every RIP stays inside a signed module. The page hash has nothing to see,
because no page changed. CFG has nothing to see, because every indirect target
is a real export. YARA has nothing to see, because no private page is
executable.

Cost: every primitive the executor needs must be expressible as a real call.
The environment surface (`getgenv`, `print`, `loadstring`) is already built that
way — it is C code today, and C code is what has to move. This is the only
design in this document that is **immune to all four gates**, and it is the
direction the evidence points at.

Shape of the work:

1. `xrun.hpp` already does external call injection. Its call list becomes the
   whole executor surface rather than one boot call.
2. Everything that is C today splits into (i) a Luau-side shim compiled by the
   client's own compiler and (ii) a call sequence.
3. The bootstrap is one `luau_load` + `lua_resume` on the postresume thread —
   which is exactly what runs today.

### C. Thread-pool work item — `TpAllocWork` / `TpPostWork` (`[A]`, Wave)

Wave's shipping design runs its payload on an existing pool worker, so
`NtCreateThread` / `LdrInitializeThunk` never fire and the provenance gate never
sees a create. In this repo the postresume ride already gives us a legitimate
thread, so C is an **upgrade path** for the day the postresume chain is filtered,
not a thing to build now.

- Defeats: thread creation filters entirely.
- Does not defeat: CFG (the callback is an indirect call) or page hashing.
- Pair with B, never with a private exec page.

### D. Suspended remote thread + forged map entry (`[A]`, Atrexus PoC)

`NtCreateThreadEx` with `CREATE_SUSPENDED`, insert
`{ThreadId, TimeCreated, StartAddress}` into Hyperion's thread map
(`RobloxPlayerBeta.dll+0x286210` on one build), then resume. Documented working
on a named build. Per-build offsets, per-build structure layout, and the map is
read-write-locked — a race, not a clean insert.

Useful if B is not enough and C is filtered. Not first.

### E. Page-whitelist insertion (`[B]`, thorioum)

Replicate the insert against Hyperion's own set:

```cpp
for (page = align4k(start); page < start + size; page += 0x1000) {
    entry.hashKey = (uint32_t)((page >> 0x0C) ^ key);
    entry.hashXor = (uint8_t)((page >> 0x2C) ^ xor);
    set_insert(set_ptr, &result, &entry);
}
```

Three values per build plus the set layout, all obfuscated (`jz`/`js` decode
that breaks IDA). The author states the post is outdated and the whitelist was
reinforced afterwards. This buys a private executable page that survives the
sweep — **but not the page hash**, because a new page is not in the init-time
map either. Only useful combined with B.

### F. Data-only — overwrite a `ModuleScript`'s bytecode (`[B]`, shipping 2026)

No native code, no thread, no page, no module. Write compiled Luau bytecode into
an unloaded `ModuleScript`'s bytecode field in the client's own heap, raise
`InstanceCapabilities` to identity 8, make the module reachable, and let the
game's own `require` run it on its own Luau thread.

- Defeats: page whitelist (no new executable page), thread gate (no thread),
  page hash (no module page changes — the write lands in heap, not the image),
  CFG (no foreign indirect call), YARA (nothing executable is foreign).
- Catches: per-version structure offsets, and any server-side telemetry the
  script itself trips. Nothing about the *mechanism* is detectable from inside.
- Evidence: Xeno v1.3.65 static RE, Nov 2026 — `VirtualAllocEx` +
  `WriteProcessMemory` into the module's bytecode, no thread, no module; the
  same architecture is documented with `ModuleScript+0x150` (bytecode),
  `+0x208` (capabilities) and a module-registry spoof pointer.
- On this build: **unverified**. Those offsets are per-version and must be
  derived from the 0.751 image before anything is built on them.

This is the only shape that defeats all four gates *and* runs Lua at identity 8
— which is what an sUNC pass needs. It is also, as of the newest evidence in
this corpus, what actually ships on Windows in 2026.

## 4. Rejected, with the reason

| method | why not |
|-|-|
| proxy DLL (unsigned, self-signed, locally-rooted) | publisher-pinned; a root Windows accepts is still refused `[M]` (six-run matrix) |
| hardware-breakpoint (DR0 + VEH) verifier override | DR0/DR7 armed (`dr7=0x401` readback), VEH never fired, client dead 2.3 s after load `[M]`; no image write, so not the page hash |
| private RWX / manual map as the *destination* | swept and killed in under 7 s `[M]` |
| new module via `LoadLibrary` | module filter `[M]` |
| stub in a module that `jmp`s to a private page | CFG dispatch resolves the final target `[A]`, dies in 7 s `[M]` |
| patching a hashed page | crash, and digest substitution was the 2024 bypass that got patched `[A]` |
| driver-based read to hide from detection | Deleter2 flags working-set residency regardless of caller `[A]`; and there is no driver for a usermode internal to hide behind |
| "Hyperion is a kernel driver / hypervisor" | contradicted by staff `[A]` and by the shipped artifact (a DLL with one export, `run`) |

## 5. What rotates per patch

- `luau_load` RVA and the 8-byte build signature — already derived at runtime
- `global_State` mainthread / registry / `cb.postresume`
- page-hash constants and the map encodings (if E is ever built)
- thread map offset and entry layout (if D is ever built)
- whitelist `key`/`xor`/set pointer (if E is ever built)

Everything else — VM layout, tags, ABI — is stable across the 0.7xx line so far.

## 6. Experiment queue, in order

1. **Derive the 0.751 `Evaluate` tables** — reverse `sub_7FF71D174A00` (835
   bytes, byte tables at RVA `0x77CD6B8` / `0x77CD6C8`, dword table at
   `0x7FF72283D6D8`) and its signature-to-BLAKE3 mapping. Validate by
   reconstructing the 24-byte trailer of `signed1_exact.bc` from its 339-byte
   body, then sign our own compiled body. This is the one missing piece between
   "genuine blob runs" and "our script runs".
   **Done (2026-12-17).** `tools/tabderive/extract.py` pulls the three tables
   from `capmem.bin`; all three match `assets/tables/` byte for byte (SHA-256).
   `tools/sign751.cpp` (CMake target `sign751`) wraps `rbx::sign::sign_body`
   and prefixes the 8-byte magic; signed `smoke.blob.bin` and `hello.blob.bin`
   reconstruct the 24-byte trailer exactly and pass `evalcheck.py`. Live, the
   same signer produced bodies the untouched 0.751 client accepted.
2. **Live script proof** — load the signed compiled chunk through the
   postresume thread, confirm `[lua]` output in `rbxexec.log`, and hold the
   session past the 60 s mark.
   **Done (2026-12-17).** Client pid 19172, place 18649596490: `--find-vm`
   wrote the joined state, `boot: selected candidate ... place=18649596490
   (game)`; `[proof] signed chunk ran: 6*7=42 count=1..3`, `executor=rbxexec
   identity=8`, `place=18649596490`. Gates 3–16 each PARK/UNPARK with
   `rw=1 err=0 restore=ok reapply=ok`; the session held 666 s past injection
   (14 gate cycles) and ended only because the machine shut down at uptime
   779 s (VSS logged "A system shutdown is in progress" at 02:22:44). The
   earlier pid 7884 run (202 s) was ended by a second `--dance` from the stale
   portable GUI; the per-pid `Local\rbxexec-dance-<pid>` mutex now refuses a
   second image, and the GUI was rebuilt with the fixed engine.
   Notes: the trap discriminator is now "any one of the six objects in a
   region >= 32 MB, spread >= 512 KB, mainthread low 32 bits != 0" — the
   joined game state's stack sub-region is only 0x89000, so the earlier
   per-object >= 4 MB rule rejected the real game VM. `[lua]` output is
   mirrored to `rbxexec.log` by `log_output` in `src/core/console.cpp` (both
   `dispatch` and the pipe's `dispatch_async`); the wrapper shadows `print`, so
   the lines are written when the job completes rather than by `c_print`.
   Verified live on the rebuilt DLL (pid 12228, place 18649596490): candidate
   2/2 answered place=18649596490,
   `[02:30:57.603] [lua] [proof] signed chunk ran: 6*7=42 count=1` is in
   `rbxexec.log`, and gates 2–6 each parked/unparked cleanly (`rw=1 err=0`);
   proof count=3 at 02:34:47 still logged `[lua]` lines.
3. **Data-only bootstrap** (item F) — derive `ModuleScript` bytecode and
   capability offsets for 0.751 if the mapped-DLL vehicle (`.text` stomp) cannot
   hold a full session.
   **Status (2026-12-17).** Not needed for 0.751: the mapped-DLL vehicle held
   666 s across 14 post-injection gate cycles (see item 2). Keep this queued as
   the fallback if a future patch breaks the `.text` stomp.
4. **Identity + sUNC surface** — derive `state_offset` / `capabilities_offset`
   for 0.751 (`docs/ADAPTING.md` §3), then the engine-bound APIs listed in
   `docs/SUNC.md`.
5. YARA-shaped hygiene regardless of vehicle: keep any private allocation under
   40 KB and non-executable until it must be otherwise.

## 7. Sources

Primary RE — `thorioum.net/blog/robloxhyp1` (whitelist, protection hooks),
`mdcontaldi.github.io/blog/posts/three-independent-ways-hyperions-code-integrity-can-be-broken`
(BLAKE3 page digests, 2024, patched), `gist.github.com/sssssssthedev/43442104bbf7c6d8494c4507ad9be7bb`
(0x1000-byte hash, module maps, 2025), `blog.nestra.tech` via Wayback (thread
provenance, CFG dispatch, Deleter2, YARA), `dx9.uk/posts/wave-roblox-reveral`
(instrumentation callback, thread-pool dispatch), `chris5313.github.io/posts/dissecting-hyperion-emulator`
(single export `run`, `.byfron` section).

Staff — `devforum.roblox.com` 2305528 (user mode, 2023), 4510318 (user mode,
2026), 2840095/17 (kernel scoped, never shipped), 2835649 (boot integrity),
2955894 (unsigned GPU drivers), 24388/20 (signature quality of opening process).

Container format — `github.com/lfdyn/RobloxBytecodeSigner` (public 0.742
`tables/`, `src/signer.cpp`, `include/profile.h`; README states the method was
patched in `7a0c6d10fcb34a2c`).

Measured here — `docs/SURVIVAL.md` (timing ledger), `docs/HYPERION.md` (gate
model), and the `[M]` rows in §1/§2b (this build).

Excluded as unsourced — `elys.win`, `launch-fix.com`, `deltaexecutor.co`,
`kytech.cloud`, `DaddyZyn/Roblox-reversal` (contains a hard error: `hlt` does
not "cause an access violation" in user mode, it raises `#GP`).
---

*rbxexec — by ＳＵＫＵＮＡ*

