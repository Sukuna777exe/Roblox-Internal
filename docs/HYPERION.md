# HYPERION.md — what the player actually does, measured

Everything below was observed on this machine against
`%LOCALAPPDATA%\Roblox\Versions\version-70bb79661b974de9\RobloxPlayerBeta.exe`
(0.750.0.7502041). No claim is inherited from a blog post; each line is a log
line or a byte count you can reproduce.

## 1. Delivery: manual map works

The four loader-style vectors are dead on the player:

| vector | result |
| --- | --- |
| `CreateRemoteThread` | `0xC000071C` (thread creation blocked in the target) |
| `RtlCreateUserThread` | same status |
| `QueueUserAPC` | `apc_queued=89`, `alerts=0` — the APC never runs |
| `LoadLibraryExW` from a remote thread | loader policy refuses an unsigned image |

What does work is a **manual map**: allocate inside the target, copy the
sections, fix imports **against the target's own export tables** (forwarders and
API-set names included), then hand control to the image entry point through a
thread-context hijack and `NtContinue`. Verification is the `booting in pid %lu`
line in `%LOCALAPPDATA%\rbxexec\rbxexec.log`; there is no module entry by design.

Two landmines found the hard way:

1. **TLS.** A mapped image never passes the loader's TLS pass, so the CRT's
   `_tls_index` still pointed at another module's slot. The first thread-local
   write — a magic-static guard — corrupted foreign memory and Hyperion killed
   the client. `tls_attach()` allocates a private TLS block and binds it into the
   thread's slot array before any CRT call; it is skipped when the image is
   loader-registered, so the offline path is untouched.
2. **Threads.** No thread created from inside a mapped image survives. Boot and
   the pipe therefore ride the game's own message loop: the DLL subclasses a
   client window and drives everything from `WM_TIMER`, with every pipe call
   non-blocking (`PIPE_NOWAIT` + `PeekNamedPipe`).

Pipe replies are held open until the client drains them — `DisconnectNamedPipe`
immediately after a write discards the buffer and the caller sees nothing.

## 2. The wall: `.text` is encrypted page by page

Measured on a live dump (`console .dumpcode`, or `rbxinject --dump <path>`):

- `.text` carries `IMAGE_SCN_CNT_CODE` but **not** `IMAGE_SCN_MEM_EXECUTE`.
- The protection map alternates `PAGE_EXECUTE` and `PAGE_NOACCESS` every 4 KB.
- `ReadProcessMemory` fails on most of the section; `VirtualProtectEx` from
  **another** process succeeds and the bytes read back.
- The bytes read back are only code where the client has already run that page.
  A 32-page sample around a known Luau function showed 8 pages of real code; the
  rest had the flat byte distribution of ciphertext (~16 × `0xCC` per 4 KB, no
  prologues, no decodable instruction stream).
- Dumping twice from the same process is how you tell whether the plaintext set
  accumulates or rotates: `rbxscan <a.bin> pagediff <b.bin>`.

Consequence: **static signature derivation only reaches code the client has
executed.** A cold client at the menu exposes a scattering of islands; a client
in a running experience exposes far more, because the VM is actually executing.

## 3. Touching an encrypted page from inside kills the client

A plain load (not `ReadProcessMemory`) of an unexecuted page raises the fault
Hyperion's own handler owns. In-process, that is fatal: the client died on
`.readtest 0x341000` and stayed up on `.readtest` of an already-plaintext page.
Do not "probe" pages from inside; read them from a second process.

## 4. What the export walk still buys

The player exports exactly two symbols, both GPU toggles:

```
AmdPowerXpressRequestHighPerformance
NvOptimusEnablement
```

`RobloxPlayerBeta.dll` exports one: `run`. So the Luau C API has to come from
`[functions]` in `executor.ini` (see `docs/ADAPTING.md`). `rbxexec` binds
whatever is present, logs `MISSING` for the rest, and refuses to install
execution until the required set is complete — it never guesses an address.

## 5. Tools that exist for this fight

| tool | what it answers |
| --- | --- |
| `rbxinject --dump <path>` | flat image of the live target, unlocking execute-only pages from outside |
| `rbxscan <img> sections` | section flags — confirms the `CNT_CODE` / no-`EXECUTE` trick |
| `rbxscan <img> codemap` | which pages decode as code (the plaintext footprint) |
| `rbxscan <img> pagediff <b>` | did the plaintext set change between two dumps |
| `rbxscan <luau.dll> match2 <img>` | whole-function skeleton match with every displacement byte masked |
| `rbxscan <img> scan <pattern>` | raw masked pattern, `??` wildcards |
| `console.ps1 -Command ".vmap"` | live protection map straight out of the client |

`match2` masks displacements **and** immediates on request, because two builds of
the same Luau differ in struct offsets and constants long before they differ in
instruction selection.

## 6. Not claimed

- Not "undetected". Nothing here reports a detection state.
- No kernel driver, no anti-cheat bypass, no attestation spoofing.
- Not a promise that every Luau symbol is derivable from one dump; §2 is the
  reason, and `pagediff` is how you measure it for your own build.
---

*rbxexec — by ＳＵＫＵＮＡ*

