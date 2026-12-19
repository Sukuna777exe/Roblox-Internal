# rbxexec — internal Luau executor for Roblox

**Author & maintainer: ＳＵＫＵＮＡ**

`rbxexec` is a self-contained x64 Windows Luau executor for the Roblox player
client (Hyperion 0.751). It ships as a manual-mapped DLL (`rbxexec.dll`), a
resident injector/controller (`rbxinject.exe`), an offline Luau validation host
(`rbxtarget.exe`), a named-pipe console, and a native C++ GUI and an Electron
client in front of the same engine. The bundled toolchain derives every symbol
from a live memory image, signs compiled chunks in the client's chunk container,
and drives scripts on the engine's own game thread.

Nothing in this repository is a mock or a stub: the DLL and injector are the
same code that runs inside `RobloxPlayerBeta.exe`, the offline harness runs the
real Luau C API end to end, and every claim below is tied to the log line or
test output that produced it.

---

## Current build target

| field | value |
|---|---|
| Engine | Hyperion `0.751` (Roblox player) |
| Pinned client build | `0.751.0.7511602` — folder `version-c1f9d027352b4852` |
| Previous supported build | `0.751.0.7511594` — folder `version-43c2aca1168645f1` — going `1594 → 1602` the `0x200xxxx` Luau RVAs shift `+0x40` (`0x200D170` → `0x200D1B0`; `api.hpp` lists 1594 as `−0x40` from the 1602 table); pool descriptor slot `0x8A92608` → `0x8A92708` |
| First 0.751 build mapped | `0.751.0.7511591` — folder `version-dd5930ab197f4590` — 4-gate `--dance` validation, signed-chunk proof |
| Bundled Luau | 0.750 (bytecode version 14 / types version 3) |
| RVAs | `src/luau/api.hpp` — 1602 table, byte-verified against the in-process dump |

Offsets are version-pinned by design. When the client auto-updates, the RVA
table and the pool descriptor slot must be re-derived; `docs/ADAPTING.md` is
the recipe, `tools/align.cpp` (`rbxalign`) and `tools/xref.js` exist to make
that mechanical.

---

## What is verified

Verification was done on the live Roblox player client (`RobloxPlayerBeta.exe`,
`--dance` resident controller, builds `0.751.0.7511591` → `1594` → `1602`) and
the same code path is replayed offline through `rbxtarget.exe`. Evidence lives
in `%LOCALAPPDATA%\rbxexec\rbxexec.log` (124,091 lines, 2026-12-16 → 2026-12-19),
`%LOCALAPPDATA%\rbxexec\dance.out`, and the live logs reproduced in
`docs/SUNC_MATRIX.md` §6 and `docs/SURVIVAL.md` §9.

### Live Roblox client

| what | evidence (live log) |
|---|---|
| manual map into the client, boot completes | `rbxexec: attach pid 11256 (dll …, mapped=1)`, `boot: target RobloxPlayerBeta.exe base=00007FF7C4460000 size=9975000`, `boot: executor installed - boot complete at install` |
| per-build `luau_load` RVA derived at runtime | `api: luau_load confirmed rva=0x200d0d0 (call-site derived)` (1591), `0x200d170 (region-correlated)` (1594), `0x200d1b0 (region-correlated)` (1602, 2026-12-19 13:19:12 / 13:28:24) |
| gate survival controller (`--dance`) | 1591: 4 gate cycles / `RESULT ALIVE uptime=200.71s` (`docs/SURVIVAL.md` §9.5), 667 s / 14 gates on pid 19172 (§9.6, ended by OS shutdown); 1594: 40 gate cycles up to `gate 40 UNPARK up=1932.75s (T+2.00s) rw=1 reapply=ok flag=1 inflight=0` (`dance.out`, pid 6816) |
| signed chunks accepted by the client | `api: compiled payload encoded+signed (body=74767 total=74791)`, `exec: resume @hello.lua -> 0`; `[proof] signed chunk ran: 6*7=42 count=1`, `[proof] executor=rbxexec identity=8` (pids 19172, 12228) |
| DataModel + autoexec | `exec: DataModel detected`; `autoexec: @hello.lua ok -> [rbxexec] autoexec online - identifyexecutor() = rbxexec` (1602, 13:19 / 13:28) |
| environment + identity | `exec: lua environment surface installed (getgenv/getrenv/identifyexecutor/getidentity/getthreadidentity/checkcaller/iscclosure/islclosure/isexecutorclosure/newcclosure/debug.info/debug.getinfo/lz4/compareinstances/loadstring/httpget)`; `identity: thread record … inherited=3 applied=8`; `printidentity()` → `Current identity is 8` (§9.5); `[lua] ident 8` |
| pipe console | `.state` → `installed=1 ready=1 mode=postresume identity=8 main=…` (§9.5), `.rebind`, `.identity`, `.dumpstate`, `.quit`; `.lua` / `.exec` jobs answer `[status] ok` and log `exec: resume @… -> 0` |
| executor API surface | live probe `LIVE2_B surface=43/43 missing=` (2026-12-18 22:53, pid 19160); batch 2 hook/restore/clone/metatable/lz4 semantics at 09:06; `getgenv` semantics, clipboard round-trip, fps cap 60, `getinstances` 65,673, `getconnections`, `getnilinstances`, `queue_on_teleport`, `protect_gui` chain all logged |
| Lua execution from real scripts | `exec: resume @rayfield_test.lua -> 0 (bridge ops=71 rounds=1014)`, `@fluent_test.lua -> 0 (bridge ops=6 rounds=368)`, `@gui_drag_test.lua -> 0` |
| GUI libraries (render) | `RFT read ok=true len=189991`, `RFT compile ok=true`, `RFT exec ok=true`, `RFT gui class=ScreenGui name=Rayfield parent=rbxexec_ui children=8`, `RFT built tab=true sec=true btn=true toggle=true slider=true input=true dd=true cp=true lbl=true par=true kb=true`; `FLT version=1.1.0 themes=6`, `FLT built tab=true button=true toggle=true slider=true` |
| external mouse input reaches buttons | `IPR 5:ip4_C_coregui MouseButton1Click`, `IPR 9:ip4_P_pgui MouseButton1Click`, `… Activated` (CoreGui- and PlayerGui-parented buttons; 2026-12-19 12:25, 1594) |
| `request` / WebSocket / filesystem / custom asset | official sUNC `request.lua`: `fetch test.lua ok=true code=200 len=2053`, `sUNC request: PASS` (2026-12-18 09:25) plus local echo probes (POST/PUT/404/418/500); `SUNCLIVE VERDICT WebSocket.connect PASS`; `exec: getcustomasset lea.mp3 -> rbxasset://lea.mp3 (ok)` |
| sUNC tests on the client path | 9 official tests PASS live on 2026-12-18 19:39 (filesystem, setthreadidentity, getthreadidentity, getcustomasset, WebSocket.connect, iscclosure, isexecutorclosure, base64encode, base64decode); full 66-test matrix: 16 have / 5 partial / 45 missing (`docs/SUNC_MATRIX.md`) |
| capability bug reproduced live | `[lua] B false The current thread cannot access 'Instance' (lacking capability Plugin)` in the T1 probe after yield/callback (2026-12-19 13:39:29, 1602); `RD moved=false`, `FD moved=false`; `CB2 n=14` |

### Automated suite (offline host, same engine path)

```
$ tools\build.bat
built: build\bin\rbxexec.dll
built: build\bin\rbxinject.exe
built: build\bin\rbxtarget.exe

$ tools\harness.ps1 -Tag all -Seconds 60
=== 01_env.lua === ... RESULT: PASS  01_env.lua
=== 02_instances.lua === ... RESULT: PASS  02_instances.lua
=== 03_errors.lua === ... RESULT: PASS  03_errors.lua
=== 04_loadstring.lua === ... RESULT: PASS  04_loadstring.lua
=== 05_core.lua === ... RESULT: PASS  05_core.lua
=== 06_identity.lua === ... RESULT: PASS  06_identity.lua
=== 07_pipeline.lua === ... RESULT: PASS  07_pipeline.lua
=== 08_api.lua === ... RESULT: PASS  08_api.lua
=== 09_fly.lua === ... RESULT: PASS  09_fly.lua
=== 10_fly_verify.lua === ... RESULT: PASS  10_fly_verify.lua
=== negative/01_runtime_error.lua === ... RESULT: PASS  negative/01_runtime_error.lua
ALL TESTS PASS (11 run, tag=all)
```

All 11 checks pass (last run 2026-12-19 14:38). The four `requires: roblox`
tests run against the fixture DataModel in `harness/datamodel.cpp`. `-Tag any`
runs only the 7 host-agnostic checks and skips those 4 by tag filter — a tag
selection, not a failure.

`rbxtarget.exe` is not an emulator: it loads the real `Luau.VM.dll`, loads
`rbxexec.dll`, binds the Luau C API from the VM's export table, chains
`lua_Callbacks::postresume`, captures the state, detects the fixture DataModel
and runs scripts through `luau_load` + `lua_resume` exactly like a live client.
Autoexec was verified in the same host (`autoexec: running @hello.lua`,
`[rbxexec] autoexec online - identifyexecutor() = rbxexec`).

Full live evidence, including the abandoned routes (proxy DLL, DR0/VEH, `.rsrc`
stomp), lives in `docs/METHODS.md`, `docs/SURVIVAL.md`, `docs/HYPERION.md`,
`docs/SUNC_MATRIX.md` §6.

---

## Repository map

```
CMakeLists.txt            build definition: rbxexec.dll + rbxinject + harness + RE tools
executor.ini              runtime configuration (target, identity, pipe, symbol overrides)
README.md                 this file
LICENSE                   MIT
THIRD_PARTY_NOTICES.md    Luau / MinHook / BLAKE3 and GUI dependency notices

src/
  dllmain.cpp             entry: boot thread, hooks, symbol binding, shutdown
  common/                 config.cpp/hpp, log.cpp/hpp, mem.cpp/hpp, scan.cpp/hpp
  hook/                   detour.cpp/hpp — MinHook wrapper
  luau/
    api.cpp/hpp           dynamic Luau C API binding + pinned RVA tables (1602)
    probe.cpp/hpp         per-build symbol/shape probes
    sign.cpp/hpp          chunk encoding (opcode x227) + 24-byte trailer signer
    signer/               bits.cpp, solver.cpp, blake3/ (vendored BLAKE3)
  core/
    boot.cpp/hpp          boot sequence, DataModel detection
    executor.cpp/hpp      job pipeline, prelude (runtime Luau API), bridge ops
    scheduler.cpp/hpp     preresume/postresume hook, cap grants, wait queue
    identity.cpp/hpp      per-thread identity record (pool accessor 0x8840)
    identity_caps.cpp/hpp capability mask derivation + setters/getters
    console.cpp/hpp       named-pipe servers: console commands + Lua dispatcher
    state_finder.cpp/hpp  lua_State discovery across module images
    fs_bridge.cpp/hpp     readfile/writefile/… sandboxed filesystem bridge
    content_publish.cpp   getcustomasset → content provider registration
    websocket_client.cpp  WebSocket client bridge (ws connect/send/recv pump)
    vm_gc.cpp/hpp         GC object walker (getgc, getinstances, …)
    vm_stack.cpp/hpp      CallInfo chain reader (debug.getstack / stack levels)
    vm_proto.cpp/hpp      Proto reader (constants, upvalues, caps masks)
    vm_table.cpp/hpp      LuaTable walker
    vm_hash.cpp/hpp       hashing helpers (getfunctionhash etc.)
    sha384.cpp/hpp        SHA-384 helper
    forensics.cpp/hpp     crash-address → symbol map reader
    cave.cpp/hpp          code-cave / trampoline stubs for the injector protocol

injector/                 rbxinject.exe: main.cpp, vmfind.hpp, xrun.hpp
  --list / --name / --pid / --method map|thread|rtl|apc
  --find-vm [--vm-out path] / --dance [--gate-period 48.2 --dance-lead 10.0 --dance-hold 2.0]

harness/                  rbxtarget.exe offline Luau host (datamodel.cpp is the fixture engine)
probe/                    rbxprobe.exe — read-only execution-path probe

gui/                      Electron client (0xVoid-style UI, Monaco editor, tabs, console)
  src/main/               main.ts, runtimeClient.ts (pipe client), injector.ts (gate-safe
                          attach), robloxProfile.ts (process/profile info), consoleWindow.ts,
                          protocol.ts
  src/preload/            preload.ts
  src/renderer/           app.ts, console.ts, monacoSetup.ts, index.html, console.html,
                          styles/theme.css, assets/
  src/shared/ipc.ts       IPC types
  engine/                 rbxexec.dll + rbxinject.exe staged for packaging
  package.json            electron-builder config (portable target)

tools/
  build.bat / build.ps1   configure + build (VS 2022 BuildTools + Ninja)
  harness.ps1             start rbxtarget, run tests, stop
  test.ps1 / send.ps1     run tests/*.lua through a pipe client
  console.ps1             send one raw command to \\.\pipe\rbxexec
  attach_game.ps1         attach --dance to a running RobloxPlayerBeta (WMI detached)
  dance_run.ps1           one-shot live run (launch → inject → test → exit)
  ext_input.ps1           external focus + mouse_event click/drag for live UI tests
  rpm.ps1                 remote qword read helper
  RE helpers (built by CMake):
    executor_gui.cpp      → rbxexec.exe  (native Win32 GUI + --auto CLI)
    sigscan.cpp           → rbxscan.exe
    bcprobe.cpp           → bcprobe.exe
    bcgen.cpp             → bcgen.exe
    sign751.cpp           → sign751.exe
    align.cpp             → rbxalign.exe
    xref.cpp              → rbxref.exe
    find.cpp              → rbxfind.exe
    refs.cpp              → rbxrefs.exe
    page.cpp              → rbxpage.exe
    pdata.cpp             → rbxpdata.exe
    sig.cpp               → rbxsig.exe
    slot.cpp              → rbxslot.exe
    island.cpp            → rbxisland.exe
    probe.cpp             → rbxpipe.exe
    watch.cpp             → rbxwatch.exe
    fftest.cpp            → fftest.exe
    dumpread.cpp          → rbxdump.exe
  xref.js / hexdump.js    quick dump inspection helpers (capmem scans)
  tabderive/              extract.py / dump.py / evalcheck.py — derive Evaluate tables
  schubfach/              Schubfach pow10 table generator used by the signer work

tests/                    harness test suite (Lua), driven over the pipe
  01_env .. 10_fly_verify, negative/01_runtime_error.lua
autoexec/hello.lua        first autoexec script (runs after DataModel detection)
scripts/fly.lua           default gameplay script for attach_game.ps1

docs/                     the RE record — read these before touching offsets
  METHODS.md              what survives Hyperion on 0.751, evidence-tagged
  SURVIVAL.md             why the pump dies, timings, gate model (§9)
  HYPERION.md             measured client behaviour on the player build
  IDENTITY_CAPS.md        identity level ↔ capability mask model (1594 baseline)
  ADAPTING.md             per-build derivation recipes
  B3_GC.md / B3_PROTO.md / B3_STACK.md / B3_TABLE.md
                          VM structure layout notes (GC, Proto, CallInfo, LuaTable)
  CLOSURE_RVE.md          C-closure builder reverse engineering notes
  SUNC.md / SUNC_MATRIX.md client-path surface vs the 66-test sUNC matrix

assets/tables/            signature-constant.bin, signature-linear-a/b.bin,
                          signature-quadratic.bin — the three Evaluate tables
                          (SHA-256 matched to the client image for the pinned build)
```

---

## Architecture

```
RobloxPlayerBeta.exe
  └─ rbxinject.exe --find-vm ──► writes lua_State* to %LOCALAPPDATA%\rbxexec\vm.txt
  └─ rbxinject.exe --dance ────► maps rbxexec.dll, keeps resident for gate park
        └─ rbxexec.dll
             ├─ boot thread ─► config · log · pipe server · hooks · symbol bind
             ├─ scheduler  ─► lua_Callbacks::{preresume,postresume} hook
             │                 ├─ rescan state when needed
             │                 ├─ grant capability masks
             │                 ├─ run queued jobs on the engine thread
             │                 └─ resume yielded threads + wait timers
             ├─ executor   ─► compile → newthread → sandbox → identity →
             │                 env (__index = real globals + overrides) →
             │                 encode+sign → luau_load → lua_resume
             ├─ prelude    ─► Lua-side runtime API (globals table) + bridge
             └─ console    ─► \\.\pipe\rbxexec: .exec/.lua/.state/.rebind/…
```

### Job pipeline

1. `luau_compile` (engine export when present, otherwise the statically linked
   Luau 0.750 compiler) produces a bytecode body.
2. `src/luau/sign.cpp` encodes the body (opcode low byte × 227) and appends the
   24-byte trailer: `sig[16] || sig[0..3]^key || sig[0..3]^marker`,
   `key = 70 18 17 74`, `marker = 32 c4 6a 01`,
   `Evaluate(sig) == BLAKE3(payload)[4..16]`. The three `Evaluate` tables are
   loaded from `assets/tables/` (`%LOCALAPPDATA%\rbxexec\tables\`).
3. `lua_newthread` + `luaL_sandboxthread`; the per-thread identity record is
   written (`identity::apply`, identity 8).
4. An environment table is built whose `__index` is the engine's real globals;
   the prelude installs the executor API over it.
5. `luau_load(env, chunkname)` → `lua_resume`.
6. Yielding scripts stay parked in the scheduler (`Wait::Start`, `Wait::Resume`,
   `Wait::Timer`, `resume_pushed`) and are resumed on later safepoints.
   `task.wait` is replaced by the prelude: it yields
   `('__rbxexec_bridge__', 'wait', secs)` to C++, which schedules the resume.

### Bridge protocol

Lua-side wrappers in the prelude yield a bridge tuple to C++. C++ executes the
op and resumes the thread with the reply. Ops cover filesystem
(`readfile`/`writefile`/…), `request`/`http_request`/`post`, WebSocket,
`identity` get/set (`setthreadidentity`), `input` (isrbxactive, keyboard/mouse),
clipboard, `getcustomasset`, and `wait`. Binary payloads are sliced and
base64-encoded (`"more64"` chunks) so large/non-UTF-8 bodies survive the bridge;
`stream_`, poll_event and WebSocket receive accept `more`/`more64`.

### Identity and capabilities

On 0.751 there is no plain int identity field in `lua_State`; identity is the
engine's per-OS-thread record:

- pool accessor `0x8840(desc, 1)` returns the thread's record; descriptor VA is
  loaded from the image slot `*[base + 0x8A92708]` (1602; `0x8A92608` on 1594).
- the record caches a capability mask (`rec+0x28`), armed lazily
  (`rec+0x30` → lazy gate), and the capability getter `0x2009670` masks the
  thread's caps operand with the top Lua closure's proto mask.
- proto masks are lifted recursively with `0x20095C0`; executor threads get the
  full mask `~0`.
- `setthreadidentity(n)` (bridge) additionally writes the global caps mask and
  the thread's `p10+0x80` operand; `setidentity(n)` / `identity::apply` only
  writes the engine record.

The engine resets the per-thread record between resumes; re-application points
are the open item in "Known issues" below.

### Live delivery (`--dance`)

The client runs a periodic content gate every ~48.2 s
(`T(k) = 50.95 + 48.2·(k−1)` s of process uptime) that revokes executable pages
whose bytes differ from the signed image. `--dance` maps the image into a
signed host module (`.text` stomp) and keeps a resident controller: before each
gate window (`T−10 s … T+2 s`) it snapshots the mapped image, restores the
host's disk bytes, drains in-flight timer/postresume calls, then re-applies the
snapshot and re-protects. Gate math and the mailbox/stub layout are in
`docs/SURVIVAL.md` §9.

### Injection

`rbxinject.exe --method map` manual-maps `rbxexec.dll` (no `LoadLibrary`
touch); `--dance` implies the text-stomp mapping. `--find-vm` scans lua_State
candidates and writes every proven candidate to `vm.txt`; boot probes each
candidate (`game.PlaceId`) and binds the first joined game (`>0`), keeping the
home shell as fallback. `--rebind`/`.rebind` re-run that selection.

`rbxexec.dll` links the static CRT and only imports `kernel32/kernelbase` and
`advapi32`; Luau 0.750 compiler and MinHook are linked in — nothing external is
loaded at runtime.

---

## Build

### Requirements

- Windows 10/11 x64
- Visual Studio 2022 Build Tools (MSVC 14.4x) with the Windows SDK
- CMake ≥ 3.20, Ninja, Git on `PATH`
- Network access on the first configure: CMake fetches MinHook v1.3.4 and
  downloads Luau 0.750 sources into `build/luau-0.750`
- Node.js 20+ only for the Electron client (`gui/`)

### Commands

```
tools\build.bat                 # Release, output in build\bin
tools\build.bat Debug           # debug binaries
```

`tools\build.bat` loads `vcvars64.bat` itself. Luau is pinned to `0.750` in
`CMakeLists.txt` (`LUAU_VERSION`); bump it only together with the target
engine's bytecode version or `luau_load` rejects the chunk.

### Electron client

```
cd gui
npm install
npm run build                   # vite renderer + tsc main + esbuild preload
npm run dist                    # electron-builder portable → gui\release\rbxexec.exe
```

Before `npm run dist`, copy `build\bin\rbxexec.dll` and `build\bin\rbxinject.exe`
into `gui\engine\` — the packaged app ships them in `resources\engine\`. The
binaries are build outputs and are not tracked in git.

---

## Usage

### Offline harness

```
tools\harness.ps1                    # host-agnostic tests (7 run, tag=any)
tools\harness.ps1 -Tag roblox        # DataModel-only tests (4)
tools\harness.ps1 -Tag all           # everything (11 run; fixture DataModel covers the roblox tag)
tools\harness.ps1 -Seconds 300       # longer-lived host
```

The harness gives `rbxtarget.exe` its own pipe name (`rbxexec-harness-<pid>`),
so it never collides with a resident client on `\\.\pipe\rbxexec`.

Manual driver: `build\bin\rbxtarget.exe --seconds 120` then
`powershell -File tools\send.ps1 -Script tests\05_core.lua`.

### Live client

```
# 1) RobloxPlayerBeta.exe running (0.751.0.7511602), joined a game, window open
build\bin\rbxinject.exe --pid <pid> --find-vm
build\bin\rbxinject.exe --pid <pid> --dance        # resident controller

# 2) drive the pipe
powershell -File tools\console.ps1 -Command ".state"
powershell -File tools\console.ps1 -Command '.lua print("live "..tostring(6*7))'
powershell -File tools\console.ps1 -CmdFile cmds.txt          # .exec "C:\abs\script.lua"
```

Or one-shot: `powershell -File tools\dance_run.ps1`. Attach to an already
running client: `powershell -File tools\attach_game.ps1 -Script <abs.lua>`.

### Pipe protocol

One request line, one response block terminated by `.__END__`:

```
client → .exec C:\path\script.lua
server → [status] ok
         [output]
         ...
         .__END__
```

| command | effect |
|---|---|
| `.help` | command list |
| `.state` | installed/ready flags, scheduler mode, identity, `lua_State*` |
| `.exec <path>` | run a `.lua` file on the game thread |
| `.lua <code>` | run one line of Luau source |
| `.rebind` | re-read `vm.txt`, probe candidates for `game.PlaceId > 0`, bind the first joined game |
| `.identity <n>` | identity level applied to new script threads |
| `.dumpstate` | dump first `0x200` bytes of `lua_State` to `%LOCALAPPDATA%\rbxexec\state.bin` |
| `.quit` | stop console/pipe |

Status is `[status] ok`, `[status] error` (with `[error]` + traceback) or
`[status] timeout`. The console dispatches asynchronously: a job is queued and
the answer is written when the executor callback fires.

### GUIs

- **Electron client** — `gui\release\rbxexec.exe` (portable) or `npm run dev`
  from `gui/`. 0xVoid-style UI with Monaco editor, tabs, console, attach
  status and profile panel. Main process uses `runtimeClient.ts` (named pipe
  client with `ENOENT`/`ECONNREFUSED` retry through gate parks) and
  `injector.ts` (gate-safe attach flow).
- **Native Win32 GUI** — `build\bin\rbxexec.exe`: editor + toolbar
  `Attach` / `Execute` (F5 or Ctrl+Enter) / `Clear` / `Open` / `Save` /
  `Copy`, output pane. Keep it beside `rbxinject.exe` + `rbxexec.dll`.
  Headless: `rbxexec.exe --auto <script.lua> [--result <file>]`.

Attach flow (both front ends): wait for a gate ≥22 s away, run
`rbxinject --pid N --find-vm`, wait out the gate if <15 s remain, start
`rbxinject --pid N --dance`, poll the pipe until `installed=1 done=1`.

---

## Configuration (`executor.ini`)

Read from beside `rbxexec.dll` at load.

| key | meaning |
|---|---|
| `[target] module` | image to bind against (default `RobloxPlayerBeta.exe`) |
| `[identity] level` | identity written into script threads (`8` = executor) |
| `[identity] state_offset` | byte offset of identity int in `lua_State`; `0` = use derived per-thread record (`0x8840` pool) |
| `[identity] capabilities_offset` / `capabilities` | legacy direct caps word (0.751 grants caps via proto masks + thread mask automatically) |
| `[api] callbacks_postresume_offset` | override for `lua_Callbacks` layout; `-1` = built-in Luau layout |
| `[api] globals_index` / `registry_index` | pseudo-indices for the target ABI (`-10002` / `-10000`) |
| `[runtime] console` / `pipe` / `pipe_name` | console and named-pipe settings |
| `[runtime] autoexec_delay_ms` | delay between DataModel detection and autoexec |
| `[runtime] fallback_ms` | age after which a queued job runs on the watchdog thread if the game thread never reaches a safepoint |
| `[runtime] autoexec_dir` | override for `%LOCALAPPDATA%\rbxexec\autoexec` |
| `[functions] <name>` | per-symbol override: `rva:0x…`, `abs:0x…`, `pattern:…`, bare RVA, or raw IDA pattern |

Resolution order per symbol: `[functions]` → target module exports (identifier
boundary match) → exports of every other loaded module. Missing symbols are
named in `%LOCALAPPDATA%\rbxexec\rbxexec.log`; hooks stay armed and execution
starts as soon as the symbol set is complete.

Log: `%LOCALAPPDATA%\rbxexec\rbxexec.log`. Data dir:
`%LOCALAPPDATA%\rbxexec\`.

---

## Executor surface (prelude)

The prelude (`src/core/executor.cpp`) installs the runtime API on top of an
environment whose `__index` is the host's real globals — `game`, `Instance`,
datatypes and the standard library are the client's own objects, no copies.

Highlights (authoritative list lives in the prelude source):

- **Environment / identity** — `getgenv`, `getrenv`, `getreg`, `checkcaller`,
  `identifyexecutor`, `getidentity`, `setidentity`, `getthreadidentity`,
  `setthreadidentity`, `loadstring`, patched `print`/`warn` (captured per job
  and mirrored to the log).
- **Closures / metatables** — `newcclosure`, `clonefunction`, `islclosure`,
  `iscclosure`, `getrawmetatable`, `setrawmetatable`, `isreadonly`,
  `setreadonly`, `getcallingscript`, `getsenv`, `getfunctionhash`.
- **Instances / reflection** — `getinstances`, `getnilinstances`,
  `getloadedmodules`, `getobjects`, `firetouchinterest`, `getconnections`,
  `hookfunction`, `gethiddenproperty`, `sethiddenproperty`, `cloneref`,
  `gethui`, `protect_gui`, `unprotect_gui`, `queue_on_teleport`.
- **Filesystem** — `readfile`, `writefile`, `appendfile`, `isfile`, `isfolder`,
  `delfile`, `delfolder`, `listfiles`, `makefolder`, `loadfile`
  (sandboxed root + blocked extensions enforced in C++).
- **Network** — `request`, `http_request`, `post`, `WebSocket` (binary-safe
  slices, non-2xx returns `Success=false` with the real status, transport
  failure returns `nil, err`), `getcustomasset`.
- **Input / clipboard / misc** — `isrbxactive`, `keypress`, `keyrelease`,
  `keytap`, `iskeydown`, `mouse1click`, `mouse2click`, `mousemoverel`,
  `mousemoveabs`, `mousescroll`, `setclipboard`, `getclipboard`, `setfpscap`,
  `lz4compress`/`lz4decompress`, `hash`, `encrypt`/`decrypt`, base64 helpers,
  `task.wait` bridge.

Synthetic input only works while the client window has foreground focus —
`tools\ext_input.ps1` drives real clicks/drags from outside the process for
live UI verification.

---

## Known issues

- **Post-yield / callback capability loss (open).** After a script yields in
  `task.wait` and resumes, or inside engine-dispatched callbacks
  (`RenderStepped`/`Heartbeat`/`InputBegan`), CoreGui-parented access fails
  with `The current thread cannot access 'CoreGui' (lacking capability Plugin)`.
  Rayfield and Fluent windows render but cannot be dragged and their buttons do
  not receive input. Root cause localized: the engine resets the per-OS-thread
  identity record (`rec[0]`, `rec+0x28`, `rec+0x30`) between resumes; the caps
  operand (`[p10+0x80]`) stays intact. Planned repair: re-apply
  `identity::apply(thread, 8)` immediately before `lua_resume` in
  `Executor::job_resume` and inside the scheduler's `preresume` hook for
  executor-owned threads only (engine threads keep their default mask).
  Reproduced live on `0.751.0.7511602`, 2026-12-19: `[lua] B false The current
  thread cannot access 'Instance' (lacking capability Plugin)` after
  yield/callback (T1 probe); `RD moved=false` and `FD moved=false` on the
  Rayfield/Fluent drag probes.
- **Offsets are per client build.** `api.hpp` is pinned to `0.751.0.7511602`.
  Any auto-update requires re-derivation (`docs/ADAPTING.md`); the pool
  descriptor slot (`0x8A92708` on 1602) is the known crash point when stale.
- **Studio not supported.** `RobloxStudioBeta.exe` exports no `lua_*` symbols;
  it needs `[functions]` entries derived per build (`docs/ADAPTING.md`).
- **Exact-version chunk container.** Compiled payloads are signed against the
  pinned build's `Evaluate` tables; a client update invalidates the trailer.
- **sUNC surface.** Engine-side exploit APIs not listed above are not
  implemented. Live-client matrix as of 2026-12-18: 16 have / 5 partial / 45
  missing of the 66 kawaii-sUNC tests (see `docs/SUNC.md`,
  `docs/SUNC_MATRIX.md`).

---

## Credits

**rbxexec — created, engineered and documented by ＳＵＫＵＮＡ.**

Everything in this repository — the executor DLL, injector and resident
controller, Luau API binding and signer, offline harness, native GUI, Electron
client, RE tooling, and the `docs/` write-ups — was built for this project by
**ＳＵＫＵＮＡ**.

Third-party components and their licenses are listed in
`THIRD_PARTY_NOTICES.md` (Luau 0.750, MinHook 1.3.4, BLAKE3, Electron, Monaco
and friends).

Not affiliated with, endorsed by, or associated with Roblox Corporation.
Use only on accounts and machines you own.

## License

MIT — see `LICENSE`.
