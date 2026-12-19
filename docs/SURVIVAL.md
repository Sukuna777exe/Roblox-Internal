# SURVIVAL.md - why the pump dies, measured

> Historical ledger. Several experiment drivers named below (`cavetest.ps1`,
> `tqt.ps1`, `runprobe.ps1`, `tools/fftest.cpp`, …) were removed in the
> directory cleanup because those routes are closed; the measurements stand.

Read-only investigation, 2026-12-16. No `src/` edit, no client launch, no harness run.
Local clock is UTC+05:30 (verified: Roblox log line `2026-12-16T08:09:10Z` is the file
whose last write is `13:39:57` local, and the `DD634` session starts at `13:39:10`).

Evidence classes used below:

- **[here]** - read out of `%LOCALAPPDATA%\rbxexec\rbxexec.log`, the Roblox player logs,
  `cave.txt`/`vm.txt`, the crash-handler logs, or this machine's files during this pass.
- **[prior]** - a number recorded in the project's own source comments or tool headers
  (the exact file:line is given). Not re-run in this pass.
- **[source]** - what the code does, quoted from the file.

## 0. Bottom line

1. **6-11 s is the process death of a *mapped* timer-queue callback, not a universal
   constant.** In this pass: 7.0 s (`13:39`) and <=9.8 s (`13:19`). The callback itself
   stops being delivered earlier (3.3-8.1 s), so the protector stops the executing
   context first and terminates the process on its own schedule.
2. **The trigger is where the RIP is, not the timer object and not the recorded callback
   address.** The project already ran the controlled pair: a 14-byte counter stub *in a
   signed module* under the same TQ timer survived its 35 s watch **[prior]**; a 12-byte
   `mov rax,<mapped>; jmp rax` stub at the *same address*, same timer, same period, died
   **[here, `13:39`, 7.0 s]**. The timer object recorded a signed-module address in both.
3. **Mapped execution added at install is ~10x faster.** `13:44` added the postresume
   pointer into mapped code and a thread whose start address is in the mapped image; it
   died within 0.58 s of arm instead of 7-10 s.

## 1. Timing ledger - live client only

Only sessions with `tls=65`, dll base `0x180000000` and target `RobloxPlayerBeta.exe`
count as live-client runs. The `12:54`, `13:11-13:13`, `13:37-13:38`, `13:43:44` and
`13:54:02` sessions are harness runs (`tls=4294967295`, 13 modules, target
`rbxtarget.exe`, symbols from `Luau.VM.dll`) and are excluded. The `13:54:02` one is the
test run that was in progress while this report was written.

"Death" is bounded by the player log's last write (lower) and the paired crash-handler's
exit, i.e. its last write (upper). The handler is a child of the client and exits when the
client goes away, so its mtime is an upper bound on death, not a point.

| session | pid | vehicle | arm | first mapped tick | pump stop (delta) | death window (delta from arm) | exit code |
|---|---|---|---|---|---|---|---|
| 09:47:17 | 10656 | TQ timer, callback = mapped `tq_tick` | 17.405 | 17.490 | 20.694 (3.29-3.69 s) | unknown; no player log retained | not captured |
| 13:19:05 | 11444 | TQ timer, callback = mapped `tq_tick` | 05.857 | 05.942 | 11.953 (6.10-8.08 s) | 13:19:15.619 (<= 9.76 s) | not captured |
| 13:39:53 | 7232 | ATL thunk -> 12-byte jump -> mapped `rbx_tq_entry` (boot) | 53.625 | 53.718 | 53.837 (0.21 s, mid root-scan) | 13:39:57.863 - 13:40:00.668 (4.24-7.04 s) | not captured |
| 13:44:03 | 1600 | VEH pump + ATL thunk -> mapped entry, prelocated `vm.txt`, install reached | 03.440 | 03.530 | 03.664 (0.22 s, at `stage -> install`) | 13:44:03.639 - 13:44:04.020 (0.20-0.58 s) | not captured |

Supporting facts for the table:

- Cadence in both tick runs is 20 ticks per ~0.398 s, i.e. a 20 ms period
  (`tq tick 20/40/.../160` at 17.889/18.285/...; `tq tick 300` at 11.953).
- `13:19` is attached to a client started at `12:45:18` - **33 min 47 s of uptime at arm**.
- `13:39` client started `13:39:10.146` - 43.5 s uptime at arm, 47-50 s at death.
- `13:44` client started `13:43:42` - 21.4 s uptime at arm, 21.6-22.0 s at death.
- Untouched control: pid 9332 launched `13:50:46`, **still alive at `13:52:49` (123 s)**,
  no injection.
- `13:44` timeline: attach/VEH 03.440, cave 03.443, boot 03.530, modules 03.578, bind
  03.617, probe 03.624, `sched: postresume chained` 03.664, `stage -> install` 03.664,
  dead by 04.020. The boot was not slow; the death was immediate once install ran.

### Exit codes

No exit code was captured for any of the four sessions: no `exitwatch.ps1` output exists,
`forensics.log` mtime is `06:33` (not armed during these runs), and the Windows
Application log has **no** Event 1000/1001 records for `RobloxPlayerBeta` in the last
five hours. The only exit code in the project record is **0xC0000409**
(`tools/watch.cpp:3`, `tools/fftest.cpp:3`, `tools/exitwatch.ps1:47`). `fftest.log`
contains only `veh installed`, so a user-mode VEH does not observe the fastfail - it is a
kernel-side kill, which is also why a user-mode exit detour would never log it.

## 2. What the death time tracks

| run | period | ticks delivered at stop | wall clock at pump stop | wall clock at death | client uptime at arm |
|---|---|---|---|---|---|
| 09:47 | 20 ms | 160 | 3.3-3.7 s | unknown | unknown |
| 13:19 | 20 ms | 300 | 6.1-8.1 s | <= 9.8 s | 33:47 |
| 13:39 | 20 ms | n/a (scan) | 0.21 s | 4.2-7.0 s | 43.5 s |
| 13:44 | 20 ms | n/a (install) | 0.22 s | 0.2-0.6 s | 21.4 s |

- **Not tick count.** 160 vs 300 ticks at a stop, same 20 ms period.
- **Not wall clock since arm.** 3.3 s vs 6.1 s at a stop; 7.0 s vs <=9.8 s at death.
- **Not client uptime.** 21 s, 47 s and 34 min all die.
- **It tracks mapped execution and what that execution touches.** Pure mapped callback
  (09:47, 13:19) survives the longest; callback + image scan (13:39) stops in 0.2 s;
  callback + install (13:44) stops in 0.2 s and the process is gone in half a second.

The gap between "pump stop" and "process death" (3.7 s at `13:19`) means the protector
first stops the offending execution context, then terminates the process. That is why
"last tick" is a bad death clock and the crash-handler exit is the better one.

## 3. Vehicle inventory

| vehicle | address class | evidence | survival | caveat |
|---|---|---|---|---|
| TQ timer, callback in mapped image (`tq_tick`) | mapped | **[here]** 09:47, 13:19 | 6-10 s | dies even when the callback only logs and returns |
| TQ timer, callback = 14-byte counter stub in signed `.text` | signed module (`MEM_IMAGE`) | **[prior]** `tools/cavetest.ps1` default watch 35 s -> `ALIVE after 35s`; `injector/main.cpp:918` "survive indefinitely" | > 35 s, claimed indefinite | re-verify at 300 s (E1); payload does no work |
| TQ timer, callback = 12-byte stub in signed `.text` that `jmp`s into mapped image | recorded address signed, executed RIP mapped | **[here]** `13:39` (`cave.txt`: `module=atlthunk.dll`, `section=.text`, `offset=0x368E`, `kind=jump`) | 7.0 s | this is the controlled partner of the counter stub |
| Window timer (`WM_TIMER` subclass) | signed module | **[prior]** `src/core/cave.cpp:6-8`: survives but dispatch stops after ~20 ticks; `tools/winpumptest.ps1` exists to confirm | process survives, pump does not | not a pump |
| Thread hijack of the UI/message-loop thread, counter-stub payload | signed module | **[prior]** `injector/main.cpp:434-440`: 35.1 s / 40.1 s over three runs | ~35-40 s | message loop never returns; client terminates itself |
| Thread hijack of an ntdll pool worker | signed module | **[source]** `injector/main.cpp:442-446`: pool replaces a dead worker | preferred by the loader | still runs the mapped entry at boot |
| VEH pump (`pump armed on vectored continue handler`) | mapped | **[here]** armed at `13:44:03.440`, no isolated run | unknown | fires on every exception; `forensics.log` records 171 x C0000005, 156 x C000001D, 151 x 80000003 in earlier sessions **[prior]** |
| `--fake-mod` LDR entry over the mapped image | mapped, listed | **[source]** `injector/main.cpp:1028-1105`, `1371` | untested | separates "module list" from "memory backing" (E7) |
| `--stomp` image into a signed DLL `.rsrc` tail, made executable cross-process | mapped, `MEM_IMAGE`-backed | **[source]** `injector/main.cpp:899-930` | untested | the file-backed-page bet (E8) |
| External call injection (`runprobe.ps1`: no DLL, no map) | signed Luau functions | **[source]** `tools/runprobe.ps1:1-10` | untested in this pass | the design that executes no mapped byte (E5) |

## 4. Hypotheses (a)-(e)

| # | hypothesis | verdict | evidence |
|---|---|---|---|
| a | kill triggered by the callback address/registration recorded in the timer object | **rejected as the sole trigger** | the `13:39` timer's recorded callback was `atlthunk.dll+.text+0x368E` (signed `MEM_IMAGE`) and the client still died at 7.0 s. The counter stub records the same kind of address and survives **[prior]**. |
| b | kill triggered by executing outside a signed module / RIP resolving to no loaded image | **supported** | every run whose RIP entered the mapped image died (6-10 s or faster); the only vehicle measured past 30 s executes exclusively from signed `.text` **[prior]**. `injector/main.cpp:899-906` states the same rule ("its RIP resolves to no loaded module"). |
| c | kill triggered by stack frames/return addresses pointing into the mapped image | **undecided, and not required** | the jump stub enters the mapped function with a clean stack (the `jmp` keeps the caller's signed return address), yet it dies. So mapped RIP alone is sufficient. Whether deep mapped call chains accelerate it is E3. |
| d | any timer object dies after N seconds | **rejected** | the counter stub keeps the same TQ timer object and period for >35 s **[prior]**; `src/core/cave.cpp:5-6` records "delete the timer at 2 s and the client survives"; at `13:19` the timer stopped at 6-8 s but the process lived to <=9.8 s. |
| e | the ~80 s app-shell self-close is the kill | **rejected** | control client alive at 123 s untouched; the `13:19` client was 33:47 old at arm; the `13:44` client died at 21.7 s uptime. An 80 s shell timer can explain none of those. |

The two live mechanisms that are *not* the pump kill, and must not be confused with it:

- **Message-loop stall.** Blocking the UI thread kills the client at ~35-40 s even with a
  signed-module payload (`injector/main.cpp:434-440`). The cave stub returns immediately,
  so it does not stall the loop; a boot that blocks on the UI thread would.
- **Protector latency.** The stop-to-death gap (3.7 s at `13:19`) is the protector's own
  schedule, not a timer in the client.

## 5. Is the 6-11 s kill the app-shell exit?

No.

1. An untouched client (pid 9332, launched `13:50:46`) was still alive at `13:52:49`,
   123 s later. If an app shell closed at ~80 s, that process would be gone.
2. The `13:19` client had been up 33 min 47 s when the pump was armed. An 80 s shell
   close would have fired 32 minutes earlier.
3. The `13:44` client died at 21.7 s of uptime - before 80 s.
4. For the two injected clients that were still logging at death, the crash handler exits
   0.4-2.8 s after the player log's last write (`13:44`: 0.38 s; `13:39`: 2.8 s), which is
   a per-process teardown, not a fixed app timer. (`13:19` had been idle for 95 s before
   the arm, so its player-log gap proves nothing either way.)

The 6-11 s number is real, but it is the protector's terminate latency after mapped code
starts, not the shell.

## 6. Ranked next experiments

All commands are the repo's own harnesses; none were run in this pass. Each experiment
states the log line that decides it. Run them one at a time; the live client is shared.

**E1 - signed-module control, 300 s (decides a and d).**
```
powershell -File tools\cavetest.ps1 -Watch 300 -ProbeAt 10 -Tag stub300
```
Counter stub, TQ 20 ms, `RBXEXEC_NOBOOT=1`. Expected: `cave armed stub=... counter=0x... period=20`,
then `ALIVE after 300s`, and `peek final` > `peek t=10`. If it survives, (a) and (d) are
dead and the counter is the survival baseline. If it dies at 6-11 s, the prior "indefinite"
claim is wrong and the whole design below collapses to E5.

**E2 - mapped RIP with no calls and a clean stack (decides b vs c).**
```
powershell -File tools\cavetest.ps1 -Jump -TQNoop -Watch 60 -ProbeAt 6 -Tag jumpnoop
```
Same cave, same timer, jump to `rbx_tq_nop` (mapped, empty, no log write, no call). If
`DIED at ~6-11s` -> mapped RIP alone is sufficient, (b) confirmed, (c) not required. If
`ALIVE after 60s` -> only mapped code that calls/returns is caught, (c) becomes the
mechanism.

**E3 - stack depth (decides how much (c) contributes).**
```
powershell -File tools\cavetest.ps1 -Jump -Boot -Watch 40 -ProbeAt 6 -Tag jumpboot
```
Same jump, full boot (`stage -> ...` lines appear). If death is earlier than E2, mapped
return addresses / API calls accelerate the kill; if identical, depth is irrelevant.

**E4 - timer deletion (decides "live frame needed" vs "kill already queued").**
```
powershell -File tools\tqt.ps1 -Period 50 -Stop 100 -Watch 30 -Tag stop5s
powershell -File tools\tqt.ps1 -Stop 40  -Watch 30 -Tag stop2s
```
Naked mapped callback, timer deleted at 5 s / 0.8 s. `ALIVE after 30s` -> the protector
needs a live frame (or delivery) at sample time; `DIED at ~6s` -> the decision was already
made and deleting the timer does not save the process (contradicting `cave.cpp:5-6` would
mean the prior 2 s result was a different path).

**E5 - external call injection, no map, no DLL (the design's backbone).**
```
powershell -File tools\runprobe.ps1 -Code 'return 1+1' -Settle 30 -Watch 60
```
If `ALIVE at end of watch`, a signed-only call path (RIP = `luau_load`/`lua_resume`,
return into `ntdll`) survives, and the pump does not need to live in the client at all.

**E6 - install-surface isolation (explains the 0.58 s outlier).**
Needs three flags in `src/core/scheduler.cpp` / `boot.cpp`, each logging its skip:
`RBXEXEC_NOSCHED=1` (skip `sched::start`, log `sched: skipped (RBXEXEC_NOSCHED)`),
`RBXEXEC_NOTHREAD=1` (postresume pointer only, log `sched: thread skipped`),
`RBXEXEC_NOPOSTRESUME=1` (watchdog thread only, log `sched: postresume skipped`).
```
$env:RBXEXEC_NOSCHED='1'; powershell -File tools\cavetest.ps1 -Jump -Boot -Watch 40 -Tag nosched
```
Run each against a prelocated `vm.txt`. `NOSCHED` alive -> the install surfaces were the
kill; `NOTHREAD` dies -> the postresume pointer into mapped code is caught; `NOPOSTRESUME`
dies -> a thread whose start address is in the image is caught.

**E7 - module list vs memory backing (decides how (b) is implemented).**
```
powershell -File tools\cavetest.ps1 -Jump -FakeMod -Watch 60 -ProbeAt 6 -Tag jumpfakemod
```
`--fake-mod` inserts an LDR entry covering the mapped image. If the jump variant now
survives 60 s, the check walks the module list. If it still dies, the check is the page
backing (`MEM_IMAGE`), and only module-backed pages can work.

**E8 - stomp (whole image on a signed file's backing).**
```
powershell -File tools\cavetest.ps1 -Stomp -Jump -Watch 60 -ProbeAt 6 -Tag stomp
```
If alive, the image can live in a signed DLL's `.rsrc` tail (made executable from
outside) and every RIP resolves to that DLL - the entire executor becomes viable, not just
a stub.

**E0 - app-shell control (already satisfied).**
```
$exe = (Get-ChildItem "$env:LOCALAPPDATA\Roblox\Versions" -Directory |
  ForEach-Object { Join-Path $_.FullName 'RobloxPlayerBeta.exe' } |
  Where-Object { Test-Path $_ } | Sort-Object LastWriteTime -Descending |
  Select-Object -First 1)
$p = Start-Process $exe -PassThru
1..180 | ForEach-Object { Start-Sleep 1; if ($p.HasExited) { "DIED at $_"; break } }
"alive=$(-not $p.HasExited)"
```
Expect alive at 180 s. The `13:50:46` control already reached 123 s.

## 7. Survivable pump design - signed-page gate

### 7.1 The rule the design must satisfy

Every sampled RIP, every callback address and every return address must resolve inside a
loaded, signed module image. All executed bytes must be module-backed. The mapped image
may exist only as data (job queue, bytecode, arguments). This is the only configuration
with a measured >30 s survival **[prior]**, and it is exactly what the counter-stub vs
jump-stub pair isolates.

### 7.2 Measured byte budget (this machine, on-disk System32)

The current cave picker takes the *last* CC run >= 16 bytes, not the largest. Real
alignment-padding runs are larger:

| module | run RVA | length | byte before the run |
|---|---|---|---|
| WindowsCodecs.dll | `.text+0x78DF3` | 29 | `FF 25 15 BE 0E 00` (jmp [rip+..]) |
| combase.dll | `.text+0xF7FF4` | 28 | `48 8D 05 2D A9 20 00 C3` (lea; ret) |
| TextShaping.dll | `.text+0x4D4D5` | 27 | `FF 25 33 45 00 00` (jmp [rip+..]) |
| atlthunk.dll | `.text+0x457A` | 22 | `... 5D C3` (ret) |
| atlthunk.dll (current cave) | `.text+0x468E` | 18 | `... C3` (ret) |

Every run starts after an unconditional `jmp` or `ret`, so no control flow falls into the
padding. 27 bytes is enough for a three-argument tail-call gate; 29 gives slack.

### 7.3 The gate (27 bytes, no stack frame, no mapped byte)

`M` is a `PAGE_READWRITE` mailbox allocated with `VirtualAllocEx` within +/-2 GB of the
gate (pass a hint inside the module's range and confirm with `VirtualQuery`).

```
; gate: 48 8B 0D d0 | 48 8B 15 d1 | 4C 8B 05 d2 | FF 25 d3        = 7+7+7+6 = 27 bytes
48 8B 0D <d0>   mov rcx, [rip+d0]        ; [M+0x00] arg0 = lua_State* L
48 8B 15 <d1>   mov rdx, [rip+d1]        ; [M+0x08] arg1 = from (0)
4C 8B 05 <d2>   mov r8,  [rip+d2]        ; [M+0x10] arg2 = nargs
FF 25 <d3>      jmp qword ptr [rip+d3]   ; [M+0x18] fn = signed Luau address
```

The displacements are computed by the writer from the known gate address; the gate has no
relocations, no immediates that change per launch, and no writable code. `jmp` (not
`call`) keeps the stack exactly as the timer dispatcher left it: the callee returns
straight to `ntdll`'s timer dispatcher, so no frame ever points at the gate's page - or
anywhere else outside a signed image.

Mailbox layout (one page, `PAGE_READWRITE`):

```
+0x00  arg0 (lua_State*)
+0x08  arg1 (from)
+0x10  arg2 (nargs)
+0x18  fn   (MEM_IMAGE address; 0 = no job)
+0x20  status / last result
+0x28  bytecode pointer
+0x30  bytecode size
+0x38  timer handle
+0x40  gate address (for the controller)
```

### 7.4 Arming it without executing a mapped byte

1. **Pick and write the gate** from the injector: scan loaded `MEM_IMAGE` executable
   sections for the largest CC run >= 27, page-contained, preceded by `C3`/`C2`/`EB`/`E9`
   or `FF 25`; `VirtualProtectEx(RWX)`, write the 27 bytes, `FlushInstructionCache`,
   restore the original protection, read back and compare. This is the same
   cross-process path the counter stub already uses (`injector/main.cpp:2006-2032`);
   in-process `VirtualProtect` is 1655 **[prior]**, cross-process works.
2. **Create the timer from signed code.** Suspend an ntdll pool worker (never a user32
   frame - `injector/main.cpp:434-446`), set:
   ```
   RCX = M+0x38                  ; &hTimer
   RDX = 0                       ; default timer queue
   R8  = gate                    ; callback in signed .text
   R9  = M                       ; lpParameter
   [rsp+0x20] = 80               ; due time ms
   [rsp+0x28] = 20               ; period ms
   [rsp+0x30] = 0x20             ; WT_EXECUTEINTIMERTHREAD
   RIP = kernel32!CreateTimerQueueTimer
   return address = ntdll!RtlExitThread
   ```
   Resume the worker; it calls the signed API, returns into `RtlExitThread`, and the pool
   replaces it. No mapped code ran.
3. **Jobs.** The controller writes args first, then `fn` last (single 8-byte store). To
   avoid a torn read, clear `fn`, wait one period, write the args, then write `fn`. The
   gate fires on the next 20 ms tick, tail-calls the signed function, and returns to the
   dispatcher. Results are read from the Lua stack or from `status` if the callee writes
   it; a tail-call gate cannot capture `RAX` (that is the one thing it gives up for the
   27-byte size).
4. **Five-argument `luau_load`.** The gate carries three args, so load is a separate
   signed-code call: hijack a pool worker with `RCX=L`, `RDX=chunkname`,
   `R8=bytecode`, `R9=size`, `[rsp+0x20]=0`, `RIP=luau_load`, return into
   `RtlExitThread`. The bytecode lives in the RW mailbox. `lua_resume(L, 0, nargs)` then
   rides the gate.
5. **VM race.** The gate runs on the timer thread, not the engine's script thread. Use
   the gate as a heartbeat/job latch while the client is in an experience, and perform
   `luau_load`/`lua_resume` on a pool worker only in a window where the engine is not
   inside a resume (menu, or signalled by a data-only postresume flag). This is the same
   "own-thread (VM race risk)" trade the repo already documents.

### 7.5 Why this neutralizes every hypothesis

| hypothesis | how the design avoids it |
|---|---|
| a - callback address/registration | the only registered callback is the gate, inside a signed module's executable section |
| b - RIP outside a signed module | gate, Luau and `ntdll` are all `MEM_IMAGE`; the mapped image never executes |
| c - stack frames into the mapped image | the gate tail-jumps, so the callee returns to the signed dispatcher; hijacked workers return into `RtlExitThread` |
| d - timer object age | the timer lives as long as the client; the counter-stub control already ran >35 s on the same object |
| e - app shell | not applicable; the client's own lifetime is untouched |

### 7.6 Failure modes to measure, not assume

- **Page integrity.** If the protector hashes `.text`, the 27-byte patch is caught
  eventually. The counter stub's 35 s is the only counter-evidence; E1 at 300 s is the
  test. A hash would also catch the current 14-byte stub, so this is not new risk.
- **Padding reuse.** A CC run can be alignment padding that a linker/jump-table target
  expects to stay `0xCC`. Verify the preceding byte is `ret`/`jmp` and the run is inside a
  `.pdata` function's tail or between functions; do not pick a run in the middle of code.
- **Mailbox page suspicion.** `protprobe.ps1` exists because a foreign heap sweep may be
  what the protector reacts to. If a plain RW page is suspect, put the mailbox in a signed
  module's writable section via `VirtualProtectEx` (still `MEM_IMAGE`-backed).
- **`CreateTimerQueueTimer` with a NULL queue** uses the process default timer queue. If
  the client's own timers are sensitive to a 20 ms addition, create a private queue first
  (`CreateTimerQueue` via the same hijack) and pass it in `RDX`.

## 8. Unverified / next measurement

- Exit codes for the four sessions (run `tools\exitwatch.ps1 -Pid <pid> -Seconds 60`
  alongside the next injection; it is the only way to distinguish `0xC0000409` from a
  `TerminateProcess` chosen by the protector).
- Whether the counter stub survives past 300 s (E1) - the "indefinite" claim is a source
  comment, not a current measurement.
- Whether a mapped RIP with a clean stack dies at the same rate as a mapped RIP with a
  deep stack (E2/E3).
- Whether `--fake-mod` (module list) or `--stomp` (file-backed pages) changes survival
  (E7/E8). Until one of them is measured, "signed module" in this report means
  `MEM_IMAGE`-backed executable pages.
- Whether the `13:44` 0.58 s death is the watchdog thread, the postresume pointer, or both
  (E6).

## 8. Non-executing write ledger (`--poke-text`), 2026-12-16

Different class of experiment from every row above: no image, no thread, no
timer, no executable transition. Bytes are written into a module that is already
loaded, with `PAGE_READWRITE` only, and then the process is left alone. If the
client dies, the write itself is the signal; if it lives, module bytes are not
watched on the clock the previous vehicles were.

| tag | host | offset written | watch | result |
|---|---|---|---|---|
| `pstore` | â€” | â€” | 120 s | **invalid**: `find_stomp_cave(0, â€¦)` - pid `0` means the injector's own process, so it enumerated 9 modules of `rbxinject.exe` and wrote nothing. "SURVIVED" here measured an untouched client. |
| `pstore2` | `windows.storage.dll` | `0x7FFF1A721000`, `.text` page start **inside** `VirtualSize` | 150 s | 16 `0x90` bytes, read back OK, **alive at 150 s**, killed by the harness |
| `pad1` | `windows.storage.dll` | `0x7FFF1A722531` = `section_va + 0x5A1531`, the padding past `VirtualSize` | 180 s | 16 `0x90` bytes, read back OK, **alive at 180 s**, killed by the harness |

`pstore2` is a real measurement with a caveat: the offset was meant to be the
page padding and the arithmetic collapsed to zero, so it landed on live code
instead. Sixteen NOPs at a page boundary of a system DLL did not produce a kill
inside 150 s. That is inconsistent with a strict hash of every page of every
loaded module being checked on a short clock, and consistent with the 38.6 s
`.text` stomp death being the host executing overwritten code rather than the
write being observed.

## 9. Resolved: the periodic content gate and the `--dance` controller (2026-12-16)

### 9.1 Measured gate model

The earlier "6-11 s" numbers were a different failure (mapped timer queue callbacks).
The long-lived `.text` vehicle dies to a **periodic content gate** that runs every
~48.2 s from process start and compares executable page content against the original
image. Per-module budget: 17 modified executable pages. Crash dumps show
`0xC0000005` at RIP `RobloxPlayerBeta.dll+0xCC765C` at uptimes ~50.95, ~99.2-99.5,
~147.4, ~195.5 s.

```
T(k) = 50.95 + 48.2 * (k - 1)      k = 1, 2, 3, ...
```

### 9.2 Controller design (injector `--dance`, resident)

The injector maps the full rbxexec image into the `.text` cave of a signed host
module (`windows.storage.dll`, `--stomp-text`) and stays resident as the dance
controller. Each gate cycle:

1. `park_start = T(k) - 10.0 s`: set `parked` flag in the mailbox page; 150 ms grace;
   wait until `inflight == 0` + 40 ms settle (deadline `T(k) - 3.2 s`).
2. Snapshot live image bytes; restore the host's disk-original bytes over the full
   image span; hold through the scan until `T(k) + 2.0 s`.
3. Re-apply the snapshot; re-protect sections; verify; clear `parked`.
4. The next command / timer tick resumes.

Compact parked-aware stubs live in signed modules (no mapped bytes executed):

| vehicle | module | offset | size |
|---|---|---|---|
| timer-queue stub | `atlthunk.dll` `.text` | `0x368E` | 16 B |
| postresume stub | `IconCodecService.dll` `.text` | `0x10C1` | 18 B |
| mailbox page (RW) | private `VirtualAlloc` page | - | `parkbox` |

Mailbox layout: `+0x00 u32 parked`, `+0x04 u32 inflight`, `+0x08 u64 tq_entry`
(`rbx_tq_entry`), `+0x10 u64 postresume_hook`, `+0x18 u64 g_prev_postresume` (or
injector default `ret`). Inflight is RAII-accounted in `rbx_tq_entry`
(`src/dllmain.cpp`) and `postresume_hook` (`src/core/scheduler.cpp`); while parked
the TQ stub returns early so the pump does not run. Mapped-code entry is neutralized
during park (diag VEH, `forensics::install()`, `arm_pump_veh()` skipped in dance
mode; `Stage::Hook` only when `hook.flag`).

Measured park timings (final run): lead 9.78-9.79 s, unpark at `T+2.00-2.02 s`,
`rw=1 err=0 restore=ok reapply=ok flag=1 inflight=0` on all four gates.

### 9.3 Capability model (0.751) - solved

`Instance.new` (0x20C2C70) checks `[[rbp+0xc8]+0x190] | 0x80000` (bit 0x13 =
CreateInstances). The getter `0x2009590(L)` walks CallInfo frames for the first Lua
closure (`tag 7`, `byte[closure+5]==0`), reads `proto+0x70`:

```
rdx = (proto+0x70) - [proto+0x70]
rcx = rdx != 0 ? rdx : static 0x9B51E88
caps = thread_default_mask & [rcx]
```

Fresh chunk protos hold a self-sentinel (`[proto+0x70] == proto+0x70`), which
resolves to static `0x9B51E88` = 0 in the live client -> zero caps ->
`lacking capability CreateInstances`. `Proto::setCapabilities` (`0x20094E0`)
stores `[proto+0x70] = (proto+0x70) - mask_ptr` and recurses through nested protos
(array `[proto+0x18]`, count `dword[proto+0xb4]`, stride 8). Thread default mask
lives at `[[L+0x10]+0x80]`.

Fix (`src/core/executor.cpp`: `g_full_caps_mask`, `grant_proto_caps`,
`grant_thread_caps`): call `proto_set_caps(proto, &g_full_caps_mask)` once on the
loaded chunk proto with `g_full_caps_mask = ~0ull`, and set the thread default mask
`[[L+0x10]+0x80] = ~0ull`. Getter result = `~0 & ~0 = ~0`.

Log evidence: `caps: @hello.lua default p10=... before=0 ok=1 after=ffffffffffffffff`.
Live: `ScreenGui`, `Frame`, `TextLabel` created and parented to `PlayerGui`:
`ui ok parented=true ident=8`.

### 9.4 Identity record (0.751) - solved

`printidentity` (`0x21A3DE0`) obtains its object from the per-OS-thread pool
accessor `0x8840(rcx = *[base+0x8A92788], edx = 1)`; identity = `dword[obj]`,
assetId = `qword[obj+8]` (printed only when identity == 5). The descriptor at
`base+0x984F810` carries `{bit 0x72, slot offset 0x138}`; `0x8840` lazily initialises
the slab slot (init fn `0x394EF40`). On a fresh job thread the record inherits 3.
`0x1270` is the TLS block getter (`tls_index` at `0x8A28530`, `gs:[0x58]`), `0xd250`
returns the per-thread context, `0x2760` returns `[C+0x70] & ~0x3f`; none of those
slab fields were the identity record - the record comes from the `0x8840` accessor.

Fix (`src/core/identity.cpp`): when `state_offset == 0`, `apply(L, level)` calls the
accessor `0x8840(*[base+0x8A92788], 1)` **on the thread that is about to
`lua_resume` the job** and writes the level with readback. `read()` reads through the
same accessor; `configure()` sets `current()` so `getidentity()` reports the level
from the first script. The old direct `state_offset` path is kept for other builds.

Log evidence: `identity: thread record 0000022B507EF298 inherited=3 applied=8`,
then the Roblox Player log line
`[FLog::CreatorOutput] Current identity is 8` (16:33:46.372Z), and inside the UI
script `ident=8`.

Diagnostic `probe_state` logging is gated behind `RBXEXEC_PROBE=1` (off by default).

### 9.5 Final 4-gate validation (pid 14212, 2026-12-16 22:03:31 local)

`tools\dance_run.ps1` (live client 0.751.0.7511591, auto-launched, `--find-vm` +
`--dance`):

| step | result |
|---|---|
| `.state` | `installed=1 ready=1 mode=postresume identity=8 main=...` |
| `.lua print("live "..tostring(6*7))` | `live 42` |
| `.exec <file>` | `file 42` |
| `Instance.new("ScreenGui")` | `ui ScreenGui rbx_ui` |
| full UI `ScreenGui`+`Frame`+`TextLabel` -> `PlayerGui` | `ui ok parented=true ident=8` |
| `pcall(printidentity)` + `getidentity()` | `ident 8`; Player log `Current identity is 8` |
| parked1..4 issued inside each gate window | `parked1..4 42`, each returned in 10.0 s (after unpark) |
| live1..4 after each gate | `live1..4 42` |
| injector gates 1-4 | `PARK lead=9.78-9.79s rw=1 err=0 restore=ok`; `UNPARK T+2.00-2.02s reapply=ok flag=1 inflight=0` |
| final | `RESULT ALIVE uptime=200.71s` |

Gate times: 50.95 / 99.15 / 147.35 / 195.55 s; park at 41.17 / 89.37 / 137.56 /
185.76 s; unpark at 52.96 / 101.16 / 149.36 / 197.55 s.

### 9.6 Signed chunks, `[lua]` mirroring, long run, and the pump's inflight column (2026-12-17)

**Signed payloads.** The 0.751 `Evaluate` tables were derived
(`tools/tabderive/extract.py` from the capmem dump; all three match
`assets/tables/` byte for byte; stored in
`%LOCALAPPDATA%\rbxexec\tables\signature-*.bin`). `src/luau/sign.cpp` encodes
each compiled body (opcode x227) and appends the 24-byte trailer
(`BLAKE3(body)[4..16]`, key `0x74171870`, marker `32 c4 6a 01`). Live, every
chunk logs `api: compiled payload encoded+signed (body=... total=...)` before
`exec: resume ... -> 0`; `@hello.lua` and `@proof_signed.lua` ran on pid 19172,
and `@proof_signed.lua` again on pid 12228.

**Long run (pid 19172, place 18649596490).** Attached 02:11:34 at uptime 120 s;
gates 3-16 each logged `PARK ... lead=9.78-9.79s rw=1 err=0 restore=ok` and
`UNPARK ... (T+2.00-2.02s) rw=1 reapply=ok flag=1 inflight=0`. `dance.out`
ends `target exited before gate 17 (up=779.42s)` - the process ended because
the machine shut down at 02:22:44 (VSS: "A system shutdown is in progress"),
not from a gate failure. Post-injection lifetime 667 s across 14 gate cycles.

**`[lua]` output in rbxexec.log.** The job wrapper shadows `print`, so c_print
is not the writer; `log_output` in `src/core/console.cpp` mirrors the reply's
output lines to the log as `[lua]` on the blocking `dispatch` path and on the
pipe's `dispatch_async` path. Verified live on the rebuilt DLL (pid 12228,
attach 02:30:56, first-gate=2):

```
[02:30:57.603] [lua] [proof] signed chunk ran: 6*7=42 count=1
[02:30:57.603] [lua] [proof] executor=rbxexec identity=8
[02:30:57.603] [lua] [proof] place=18649596490
```

Gate 2 on that run: `PARK up=89.36s T=99.15s lead=9.79s rw=1 err=0
old=00000002 restore=ok`, `UNPARK up=101.15s (T+2.00s) rw=1 reapply=ok flag=1
inflight=0`.

**Reading the `cave pump ... inflight=N` column.** The pump's log line is
emitted inside the same RAII scope whose constructor did
`InterlockedIncrement(box+4)` (`rbx_tq_entry`, `src/dllmain.cpp`), so a healthy
idle pump prints at least `inflight=1` - that is the logging entry's own count,
not a stuck job. Every logged tick of the 02:11 and 02:28/02:30 runs shows
`inflight=1` from tick 1, while the controller's gate `UNPARK` lines (box+4
read with no entry active) show `inflight=0`. A concurrent `postresume_hook`
entry shows as `inflight=2` (seen at 02:20:25.532, post=5430312). The drain
check that matters is the controller's; a real leak inside a tick would also
stop the ticks, and the ticks ran at the ~50/s (0.5 s log cadence) for the life
of the run. The "pipe client connected at 02:14:59, no command logged" line was
`.state` (`state_cmd.txt` was written 1 s earlier, 6 bytes); the console
answers that command without logging the request line.

---

*rbxexec — by ＳＵＫＵＮＡ*

