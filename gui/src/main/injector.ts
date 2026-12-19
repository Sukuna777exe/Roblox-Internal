// Attach flow for rbxexec: the exact sequence the native GUI used, ported to
// the Electron main process so the 0xVoid-style UI drives the same engine.
//
//   1. If the pipe already reports installed=1 done=1 -> already attached.
//   2. Find the newest RobloxPlayerBeta.exe and its start time (gate clock
//      is measured from process start: T(k) = 50.95 + 48.2*(k-1) seconds).
//   3. Gate-safe window: rbxinject --pid N --find-vm (~5 s) must start inside
//      the next gate's 10 s park lead, so wait until >= 22 s remain.
//   4. If find-vm ate the window, let the gate pass uninjected; then require
//      >= 15 s before the next gate.
//   5. Spawn the resident rbxinject --dance controller detached with no
//      console (it must outlive this UI process).
//   6. Poll the pipe .state every 250 ms up to 75 s until installed=1 && done=1.

import { execFile, spawn } from "node:child_process";
import { app } from "electron";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { InjectorResult, LogLevel } from "../shared/ipc";
import { isExecutorReady, pipeRequest } from "./runtimeClient";

const TARGET_PROCESS = "RobloxPlayerBeta.exe";
const GATE_FIRST = 50.95;
const GATE_PERIOD = 48.2;
const FIND_VM_LEAD = 22.0;
const INJECT_LEAD = 15.0;
const FIND_VM_TIMEOUT_MS = 30000;
const BOOT_WAIT_MS = 75000;

function isPackaged(): boolean {
  try {
    return Boolean(app?.isPackaged);
  } catch {
    return false;
  }
}

function engineDir(): string {
  if (isPackaged() && process.resourcesPath) return path.join(process.resourcesPath, "engine");
  return path.join(__dirname, "..", "..", "engine");
}

export function getCliPath(): string {
  return path.join(engineDir(), "rbxinject.exe");
}

function dataDir(): string {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return path.join(base, "rbxexec");
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function fmt1(v: number): string {
  return v.toFixed(1);
}

function nextGate(up: number): number {
  let k = Math.floor((up - GATE_FIRST) / GATE_PERIOD) + 1;
  if (k < 1) k = 1;
  let T = GATE_FIRST + GATE_PERIOD * (k - 1);
  while (T <= up + 0.2) T += GATE_PERIOD;
  return T;
}

function pidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM";
  }
}

// A resident `rbxinject --dance --pid N` controller means this client was
// already injected. During a gate park the DLL (and its pipe) is temporarily
// unmapped, so the pipe looks absent; the controller is the durable signal.
function hasResidentController(pid: number): Promise<boolean> {
  const ps =
    "Get-CimInstance Win32_Process -Filter \"Name='rbxinject.exe'\" -ErrorAction SilentlyContinue | " +
    `Where-Object { $_.CommandLine -match '--dance' -and $_.CommandLine -match '--pid\\s+${pid}(\\s|$)' } | ` +
    "Measure-Object | ForEach-Object { $_.Count }";
  return new Promise((resolve) => {
    execFile(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", ps],
      { windowsHide: true, timeout: 5000 },
      (err, stdout) => {
        if (err) {
          resolve(false);
          return;
        }
        resolve(parseInt(stdout.trim(), 10) > 0);
      }
    );
  });
}

function tailOfFile(file: string, maxLines = 4): string {
  try {
    const text = fs.readFileSync(file, "utf8").trim();
    if (!text) return "";
    return text.split(/\r?\n/).slice(-maxLines).join(" | ");
  } catch {
    return "";
  }
}

type Target = { pid: number; startEpochMs: number };

function findNewestRoblox(): Promise<Target | null> {
  const ps =
    "Get-Process -Name RobloxPlayerBeta -ErrorAction SilentlyContinue | " +
    "Sort-Object StartTime -Descending | Select-Object -First 1 | " +
    "ForEach-Object { '{0} {1}' -f $_.Id, $_.StartTime.ToUniversalTime().Ticks }";
  return new Promise((resolve) => {
    execFile(
      "powershell.exe",
      ["-NoProfile", "-NonInteractive", "-Command", ps],
      { windowsHide: true, timeout: 8000 },
      (err, stdout) => {
        if (err) {
          resolve(null);
          return;
        }
        const m = stdout.trim().match(/^(\d+)\s+(\d+)/);
        if (!m) {
          resolve(null);
          return;
        }
        // .NET ticks: 100 ns since 0001-01-01 UTC -> Unix epoch ms
        const startEpochMs = Number(m[2]) / 10000 - 62135596800000;
        resolve({ pid: parseInt(m[1], 10), startEpochMs });
      }
    );
  });
}

type CaptureResult = { finished: boolean; exitCode: number; stdout: string; stderr: string };

function runCapture(exe: string, args: string[], timeoutMs: number): Promise<CaptureResult> {
  return new Promise((resolve) => {
    execFile(
      exe,
      args,
      { cwd: path.dirname(exe), windowsHide: true, timeout: timeoutMs, maxBuffer: 8 * 1024 * 1024 },
      (error, stdout, stderr) => {
        const code = error
          ? typeof (error as unknown as { code?: unknown }).code === "number"
            ? (error as unknown as { code: number }).code
            : 1
          : 0;
        const timedOut = Boolean(error && (error as { killed?: boolean }).killed);
        resolve({
          finished: !timedOut,
          exitCode: code,
          stdout: String(stdout || ""),
          stderr: String(stderr || ""),
        });
      }
    );
  });
}

export async function runInjector(
  processName: string,
  log?: (level: LogLevel, line: string) => void
): Promise<InjectorResult> {
  const lines: string[] = [];
  const emit = (line: string, level: LogLevel = "info") => {
    lines.push(line);
    try {
      log?.(level, line);
    } catch {
      // renderer gone; keep accumulating for the result
    }
  };
  const finish = (success: boolean, exitCode: number | null): InjectorResult => ({
    success,
    log: lines.join("\n"),
    exitCode,
  });
  const fail = (message: string): InjectorResult => {
    emit(`[x] ${message}`, "error");
    return finish(false, 1);
  };

  const trimmed = processName.trim();
  if (!trimmed || !/^[\w.\-]+\.exe$/i.test(trimmed)) {
    return fail(`Invalid process name: "${processName}"`);
  }
  if (trimmed.toLowerCase() !== TARGET_PROCESS.toLowerCase()) {
    return fail(`This injector only targets ${TARGET_PROCESS} - configured process is "${trimmed}".`);
  }

  const inj = getCliPath();
  if (!fs.existsSync(inj)) {
    return fail(`rbxinject.exe not found at: ${inj}`);
  }

  // Already attached from an earlier run / UI session? Check AFTER finding the
  // target so the controller can tell a parked (unmapped, pipe absent) engine
  // apart from one that was never injected - re-running the attach flow on an
  // already-injected client would spawn a second dance controller.
  const target = await findNewestRoblox();
  if (!target) {
    if (await isExecutorReady(2500)) {
      emit("[ok] executor already attached to a client", "success");
      return finish(true, 0);
    }
    return fail("RobloxPlayerBeta.exe not found - open Roblox first");
  }
  const { pid, startEpochMs } = target;
  const controller = await hasResidentController(pid);
  if (controller) {
    emit(`[..] resident controller present for pid ${pid} - probing pipe (gate parks hide it ~12s)`);
    if (await isExecutorReady(20000)) {
      emit("[ok] executor already attached to a client", "success");
      return finish(true, 0);
    }
    emit("[x] a controller process exists for this pid but the engine never answered - not starting a second controller", "error");
    return fail("stale rbxinject controller for this client - close Roblox and reopen it");
  }
  if (await isExecutorReady(2500)) {
    emit("[ok] executor already attached to a client", "success");
    return finish(true, 0);
  }
  const uptime = () => Math.max(0, (Date.now() - startEpochMs) / 1000);
  const waitPastGate = async (T: number) => {
    const until = T + 2.6;
    while (uptime() < until) {
      if (!pidAlive(pid)) throw new Error("Roblox exited while waiting for the gate");
      await sleep(100);
    }
  };

  emit(`[..] target pid ${pid}  uptime ${fmt1(uptime())}s`);

  try {
    // 1. Gate-safe window for find-vm + boot.
    for (;;) {
      if (!pidAlive(pid)) return fail("Roblox exited before attach");
      const u = uptime();
      const T = nextGate(u);
      if (T - u >= FIND_VM_LEAD) break;
      emit(`[..] survival gate at ${fmt1(T)}s (uptime ${fmt1(u)}s) too close - waiting for it to pass`);
      await waitPastGate(T);
    }

    emit("[..] capturing Lua state (--find-vm)...");
    const cap = await runCapture(inj, ["--pid", String(pid), "--find-vm"], FIND_VM_TIMEOUT_MS);
    const vmPath = path.join(dataDir(), "vm.txt");
    let vmText = "";
    try {
      vmText = fs.readFileSync(vmPath, "utf8");
    } catch {
      vmText = "";
    }
    const havePid = vmText.includes(`pid=${pid}`) ||
      vmText.includes(`pid=${pid}\r`) ||
      vmText.includes(`pid=${pid}\n`) ||
      vmText.includes(`pid=${pid} `);

    if (!cap.finished || cap.exitCode !== 0 || !havePid) {
      const outTail = cap.stdout.trim().split(/\r?\n/).slice(-4).join(" | ");
      const errTail = cap.stderr.trim().split(/\r?\n/).slice(-4).join(" | ");
      return fail(
        `find-vm failed (rc=${cap.exitCode}${cap.finished ? "" : ", timeout"}): ${outTail}` +
          (errTail ? ` | ${errTail}` : "")
      );
    }
    emit(`[ok] Lua state captured (uptime ${fmt1(uptime())}s)`);

    // 2. find-vm may have eaten the window; let this gate pass uninjected first.
    {
      const u = uptime();
      const T = nextGate(u);
      if (T - u < INJECT_LEAD) {
        emit(`[..] window shortened (gate ${fmt1(T)}s, rem ${fmt1(T - u)}s) - waiting for it to pass`);
        await waitPastGate(T);
      }
    }

    // 3. Resident controller, detached, no console.
    emit("[..] starting resident controller (--dance)...");
    fs.mkdirSync(dataDir(), { recursive: true });
    const outFd = fs.openSync(path.join(dataDir(), "dance.out"), "w");
    const errFd = fs.openSync(path.join(dataDir(), "dance.err"), "w");
    try {
      const child = spawn(inj, ["--pid", String(pid), "--dance"], {
        cwd: path.dirname(inj),
        detached: true,
        stdio: ["ignore", outFd, errFd],
        windowsHide: true,
      });
      child.on("error", () => {
        // surfaced by the boot timeout below + dance.err
      });
      child.unref();
    } finally {
      try {
        fs.closeSync(outFd);
      } catch {
        // ignore
      }
      try {
        fs.closeSync(errFd);
      } catch {
        // ignore
      }
    }

    // 4. Wait for the mapped image to come up and finish candidate selection.
    const t0 = Date.now();
    let lastState = "";
    for (;;) {
      if (!pidAlive(pid)) return fail("Roblox exited during boot");
      let raw = "";
      try {
        raw = await pipeRequest(".state", 2500);
      } catch {
        raw = "";
      }
      if (raw) lastState = raw;
      if (/\binstalled=1\b/.test(raw) && /\bdone=1\b/.test(raw)) break;
      if (Date.now() - t0 > BOOT_WAIT_MS) {
        const terr = tailOfFile(path.join(dataDir(), "dance.err"));
        const compact = lastState ? lastState.split(/\r?\n/).join(" | ") : "(no reply)";
        return fail(`boot timeout; last state: ${compact}${terr ? ` | ${terr}` : ""}`);
      }
      await sleep(250);
    }
    emit(`[ok] controller resident, pipe installed (uptime ${fmt1(uptime())}s)`, "success");
    return finish(true, 0);
  } catch (err) {
    return fail(err instanceof Error ? err.message : String(err));
  }
}
