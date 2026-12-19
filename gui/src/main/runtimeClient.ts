// Client for rbxexec's named-pipe control channel (\\.\pipe\rbxexec).
//
// rbxexec.dll serves one line-oriented request per connection:
//   client -> ".state\r\n"  /  ".exec \"C:\path\script.lua\"\r\n"
//   server -> "[status] ok\r\n...\r\n.__END__\r\n"
// While the resident dance controller is parked through a content gate the
// pipe stops accepting/answering for ~12 s, so connect and requests retry
// until their deadline instead of failing on the first ENOENT/timeout.

import { connect as netConnect, Socket } from "node:net";
import { EventEmitter } from "node:events";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { ConnectionState, PipeStatus } from "../shared/ipc";

const PIPE_NAME = "\\\\.\\pipe\\rbxexec";
const CONNECT_TIMEOUT_MS = 5000;
const CONNECT_RETRY_TOTAL_MS = 45000;
const CONNECT_RETRY_DELAY_MS = 400;
const REQUEST_TIMEOUT_MS = 55000;

export type EngineResponse = {
  ok: boolean;
  text: string;
};

function dataDir(): string {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return path.join(base, "rbxexec");
}

let scriptSeq = 0;

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/**
 * One connect -> write line -> read until ".__END__" -> close cycle.
 * Resolves with the reply block (without the terminator line).
 */
export function pipeRequest(command: string, timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const socket: Socket = netConnect(PIPE_NAME);
    const lines: string[] = [];
    let buffer = "";
    let settled = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn();
    };

    const timer = setTimeout(() => {
      finish(() => reject(Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" })));
    }, timeoutMs);

    socket.once("connect", () => {
      const oneLine = command.replace(/\r?\n/g, " ");
      socket.write(oneLine + "\n", (err) => {
        if (err) finish(() => reject(err));
      });
    });

    socket.setEncoding("utf8");

    socket.on("data", (chunk: string) => {
      buffer += chunk;
      for (;;) {
        const nl = buffer.indexOf("\n");
        if (nl < 0) break;
        const line = buffer.slice(0, nl).replace(/\r$/, "");
        buffer = buffer.slice(nl + 1);
        if (line.trim() === ".__END__") {
          finish(() => resolve(lines.join("\n")));
          return;
        }
        lines.push(line);
      }
    });

    socket.once("error", (err: Error & { code?: string }) => {
      finish(() => reject(Object.assign(new Error(err.code ?? err.message), { code: err.code })));
    });

    socket.once("close", () => {
      finish(() => reject(new Error("Connection closed before a response arrived")));
    });
  });
}

/**
 * Retries only pre-delivery connect failures (ENOENT/ECONNREFUSED). rbxexec's
 * pipe server closes an instance right after answering and re-arms it on the
 * next vehicle tick, so a connect that lands inside that gap fails instantly.
 * Once connected, a timeout is NOT retried - the command may already be
 * executing on the game thread and must not be sent twice.
 */
export async function requestWithRetry(
  command: string,
  totalMs: number,
  attemptTimeoutMs?: number
): Promise<string> {
  const deadline = Date.now() + totalMs;
  let lastErr: unknown = null;
  for (;;) {
    const remaining = deadline - Date.now();
    if (remaining <= 0) {
      throw lastErr instanceof Error
        ? lastErr
        : Object.assign(new Error("ETIMEDOUT"), { code: "ETIMEDOUT" });
    }
    try {
      return await pipeRequest(command, attemptTimeoutMs ? Math.min(remaining, attemptTimeoutMs) : remaining);
    } catch (err) {
      const code = errorCode(err);
      if ((code === "ENOENT" || code === "ECONNREFUSED") && Date.now() < deadline) {
        lastErr = err;
        await sleep(120);
        continue;
      }
      throw err;
    }
  }
}

/**
 * True when the pipe answers .state and reports the executor installed + final.
 * The client parks through a content gate for ~12 s and the pipe is not
 * answered while parked, so a short probe can miss a perfectly healthy engine;
 * wait out one full park before deciding it is absent.
 */
export async function isExecutorReady(totalMs = 16000): Promise<boolean> {
  const deadline = Date.now() + totalMs;
  for (;;) {
    try {
      const raw = await pipeRequest(".state", 1200);
      return /\binstalled=1\b/.test(raw) && /\bdone=1\b/.test(raw);
    } catch (err) {
      const code = errorCode(err);
      const transient = code === "ENOENT" || code === "ECONNREFUSED" || code === "ETIMEDOUT";
      if (transient && Date.now() < deadline) {
        await sleep(150);
        continue;
      }
      return false;
    }
  }
}

function parseReply(raw: string): EngineResponse {
  const lines = raw.split(/\r?\n/);
  let status = "";
  let section = "head";
  const out: string[] = [];
  const err: string[] = [];
  const head: string[] = [];

  for (const line of lines) {
    if (line.startsWith("[status]")) {
      status = line.slice("[status]".length).trim();
      section = "head";
      continue;
    }
    if (line.startsWith("[output]")) {
      section = "output";
      continue;
    }
    if (line.startsWith("[returns] ")) {
      out.push(line.slice("[returns] ".length));
      section = "head";
      continue;
    }
    if (line.startsWith("[error]")) {
      section = "error";
      continue;
    }
    if (section === "output") out.push(line);
    else if (section === "error") err.push(line);
    else if (line.trim()) head.push(line);
  }

  const ok = status === "ok";
  if (ok) {
    const body = [...head, ...out].join("\n").trim();
    return { ok: true, text: body || "ok" };
  }
  const failBody = [...err, ...head].join("\n").trim();
  return { ok: false, text: failBody || status || "engine error" };
}

export class RuntimeClient extends EventEmitter {
  private state: ConnectionState = "disconnected";
  private messagesSent = 0;
  private messagesReceived = 0;
  private lastError: string | undefined;

  getStatus(): PipeStatus {
    return {
      state: this.state,
      messagesSent: this.messagesSent,
      messagesReceived: this.messagesReceived,
      lastError: this.lastError,
    };
  }

  /**
   * Verifies the engine is reachable by asking .state until it reports
   * installed=1 done=1. Boot selection may still be running right after
   * injection, and a parked gate stalls the pipe for ~12 s.
   */
  async connect(): Promise<PipeStatus> {
    this.setState("connecting");

    const deadline = Date.now() + CONNECT_RETRY_TOTAL_MS;
    let lastMessage = "";

    for (;;) {
      try {
        const raw = await pipeRequest(".state", CONNECT_TIMEOUT_MS);
        const installed = /\binstalled=1\b/.test(raw);
        const done = /\bdone=1\b/.test(raw);
        if (installed && done) {
          this.messagesSent++;
          this.messagesReceived++;
          this.lastError = undefined;
          this.setState("connected");
          return this.getStatus();
        }
        lastMessage = installed
          ? "Executor boot selection is still running."
          : "Executor is injected but not installed yet.";
      } catch (err) {
        const code = errorCode(err);
        if (code === "ENOENT" || code === "ECONNREFUSED") {
          lastMessage = "Engine pipe \\\\.\\pipe\\rbxexec is not listening. Try injecting again.";
        } else if (code === "ETIMEDOUT") {
          lastMessage = "Timed out waiting for the engine to respond (gate park or boot).";
        } else {
          lastMessage = err instanceof Error ? err.message : String(err);
        }
      }

      if (Date.now() >= deadline) {
        this.lastError = lastMessage || "Engine not responding on \\\\.\\pipe\\rbxexec. Try injecting again.";
        this.setState("error");
        throw new Error(this.lastError);
      }
      await new Promise((r) => setTimeout(r, CONNECT_RETRY_DELAY_MS));
    }
  }

  disconnect(): PipeStatus {
    this.setState("disconnected");
    return this.getStatus();
  }

  async sendScript(code: string): Promise<EngineResponse> {
    if (code.length === 0) throw new Error("Script is empty");
    if (code.includes("\0")) throw new Error("Script contains invalid null bytes");

    // The pipe runs `.exec <path>` inside the client process, so the script
    // is written to disk in the shared data dir and referenced by absolute
    // path (relative paths resolve against the client's cwd, not ours).
    const dir = dataDir();
    fs.mkdirSync(dir, { recursive: true });
    scriptSeq += 1;
    const scriptPath = path.join(dir, `gui_script_${process.pid}_${scriptSeq}.lua`);
    fs.writeFileSync(scriptPath, code, "utf8");

    let raw = "";
    try {
      raw = await requestWithRetry(`.exec "${scriptPath}"`, REQUEST_TIMEOUT_MS);
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.lastError = message;
      this.setState("error");
      throw err;
    } finally {
      try {
        fs.unlinkSync(scriptPath);
      } catch {
        // client already read it; leftover temp file is harmless
      }
    }

    this.messagesSent++;
    this.messagesReceived++;
    const response = parseReply(raw);
    this.setState(response.ok ? "connected" : "connected");
    if (!response.ok) this.lastError = response.text;
    return response;
  }

  private setState(state: ConnectionState): void {
    this.state = state;
    this.emit("status", this.getStatus());
  }
}

function errorCode(err: unknown): string | undefined {
  return err instanceof Error ? (err as NodeJS.ErrnoException).code : undefined;
}
