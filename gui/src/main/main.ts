// rbxexec client — author: ＳＵＫＵＮＡ
import { app, BrowserWindow, ipcMain, Menu, shell } from "electron";
import * as path from "node:path";
import * as fs from "node:fs";
import * as os from "node:os";
import { execFile, execFileSync } from "node:child_process";
import { RuntimeClient } from "./runtimeClient";
import { runInjector } from "./injector";
import { initConsoleWindow, revealConsole, forwardLog, closeConsoleWindow } from "./consoleWindow";
import { resolveRobloxUserProfile } from "./robloxProfile";
import { IpcChannel, LogEntry, LogLevel, PipeSendResult } from "../shared/ipc";

function guiLogPath(): string {
  const base = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
  return path.join(base, "rbxexec", "gui.log");
}

// Append-only lifecycle log in the shared rbxexec data dir. The packaged app
// has no console, so when it exits on its own or dies in native code this file
// is the only record of how far it got.
function guiLog(tag: string, msg: string): void {
  try {
    const line = `[${new Date().toISOString().slice(11, 23)}] [${tag}] pid=${process.pid} ${msg}\n`;
    fs.mkdirSync(path.dirname(guiLogPath()), { recursive: true });
    fs.appendFileSync(guiLogPath(), line, "utf8");
  } catch {
    // logging must never take the app down
  }
}

function errText(err: unknown): string {
  return err instanceof Error ? err.stack || err.message : String(err);
}

function isRunningAsAdmin(): boolean {
  try {
    execFileSync("net.exe", ["session"], { stdio: "ignore", windowsHide: true });
    return true;
  } catch {
    return false;
  }
}

process.on("uncaughtException", (err) => {
  guiLog("uncaught", errText(err));
  process.exit(1);
});
process.on("unhandledRejection", (reason) => {
  guiLog("unhandled", errText(reason));
});
process.on("exit", (code) => {
  guiLog("exit", `process exit code=${code}`);
});

const skipElevate = process.env.RBXEXEC_NO_ELEVATE === "1";
const adminAtBoot = isRunningAsAdmin();
guiLog(
  "boot",
  `exe=${process.execPath} packaged=${app.isPackaged} resources=${process.resourcesPath} admin=${adminAtBoot} skipElevate=${skipElevate} argv=${JSON.stringify(process.argv.slice(1))}`
);

// Automatically elevate to Administrator by default if running packaged
if (!skipElevate && app.isPackaged && process.platform === "win32" && !adminAtBoot) {
  try {
    const exePath = process.execPath;
    guiLog("elevate", `spawning elevated copy: ${exePath}`);
    execFileSync(
      "powershell.exe",
      ["-NoProfile", "-Command", `Start-Process -FilePath '${exePath.replace(/'/g, "''")}' -Verb RunAs`],
      { windowsHide: true, timeout: 5000 }
    );
    guiLog("elevate", "elevated copy spawned; quitting original");
    app.quit();
    process.exit(0);
  } catch (err) {
    // If user cancelled the UAC prompt, let the app proceed normally
    guiLog("elevate", `elevation skipped/failed: ${errText(err)}`);
  }
}

const VALID_PROCESS_NAME = /^[\w.\-]+\.exe$/i;

function isProcessRunning(processName: string): Promise<boolean> {
  if (!VALID_PROCESS_NAME.test(processName.trim())) return Promise.resolve(false);

  return new Promise((resolve) => {
    execFile(
      "tasklist.exe",
      ["/FI", `IMAGENAME eq ${processName}`, "/NH", "/FO", "CSV"],
      { windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err) {
          resolve(false);
          return;
        }
        resolve(stdout.toLowerCase().includes(processName.toLowerCase()));
      }
    );
  });
}

let cachedRobloxVersion: string | null = null;

function getRobloxVersion(): Promise<string> {
  if (cachedRobloxVersion) return Promise.resolve(cachedRobloxVersion);
  return new Promise((resolve) => {
    execFile(
      "powershell.exe",
      ["-NoProfile", "-Command", "(Get-Item $env:LOCALAPPDATA\\Roblox\\Versions\\*\\RobloxPlayerBeta.exe).VersionInfo.ProductVersion"],
      { windowsHide: true, timeout: 3500 },
      (err, stdout) => {
        if (!err && stdout && stdout.trim()) {
          const raw = stdout.trim().replace(/,\s*/g, ".");
          cachedRobloxVersion = raw;
          resolve(raw);
        } else {
          resolve("0.742.0");
        }
      }
    );
  });
}

function getProcessDetails(processName = "RobloxPlayerBeta.exe"): Promise<{
  running: boolean;
  name: string;
  pid: number | null;
  version: string | null;
  status: string;
}> {
  return new Promise(async (resolve) => {
    const version = await getRobloxVersion();
    execFile(
      "tasklist.exe",
      ["/FI", `IMAGENAME eq ${processName}`, "/NH", "/FO", "CSV"],
      { windowsHide: true, timeout: 4000 },
      (err, stdout) => {
        if (err || !stdout || stdout.toLowerCase().includes("no tasks")) {
          resolve({
            running: false,
            name: processName,
            pid: null,
            version,
            status: "Not Detected",
          });
          return;
        }

        const lines = stdout.trim().split(/\r?\n/).filter(Boolean);
        for (const line of lines) {
          const parts = line.split('","').map((s) => s.replace(/^"|"$/g, ""));
          if (parts[0] && parts[0].toLowerCase() === processName.toLowerCase()) {
            const pid = parseInt(parts[1], 10) || null;
            resolve({
              running: true,
              name: processName,
              pid,
              version,
              status: "Running",
            });
            return;
          }
        }

        resolve({
          running: false,
          name: processName,
          pid: null,
          version,
          status: "Not Detected",
        });
      }
    );
  });
}

// Single instance lock — a second launch just focuses the existing window
// instead of spawning a competing pipe client.
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  guiLog("quit", "single-instance lock not acquired -> app.quit()");
  app.quit();
}

let mainWindow: BrowserWindow | null = null;
const runtimeClient = new RuntimeClient();

function getAppIconPath(): string {
  // electron-builder's rcedit-based icon embedding is skipped for this build
  // (signAndEditExecutable: false — see package.json comment context), so
  // the packaged .exe keeps Electron's default file icon. Setting the icon
  // here still gives the *running* window/taskbar the real 0xVoid icon.
  return app.isPackaged
    ? path.join(process.resourcesPath, "icon.ico")
    : path.join(__dirname, "..", "..", "build", "icon.ico");
}

function sendLog(level: LogLevel, message: string): void {
  const entry: LogEntry = { level, message, timestamp: Date.now() };
  mainWindow?.webContents.send(IpcChannel.Log, entry);
  forwardLog(entry);
}

// Env-gated smoke test: clicks Attach itself and snapshots the button state
// into gui.log so a packaged build can be verified without a human at the UI.
function scheduleAutotest(): void {
  guiLog("autotest", "scheduled: clicking #btn-inject in 2500 ms");
  setTimeout(async () => {
    try {
      const clicked = await mainWindow?.webContents.executeJavaScript(
        `(() => { const b = document.getElementById("btn-inject"); if (!b) return "missing"; b.click(); return "clicked"; })()`
      );
      guiLog("autotest", `click result: ${String(clicked)}`);
    } catch (err) {
      guiLog("autotest", `click failed: ${errText(err)}`);
    }
  }, 2500);
  let n = 0;
  const t = setInterval(async () => {
    n++;
    try {
      const snap = await mainWindow?.webContents.executeJavaScript(
        `(() => { const b = document.getElementById("btn-inject"); const l = document.getElementById("btn-inject-label"); return JSON.stringify({ label: l ? l.textContent : null, disabled: b ? b.disabled : null }); })()`
      );
      guiLog("autotest", `t+${n * 3}s ${String(snap)}`);
    } catch (err) {
      guiLog("autotest", `snap failed: ${errText(err)}`);
    }
    if (n >= 10) clearInterval(t);
  }, 3000);
}

function createWindow(): void {
  mainWindow = new BrowserWindow({
    width: 880,
    height: 570,
    minWidth: 720,
    minHeight: 460,
    frame: false,
    show: false,
    maximizable: false,
    transparent: true,
    backgroundColor: "#00000000",
    titleBarStyle: "hidden",
    roundedCorners: true,
    icon: getAppIconPath(),
    webPreferences: {
      preload: path.join(__dirname, "..", "preload", "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
      spellcheck: false,
    },
  });

  Menu.setApplicationMenu(null);

  mainWindow.once("ready-to-show", () => {
    guiLog("window", "ready-to-show");
    mainWindow?.show();
    if (process.env.RBXEXEC_AUTOTEST === "1") scheduleAutotest();
  });
  mainWindow.on("unresponsive", () => guiLog("window", "unresponsive"));
  mainWindow.on("close", () => guiLog("window", "close"));
  mainWindow.webContents.on("render-process-gone", (_e, details) => {
    guiLog("window", `render-process-gone reason=${details.reason} exitCode=${details.exitCode}`);
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: "deny" };
  });

  if (!app.isPackaged) {
    mainWindow.webContents.on("console-message", (_e, level, message, line, sourceId) => {
      // eslint-disable-next-line no-console
      console.log(`[renderer:${level}] ${message} (${sourceId}:${line})`);
    });
  }

  const sendWindowState = () => {
    if (!mainWindow) return;
    mainWindow.webContents.send(IpcChannel.WindowState, {
      maximized: mainWindow.isMaximized(),
      fullscreen: mainWindow.isFullScreen(),
    });
  };
  mainWindow.on("maximize", sendWindowState);
  mainWindow.on("unmaximize", sendWindowState);
  mainWindow.on("enter-full-screen", sendWindowState);
  mainWindow.on("leave-full-screen", sendWindowState);

  mainWindow.loadFile(path.join(__dirname, "..", "renderer", "index.html"));

  mainWindow.on("closed", () => {
    guiLog("window", "closed");
    mainWindow = null;
    // The console window is a separate, non-taskbar utility window — if we
    // don't close it explicitly here, "window-all-closed" below never fires
    // (Electron waits for *every* BrowserWindow to close), so the app would
    // linger as an invisible background process after the user closes the
    // main window.
    closeConsoleWindow();
  });
}

app.on("second-instance", () => {
  guiLog("app", "second-instance event");
  if (mainWindow) {
    if (mainWindow.isMinimized()) mainWindow.restore();
    mainWindow.focus();
  }
});

app.on("before-quit", () => guiLog("quit", "before-quit"));
app.on("will-quit", () => guiLog("quit", "will-quit"));
app.on("quit", (_e, code) => guiLog("quit", `quit code=${code}`));
app.on("render-process-gone", (_e, _wc, details) => {
  guiLog("gone", `render-process-gone reason=${details.reason} exitCode=${details.exitCode}`);
});
app.on("child-process-gone", (_e, details) => {
  guiLog("gone", `child-process-gone type=${details.type} reason=${details.reason} exitCode=${details.exitCode}`);
});

app.whenReady().then(() => {
  guiLog("app", "whenReady -> createWindow");
  createWindow();

  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  guiLog("quit", "window-all-closed -> app.quit()");
  runtimeClient.disconnect();
  if (process.platform !== "darwin") app.quit();
});

// ---------- Window controls ----------

ipcMain.on(IpcChannel.WindowMinimize, () => mainWindow?.minimize());

ipcMain.on(IpcChannel.WindowToggleMaximize, () => {
  if (!mainWindow) return;
  if (mainWindow.isMaximized()) mainWindow.unmaximize();
  else mainWindow.maximize();
});

ipcMain.on(IpcChannel.WindowClose, () => mainWindow?.close());

ipcMain.on(IpcChannel.WindowToggleFullscreen, () => {
  if (!mainWindow) return;
  mainWindow.setFullScreen(!mainWindow.isFullScreen());
});

// ---------- Engine communication ----------
//
// "Connected" here means "the last connectivity check or script send got a
// real reply from the engine" — Pulse's TcpServer doesn't hold a
// persistent session open (see runtimeClient.ts), so this status reflects
// last-known reachability, not an open socket.

runtimeClient.on("status", (status) => {
  guiLog("pipe", `status=${status.state} sent=${status.messagesSent} recv=${status.messagesReceived} err=${status.lastError ?? ""}`);
  mainWindow?.webContents.send(IpcChannel.PipeStatus, status);
});

ipcMain.handle(IpcChannel.PipeConnect, async () => {
  try {
    const status = await runtimeClient.connect();
    sendLog("success", "Engine reachable");
    return status;
  } catch (err) {
    sendLog("error", err instanceof Error ? err.message : String(err));
    return runtimeClient.getStatus();
  }
});

ipcMain.handle(IpcChannel.PipeDisconnect, async () => {
  const status = runtimeClient.disconnect();
  sendLog("info", "Disconnected");
  return status;
});

ipcMain.handle(IpcChannel.PipeStatus, () => runtimeClient.getStatus());

ipcMain.handle(IpcChannel.PipeSendScript, async (_e, code: string): Promise<PipeSendResult> => {
  try {
    const response = await runtimeClient.sendScript(code);
    if (response.ok) {
      sendLog("success", `Script sent (${Buffer.byteLength(code, "utf-8")} bytes) — ${response.text}`);
      return { ok: true, responseText: response.text };
    }
    sendLog("error", response.text);
    return { ok: false, error: response.text };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    sendLog("error", message);
    return { ok: false, error: message };
  }
});

// ---------- Renderer-originated log lines (forwarded to the console window) ----------

const VALID_LOG_LEVELS: LogLevel[] = ["info", "success", "warn", "error"];
ipcMain.on(IpcChannel.LogFromRenderer, (_e, payload: { level: LogLevel; message: string }) => {
  if (!payload || !VALID_LOG_LEVELS.includes(payload.level) || typeof payload.message !== "string") return;
  // The renderer already rendered this line itself (localLog -> addEmbeddedLog);
  // echoing it back via sendLog would append it a second time. Only the
  // floating console window (forwardLog + its history backlog) needs it.
  forwardLog({ level: payload.level, message: payload.message.slice(0, 2000), timestamp: Date.now() });
});

// ---------- Process activity check ----------

ipcMain.handle(IpcChannel.ProcessCheck, (_e, processName: string) => isProcessRunning(processName));
ipcMain.handle(IpcChannel.ProcessDetails, (_e, processName: string) => getProcessDetails(processName));

ipcMain.handle(IpcChannel.GetProfile, async () => {
  const isRunning = await isProcessRunning("RobloxPlayerBeta.exe");
  const isAttached = runtimeClient.getStatus().state === "connected";
  return resolveRobloxUserProfile(isAttached, isRunning);
});

// ---------- Injector ----------

ipcMain.handle(IpcChannel.InjectorRun, async (_e, processName: string) => {
  guiLog("injector", `runInjector("${processName}") begin`);
  sendLog("info", `Injecting into process "${processName}"...`);
  const result = await runInjector(processName, (level, line) => {
    guiLog("injector", `${level}: ${line}`);
    sendLog(level, line);
  });
  guiLog("injector", `runInjector done success=${result.success} exitCode=${result.exitCode}`);
  sendLog(result.success ? "success" : "error", result.success ? "Injection successful" : "Injection failed");
  return result;
});
