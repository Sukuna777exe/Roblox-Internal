import os from "node:os";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";
import { execSync } from "node:child_process";
import type { UserProfileInfo } from "../shared/ipc";

let cachedWindowsAccount: { name: string; avatarUrl: string } | null = null;

let cachedRobloxDetails: {
  userId: number;
  username: string;
  displayName: string;
  avatarUrl: string;
  placeId: number;
  placeName: string;
  gameIconUrl: string;
  cachedAt: number;
} | null = null;

function fetchJson<T>(url: string): Promise<T | null> {
  return new Promise((resolve) => {
    https
      .get(url, { headers: { "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" }, timeout: 4000 }, (res) => {
        if (res.statusCode && (res.statusCode < 200 || res.statusCode >= 300)) {
          resolve(null);
          return;
        }
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          try {
            resolve(JSON.parse(data) as T);
          } catch {
            resolve(null);
          }
        });
      })
      .on("error", () => resolve(null));
  });
}

function findAccountPicture(dir: string): string | null {
  try {
    if (!fs.existsSync(dir)) return null;
    const entries = fs.readdirSync(dir);
    for (const f of entries) {
      const p = path.join(dir, f);
      try {
        const s = fs.statSync(p);
        if (s.isDirectory()) {
          const sub = findAccountPicture(p);
          if (sub) return sub;
        } else if (f.includes("Image192.jpg") || f.includes("Image240.jpg") || f.includes("Image96.jpg") || f.includes("Image448.jpg")) {
          return p;
        }
      } catch {
        // ignore
      }
    }
  } catch {
    // ignore
  }
  return null;
}

export function getWindowsAccountInfo(): { name: string; avatarUrl: string } {
  if (cachedWindowsAccount) return cachedWindowsAccount;

  let displayName = os.userInfo().username || process.env.USERNAME || "User";
  let avatarUrl = "";

  try {
    const out = execSync("reg query HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\LogonUI /v LastLoggedOnDisplayName", {
      windowsHide: true,
      encoding: "utf8",
      timeout: 1500,
    });
    const match = out.match(/LastLoggedOnDisplayName\s+REG_SZ\s+(.*)/i);
    if (match && match[1]?.trim()) {
      displayName = match[1].trim();
    }
  } catch {
    // ignore
  }

  try {
    const publicDir = path.join(process.env.PUBLIC || "C:\\Users\\Public", "AccountPictures");
    const picPath = findAccountPicture(publicDir);
    if (picPath && fs.existsSync(picPath)) {
      const buf = fs.readFileSync(picPath);
      if (buf.length > 0) {
        avatarUrl = `data:image/jpeg;base64,${buf.toString("base64")}`;
      }
    }
  } catch {
    // ignore
  }

  cachedWindowsAccount = { name: displayName, avatarUrl };
  return cachedWindowsAccount;
}

function getLocalRobloxCredentials(): { username: string; userId: number } {
  let username = "";
  let userId = 0;

  try {
    const localAppData = process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local");
    const appStoragePath = path.join(localAppData, "Roblox", "LocalStorage", "appStorage.json");

    if (fs.existsSync(appStoragePath)) {
      const content = fs.readFileSync(appStoragePath, "utf8");

      // Check PlayerHydrationBlob
      const blobMatch = content.match(/"PlayerHydrationBlob"\s*:\s*"\{.*?\\"userId\\":\\"(\d+)\\"/);
      if (blobMatch && blobMatch[1]) {
        userId = parseInt(blobMatch[1], 10) || 0;
      }

      if (userId === 0) {
        const idMatch = content.match(/"userId"\s*:\s*"(\d+)"/);
        if (idMatch && idMatch[1]) {
          userId = parseInt(idMatch[1], 10) || 0;
        }
      }

      const userMatch = content.match(/"CredentialValue"\s*:\s*"([^"]+)"/);
      if (userMatch && userMatch[1]) {
        username = userMatch[1];
      }
    }
  } catch {
    // ignore
  }

  return { username, userId };
}

function getLatestLiveRobloxData(): {
  placeId: number;
  placeNameHint: string;
  universeId: number;
  userId: number;
  userName: string;
  displayName: string;
  isInGame: boolean;
} {
  let placeId = 0;
  let placeNameHint = "";
  let universeId = 0;
  let userId = 0;
  let userName = "";
  let displayName = "";
  let isInGame = false;

  try {
    const logsDir = path.join(process.env.LOCALAPPDATA || path.join(os.homedir(), "AppData", "Local"), "Roblox", "logs");
    if (fs.existsSync(logsDir)) {
      const files = fs
        .readdirSync(logsDir)
        .filter((f) => f.includes("_Player_") && f.endsWith(".log"))
        .map((f) => ({
          name: f,
          time: fs.statSync(path.join(logsDir, f)).mtimeMs,
        }))
        .sort((a, b) => b.time - a.time);

      if (files.length > 0) {
        // Skip logs that haven't been touched in over 2 hours
        if (Date.now() - files[0].time > 120 * 60 * 1000) {
          return { placeId: 0, placeNameHint: "", universeId: 0, userId: 0, userName: "", displayName: "", isInGame: false };
        }

        const latestLog = path.join(logsDir, files[0].name);
        const content = fs.readFileSync(latestLog, "utf8");

        const returnIndex = content.lastIndexOf("returnToLuaAppInternal");
        const joinIndex = Math.max(
          content.lastIndexOf("Joining game"),
          content.lastIndexOf("[FLog::GameJoin]")
        );

        if (joinIndex !== -1 && (returnIndex === -1 || joinIndex > returnIndex)) {
          isInGame = true;

          // Parse placeId from the tail of log
          const joinSection = content.slice(Math.max(0, joinIndex - 200));
          const pMatch = joinSection.match(/place\s+(\d+)/i) ||
                         joinSection.match(/placeid:(\d+)/i) ||
                         joinSection.match(/"PlaceId"%3a(\d+)/i);
          if (pMatch && pMatch[1]) {
            placeId = parseInt(pMatch[1], 10) || 0;
          }

          const uMatch = joinSection.match(/universeid:(\d+)/i) || joinSection.match(/"UniverseId"%3a(\d+)/i);
          if (uMatch && uMatch[1]) {
            universeId = parseInt(uMatch[1], 10) || 0;
          }

          const idMatch = joinSection.match(/userid:(\d+)/i) || joinSection.match(/"UserId"%3a(\d+)/i);
          if (idMatch && idMatch[1]) {
            userId = parseInt(idMatch[1], 10) || 0;
          }

          const unMatch = joinSection.match(/"UserName"%3a"([^"]+)"/i);
          if (unMatch && unMatch[1]) {
            userName = unMatch[1];
          }

          const dnMatch = joinSection.match(/"DisplayName"%3a"([^"]+)"/i);
          if (dnMatch && dnMatch[1]) {
            displayName = dnMatch[1];
          }
        }
      }
    }
  } catch {
    // ignore
  }

  return { placeId, placeNameHint, universeId, userId, userName, displayName, isInGame };
}

export async function resolveRobloxUserProfile(isAttached: boolean, isRunning: boolean): Promise<UserProfileInfo> {
  const winAccount = getWindowsAccountInfo();

  if (!isRunning && !isAttached) {
    return {
      desktopUsername: winAccount.name,
      desktopAvatarUrl: winAccount.avatarUrl,
      isRobloxRunning: false,
      isAttached: false,
      username: winAccount.name,
      displayName: winAccount.name,
      userId: 0,
      avatarUrl: winAccount.avatarUrl,
      status: "Desktop Online (Idle)",
      placeName: "",
      placeId: 0,
      gameIconUrl: "",
    };
  }

  const now = Date.now();
  if (cachedRobloxDetails && now - cachedRobloxDetails.cachedAt < 2500) {
    return {
      desktopUsername: winAccount.name,
      desktopAvatarUrl: winAccount.avatarUrl,
      isRobloxRunning: isRunning,
      isAttached,
      username: cachedRobloxDetails.username,
      displayName: cachedRobloxDetails.displayName,
      userId: cachedRobloxDetails.userId,
      avatarUrl: cachedRobloxDetails.avatarUrl,
      status: cachedRobloxDetails.placeName
        ? `In game: ${cachedRobloxDetails.placeName}`
        : isAttached
        ? "Roblox Attached"
        : "Roblox Client (Idle)",
      placeName: cachedRobloxDetails.placeName,
      placeId: cachedRobloxDetails.placeId,
      gameIconUrl: cachedRobloxDetails.gameIconUrl,
    };
  }

  const liveData = getLatestLiveRobloxData();
  const localCreds = getLocalRobloxCredentials();

  let username = liveData.userName || localCreds.username || "Player";
  let displayName = liveData.displayName || username;
  let userId = liveData.userId || localCreds.userId;
  let placeId = liveData.isInGame ? liveData.placeId : 0;
  let universeId = liveData.universeId;
  let avatarUrl = "";
  let placeName = "";
  let gameIconUrl = "";

  try {
    if (userId > 0) {
      const userRes = await fetchJson<{ name?: string; displayName?: string }>(`https://users.roblox.com/v1/users/${userId}`);
      if (userRes) {
        if (userRes.name) username = userRes.name;
        if (userRes.displayName) displayName = userRes.displayName;
      }
    }

    if (userId > 0) {
      const thumbRes = await fetchJson<{ data?: Array<{ imageUrl?: string }> }>(
        `https://thumbnails.roblox.com/v1/users/avatar-headshot?userIds=${userId}&size=150x150&format=Png&isCircular=false`
      );
      if (thumbRes && thumbRes.data && thumbRes.data[0]?.imageUrl) {
        avatarUrl = thumbRes.data[0].imageUrl;
      }
    }

    if (placeId > 0) {
      if (!universeId) {
        const universeRes = await fetchJson<{ universeId?: number }>(
          `https://apis.roblox.com/universes/v1/places/${placeId}/universe`
        );
        if (universeRes?.universeId) {
          universeId = universeRes.universeId;
        }
      }

      if (universeId > 0) {
        const gameRes = await fetchJson<{ data?: Array<{ name?: string }> }>(
          `https://games.roblox.com/v1/games?universeIds=${universeId}`
        );
        if (gameRes && gameRes.data && gameRes.data[0]?.name) {
          placeName = gameRes.data[0].name;
        }

        const iconRes = await fetchJson<{ data?: Array<{ imageUrl?: string }> }>(
          `https://thumbnails.roblox.com/v1/games/icons?universeIds=${universeId}&returnPolicy=PlaceHolder&size=150x150&format=Png`
        );
        if (iconRes && iconRes.data && iconRes.data[0]?.imageUrl) {
          gameIconUrl = iconRes.data[0].imageUrl;
        }
      }
    }
  } catch {
    // fallback gracefully
  }

  cachedRobloxDetails = {
    userId,
    username,
    displayName,
    avatarUrl,
    placeId,
    placeName,
    gameIconUrl,
    cachedAt: now,
  };

  const statusText = placeName
    ? `In game: ${placeName}`
    : placeId > 0
    ? `In game: Place #${placeId}`
    : isAttached
    ? "Roblox Attached"
    : "Roblox Client (Idle)";

  return {
    desktopUsername: winAccount.name,
    desktopAvatarUrl: winAccount.avatarUrl,
    isRobloxRunning: isRunning,
    isAttached,
    username,
    displayName,
    userId,
    avatarUrl,
    status: statusText,
    placeName,
    placeId,
    gameIconUrl,
  };
}
