import { monaco, registerLuaCompletions } from "./monacoSetup";
import type { ConnectionState, PipeStatus, WindowState } from "../shared/ipc";

registerLuaCompletions();

// ---------------------------------------------------------------------
// Tab model
// ---------------------------------------------------------------------

interface Tab {
  id: string;
  name: string;
  model: monaco.editor.ITextModel;
  viewState: monaco.editor.ICodeEditorViewState | null;
  dirty: boolean;
  originId: string | null; // library entry this tab was opened from, if any
}

interface LibraryEntry {
  id: string;
  name: string;
  content: string;
  savedAt: number;
  autoExec: boolean;
}

const DEFAULT_SCRIPT = `-- 0xVoid\nprint("Hello from 0xVoid!")\n`;
const STORAGE_TABS = "pulse.tabs.v1";
const STORAGE_LIBRARY = "pulse.library.v2";
const STORAGE_SETTINGS = "pulse.settings.v3";

let tabs: Tab[] = [];
let activeTabId = "";
let tabUidCounter = 0;
let library: LibraryEntry[] = [];
let treeFilter = "";

interface Settings {
  fontSize: number;
  wordWrap: boolean;
  minimap: boolean;
  lineNumbers: boolean;
  accent: string;
  confirmDelete: boolean;
  defaultProcess: string;
}
let settings: Settings = {
  fontSize: 10,
  wordWrap: false,
  minimap: true,
  lineNumbers: true,
  accent: "#3f8cff",
  confirmDelete: true,
  defaultProcess: "",
};

// ---------------------------------------------------------------------
// Console Logging & Side Notification Mirroring
// ---------------------------------------------------------------------

interface EmbeddedLog {
  level: "info" | "success" | "warn" | "error";
  message: string;
  time: string;
}

const embeddedLogs: EmbeddedLog[] = [];

function escapeHtml(str: string): string {
  const div = document.createElement("div");
  div.textContent = str;
  return div.innerHTML;
}

function renderEmbeddedLogs(): void {
  const bottomConsoleLogs = document.getElementById("bottom-console-logs");
  const bottomConsoleFilter = document.getElementById("bottom-console-filter") as HTMLInputElement | null;
  const bottomConsoleCount = document.getElementById("bottom-console-count");
  if (!bottomConsoleLogs) return;

  const query = bottomConsoleFilter?.value.toLowerCase().trim() || "";
  bottomConsoleLogs.innerHTML = "";

  for (const log of embeddedLogs) {
    if (query && !log.message.toLowerCase().includes(query)) continue;
    const line = document.createElement("div");
    line.className = `bc-line ${log.level}`;
    line.innerHTML = `<span class="bc-time">[${log.time}]</span><span class="bc-badge ${log.level}">${log.level.toUpperCase()}</span><span class="bc-msg">${escapeHtml(log.message)}</span>`;
    bottomConsoleLogs.appendChild(line);
  }

  if (bottomConsoleCount) {
    bottomConsoleCount.textContent = String(embeddedLogs.length);
  }
  bottomConsoleLogs.scrollTop = bottomConsoleLogs.scrollHeight;
}

function formatLogTimestamp(): string {
  const d = new Date();
  const hrs = d.getHours();
  const mins = d.getMinutes().toString().padStart(2, "0");
  const secs = d.getSeconds().toString().padStart(2, "0");
  const ampm = hrs >= 12 ? "PM" : "AM";
  const h12 = (hrs % 12 || 12).toString().padStart(2, "0");
  return `${h12}:${mins}:${secs} ${ampm}`;
}

function addEmbeddedLog(level: "info" | "success" | "warn" | "error", message: string): void {
  const time = formatLogTimestamp();
  embeddedLogs.push({ level, message, time });
  if (embeddedLogs.length > 500) embeddedLogs.shift();
  renderEmbeddedLogs();
}

function localLog(level: "info" | "success" | "warn" | "error", message: string): void {
  addEmbeddedLog(level, message);
  try { window.pulse.log(level, message); } catch {}
}

// ---------------------------------------------------------------------
// Toasts — lightweight, transient confirmation for actions the console
// log already records but that deserve an in-the-moment acknowledgement
// (deletions, settings reset, drag-and-drop import) without requiring the
// console window to be open.
// ---------------------------------------------------------------------

const TOAST_ICONS: Record<string, string> = {
  info: '<circle cx="7" cy="7" r="5.3"/><path d="M7 6.3v3.4M7 4.3h.01"/>',
  success: '<path d="M3.5 7.3l2.3 2.3 4.7-5.2"/>',
  warn: '<path d="M7 1.5 13 12H1z"/><path d="M7 5.5v3M7 10h.01"/>',
  error: '<circle cx="7" cy="7" r="5.3"/><path d="M4.8 4.8l4.4 4.4M9.2 4.8l-4.4 4.4"/>',
};

function showToast(level: "info" | "success" | "warn" | "error", message: string): void {
  // Mirror to embedded console only — no floating side popup
  addEmbeddedLog(level, message);
}

// ---------------------------------------------------------------------
// Editor
// ---------------------------------------------------------------------

const editorHost = document.getElementById("editor")!;
const editor = monaco.editor.create(editorHost, {
  theme: "pulse-dark",
  language: "lua",
  automaticLayout: true,
  fontFamily: '"Cascadia Code", "SF Mono", Consolas, monospace',
  fontSize: settings.fontSize,
  fontLigatures: true,
  lineHeight: 18,
  minimap: { enabled: true },
  smoothScrolling: true,
  cursorBlinking: "smooth",
  cursorSmoothCaretAnimation: "on",
  padding: { top: 12, bottom: 12 },
  scrollBeyondLastLine: false,
  renderLineHighlight: "all",
  wordWrap: settings.wordWrap ? "on" : "off",
  tabSize: 4,
  insertSpaces: true,
  fixedOverflowWidgets: true,
  quickSuggestions: true,
  suggestOnTriggerCharacters: true,
  tabCompletion: "on",
  parameterHints: { enabled: true },
});

function newTabId(): string {
  tabUidCounter += 1;
  return `tab-${Date.now()}-${tabUidCounter}`;
}

function getNextScriptTitle(): string {
  const usedNumbers = new Set<number>();
  const regex = /^Script\s+(\d+)$/i;

  for (const t of tabs) {
    const m = t.name.trim().match(regex);
    if (m) usedNumbers.add(parseInt(m[1], 10));
  }
  for (const item of library) {
    const m = item.name.trim().match(regex);
    if (m) usedNumbers.add(parseInt(m[1], 10));
  }

  let next = 1;
  while (usedNumbers.has(next)) {
    next++;
  }
  return `Script ${next}`;
}

function createTab(name: string, content: string, activate = true, originId: string | null = null): Tab {
  const model = monaco.editor.createModel(content, "lua");
  
  // If no originId was provided, or if it does not exist in library, create and link an entry in Workspace
  let linkedOriginId = originId;
  const existingEntry = linkedOriginId ? library.find((l) => l.id === linkedOriginId) : undefined;
  if (!existingEntry) {
    const newEntry: LibraryEntry = {
      id: linkedOriginId || `lib-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
      name,
      content,
      savedAt: Date.now(),
      autoExec: false,
    };
    library.push(newEntry);
    linkedOriginId = newEntry.id;
    persistLibrary();
    renderLibrary();
  }

  const tab: Tab = { id: newTabId(), name, model, viewState: null, dirty: false, originId: linkedOriginId };

  model.onDidChangeContent(() => {
    tab.dirty = true;
    updateTabElement(tab);
    if (tab.originId) {
      syncEntryContent(tab.originId, model.getValue());
    }
    scheduleSave();
  });

  tabs.push(tab);
  if (activate) switchTab(tab.id);
  else renderTabs();
  return tab;
}

function switchTab(id: string): void {
  const current = tabs.find((t) => t.id === activeTabId);
  if (current) current.viewState = editor.saveViewState();

  const next = tabs.find((t) => t.id === id);
  if (!next) return;

  activeTabId = id;
  editor.setModel(next.model);
  if (next.viewState) editor.restoreViewState(next.viewState);
  editor.focus();

  renderTabs();
  renderLibrary();
  updateBreadcrumb();
  updateStatusPosition();
}

function closeTab(id: string): void {
  const idx = tabs.findIndex((t) => t.id === id);
  if (idx === -1) return;

  const [removed] = tabs.splice(idx, 1);
  removed.model.dispose();
  removeTabElement(id);

  // When manually closing a tab, also remove it from Workspace so it doesn't linger
  if (removed.originId) {
    library = library.filter((l) => l.id !== removed.originId);
    persistLibrary();
    renderLibrary();
  }

  if (tabs.length === 0) {
    // Keep exactly one clean initial tab
    createTab(getNextScriptTitle(), DEFAULT_SCRIPT);
    scheduleSave();
    return;
  }

  if (activeTabId === id) {
    const neighbor = tabs[Math.max(0, idx - 1)];
    switchTab(neighbor.id);
  } else {
    renderTabs();
  }
  scheduleSave();
}

function renameTab(id: string, name: string): void {
  const tab = tabs.find((t) => t.id === id);
  if (!tab) return;
  tab.name = name.trim() || tab.name;
  updateTabElement(tab);
  updateBreadcrumb();

  // A tab opened from a Workspace entry (originId set) used to only ever
  // rename the tab itself — the sidebar's library entry silently kept its
  // old name forever, since syncEntryContent/syncOpenOriginTabs only ever
  // synced *content*, never the name. Renaming a saved script had no way
  // to actually reach the sidebar.
  if (tab.originId) {
    const entry = library.find((l) => l.id === tab.originId);
    if (entry) {
      entry.name = tab.name;
      persistLibrary();
      renderLibrary();
    }
  }

  scheduleSave();
}

// ---------------------------------------------------------------------
// Tab UI — persistent DOM elements (never fully rebuilt) so CSS
// transitions on hover/active/enter/leave actually have something
// continuous to animate between, plus a sliding active-tab indicator.
// ---------------------------------------------------------------------

const tabsEl = document.getElementById("tabs")!;
const tabIndicator = document.createElement("div");
tabIndicator.className = "tab-indicator";
tabsEl.appendChild(tabIndicator);

const tabElements = new Map<string, HTMLElement>();

function buildTabElement(tab: Tab): HTMLElement {
  const el = document.createElement("div");
  el.className = "tab entering";
  el.dataset.id = tab.id;

  const dot = document.createElement("span");
  dot.className = "tab-dirty";

  const icon = document.createElement("span");
  icon.className = "tab-icon";
  icon.innerHTML = '<svg class="lua-logo-white" viewBox="0 0 24 24" width="13" height="13" fill="none"><circle cx="11.5" cy="12.5" r="8" fill="#ffffff"/><circle cx="14" cy="10" r="3.6" fill="#0c0d0e"/><circle cx="19" cy="5" r="2.2" fill="#ffffff"/></svg>';

  const name = document.createElement("span");
  name.className = "tab-name";
  name.textContent = tab.name;

  const close = document.createElement("button");
  close.className = "tab-close";
  close.innerHTML = '<svg viewBox="0 0 8 8"><path d="M1 1l6 6M7 1L1 7"/></svg>';
  close.title = "Close tab";
  close.addEventListener("click", (e) => {
    e.stopPropagation();
    closeTab(tab.id);
  });

  el.appendChild(icon);
  el.appendChild(name);
  el.appendChild(close);

  el.addEventListener("click", () => switchTab(tab.id));
  el.addEventListener("dblclick", () => startRename(tab.id, el, name));

  tabsEl.insertBefore(el, tabIndicator);

  // Double rAF: let the browser paint the "entering" (offset/scaled) state
  // first, then remove the class so the transition to rest actually plays.
  requestAnimationFrame(() => requestAnimationFrame(() => el.classList.remove("entering")));

  return el;
}

function updateTabElement(tab: Tab): void {
  const el = tabElements.get(tab.id);
  if (!el) return;
  el.classList.toggle("active", tab.id === activeTabId);
  const nameEl = el.querySelector<HTMLElement>(".tab-name");
  if (nameEl && nameEl.textContent !== tab.name) nameEl.textContent = tab.name;
}

function removeTabElement(id: string): void {
  const el = tabElements.get(id);
  if (!el) return;
  tabElements.delete(id);
  el.classList.add("leaving");
  window.setTimeout(() => el.remove(), 190);
}

function updateTabIndicator(): void {
  const activeEl = tabElements.get(activeTabId);
  if (!activeEl) {
    tabIndicator.style.opacity = "0";
    return;
  }
  tabIndicator.style.opacity = "1";
  tabIndicator.style.transform = `translateX(${activeEl.offsetLeft}px)`;
  tabIndicator.style.width = `${activeEl.offsetWidth}px`;
}

function renderTabs(): void {
  for (const tab of tabs) {
    if (!tabElements.has(tab.id)) {
      tabElements.set(tab.id, buildTabElement(tab));
    }
    updateTabElement(tab);
  }
  // Indicator position depends on layout, so measure after the browser has
  // had a chance to place any newly-inserted tab.
  requestAnimationFrame(updateTabIndicator);
}

function startRename(id: string, tabEl: HTMLElement, nameEl: HTMLElement): void {
  const tab = tabs.find((t) => t.id === id);
  if (!tab) return;

  const input = document.createElement("input");
  input.value = tab.name;
  input.style.cssText =
    "background:transparent;border:none;outline:none;color:inherit;font:inherit;width:80px;padding:0;";
  input.spellcheck = false;

  tabEl.replaceChild(input, nameEl);
  input.focus();
  input.select();

  const commit = () => {
    renameTab(id, input.value);
    // Swap the temporary <input> back for a proper .tab-name span so
    // updateTabElement can find it again on future re-renders.
    const span = document.createElement("span");
    span.className = "tab-name";
    span.textContent = tab.name;
    if (input.parentElement) input.replaceWith(span);
  };
  input.addEventListener("blur", commit);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") input.blur();
    if (e.key === "Escape") {
      input.value = tab.name;
      input.blur();
    }
  });
}

document.getElementById("tab-add")!.addEventListener("click", () => {
  createTab(getNextScriptTitle(), "");
});

tabsEl.addEventListener(
  "wheel",
  (e) => {
    if (e.deltaY !== 0) {
      e.preventDefault();
      tabsEl.scrollLeft += e.deltaY;
    }
  },
  { passive: false }
);

window.addEventListener("resize", () => updateTabIndicator());

// ---------------------------------------------------------------------
// Breadcrumb + status bar
// ---------------------------------------------------------------------

const breadcrumbFile = document.getElementById("breadcrumb-file")!;
const sbFilename = document.getElementById("sb-filename")!;
const sbPosition = document.getElementById("sb-position")!;
const sbIndent = document.getElementById("sb-indent")!;

function updateBreadcrumb(): void {
  const tab = tabs.find((t) => t.id === activeTabId);
  const name = tab?.name ?? "";
  breadcrumbFile.textContent = name;
  sbFilename.textContent = name;
}

function updateStatusPosition(): void {
  const pos = editor.getPosition();
  if (!pos) return;
  sbPosition.textContent = `Ln ${pos.lineNumber}, Col ${pos.column}`;
}
sbIndent.textContent = "Spaces: 4";

editor.onDidChangeCursorPosition(updateStatusPosition);

// ---------------------------------------------------------------------
// Persistence (localStorage) — best-effort, purely local convenience
// ---------------------------------------------------------------------

let saveTimer: number | undefined;
function scheduleSave(): void {
  window.clearTimeout(saveTimer);
  saveTimer = window.setTimeout(persistTabs, 400);
}

function persistTabs(): void {
  try {
    const data = tabs.map((t) => ({ name: t.name, content: t.model.getValue(), originId: t.originId }));
    localStorage.setItem(STORAGE_TABS, JSON.stringify({ tabs: data, active: tabs.findIndex((t) => t.id === activeTabId) }));
  } catch {
    /* storage unavailable — non-fatal */
  }
  syncOpenOriginTabs();
}

function restoreTabs(): void {
  try {
    const raw = localStorage.getItem(STORAGE_TABS);
    if (!raw) throw new Error("empty");
    const parsed = JSON.parse(raw) as { tabs: Array<{ name: string; content: string; originId?: string | null }>; active: number };
    if (!Array.isArray(parsed.tabs) || parsed.tabs.length === 0) throw new Error("empty");

    for (const t of parsed.tabs) {
      let initialContent = t.content;
      let initialName = t.name;
      // If linked to an existing library script, sync directly with latest library version
      if (t.originId) {
        const entry = library.find((l) => l.id === t.originId);
        if (entry) {
          initialContent = entry.content;
          initialName = entry.name;
        }
      }
      createTab(initialName, initialContent, false, t.originId ?? null);
    }
    const activeIdx = Math.min(Math.max(parsed.active, 0), tabs.length - 1);
    switchTab(tabs[activeIdx].id);
  } catch {
    const defaultEntry = library[0];
    createTab(defaultEntry?.name ?? "Script 1", defaultEntry?.content ?? DEFAULT_SCRIPT, true, defaultEntry?.id ?? null);
  }
}

// ---------------------------------------------------------------------
// Sidebar tree: Workspace (library) + Auto Execute
// ---------------------------------------------------------------------

const workspaceBody = document.getElementById("tree-workspace-body")!;
const workspaceEmpty = document.getElementById("tree-workspace-empty")!;
const autoexecBody = document.getElementById("tree-autoexec-body")!;
const autoexecEmpty = document.getElementById("tree-autoexec-empty")!;

function loadLibrary(): void {
  try {
    const raw = localStorage.getItem(STORAGE_LIBRARY);
    library = raw ? (JSON.parse(raw) as LibraryEntry[]) : [];
    if (!Array.isArray(library)) library = [];
  } catch {
    library = [];
  }

  // Ensure default Script 1 exists in Workspace library if empty
  if (library.length === 0) {
    library.push({
      id: "lib-default-script-1",
      name: "Script 1",
      content: DEFAULT_SCRIPT,
      savedAt: Date.now(),
      autoExec: false,
    });
    persistLibrary();
  }
}

function persistLibrary(): void {
  try {
    localStorage.setItem(STORAGE_LIBRARY, JSON.stringify(library));
  } catch {
    /* non-fatal */
  }
}

function archiveToLibrary(name: string, content: string): void {
  library.unshift({
    id: `lib-${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    name,
    content,
    savedAt: Date.now(),
    autoExec: false,
  });
  if (library.length > 80) library = library.slice(0, 80);
  persistLibrary();
  renderLibrary();
}

/** Writes a tab's current content back into the Workspace entry it came from. */
function syncEntryContent(entryId: string, content: string): void {
  const entry = library.find((l) => l.id === entryId);
  if (!entry) return;
  entry.content = content;
  entry.savedAt = Date.now();
  persistLibrary();
}

/** Inline rename for a Workspace sidebar entry — mirrors startRename's tab
 * version, but also pushes the new name onto any currently-open tab that
 * originated from this entry, so the tab and sidebar never show two
 * different names for the same script. */
function startTreeItemRename(entry: LibraryEntry, itemEl: HTMLElement, nameEl: HTMLElement): void {
  const input = document.createElement("input");
  input.value = entry.name;
  input.className = "tree-item-name";
  input.style.cssText = "background:transparent;border:none;outline:none;color:inherit;font:inherit;width:100%;padding:0;";
  input.spellcheck = false;

  itemEl.replaceChild(input, nameEl);
  input.focus();
  input.select();

  const commit = () => {
    const newName = input.value.trim();
    if (newName && newName !== entry.name) {
      entry.name = newName;
      persistLibrary();

      const openTab = tabs.find((t) => t.originId === entry.id);
      if (openTab) {
        openTab.name = entry.name;
        updateTabElement(openTab);
        updateBreadcrumb();
        scheduleSave();
      }
    }
    renderLibrary();
  };
  input.addEventListener("blur", commit);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Enter") input.blur();
    if (e.key === "Escape") {
      input.value = entry.name;
      input.blur();
    }
  });
}

/** Keeps every open tab that originated from a Workspace entry in sync with
 * that entry as the user types, so edits aren't only saved on tab close. */
function syncOpenOriginTabs(): void {
  let changed = false;
  for (const tab of tabs) {
    if (!tab.originId) continue;
    const entry = library.find((l) => l.id === tab.originId);
    if (!entry) continue;
    const content = tab.model.getValue();
    if (entry.content !== content) {
      entry.content = content;
      entry.savedAt = Date.now();
      changed = true;
    }
  }
  if (changed) persistLibrary();
}

function fileIconSvg(): string {
  return '<svg class="tree-item-icon lua-logo-white" viewBox="0 0 24 24" width="13" height="13" fill="none"><circle cx="11.5" cy="12.5" r="8" fill="#ffffff"/><circle cx="14" cy="10" r="3.6" fill="#0c0d0e"/><circle cx="19" cy="5" r="2.2" fill="#ffffff"/></svg>';
}

const selectedLibraryIds = new Set<string>();

function updateSelectionBar(): void {
  const bar = document.getElementById("tree-selection-bar")!;
  const count = document.getElementById("tree-selection-count")!;
  bar.dataset.open = String(selectedLibraryIds.size > 0);
  count.textContent = `${selectedLibraryIds.size} selected`;
}

function buildTreeItem(entry: LibraryEntry): HTMLElement {
  const el = document.createElement("div");
  const activeTab = tabs.find((t) => t.id === activeTabId);
  const isActive = !!activeTab && activeTab.originId === entry.id;
  const isSelected = selectedLibraryIds.has(entry.id);
  el.className = "tree-item" + (isActive ? " active" : "") + (isSelected ? " selected" : "");

  const icon = document.createElement("span");
  icon.innerHTML = fileIconSvg();

  const name = document.createElement("span");
  name.className = "tree-item-name";
  name.textContent = entry.name;
  name.title = "Double-click to rename";
  name.addEventListener("dblclick", (e) => {
    e.stopPropagation();
    startTreeItemRename(entry, el, name);
  });

  const actions = document.createElement("div");
  actions.className = "tree-item-actions";

  const pin = document.createElement("button");
  pin.className = "tree-item-action" + (entry.autoExec ? " pinned" : "");
  pin.title = entry.autoExec ? "Remove from Auto Execute" : "Add to Auto Execute";
  pin.innerHTML = '<svg viewBox="0 0 10 10"><path d="M5 1.5v3.2M2.2 8.5 5 5.7l2.8 2.8M3 4.7h4l-.6 2H3.6z"/></svg>';
  pin.addEventListener("click", (e) => {
    e.stopPropagation();
    entry.autoExec = !entry.autoExec;
    persistLibrary();
    renderLibrary();
  });
  actions.appendChild(pin);

  const del = document.createElement("button");
  del.className = "tree-item-action";
  del.title = "Delete";
  del.innerHTML = '<svg viewBox="0 0 12 12"><path d="M2 3h8M4.5 3V1.8h3V3M3 3l.6 7.2h4.8L9 3"/></svg>';
  del.addEventListener("click", (e) => {
    e.stopPropagation();
    if (settings.confirmDelete && !confirm(`Delete "${entry.name}"? This can't be undone.`)) return;
    library = library.filter((l) => l.id !== entry.id);
    persistLibrary();
    renderLibrary();
    // Also close the tab if currently open
    const openTab = tabs.find((t) => t.originId === entry.id);
    if (openTab) {
      closeTab(openTab.id);
    }
    showToast("info", `Deleted "${entry.name}"`);
  });
  actions.appendChild(del);

  el.appendChild(icon);
  el.appendChild(name);
  el.appendChild(actions);

  el.addEventListener("click", (e) => {
    // Ctrl/Cmd-click toggles multi-select for batch execute instead of
    // opening the script — the sidebar hint ("Ctrl-click to select") is
    // the only discoverability this gets, so keep the plain-click path
    // (open as tab) as the obvious default.
    if (e.ctrlKey || e.metaKey) {
      if (selectedLibraryIds.has(entry.id)) selectedLibraryIds.delete(entry.id);
      else selectedLibraryIds.add(entry.id);
      renderLibrary();
      return;
    }

    const existing = tabs.find((t) => t.originId === entry.id);
    if (existing) {
      switchTab(existing.id);
    } else {
      createTab(entry.name, entry.content, true, entry.id);
    }
  });

  return el;
}

function renderLibrary(): void {
  const filtered = library.filter((l) => l.name.toLowerCase().includes(treeFilter));
  const filteredIds = new Set(filtered.map((l) => l.id));
  for (const id of [...selectedLibraryIds]) {
    if (!filteredIds.has(id)) selectedLibraryIds.delete(id);
  }

  workspaceBody.querySelectorAll(".tree-item").forEach((el) => el.remove());
  workspaceEmpty.style.display = filtered.length === 0 ? "block" : "none";
  for (const entry of filtered) {
    workspaceBody.appendChild(buildTreeItem(entry));
  }

  const pinned = filtered.filter((l) => l.autoExec);
  autoexecBody.querySelectorAll(".tree-item").forEach((el) => el.remove());
  autoexecEmpty.style.display = pinned.length === 0 ? "block" : "none";
  for (const entry of pinned) {
    autoexecBody.appendChild(buildTreeItem(entry));
  }

  updateSelectionBar();
}

document.getElementById("tree-add-workspace")!.addEventListener("click", () => {
  createTab(getNextScriptTitle(), "");
});

document.getElementById("tree-selection-clear")!.addEventListener("click", () => {
  selectedLibraryIds.clear();
  renderLibrary();
});

document.getElementById("tree-selection-run")!.addEventListener("click", async () => {
  const runBtn = document.getElementById("tree-selection-run") as HTMLButtonElement;
  const selected = library.filter((l) => selectedLibraryIds.has(l.id));
  if (selected.length === 0) return;

  runBtn.disabled = true;
  try {
    let okCount = 0;
    for (const entry of selected) {
      if (await runScriptCode(entry.content, entry.name)) okCount++;
    }
    showToast(
      okCount === selected.length ? "success" : okCount > 0 ? "warn" : "error",
      `${okCount}/${selected.length} selected script${selected.length > 1 ? "s" : ""} queued`
    );
  } finally {
    runBtn.disabled = false;
  }
});

document.getElementById("tree-search")!.addEventListener("input", (e) => {
  treeFilter = (e.target as HTMLInputElement).value.trim().toLowerCase();
  renderLibrary();
});

document.querySelectorAll<SVGElement>(".tree-chevron").forEach((chevron) => {
  chevron.addEventListener("click", () => {
    const section = chevron.dataset.section;
    const body = document.getElementById(`tree-${section}-body`);
    if (!body) return;
    const open = body.dataset.open !== "false";
    body.dataset.open = String(!open);
    chevron.classList.toggle("collapsed", open);
  });
});

// ---------------------------------------------------------------------
// Auto Execute — runs pinned scripts once after a successful injection
// ---------------------------------------------------------------------

async function runAutoExecuteScripts(): Promise<void> {
  const pinned = library.filter((l) => l.autoExec);
  if (pinned.length === 0) return;

  localLog("info", `Running ${pinned.length} auto-execute script${pinned.length > 1 ? "s" : ""}…`);
  let okCount = 0;
  for (const entry of pinned) {
    if (await runScriptCode(entry.content, entry.name)) okCount++;
  }
  showToast(
    okCount === pinned.length ? "success" : okCount > 0 ? "warn" : "error",
    `Auto Execute: ${okCount}/${pinned.length} script${pinned.length > 1 ? "s" : ""} queued`
  );
}

// ---------------------------------------------------------------------
// Settings modal
// ---------------------------------------------------------------------

const settingsOverlay = document.getElementById("settings-overlay")!;
const fontValueEl = document.getElementById("font-value")!;
const wrapToggle = document.getElementById("wrap-toggle") as HTMLInputElement;
const minimapToggle = document.getElementById("minimap-toggle") as HTMLInputElement;
const lineNumbersToggle = document.getElementById("linenumbers-toggle") as HTMLInputElement;
const confirmDeleteToggle = document.getElementById("confirm-delete-toggle") as HTMLInputElement | null;
const defaultProcessInput = document.getElementById("default-process-input") as HTMLInputElement | null;
const accentGrid = document.getElementById("accent-grid");
const accentHexInput = document.getElementById("accent-hex") as HTMLInputElement | null;
const accentPickerInput = document.getElementById("accent-picker") as HTMLInputElement | null;

const ACCENT_PRESETS = ["#3f8cff", "#8b5cf6", "#22c55e", "#ef4444", "#f59e0b", "#ec4899", "#06b6d4", "#f2f4f8"];
const DEFAULT_SETTINGS: Settings = {
  fontSize: 10,
  wordWrap: false,
  minimap: true,
  lineNumbers: true,
  accent: "#3f8cff",
  confirmDelete: true,
  defaultProcess: "",
};

function loadSettings(): void {
  try {
    const raw = localStorage.getItem(STORAGE_SETTINGS);
    if (raw) settings = { ...settings, ...JSON.parse(raw) };
  } catch {
    /* use defaults */
  }
}

function persistSettings(): void {
  try {
    localStorage.setItem(STORAGE_SETTINGS, JSON.stringify(settings));
  } catch {
    /* non-fatal */
  }
}

function isValidHex(value: string): boolean {
  return /^#[0-9a-f]{6}$/i.test(value);
}

// Derives the two accent variants the token system needs (--accent-strong,
// --accent-dim) from a single base hex, so picking one color is enough —
// matches how the two blue/amber palettes tried by hand earlier this
// session both paired a base with a lighter "strong" and a translucent "dim".
function applyAccent(hex: string): void {
  if (!isValidHex(hex)) return;
  const r = parseInt(hex.slice(1, 3), 16);
  const g = parseInt(hex.slice(3, 5), 16);
  const b = parseInt(hex.slice(5, 7), 16);
  const lighten = (c: number) => Math.round(c + (255 - c) * 0.28);

  const root = document.documentElement.style;
  root.setProperty("--accent", hex);
  root.setProperty("--accent-strong", `rgb(${lighten(r)}, ${lighten(g)}, ${lighten(b)})`);
  root.setProperty("--accent-dim", `rgba(${r}, ${g}, ${b}, 0.18)`);

  if (accentHexInput) accentHexInput.value = hex;
  if (accentPickerInput) accentPickerInput.value = hex;
  accentGrid?.querySelectorAll<HTMLElement>(".accent-swatch").forEach((el) => {
    el.classList.toggle("active", el.dataset.hex?.toLowerCase() === hex.toLowerCase());
  });
}

function buildAccentGrid(): void {
  if (!accentGrid) return;
  accentGrid.innerHTML = "";
  for (const hex of ACCENT_PRESETS) {
    const swatch = document.createElement("button");
    swatch.className = "accent-swatch";
    swatch.style.background = hex;
    swatch.dataset.hex = hex;
    swatch.title = hex;
    swatch.addEventListener("click", () => {
      settings.accent = hex;
      applyAccent(hex);
      persistSettings();
    });
    accentGrid.appendChild(swatch);
  }
}

function applyEditorSettings(): void {
  editor.updateOptions({
    fontSize: settings.fontSize,
    wordWrap: settings.wordWrap ? "on" : "off",
    minimap: { enabled: settings.minimap },
    lineNumbers: settings.lineNumbers ? "on" : "off",
  });
  fontValueEl.textContent = String(settings.fontSize);
  wrapToggle.checked = settings.wordWrap;
  minimapToggle.checked = settings.minimap;
  lineNumbersToggle.checked = settings.lineNumbers;
  if (confirmDeleteToggle) confirmDeleteToggle.checked = settings.confirmDelete;
  if (defaultProcessInput) defaultProcessInput.value = settings.defaultProcess;
  applyAccent(settings.accent);
}

document.getElementById("btn-settings")!.addEventListener("click", () => {
  settingsOverlay.dataset.open = "true";
});
document.getElementById("btn-settings-close")!.addEventListener("click", () => {
  settingsOverlay.dataset.open = "false";
});
settingsOverlay.addEventListener("click", (e) => {
  if (e.target === settingsOverlay) settingsOverlay.dataset.open = "false";
});

document.getElementById("font-dec")!.addEventListener("click", () => {
  settings.fontSize = Math.max(10, settings.fontSize - 1);
  applyEditorSettings();
  persistSettings();
});
document.getElementById("font-inc")!.addEventListener("click", () => {
  settings.fontSize = Math.min(22, settings.fontSize + 1);
  applyEditorSettings();
  persistSettings();
});
wrapToggle.addEventListener("change", () => {
  settings.wordWrap = wrapToggle.checked;
  applyEditorSettings();
  persistSettings();
});
minimapToggle.addEventListener("change", () => {
  settings.minimap = minimapToggle.checked;
  applyEditorSettings();
  persistSettings();
});
lineNumbersToggle.addEventListener("change", () => {
  settings.lineNumbers = lineNumbersToggle.checked;
  applyEditorSettings();
  persistSettings();
});
confirmDeleteToggle?.addEventListener("change", () => {
  settings.confirmDelete = confirmDeleteToggle.checked;
  persistSettings();
});
defaultProcessInput?.addEventListener("change", () => {
  settings.defaultProcess = defaultProcessInput.value.trim();
  persistSettings();
});

accentHexInput?.addEventListener("change", () => {
  const value = accentHexInput.value.trim();
  const normalized = value.startsWith("#") ? value : `#${value}`;
  if (!isValidHex(normalized)) {
    accentHexInput.value = settings.accent;
    return;
  }
  settings.accent = normalized;
  applyAccent(normalized);
  persistSettings();
});
accentPickerInput?.addEventListener("input", () => {
  settings.accent = accentPickerInput.value;
  applyAccent(accentPickerInput.value);
  persistSettings();
});

document.getElementById("btn-settings-reset")!.addEventListener("click", () => {
  settings = { ...DEFAULT_SETTINGS };
  applyEditorSettings();
  persistSettings();
  showToast("info", "Settings reset to defaults");
});

// Settings rail — category switching.
document.getElementById("settings-rail")!.addEventListener("click", (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLElement>(".settings-rail-item");
  if (!btn) return;
  const pane = btn.dataset.pane;

  document.querySelectorAll("#settings-rail .settings-rail-item").forEach((el) => el.classList.toggle("active", el === btn));
  document.querySelectorAll(".settings-pane").forEach((el) => el.classList.toggle("active", (el as HTMLElement).dataset.pane === pane));
});

buildAccentGrid();

// ---------------------------------------------------------------------
// Connection status — drives the link button + inline status text
// ---------------------------------------------------------------------

const linkBtn = document.getElementById("btn-inject") as HTMLButtonElement;
const injectStatus = document.getElementById("inject-status")!;

const STATE_LABEL: Record<ConnectionState, string> = {
  disconnected: "Disconnected",
  connecting: "Connecting…",
  connected: "Connected",
  error: "Connection error",
};

function applyStatus(status: PipeStatus): void {
  linkBtn.className = "tabbar-btn tabbar-attach-btn link-btn" + (status.state !== "disconnected" ? ` ${status.state}` : "");
  linkBtn.title = status.state === "connected" ? "Disconnect" : "Inject";
  const labelEl = document.getElementById("btn-inject-label");
  if (labelEl) {
    labelEl.textContent = status.state === "connected" ? "Attached" : "Attach";
  }
  injectStatus.className = "inject-status " + status.state;
  injectStatus.textContent = STATE_LABEL[status.state];
  processLiveDot.className = "process-live-dot " + status.state;
}

window.pulse.onStatus(applyStatus);
window.pulse.getStatus().then(applyStatus);


// ---------------------------------------------------------------------
// Live process detection (polled)
// ---------------------------------------------------------------------

const DEFAULT_PROCESS_NAME = "RobloxPlayerBeta.exe";

const processLiveDot = document.getElementById("process-live-dot")!;
const btnProcessDetails = document.getElementById("btn-process-details");
const processOverlay = document.getElementById("process-overlay")!;
const btnProcessClose = document.getElementById("btn-process-close")!;
const btnPiRefresh = document.getElementById("btn-pi-refresh");

const piVersion = document.getElementById("pi-version");
const piPid = document.getElementById("pi-pid");
const piEngineStatus = document.getElementById("pi-engine-status");

function targetProcessName(): string {
  return DEFAULT_PROCESS_NAME;
}

let lastRunningState: boolean | null = null;

let latestProfileData: any = null;

const sidebarProfileEl = document.getElementById("sidebar-profile");
const userProfileOverlay = document.getElementById("user-profile-overlay");
const btnUserProfileClose = document.getElementById("btn-user-profile-close");
const upModalAvatarImg = document.getElementById("up-modal-avatar-img") as HTMLImageElement | null;
const upModalAvatarFallback = document.getElementById("up-modal-avatar-fallback");
const upModalStatusDot = document.getElementById("up-modal-status-dot");
const upModalDisplayName = document.getElementById("up-modal-display-name");
const upModalStatusBadge = document.getElementById("up-modal-status-badge");
const upModalUsername = document.getElementById("up-modal-username");
const upModalPresence = document.getElementById("up-modal-presence");
const upModalUserid = document.getElementById("up-modal-userid");
const upModalGameImg = document.getElementById("up-modal-game-img") as HTMLImageElement | null;
const upModalGameFallback = document.getElementById("up-modal-game-fallback");
const upModalGamename = document.getElementById("up-modal-gamename");
const upModalDesktopuser = document.getElementById("up-modal-desktopuser");
const btnUpCopyId = document.getElementById("btn-up-copy-id");

const profileAvatarImg = document.getElementById("profile-avatar-img") as HTMLImageElement | null;
const profileAvatarFallback = document.getElementById("profile-avatar-fallback");
const profileStatusIndicator = document.getElementById("profile-status-indicator");
const profileName = document.getElementById("profile-name");
const profileTag = document.getElementById("profile-tag");
const profileStatusText = document.getElementById("profile-status-text");

function openUserProfileModal(): void {
  if (!userProfileOverlay) return;
  const p = latestProfileData;
  if (!p) {
    userProfileOverlay.dataset.open = "true";
    return;
  }

  const isOnline = Boolean(p.isRobloxRunning || p.isAttached);
  const isInGame = Boolean(p.placeName || p.placeId > 0);

  if (upModalDisplayName) {
    upModalDisplayName.textContent = isOnline
      ? (p.displayName || p.username || "Roblox Player")
      : (p.desktopUsername || "Windows User");
  }
  if (upModalUsername) {
    upModalUsername.textContent = isOnline
      ? `@${p.username || "player"}`
      : `@${p.desktopUsername || "pc"}`;
  }
  if (upModalStatusBadge) {
    if (p.isAttached) {
      upModalStatusBadge.textContent = "ATTACHED";
      upModalStatusBadge.className = "up-badge roblox";
    } else if (isInGame) {
      upModalStatusBadge.textContent = "IN-GAME";
      upModalStatusBadge.className = "up-badge roblox";
    } else if (isOnline) {
      upModalStatusBadge.textContent = "CLIENT";
      upModalStatusBadge.className = "up-badge";
    } else {
      upModalStatusBadge.textContent = "DESKTOP";
      upModalStatusBadge.className = "up-badge";
    }
  }
  if (upModalPresence) {
    upModalPresence.textContent = isInGame
      ? (p.placeName ? `Playing: ${p.placeName}` : `Playing in Place #${p.placeId}`)
      : isOnline
      ? "Roblox Running (Client / Menu)"
      : "Desktop Online — Roblox not running";
  }
  if (upModalStatusDot) {
    upModalStatusDot.className = "up-status-dot" + (isOnline ? " online" : "");
  }
  if (upModalUserid) {
    upModalUserid.textContent = p.userId ? String(p.userId) : "Not Detected";
  }
  if (upModalGamename) {
    upModalGamename.textContent = isInGame ? (p.placeName || "Active Game") : "None (Menu / Offline)";
  }
  if (upModalDesktopuser) {
    upModalDesktopuser.textContent = p.desktopUsername || "PC";
  }

  // Real-time Game Thumbnail Image
  if (p.gameIconUrl && isInGame) {
    if (upModalGameImg) {
      upModalGameImg.onload = () => {
        upModalGameImg.style.display = "block";
        if (upModalGameFallback) upModalGameFallback.style.display = "none";
      };
      upModalGameImg.onerror = () => {
        upModalGameImg.style.display = "none";
        if (upModalGameFallback) upModalGameFallback.style.display = "flex";
      };
      upModalGameImg.src = p.gameIconUrl;
    }
  } else {
    if (upModalGameImg) upModalGameImg.style.display = "none";
    if (upModalGameFallback) upModalGameFallback.style.display = "flex";
  }

  // Profile Avatar (Roblox Avatar when online, Windows Account Picture when offline)
  const activeAvatar = (isOnline && p.avatarUrl) ? p.avatarUrl : (p.desktopAvatarUrl || p.avatarUrl);
  if (activeAvatar && upModalAvatarImg) {
    upModalAvatarImg.onload = () => {
      upModalAvatarImg.style.display = "block";
      if (upModalAvatarFallback) upModalAvatarFallback.style.display = "none";
    };
    upModalAvatarImg.onerror = () => {
      upModalAvatarImg.style.display = "none";
      if (upModalAvatarFallback) upModalAvatarFallback.style.display = "flex";
    };
    upModalAvatarImg.src = activeAvatar;
  } else {
    if (upModalAvatarImg) upModalAvatarImg.style.display = "none";
    if (upModalAvatarFallback) upModalAvatarFallback.style.display = "flex";
  }

  userProfileOverlay.dataset.open = "true";
}

function closeUserProfileModal(): void {
  if (userProfileOverlay) userProfileOverlay.dataset.open = "false";
}

sidebarProfileEl?.addEventListener("click", () => {
  openUserProfileModal();
});
sidebarProfileEl?.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    openUserProfileModal();
  }
});
btnUserProfileClose?.addEventListener("click", closeUserProfileModal);
userProfileOverlay?.addEventListener("click", (e) => {
  if (e.target === userProfileOverlay) closeUserProfileModal();
});

btnUpCopyId?.addEventListener("click", async () => {
  const uid = latestProfileData?.userId;
  if (uid && uid > 0) {
    await navigator.clipboard.writeText(String(uid)).catch(() => {});
    showToast("success", `Copied User ID: ${uid}`);
  } else {
    showToast("warn", "No Roblox User ID detected");
  }
});

async function refreshUserProfile(): Promise<void> {
  try {
    const profile = await window.pulse.getProfile();
    if (!profile) return;
    latestProfileData = profile;

    if (profile.isRobloxRunning || profile.isAttached) {
      if (profileName) {
        profileName.textContent = profile.displayName || profile.username || "Roblox Player";
        profileName.title = `@${profile.username} (ID: ${profile.userId})`;
      }

      const isInGame = Boolean(profile.placeName || profile.placeId > 0);

      if (profileTag) {
        if (profile.isAttached) {
          profileTag.textContent = "Attached";
          profileTag.className = "profile-tag roblox";
        } else if (isInGame) {
          profileTag.textContent = "In-Game";
          profileTag.className = "profile-tag roblox";
        } else {
          profileTag.textContent = "Client";
          profileTag.className = "profile-tag";
        }
      }

      if (profileStatusText) {
        if (isInGame) {
          profileStatusText.textContent = profile.status || `In game: ${profile.placeName || profile.placeId}`;
        } else if (profile.isAttached) {
          profileStatusText.textContent = "Roblox Attached";
        } else {
          profileStatusText.textContent = "Roblox Client (Idle)";
        }
        profileStatusText.title = profileStatusText.textContent;
      }

      if (profileStatusIndicator) {
        profileStatusIndicator.className = "profile-status-indicator online";
        profileStatusIndicator.title = profileStatusText?.textContent || "Online";
      }

      if (profile.avatarUrl) {
        if (profileAvatarImg) {
          profileAvatarImg.onload = () => {
            profileAvatarImg.style.display = "block";
            if (profileAvatarFallback) profileAvatarFallback.style.display = "none";
          };
          profileAvatarImg.onerror = () => {
            profileAvatarImg.style.display = "none";
            if (profileAvatarFallback) profileAvatarFallback.style.display = "flex";
          };
          profileAvatarImg.src = profile.avatarUrl;
        }
      } else {
        if (profileAvatarImg) profileAvatarImg.style.display = "none";
        if (profileAvatarFallback) profileAvatarFallback.style.display = "flex";
      }
    } else {
      if (profileName) {
        profileName.textContent = profile.desktopUsername || "Windows";
        profileName.title = `Windows Account: ${profile.desktopUsername}`;
      }
      if (profileTag) {
        profileTag.textContent = "PC";
        profileTag.className = "profile-tag";
      }
      if (profileStatusText) {
        profileStatusText.textContent = "Desktop Online (Idle)";
        profileStatusText.title = "Roblox not running";
      }
      if (profileStatusIndicator) {
        profileStatusIndicator.className = "profile-status-indicator";
        profileStatusIndicator.title = "Roblox not running";
      }
      if (profile.desktopAvatarUrl && profileAvatarImg) {
        profileAvatarImg.onload = () => {
          profileAvatarImg.style.display = "block";
          if (profileAvatarFallback) profileAvatarFallback.style.display = "none";
        };
        profileAvatarImg.onerror = () => {
          profileAvatarImg.style.display = "none";
          if (profileAvatarFallback) profileAvatarFallback.style.display = "flex";
        };
        profileAvatarImg.src = profile.desktopAvatarUrl;
      } else {
        if (profileAvatarImg) profileAvatarImg.style.display = "none";
        if (profileAvatarFallback) profileAvatarFallback.style.display = "flex";
      }
    }
  } catch {
    /* ignore */
  }
}

async function pollProcessLive(): Promise<void> {
  try {
    const running = await window.pulse.isProcessRunning(DEFAULT_PROCESS_NAME);
    const status = await window.pulse.getStatus();
    processLiveDot.className = "process-live-dot " + status.state;
    processLiveDot.title = running ? `${DEFAULT_PROCESS_NAME} is running (Active)` : `${DEFAULT_PROCESS_NAME} not detected`;

    if (lastRunningState !== null && lastRunningState !== running) {
      if (running) {
        localLog("info", `${DEFAULT_PROCESS_NAME} detected running on Windows.`);
      } else {
        localLog("warn", `${DEFAULT_PROCESS_NAME} closed or not running.`);
      }
    }
    lastRunningState = running;
    await refreshUserProfile();
  } catch {
    /* ignore transient errors */
  }
}
window.setInterval(pollProcessLive, 3500);

async function refreshProcessDetails(): Promise<void> {
  try {
    const details = await window.pulse.getProcessDetails(DEFAULT_PROCESS_NAME);
    const status = await window.pulse.getStatus();

    if (piVersion) {
      piVersion.textContent = details.version || "0.742.0";
    }

    if (details.running) {
      if (piPid) piPid.textContent = details.pid ? String(details.pid) : "Active";
    } else {
      if (piPid) piPid.textContent = "Not Running";
    }

    if (piEngineStatus) {
      const isConn = status.state === "connected";
      piEngineStatus.innerHTML = `<span class="pi-status-dot ${isConn ? "online" : "offline"}"></span> ${isConn ? "Connected" : "Disconnected"}`;
      piEngineStatus.className = "pi-val " + (isConn ? "online" : "offline");
    }
  } catch {
    if (piPid) piPid.textContent = "Error";
  }
}

function openProcessDetails(): void {
  if (processOverlay) {
    processOverlay.dataset.open = "true";
    refreshProcessDetails();
  }
}

function closeProcessDetails(): void {
  if (processOverlay) processOverlay.dataset.open = "false";
}

btnProcessDetails?.addEventListener("click", openProcessDetails);
btnProcessClose?.addEventListener("click", closeProcessDetails);
btnPiRefresh?.addEventListener("click", refreshProcessDetails);
processOverlay?.addEventListener("click", (e) => {
  if (e.target === processOverlay) closeProcessDetails();
});


// ---------------------------------------------------------------------
// Actions: Run / Inject (link) / Stop / Clear
// ---------------------------------------------------------------------

const btnRun = document.getElementById("btn-run") as HTMLButtonElement;
const btnClear = document.getElementById("btn-clear") as HTMLButtonElement;

// Shared by the Run button and batch "Run selected" in the Workspace
// sidebar — one place that actually sends a script and reports the
// outcome, so both paths stay honest about what "success" means.
async function runScriptCode(code: string, label: string): Promise<boolean> {
  if (!code.trim()) {
    localLog("warn", `${label}: script is empty — nothing to run`);
    return false;
  }

  const status = await window.pulse.getStatus();
  if (status.state !== "connected") {
    localLog("error", `Engine not reachable. Status: ${status.state}. Click 'Link/Inject' first.`);
    if (status.lastError) localLog("error", `Connection error: ${status.lastError}`);
    return false;
  }

  try {
    localLog("info", `${label}: sending…`);
    const result = await window.pulse.sendScript(code);
    if (!result.ok) {
      const errLines = (result.error ?? "Unknown error").split(/\r?\n/).filter((l) => l.trim());
      localLog("error", `${label}: failed — ${errLines[0] ?? "Unknown error"}`);
      for (const line of errLines.slice(1)) localLog("error", `  ${line}`);
      return false;
    }
    // rbxexec runs the script on the game thread and the pipe reply carries
    // the real result ([status] ok + printed output / [returns]).
    localLog("success", `✓ ${label}: executed (${new TextEncoder().encode(code).length} bytes)`);
    const outLines = (result.responseText ?? "").split(/\r?\n/).filter((l) => l.trim());
    for (const line of outLines) {
      if (line.trim() === "ok") continue;
      localLog("info", `  ${line}`);
    }
    return true;
  } catch (err) {
    localLog("error", `${label}: error sending script — ${err instanceof Error ? err.message : String(err)}`);
    return false;
  }
}

btnRun.addEventListener("click", async () => {
  const activeTab = tabs.find((t) => t.id === activeTabId);
  if (!activeTab) return;

  btnRun.disabled = true;
  try {
    const ok = await runScriptCode(activeTab.model.getValue(), activeTab.name);
    showToast(ok ? "success" : "error", ok ? "Script executed" : "Script failed");
  } finally {
    btnRun.disabled = false;
  }
});

const clearConfirmOverlay = document.getElementById("clear-confirm-overlay");
const btnClearConfirm = document.getElementById("btn-clear-confirm");
const btnClearCancel = document.getElementById("btn-clear-cancel");
const btnClearCancelX = document.getElementById("btn-clear-cancel-x");

function openClearConfirm(): void {
  const activeTab = tabs.find((t) => t.id === activeTabId);
  if (!activeTab || activeTab.model.getValue().length === 0) return;
  if (clearConfirmOverlay) clearConfirmOverlay.dataset.open = "true";
}

function closeClearConfirm(): void {
  if (clearConfirmOverlay) clearConfirmOverlay.dataset.open = "false";
}

btnClear.addEventListener("click", openClearConfirm);
btnClearCancel?.addEventListener("click", closeClearConfirm);
btnClearCancelX?.addEventListener("click", closeClearConfirm);
clearConfirmOverlay?.addEventListener("click", (e) => {
  if (e.target === clearConfirmOverlay) closeClearConfirm();
});

btnClearConfirm?.addEventListener("click", () => {
  closeClearConfirm();
  const activeTab = tabs.find((t) => t.id === activeTabId);
  if (!activeTab) return;
  activeTab.model.setValue("");
  editor.focus();
  localLog("info", `Editor script content cleared for "${activeTab.name}".`);
});

// The link button doubles as connect/disconnect: click it while disconnected
// to inject + auto-connect + fire pinned Auto Execute scripts; click again
// while connected to disconnect. One control instead of two.
linkBtn.addEventListener("click", async () => {
  linkBtn.disabled = true;
  try {
    const status = await window.pulse.getStatus();
    if (status.state === "connected") {
      applyStatus(await window.pulse.disconnect());
      showToast("info", "Disconnected");
      return;
    }

    const result = await window.pulse.runInjector(targetProcessName());
    if (!result.success) {
      showToast("error", "Injection failed — check the console for details");
      return;
    }

    const connectResult = await window.pulse.connect().catch(() => null);
    if (connectResult) applyStatus(connectResult);
    if (connectResult?.state === "connected") {
      showToast("success", "Injected and engine reachable");
      await runAutoExecuteScripts();
    } else {
      showToast("warn", "Injected, but the engine didn't respond — see console");
    }
  } finally {
    linkBtn.disabled = false;
  }
});

// ---------------------------------------------------------------------
// Window controls
// ---------------------------------------------------------------------

const btnMinimize = document.getElementById("btn-minimize");
const btnMaximize = document.getElementById("btn-maximize");
const btnClose = document.getElementById("btn-close");

btnMinimize?.addEventListener("click", () => window.pulse.windowMinimize());
btnMaximize?.addEventListener("click", () => window.pulse.windowToggleMaximize());
btnClose?.addEventListener("click", () => window.pulse.windowClose());

window.pulse.onWindowState?.((ws) => {
  document.querySelector(".shell")?.classList.toggle("maximized", ws.maximized);
});


// ---------------------------------------------------------------------
// Drag-and-drop script import — drop a .lua/.txt file anywhere on the
// window to open it as a new tab. Electron navigates to/opens dropped
// files by default if this isn't prevented at the window level, so the
// dragover/drop listeners below are global (window), not scoped to the
// editor, even though the editor is the only thing that visually reacts.
// ---------------------------------------------------------------------

const editorWrap = document.querySelector<HTMLElement>(".editor-wrap")!;
let dragDepth = 0;

window.addEventListener("dragover", (e) => e.preventDefault());
window.addEventListener("dragenter", (e) => {
  e.preventDefault();
  dragDepth++;
  editorWrap.classList.add("drag-over");
});
window.addEventListener("dragleave", (e) => {
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) editorWrap.classList.remove("drag-over");
});
window.addEventListener("drop", async (e) => {
  e.preventDefault();
  dragDepth = 0;
  editorWrap.classList.remove("drag-over");

  const files = Array.from(e.dataTransfer?.files ?? []).filter((f) => /\.(lua|txt)$/i.test(f.name));
  if (files.length === 0) return;

  for (const file of files) {
    const content = await file.text();
    const name = file.name.replace(/\.(lua|txt)$/i, "");
    createTab(name, content);
  }
  showToast("success", `Imported ${files.length} file${files.length > 1 ? "s" : ""}`);
});

const shellEl = document.querySelector<HTMLElement>(".shell")!;
const iconMaximize = document.getElementById("icon-maximize");

window.pulse.onWindowState?.((ws) => {
  shellEl?.classList.toggle("maximized", ws.maximized);
  if (iconMaximize) {
    iconMaximize.innerHTML = ws.maximized
      ? '<rect x="2.25" y="1" width="5" height="5" rx="0.5"/><rect x="1" y="2.25" width="5" height="5" rx="0.5" fill="var(--bg-panel)"/>'
      : '<rect x="1.75" y="1.75" width="6.5" height="6.5" rx="0.5"/>';
  }
});

// ---------------------------------------------------------------------
// Command palette (Ctrl+K) — quick actions + fuzzy-ish jump to any
// Workspace script, in one place instead of hunting through menus/sidebar.
// ---------------------------------------------------------------------

interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  icon: string;
  run: () => void;
}

const paletteOverlay = document.getElementById("palette-overlay")!;
const paletteInput = document.getElementById("palette-input") as HTMLInputElement;
const paletteList = document.getElementById("palette-list")!;
const paletteTrigger = document.getElementById("palette-trigger")!;

const ICON_RUN = '<path d="M4.5 2.8v10.4l9-5.2-9-5.2z" fill="currentColor" stroke="none"/>';
const ICON_TAB = '<path d="M6 1v10M1 6h10"/>';
const ICON_LINK = '<path d="M4.5 16.5c-1.5 1.26-2 5-2 5s3.74-.5 5-2c.71-.84.7-2.13-.09-2.91a2.18 2.18 0 0 0-2.91-.09z"/><path d="m12 15-3-3a22 22 0 0 1 2-3.95A12.88 12.88 0 0 1 22 2c0 2.72-.78 7.5-6 11a22.35 22.35 0 0 1-4 2z"/><path d="M9 12H4s.55-3.03 2-4c1.62-1.08 5 0 5 0"/><path d="M12 15v5s3.03-.55 4-2c1.08-1.62 0-5 0-5"/>';
const ICON_CONSOLE = '<path d="M2 3.5h10M2.5 3.5v7a1 1 0 0 0 1 1h5a1 1 0 0 0 1-1v-7"/><path d="M4.5 7l2 1.5-2 1.5"/>';
const ICON_SETTINGS = '<path d="M2 4h7M12 4h2"/><circle cx="10" cy="4" r="1.3" fill="currentColor" stroke="none"/><path d="M2 8h2M7 8h7"/><circle cx="5" cy="8" r="1.3" fill="currentColor" stroke="none"/><path d="M2 12h7M12 12h2"/><circle cx="10" cy="12" r="1.3" fill="currentColor" stroke="none"/>';
const ICON_FILE = '<path d="M3 2h5l3 3v7H3z"/><path d="M8 2v3h3"/>';

let paletteActive = -1;
let paletteMatches: PaletteAction[] = [];

function staticPaletteActions(): PaletteAction[] {
  const isConnected = linkBtn.classList.contains("connected");
  const bottomToggle = document.getElementById("bottom-console-toggle");
  return [
    { id: "run", label: "Run script", hint: "Ctrl Enter", icon: ICON_RUN, run: () => btnRun.click() },
    { id: "tab", label: "New tab", hint: "Ctrl T", icon: ICON_TAB, run: () => createTab(getNextScriptTitle(), "") },
    { id: "attach", label: isConnected ? "Disconnect from Roblox" : "Attach to Roblox", icon: ICON_LINK, run: () => linkBtn.click() },
    { id: "clear", label: "Clear editor script", icon: '<polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/>', run: () => btnClear.click() },
    { id: "process", label: "Roblox process details", hint: "PID & status", icon: '<path d="M18.926 23.998L0 18.892 5.074 0.002 24 5.108l-5.074 18.89zM15.348 10.09l-5.282-1.417-1.416 5.283 5.282 1.416 1.416-5.282z" fill="currentColor" stroke="none"/>', run: () => openProcessDetails() },
    { id: "console", label: "Toggle console", icon: ICON_CONSOLE, run: () => bottomToggle?.click() },
    { id: "settings", label: "Open settings", icon: ICON_SETTINGS, run: () => { settingsOverlay.dataset.open = "true"; } },
  ];
}

function scriptPaletteActions(): PaletteAction[] {
  return library.map((entry) => ({
    id: `lib-${entry.id}`,
    label: entry.name,
    hint: entry.autoExec ? "Auto Execute" : undefined,
    icon: ICON_FILE,
    run: () => {
      const existing = tabs.find((t) => t.originId === entry.id);
      if (existing) switchTab(existing.id);
      else createTab(entry.name, entry.content, true, entry.id);
    },
  }));
}

function renderPalette(): void {
  const query = paletteInput.value.trim().toLowerCase();
  const all = [...staticPaletteActions(), ...scriptPaletteActions()];
  paletteMatches = query ? all.filter((a) => a.label.toLowerCase().includes(query)) : all;
  paletteActive = paletteMatches.length > 0 ? 0 : -1;

  paletteList.innerHTML = "";
  if (paletteMatches.length === 0) {
    const empty = document.createElement("div");
    empty.className = "palette-empty";
    empty.textContent = "No matches";
    paletteList.appendChild(empty);
    return;
  }

  paletteMatches.forEach((action, i) => {
    const el = document.createElement("div");
    el.className = "palette-item" + (i === paletteActive ? " active" : "");
    el.innerHTML = `<svg viewBox="0 0 14 14" stroke-width="1.5" fill="none">${action.icon}</svg><span class="palette-item-label"></span>${
      action.hint ? `<span class="palette-item-hint"></span>` : ""
    }`;
    el.querySelector(".palette-item-label")!.textContent = action.label;
    if (action.hint) el.querySelector(".palette-item-hint")!.textContent = action.hint;
    el.addEventListener("mouseenter", () => setPaletteActive(i));
    el.addEventListener("click", () => runPaletteAction(action));
    paletteList.appendChild(el);
  });
}

function setPaletteActive(index: number): void {
  paletteActive = index;
  paletteList.querySelectorAll(".palette-item").forEach((el, i) => el.classList.toggle("active", i === index));
}

function runPaletteAction(action: PaletteAction): void {
  closePalette();
  action.run();
}

function openPalette(): void {
  paletteInput.value = "";
  paletteOverlay.dataset.open = "true";
  renderPalette();
  requestAnimationFrame(() => paletteInput.focus());
}

function closePalette(): void {
  paletteOverlay.dataset.open = "false";
}

function isPaletteOpen(): boolean {
  return paletteOverlay.dataset.open === "true";
}

paletteTrigger.addEventListener("click", openPalette);
paletteInput.addEventListener("input", renderPalette);
paletteOverlay.addEventListener("click", (e) => {
  if (e.target === paletteOverlay) closePalette();
});

paletteInput.addEventListener("keydown", (e) => {
  if (e.key === "ArrowDown") {
    e.preventDefault();
    if (paletteMatches.length > 0) setPaletteActive((paletteActive + 1) % paletteMatches.length);
  } else if (e.key === "ArrowUp") {
    e.preventDefault();
    if (paletteMatches.length > 0) setPaletteActive((paletteActive - 1 + paletteMatches.length) % paletteMatches.length);
  } else if (e.key === "Enter") {
    e.preventDefault();
    if (paletteActive >= 0) runPaletteAction(paletteMatches[paletteActive]);
  } else if (e.key === "Escape") {
    e.preventDefault();
    closePalette();
  }
});

// ---------------------------------------------------------------------
// Keyboard shortcuts
// ---------------------------------------------------------------------

window.addEventListener("keydown", (e) => {
  const ctrlOrCmd = e.ctrlKey || e.metaKey;
  if (ctrlOrCmd && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if (isPaletteOpen()) closePalette();
    else openPalette();
  } else if (ctrlOrCmd && e.key === "Enter") {
    e.preventDefault();
    btnRun.click();
  } else if (ctrlOrCmd && e.key.toLowerCase() === "t") {
    e.preventDefault();
    createTab(getNextScriptTitle(), "");
  } else if (ctrlOrCmd && e.key.toLowerCase() === "w") {
    e.preventDefault();
    if (activeTabId) closeTab(activeTabId);
  } else if (e.key === "Escape") {
    if (isPaletteOpen()) closePalette();
    settingsOverlay.dataset.open = "false";
    closeUserProfileModal();
    closeProcessDetails();
    closeClearConfirm();
  }
});

// ---------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------

loadSettings();
applyEditorSettings();
loadLibrary();
renderLibrary();

try {
  restoreTabs();
} catch (err) {
  console.error("restoreTabs failed, falling back to a blank tab", err);
  createTab("Script 1", DEFAULT_SCRIPT);
}

updateBreadcrumb();
pollProcessLive();
refreshUserProfile();
window.setInterval(refreshUserProfile, 2500);

// ---------------------------------------------------------------------
// Integrated Bottom Console Wire-up
// ---------------------------------------------------------------------

const bottomConsolePanel = document.getElementById("bottom-console")!;
const bottomConsoleLogs = document.getElementById("bottom-console-logs")!;
const bottomConsoleCount = document.getElementById("bottom-console-count")!;
const bottomConsoleFilter = document.getElementById("bottom-console-filter") as HTMLInputElement;
const bottomConsoleClear = document.getElementById("bottom-console-clear")!;
const bottomConsoleToggle = document.getElementById("bottom-console-toggle")!;

window.pulse.onLog((entry) => {
  addEmbeddedLog(entry.level as any, entry.message);
});

bottomConsoleFilter?.addEventListener("input", () => renderEmbeddedLogs());

bottomConsoleClear?.addEventListener("click", () => {
  embeddedLogs.length = 0;
  renderEmbeddedLogs();
});

bottomConsoleToggle?.addEventListener("click", () => {
  bottomConsolePanel.classList.toggle("collapsed");
  const svg = bottomConsoleToggle.querySelector("svg");
  if (svg) {
    svg.style.transform = bottomConsolePanel.classList.contains("collapsed") ? "rotate(180deg)" : "rotate(0deg)";
  }
  setTimeout(() => {
    try { editor?.layout(); } catch {}
  }, 160);
});

// Tree section header dropdown collapse/expand
document.querySelectorAll<HTMLElement>(".tree-section-header").forEach((header) => {
  header.addEventListener("click", (e) => {
    if ((e.target as HTMLElement).closest(".tree-add")) return;
    const section = header.closest(".tree-section");
    const body = section?.querySelector<HTMLElement>(".tree-section-body");
    const chevron = header.querySelector<HTMLElement>(".tree-chevron");
    if (!body || !chevron) return;
    const isCurrentlyOpen = body.dataset.open !== "false";
    body.dataset.open = String(!isCurrentlyOpen);
    chevron.classList.toggle("open", !isCurrentlyOpen);
  });
});

// Welcome messages in integrated console
addEmbeddedLog("info", "0xVoid Execution Suite v1.0.0 ready");
addEmbeddedLog("info", "Target Client: RobloxPlayerBeta.exe (x64 Windows)");
addEmbeddedLog("info", "Engine Status: Ready. Connect or run scripts.");
