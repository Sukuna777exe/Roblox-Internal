# Third-party notices

`rbxexec` is authored by **ＳＵＫＵＮＡ** (see `LICENSE`). It incorporates or
links the following third-party components; each remains under its own license.

| component | where | license |
|---|---|---|
| Luau 0.750 (luau-lang/luau) | fetched by CMake into `build/luau-0.750`, statically linked into `rbxexec.dll`; `Luau.VM.dll` built for the harness | MIT |
| MinHook v1.3.4 (TsudaKageyu/minhook) | fetched by CMake, linked into `rbxexec.dll` | BSD-2-Clause |
| BLAKE3 (BLAKE3-team/BLAKE3, reference C implementation) | `src/luau/signer/blake3/` | CC0-1.0 OR Apache-2.0 (dual) |
| Electron 33 / electron-builder (dev) | `gui/` | MIT |
| Monaco Editor (microsoft/monaco-editor) | `gui/` renderer | MIT |
| Vite / esbuild / TypeScript (dev) | `gui/` build tooling | MIT / MIT / Apache-2.0 |
| Geist and Geist Mono fonts (Vercel) | `gui/src/renderer/assets/fonts/` | SIL Open Font License 1.1 |

Notes:

- The Luau source archive is not vendored in this repository; CMake downloads
  the pinned `0.750` tag at configure time. Its MIT license text is included in
  that upstream archive (`LICENSE.txt`).
- MinHook is fetched at configure time via CMake `FetchContent` (tag `v1.3.4`);
  its BSD-2-Clause text ships in the upstream repository.
- BLAKE3 reference sources are vendored under `src/luau/signer/blake3/`; see
  the headers in that directory for the dual-license notice (CC0-1.0 or
  Apache-2.0, at your option).
- JavaScript dependencies under `gui/node_modules/` are not committed; their
  licenses are recorded in `gui/package-lock.json`.

Full license texts for each component are available from their upstream
repositories.
