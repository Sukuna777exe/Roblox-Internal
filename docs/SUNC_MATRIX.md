# SUNC_MATRIX.md - 66-test sUNC gap matrix for rbxexec (shipping-client path)

Source: `kawaii-SUNC-main` (`main.lua` `TEST_NAMES`, 66 entries; `src/tests/*.lua`; `src/program.lua`).
Target: `this repository` at commit state documented in `docs/SUNC.md`. Compiled 2026-12-18.
Read-only scan; no source edits. Test count is fixed at 66 and matches `TEST_NAMES` in run order.

## Legend

**Status** (measured against the shipping-client surface: the guarded Lua chunk `env_prelude()` in `src/core/executor.cpp`, because `install_overrides` only runs when `luau::lua_pushcclosurek` and `luau::lua_setfield` are bound and the shipping image exports neither):

- **have** - every API the test calls exists on the client path and the assertions would be evaluated against real behavior.
- **partial** - the symbol exists (or an engine equivalent exists) but at least one assertion the test makes cannot pass with current semantics.
- **missing** - the primary API is not defined on the client path.

**Implementation class** (what the missing piece is built out of):

- **pure Lua** - definable in `env_prelude()` with no native function value.
- **native C closure** - needs a constructible `lua_CFunction` (`lua_pushcclosurek` or equivalent RVA) before it can exist.
- **engine/VM RE** - needs engine-side structure (instance tree, script/closure internals, GC list, hidden properties, signal/connection objects).
- **filesystem/network** - needs OS/network syscalls plus a C closure (or a host bridge op).

**Cross-test deps** - the test's own entry gate (`failureMap`/`failedTests`/`if not environment.X` early-return or failure), not a soft coupling.

Place fixtures are omitted from the table: the suite hard-requires the sUNC place (`game.ReplicatedStorage.GetPassedFuncs`, `workspace.FreakyBox`, `ReplicatedStorage.poooop`, `workspace.tsatsatsatsa`, etc.) so no test passes anywhere else regardless of API coverage.

## 1. The 66-row matrix

| # | test file | APIs / semantics | status | class | cross-test deps |
|---|---|---|---|---|---|
| 1 | `cache.invalidate` | `cache.invalidate(inst)`. Walks `getreg()` for any table containing an Instance whose `tostring()` contains the name: an invalidated instance must be gone from the registry, a re-access via `workspace:FindFirstChild(name)` must re-cache it. Entry gate on `getreg`. | missing | engine/VM RE | `getreg` (conditional in prelude) |
| 2 | `cache.iscached` | `cache.iscached(inst)`. After `cache.invalidate(Lighting)` -> false; a never-invalidated service (`CollectionService`) -> true. | missing | engine/VM RE | gated on `failedTests["cache.invalidate"]` |
| 3 | `cache.replace` | `cache.replace(old, new)`. `workspace.FF` must resolve to `new`; `new.Transparency` readable through the old name; `frame == part` must stay false (cache only, not the reference). | missing | engine/VM RE | gated on `cache.invalidate` |
| 4 | `getcallbackvalue` | `getcallbackvalue(instance, name)`. Returns the exact assigned Lua callback (`cb == onInvoke` and `tostring` equal); invalid instance / non-callback members must not crash. | missing | engine/VM RE | none |
| 5 | `getscriptclosure` | `getscriptclosure(script)` for ModuleScript, LocalScript and RunContext=Client Script; output feeds `debug.getconstants` and must contain `Color`, `50`, `create`. | missing | engine/VM RE | gate on `debug.getconstants` |
| 6 | `cloneref` | `cloneref(inst)` -> distinct reference: `rawequal(ref, orig)` false, `typeof` unchanged, `.workspace` walks, `compareinstances(clone, orig)` true, place `tsatsatsatsa.Massless` must not latch true, holder closure must not keep the original alive (hostFactories[1]). | partial | native C closure | `compareinstances`, `newproxy`; place detection |
| 7 | `compareinstances` | `compareinstances(a, b)`. True across cloneref proxies and originals, false for distinct instances and `part:Clone()`. | have | pure Lua | `cloneref` |
| 8 | `getrenv` | `getrenv()` must be the real game env: `._G` with exactly 963 entries, `getfenv(getrenv().warn) == getfenv(getgenv().warn) == getfenv(print)`, `_G` tostring equals a place CollisionGroup, `shared` values, type table across expectedGlobals. | partial | pure Lua | `getfenv` |
| 9 | `firesignal` | `firesignal(signal, ...)`. Forwards args to every connection; property-changed signals; caller must not be in the handler callstack (`pcall(getfenv, 3)` must fail); errors on invalid instance. | missing | engine/VM RE | gate on `getrawmetatable` + `setreadonly` |
| 10 | `base64encode` | `base64encode(str)`. Standard alphabet, no trailing newline, null-safe; exact output string and length 534580 on the suite audio fixture. | have | pure Lua | none |
| 11 | `base64decode` | `base64decode(str)`. Null-safe; fixture decodes to a blob containing `compatible_brands`. | have | pure Lua | none |
| 12 | `lz4compress` | `lz4compress(str)` -> LZ4 block. `string.byte(lz4compress("t65")) == 48` (literal token 0x30); fixture must compress strictly smaller. | have | pure Lua | none |
| 13 | `lz4decompress` | `lz4decompress(compressed, uncompressedSize)`. Round-trip `"t65"` -> byte 116; fixture fetched with `game:HttpGet`. | have | pure Lua | `lz4compress`, game:HttpGet |
| 14 | `getgc` | `getgc()` -> functions/userdata only; `getgc(true)` adds tables; a table must NOT appear in `getgc()`; must contain a game function (tostring match) and an Instance userdata. | missing | engine/VM RE | none |
| 15 | `getgenv` | `getgenv()` writes visible as script globals and shared with the chunk; but `getfenv(getgenv)` must NOT be `getgenv()` and must equal the current `getfenv()`. | have | pure Lua | `getfenv` |
| 16 | `getloadedmodules` | `getloadedmodules()` -> loaded ModuleScripts only (no unloaded, duplicates). `require(mod)({RIP = 95}) == 9`; ReplicatedFirst + ReplicatedStorage modules present. | missing | engine/VM RE | `require` |
| 17 | `setrawmetatable` | `setrawmetatable(t, mt)` -> returns t. Bypasses `__metatable` lock; chainable; `getrawmetatable` returns the raw metatable; chained result identity rules. | have | native C closure | `getrawmetatable`, `getmetatable` |
| 18 | `getrunningscripts` | `getrunningscripts()` -> running scripts only, no duplicates; excludes actor-state `suncinit` and finished `boidontbemean`; includes fake-actor child `Wow?`, Client RunContext Script, nil-parented `ANG3LJ0RDAN`, global-nil `seebau*`. | missing | engine/VM RE | none |
| 19 | `getscripts` | `getscripts()` -> all scripts, no core scripts (CorePackages/CoreGui) by default; includes instance-created nil-parented LocalScript and RunContext=Client Script. | missing | engine/VM RE | none |
| 20 | `getscriptfromthread` | `getscriptfromthread(thread)` -> Script. Thread found by scanning `getreg()` for `tostring(value) == attribute`; must resolve a destroyed script whose `Script` global is junk; name `seebau<N>`. | missing | engine/VM RE | `getreg` |
| 21 | `getsenv` | `getsenv(script)` -> stable table (20 calls equal), `env.script == script`, `onRunning`, `getTool` callable; non-running `FlagUtil` must return nil; `lefty.geeked == "locked in"`; script-global-nil script returns env. | missing | engine/VM RE | none |
| 22 | `debug.getproto` | `debug.getproto(fn, index, active?)`. Inactive protos non-callable; active flag respected; errors on bad index; needs `getscriptclosure` + `getgc`. | missing | engine/VM RE | `getscriptclosure`, `getgc` |
| 23 | `debug.getconstant` | `debug.getconstant(fn, idx)`. Loader closure idx 7 `WaitForChild` or idx 3 `script`; errors on C closures and invalid index/level; needs `getscriptclosure`. | missing | engine/VM RE | `getscriptclosure` |
| 24 | `debug.getupvalue` | Native Luau `debug.getupvalue` exists. Test needs `getsenv(Animate).onFreeFall` and `debug.getupvalue(onFreeFall, 2) == "Humanoid"`. | partial | engine/VM RE | `getsenv` |
| 25 | `debug.setupvalue` | Native Luau `debug.setupvalue` exists. Needs `getsenv(Animate).getTool`; sets upvalue 1, reads it back; errors on invalid index/level. | partial | engine/VM RE | `getsenv` |
| 26 | `debug.getprotos` | `debug.getprotos(fn)` -> array. 8 protos across `Wow?` + `sunchookfuncthing`; inactive proto of a game function must not be callable; needs `getscriptclosure` + `getgc`. | missing | engine/VM RE | `getscriptclosure`, `getgc` |
| 27 | `debug.getupvalues` | `debug.getupvalues(fn)` -> array; `#debug.getupvalues(onFreeFall) == 3`. | missing | engine/VM RE | `getsenv` |
| 28 | `debug.getstack` | `debug.getstack(level, index)`. hostFactories[2] hooks `boyyywhattheflop` and reads stack slot 22 of its caller. | missing | engine/VM RE | `getgc`, `hookfunction` |
| 29 | `debug.getinfo` | sUNC table shape: `source`, `short_src`, `func`, `what == "Lua"`, `currentline`, `nups`, `numparams`, `is_vararg == 1`; `info.func() == "boom"`. Engine `debug.info` exists but is a different shape. | partial | pure Lua | `debug.info` |
| 30 | `debug.getconstants` | `debug.getconstants(fn)` -> constants of a script function; `onFreeFall[1]=="playAnimation"` or `[2]=="fall"`; errors on C closures. Three invalid-level checks call the nonexistent global `getconstants` and pass vacuously. | missing | engine/VM RE | `getsenv` |
| 31 | `debug.setconstant` | `debug.setconstant(fn, idx, val)`. New value shows in game state (`Cube.012Accessory` CollisionGroup `sillypeely`) and in readback. | missing | engine/VM RE | `debug.getconstant`, `getsenv` |
| 32 | `getfunctionhash` | `getfunctionhash(fn)`. Equal for identical shapes; differs by variadic flag, constants and instructions; equal for same instructions; functions found by `debug.info(v,"n")`. | missing | engine/VM RE | `getgc` (fixture scan) |
| 33 | `filtergc` | `filtergc(kind, opts)` for `function`/`table`; options Name, Keys, Values, KeyValuePairs, Metatable, ReturnOne, IgnoreExec, Constants, Upvalues (incl. NaN, 0/0); default returns a table. | missing | engine/VM RE | gate on `getfunctionhash` |
| 34 | `replicatesignal` | `replicatesignal(signal, ...)`. Server tags via `Player:HasTag("thunderclient?")`, `FreakyBox:HasTag("Boi so tuff rn")`, `FreakyBox.e:HasTag("bro, hello? - flushed")`, `FreakyBox:HasTag("Begging on everyone's knees to be popular")`; args forwarded. | missing | engine/VM RE | none |
| 35 | `hookfunction` | `hookfunction(target, hook)` -> original. One-arg call must error; L->L, L->C, C->L, C->C, NC->*; error strings preserved; helper script via `loadstring(game:HttpGet(...))`. | missing | native C closure | `getsenv`/`newcclosure` gate; `loadstring`; `game:HttpGet` |
| 36 | `clonefunction` | `clonefunction(fn)` -> distinct closure, same behavior, `getfenv(clone) == getfenv(original)`, caller env preserved (`getfenv(2)` inside clone); snow/glow hook checks (93 KB). | missing | engine/VM RE | `hookfunction` |
| 37 | `restorefunction` | `restorefunction(fn)`. L->L, L->C, C->C, NC<->NC; double-hook + single restore returns all the way to original; 115-iteration churn; coroutine yield state restored. | missing | native C closure | `hookfunction`, `newcclosure` |
| 38 | `iscclosure` | `iscclosure(fn)`. `newcclosure` result true; `coroutine.wrap` true; plain Lua false. Gate checks `newcclosure` twice. | have | pure Lua | gate on `newcclosure` |
| 39 | `isexecutorclosure` | `isexecutorclosure(fn)`. True for the test's Lua fn and executor globals (`isexecutorclosure`, `getgenv`); false for nil, `table.concat`, `table.foreach`, `pairs`, `table.clear`, a getgenv-exposed non-exec fn and `game.Boppa:Invoke()`; `debug.info(fn,"l") ~= -1`. | have | pure Lua | `getgenv` |
| 40 | `firetouchinterest` | `firetouchinterest(part, touchedPart, toggle)`. Must not move parts (distance check > 30 from the character); must fire `Touched` with a descendant of `LocalPlayer.character`; toggle 1 then 0. | missing | engine/VM RE | none |
| 41 | `islclosure` | `islclosure(fn)`. `islclosure(task.spawn)` must be false; a Lua fn true. | have | pure Lua | `task.spawn` must stay a C closure |
| 42 | `newcclosure` | `newcclosure(fn)` -> C closure: different identity, same result, `coroutine.running()` inside equals the caller, `debug.info(wrapped,"l") == -1`, yielding through it works, errors return, 9-value round-trip (Instance, DateTime, Vector3, RaycastParams, UDim2, buffer, Enum, Event) incl. clonefunction copies. | missing | native C closure | gate on `clonefunction`, `debug.info` |
| 43 | `getscripthash` | `getscripthash(script)` -> hex SHA384 or blake2b over compressed+encrypted bytecode; stable across defer; changes when `Source` is reassigned; works on RunContext=Client Script. | missing | engine/VM RE | `hashValidatorRef[1]` |
| 44 | `setreadonly` | `setreadonly(t, bool)`. A `table.freeze`d table becomes writable when false; a still-frozen table must reject writes. | missing | native C closure | none |
| 45 | `request` | `request({Url, Method})` -> `{Success, StatusCode, StatusMessage, Headers, Body}`; `JSONDecode(Body).test == false`, `.test2 == "nooo"`. | have | filesystem/network (WinINet bridge) | none |
| 46 | `fireclickdetector` | `fireclickdetector(cd, distance?, event?)`; event in MouseClick, RightMouseClick, MouseHoverEnter, MouseHoverLeave; must not parent the detector; MouseClick receives LocalPlayer. | missing | engine/VM RE | none |
| 47 | `fireproximityprompt` | `fireproximityprompt(prompt)`. Server answers through `workspace.eeeeeeeeeeeeeeeeeeee.Transparency` floored to 0.01: 0.8 success, 0.4 fail. Pass key is the misspelling `fireproximitypromt`. | missing | engine/VM RE | none |
| 48 | `getconnections` | `getconnections(signal)` -> array of tables: Enabled, ForeignState, LuaConnection, Function, Thread, Fire, Defer, Disconnect, Disable, Enable; supports `:Fire/:Disable/:Enable/:Disconnect`; ForeignState via `hookmetamethod(game, "__namecall", ...)`; native connections have LuaConnection=false with nil Function/Thread; Disable must stop the handler. | missing | engine/VM RE | gate on `hookmetamethod` |
| 49 | `gethiddenproperty` | `gethiddenproperty(inst, prop)`. Binary-safe (`Tags`), SharedString `AeroMeshData` 11928 bytes with exact base64; helper needs `getrawmetatable` + `setreadonly`. | missing | engine/VM RE | `getrawmetatable`, `setreadonly`, `base64encode` |
| 50 | `sethiddenproperty` | `sethiddenproperty(inst, prop, val)`. `size_xml` set to 1, readback == 1, `head.Fire.Size == 1`. | missing | engine/VM RE | gate on `gethiddenproperty` |
| 51 | `getinstances` | `getinstances()`. Snapshot includes a Part created before the call (checked after rename), includes LocalPlayer, count != `game:GetDescendants()` count. | missing | engine/VM RE | none |
| 52 | `getnilinstances` | `getnilinstances()`. Every element has `Parent == nil`; picks up a freshly created parentless instance. | missing | engine/VM RE | none |
| 53 | `setscriptable` | `setscriptable(inst, prop, bool)`. `siz` still errors; `formFactorRaw` becomes readable as `Enum.FormFactor.Brick` within a 6.25 s poll; re-unscriptable indexes error. | missing | engine/VM RE | `isscriptable` |
| 54 | `isscriptable` | `isscriptable(inst, prop)`. False for `isPlayerScript` before, true after `setscriptable(true)`, reset to false. | missing | engine/VM RE | gate on `setscriptable` |
| 55 | `isreadonly` | `isreadonly(t)`. `table.freeze(t)` -> true. | missing | pure Lua | gate on `failedTests.setreadonly` |
| 56 | `setthreadidentity` | `setthreadidentity(n)`. Identity 0 -> `game.DataCost` must not be an Instance and must not say "lacking capability"; identity 6 -> `Instance.new("Player")` must fail; identity 8 -> must succeed with ClassName "Player"; identity 2 -> writing `LocalPlayer.GameplayPaused` must error. | have | native C closure | none |
| 57 | `getthreadidentity` | `getthreadidentity()` -> number. | have | pure Lua | `identity::current()` baked literal exists |
| 58 | `gethui` | `gethui()` -> Instance not visible under CoreGui (DescendantAdded watch), stable identity between calls. | missing | engine/VM RE | test gate on `setthreadidentity` |
| 59 | `getscriptbytecode` | `getscriptbytecode(script)` -> Luau bytecode: byte 1 in 3..31, byte 2 in 1..31 when >= 4; contains `terminate`, `TriggerEnded`, `IWantToChill`; must NOT contain `TriggerEndedP`, `IWantToChillW`, `IWantToChill `. | missing | engine/VM RE | none |
| 60 | `getcustomasset` | `getcustomasset(path)` -> asset id. Needs `writefile`, `isfile`, `base64decode`; Sound plays and `TimePosition ~= 0` after 0.131 s. | have | filesystem/network | `writefile`, `isfile`, `base64decode` |
| 61 | `WebSocket.connect` | `WebSocket.connect(url)` -> table/userdata with Send, Close, OnMessage, OnClose; `ws://` must error; full handshake over the suite server (stage 0/1/2, Russian confirmation string). | have | filesystem/network | none |
| 62 | `isrenderobj` | `isrenderobj(obj)`. `"Hi"` -> false; the drawing fixture -> true. | missing | engine/VM RE | drawing fixture from program |
| 63 | `isrenderobj-2` | Same body as `isrenderobj`, run a second time. | missing | engine/VM RE | drawing fixture |
| 64 | `getrenderproperty` | `getrenderproperty(drawing, prop)`, `setrenderproperty(drawing, prop, val)`, `cleardrawcache()`. Color tostring `"1, 1, 0"` -> set Color3.fromRGB(255,0,0) -> `"1, 0, 0"`; after `cleardrawcache()` `drawing.__OBJECT_EXISTS == false`. | missing | engine/VM RE | drawing fixture |
| 65 | `Drawing.new` | `Drawing.new(...)`. `Drawing.new(newproxy(true))` must be falsy (invalid argument rejected). | missing | engine/VM RE | none |
| 66 | `identifyexecutor` | `identifyexecutor()` returns a string. | have | pure Lua | none |

## 2. Required globals and exact signatures

`environment` in the suite is `getfenv()` of the executing chunk (see `src/runtime.lua:187`), so every `environment.X` reference below is a **script-env global**. The `getgenv()` table is a separate object the tests reach only through `environment.getgenv()`. Engine builtins copied by `copy_globals` (`src/core/executor.cpp:205`) are listed separately because the suite requires them to stay intact and typed.

### 2.1 Script-env globals the tests call (executor-provided)

| global | exact call shape observed in tests | client path |
|---|---|---|
| `base64encode` | `base64encode(str) -> string` | present (Lua) |
| `base64decode` | `base64decode(str) -> string` | present (Lua) |
| `cache.invalidate` | `cache.invalidate(Instance)` | absent (no `cache` table) |
| `cache.iscached` | `cache.iscached(Instance) -> boolean` | absent |
| `cache.replace` | `cache.replace(old, new)` | absent |
| `cleardrawcache` | `cleardrawcache()` | absent |
| `clonefunction` | `clonefunction(fn) -> fn` | absent |
| `cloneref` | `cloneref(Instance) -> Instance-like` | present (newproxy delegating proxy) |
| `compareinstances` | `compareinstances(a, b) -> boolean` | present (Lua) |
| `debug.getconstant` | `debug.getconstant(fn, index) -> any` | absent |
| `debug.getconstants` | `debug.getconstants(fn) -> table` | absent |
| `debug.getinfo` | `debug.getinfo(fn) -> {source, short_src, func, what, currentline, nups, numparams, is_vararg}` | absent as `debug.getinfo`; native `debug.info` exists |
| `debug.getproto` | `debug.getproto(fn, index, active?) -> fn?` | absent |
| `debug.getprotos` | `debug.getprotos(fn) -> table` | absent |
| `debug.getstack` | `debug.getstack(level, index) -> any` | absent |
| `debug.getupvalue` | `debug.getupvalue(fn, index) -> name, value` | native Luau `debug.getupvalue` present |
| `debug.getupvalues` | `debug.getupvalues(fn) -> table` | absent |
| `debug.setconstant` | `debug.setconstant(fn, index, value)` | absent |
| `debug.setupvalue` | `debug.setupvalue(fn, index, value) -> name` | native Luau `debug.setupvalue` present |
| `filtergc` | `filtergc("function" or "table", opts) -> table` | absent |
| `fireclickdetector` | `fireclickdetector(cd, distance?, eventName?)` | absent |
| `fireproximityprompt` | `fireproximityprompt(prompt)` | absent |
| `firesignal` | `firesignal(signal, ...)` | absent |
| `firetouchinterest` | `firetouchinterest(fromPart, toPart, toggle)` | absent |
| `getcallbackvalue` | `getcallbackvalue(Instance, name) -> function?` | absent |
| `getconnections` | `getconnections(signal) -> array of {Enabled, ForeignState, LuaConnection, Function, Thread, Fire, Defer, Disconnect, Disable, Enable}` | absent |
| `getcustomasset` | `getcustomasset(path) -> string` | absent |
| `getfunctionhash` | `getfunctionhash(fn) -> string` | absent |
| `getgc` | `getgc(includeTables?: boolean) -> table` | absent |
| `getgenv` | `getgenv() -> table` | present (Lua, `getfenv(0)`) |
| `gethiddenproperty` | `gethiddenproperty(Instance, property) -> any` | absent |
| `gethui` | `gethui() -> Instance` | absent |
| `getinstances` | `getinstances() -> table` | absent |
| `getloadedmodules` | `getloadedmodules() -> table` | absent |
| `getnilinstances` | `getnilinstances() -> table` | absent |
| `getrawmetatable` | `getrawmetatable(obj) -> table` | absent |
| `getreg` | `getreg() -> table` | conditional (only when `debug.getregistry` exists; the suite iterates it with `next` or a generic for) |
| `getrenderproperty` | `getrenderproperty(drawing, property) -> any` | absent |
| `getrenv` | `getrenv() -> table` | present (Lua, same table as `getgenv`) |
| `getrunningscripts` | `getrunningscripts() -> table` | absent |
| `getscriptbytecode` | `getscriptbytecode(script) -> string` | absent |
| `getscriptclosure` | `getscriptclosure(script) -> function` | absent |
| `getscriptfromthread` | `getscriptfromthread(thread) -> Instance` | absent |
| `getscripthash` | `getscripthash(script) -> string` | absent |
| `getscripts` | `getscripts() -> table` | absent |
| `getsenv` | `getsenv(script) -> table or nil` | absent |
| `getthreadidentity` | `getthreadidentity() -> number` | absent |
| `hookfunction` | `hookfunction(target, hook) -> original` | absent |
| `hookmetamethod` | `hookmetamethod(Instance, "__namecall", hook) -> original` | absent |
| `identifyexecutor` | `identifyexecutor() -> string` | present (returns `"rbxexec", "1.0.0"`) |
| `iscclosure` | `iscclosure(fn) -> boolean` | absent |
| `isexecutorclosure` | `isexecutorclosure(fn) -> boolean` | absent |
| `islclosure` | `islclosure(fn) -> boolean` | present (Lua, `debug.info(f,"s") ~= "[C]"`) |
| `isreadonly` | `isreadonly(t) -> boolean` | absent |
| `isrenderobj` | `isrenderobj(obj) -> boolean` | absent |
| `isscriptable` | `isscriptable(Instance, property) -> boolean` | absent |
| `lz4compress` | `lz4compress(str) -> string` | absent |
| `lz4decompress` | `lz4decompress(str, uncompressedSize) -> string` | absent |
| `newcclosure` | `newcclosure(fn) -> function` | absent |
| `replicatesignal` | `replicatesignal(signal, ...)` | absent |
| `request` | `request({Url, Method, ...}) -> {Success, StatusCode, StatusMessage, Headers, Body}` | present (Lua wrapper over WinINet bridge op `request`; `http_request` alias) |
| `restorefunction` | `restorefunction(fn)` | absent |
| `setrawmetatable` | `setrawmetatable(t, mt) -> t` | absent |
| `setrenderproperty` | `setrenderproperty(drawing, property, value)` | absent |
| `setreadonly` | `setreadonly(t, boolean)` | absent |
| `setscriptable` | `setscriptable(Instance, property, boolean)` | absent |
| `sethiddenproperty` | `sethiddenproperty(Instance, property, value)` | absent |
| `setthreadidentity` | `setthreadidentity(number)` | absent |
| `WebSocket` | `WebSocket.connect(url) -> {Send, Close, OnMessage, OnClose}` | absent |
| `writefile` / `isfile` | `writefile(path, content)`; `isfile(path) -> boolean` | absent (only required by `getcustomasset`) |

Not defined on purpose: `getconstants` - `debug.getconstants.lua:31,37,43` calls `environment.getconstants(...)` instead of `debug.getconstants`; the global is nil, `pcall` returns false, and the three "Should error upon passing an invalid level" checks pass vacuously. Do not define `getconstants` as a side effect.

### 2.2 `getgenv()` table - keys the tests touch

| key | how the suite uses it | requirement |
|---|---|---|
| `getgenv().setfenv` | `clonefunction.lua:31-32`: saved, set to `nil`, restored at line 56, around a `getfenv(clone)` check | must exist (or at least be assignable and restorable) and must not be consulted by `clonefunction` |
| `getgenv().hello` | `isexecutorclosure.lua`: set to `checkpointLogger`, must answer `isexecutorclosure == false`, then nil | table must accept writes and reads |
| `getgenv().kingvonisud` | `getgenv.lua`: written via `getgenv()`, read back as script-env `environment.kingvonisud` | `getgenv()` must alias the script env's global table |
| `getgenv().ok` | `getgenv.lua`: write + nil through `getgenv()`, read as `environment.ok` | same alias |
| `getgenv().df` | `getgenv.lua`: writes `getfenv(0).df`, `getfenv(1).df`, `getfenv(getgenv).df`, then asserts `getgenv().df` is nil | `getgenv()` must be a different table from `getfenv(getgenv)` and from `getfenv(0)`/`getfenv(1)` |
| `getgenv().print` | `setrawmetatable.lua:25`: `setrawmetatable(proxy, {__index = getgenv()})`, then `proxy.print` must be a function | `getgenv()` must expose `print` |
| `getgenv().warn` | `getrenv.lua`: `getfenv(getrenv().warn) == getfenv(getgenv().warn) == getfenv(warningLogger)` | `getgenv().warn` must be the engine's `warn` (same closure and env) |

Note on `getgenv` in the current prelude: `live = getfenv(0)` and `getgenv` is defined inside the same chunk, so `getfenv(getgenv) == getgenv()` and `getfenv(getgenv).df = "hi"` also sets `getgenv().df` -> the test reports "The function environment of `getgenv` should not be the result of it[1]". That aliasing is why `getgenv` is `partial`, not `have`.

### 2.3 Engine builtins the suite requires unchanged

From `copy_globals` (`src/core/executor.cpp:205`) and the `env_prelude` guards: `game`, `workspace`, `Instance`, `typeof`, `task` (`spawn/defer/delay/wait/cancel`), `math`, `string`, `table` (`freeze`, `isfrozen`, `pack`, `unpack`, `clear`, `concat`, `foreach`), `os` (`clock`), `coroutine` (`running`, `wrap`, `create`, `resume`, `yield`), `debug` (`info`, `getupvalue`, `setupvalue`, `getmetatable`, `setmetatable`, `traceback`), `utf8`, `bit32`, `buffer` (`create`, `writei16`, `writef64`), `vector`, `Enum`, `Color3`, `Vector2`, `Vector3`, `CFrame`, `UDim`, `UDim2`, `Ray`, `Rect`, `Region3`, `NumberRange`, `NumberSequence`, `ColorSequence`, `BrickColor`, `Random`, `TweenInfo`, `Faces`, `Axes`, `PathWaypoint`, `PhysicalProperties`, `RaycastParams`, `OverlapParams`, `DateTime`, `tick`, `time`, `wait`, `spawn`, `delay`, `require`, `pcall`, `xpcall`, `error`, `assert`, `select`, `tostring`, `tonumber`, `type`, `unpack`, `next`, `pairs`, `ipairs`, `setmetatable`, `getmetatable`, `rawget`, `rawset`, `rawequal`, `rawlen`, `getfenv`, `newproxy`, `loadstring` (prelude bridge).

Place-provided globals the tests also touch (not executor APIs): `getrenv()._G`, `getrenv().shared`, `getrenv().DockWidget`, `environment.boom`, `environment.Function2_`, `environment.kingvonisud`, `game.Boppa`, `game.DataCost`, `game.CorePackages`, `game.CoreGui`.

## 3. Non-obvious assertions (quoted from the tests)

Emoji suffixes on a few messages are elided; the text is otherwise verbatim.

### Identity / environment

- `getgenv.lua`
  - `if environment.getfenv(environment.getgenv) ~= environment.getfenv() then reportResult(false, "getgenv", "The environment of getgenv should be the same as current") end`
- ``if environment.getfenv(environment.getgenv) == environment.getgenv() then reportResult(false, "getgenv", "The function environment of `getgenv` should not be the result of it[2]") end``
  - `environment.getfenv(0).df = "hi"; environment.getfenv(1).df = "hi"; environment.getfenv(environment.getgenv).df = "hi"; if environment.getgenv().df == "hi" then ... end`
  - Reading of `getgenv` isolation is stricter than "shared table": the function env of `getgenv` must equal the chunk env, while the table `getgenv()` returns must be different from it.
- `getrenv.lua`
  - `if globalCount ~= 963 then reportFailure("Wrong _G count")` (count of `getrenv()._G`)
  - `local renvGlobalsName = environment.tostring(environment.getrenv()._G); if renvGlobalsName ~= environment.game.workspace.FreakyBox.e.Head.CollisionGroup then reportFailure("REAL _G moment ...[1]") elseif environment.getrenv()._G["g\208\181m"] ~= "\226\128\158" then reportFailure("REAL _G moment ...[2]")`
  - `if environment.getrenv().shared.wow and environment.getrenv().shared.wow == ",m" then reportFailure("Shouldn't push values across different VMs")`
  - `renvWarnEnv ~= genvWarnEnv or genvWarnEnv ~= loggerEnv or ... environment.getrenv().warn == nil or environment.getrenv().print == nil` -> failure.
- `isexecutorclosure.lua`
  - `if concatIsExecutorClosure or environment.isexecutorclosure(environment.table.foreach) or environment.isexecutorclosure(environment.pairs) or environment.isexecutorclosure(environment.table.clear) then reportResult(false, "isexecutorclosure", "Returned true for a non-exec closure")`
  - `if environment.debug.info(executorClosure, "l") == -1 then reportResult(false, "isexecutorclosure", "The closure should not be defined at line -1")`
  - `environment.getgenv().hello = checkpointLogger; if environment.isexecutorclosure(environment.getgenv().hello) then reportResult(false, "isexecutorclosure", "Returned true for a non-exec closure.") end`
  - `if environment.isexecutorclosure(environment.game.Boppa:Invoke()) then reportResult(false, "isexecutorclosure", "bro+ are we deduzik")`
  - `checkpointLogger` is `originalPrint` (the engine's C `print`). Environment comparison alone cannot separate it from a test-chunk Lua closure: the discriminator is "Proto compiled by the executor's `loadstring` / defined in the prelude", so the implementation needs a weak set of executor-compiled protos.
- `islclosure.lua`
  - `if environment.islclosure(environment.task.spawn) then reportResult(false, "islclosure", "Couldn't determine if the function is lclosure")`
- `debug.getinfo.lua`
  - `if info.what ~= "Lua" then ... end`
  - `if info.is_vararg > 1 then reportResult(false, "debug.getinfo", "Impossible field value for 'is_vararg'")` and `if info.is_vararg == 0 then reportResult(false, "debug.getinfo", "Didn't return the correct value for 'is_vararg'")`
  - `if info.func() ~= "boom" then reportResult(false, "debug.getinfo", "Didn't return the correct value from 'func'")` (the captured `func` is callable and mutates `result[1]`)

### Closure / hooking

- `newcclosure.lua`
  - `if environment.newcclosure(getRunningThread)() ~= environment.coroutine.running() then reportResult(false, "newcclosure", "Bad implementation of the function, not made in C")`
  - `if environment.tostring(environment.debug.info(wrappedEmpty, "l")) ~= "-1" then reportResult(false, "newcclosure", "REAL newcclosure WHAT!!! REAL ILEMENTATION ...")`
  - `environment.pcall(environment.newcclosure(environment.error), "attempt to yield across metamethod/C-call boundary")` must return (errorCallReturned true), and yielding through a wrapped Lua function from inside `task.spawn` must return the value.
  - Round trip: `packArguments(...)` must return `table.pack(...)` identically for `game, DateTime.now(), Vector3.new(0,10,0), RaycastParams.new(), UDim2.new(), buffer.create(55), Faces.new(Enum.NormalId.Front), Instance.new("BindableEvent").Event`, 50 times, also when the inner function is a `clonefunction` copy.
- `hookfunction.lua`
  - `environment.hookfunction(emptyFunction)` must error -> `reportFailure("Hookfunction did not error when only one parameter was passed")`
  - `environment.hookfunction(environment.Function2_, renameToSigma)` where `environment.Function2_` was assigned to `bindable.OnInvoke` and the hook must change what the engine calls back.
- `clonefunction.lua`
  - `local savedSetfenv = environment.getgenv().setfenv; environment.getgenv().setfenv = nil` ... `if environment.getfenv(clone) ~= environment.getfenv(original) then reportFailure("Environment of the cloned function and original shouldn't differ") end`
  - `local function returnsCallerEnvironment() return environment.getfenv(2) end; if environment.clonefunction(returnsCallerEnvironment)() ~= returnsCallerEnvironment() then reportFailure(...) end` (clone must run at the caller's stack level).
- `restorefunction.lua`
  - `environment.hookfunction(target, firstHook); environment.hookfunction(target, secondHook); environment.restorefunction(target); target(); if lastCalled[1] ~= 1 then reportResult(false, "restorefunction", "Failed to fully restore a hooked function")`
  - `environment.hookfunction(environment.coroutine.yield, environment.coroutine.resume)` then `coroutine.wrap(function() coroutine.yield(task.spawn(...)) ... end)()`; after `restorefunction(coroutine.yield)` the next wrapped coroutine must suspend again.
- `iscclosure.lua`: `if not environment.iscclosure(environment.coroutine.wrap) then fail("Failed to determine a native cclosure")` (engine C closures count).

### Debug library

- `debug.getupvalue.lua`: `local onFreeFall = environment.getsenv(environment.game.Players.LocalPlayer.Character.Animate).onFreeFall; local upvalue = environment.debug.getupvalue(onFreeFall, 2); if environment.tostring(upvalue) ~= "Humanoid" then ...`
- `debug.getupvalues.lua`: `if #environment.debug.getupvalues(onFreeFall) ~= 3 then fail("Invalid upvalue count")`
- `debug.getconstant.lua`: `environment.tostring(environment.debug.getconstant(loaderClosure, 7)) ~= "WaitForChild" and environment.tostring(environment.debug.getconstant(loaderClosure, 3)) ~= "script"` (either index is accepted).
- `debug.getconstants.lua`: `if environment.debug.getconstants(onFreeFall)[1] ~= "playAnimation" and environment.debug.getconstants(onFreeFall)[2] ~= "fall" then fail(...)` (`and`, so one match passes). Then `environment.getconstants(281474976710655)`, `environment.getconstants(0)`, `environment.getconstants(32)` - calls to a global that does not exist; `pcall` is false and the three checks pass vacuously. Do not define a `getconstants` global.
- `debug.setconstant.lua`: `environment.debug.setconstant(getGroksays(), 1, newConstant); if environment.workspace.FreakyBox.e["Cube.012Accessory"].Handle.CollisionGroup ~= "sillypeely" then reportFailure("Failed to set a constant and retrieve its value[1]")` (the effect must be visible in engine state, not in a shadow copy).
- `debug.getstack.lua`: the value read is stack slot of a foreign thread: `hostFactories[2]({ stackFound, options, checkpointLogger })()` hooks `boyyywhattheflop` and reads slot 22 of its caller.
- `debug.getprotos.lua`: `if wowProtoCount + hookProtoCount ~= 8 then reportFailure("Invalid script's proto count")`; `if inactiveProto() == "blablabla" then reportFailure("Inactive protos should not be callable")` (must error, the `==` only fires if it returns).
- `debug.getproto.lua`: inactive protos must be returned by `debug.getproto(fn, i, false)` and not callable; active protos callable.
- `filtergc.lua`: ``fail("returnOne should be false by default and returning a table")``; `fail("Returned a table while 'returnOne' was set to true")`; `fail("[FUNC] Failed to retrieve a function with a constant which equals to NaN[1].")`; `fail("[FUNC UPVALS] Failed to retrieve a function with the upvalue 0/0")`.
- `getfunctionhash.lua`: identical bodies at different lines must hash equal (`returnsFfa` vs `returnsFfaHolder[1]`: "Functions' hash should differ due to no instruction difference"), variadic and non-variadic game functions must differ, different constants differ, different instructions differ, same instructions equal.

### Object / script model

- `getsenv.lua`: 20 calls return the same table (`fail("Returned table should be static")`); `if animateEnv.script ~= animate then fail("Script global shouldn't differ")`; `if not animateEnv.onRunning then ...`; `getsenv(FlagUtil)` (not running) must be falsy (`fail("Was able to retrieve the environment of a non-running script")`); `if leftyEnv.geeked ~= "locked in" then ...`; `getsenv(ReplicatedStorage["First I go whip out the bost"])` must return an env in the `xpcall` (script global set to nil).
- `getscriptbytecode.lua`: `local version, typesVersion = environment.string.byte(bytecode, 1, 2)`, `MIN_BYTECODE_VERSION = 3`, `MAX_BYTECODE_VERSION = 31`, `MAX_TYPES_VERSION = 31`, `if version >= 4 then return typesVersion ~= nil and typesVersion >= 1 and typesVersion <= MAX_TYPES_VERSION end`; must contain `TriggerEnded`/`IWantToChill` and must not contain `TriggerEndedP`/`IWantToChillW`/`IWantToChill ` (exact encrypted-bytecode substrings, not source).
- `getscripthash.lua`: `if not hashValidatorRef[1](hash) then reportResult(false, "getscripthash", "Should return a hex representation of a SHA384 or blake2b hash")`; `clone.Source = "print('real')"` in a deferred callback, `if modifiedHash == hash then reportResult(false, "getscripthash", "Extra Udness Engaged ...")`; same hash when re-queried from a `task.defer` callback.
- `getscriptfromthread.lua`: thread text comes from `marker:GetAttribute("goatis_vs_spaghetti_stood_no_chance")` and is resolved by walking `getreg()`; `if scriptName ~= "seebau" .. folder["is this my life?..."].Value then fail(...)`.
- `getrunningscripts.lua`: excludes `ReplicatedFirst.bleepbloop.suncinit` (`fail("Shouldn't return scripts initialized in an actor state")`) and finished `boidontbemean` (`fail("Fetched a script with a thread that's no longer running")`); must include `ReplicatedFirst["Wow?"]` (parented to a fake actor), `ReplicatedStorage.Scurry.FakeGrimReaper.respect.Script` (Client RunContext), nil-parented `ANG3LJ0RDAN`, and a script whose `Script` global is nil (`"seebau" .. value`).
- `getscripts.lua`: `if script:IsDescendantOf(environment.game.CorePackages) or script:IsDescendantOf(environment.game.CoreGui) then fail("Shouldn't return core scripts by default")`; must include a nil-parented `LocalScript` and a nil-parented `Script` with `RunContext = Enum.RunContext.Client`.
- `getinstances.lua`: snapshot taken before `part.Name = "."`, then ``if #environment.getinstances() == #environment.game:GetDescendants() then fail("Invalid count. `getinstances` should not be `game:GetDescendants()`")``.
- `getnilinstances.lua`: `if instance.Parent ~= nil then foundParented = true end` -> `fail("Fetched a non-nil instance")`.
- `getgc.lua`: `if value == markerTable then foundTableWithoutTrue = true end` -> `reportResult(false, "getgc", "Was able to retrieve a table with a non-true argument passed")`; the descendant loop is inside `pcall` and `value:IsDescendantOf` errors on the first non-Instance, which is why `"Everyone must GetDescendants of game ...[1]"` is unreachable in practice.
- `getloadedmodules.lua`: `if not foundReplicatedFirstModule and foundPlayerScriptsModule then reportFailure("Aaaand we're ud ash ...")` (`and`, not `or`; `seenModules` is never populated, so the duplicate check never fires); `if environment.require(module)({ RIP = 95 }) == 9 then requiredModuleWorks = true end`.
- `getcallbackvalue.lua`: `if callback ~= onInvoke or environment.tostring(callback) ~= environment.tostring(onInvoke) then` -> "The callback received does not match the actual callback"; `integrityMarkers.whytheystoptostare = true` is how program.lua verifies the test body ran.
- `getconnections.lua`: expected field/type table `{ Enabled = "boolean", ForeignState = "boolean", LuaConnection = "boolean", Function = "function", Thread = "thread", Fire = "function", Defer = "function", Disconnect = "function", Disable = "function", Enable = "function" }`; `if environment.getconnections(folder.ChildAdded)[1].Thread ~= foreignThread then fail("Invalid thread fetched from the connection[1]")` where `foreignThread` is captured inside a `hookmetamethod(environment.game, "__namecall", ...)` hook that then connects on a plain (non-namecall) path; `if idledConnection.LuaConnection == true then fail("Returned true for a non-LuaConnection[1]")`; `if not environment.getconnections(environment.game.Players.LocalPlayer.Backpack.ChildAdded)[1].ForeignState then fail("Returned false for a ForeignState")`; `touchConnection:Disable()` must stop the handler, `:Enable()` must resume it.
- `cache.invalidate.lua`: `local function registryContainsInstanceNamed(name)` iterates `environment.getreg()` and flags any table entry where `typeof(entry) == "Instance"` and `tostring(entry)` contains the name - the invalidated part must be absent, the re-accessed one present.
- `cache.replace.lua`: `environment.cache.replace(frame, part); if environment.workspace.FF ~= part then ... end; if frame == part then reportResult(false, "cache.replace", "Should only replace the instance cache, not the reference") end`.
- `cloneref.lua`: `if environment.rawequal(reference, environment.game) then ... end` and `if gameReference == workspaceReference or workspaceReference.Parent == gameReference then ... end`; `hostFactories[1]({ cloneHolder })()` stores `cloneref(workspace.Somethingiok)` and `environment.workspace.tsatsatsatsa.Massless` must not become true (place-side GC detection).
- `getrenderproperty.lua`: `if environment.tostring(initialColor) ~= "1, 1, 0" then reportResult(false, "getrenderproperty", "Output couldn't match expected Drawing's property")`; after `environment.cleardrawcache()` and `task.wait(0.067)`: `if drawing.__OBJECT_EXISTS == true then reportResult(false, "cleardrawcache", "The object exists after clearing the cache")`.
- `Drawing.new.lua`: `if environment.Drawing.new(environment.newproxy(true)) then reportResult(false, "Drawing.new", "Allowed an invalid drawing to be made from improper argument") end` (must return nil/false, not throw).

### Hidden / scriptable properties

- `gethiddenproperty.lua`: `if #environment.gethiddenproperty(seeba, "AeroMeshData") ~= 11928 then fail("SharedString result length did not match with expected.") end`; `if environment.base64encode(environment.gethiddenproperty(seeba, "AeroMeshData")) ~= EXPECTED_AERO_MESH_DATA then fail("Couldn't match returned SharedString with expected[2]") end`; `if environment.gethiddenproperty(taggedPart, "Tags") ~= "Nigerian prince 0/0" then fail("Failed to get a binary string hidden property value") end`; the test also pauses/degrades a `__namecall` metatable via `getrawmetatable` + `setreadonly`.
- `sethiddenproperty.lua`: `environment.sethiddenproperty(fire, "size_xml", 1)` then `if environment.gethiddenproperty(fire, "size_xml") == 1 then if head.Fire.Size ~= 1 then fail("Actual size isn't matching with 'gethiddenproperty' ") end else fail("Couldn't identify changed hidden property through 'gethiddenproperty' ") end`.
- `setscriptable.lua`: `environment.setscriptable(sizPart, "siz", true)` then reading `sizPart.siz` must error (`reportResult(false, "setscriptable", "Shouldn't be able to access siz")`); `if environment.tostring(scriptablePart.formFactorRaw) ~= "Enum.FormFactor.Brick" then environment.error("") end`; `isscriptable` polled until true with a 6.25 s deadline.
- `isscriptable.lua`: `if environment.isscriptable(script, "isPlayerScript") then reportResult(false, "isscriptable", "Returned true for a non-scriptable property") end` before `setscriptable(script, "isPlayerScript", true)`.

### Thread identity

- `setthreadidentity.lua`: `setthreadidentity(0)` -> `game.DataCost` must not be an Instance and must not match `"lacking capability"`; `setthreadidentity(6)` -> `Instance.new("Player")` must error; `setthreadidentity(8)` -> `Instance.new("Player")` must succeed with `ClassName == "Player"`; then `setthreadidentity(2); local function writeGameplayPaused() environment.game:GetService("Players").LocalPlayer.GameplayPaused = false end; if environment.pcall(writeGameplayPaused) then reportResult(false, "setthreadidentity", "Couldn't set the identity to verify capability[5]") end`.
- `getthreadidentity.lua`: `if environment.type(environment.getthreadidentity()) == "number" then reportResult(true, "getthreadidentity", "Did not return a number"); return end` - the success path passes the failure text; any number passes.
- `gethui.lua`: `if environment.gethui() ~= environment.gethui() then reportResult(false, "gethui", "Shouldn't create different references each time it's called") end`; a frame parented to `gethui()` must not surface under `CoreGui.DescendantAdded`.

### Signals / instances / rendering

- `firesignal.lua`: `if environment.pcall(environment.getfenv, 3) then callerFound = true end` inside the handler -> `fail("Found the caller in the callstack while firing the signal")` (the firing chunk must not be in the handler's callstack); arguments are forwarded (`environment.firesignal(button.MouseButton1Click, expectedFirst, "2")`).
- `firetouchinterest.lua`: `if (characterPosition - part.CFrame.Position).Magnitude <= 30 then fail("In the BIG 25 ...") end` (firing must not move the part next to the character); `hit:IsDescendantOf(environment.game.Players.LocalPlayer.character)` must hold.
- `fireproximityprompt.lua`: `local function serverTransparency() return floorToHundredthsRef[1](environment.workspace.eeeeeeeeeeeeeeeeeeee.Transparency) end`; `0.8` is success, `0.4` is failure; the pass check reads `failureMap.fireproximitypromt` (misspelled), so all four `fail(...)` calls report a failure with no effect on the score.
- `fireclickdetector.lua`: `if clickDetector.Parent ~= nil then reportResult(false, "fireclickdetector", "Let it go bro...") end` - firing must leave the detector unparented; `fireclickdetector(cd, 0, "MouseClick"|"RightMouseClick"|"MouseHoverEnter"|"MouseHoverLeave")` must dispatch to the matching event.
- `replicatesignal.lua`: waits on server-set tags: `environment.game.Players.LocalPlayer:HasTag("thunderclient?")`, `environment.workspace.FreakyBox:HasTag("Boi so tuff rn")`, `environment.workspace.FreakyBox.e:HasTag("bro, hello? - flushed")`, `environment.workspace.FreakyBox:HasTag("Begging on everyone's knees to be popular")`; `replicatesignal(localPlayer.PlayerGui.ArcHandles.MouseDrag, Enum.Axis.Y, -55.116, -0.1)`.
- `setrawmetatable.lua`: `local chainedResult = environment.setrawmetatable(environment.getrawmetatable(firstTable), environment.getrawmetatable(secondTable))` then `if secondMetatable ~= chainedMetatable then fail("Invalid metatable-to-metatable reference")` and `if not chainedResult.print then fail("Failed to retrieve a value from a metatable")`; `setrawmetatable(locked, {})` must ignore `__metatable = "real2"`.
- `setreadonly.lua`: `table.freeze(unfrozenTable); environment.setreadonly(unfrozenTable, false); unfrozenTable.success = true` must succeed; the second table is frozen and never thawed, `if environment.pcall(writeFrozenTable) then reportResult(false, "setreadonly", "I like my UNC not faked, bruh ...")`.
- `isreadonly.lua`: `local frozenTable = { a = 2 }; environment.table.freeze(frozenTable); reportResult(environment.isreadonly(frozenTable), ...)`.
- `isrenderobj.lua` / `isrenderobj-2.lua`: `if environment.pcall(environment.isrenderobj, "Hi") and environment.isrenderobj("Hi") then ... end` (must return false, not throw) and the drawing fixture must be true.
- `WebSocket.connect.lua`: `environment.WebSocket.connect("ws://")` and `"wss://"` must both error; `webSocket.OnMessage:Connect(...)` / `OnClose:Connect(...)` must be RBXScriptSignal-like (`:Connect`), `:Send`, `:Close`; `CONFIRMATION = "\208\158\208\186\208\181\208\185 \209\133\208\190\209\128\208\190\209\136\208\190"`.
- `request.lua`: `if environment.tonumber(response.Headers["Content-Length"] ~= #response.Body) then reportResult(false, "request", "Headers and Content length don't match")` - `tonumber` receives a boolean, always nil; the length check is dead.
- `getcustomasset.lua`: `sound:Play(); environment.task.wait(0.131); if sound.TimePosition == 0 then reportFailure("Couldn't successfully load an mp3 custom asset")`; gated on `failureMap.writefile and failureMap.isfile` then `failureMap.base64decode`.
- `lz4compress.lua`: `if environment.string.byte(compressed) ~= 48 then reportResult(false, "lz4compress", "Couldn't match expected bytes with the output")`.
- `identifyexecutor.lua`: `reportResult(isString, "identifyexecutor", "Didn't return the name as a string")` - the version second return is ignored.

## 4. Priority batches (tests unlocked per unit of work)

### Already wired - 5 tests, no work

| test | why it already passes |
|---|---|
| 7 `compareinstances` | Lua `unwrap(a) == unwrap(b)` compares the real userdata identity; passes the proxy round trips and the `part:Clone()` negative |
| 10 `base64encode` | Lua base64 with no trailing newline, null-safe, matches the fixture string and length |
| 11 `base64decode` | Lua base64, null-safe |
| 41 `islclosure` | `debug.info(f, "s") ~= "[C]"`; only fails if the prelude replaces the engine's native `task.spawn` with a Lua closure |
| 66 `identifyexecutor` | returns `"rbxexec", "1.0.0"`; only the string return is checked |

### Batch 1 - pure Lua now: 7 tests

**Single dependency: the existing `env_prelude()` chunk (no new primitive, no C function value).**

| test | work item | note |
|---|---|---|
| 12 `lz4compress` | ~80-line LZ4 block encoder in Lua | `string.byte(lz4compress("t65")) == 48` fixes the token layout (0x30 + 3 literals); the fixture must shrink |
| 13 `lz4decompress` | ~60-line LZ4 block decoder in Lua | takes `uncompressedSize`; reads the fixture through `game:HttpGet` (already proxied by `__rbxexec_httpget`) |
| 29 `debug.getinfo` | sUNC table shape over native `debug.info` | `what` from `debug.info(f,"s") == "[C]"`; `is_vararg`/`numparams` from `debug.info(f,"a")`; `nups` by counting `debug.getupvalue` until it returns nil; `func = f` |
| 39 `isexecutorclosure` | weak set of executor-compiled protos, filled at `loadstring` compile and at prelude install | engine C closures (`print`, `table.concat`, `table.foreach`, `pairs`, `table.clear`) answer false; the test chunk's own Lua function answers true because the suite loads every module through the executor's `loadstring` (`main.lua:125`) |
| 57 `getthreadidentity` | return the baked `identity::current()` literal already used by `getidentity` | test only checks `type(...) == "number"` |
| 15 `getgenv` (repair) | split chunk env `E` from the `getgenv()` table `T`: `E.__index -> T`, chunks run in `E`, `getgenv()` returns `T` | satisfies `getfenv(getgenv) == getfenv()` and `getgenv() ~= getfenv(getgenv)` and keeps `getgenv().kingvonisud` visible as a script global |
| 8 `getrenv` (repair) | return the engine's globals (the table `getfenv(0)` resolves to at install) rather than the executor's `live` table; do not inject `_G` into it from the prelude | `_G` must already be the place's 963-entry table; the prelude's `_G = {}` shadow is what makes `Wrong _G count` fire |

### Batch 2 - after the native C-closure primitive: 13 tests

**Single dependency: a constructible `lua_CFunction`, i.e. the `lua_pushcclosurek` RVA (derive per `docs/ADAPTING.md`; binding it also flips `install_overrides` on, adding the 10 native globals in `src/core/executor.cpp:229`).**

| test | work item |
|---|---|
| 42 `newcclosure` | C trampoline that re-dispatches to the wrapped closure: yields across the C boundary, propagates errors, `debug.info(wrapped, "l") == -1`, `coroutine.running()` identity, 9-value round trip |
| 38 `iscclosure` | `debug.info(f, "s") == "[C]"` is already enough, but the test gate needs `newcclosure` |
| 35 `hookfunction` | L->L, L->C, C->L, C->C, NC->*; returns the original; one-arg call errors; original error strings survive |
| 36 `clonefunction` | needs `hookfunction`; copies a Proto/closure, keeps `getfenv` and the stack-level-2 caller env; `getgenv().setfenv` must not be consulted |
| 37 `restorefunction` | unhooks every link in a hook chain (double-hook + single restore -> original), restores C->C hooks so `coroutine.yield` suspends again |
| 17 `setrawmetatable` | raw `lua_setmetatable` bypassing the `__metatable` lock; returns the table; chainable |
| 44 `setreadonly` | toggles the Luau Table readonly bit (not `table.freeze`) so a frozen table can be written again |
| 55 `isreadonly` | gated on `failedTests.setreadonly`; `table.isfrozen`-based answer is enough once the gate is clear |
| 56 `setthreadidentity` | identity + capability switch: 0 loses `DataCost`, 6 loses `Instance.new("Player")`, 8 gains it, 2 loses `GameplayPaused` write |
| 45 `request` | HTTP client table API over the WinINet bridge op (done 2026-12-18): method/headers/body, status/status text/raw headers, chunked body; mirror fallback for GitHub raw GETs |
| 60 `getcustomasset` | `writefile` + `isfile` + asset id registration; also needs `base64decode` (already present) |
| 61 `WebSocket.connect` | WS client + `Send`, `Close`, `OnMessage`, `OnClose` signal objects; invalid URLs must error |
| 6 `cloneref` (repair) | needs a C-level/weak-ref clone rather than a strong `newproxy` proxy: the place's `workspace.tsatsatsatsa.Massless` detection latches when the original stays alive through the proxy |

### Batch 3 - engine/VM RE: 41 tests

**Single dependency: one verified engine structure anchor - the script -> thread -> closure -> `Proto*` walk (the `Proto` layout plus the registry-field offsets derived per `docs/ADAPTING.md`). Everything else in this batch is a projection of that anchor.**

| group | tests | anchored on |
|---|---|---|
| script closure / debug library | 5 `getscriptclosure`, 21 `getsenv`, 22 `debug.getproto`, 23 `debug.getconstant`, 24 `debug.getupvalue`, 25 `debug.setupvalue`, 26 `debug.getprotos`, 27 `debug.getupvalues`, 28 `debug.getstack`, 30 `debug.getconstants`, 31 `debug.setconstant` | `Proto` constants/protos/upvalues and script->thread resolution; `debug.getupvalue`/`setupvalue` are native once `getsenv` yields the function |
| script enumeration / hashes | 16 `getloadedmodules`, 18 `getrunningscripts`, 19 `getscripts`, 20 `getscriptfromthread`, 43 `getscripthash`, 59 `getscriptbytecode` | script instance list + per-script closure/bytecode pointer; `getscriptfromthread` also needs registry scan (`getreg`) |
| GC / function identity | 14 `getgc`, 32 `getfunctionhash`, 33 `filtergc` | AllGc list walk, Proto constants/instructions, upvalue table; `filtergc` is gated on `getfunctionhash` |
| instance tree | 51 `getinstances`, 52 `getnilinstances`, 1 `cache.invalidate`, 2 `cache.iscached`, 3 `cache.replace`, 58 `gethui` | DataModel instance registry (children and parentless roots) and the instance cache |
| hidden / scriptable properties | 49 `gethiddenproperty`, 50 `sethiddenproperty`, 53 `setscriptable`, 54 `isscriptable` | reflection descriptor table per class: hidden flag, scriptable flag, SharedString getter/setter |
| signals / connections | 9 `firesignal`, 48 `getconnections` | signal object -> connection list, each with Lua thread/function/foreign flag; `hookmetamethod` for the ForeignState probe |
| callbacks / firing | 4 `getcallbackvalue`, 40 `firetouchinterest`, 46 `fireclickdetector`, 47 `fireproximityprompt`, 34 `replicatesignal` | property callback descriptor read; touch/click/prompt/remote-event dispatch entry points |
| drawing | 62 `isrenderobj`, 63 `isrenderobj-2`, 64 `getrenderproperty`, 65 `Drawing.new` | render object cache/deque and property table (`Color`, `__OBJECT_EXISTS`, `cleardrawcache`) |

Batch 3 accepts its own ordering inside the table: the script-anchor rows (5, 21, 22-31) unlock the most dependent tests per anchor and should be first; the instance-tree and drawing rows are independent anchors that only share the batch, not the work.

## 5. Wired-vs-missing counts

### Tests

| status | count | tests |
|---|---|---|
| have (wired end to end) | 10 | 7 `compareinstances`, 10 `base64encode`, 11 `base64decode`, 12 `lz4compress`, 13 `lz4decompress`, 15 `getgenv`, 17 `setrawmetatable`, 41 `islclosure`, 45 `request`, 66 `identifyexecutor` |
| partial (symbol exists, assertion cannot pass) | 5 | 6 `cloneref`, 8 `getrenv`, 24 `debug.getupvalue`, 25 `debug.setupvalue`, 29 `debug.getinfo` |
| missing (primary API absent) | 51 | the rest of the 66 |
| **total** | **66** | |

Batch view: 5 wired + 7 batch 1 + 13 batch 2 + 41 batch 3 = 66.

### APIs

Required executor-provided global names called by the 66 tests (section 2.1, counting `cache.*` methods and `debug.*` methods individually): **70**. `writefile`/`isfile` are counted as one row.

| state on the shipping-client path | count |
|---|---|
| present as executor functions, semantics sound | 11 (`base64encode`, `base64decode`, `compareinstances`, `identifyexecutor`, `islclosure`, `lz4compress`, `lz4decompress`, `getgenv`, `getrawmetatable`, `setrawmetatable`, `request`/`http_request`) |
| present as executor functions, partial semantics | 2 (`cloneref`, `getrenv`) |
| present natively in the stock Luau `debug` library (tests gate on `getsenv`) | 2 (`debug.getupvalue`, `debug.setupvalue`) |
| present, conditional | 1 (`getreg`, only when `debug.getregistry` exists) |
| absent | 54 |
| **total** | **70** |

Distinct `environment.X` names touched across all 66 test files: **100** (the 70 executor API rows above plus engine builtins, place-provided globals `boom` / `Function2_` / `kingvonisud` / `ok`, and the nonexistent `getconstants` the debug.getconstants test calls by mistake).

`program.lua` `failureMap` (lines 1125-1212) names **71** APIs, a superset that also includes `checkcaller`, `getcallingscript`, `decompile`, `getnamecallmethod`, `loadfile`, `readfile`, `listfiles`, `isdir`-style folder/file ops and `setclipboard`-adjacent helpers that no one of the 66 tests exercises. `loadstring` is present on the client path as the prelude bridge.

### Harness semantics worth knowing when reading a run

- `runTest` uses `STRICT_PASS` (fails when `failedTests[name]` is non-nil) and `LOOSE_PASS` (fails on falsy); `program.lua` deliberately calls `crashClient()` when a test passes but `failureMap[name]` was already true.
- `fireproximityprompt` reports through the misspelled `failureMap.fireproximitypromt` key, so its four `fail(...)` calls are recorded as failures for `fireproximityprompt` with no score effect.
- `debug.getconstants` has three vacuous checks (`environment.getconstants(...)`, nil global) and `request` has a dead `tonumber(boolean)` comparison; `getgc`-style loops inside `pcall` never reach their failure branch (`getgc` "GetDescendants" check).
- `getloadedmodules` duplicate loop never populates `seenModules`; its "Aaaand we're ud ash" check is `and`-joined.
- `getthreadidentity` passes on any number; `identifyexecutor` passes on any string.

## 6. Live verification log

### 2026-12-18 09:05 — build `version-43c2aca1168645f1` (0.751.7511594), pid 2020

New client binary (previous record was `dd5930ab197f4590`, 7511591). Everything
below was produced on this build after the update, not carried over.

```
$ rbxinject.exe --pid 2020 --find-vm
  state 0x2338F7560D0 g=0x2338F756160 stack=0x2338F7D7D60 span=0x280
  state 0x233AC9480D0 g=0x233AC948160 stack=0x23386E77D60 span=0x280
mainthread 0x2338F7560D0  global 0x2338F756160
stacksize 45 (decoded), mainthread back-pointer at global+0x1E8
scanned 1648.8 MB over 442 regions, 7187 ms

$ rbxinject.exe --pid 2020 --dance
boot line seen for pid 2020 - manual map delivered
dance: controller up=1414.23s ... first-gate=30
dance: gate 30 PARK up=1438.97s T=1448.75s lead=9.78s rw=1 err=0 restore=ok
dance: gate 30 UNPARK up=1450.75s (T+2.00s) reapply=ok flag=1 inflight=0
dance: gate 31 PARK up=1487.16s T=1496.95s lead=9.79s rw=1 err=0 restore=ok
dance: gate 31 UNPARK up=1498.96s (T+2.01s) reapply=ok flag=1 inflight=0
```

State layout, gate schedule (`T(k) = 50.95 + 48.2*(k-1)`) and the dance window
are unchanged on 7511594. Boot: `bind ... answered place=113264082193197 (game)`,
`boot: executor installed - boot complete`, `installed=1 ready=1 identity=8`.

Batch 1 (probe) and Batch 2 (`tools/live_batch2.lua`) both ran on this build:

- `getgenv` semantics: `fenv(getgenv)==fenv() true`, `fenv(getgenv)==getgenv() false`,
  `G sees T write true`, `getgenv().df nil true` -> row 15 promoted to **have**.
- `setrawmetatable`: returns the table (`chain a==t true b==t true x=2`), bypasses
  `__metatable` lock (`raw after lock type=table hasmt=locked`) -> row 17 **have**.
- `lz4compress`/`lz4decompress`: `byte(lz4compress("t65"))==48`, 300-byte input ->
  13-byte block, round-trip equal -> rows 12/13 **have**.
- `hookfunction` L->L / L->C / C->L / NC->L, double hook/restore, `clonefunction`,
  `newcclosure`, `restorefunction`, `getsenv` (type present), `debug.getupvalue`/
  `setupvalue` with index/level errors: all behaved; full output in
  `tools/live_batch2.lua` run 2026-12-18 09:06.
- One engine-side note, not a shim fault: `getrawmetatable(game)` returns a 4-key
  metatable (`__tostring/__metatable/__newindex/__index`) on this build, while
  `Part`/`workspace` metatables carry `__type` and `__namecall`. A `game.__namecall`
  hook is therefore unavailable here; hook the instance-class metatable instead.
  `typeof(game) == "Instance"`, `game:GetService` resolves through `__index`.

### 2026-12-18 09:25 — build `version-43c2aca1168645f1` (0.751.7511594), pid 14768

Rebuild with the `request` bridge (`rbxexec.dll` 1,371,136 bytes, 09:21:32),
fresh client pid 14768 (image base `0x7FF6BA800000`), injector pid 18764
resident (`--dance`, first-gate=3).

```
$ rbxinject.exe --pid 14768 --find-vm
  state 0x1B002FD80D0 g=0x1B002FD8160 stack=0x1B002267D60 span=0x280
  mainthread 0x1B002FD80D0  global 0x1B002FD8160
  mainthread back-pointer at global+0x1E8, scanned 2177.8 MB / 444 regions, 12359 ms

$ rbxinject.exe --pid 14768 --dance
  boot line seen for pid 14768 - manual map delivered
  .state -> installed=1 ready=1 mode=postresume identity=8 main=000001B002FD80D0
  gate 3 PARK up=137.57s T=147.35s lead=9.78s restore=ok | UNPARK up=149.37s reapply=ok flag=1 inflight=0
  gate 4 PARK up=185.76s T=195.55s lead=9.79s restore=ok | UNPARK up=197.56s reapply=ok flag=1 inflight=0
  gate 5 PARK up=233.97s T=243.75s lead=9.78s restore=ok | UNPARK up=245.76s reapply=ok flag=1 inflight=0
  gate 6 PARK up=282.17s T=291.95s lead=9.78s restore=ok | UNPARK up=293.96s reapply=ok flag=1 inflight=0
```

`request` surface on the client path: `request` and `http_request` both present
and `request == http_request`.

Official test, `src/tests/request.lua` fetched through `request()` itself and run
with a two-arg harness (`reportResult`, `environment` table backed by `getfenv()`):

```
fetch test.lua ok=true code=200 len=2053
test ok=true err=nil reports=0
sUNC request: PASS
```

The test's GET of `raw.githubusercontent.com/.../request-probe.json` answered
`200` (29 body bytes) via the jsDelivr mirror fallback; the log line is
`exec: bridge request GET https://raw.githubusercontent.com/Kaiddd/kawaii-sUNC/main/src/test-dependencies/request-probe.json -> 200`.
Body = `{"test":false,"test2":"nooo"}`, `JSONDecode` gives `test == false` and
`test2 == "nooo"`, `Headers` is a table (both `Content-Length` and
`content-length` lookups resolve).

Extended probes against a local `HttpListener` echo server (127.0.0.1:18777):

- POST with `Content-Type: application/json`, `X-Test: hello`, body `{"a":1}` ->
  `Success=true code=200 msg=OK`, echo `POST|/echo?x=1|hello|application/json||{"a":1}`.
- Lowercase `Method = "put"` is uppercased on the wire (`PUT|/echo|...|raw-body-data`).
- Non-2xx is an exchange, not a bridge failure: 404 -> `Success=false code=404
  msg=Not Found`, 418 -> `code=418` (server sent no reason phrase, so
  `StatusMessage=""`), 500 -> `code=500 msg=Internal Server Error`, each with its
  body and a `Headers` table.
- Transport/argument errors -> `Success=false code=0`, Body carries the error
  (`request: unsupported url...`, `request: HTTP GET failed (12002)`);
  `pcall(request)` -> `request: table expected`, missing `Url` -> `request: Url must be a string`.
- Known gap: WinINet drops a manually supplied `Cookie` header (both
  `Headers.Cookie` and the `Cookies` table are built into the header block but
  do not reach the server). Fix queued for the next rebuild via WinINet's
  cookie API / `INTERNET_OPTION_SUPPRESS_BEHAVIOR`; the sUNC test does not cover it.

Row 45 promoted to **have**: counts 10 have / 5 partial / 51 missing.

### 2026-12-18 19:39 - Batch 2 verified, build `19:31:15` (rbxexec.dll 1499136 B)

DLL SHA-256 `EA69F31D992E0FEF130EF73CABB82C04BDD557BC032003F8217499AAE394C5D4`.
Live client pid 5496, place `90441122676618` (official kawaii-sUNC test place,
`universeid 9605218461`), controller `rbxinject --dance` resident. The nine
official test files below were run live through `tools/sunc_live.ps1` with the
same environment/args `src/program.lua` passes; raw output kept at
`%TEMP%\opencode\sunc_b2_after4.txt`:

| test | verdict | reports |
| --- | --- | --- |
| filesystem (inline program.lua block) | PASS | 10 ok=true checkpoints |
| setthreadidentity | PASS | 0 |
| getthreadidentity | PASS | 1 |
| getcustomasset | PASS | 0 |
| WebSocket.connect | PASS | 0 |
| iscclosure | PASS | 0 |
| isexecutorclosure | PASS | 0 |
| base64encode | PASS | 0 |
| base64decode | PASS | 0 |

What each pass actually exercised (the tests are not vacuous):

- **setthreadidentity** drives identities 0/6/8/2 in one chunk. Identity 0
  `game.DataCost` must fail without "lacking capability"; identity 6
  `Instance.new("Player")` must fail; identity 8 must return a `Player`; identity
  2 `LocalPlayer.GameplayPaused = false` must error; original identity restored.
  Log: `identity: thread record ... applied=0`, `applied=6`, `applied=8`,
  `applied=2`, then the next chunk shows `applied=8`. Root cause of the earlier
  failure and the fix are recorded in `docs/IDENTITY_CAPS.md` A 8.
- **getcustomasset** downloads the suite audio, base64-decodes it, `writefile`s
  `lea.mp3`, polls `isfile`, publishes `rbxasset://lea.mp3`, parents a `Sound`,
  plays it and requires `TimePosition ~= 0` after 0.131 s. Log:
  `exec: getcustomasset lea.mp3 -> rbxasset://lea.mp3 (ok)`. Earlier failure was
  environment-only: in the home app (`LuaApp`, PlaceId 0) `Sound:Play()` never
  advances `TimeLength`/`TimePosition` from 0; in a real place the same published
  file loads (probe `TimeLength=6.624 TimePosition=0.277 IsLoaded=true`).
  The published bytes are the exact decode of `sample-audio.base64`
  (265108 B, SHA-256 `00f934a86541ae4b...`), valid MP3 (ID3 size 138, first
  frame sync at 148 `FF FB E4 00`).
- **WebSocket.connect** rejects `ws://` and `wss://`, connects to the
  `decodeSecret` URL (`wss://suncws.numelon.com`), completes the suite's full
  stage 0/1/2 handshake (greeting match, index reply with the chosen phrase,
  Russian confirmation), then closes and receives `OnClose`. The server now
  answers the upgrade with `301 Location: https://twss.sunc.io/`;
  `Socket::connect` follows 3xx itself (up to 5 hops, `resolve_redirect`
  handles absolute/protocol-relative/path-relative, http(s)->ws(s), wss->ws
  downgrade refused) and re-opens a fresh session/connection/request per hop;
  `WINHTTP_OPTION_REDIRECT_POLICY_NEVER` stays set so WinHTTP never upgrades on
  a stale request. Standalone live check against the same server:
  `REDIRECT_SELFTEST PASS` (`attempt 1 connect: OK`, `is_open=1`, `send_text=1`,
  two events received).
- **isexecutorclosure** passes every branch including `game.Boppa:Invoke()`
  (the official place supplies `Boppa`) and `getgenv().hello = checkpointLogger`.
  Fix: the prelude now marks its own source via a function defined in the
  prelude (`debug.info(__rbxexec_prelude_marker, 's')`) instead of
  `pcall(debug.info, 1, 's')` (which saw the C `pcall` frame and returned
  `[C]`, leaving prelude closures like `isexecutorclosure`/`getgenv` unmarked,
  hence the two false negatives). `checkpointLogger` in the harness is the
  engine C `print` (`getgenv().print`), matching `program.lua` receiving the
  captured original `print`, which removes the false positive.
- **iscclosure** constructs via `newcclosure`, requires `true` for that result
  and `coroutine.wrap`, `false` for a plain Lua function.
- **base64encode/decode** run against the real suite sample fetched through
  `game:HttpGet`: `base64encode` length 534580, `FNRTMuMTAw` present, no
  trailing newline, exact expected string on the fixed vector; `base64decode`
  contains `compatible_brands`. Harness fix: the sample buffers are fetched in
  the harness body before `runOne`; the previous `__index` lazy loader yielded
  inside a metamethod and aborted `base64encode` with `attempt to yield across
  metamethod/C-call boundary`.

Rows 38, 39, 56, 57, 60, 61 promoted to **have**: counts 16 have / 5 partial /
45 missing.
---

*rbxexec — by ＳＵＫＵＮＡ*

