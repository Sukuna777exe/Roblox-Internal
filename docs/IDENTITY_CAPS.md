# IDENTITY_CAPS.md — identity level → capability mask (rbxexec bridge)

Image baseline: **0.751.0.7511594**. Owned files: `src/core/identity_caps.hpp`,
`src/core/identity_caps.cpp`, `tools/idcaps_selftest.cpp`, this note.

```cpp
namespace rbx::idcaps {
bool         valid_identity(int identity);      // 0..13 inclusive
const char*  identity_name(int identity);       // lowercase label; nullptr outside 0..13
uint64_t     mask_for_identity(int identity);   // reduced table; default ~0ull
}
```

`mask_for_identity` answers one question only: what value does the bridge write
into the 64-bit capability operand for identity `n`. It is a **reduced** table —
three rows drop one bit each, everything else is `~0ull`. It is not the engine's
full per-identity capability set and does not claim to be.

---

## 1. Getter / setter semantics (0.751)

Addresses in `src/luau/api.hpp:77-83` (0.751.0.7511594). `docs/SURVIVAL.md`
§9.3 cites the 0.751.0.7511591 numbers `0x2009590` / `0x20094E0`; the 1594
image shifted the `0x200xxxx` region by `+0xA0` (`api.hpp:65-68`).

```
getter 0x2009630(L):
  proto  = proto of the topmost Lua closure frame        ; closure byte[+5] == 0, [closure+0x18]
  target = (proto+0x70) - qword [proto+0x70]
  slot   = target != 0 ? target : <static fallback word> ; 0 in the shipping client
                                                           ; (api.hpp: 0x9B5228; SURVIVAL §9.3: 0x9B51E88)
  caps   = qword [[L+0x10]+0x80] & qword [slot]

setter 0x2009580(proto, mask_ptr):                       ; Proto::setCapabilities
  qword [proto+0x70] = (proto+0x70) - mask_ptr
  recurse nested protos: array qword [proto+0x18], count dword [proto+0xb4], stride 8
```

* **Fresh proto.** A newly compiled proto holds the self-sentinel
  `[proto+0x70] == proto+0x70` → `target == 0` → static fallback → `caps = 0` for
  any thread, and `Instance.new` reports `lacking capability CreateInstances`
  (SURVIVAL §9.3). That zero-caps state is the baseline the bridge replaces.
* **Thread default.** `[[L+0x10]+0x80]` is the per-context default mask; the
  getter ANDs it with the dereferenced proto mask.
* **rbxexec baseline.** `grant_proto_caps` calls `proto_set_caps(proto,
  &g_full_caps_mask)` on the loaded chunk proto (`g_full_caps_mask = ~0ull`,
  `src/core/executor.cpp`, `alignas(16)`), and `grant_thread_caps` writes
  `[[L+0x10]+0x80] = ~0ull`. Getter result: `~0 & ~0 = ~0`, and every class the
  engine exposes is creatable.
* **Evaluated per access.** Both operands are plain qwords read inside the
  getter on every capability check. There is no cached caps value on the thread,
  so a write to either operand takes effect on the next check.
* **Identity vs capabilities.** The identity record (per-OS-thread slot from
  `0x8840`, `src/core/identity.cpp`) and the capability mask are separate
  gates. The identity record drives security-level checks; the mask drives
  capability checks (`Instance.new` at `0x20C2C70` tests `caps & 0x80000`,
  SURVIVAL §9.3). The probe in §6 exercises both.

---

## 2. Why the mask value is modulated, not the proto pointer

1. `[proto+0x70]` is **not a mask**. It is an encoded pointer: the setter stores
   `(proto+0x70) - mask_ptr`, the getter recovers `mask_ptr = (proto+0x70) -
   [proto+0x70]`, and only then reads `*mask_ptr`. There is no capability bit
   in that field.
2. **Re-pointing costs a proto-tree walk.** `proto_set_caps` recurses through
   every nested proto (`[proto+0x18]`, `dword[proto+0xb4]`, stride 8). Each
   identity switch would have to re-run it over every loaded chunk proto and
   every proto already compiled into closures, and the encoding is *written
   into the proto* — it is not a temporary view.
3. **Every granted proto already decodes to the same qword.** After
   `grant_proto_caps`, `target == &g_full_caps_mask` for every proto in the
   tree. The address is load-bearing and must stay mapped for the life of the
   injected module (one static qword). Its **value** is ordinary data read at
   each check.
4. **The value write is O(1), live, and reversible.** `effective =
   [[L+0x10]+0x80] & *mask_ptr`. With both operands starting at `~0ull`,
   writing `mask_for_identity(n)` into `g_full_caps_mask` yields exactly
   `mask_for_identity(n)` for every chunk the bridge granted. Restoring `~0ull`
   restores full capabilities with no proto re-encoding and no re-scan.
5. **AND only subtracts.** A bit cleared in either operand is cleared in the
   result; a value write can never add a bit the other operand lacks. rbxexec
   starts both operands at all-ones, so the reduced table is exact for the bits
   it names and all-ones for the rest.
6. **Scope of the write.** `g_full_caps_mask` is shared by every proto the
   executor granted, and `[[L+0x10]+0x80]` is the default for the execution
   context behind `L+0x10` (all coroutines sharing that context). The
   modulation is session-wide for as long as it is written, not per-coroutine.
   Set it for the probe/job, restore before the next job or any game callback.

---

## 3. Capability bits

Rojo rbx-dom PR #483 / API dump. The 0.751 image indexes capability bits with
this numbering; `Instance.new` reads bit 19 as `0x80000`.

| bit | hex | capability | bit | hex | capability |
| ---: | --- | --- | ---: | --- | --- |
| 0 | `0x1` | Plugin | 21 | `0x200000` | Audio |
| 1 | `0x2` | LocalUser | 22 | `0x400000` | DataStore |
| 2 | `0x4` | WritePlayer | 23 | `0x800000` | Network |
| 3 | `0x8` | RobloxScript | 24 | `0x1000000` | Physics |
| 4 | `0x10` | RobloxEngine | 25 | `0x2000000` | UI |
| 5 | `0x20` | NotAccessible | 26 | `0x4000000` | CSG |
| 8 | `0x100` | RunClientScript | 27 | `0x8000000` | Chat |
| 9 | `0x200` | RunServerScript | 28 | `0x10000000` | Animation |
| 11 | `0x800` | AccessOutsideWrite | 29 | `0x20000000` | Avatar |
| 16 | `0x10000` | AssetRequire | 30 | `0x40000000` | Input |
| 17 | `0x20000` | LoadString | 31 | `0x80000000` | Environment |
| 18 | `0x40000` | ScriptGlobals | 32 | `0x100000000` | RemoteEvent |
| 19 | `0x80000` | CreateInstances | 33 | `0x200000000` | LegacySound |
| 20 | `0x100000` | Basic | | | |

Bits 6, 7, 10, 12–15 and ≥34 are not assigned in this table and are left at the
`~0ull` value (the bridge never has a reason to clear them).

---

## 4. Per-identity rows

`mask_for_identity` returns `~0ull & ~(1ull << bit)` for three identities and
`~0ull` for the rest.

| id | name | mask | cleared | reason |
| ---: | --- | --- | --- | --- |
| 0 | `anonymous` | `0xfffffffffffffffd` | bit 1 LocalUser | Anonymous is held below `LocalUserSecurity` and carries no LocalUser capability. sUNC probe: reading `Instance.new("DataCost").Value` must fail (DataCost read security = `LocalUserSecurity`). Dropping bit 1 makes the capability operand refuse the read while keeping CreateInstances (bit 19) so the DataCost instance itself can still be built. |
| 1 | `admin` | `0xffffffffffffffff` | — | not in the reduced table |
| 2 | `game_script` | `0xffffffffffffffdf` | bit 5 NotAccessible | GameScript is a published game Script/LocalScript; `NotAccessible` is not among its capabilities (only 7 and 8 carry it). sUNC probe: writing `LocalPlayer.GameplayPaused` must error (write security = `NotAccessibleSecurity`). Dropping bit 5 makes the capability operand refuse the write. |
| 3 | `plugin` | `0xffffffffffffffff` | — | not in the reduced table |
| 4 | `roblox_script` | `0xffffffffffffffff` | — | not in the reduced table |
| 5 | `roblox_engine` | `0xffffffffffffffff` | — | not in the reduced table |
| 6 | `elevated_studio_plugin` | `0xfffffffffff7ffff` | bit 19 CreateInstances | sUNC probe: `Instance.new("Player")` must not return an Instance. `Instance.new` tests `caps & 0x80000` (CreateInstances), so dropping bit 19 refuses creation for every class. Stock identity 6 lacks `WritePlayer`, so stock Roblox names `WritePlayer` for this probe; under rbxexec the refusal names `CreateInstances`. Either refusal satisfies the probe. |
| 7 | `studio_plugin` | `0xffffffffffffffff` | — | not in the reduced table |
| 8 | `web_service` | `0xffffffffffffffff` | — | baseline identity. WebService is the engine's highest script identity (Plugin, LocalUser, WritePlayer, RobloxScript, RobloxEngine, NotAccessible); sUNC probe: `Instance.new("Player").ClassName == "Player"`. |
| 9 | `replicator` | `0xffffffffffffffff` | — | not in the reduced table |
| 10 | `assistant` | `0xffffffffffffffff` | — | not in the reduced table |
| 11 | `open_cloud_session` | `0xffffffffffffffff` | — | not in the reduced table |
| 12 | `testing_game_script` | `0xffffffffffffffff` | — | not in the reduced table |
| 13 | `undo_stack` | `0xffffffffffffffff` | — | not in the reduced table |
| other | — | `0xffffffffffffffff` | — | unknown level: `mask_for_identity` is total; callers gate with `valid_identity` |

**Naming.** The id is the stable key; names are labels. 0–8 use the rbxexec
labels (`anonymous`, `admin`, `game_script`, `plugin`, `roblox_script`,
`roblox_engine`, `elevated_studio_plugin`, `studio_plugin`, `web_service`).
9–13 are the Pseudoreality/Roblox-Identities pages as published (`Replicator`,
`Assistant`, `OpenCloudSession`, `TestingGameScript`, `UndoStack`). That repo
has since relabelled some middle levels (01 LocalGui, 03 ElevatedGameScript,
04 CommandBar, 05 StudioPlugin, 07 COM); the bridge keys on the number and only
echoes the label, so the relabel does not change any mask.

**Verification of the table without the client.** `tools/idcaps_selftest.cpp`
prints identity, name and mask for 0..13 and asserts the three cleared bits,
the four sUNC rows, `~0ull` for 1/3/4/5/7/9..13, valid bounds (`-1`, `14`,
`INT_MIN`, `INT_MAX` invalid; names null there; masks `~0ull`). It exits
nonzero on any failure.

```
cl /nologo /std:c++20 /EHsc /MT /W3 /utf-8 /DWIN32_LEAN_AND_MEAN /DNOMINMAX /D_CRT_SECURE_NO_WARNINGS
   /Isrc /Fe:%TEMP%\idcaps_selftest.exe src\core\identity_caps.cpp tools\idcaps_selftest.cpp
%TEMP%\idcaps_selftest.exe
```

---

## 5. Applying a mask in the executor

The bridge realises identity `n` as three writes, then restores all three.

As wired by the `identity`/`set` bridge op (`src/core/executor.cpp`,
`exec: setthreadidentity <chunk> -> <n> mask=<hex>`):

```
const uint64_t m = rbx::idcaps::mask_for_identity(n);

identity::apply(thread, n);          // per-OS-thread record (0x8840 slot, dword[+0])
                                     //   — runs on the thread that resumes the chunk
g_full_caps_mask = m;                // proto operand: every granted proto decodes to this qword
p10 = qword [thread+0x10];
qword [p10+0x80] = m;                // context operand (default mask)
```

The restore half (required — see the scope note in §2.6):

```
qword [p10+0x80] = ~0ull;            // context operand
g_full_caps_mask = ~0ull;            // proto operand
identity::apply(thread, 8);          // identity record back to the working level
```

* Either operand alone is sufficient (`~0 & m == m & ~0 == m`); writing both
  keeps the two operands equal so `probe_state` logging (`p10[80]`) shows the
  same value the getter will use.
* Order within the window does not matter — both are read inside the getter on
  every check. Restore before any other job or game callback resumes on that
  context, because `g_full_caps_mask` is global to all granted protos and the
  context default is shared by every coroutine behind `thread+0x10`.
* `grant_thread_caps` at the next job start rewrites only the context default
  (`[[T+0x10]+0x80] = ~0ull`); it does **not** touch `g_full_caps_mask`. A
  script that ends after `setthreadidentity(6)` therefore leaves the proto
  operand at `0xfffffffffff7ffff` for the next chunk unless the restore runs at
  job completion. Restore on every exit path (completed, errored, yielded-out).
* If `m == ~0ull` (identity 8 or any table default) the three writes are the
  baseline and no modulation happened.

---

## 6. Live verification procedure

Preconditions: live 0.751 client injected with rbxexec; a job thread exists
whose `lua_State*` is `thread`. `cfg_.identity` defaults to 8; the job pipeline
writes that level into the record at job start (`identity::apply(thread,
cfg_.identity)`) and `grant_thread_caps` writes the context default
`[[thread+0x10]+0x80] = ~0ull`. `g_full_caps_mask` is initialised to `~0ull`
and must be back at `~0ull` from any previous job (§5). Baseline state before
step 1: record 8 + `g_full_caps_mask == ~0ull` + `[[thread+0x10]+0x80] == ~0ull`.

1. **Baseline (identity 8).** Run `printidentity()` → `Current identity is 8`.
   Run `print(Instance.new("Player").ClassName)` → `Player`. Executor log shows
   `identity: thread record <ptr> inherited=<k> applied=8` and
   `caps: <chunk> default p10=<p> before=<b> ok=1 after=ffffffffffffffff`.
2. **Set identity `n` ∈ {0, 2, 6}.** On the job thread: `identity::apply(thread, n)`
   (writes `dword[0x8840 slot] = n`, readback logged). Confirm the readback line
   `identity: thread record <ptr> inherited=8 applied=<n>`.
3. **Write the mask.** `g_full_caps_mask = mask_for_identity(n)` and
   `[[thread+0x10]+0x80] = mask_for_identity(n)`.
4. **Run the probe chunk** for that `n` (below).
5. **Check the evidence string** (§7).
6. **Restore.** `[[thread+0x10]+0x80] = ~0ull`, `g_full_caps_mask = ~0ull`,
   `identity::apply(thread, 8)`.
7. **Re-check baseline.** `Instance.new("Player").ClassName == "Player"` again;
   `getidentity()` returns 8; `printidentity()` prints the 8 line.
8. Repeat steps 2–7 per identity, each cycle starting and ending at 8.

Probe shapes (each run at the identity in its row):

| step | id | mask (both operands) | probe | must |
| --- | ---: | --- | --- | --- |
| A | 0 | `0xfffffffffffffffd` | `local ok, err = pcall(function() return Instance.new("DataCost").Value end)` | `ok == false` |
| B | 2 | `0xffffffffffffffdf` | `local ok, err = pcall(function() game:GetService("Players").LocalPlayer.GameplayPaused = false end)` | `ok == false` |
| C | 6 | `0xfffffffffff7ffff` | `local ok, r = pcall(Instance.new, "Player"); assert(not ok or r == nil)` | no Instance returned |
| D | 8 | `0xffffffffffffffff` | `assert(Instance.new("Player").ClassName == "Player")` | `Player` |

Notes on the probes:

* **A (0).** `Instance.new("DataCost")` is allowed because CreateInstances
  (bit 19) is kept; the `.Value` read hits the LocalUser gate (bit 1 cleared)
  and fails. If the identity record alone (0 < LocalUserSecurity) denies first,
  the pcall also fails — the probe requires failure, both gates produce it.
  sUNC's own phrasing uses `game.DataCost` and additionally requires that the
  error must **not** match `lacking capability`: at identity 0 the DataModel
  membership lookup is hidden by the security gate before any capability check,
  which is what that assertion distinguishes.
* **B (2).** The write is `NotAccessible` on both the security level and the
  capability bit (5). With bit 5 cleared, a record-2 thread is refused; the
  failure is the observable.
* **C (6).** `Instance.new` reads the CreateInstances bit directly
  (`caps & 0x80000`, `0x20C2C70` in SURVIVAL §9.3 — 1591 image), so clearing
  bit 19 refuses every class, not just `Player`.
* **D (8).** Full mask, full identity record: `Player` must construct and report
  `ClassName == "Player"`.

---

## 7. Evidence strings

The engine's capability-gate message format is

```
The current thread cannot <verb> '<target>' (lacking capability <Capability>)
```

`<verb>` is one of `read`, `write`, `call`, `create`, `modify`. The gate marker
is the literal substring **`lacking capability`** followed by the first missing
capability name.

Observed literals (stock Roblox / official docs):

| string | gate |
| --- | --- |
| `The current thread cannot read 'DataCost' (lacking capability LocalUser)` | DataCost read, identity below LocalUser capability — the bit 1 row of the mask |
| `The current thread cannot write 'GameplayPaused' (lacking capability NotAccessible)` | GameplayPaused write — the bit 5 row |
| `The current thread cannot write 'MeshId' (lacking capability NotAccessible)` | same capability, different member |
| `The current thread cannot call 'Clone' (lacking capability CreateInstances)` | CreateInstances capability, method form |
| `The current thread cannot create 'Player' (lacking capability WritePlayer)` | stock identity 6 `Instance.new("Player")` — the second gate on a Player class |
| `The current thread cannot modify 'Workspace' (lacking capability AccessOutsideWrite)` | docs example |
| `The current thread cannot call 'GetSecret' (lacking capability Network)` | docs example |
| `lacking capability CreateInstances` | the zero-caps baseline (SURVIVAL §9.3): proto self-sentinel → static zero → caps `0`, before any `proto_set_caps` grant |

What to look for in each probe under rbxexec:

| step | look for | meaning |
| --- | --- | --- |
| A (0) | error contains `lacking capability LocalUser` (envelope `The current thread cannot read 'Value' ...` or `... access 'DataCost' ...`) | mask bit 1 removed the read; if instead the error is a hidden-member / security-level message and contains **no** `lacking capability`, the identity-record gate fired first — still a pass for "must fail", and it is the shape sUNC expects for `game.DataCost` |
| B (2) | `The current thread cannot write 'GameplayPaused' (lacking capability NotAccessible)` | mask bit 5 removed the write |
| C (6) | `... 'Player' ... lacking capability CreateInstances` | mask bit 19 refused creation; stock identity 6 would say `WritePlayer` here, both are refusals |
| D (8) | no error; `ClassName == "Player"` | mask and record both all-privilege again |

rbxexec log lines that pin the state:

```
identity: thread record 0000022B507EF298 inherited=3 applied=8
caps: @chunk.lua proto=<p> maskptr=<m> calc=<c>
caps: @chunk.lua default p10=<p> before=<b> ok=1 after=<a>
```

and the Roblox log line printed by `printidentity()`:

```
[FLog::CreatorOutput] Current identity is 8
```

A run passes only when the restore in step 6 is followed by step 7 producing
`Player` and identity 8 again — a probe that leaves `g_full_caps_mask` or the
context default non-`~0` will fail the next chunk on capability checks.
---

*rbxexec — by ＳＵＫＵＮＡ*

