-- requires: any
-- tests/08_api.lua — registry access and executor-thread detection

local reg = getreg()
assert(type(reg) == "table", "[FAIL] getreg type: " .. type(reg))
assert(reg ~= getrenv(), "[FAIL] getreg must not be the globals table")
print("[PASS] getreg returns the registry table")

-- The executor stores its shared environment under a registry key; the same
-- object must come back through getgenv().
local env = getgenv()
assert(reg.RBXEXEC_GENV == env, "[FAIL] registry/env mismatch")
print("[PASS] registry holds the shared environment")

-- checkcaller(): true on a job thread, which is where this code runs.
assert(checkcaller() == true, "[FAIL] checkcaller on executor thread")
print("[PASS] checkcaller true on executor thread")

print("[DONE] 08_api")
