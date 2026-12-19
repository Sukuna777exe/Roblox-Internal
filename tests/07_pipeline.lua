-- requires: any
-- tests/07_pipeline.lua — environment wiring, executor overrides, chained runs

-- getgenv() must be a stable table shared across every script the executor runs.
local env = getgenv()
assert(type(env) == "table", "[FAIL] getgenv type: " .. type(env))
env.__rbxexec_probe = (env.__rbxexec_probe or 0) + 1
assert(getgenv().__rbxexec_probe == env.__rbxexec_probe, "[FAIL] getgenv not shared")
print("[PASS] getgenv shared table")

-- getrenv() exposes the engine's real globals.
local renv = getrenv()
assert(type(renv) == "table", "[FAIL] getrenv type: " .. type(renv))
assert(renv.math == math, "[FAIL] getrenv is not the engine globals")
print("[PASS] getrenv is engine globals")

-- identifyexecutor() returns name + version.
local name, version = identifyexecutor()
assert(type(name) == "string" and #name > 0, "[FAIL] identifyexecutor name")
assert(type(version) == "string" and #version > 0, "[FAIL] identifyexecutor version")
print(("[PASS] identifyexecutor -> %s %s"):format(name, version))

-- getidentity() must agree with setidentity().
local before = getidentity()
assert(type(before) == "number", "[FAIL] getidentity type")
setidentity(before)
assert(getidentity() == before, "[FAIL] identity round trip")
print("[PASS] identity round trip at " .. tostring(before))

-- loadstring closures see the executor environment.
local chunk = assert(loadstring("return 1 + 1, getgenv ~= nil"))
local sum, has_genv = chunk()
assert(sum == 2, "[FAIL] loadstring math")
assert(has_genv == true, "[FAIL] loadstring env")
print("[PASS] loadstring inherits executor environment")

-- Errors inside a chunk leave the executor usable.
local ok = pcall(function() error("pipeline boom") end)
assert(ok == false, "[FAIL] pcall must catch")
local after_err = 0
for i = 1, 3 do after_err += i end
assert(after_err == 6, "[FAIL] executor unusable after error")
print("[PASS] executor survives script errors")

print("[DONE] 07_pipeline")
