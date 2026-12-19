-- tests/01_env.lua — environment surface
-- requires: roblox
local function check(name, cond)
    if not cond then
        print("[FAIL] " .. name)
        error("check failed: " .. name)
    end
    print("[PASS] " .. name)
end

check("game", typeof(game) == "Instance")
check("service", game:GetService("RunService") ~= nil)
check("genv", type(getgenv()) == "table")
check("renv", type(getrenv()) == "table")
check("identifyexecutor", type(identifyexecutor()) == "string")
check("getidentity", type(getidentity()) == "number")
check("loadstring", type(loadstring) == "function")

print("[DONE] 01_env")
