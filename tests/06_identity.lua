-- tests/06_identity.lua — reports whether identity/capability gating is unlocked
-- informational: the harness only requires [DONE]; read the line to see the state.
local level = getidentity and getidentity() or -1
local http_ok, http_err = pcall(function()
    return game:HttpGet("https://www.roblox.com/robots.txt")
end)

print(("[IDENTITY] level=%s http=%s%s"):format(
    tostring(level),
    tostring(http_ok),
    http_ok and "" or (" (" .. tostring(http_err):sub(1, 80) .. ")")))

if level >= 7 and http_ok then
    print("[PASS] identity elevated and capability-gated API reachable")
else
    print("[WARN] identity/capabilities not fully elevated — see docs/ADAPTING.md#identity")
end

print("[DONE] 06_identity")
