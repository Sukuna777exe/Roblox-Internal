-- autoexec/hello.lua - first script the executor runs after the DataModel appears
-- rbxexec — by ＳＵＫＵＮＡ
--
-- Drop this folder's contents into %LOCALAPPDATA%\rbxexec\autoexec (or point
-- [runtime] autoexec_dir at this directory). Files run in filename order,
-- 1500 ms after "DataModel detected" by default.
print("[rbxexec] autoexec online - identifyexecutor() = " .. tostring(identifyexecutor()))

local env = getgenv()
env.__rbxexec_boot = (env.__rbxexec_boot or 0) + 1
print("[rbxexec] boot counter = " .. tostring(env.__rbxexec_boot))

-- A tiny demonstration that the executor environment reaches the engine:
-- if `game` exists, report the place id, otherwise say we are on a bare host.
if game ~= nil and typeof(game) == "Instance" then
    local ok, place = pcall(function()
        return game.PlaceId
    end)
    print("[rbxexec] place id = " .. tostring(ok and place or "unavailable"))
else
    print("[rbxexec] no DataModel in this host")
end
