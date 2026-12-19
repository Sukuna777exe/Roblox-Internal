-- tests/09_fly.lua — rig assembly + BodyVelocity flight, state handed forward
-- requires: roblox
local function check(name, cond)
    if not cond then
        print("[FAIL] " .. name)
        error("check failed: " .. name)
    end
    print("[PASS] " .. name)
end

local Players = game:GetService("Players")
local RunService = game:GetService("RunService")

check("typeof game", typeof(game) == "Instance")
check("typeof service", typeof(RunService) == "Instance")
check("typeof vector", typeof(Vector3.new(1, 2, 3)) == "Vector3")
check("typeof cframe", typeof(CFrame.new(0, 0, 0)) == "CFrame")
check("typeof signal", typeof(RunService.Heartbeat) == "RBXScriptSignal")

local lp = Players.LocalPlayer
check("localplayer", lp ~= nil and lp.ClassName == "Player")

local char = lp.Character
check("character", char ~= nil and char:IsA("Model"))

local hrp = char:FindFirstChild("HumanoidRootPart")
check("hrp", hrp ~= nil and hrp:IsA("BasePart"))
check("hrp parent", hrp.Parent == char)

local hum = char:FindFirstChildOfClass("Humanoid")
check("humanoid", hum ~= nil and hum.Health > 0 and hum.WalkSpeed > 0)

-- Rig starts at y = 5 and nothing has moved it: the integrator only moves parts
-- a mover owns.
local start = hrp.Position
check("rig rest y", math.abs(start.Y - 5.0) < 1e-6)

-- The flight path the way a script builds it: create the mover, point it up,
-- parent it to the part that should move.
local bv = Instance.new("BodyVelocity")
bv.Velocity = Vector3.new(0, 120, 0)
bv.Parent = hrp
check("mover parented", bv.Parent == hrp)
check("mover velocity", bv.Velocity.Y == 120)

local state = {
    start_y = start.Y,
    frame = game.__frames,
    beats = 0,
    bv = bv,
    hrp = hrp,
}
getgenv().__fly = state

-- Re-assert every beat, the way a real flight loop does, and count the fires so
-- the next script can prove the signal ran between execs.
state.conn = RunService.Heartbeat:Connect(function(dt)
    state.beats = state.beats + 1
    if bv.Parent == hrp then
        bv.Velocity = Vector3.new(0, 120, 0)
    end
end)

check("connection live", state.conn.Connected == true)
print("[PASS] fly armed at y=" .. string.format("%.3f", start.Y) .. " frame=" .. tostring(state.frame))

print("[DONE] 09_fly")
