-- tests/10_fly_verify.lua — the part actually moved: frames advanced, y climbed
-- requires: roblox
local function check(name, cond)
    if not cond then
        print("[FAIL] " .. name)
        error("check failed: " .. name)
    end
    print("[PASS] " .. name)
end

local state = getgenv().__fly
check("state handed over", type(state) == "table")

local hrp = state.hrp
check("rig still parented", hrp.Parent ~= nil and hrp.Parent:FindFirstChild("HumanoidRootPart") == hrp)

-- Frames: the host pumped dm::tick between the two execs, so the counter and the
-- clock both moved without any Lua driving them.
local frames_now = game.__frames
local advanced = frames_now - state.frame
check("frames advanced", advanced >= 1)
check("clock advanced", workspace.DistributedGameTime > 0)

-- Signal path: the heartbeat connection installed by 09 fired from the tick.
check("heartbeat fired", state.beats >= 1)

-- Motion: BodyVelocity integrated into the part's Position and CFrame, and the
-- mover mirrored its velocity onto the part.
local pos = hrp.Position
local dy = pos.Y - state.start_y
check("moved upward", dy > 1.0)
check("velocity mirrored", hrp.Velocity.Y > 0)
check("cframe followed position", math.abs(hrp.CFrame.Position.Y - pos.Y) < 1e-6)
check("mover intact", state.bv.Parent == hrp)

print(string.format("[PASS] climbed %.3f studs over %d frames (y %.3f -> %.3f)",
    dy, advanced, state.start_y, pos.Y))

-- Teardown: the fixture must survive a disconnect and a destroy mid-tick.
state.conn:Disconnect()
check("connection closed", state.conn.Connected == false)
state.bv:Destroy()
check("mover destroyed", state.bv.Parent == nil and hrp:FindFirstChild("BodyVelocity") == nil)
getgenv().__fly = nil

print("[DONE] 10_fly_verify")
