-- file: scripts/fly.lua
-- rbxexec client fly script (executor identity 8, 0.751)
--
-- Toggle: F (ignored while chat/UI has focus).
-- Move:   WASD camera-relative, Space = up, LeftCtrl = down.
-- Speed:  default 55 studs/s; change live with getgenv().rbxfly.set_speed(80).
--
-- Design notes:
--   * BodyVelocity on HumanoidRootPart + Humanoid.PlatformStand = true while
--     flying. PlatformStand stops the humanoid from applying its own ground
--     movement/gravity, BodyVelocity holds position when no key is down and
--     moves along the camera vectors when keys are held.
--   * Everything is connection-driven (InputBegan / RenderStepped /
--     CharacterAdded): the main chunk returns immediately, so the executor job
--     finishes with [status] ok and the engine's own signal scheduler keeps
--     calling the closures.
--   * The environment table is shared with the engine globals via __index, so
--     the callbacks resolve Enum/workspace/Vector3 the same way the chunk does.

local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local UserInputService = game:GetService("UserInputService")

local player = Players.LocalPlayer

local state = {
    active = false,
    speed = 55,
    force = 1e5,
    hrp = nil,
    humanoid = nil,
    body = nil,
    steps = 0, -- RenderStepped calls while active (also a live callback probe)
}

local function drop_body()
    if state.body then
        state.body:Destroy()
        state.body = nil
    end
end

local function set_active(on)
    state.active = on and true or false
    if state.humanoid then
        state.humanoid.PlatformStand = state.active
    end
    if state.body and not state.active then
        state.body.Velocity = Vector3.new(0, 0, 0)
    end
    return state.active
end

local function attach(character)
    drop_body()
    state.hrp = nil
    state.humanoid = nil
    if not character then return end

    local hrp = character:FindFirstChild("HumanoidRootPart") or character:WaitForChild("HumanoidRootPart", 5)
    local humanoid = character:FindFirstChildOfClass("Humanoid") or character:WaitForChild("Humanoid", 5)
    if not hrp or not humanoid then return end

    local body = Instance.new("BodyVelocity")
    body.Name = "RbxExecFly"
    body.MaxForce = Vector3.new(state.force, state.force, state.force)
    body.Velocity = Vector3.new(0, 0, 0)
    body.Parent = hrp

    state.hrp = hrp
    state.humanoid = humanoid
    state.body = body
    if state.active then
        humanoid.PlatformStand = true
    end
end

local function movement_step()
    if not state.active then return end
    local body = state.body
    local hrp = state.hrp
    if not body or not hrp or not hrp.Parent then return end
    local cam = workspace.CurrentCamera
    if not cam then return end

    local cframe = cam.CFrame
    local look = cframe.LookVector
    local right = cframe.RightVector
    local dir = Vector3.new(0, 0, 0)

    if UserInputService:IsKeyDown(Enum.KeyCode.W) then dir = dir + look end
    if UserInputService:IsKeyDown(Enum.KeyCode.S) then dir = dir - look end
    if UserInputService:IsKeyDown(Enum.KeyCode.D) then dir = dir + right end
    if UserInputService:IsKeyDown(Enum.KeyCode.A) then dir = dir - right end
    if UserInputService:IsKeyDown(Enum.KeyCode.Space) then dir = dir + Vector3.new(0, 1, 0) end
    if UserInputService:IsKeyDown(Enum.KeyCode.LeftControl) then dir = dir - Vector3.new(0, 1, 0) end

    if dir.Magnitude > 0 then
        body.Velocity = dir.Unit * state.speed
    else
        body.Velocity = Vector3.new(0, 0, 0)
    end
    state.steps = state.steps + 1
end

local function toggle()
    local on = set_active(not state.active)
    print("[fly] " .. (on and "ON" or "OFF"))
    return on
end

local function on_input(input, gameProcessed)
    if gameProcessed then return end
    if input.UserInputType == Enum.UserInputType.Keyboard and input.KeyCode == Enum.KeyCode.F then
        toggle()
    end
end

local function on_character(character)
    set_active(false)
    attach(character)
end

UserInputService.InputBegan:Connect(on_input)
RunService.RenderStepped:Connect(movement_step)
player.CharacterAdded:Connect(on_character)
if player.Character then attach(player.Character) end

local api = {
    toggle = toggle,
    set_active = set_active,
    attach = attach, -- manual re-bind (also lets a harness test with a rig)
    is_active = function() return state.active end,
    set_speed = function(v) state.speed = tonumber(v) or state.speed end,
    state = state,
}
if getgenv then
    getgenv().rbxfly = api
end

print("[fly] loaded - F toggles, WASD + Space/Ctrl move")
