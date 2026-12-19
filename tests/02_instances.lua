-- tests/02_instances.lua — Instance bridge through the executor environment
-- requires: roblox
local part = Instance.new("Part")
part.Name = "rbxexec_probe"
part.Anchored = true
part.Parent = workspace

assert(part.Parent == workspace, "[FAIL] parent")
assert(workspace:FindFirstChild("rbxexec_probe") == part, "[FAIL] FindFirstChild")
print("[PASS] instance create/parent")

part:Destroy()
assert(part.Parent == nil, "[FAIL] destroy")
print("[PASS] destroy")

print("[DONE] 02_instances")
