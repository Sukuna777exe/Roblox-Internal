-- tests/04_loadstring.lua — engine compiler -> bytecode -> luau_load round trip
local f = loadstring("return 6 * 7")
assert(type(f) == "function", "[FAIL] loadstring returned " .. type(f))
assert(f() == 42, "[FAIL] closure result " .. tostring(f()))
print("[PASS] loadstring returns 42")

local src = "local t = {} for i = 1, 5 do t[i] = i * i end return t[5]"
local g = assert(loadstring(src))
assert(g() == 25, "[FAIL] loop chunk")
print("[PASS] loadstring executed chunk")

print("[DONE] 04_loadstring")
