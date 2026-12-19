-- tests/05_core.lua — VM core, stdlib, coroutines
assert(math.floor(2.9) == 2, "[FAIL] math.floor")
assert(("abc"):upper() == "ABC", "[FAIL] string.upper")
assert(string.format("%d-%s", 7, "x") == "7-x", "[FAIL] string.format")
print("[PASS] core libraries")

local t = {}
for i = 1, 10 do t[i] = i end
assert(#t == 10, "[FAIL] table length")
table.sort(t, function(a, b) return a > b end)
assert(t[1] == 10 and t[10] == 1, "[FAIL] table.sort")
print("[PASS] tables")

local co = coroutine.create(function()
    coroutine.yield(1)
    return 2
end)
local ok1, v1 = coroutine.resume(co)
assert(ok1 and v1 == 1, "[FAIL] first resume")
local ok2, v2 = coroutine.resume(co)
assert(ok2 and v2 == 2, "[FAIL] second resume")
print("[PASS] coroutines")

print("[DONE] 05_core")
