-- tests/03_errors.lua — error propagation and compiler diagnostics
local ok, err = pcall(function() error("expected failure") end)
assert(ok == false, "[FAIL] pcall must fail")
assert(type(err) == "string" and string.find(err, "expected failure", 1, true) ~= nil,
    "[FAIL] error text: " .. tostring(err))
print("[PASS] pcall/error")

local f, cerr = loadstring("this is not valid lua")
assert(f == nil, "[FAIL] loadstring should fail")
assert(type(cerr) == "string", "[FAIL] compile error must be a string")
assert(#cerr > 0, "[FAIL] compiler message empty")
print("[PASS] loadstring syntax error: " .. tostring(cerr):sub(1, 60))

print("[DONE] 03_errors")
