-- requires: any
-- negative/01_runtime_error.lua — the executor must report [status] error and a trace.
local part = {}
part.field = part
error("intentional pipeline failure")
