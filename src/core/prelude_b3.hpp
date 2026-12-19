// file: src/core/prelude_b3.hpp - Batch 3 Lua surface (GC / Proto / stack / hash)
//
// This block is appended to the client-path prelude chunk (executor.cpp after
// Batch 2). It owns no memory and does no VM reads itself: every engine value
// crosses the native bridge (`native_fn(op, ...)` built by the `makefn` op).
// Stack-level operations call `native_fn` directly (not through a Lua helper)
// so the native frame math is fixed at public level + 2:
//   native 0 = the C dispatch frame (native_dispatch_cfn)
//   native 1 = the Lua wrapper (debug.getstack / debug.setstack)
//   native 2 = caller of the public function = public level 0.
#pragma once

static const char kB3Prelude[] = R"LUA(
  -- Batch 3: getgc, getscriptclosure, debug.getproto(s)/getconstant(s)/
  -- setconstant/getstack/setstack, getfunctionhash, filtergc.
  do
    local type_, pcall_, rawget_, rawset_ = type, pcall, rawget, rawset
    local next_, select_, unpack_ = next, select, unpack or table.unpack
    local floor_, concat_ = math.floor, table.concat
    local str_sub_ = string.sub
    local setmeta_ = setmetatable

    local native_fn = coroutine.yield('__rbxexec_bridge__', 'native', 'makefn')
    if type_(native_fn) == 'function' then
      local function pack_values(...)
        local out = {...}
        out.n = select_('#', ...)
        return out
      end

      local function is_integer(v)
        return type_(v) == 'number' and v == floor_(v)
      end

      local function strip_source(s)
        if type_(s) ~= 'string' then return '' end
        local c = str_sub_(s, 1, 1)
        if c == '=' or c == '@' then return str_sub_(s, 2) end
        return s
      end

      -- Proto handles live in the shared weak-key table Batch 1 creates so
      -- wrapped debug.info answers n/s/l/f/a for them. Plain tables are not
      -- callable: calling an inactive proto raises like any other table.
      local protoMeta = __RBXEXEC_PROTOMETA
      if type_(protoMeta) ~= 'table' then
        protoMeta = setmeta_({}, {__mode = 'k'})
        __RBXEXEC_PROTOMETA = protoMeta
      end

      -- Field order pushed by push_proto_meta (rbx::luau api.cpp):
      --   1 name@0x40, 2 name@0xE0, 3 source, 4 linedefined, 5 numparams,
      --   6 is_vararg, 7 nups, 8 maxstack, 9 sizecode, 10 sizek, 11 sizep.
      local function pick_proto_name(vals, first)
        local a = vals[first]
        if type_(a) == 'string' and a ~= '' then return a end
        local b = vals[first + 1]
        if type_(b) == 'string' and b ~= '' then return b end
        return ''
      end

      local function make_proto_handle(owner, vals, first)
        local source = vals[first + 2]
        if type_(source) == 'string' then source = strip_source(source) else source = '' end
        local handle = {}
        protoMeta[handle] = {
          n = pick_proto_name(vals, first),
          s = source,
          l = type_(vals[first + 3]) == 'number' and vals[first + 3] or 0,
          a1 = type_(vals[first + 4]) == 'number' and vals[first + 4] or 0,
          a2 = vals[first + 5] and true or false,
          f = owner,
          nups = type_(vals[first + 6]) == 'number' and vals[first + 6] or 0,
          maxstack = type_(vals[first + 7]) == 'number' and vals[first + 7] or 0,
          sizecode = type_(vals[first + 8]) == 'number' and vals[first + 8] or 0,
          sizek = type_(vals[first + 9]) == 'number' and vals[first + 9] or 0,
          sizep = type_(vals[first + 10]) == 'number' and vals[first + 10] or 0,
        }
        return handle
      end

      local function lua_proto_info(fn)
        if type_(fn) ~= 'function' then return nil end
        local vals = pack_values(native_fn('protoinfo', fn))
        if vals.n ~= 11 then return nil end
        return vals
      end

      -- getgc(include_tables?): walks the GC page lists through native
      -- gcpage in fixed chunks; only functions/userdata (+ tables when true).
      local GC_CHUNK = 2048
      local function getgc_fn(include_tables)
        local want_tables = include_tables and true or false
        local out, n = {}, 0
        local cursor = 0
        while true do
          local vals = pack_values(native_fn('gcpage', cursor, GC_CHUNK, want_tables and 1 or 0))
          local nxt, count = vals[1], vals[2]
          if type_(nxt) ~= 'number' or type_(count) ~= 'number' then break end
          for i = 1, count do
            n = n + 1
            out[n] = vals[2 + i]
          end
          cursor = nxt
          if count < GC_CHUNK then break end
        end
        return out
      end

      -- ---------------------------------------------------------------------
      -- getscriptclosure: source-name match over GC L closures, root proto
      -- (linedefined 0) preferred; falls back to the script env's closures.
      -- ---------------------------------------------------------------------
      local scriptClosureCache = setmeta_({}, {__mode = 'k'})

      local function script_full_name(inst)
        local okf, name = pcall_(function()
          return inst:GetFullName()
        end)
        if okf and type_(name) == 'string' and name ~= '' then return name end
        local okn, n = pcall_(function()
          return inst.Name
        end)
        if okn and type_(n) == 'string' and n ~= '' then return n end
        return nil
      end

      local function getscriptclosure_fn(inst)
        if type_(inst) ~= 'userdata' then
          error('getscriptclosure: Instance expected', 2)
        end
        local cached = scriptClosureCache[inst]
        if cached ~= nil then return cached end
        local full = script_full_name(inst)
        local all = getgc_fn(false)
        local best, best_score = nil, -1
        if full then
          for i = 1, #all do
            local f = all[i]
            if type_(f) == 'function' then
              local vals = pack_values(native_fn('protoinfo', f))
              if vals.n == 11 and type_(vals[3]) == 'string' then
                if strip_source(vals[3]) == full then
                  local score = 0
                  if vals[4] == 0 then score = score + 1000000 end
                  if type_(vals[11]) == 'number' then score = score + vals[11] end
                  if score > best_score then
                    best, best_score = f, score
                  end
                end
              end
            end
          end
        end
        if best ~= nil then
          scriptClosureCache[inst] = best
          return best
        end
        -- Fallback: env table resolved by getsenv -> closures in that env.
        local getsenv_fn = getsenv
        if type_(getsenv_fn) == 'function' then
          local gok, env = pcall_(getsenv_fn, inst)
          if gok and type_(env) == 'table' then
            local r = pack_values(native_fn('closures_env', env))
            if type_(r[1]) == 'number' then
              local fallback = nil
              for i = 1, r[1] do
                local f = r[1 + i]
                if type_(f) == 'function' then
                  local vals = pack_values(native_fn('protoinfo', f))
                  if vals.n == 11 then
                    if vals[4] == 0 then
                      scriptClosureCache[inst] = f
                      return f
                    end
                    if fallback == nil then fallback = f end
                  end
                end
              end
              if fallback ~= nil then
                scriptClosureCache[inst] = fallback
                return fallback
              end
            end
          end
        end
        return nil
      end

      -- ---------------------------------------------------------------------
      -- debug.getproto / debug.getprotos / debug.getconstant(s) / setconstant
      -- ---------------------------------------------------------------------
      local function debug_getproto(fn, index, active)
        if type_(fn) ~= 'function' then
          error('debug.getproto: function expected', 2)
        end
        if type_(index) ~= 'number' or index < 1 or not is_integer(index) then
          error('debug.getproto: invalid proto index', 2)
        end
        if active then
          local vals = pack_values(native_fn('activeprotos', fn, index))
          if type_(vals[1]) ~= 'number' then
            error('debug.getproto: invalid proto index', 2)
          end
          local out = {}
          local count = vals[1]
          for i = 1, count do out[i] = vals[1 + i] end
          return out
        end
        local vals = pack_values(native_fn('protoat', fn, index))
        if vals.n ~= 12 or type_(vals[1]) ~= 'number' then
          error('debug.getproto: invalid proto index', 2)
        end
        return make_proto_handle(fn, vals, 2)
      end

      local function debug_getprotos(fn)
        if type_(fn) ~= 'function' then
          error('debug.getprotos: function expected', 2)
        end
        local info = lua_proto_info(fn)
        if info == nil then
          error('debug.getprotos: function has no proto', 2)
        end
        local count = info[11]
        local out = {}
        for i = 1, count do
          local vals = pack_values(native_fn('protoat', fn, i))
          if vals.n == 12 and type_(vals[1]) == 'number' then
            out[i] = make_proto_handle(fn, vals, 2)
          end
        end
        return out
      end

      -- Function-or-level resolution shared by the constant APIs. Level form:
      -- level 1 is the caller of the debug.* function, resolved through the
      -- wrapped debug.info (which itself adds one level for its own frame).
      local function resolve_debug_function(fn, who)
        if type_(fn) == 'function' then return fn end
        if type_(fn) == 'number' then
          if fn < 1 or not is_integer(fn) or fn > 0x7FFFFFFF then
            error(who .. ': invalid level', 3)
          end
          local target = dbg.info(fn + 1, 'f')
          if type_(target) ~= 'function' then
            error(who .. ': invalid level', 3)
          end
          return target
        end
        error(who .. ': function expected', 3)
      end

      local function checked_proto_info(fn, who)
        local info = lua_proto_info(fn)
        if info == nil then
          error(who .. ': function is not a Lua closure', 3)
        end
        return info
      end

      local function check_constant_index(index, sizek, who)
        if type_(index) ~= 'number' or index < 1 or not is_integer(index) then
          error(who .. ': invalid constant index', 3)
        end
        if index > sizek then
          error(who .. ': invalid constant index', 3)
        end
      end

      local function debug_getconstant(fn, index)
        local target = resolve_debug_function(fn, 'debug.getconstant')
        local info = checked_proto_info(target, 'debug.getconstant')
        check_constant_index(index, info[10], 'debug.getconstant')
        return native_fn('protoconstant', target, index)
      end

      local function debug_getconstants(fn)
        local target = resolve_debug_function(fn, 'debug.getconstants')
        checked_proto_info(target, 'debug.getconstants')
        local vals = pack_values(native_fn('protoconstants', target))
        if type_(vals[1]) ~= 'number' then
          error('debug.getconstants: unable to read constants', 2)
        end
        local count = vals[1]
        local out = {}
        for i = 1, count do out[i] = vals[1 + i] end
        return out
      end

      local function debug_setconstant(fn, index, value)
        local target = resolve_debug_function(fn, 'debug.setconstant')
        local info = checked_proto_info(target, 'debug.setconstant')
        check_constant_index(index, info[10], 'debug.setconstant')
        local r = native_fn('setprotoconstant', target, index, value)
        if r ~= 1 then
          error('debug.setconstant: unable to set constant', 2)
        end
      end

)LUA" R"LUA(
      -- ---------------------------------------------------------------------
      -- debug.getstack / debug.setstack (0-based public level; native + 2)
      -- ---------------------------------------------------------------------
      local function debug_getstack(level, index)
        if type_(level) ~= 'number' or level < 0 or not is_integer(level) then
          error('debug.getstack: invalid level', 2)
        end
        if index ~= nil then
          if type_(index) ~= 'number' or index < 1 or not is_integer(index) then
            error('debug.getstack: invalid stack index', 2)
          end
        end
        local vals = pack_values(native_fn('stackall', level + 2))
        local count = vals[1]
        if type_(count) ~= 'number' then
          error('debug.getstack: invalid level', 2)
        end
        local out = {}
        for i = 1, count do out[i] = vals[1 + i] end
        if index ~= nil then return out[index] end
        return out
      end

      local function debug_setstack(level, index, value)
        if type_(level) ~= 'number' or level < 0 or not is_integer(level) then
          error('debug.setstack: invalid level', 2)
        end
        if type_(index) ~= 'number' or index < 1 or not is_integer(index) then
          error('debug.setstack: invalid stack index', 2)
        end
        local r = native_fn('setstackslot', level + 2, index, value)
        if r ~= 1 then
          error('debug.setstack: invalid stack slot', 2)
        end
      end

      -- ---------------------------------------------------------------------
      -- getfunctionhash
      -- ---------------------------------------------------------------------
      local function getfunctionhash_fn(fn)
        if type_(fn) ~= 'function' then
          error('getfunctionhash: function expected', 2)
        end
        local hex = native_fn('fnhash', fn)
        if type_(hex) ~= 'string' then
          error('getfunctionhash: function has no proto to hash', 2)
        end
        return hex
      end

      -- ---------------------------------------------------------------------
      -- filtergc: option matching over GC functions/tables
      -- ---------------------------------------------------------------------
      local function value_matches(candidate, wanted)
        if type_(wanted) == 'number' then
          if wanted ~= wanted then
            return type_(candidate) == 'number' and candidate ~= candidate
          end
          if wanted == 0 then
            if type_(candidate) ~= 'number' or candidate ~= 0 then return false end
            local cneg = (1 / candidate) < 0
            local wneg = (1 / wanted) < 0
            return cneg == wneg
          end
          return type_(candidate) == 'number' and candidate == wanted
        end
        if wanted == nil then return candidate == nil end
        return candidate == wanted
      end

      local function any_value_matches(list, count, wanted)
        for i = 1, count do
          if value_matches(list[i], wanted) then return true end
        end
        return false
      end

      local function matches_metatable(tbl, wanted)
        local mt = native_fn('getmt', tbl)
        return mt == wanted
      end

      local function matches_function_options(fn, opts)
        if opts.IgnoreExecutor ~= false then
          local isexec = isexecutorclosure
          if type_(isexec) == 'function' then
            local eok, e = pcall_(isexec, fn)
            if eok and e == true then return false end
          end
        end
        if opts.Name ~= nil then
          local iok, nm = pcall_(dbg.info, fn, 'n')
          if not iok or nm ~= opts.Name then return false end
        end
        if opts.Constants ~= nil then
          local wanted = opts.Constants
          local vals = pack_values(native_fn('protoconstants', fn))
          if type_(vals[1]) ~= 'number' then return false end
          local cn = vals[1]
          for j = 1, #wanted do
            local found = false
            local w = wanted[j]
            for k = 1, cn do
              if value_matches(vals[1 + k], w) then found = true break end
            end
            if not found then return false end
          end
        end
        if opts.Upvalues ~= nil then
          local wanted = opts.Upvalues
          local nup = native_fn('nups', fn)
          if type_(nup) ~= 'number' then return false end
          local ups = {}
          for i = 1, nup do ups[i] = native_fn('getuv', fn, i) end
          for j = 1, #wanted do
            if not any_value_matches(ups, nup, wanted[j]) then return false end
          end
        end
        return true
      end

      local function matches_table_options(tbl, opts)
        if opts.Keys ~= nil then
          local keys = opts.Keys
          for i = 1, #keys do
            if rawget_(tbl, keys[i]) == nil then return false end
          end
        end
        if opts.KeyValuePairs ~= nil then
          local kv = opts.KeyValuePairs
          local k, v = next_(kv)
          while k ~= nil do
            if not value_matches(rawget_(tbl, k), v) then return false end
            k, v = next_(kv, k)
          end
        end
        if opts.Values ~= nil then
          local wanted = opts.Values
          local k, v = next_(tbl)
          local found = {}
          local need = #wanted
          local have = 0
          for i = 1, need do found[i] = false end
          while k ~= nil and have < need do
            for i = 1, need do
              if not found[i] and value_matches(v, wanted[i]) then
                found[i] = true
                have = have + 1
              end
            end
            k, v = next_(tbl, k)
          end
          if have < need then return false end
        end
        if opts.Metatable ~= nil then
          if not matches_metatable(tbl, opts.Metatable) then return false end
        end
        return true
      end

      local function filtergc_fn(kind, options, return_one)
        if type_(kind) ~= 'string' then
          error('filtergc: kind must be a string', 2)
        end
        if kind ~= 'function' and kind ~= 'table' then
          error('filtergc: kind must be "function" or "table"', 2)
        end
        local opts = options
        if opts == nil then opts = {} end
        if type_(opts) ~= 'table' then
          error('filtergc: options must be a table', 2)
        end
        local want_one = (return_one == true) or (opts.ReturnOne == true)
        local all = getgc_fn(kind == 'table')
        local out, count = {}, 0
        for i = 1, #all do
          local v = all[i]
          local right_type = (kind == 'function' and type_(v) == 'function')
            or (kind == 'table' and type_(v) == 'table')
          if right_type then
            local matched = false
            if kind == 'function' then
              matched = matches_function_options(v, opts)
            else
              matched = matches_table_options(v, opts)
            end
            if matched then
              if want_one then return v end
              count = count + 1
              out[count] = v
            end
          end
        end
        return out
      end

      -- ---- publish debug methods -----------------------------------------
      local function put_debug(name, fn)
        if not pcall_(rawset_, dbg, name, fn) then
          local copy = {}
          for k, v in next_, dbg do copy[k] = v end
          copy[name] = fn
          debug = copy
          dbg = copy
        end
      end

      put_debug('getproto', debug_getproto)
      put_debug('getprotos', debug_getprotos)
      put_debug('getconstant', debug_getconstant)
      put_debug('getconstants', debug_getconstants)
      put_debug('setconstant', debug_setconstant)
      put_debug('getstack', debug_getstack)
      put_debug('setstack', debug_setstack)

      getgc = getgc_fn
      getscriptclosure = getscriptclosure_fn
      getfunctionhash = getfunctionhash_fn
      filtergc = filtergc_fn
    end
  end
)LUA";
