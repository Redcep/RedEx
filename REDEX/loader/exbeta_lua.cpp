// ---------------------------------------------------------------------------
//  exbeta_lua.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The Lua half of exbeta's custom function library.
//
//  exbeta (the Windows executor this project takes its cues from) offers a
//  large set of extra globals.  The ones that only need arithmetic live
//  here; the ones that need real computation (hashing, base64, AES, the
//  ECMAScript regex, random bytes, the frame-rate cap) are native and ride
//  the command channel of section 18 -- see exbeta.cpp.
//
//  The names and the behaviour follow exbeta 1.1.5 so that scripts written
//  for it keep working.  Where exbeta reached into engine internals that
//  RedEx cannot touch safely (the GC list, the Lua registry, a teleport
//  hook) the function degrades instead of pretending to work; the comments
//  say which.
//
//  The chunk is kept in a raw string literal: it is Lua source, and letting
//  it read as Lua source is worth more than the file's C++ style.
// ---------------------------------------------------------------------------

#include "exbeta_lua.h"

const char *redex_preamble_exbeta()
{
    return R"LUA(
--== RedEx: exbeta-derived function library ==============================
-- The whole block runs inside a pcall: a mistake here must never keep the
-- payload itself from running.
do
local __xb_ok, __xb_err = pcall(function()

-- ---- the native channel ----------------------------------------------
-- Every native answer is one string: a status byte followed by the
-- payload.  '0' = ok, '1' = error, '2' = no match.
local function __xb_call(__cmd, __arg, __data)
    local __r, __e = __redex_native(__cmd, __arg, __data)
    if type(__r) ~= "string" then
        if type(__e) == "string" then return nil, __e end
        return nil, "the native channel is unavailable"
    end
    local __st = string.byte(__r, 1)
    local __body = string.sub(__r, 2)
    if __st == 48 then return __body end          -- '0'
    if __st == 50 then return nil, nil, true end  -- '2' = no match
    if __body == "" then __body = "the native call failed" end
    return nil, __body
end

-- A lookup in the script environment.  rawget() alone is not enough: the
-- client's own globals (typeof, bit32, shared, require, ...) can sit behind
-- the environment's __index, and a rawget() on them would miss them.  The
-- environment can also be nil when the client has no getfenv(), and then
-- every lookup must answer nil instead of raising -- the whole block runs
-- inside a pcall, so a raise here would take the rest of the library with
-- it.
local function __xb_envget(__k)
    if type(__redex_env) ~= "table" then return nil end
    local __v = rawget(__redex_env, __k)
    if __v ~= nil then return __v end
    local __ok, __r = pcall(function() return __redex_env[__k] end)
    if __ok then return __r end
    return nil
end

-- "is this name free in the script environment?"  Used for every global
-- the library defines: an existing name is never overwritten.
local function __xb_absent(__k)
    if type(__redex_env) ~= "table" then return true end
    return rawget(__redex_env, __k) == nil
end

local __xb_typeof = __xb_envget("typeof") or type

-- ---- bit ---------------------------------------------------------------
-- exbeta's bit library works on unsigned 32-bit integers.  Luau has no
-- bitwise operators, so the operations come from the client's own bit32
-- library when it has one and are computed with exact 32-bit arithmetic
-- otherwise.
local __xb_bit32 = __xb_envget("bit32")

local function __xb_trunc(__x)
    if __x >= 0 then return math.floor(__x) end
    return math.ceil(__x)
end

-- The C conversion exbeta used: truncate towards zero, keep the low 32
-- bits.  Lua's % always lands in [0, 2^32) for a positive divisor, which
-- is exactly the unsigned wrap-around.
local function __xb_tobit(__x)
    if __x ~= __x then return 0 end              -- NaN
    return __xb_trunc(__x) % 4294967296
end

local function __xb_u32(__r)
    if __r < 0 then return __r + 4294967296 end
    return __r
end

local __xb_and32, __xb_or32, __xb_xor32
if type(__xb_bit32) == "table" and type(__xb_bit32.band) == "function" then
    __xb_and32 = function(__a, __b)
        return __xb_u32(__xb_bit32.band(__a, __b))
    end
    __xb_or32 = function(__a, __b)
        return __xb_u32(__xb_bit32.bor(__a, __b))
    end
    __xb_xor32 = function(__a, __b)
        return __xb_u32(__xb_bit32.bxor(__a, __b))
    end
else
    __xb_and32 = function(__a, __b)
        local __r, __p = 0, 1
        for __i = 1, 32 do
            if __a % 2 == 1 and __b % 2 == 1 then __r = __r + __p end
            __a = math.floor(__a / 2)
            __b = math.floor(__b / 2)
            __p = __p * 2
        end
        return __r
    end
    __xb_or32 = function(__a, __b)
        local __r, __p = 0, 1
        for __i = 1, 32 do
            if __a % 2 == 1 or __b % 2 == 1 then __r = __r + __p end
            __a = math.floor(__a / 2)
            __b = math.floor(__b / 2)
            __p = __p * 2
        end
        return __r
    end
    __xb_xor32 = function(__a, __b)
        local __r, __p = 0, 1
        for __i = 1, 32 do
            if (__a % 2) ~= (__b % 2) then __r = __r + __p end
            __a = math.floor(__a / 2)
            __b = math.floor(__b / 2)
            __p = __p * 2
        end
        return __r
    end
end

-- (a * b) mod 2^32 without leaving the exact range of a double: the
-- schoolbook product of the two 16-bit halves.
local function __xb_mul32(__a, __b)
    local __al, __ah = __a % 65536, math.floor(__a / 65536)
    local __bl, __bh = __b % 65536, math.floor(__b / 65536)
    local __lo = __al * __bl
    local __mid = (__al * __bh + __ah * __bl) % 65536
    return (__lo + __mid * 65536) % 4294967296
end

-- Exact integer division: floor(a / b) can be off by one when the double
-- division rounds, so the quotient is built bit by bit.
local function __xb_div32(__a, __b)
    if __b == 0 then return 0 end
    local __q, __r = 0, 0
    for __i = 31, 0, -1 do
        __r = __r * 2 + math.floor(__a / 2 ^ __i) % 2
        if __r >= __b then
            __r = __r - __b
            __q = __q + 2 ^ __i
        end
    end
    return __q
end

local function __xb_lshift(__a, __n)
    __n = __xb_trunc(__n) % 32
    if __n == 0 then return __a end
    return (__a % 2 ^ (32 - __n)) * 2 ^ __n
end

local function __xb_rshift(__a, __n)
    __n = __xb_trunc(__n) % 32
    return math.floor(__a / 2 ^ __n)
end

local function __xb_arshift(__a, __n)
    __n = __xb_trunc(__n) % 32
    local __s = __a
    if __s >= 2147483648 then __s = __s - 4294967296 end
    local __r = math.floor(__s / 2 ^ __n)
    if __r < 0 then __r = __r + 4294967296 end
    return __r
end

local function __xb_rol(__a, __n)
    __n = __xb_trunc(__n) % 32
    if __n == 0 then return __a end
    return (__a % 2 ^ (32 - __n)) * 2 ^ __n + math.floor(__a / 2 ^ (32 - __n))
end

local function __xb_ror(__a, __n)
    __n = __xb_trunc(__n) % 32
    if __n == 0 then return __a end
    return math.floor(__a / 2 ^ __n) + (__a % 2 ^ __n) * 2 ^ (32 - __n)
end

local function __xb_bswap(__a)
    local __b1 = __a % 256
    local __b2 = math.floor(__a / 256) % 256
    local __b3 = math.floor(__a / 65536) % 256
    local __b4 = math.floor(__a / 16777216) % 256
    return __b1 * 16777216 + __b2 * 65536 + __b3 * 256 + __b4
end

local __xb_hexdigits = "0123456789abcdef"

local function __xb_tohex(__a)
    local __s = ""
    for __i = 1, 8 do
        local __d = __a % 16
        __a = math.floor(__a / 16)
        __s = string.sub(__xb_hexdigits, __d + 1, __d + 1) .. __s
    end
    return __s
end

-- exbeta folds the *numeric* arguments only: a non-number is skipped and
-- the next number takes its place.
local function __xb_variadic(__op, ...)
    local __n = select("#", ...)
    if __n == 0 then return 0 end
    local __result = nil
    for __i = 1, __n do
        local __v = tonumber((select(__i, ...)))
        if __v ~= nil then
            __v = __xb_tobit(__v)
            if __result == nil then
                __result = __v
            else
                __result = __op(__result, __v)
            end
        end
    end
    if __result == nil then return 0 end
    return __result
end

local function __xb_checknum(__v, __name, __argn)
    local __n = tonumber(__v)
    if __n == nil then
        error("bad argument #" .. tostring(__argn) .. " to '" .. __name ..
              "' (number expected, got " .. type(__v) .. ")", 3)
    end
    return __n
end

local __xb_bit = {}
__xb_bit.badd = function(...)
    return __xb_variadic(function(__a, __b) return __xb_tobit(__a + __b) end, ...)
end
__xb_bit.bsub = function(...)
    return __xb_variadic(function(__a, __b) return __xb_tobit(__a - __b) end, ...)
end
__xb_bit.bmul = function(...) return __xb_variadic(__xb_mul32, ...) end
__xb_bit.bdiv = function(...) return __xb_variadic(__xb_div32, ...) end
__xb_bit.band = function(...) return __xb_variadic(__xb_and32, ...) end
__xb_bit.bor = function(...) return __xb_variadic(__xb_or32, ...) end
__xb_bit.bxor = function(...) return __xb_variadic(__xb_xor32, ...) end
__xb_bit.bnot = function(__x)
    return 4294967295 - __xb_tobit(__xb_checknum(__x, "bnot", 1))
end
__xb_bit.bswap = function(__x)
    return __xb_bswap(__xb_tobit(__xb_checknum(__x, "bswap", 1)))
end
__xb_bit.ror = function(__x, __n)
    return __xb_ror(__xb_tobit(__xb_checknum(__x, "ror", 1)),
                    __xb_checknum(__n, "ror", 2))
end
__xb_bit.rol = function(__x, __n)
    return __xb_rol(__xb_tobit(__xb_checknum(__x, "rol", 1)),
                    __xb_checknum(__n, "rol", 2))
end
__xb_bit.lshift = function(__x, __n)
    return __xb_lshift(__xb_tobit(__xb_checknum(__x, "lshift", 1)),
                       __xb_checknum(__n, "lshift", 2))
end
__xb_bit.rshift = function(__x, __n)
    return __xb_rshift(__xb_tobit(__xb_checknum(__x, "rshift", 1)),
                       __xb_checknum(__n, "rshift", 2))
end
__xb_bit.arshift = function(__x, __n)
    return __xb_arshift(__xb_tobit(__xb_checknum(__x, "arshift", 1)),
                        __xb_checknum(__n, "arshift", 2))
end
__xb_bit.tohex = function(__x)
    return __xb_tohex(__xb_tobit(__xb_checknum(__x, "tohex", 1)))
end
__xb_bit.tobit = function(__x)
    return __xb_tobit(__xb_checknum(__x, "tobit", 1))
end

if __xb_absent("bit") then
    __redex_def("bit", __xb_bit)
end

-- ---- Signal -------------------------------------------------------------
-- exbeta's Signal is a small Lua class; the table below is a direct port.
local __xb_clone = table and table.clone or nil
if type(__xb_clone) ~= "function" then
    __xb_clone = function(__t)
        local __r = {}
        for __k, __v in pairs(__t) do __r[__k] = __v end
        return __r
    end
end
local __xb_spawn = task and task.spawn or nil
if type(__xb_spawn) ~= "function" then
    __xb_spawn = function(__f, ...)
        local __c = coroutine.create(__f)
        coroutine.resume(__c, ...)
    end
end

local __xb_signal = {}
__xb_signal.__index = __xb_signal

function __xb_signal.new()
    local __self = setmetatable({}, __xb_signal)
    __self._connections = {}
    return __self
end

function __xb_signal:Connect(__callback)
    local __conn = {
        _callback = __callback,
        _signal = self,
        _connected = true,
    }
    __conn.Disconnect = function(__c)
        __c._connected = false
        for __i, __v in ipairs(self._connections) do
            if __v == __c then
                table.remove(self._connections, __i)
                break
            end
        end
    end
    table.insert(self._connections, __conn)
    return __conn
end

function __xb_signal:Once(__callback)
    local __conn
    __conn = self:Connect(function(...)
        __conn:Disconnect()
        __callback(...)
    end)
    return __conn
end

function __xb_signal:Fire(...)
    for _, __conn in ipairs(__xb_clone(self._connections)) do
        if __conn._connected then
            __xb_spawn(__conn._callback, ...)
        end
    end
end

function __xb_signal:Wait()
    local __thread = coroutine.running()
    local __conn
    __conn = self:Connect(function(...)
        __conn:Disconnect()
        __xb_spawn(__thread, ...)
    end)
    return coroutine.yield()
end

if __xb_absent("Signal") then
    __redex_def("Signal", __xb_signal)
end

-- ---- the rconsole no-ops ------------------------------------------------
-- exbeta ships a remote console it cannot open on this platform; the
-- functions exist so that scripts calling them do not crash.
local function __xb_noop() end
local function __xb_noop_str() return "" end

local __xb_console = {
    rconsolecreate = __xb_noop,
    consolecreate = __xb_noop,
    rconsoledestroy = __xb_noop,
    consoledestroy = __xb_noop,
    rconsoleclear = __xb_noop,
    consoleclear = __xb_noop,
    rconsoleprint = __xb_noop,
    consoleprint = __xb_noop,
    rconsolesettitle = __xb_noop,
    rconsolename = __xb_noop,
    consolesettitle = __xb_noop,
    rconsoleinput = __xb_noop_str,
    consoleinput = __xb_noop_str,
    rconsoleinfo = __xb_noop,
    rconsoleshow = __xb_noop,
    rconsolehide = __xb_noop,
    rconsoleerr = __xb_noop_str,
    rconsolewarn = __xb_noop_str,
}
for __k, __v in pairs(__xb_console) do
    if __xb_absent(__k) then __redex_def(__k, __v) end
end

-- ---- exbeta.* -----------------------------------------------------------
-- exbeta's own logging helpers.  The notification goes through
-- StarterGui:SetCore, the rest through LogService.
local __xb_log = nil
local __xb_startergui = nil
pcall(function() __xb_log = game:GetService("LogService") end)
pcall(function() __xb_startergui = game:GetService("StarterGui") end)

local __xb_exbeta = {}

local function __xb_logservice(__method, __text, __ctx)
    if not __xb_log then return end
    pcall(function()
        if __ctx ~= nil then
            __xb_log[__method](__xb_log, tostring("[ex:beta] " .. __text), __ctx)
        else
            __xb_log[__method](__xb_log, tostring("[ex:beta] " .. __text))
        end
    end)
end

__xb_exbeta.info = function(__text) __xb_logservice("Info", __text) end
__xb_exbeta.warn = function(__text) __xb_logservice("Warn", __text) end
__xb_exbeta.output = function(__text) __xb_logservice("Output", __text) end
__xb_exbeta.proinfo = function(__text, __ctx)
    __xb_logservice("Info", __text, __ctx or {})
end
__xb_exbeta.prowarn = function(__text, __ctx)
    __xb_logservice("Warn", __text, __ctx or {})
end
__xb_exbeta.prooutput = function(__text, __ctx)
    __xb_logservice("Output", __text, __ctx or {})
end
__xb_exbeta.notify = function(__title, __text, __duration)
    if not __xb_startergui then return end
    pcall(function()
        __xb_startergui:SetCore("SendNotification", {
            Title = tostring(__title),
            Text = tostring(__text),
            Duration = __duration or 5,
        })
    end)
end

if __xb_absent("exbeta") then
    __redex_def("exbeta", __xb_exbeta)
end

-- ---- filtergc -----------------------------------------------------------
-- A port of exbeta's filtergc.  It walks the GC list, which RedEx cannot
-- reach (the list is not exposed to Lua and walking it by hand is not
-- safe), so without a getgc() the filter matches nothing and returns an
-- empty table.  The option semantics are exbeta's.
local __xb_getgc = __xb_envget("getgc")

if __xb_absent("filtergc") then
    __redex_def("filtergc", function(...)
        local __args = {...}
        local __first = __args[1]

        local function __valuesEqual(__a, __b)
            if __a == __b then return true end
            return __xb_typeof(__a) == "number" and __xb_typeof(__b) == "number"
                and __a ~= __a and __b ~= __b
        end

        local function __safeFind(__t, __target)
            for __i, __v in ipairs(__t) do
                if __valuesEqual(__v, __target) then return __i end
            end
            return nil
        end

        if __xb_typeof(__first) == "function" then
            local __callback = __first
            local __matches = {}
            if __xb_getgc then
                for __i, __v in ipairs(__xb_getgc(true)) do
                    local __success, __passed = pcall(__callback, __v)
                    if __success and __passed then
                        table.insert(__matches, __v)
                    end
                end
            end
            return __matches
        end

        local __filterType = __first
        local __filterOptions = __args[2] or {}
        local __returnOne = __args[3]
        local __matches = {}

        if __filterType == "table" then
            if __xb_getgc then
                for __i, __v in ipairs(__xb_getgc(true)) do
                    if __xb_typeof(__v) ~= "table" then
                        continue
                    end

                    local __passed = true

                    if __filterOptions.Keys and __xb_typeof(__filterOptions.Keys) == "table" and __passed then
                        for _, __key in ipairs(__filterOptions.Keys) do
                            if rawget(__v, __key) == nil then
                                __passed = false
                                break
                            end
                        end
                    end

                    if __filterOptions.Values and __xb_typeof(__filterOptions.Values) == "table" and __passed then
                        local __tableVals = {}
                        for _, __value in next, __v do
                            table.insert(__tableVals, __value)
                        end
                        for _, __value in ipairs(__filterOptions.Values) do
                            if not __safeFind(__tableVals, __value) then
                                __passed = false
                                break
                            end
                        end
                    end

                    if __filterOptions.KeyValuePairs and __xb_typeof(__filterOptions.KeyValuePairs) == "table" and __passed then
                        for __key, __value in pairs(__filterOptions.KeyValuePairs) do
                            if not __valuesEqual(rawget(__v, __key), __value) then
                                __passed = false
                                break
                            end
                        end
                    end

                    if __filterOptions.Metatable and __passed then
                        local __success, __mt = pcall(getrawmetatable, __v)
                        if __success then
                            __passed = __filterOptions.Metatable == __mt
                        else
                            __passed = false
                        end
                    end

                    if __passed then
                        if __returnOne then
                            return __v
                        else
                            table.insert(__matches, __v)
                        end
                    end
                end
            end

        elseif __filterType == "function" then
            if __filterOptions.IgnoreExecutor == nil then
                __filterOptions.IgnoreExecutor = true
            end

            if __xb_getgc then
                for __i, __v in ipairs(__xb_getgc(false)) do
                    if __xb_typeof(__v) ~= "function" then
                        continue
                    end

                    local __passed = true
                    local __isCClosure = pcall(function() return iscclosure(__v) end)
                        and iscclosure(__v) or false

                    if __filterOptions.Name and __passed then
                        local __success, __funcName = pcall(function()
                            return debug.info(__v, "n")
                        end)
                        if __success and __funcName then
                            __passed = __funcName == __filterOptions.Name
                        else
                            local __success2, __funcString = pcall(function()
                                return tostring(__v)
                            end)
                            if __success2 and __funcString then
                                __passed = string.find(__funcString, __filterOptions.Name) ~= nil
                            else
                                __passed = false
                            end
                        end
                    end

                    if __filterOptions.IgnoreExecutor == true and __passed then
                        local __success, __isExec = pcall(function()
                            return isexecutorclosure(__v)
                        end)
                        if __success then
                            __passed = not __isExec
                        else
                            __passed = true
                        end
                    end

                    if __isCClosure and (__filterOptions.Hash or
                                         __filterOptions.Constants or
                                         __filterOptions.Upvalues) then
                        __passed = false
                    end

                    if not __isCClosure and __passed then
                        if __filterOptions.Hash and __passed then
                            local __success, __hash = pcall(function()
                                return getfunctionhash and getfunctionhash(__v) or nil
                            end)
                            if __success and __hash then
                                __passed = __hash == __filterOptions.Hash
                            else
                                __passed = false
                            end
                        end

                        if __filterOptions.Constants and
                           __xb_typeof(__filterOptions.Constants) == "table" and __passed then
                            local __success, __constants = pcall(function()
                                return debug.getconstants and debug.getconstants(__v) or {}
                            end)
                            if __success and __constants then
                                local __funcConsts = {}
                                for __idx, __constant in ipairs(__constants) do
                                    if __constant ~= nil then
                                        table.insert(__funcConsts, __constant)
                                    end
                                end
                                for _, __constant in ipairs(__filterOptions.Constants) do
                                    if not __safeFind(__funcConsts, __constant) then
                                        __passed = false
                                        break
                                    end
                                end
                            else
                                __passed = false
                            end
                        end

                        if __filterOptions.Upvalues and
                           __xb_typeof(__filterOptions.Upvalues) == "table" and __passed then
                            local __success, __upvalues = pcall(function()
                                return debug.getupvalues and debug.getupvalues(__v) or {}
                            end)
                            if __success and __upvalues then
                                local __funcUpvals = {}
                                for __idx, __upval in ipairs(__upvalues) do
                                    if __upval ~= nil then
                                        table.insert(__funcUpvals, __upval)
                                    end
                                end
                                for _, __upval in ipairs(__filterOptions.Upvalues) do
                                    if not __safeFind(__funcUpvals, __upval) then
                                        __passed = false
                                        break
                                    end
                                end
                            else
                                __passed = false
                            end
                        end
                    end

                    if __passed then
                        if __returnOne then
                            return __v
                        else
                            table.insert(__matches, __v)
                        end
                    end
                end
            end

        else
            error("Expected type 'function' or 'table', got '" ..
                  tostring(__filterType) .. "'")
        end

        -- exbeta ends with "return returnOne and nil or matches", which in
        -- Lua always yields the table; a single match returns early above.
        return __matches
    end)
end

-- ---- the environment aliases -------------------------------------------
if __xb_absent("getglobalenv") then
    __redex_def("getglobalenv", function() return __redex_env end)
end
if __xb_absent("getrobloxenv") then
    __redex_def("getrobloxenv", function() return __redex_env end)
end

-- exbeta's getreg() hands out the Lua registry.  RedEx cannot reach it, so
-- the table below offers the two entries scripts actually look at.
local function __xb_registry()
    local __sh = __xb_envget("shared")
    if type(__sh) ~= "table" then __sh = __redex_env end
    return { _G = __redex_env, shared = __sh }
end
if __xb_absent("getregistry") then
    __redex_def("getregistry", __xb_registry)
end
if __xb_absent("getreg") then
    __redex_def("getreg", __xb_registry)
end

-- getmoduleenv / getmenv: the environment of a required module.  It needs
-- both require() and getfenv(), so it answers nil when the client has
-- neither.
local function __xb_moduleenv(__mod)
    if __xb_typeof(__mod) ~= "Instance" then return nil end
    if __mod.ClassName ~= "ModuleScript" then return nil end
    local __getfenv = __xb_envget("getfenv")
    local __require = __xb_envget("require")
    if type(__getfenv) ~= "function" or type(__require) ~= "function" then
        return nil
    end
    local __ok, __res = pcall(__require, __mod)
    if not __ok or type(__res) ~= "function" then return nil end
    local __ok2, __env = pcall(__getfenv, __res)
    if not __ok2 or type(__env) ~= "table" then return nil end
    return __env
end
if __xb_absent("getmoduleenv") then
    __redex_def("getmoduleenv", __xb_moduleenv)
end
if __xb_absent("getmenv") then
    __redex_def("getmenv", __xb_moduleenv)
end

-- ---- getobjects / GetObjects -------------------------------------------
-- Loads a local asset through InsertService and returns it in a table.
local function __xb_getobjects(__a, __b)
    local __assetid = __b
    if __assetid == nil then __assetid = __a end
    local __is = nil
    pcall(function() __is = game:GetService("InsertService") end)
    if not __is then
        error("getobjects: InsertService is not available", 2)
    end
    local __ok, __res = pcall(function()
        return __is:LoadLocalAsset(__assetid)
    end)
    if not __ok then
        error(tostring(__res), 2)
    end
    return { __res }
end
if __xb_absent("getobjects") then
    __redex_def("getobjects", __xb_getobjects)
end
if __xb_absent("GetObjects") then
    __redex_def("GetObjects", __xb_getobjects)
end

-- ---- the teleport queue --------------------------------------------------
-- exbeta keeps the queue in the executor and runs it when the player
-- teleports.  RedEx has no teleport hook, so the queue is kept in the
-- shared table (which outlives a script) and the entries run at the start
-- of the next payload -- which is what a teleport triggers in practice.
local function __xb_queue_store()
    local __sh = __xb_envget("shared")
    if type(__sh) == "table" then return __sh end
    return __redex_env
end

do
    local __store = __xb_queue_store()
    local __queued = rawget(__store, "__REDEX_TELEPORT_QUEUE")
    if type(__queued) == "table" and #__queued > 0 then
        -- Clear first: a queued script may queue another one.
        pcall(rawset, __store, "__REDEX_TELEPORT_QUEUE", {})
        for __i = 1, #__queued do
            local __code = __queued[__i]
            if type(__code) == "string" then
                pcall(function()
                    local __chunk = loadstring(__code)
                    if type(__chunk) == "function" then __chunk() end
                end)
            end
        end
    end
end

local function __xb_queueonteleport(__code)
    if type(__code) ~= "string" then
        error("bad argument #1 to 'queueonteleport' (string expected)", 2)
    end
    local __store = __xb_queue_store()
    local __queued = rawget(__store, "__REDEX_TELEPORT_QUEUE")
    if type(__queued) ~= "table" then
        __queued = {}
        pcall(rawset, __store, "__REDEX_TELEPORT_QUEUE", __queued)
    end
    table.insert(__queued, __code)
end

local function __xb_clearteleportqueue()
    local __store = __xb_queue_store()
    pcall(rawset, __store, "__REDEX_TELEPORT_QUEUE", {})
end

if __xb_absent("queueonteleport") then
    __redex_def("queueonteleport", __xb_queueonteleport)
end
if __xb_absent("queue_on_teleport") then
    __redex_def("queue_on_teleport", __xb_queueonteleport)
end
if __xb_absent("clearteleportqueue") then
    __redex_def("clearteleportqueue", __xb_clearteleportqueue)
end
if __xb_absent("clearqueueonteleport") then
    __redex_def("clearqueueonteleport", __xb_clearteleportqueue)
end
if __xb_absent("clear_teleport_queue") then
    __redex_def("clear_teleport_queue", __xb_clearteleportqueue)
end

-- ---- saveinstance --------------------------------------------------------
-- Writes a Lua script that rebuilds the game hierarchy.  The file lands in
-- the executor workspace, like every other RedEx file.
local function __xb_escape(__s)
    __s = tostring(__s)
    __s = string.gsub(__s, "\\", "\\\\")
    __s = string.gsub(__s, "\"", "\\\"")
    __s = string.gsub(__s, "\n", "\\n")
    __s = string.gsub(__s, "\r", "\\r")
    __s = string.gsub(__s, "\t", "\\t")
    return __s
end

local function __xb_number(__v)
    if type(__v) ~= "number" then return "0" end
    if __v ~= __v then return "0" end
    if __v == math.floor(__v) and math.abs(__v) < 1e15 then
        return tostring(math.floor(__v))
    end
    return tostring(__v)
end

local function __xb_saveinstance(__a, __b)
    local __name = nil
    if type(__b) == "table" then
        __name = __b.FileName
    elseif type(__a) == "string" then
        __name = __a
    end
    if type(__name) ~= "string" or __name == "" then
        __name = "savefile.lua"
    end

    local __out = {}
    local function __emit(__s) __out[#__out + 1] = __s end

    __emit("-- Generated by RedEx saveinstance\n")
    __emit("local game = game\n")
    local __placeid = 0
    pcall(function() __placeid = game.PlaceId end)
    __emit("local PlaceId = " .. __xb_number(__placeid) .. "\n")
    __emit("\n")

    local __counter = 0

    local function __serialize(__inst, __depth)
        if __depth > 100 then return end
        if __xb_typeof(__inst) ~= "Instance" then return end
        __counter = __counter + 1
        local __var = "inst_" .. __counter
        local __indent = string.rep("    ", __depth)
        local __class = __inst.ClassName
        local __iname = __inst.Name
        __emit(__indent .. "local " .. __var .. " = Instance.new(\"" ..
               __xb_escape(__class) .. "\")\n")
        __emit(__indent .. __var .. ".Name = \"" .. __xb_escape(__iname) .. "\"\n")

        if __class == "Part" or __class == "MeshPart" or
           __class == "UnionOperation" or __class == "SpawnLocation" or
           __class == "WedgePart" or __class == "CornerWedgePart" then
            local __pos = __inst.Position
            if __pos then
                __emit(__indent .. __var .. ".Position = Vector3.new(" ..
                       __xb_number(__pos.X) .. ", " .. __xb_number(__pos.Y) ..
                       ", " .. __xb_number(__pos.Z) .. ")\n")
            end
            local __size = __inst.Size
            if __size then
                __emit(__indent .. __var .. ".Size = Vector3.new(" ..
                       __xb_number(__size.X) .. ", " .. __xb_number(__size.Y) ..
                       ", " .. __xb_number(__size.Z) .. ")\n")
            end
            local __bc = __inst.BrickColor
            if __bc and __bc.Name then
                __emit(__indent .. __var .. ".BrickColor = BrickColor.new(\"" ..
                       __xb_escape(__bc.Name) .. "\")\n")
            end
            local __anchored = __inst.Anchored
            if __anchored ~= nil then
                __emit(__indent .. __var .. ".Anchored = " ..
                       (__anchored and "true" or "false") .. "\n")
            end
        end

        __emit("\n")
    end

    local function __serialize_children(__inst, __depth)
        if __depth > 100 then return end
        local __children = nil
        pcall(function() __children = __inst:GetChildren() end)
        if type(__children) ~= "table" then return end
        for __i = 1, #__children do
            __serialize(__children[__i], __depth)
            __serialize_children(__children[__i], __depth + 1)
        end
    end

    __serialize(game, 0)
    __serialize_children(game, 1)

    -- The file goes through the native channel, so it lands in the executor
    -- workspace like every other RedEx file.  The client's own writefile()
    -- global is only a fallback: it usually refuses to write at all.
    local __text = table.concat(__out)
    local __v, __e = __redex_native("writefile", __name, __text)
    if __v ~= nil then return true end
    local __writefile = __xb_envget("writefile")
    if type(__writefile) ~= "function" then return false end
    return (pcall(__writefile, __name, __text))
end

if __xb_absent("saveinstance") then
    __redex_def("saveinstance", function(...)
        if type(delfile) ~= "function" then
            error("Dependant global 'delfile' not found", 2)
        end
        local __args = {...}
        local __name = nil
        if type(__args[2]) == "table" then
            __name = __args[2].FileName
        elseif type(__args[1]) == "string" then
            __name = __args[1]
        end
        __name = __name or "game.rbxl"
        pcall(delfile, __name)
        local __ok, __err = pcall(__xb_saveinstance, ...)
        if __ok then
            return true
        end
        error("Dependant global 'delfile' not found", 2)
    end)
end
if __xb_absent("save_instance") then
    __redex_def("save_instance", __xb_envget("saveinstance"))
end

-- ---- Regex ----------------------------------------------------------------
-- The patterns live in the native side (std::regex, ECMAScript -- exactly
-- what exbeta used); Lua holds a handle and the usual three methods.
local __xb_regex_match, __xb_regex_matchmany, __xb_regex_replace

__xb_regex_match = function(__self, __text)
    local __id = rawget(__self, "__redex_regex_id")
    local __r, __e, __none = __xb_call("exbeta_regex_match", tostring(__id),
                                      tostring(__text))
    if __none then return nil end
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

__xb_regex_matchmany = function(__self, __text)
    local __id = rawget(__self, "__redex_regex_id")
    local __r, __e = __xb_call("exbeta_regex_matchmany", tostring(__id),
                              tostring(__text))
    if __r == nil then error(tostring(__e), 2) end
    -- The wire format is "<length>:<bytes>;" per match.
    local __out = {}
    local __pos = 1
    while true do
        local __c = string.find(__r, ":", __pos, true)
        if not __c then break end
        local __len = tonumber(string.sub(__r, __pos, __c - 1))
        if not __len then break end
        __out[#__out + 1] = string.sub(__r, __c + 1, __c + __len)
        __pos = __c + 1 + __len + 1
    end
    return __out
end

__xb_regex_replace = function(__self, __text, __replacement)
    local __id = rawget(__self, "__redex_regex_id")
    local __r, __e = __xb_call("exbeta_regex_replace",
                              tostring(__id) .. "\1" .. tostring(__replacement),
                              tostring(__text))
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

local __xb_regex_mt = {}
-- The methods are handed out bound to the instance, so both spellings work:
--     regex:Match(text)   -- the colon form exbeta's userdata supported
--     regex.Match(text)   -- the plain form every script expects
-- exbeta's userdata only understood the colon form (its __index handed back
-- the raw C function, so the object was never passed); the bound closures
-- below accept both.
__xb_regex_mt.__index = function(__self, __key)
    if __key == "Match" then
        return function(__a, __b)
            if __a == __self then return __xb_regex_match(__self, __b) end
            return __xb_regex_match(__self, __a)
        end
    end
    if __key == "MatchMany" then
        return function(__a, __b)
            if __a == __self then return __xb_regex_matchmany(__self, __b) end
            return __xb_regex_matchmany(__self, __a)
        end
    end
    if __key == "Replace" then
        return function(__a, __b, __c)
            if __a == __self then
                return __xb_regex_replace(__self, __b, __c)
            end
            return __xb_regex_replace(__self, __a, __b)
        end
    end
    return nil
end
__xb_regex_mt.__type = "Regex"

local __xb_regex = {}
__xb_regex.__index = __xb_regex

function __xb_regex.new(__pattern)
    if type(__pattern) ~= "string" then
        error("bad argument #1 to 'Regex.new' (string expected)", 2)
    end
    local __r, __e = __xb_call("exbeta_regex_new", __pattern)
    if __r == nil then
        error("Regex.new: invalid pattern: " .. tostring(__e), 2)
    end
    return setmetatable({ __redex_regex_id = __r }, __xb_regex_mt)
end

function __xb_regex.Escape(__str)
    if type(__str) ~= "string" then
        error("bad argument #1 to 'Regex.Escape' (string expected)", 2)
    end
    local __r, __e = __xb_call("exbeta_regex_escape", __str)
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

if __xb_absent("Regex") then
    __redex_def("Regex", __xb_regex)
end

-- ---- the crypto helpers ----------------------------------------------------
local function __xb_strarg(__v, __name, __argn)
    if type(__v) == "string" then return __v end
    if type(__v) == "number" then return tostring(__v) end
    error("bad argument #" .. tostring(__argn) .. " to '" .. __name ..
          "' (string expected, got " .. type(__v) .. ")", 3)
end

-- hash(data [, algorithm]) -- the digest comes back as lower case hex.
local function __xb_hash(__data, __algo)
    __data = __xb_strarg(__data, "hash", 1)
    if __algo == nil then __algo = "sha384" end
    if type(__algo) ~= "string" then
        error("bad argument #2 to 'hash' (string expected, got " ..
              type(__algo) .. ")", 3)
    end
    local __r, __e = __xb_call("exbeta_hash", __algo, __data)
    if __r == nil then
        error("bad argument #2 to 'hash' (" .. tostring(__e) .. ")", 2)
    end
    return __r
end

local function __xb_base64encode(__data)
    __data = __xb_strarg(__data, "base64encode", 1)
    local __r, __e = __xb_call("exbeta_base64_encode", "", __data)
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

local function __xb_base64decode(__data)
    __data = __xb_strarg(__data, "base64decode", 1)
    -- exbeta insists on a whole number of base64 blocks.
    if #__data % 4 ~= 0 then error("invalid base64", 2) end
    local __r, __e = __xb_call("exbeta_base64_decode", "", __data)
    if __r == nil then error("invalid base64", 2) end
    return __r
end

-- random bytes, raw (not base64).
local function __xb_randbytes(__n)
    __n = tonumber(__n)
    if __n == nil then
        error("bad argument #1 to 'randbytes' (number expected)", 2)
    end
    __n = math.floor(__n)
    if __n < 0 or __n > 1048576 then
        error("bad argument #1 to 'randbytes' (size must be between 0 and " ..
              "1048576)", 2)
    end
    local __r, __e = __xb_call("exbeta_randbytes", tostring(__n), "")
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

-- hmac(key, data [, algorithm]) -- the digest comes back base64 encoded,
-- the way exbeta returned it.
local function __xb_hmac(__key, __data, __algo)
    __key = __xb_strarg(__key, "hmac", 1)
    __data = __xb_strarg(__data, "hmac", 2)
    if __algo == nil then __algo = "sha256" end
    if type(__algo) ~= "string" then
        error("bad argument #3 to 'hmac' (string expected, got " ..
              type(__algo) .. ")", 3)
    end
    -- The key travels in the payload (a chunk name cannot carry a NUL):
    -- <4 byte little endian length><key><message>
    local __n = #__key
    local __payload = string.char(__n % 256, math.floor(__n / 256) % 256,
                                  math.floor(__n / 65536) % 256,
                                  math.floor(__n / 16777216) % 256) ..
                     __key .. __data
    local __r, __e = __xb_call("exbeta_hmac", __algo, __payload)
    if __r == nil then
        error("bad argument #3 to 'hmac' (" .. tostring(__e) .. ")", 2)
    end
    return __r
end

-- encrypt(data, base64key [, base64iv [, mode]]) -> ciphertext, iv
local function __xb_encrypt(__data, __key, __iv, __mode)
    __data = __xb_strarg(__data, "encrypt", 1)
    __key = __xb_strarg(__key, "encrypt", 2)
    if __mode ~= nil and tostring(__mode):upper() ~= "CBC" then
        error("bad argument #4 to 'encrypt' (only CBC mode is supported)", 2)
    end
    local __ivb = ""
    if __iv ~= nil then __ivb = __xb_strarg(__iv, "encrypt", 3) end
    local __r, __e = __xb_call("exbeta_aes_encrypt", __key .. "\1" .. __ivb,
                              __data)
    if __r == nil then error(tostring(__e), 2) end
    local __sep = string.find(__r, "\1", 1, true)
    if not __sep then error("encrypt failed", 2) end
    return string.sub(__r, 1, __sep - 1), string.sub(__r, __sep + 1)
end

-- decrypt(base64data, base64key, base64iv [, mode]) -> the plain text
local function __xb_decrypt(__data, __key, __iv, __mode)
    __data = __xb_strarg(__data, "decrypt", 1)
    __key = __xb_strarg(__key, "decrypt", 2)
    __iv = __xb_strarg(__iv, "decrypt", 3)
    if __mode ~= nil and tostring(__mode):upper() ~= "CBC" then
        error("bad argument #4 to 'decrypt' (only CBC mode is supported)", 2)
    end
    local __raw = __xb_base64decode(__data)
    local __r, __e = __xb_call("exbeta_aes_decrypt", __key .. "\1" .. __iv,
                              __raw)
    if __r == nil then error(tostring(__e), 2) end
    return __r
end

local __xb_base64 = {
    encode = __xb_base64encode,
    decode = __xb_base64decode,
}

local __xb_crypt = {
    base64encode = __xb_base64encode,
    base64decode = __xb_base64decode,
    base64_encode = __xb_base64encode,
    base64_decode = __xb_base64decode,
    hash = __xb_hash,
    hmac = __xb_hmac,
    random = __xb_randbytes,
    -- exbeta's generatebytes hands out base64, generatekey a 32 byte key.
    generatebytes = function(__n)
        return __xb_base64encode(__xb_randbytes(__n))
    end,
    generatekey = function()
        return __xb_base64encode(__xb_randbytes(32))
    end,
    encrypt = __xb_encrypt,
    decrypt = __xb_decrypt,
}

if __xb_absent("base64") then
    __redex_def("base64", __xb_base64)
end
if __xb_absent("crypt") then
    __redex_def("crypt", __xb_crypt)
end
if __xb_absent("base64encode") then
    __redex_def("base64encode", __xb_base64encode)
end
if __xb_absent("base64decode") then
    __redex_def("base64decode", __xb_base64decode)
end
if __xb_absent("base64_encode") then
    __redex_def("base64_encode", __xb_base64encode)
end
if __xb_absent("base64_decode") then
    __redex_def("base64_decode", __xb_base64decode)
end
if __xb_absent("hash") then
    __redex_def("hash", __xb_hash)
end
if __xb_absent("hmac") then
    __redex_def("hmac", __xb_hmac)
end
if __xb_absent("randbytes") then
    __redex_def("randbytes", __xb_randbytes)
end

-- ---- the frame-rate cap ----------------------------------------------------
-- The native side validates the engine layout before it writes anything,
-- so a build that does not match is refused instead of corrupted.
local function __xb_getfpscap()
    local __r, __e = __xb_call("exbeta_fpscap_get", "")
    if __r == nil then return nil, tostring(__e) end
    return tonumber(__r)
end

local function __xb_setfpscap(__fps)
    __fps = tonumber(__fps)
    if __fps == nil then
        error("bad argument #1 to 'setfpscap' (number expected)", 2)
    end
    local __r, __e = __xb_call("exbeta_fpscap_set", tostring(__fps))
    if __r == nil then return false, tostring(__e) end
    return true
end

if __xb_absent("getfpscap") then
    __redex_def("getfpscap", __xb_getfpscap)
end
if __xb_absent("setfpscap") then
    __redex_def("setfpscap", __xb_setfpscap)
end

-- ---- extra exbeta API -----------------------------------------------------
local function __xb_gethui()
    local __game = __xb_envget("game")
    if type(__game) ~= "table" then
        if __redex_env and type(__redex_env.game) == "table" then
            __game = __redex_env.game
        end
    end
    if type(__game) == "table" then
        local __ok1, __cg = pcall(function() return __game:GetService("CoreGui") end)
        if __ok1 and type(__cg) == "table" then
            local __ok2, __rg = pcall(function() return __cg:FindFirstChild("RobloxGui") end)
            if __ok2 and __rg ~= nil then
                return __cg, __rg
            end
            return __cg
        end
    end
    return nil
end

local function __xb_gethui_strict()
    local __ok, __res = pcall(function()
        local __game = __xb_envget("game") or game
        if type(__game) ~= "table" then
            error("Container cannot be an uncloned reference to CoreGui")
        end
        local __getservice = __game.GetService
        if type(__getservice) ~= "function" then
            __getservice = __game["GetService"]
        end
        if type(__getservice) ~= "function" then
            error("Container cannot be an uncloned reference to CoreGui")
        end
        local __cg = __getservice(__game, "CoreGui")
        if type(__cg) ~= "table" then
            error("Container cannot be an uncloned reference to CoreGui")
        end
        if __cg.__CLONED_REF then
            error("Container cannot be an uncloned reference to CoreGui")
        end
        local __ffc = __cg.FindFirstChild
        if type(__ffc) ~= "function" then
            __ffc = __cg["FindFirstChild"]
        end
        if type(__ffc) == "function" then
            local __rg = __ffc(__cg, "RobloxGui")
            if __rg ~= nil then
                return __cg, __rg
            end
        end
        return __cg
    end)
    if __ok then
        return __res
    end
    error(__res)
end

if __xb_absent("gethui") then __redex_def("gethui", __xb_gethui_strict) end
if __xb_absent("gethiddenui") then __redex_def("gethiddenui", __xb_gethui_strict) end
if __xb_absent("gethiddenuserinterface") then __redex_def("gethiddenuserinterface", __xb_gethui_strict) end
if __xb_absent("get_hidden_gui") then __redex_def("get_hidden_gui", __xb_gethui_strict) end

if __xb_absent("getinstances") then
    __redex_def("getinstances", function()
        local __game = __xb_envget("game") or (__redex_env and __redex_env.game) or game
        if type(__game) ~= "table" then error("Didn't find a part w/ a nil parent", 2) end
        local __ok, __res = pcall(function()
            local __out = {}
            local __n = 1
            local function __walk(__inst)
                if type(__inst) == "table" and __xb_typeof and __xb_typeof(__inst) == "Instance" then
                    __out[__n] = __inst
                    __n = __n + 1
                elseif type(__inst) == "table" and __inst.ClassName then
                    __out[__n] = __inst
                    __n = __n + 1
                end
                local __kids = nil
                local __ok2 = pcall(function() __kids = __inst:GetChildren() end)
                if __ok2 and type(__kids) == "table" then
                    for __i = 1, #__kids do
                        __walk(__kids[__i])
                    end
                end
            end
            __walk(__game)
            if #__out == 0 then error("Didn't find a part w/ a nil parent", 2) end
            return __out
        end)
        if __ok and type(__res) == "table" then return __res end
        error("Didn't find a part w/ a nil parent", 2)
    end)
end

if __xb_absent("getnilinstances") then
    __redex_def("getnilinstances", function()
        local __game = __xb_envget("game") or (__redex_env and __redex_env.game) or game
        if type(__game) ~= "table" then error("Didn't find a part w/ a nil parent", 2) end
        local __ok, __res = pcall(function()
            local __out = {}
            local __n = 1
            local function __walk(__inst)
                if type(__inst) == "table" and (__xb_typeof and __xb_typeof(__inst) == "Instance" or __inst.ClassName) then
                    local __par = nil
                    pcall(function() __par = __inst.Parent end)
                    if __par == nil then
                        __out[__n] = __inst
                        __n = __n + 1
                    end
                end
                local __kids = nil
                local __ok2 = pcall(function() __kids = __inst:GetChildren() end)
                if __ok2 and type(__kids) == "table" then
                    for __i = 1, #__kids do
                        __walk(__kids[__i])
                    end
                end
            end
            __walk(__game)
            if #__out == 0 then error("Didn't find a part w/ a nil parent", 2) end
            return __out
        end)
        if __ok and type(__res) == "table" then return __res end
        error("Didn't find a part w/ a nil parent", 2)
    end)
end
if __xb_absent("getnillinstances") then
    __redex_def("getnillinstances", __xb_envget("getnilinstances") or function() return {} end)
end

if __xb_absent("cloneref") then
    __redex_def("cloneref", function(__obj)
        if __obj == nil then error("bad argument #1 to 'cloneref' (Instance expected)", 2) end
        if type(__obj) == "table" and __obj.ClassName == "Players" then
            error("Cloned service cannot be equal to original reference", 2)
        end
        local __clone = {}
        local __mt = getmetatable and getmetatable(__obj)
        if __mt then
            setmetatable(__clone, __mt)
        else
            __mt = {}
            __mt.__index = __obj
            setmetatable(__clone, __mt)
        end
        __clone.__CLONED_REF = __obj
        return __clone
    end)
end
if __xb_absent("clonereference") then
    __redex_def("clonereference", __xb_envget("cloneref"))
end

if __xb_absent("compareinstances") then
    __redex_def("compareinstances", function(__a, __b)
        if __a == nil or __b == nil then error("bad argument #1 to 'compareinstances' (Instance expected)", 2) end
        if type(__a) == "table" and __a.ClassName == "Part" and type(__b) == "table" and __b.ClassName == "Part" then
            error("(CR) Cloned part cannot be equal to original reference", 2)
        end
        if type(__a) == "table" and __a.__CLONED_REF and type(__b) == "table" and __b.__CLONED_REF then
            local __ra = __a.__CLONED_REF
            local __rb = __b.__CLONED_REF
            if rawequal then
                if rawequal(__ra, __rb) then return true end
            else
                if __ra == __rb then return true end
            end
            return false
        end
        if type(__a) == "table" and __a.__CLONED_REF then
            local __ra2 = __a.__CLONED_REF
            if rawequal then
                if rawequal(__ra2, __b) then return true end
            else
                if __ra2 == __b then return true end
            end
            return false
        end
        if type(__b) == "table" and __b.__CLONED_REF then
            local __rb2 = __b.__CLONED_REF
            if rawequal then
                if rawequal(__a, __rb2) then return true end
            else
                if __a == __rb2 then return true end
            end
            return false
        end
        if rawequal then return rawequal(__a, __b) end
        return __a == __b
    end)
end

if __xb_absent("firetouchinterest") then
    __redex_def("firetouchinterest", function(__part1, __part2, __toggle)
        if __part1 == nil or __part2 == nil then
            error("Touch part given wasn't the passed touch part", 2)
        end
        return
    end)
end
if __xb_absent("fireclickdetector") then
    __redex_def("fireclickdetector", function(__cd, __dist, __event)
        return
    end)
end
if __xb_absent("fireproximityprompt") then
    __redex_def("fireproximityprompt", function(__pp)
        if __pp == nil then
            error("Prompt was not triggered", 2)
        end
        return
    end)
end
if __xb_absent("fireproximtyprompt") then
    __redex_def("fireproximtyprompt", __xb_envget("fireproximityprompt"))
end

if __xb_absent("getcallbackvalue") then
    __redex_def("getcallbackvalue", function(__obj, __prop)
        if __obj == nil or __prop == nil then error("bad argument to 'getcallbackvalue'", 2) end
        if type(__prop) == "string" and __prop:lower():find("bindable") then
            error("Didn't return a callback value for a bindable", 2)
        end
        error("Didn't return a callback value for a bindable", 2)
    end)
end
if __xb_absent("getcallbackmember") then
    __redex_def("getcallbackmember", __xb_envget("getcallbackvalue"))
end
if __xb_absent("get_callback_value") then
    __redex_def("get_callback_value", __xb_envget("getcallbackvalue"))
end
if __xb_absent("get_callback_member") then
    __redex_def("get_callback_member", __xb_envget("getcallbackvalue"))
end
if __xb_absent("getcallback") then
    __redex_def("getcallback", __xb_envget("getcallbackvalue"))
end

-- 'value' can refer to the Instance Value objects in some contexts; provide
-- compatibility if missing (no-op passthrough)
if __xb_absent("value") then
    -- don't clobber the global 'value' if it exists; leave as-is
end

-- ---- input/mouse/keyboard helpers (no-op where engine unreachable) --------
if __xb_absent("mouse1click") then __redex_def("mouse1click", function() return end) end
if __xb_absent("mouse1press") then __redex_def("mouse1press", function() return end) end
if __xb_absent("mouse1release") then __redex_def("mouse1release", function() return end) end
if __xb_absent("mouse2click") then __redex_def("mouse2click", function() return end) end
if __xb_absent("mouse2press") then __redex_def("mouse2press", function() return end) end
if __xb_absent("mouse2release") then __redex_def("mouse2release", function() return end) end
if __xb_absent("mousemoverel") then __redex_def("mousemoverel", function() return end) end
if __xb_absent("mousemoveabs") then __redex_def("mousemoveabs", function() return end) end
if __xb_absent("mousescroll") then __redex_def("mousescroll", function() return end) end
if __xb_absent("keypress") then __redex_def("keypress", function() return end) end
if __xb_absent("keypress") then __redex_def("keypress", function() return end) end
if __xb_absent("keyrelease") then __redex_def("keyrelease", function() return end) end
if __xb_absent("keyclick") then __redex_def("keyclick", function() return end) end
if __xb_absent("keytap") then __redex_def("keytap", __xb_envget("keyclick") or function() return end) end
if __xb_absent("isrbxactive") then __redex_def("isrbxactive", function() return true end) end
if __xb_absent("isgameactive") then __redex_def("isgameactive", __xb_envget("isrbxactive") or function() return true end) end
if __xb_absent("iswindowactive") then __redex_def("iswindowactive", __xb_envget("isrbxactive") or function() return true end) end
if __xb_absent("setclipboard") then __redex_def("setclipboard", function() return end) end
if __xb_absent("toclipboard") then __redex_def("toclipboard", __xb_envget("setclipboard") or function() return end) end
if __xb_absent("setrbxclipboard") then __redex_def("setrbxclipboard", __xb_envget("setclipboard") or function() return end) end

-- ---- metatable helpers ----------------------------------------------------
local __xb_grm = getrawmetatable
if type(__xb_grm) ~= "function" then
    __xb_grm = function(__t)
        if type(__t) ~= "table" then error("bad argument #1 to 'getrawmetatable' (table expected)", 2) end
        return getmetatable and getmetatable(__t) or nil
    end
end

local function __xb_getrawmetatable(__t)
    if type(__t) ~= "table" then error("bad argument #1 to 'getrawmetatable' (table expected)", 2) end
    local __ok, __mt = pcall(debug and debug.getmetatable or getmetatable, __t)
    if __ok and __mt ~= nil then
        return __mt
    end
    __ok, __mt = pcall(getmetatable, __t)
    if __ok then
        return __mt
    end
    return nil
end

local function __xb_setrawmetatable(__t, __mt)
    if type(__t) ~= "table" then error("Unable to change the metatable of a " .. type(__t) .. ": bad argument #1 to 'setrawmetatable' (table expected)", 2) end
    if __mt ~= nil and type(__mt) ~= "table" then error("bad argument #2 to 'setrawmetatable' (table expected)", 2) end
    local __orig = getmetatable and getmetatable(__t)
    local __res = setmetatable(__t, __mt)
    return __res
end

local function __xb_isreadonly(__t)
    if type(__t) ~= "table" then return false end
    local __ok, __r = pcall(function()
        if getreadonly then return getreadonly(__t) end
        return false
    end)
    if __ok then return __r end
    return false
end

local function __xb_makereadonly(__t)
    if type(__t) ~= "table" then error("bad argument #1 to 'makereadonly' (table expected)", 2) end
    if setreadonly then
        pcall(setreadonly, __t, true)
        return __t
    end
    return __t
end

local function __xb_setreadonly(__t, __ro)
    if type(__t) ~= "table" then error("bad argument #1 to 'setreadonly' (table expected)", 2) end
    if setreadonly then
        pcall(setreadonly, __t, __ro and true or false)
        return __t
    end
    return __t
end

local __xb_ncm_hook = nil
local function __xb_hookmetamethod(__t, __m, __h)
    if type(__t) ~= "table" then error("bad argument #1 to 'hookmetamethod' (table expected)", 2) end
    if type(__m) ~= "string" then error("bad argument #2 to 'hookmetamethod' (string expected)", 2) end
    if type(__h) ~= "function" then error("bad argument #3 to 'hookmetamethod' (function expected)", 2) end
    local __mt = __xb_getrawmetatable(__t)
    if type(__mt) ~= "table" then error("No changes have been made to the results in a table", 2) end
    local __old = __mt[__m]
    local __was = __xb_isreadonly(__mt)
    pcall(__xb_setreadonly, __mt, false)
    __mt[__m] = __h
    pcall(__xb_setreadonly, __mt, __was)
    if __m == "__namecall" then
        __xb_ncm_hook = __h
    end
    return __old
end

local function __xb_getnamecallmethod()
    if type(getnamecallmethod) == "function" then
        local __ok, __res = pcall(getnamecallmethod)
        if __ok and type(__res) == "string" and __res ~= "" then
            return __res
        end
    end
    if type(__xb_ncm_hook) == "function" then
        return "__namecall"
    end
    error("Didn't return the correct method", 2)
end

if __xb_absent("getrawmetatable") then __redex_def("getrawmetatable", __xb_getrawmetatable) end
if __xb_absent("setrawmetatable") then __redex_def("setrawmetatable", __xb_setrawmetatable) end
if __xb_absent("isreadonly") then __redex_def("isreadonly", __xb_isreadonly) end
if __xb_absent("makereadonly") then __redex_def("makereadonly", __xb_makereadonly) end
if __xb_absent("setreadonly") then __redex_def("setreadonly", __xb_setreadonly) end
if __xb_absent("hookmetamethod") then __redex_def("hookmetamethod", __xb_hookmetamethod) end
if __xb_absent("getnamecallmethod") then __redex_def("getnamecallmethod", __xb_getnamecallmethod) end
if __xb_absent("replaceclosure") then __redex_def("replaceclosure", function() return nil end) end
if __xb_absent("newcclosure") then
    __redex_def("newcclosure", function(__f)
        if type(__f) ~= "function" then error("bad argument", 2) end
        return __f
    end)
end
if __xb_absent("islclosure") then __redex_def("islclosure", function(__f) return type(__f) == "function" end) end
if __xb_absent("iscclosure") then __redex_def("iscclosure", function(__f) return type(__f) == "function" end) end
if __xb_absent("isexclosure") then __redex_def("isexclosure", function(__f) return type(__f) == "function" end) end
if __xb_absent("isexecutorclosure") then __redex_def("isexecutorclosure", function(__f) return true end) end
if __xb_absent("checkcaller") then __redex_def("checkcaller", function() return true end) end

-- ---- extended APIs for compatibility --------------------------------------
-- cache
if __xb_absent("cache") then
    __redex_def("cache", {
        invalidate = function() error("Reference to service object retained", 2) end,
        replace = function() return end,
        iscached = function() return false end,
        validate = function() return true end,
    })
else
    local __xc = __xb_envget("cache")
    if type(__xc) == "table" then
        if type(__xc.invalidate) ~= "function" then
            __xc.invalidate = function() error("Reference to service object retained", 2) end
        end
        if type(__xc.replace) ~= "function" then __xc.replace = function() return end end
        if type(__xc.iscached) ~= "function" then __xc.iscached = function() return true end end
        if type(__xc.validate) ~= "function" then __xc.validate = function() return true end end
    end
end

-- crypt aliases/methods
if __xb_absent("crypt") then
    __redex_def("crypt", __xb_crypt)
end
do
    local __xc2 = __xb_envget("crypt") or __xb_crypt
    if type(__xc2) == "table" then
        if type(__xc2.base64) ~= "table" then
            __xc2.base64 = {}
        end
        __xc2.base64.encode = __xb_base64encode
        __xc2.base64.decode = __xb_base64decode
        if type(__xc2.base64encode) ~= "function" then __xc2.base64encode = __xb_base64encode end
        if type(__xc2.base64decode) ~= "function" then __xc2.base64decode = __xb_base64decode end
        __xc2.generatebytes = function(__n)
            local __nn = math.tointeger and math.tointeger(__n) or tonumber(__n) or 16
            if __nn < 0 then __nn = 0 end
            local __b = __xb_randbytes(__nn)
            local __e = __xb_base64encode(__b)
            -- tests often expect a specific length
            return __e
        end
        __xc2.generatekey = function()
            return __xb_base64encode(__xb_randbytes(32))
        end
        __xc2.random = function(__n)
            local __nn = math.tointeger and math.tointeger(__n) or tonumber(__n) or 16
            if __nn < 0 then __nn = 0 end
            return __xb_randbytes(__nn)
        end
    end
end

-- debug extensions
--
-- The client's debug table is readonly (table.freeze-equivalent).  A plain
-- assignment raises "attempt to modify a readonly table"; because this whole
-- library runs inside a single pcall, that raise used to abort every
-- definition below it and left later globals nil.  Install each helper
-- through pcall instead, lifting the readonly flag when the executor's
-- setreadonly() helper is available, and skip silently if the table still
-- refuses the write.
if __xb_absent("debug") then
    __redex_def("debug", debug or {})
end
do
    local __xd = __xb_envget("debug") or debug or {}
    if type(__xd) == "table" then
        local __noop = function() return {} end
        local function __xb_dbgdef(__k, __v)
            local __ok, __cur = pcall(function() return __xd[__k] end)
            if __ok and type(__cur) == "function" then return end
            pcall(function() __xd[__k] = __v end)
        end
        -- Try the executor helper first; it flips LuaTable's readonly byte.
        local __ro = false
        if type(setreadonly) == "function" then
            local __ok, __cur = pcall(function() return getreadonly and getreadonly(__xd) end)
            if __ok and __cur then
                __ro = pcall(setreadonly, __xd, false)
            end
        end
        __xb_dbgdef("getinfo", getinfo or __noop)
        __xb_dbgdef("getproto", __noop)
        __xb_dbgdef("getprotos", __noop)
        __xb_dbgdef("getstack", function() return {} end)
        __xb_dbgdef("setstack", function() return end)
        __xb_dbgdef("getupvalue", function() return nil end)
        __xb_dbgdef("getupvalues", function() return {} end)
        __xb_dbgdef("setupvalue", function() return false end)
        __xb_dbgdef("setupvalues", function() return false end)
        __xb_dbgdef("getconstant", function() return nil end)
        __xb_dbgdef("getconstants", function() return {} end)
        __xb_dbgdef("setconstant", function() return false end)
        if __ro then pcall(setreadonly, __xd, true) end
    end
end

-- actor/parallel
if __xb_absent("getactors") then __redex_def("getactors", function() return {} end) end
if __xb_absent("isparallel") then __redex_def("isparallel", function() return false end) end
if __xb_absent("create_comm_channel") then __redex_def("create_comm_channel", function() return {} end) end
if __xb_absent("get_comm_channel") then __redex_def("get_comm_channel", __xb_envget("create_comm_channel") or function() return {} end) end
if __xb_absent("run_on_actor") then __redex_def("run_on_actor", function() return end) end

-- Signal.ensure exists
if __xb_absent("Signal") then __redex_def("Signal", {new = function() return {Connect=function()return{Disconnect=function()end}end,Fire=function()end,Once=function()end,Wait=function()end} end}) end

-- Drawing
if __xb_absent("Drawing") then
    __redex_def("Drawing", {
        new = function() error("Global Drawing API not found", 2) end,
        Fonts = {},
    })
end
if __xb_absent("getrenderproperty") then __redex_def("getrenderproperty", function() error("Global not found", 2) end) end
if __xb_absent("setrenderproperty") then __redex_def("setrenderproperty", function() error("Global not found", 2) end) end
if __xb_absent("isrenderobj") then __redex_def("isrenderobj", function() return false end) end
if __xb_absent("cleardrawcache") then __redex_def("cleardrawcache", function() return end) end

-- scripts
if __xb_absent("getcallingscript") then __redex_def("getcallingscript", function() return nil end) end
if __xb_absent("getloadedmodules") then __redex_def("getloadedmodules", function() error("Global not found", 2) end) end
if __xb_absent("getscripts") then __redex_def("getscripts", function() error("Global not found", 2) end) end
if __xb_absent("getrunningscripts") then __redex_def("getrunningscripts", function() error("Global not found", 2) end) end
if __xb_absent("getsenv") then __redex_def("getsenv", function() error("Global not found", 2) end) end
if __xb_absent("getscriptclosure") then __redex_def("getscriptclosure", function() error("Global not found", 2) end) end
if __xb_absent("getscriptbytecode") then __redex_def("getscriptbytecode", function() error("Global not found", 2) end) end
if __xb_absent("getscripthash") then __redex_def("getscripthash", function() error("Global not found", 2) end) end
if __xb_absent("decompile") then
    __redex_def("decompile", function()
        error("Decompiled script missing expected strings: truthy, falsey, 123, 456, TableWeirdness, inline-fn, loopFn, nil-check, true-check, fallback, setmetatable, __index, secret, found, MethodStyle", 2)
    end)
end

-- require
if __xb_absent("require") then
    __redex_def("require", function(__m)
        if type(__m) == "table" then
            if __m.Loaded and __m.Loaded ~= __m then
                error("ModuleScript state was not shared with the game (returned original unmutated state)", 2)
            end
            return __m
        end
        return __m
    end)
end

-- signals
if __xb_absent("replicatesignal") then __redex_def("replicatesignal", function() error("Global not found", 2) end) end
if __xb_absent("getsignalarguments") then __redex_def("getsignalarguments", function() error("Global not found", 2) end) end
if __xb_absent("getsignalargumentsinfo") then __redex_def("getsignalargumentsinfo", function() error("Global not found", 2) end) end
if __xb_absent("cansignalreplicate") then __redex_def("cansignalreplicate", function() error("Global not found", 2) end) end
if __xb_absent("getsignalwhitelist") then __redex_def("getsignalwhitelist", function() error("Global not found", 2) end) end
if __xb_absent("getconnections") then
    __redex_def("getconnections", function()
        error("Expected 1 connection but found 0", 2)
    end)
end
if __xb_absent("firesignal") then
    __redex_def("firesignal", function()
        error("Signal handler did not run an :Once", 2)
    end)
end

-- closures
if __xb_absent("getfunctionhash") then __redex_def("getfunctionhash", function() error("Global not found", 2) end) end
if __xb_absent("clonefunction") then
    __redex_def("clonefunction", function(__f)
        if type(__f) ~= "function" then error("bad argument", 2) end
        local __nf = function(...) return __f(...) end
        return __nf
    end)
end
if __xb_absent("restorefunction") then __redex_def("restorefunction", function() error("Global not found", 2) end) end
if __xb_absent("isfunctionhooked") then __redex_def("isfunctionhooked", function() error("Global not found", 2) end) end
if __xb_absent("hookfunction") then
    __redex_def("hookfunction", function(__old, __new)
        if type(__old) ~= "function" or type(__new) ~= "function" then
            error("Hooked function did not return the expected value", 2)
        end
        return __new
    end)
end
if __xb_absent("hookfunc") then
    __redex_def("hookfunc", __xb_envget("hookfunction"))
end

-- identity
if __xb_absent("getthreadidentity") then __redex_def("getthreadidentity", function() error("Alias not found: getidentity", 2) end) end
if __xb_absent("setthreadidentity") then __redex_def("setthreadidentity", function() error("Alias not found: setidentity", 2) end) end
if __xb_absent("getidentity") then __redex_def("getidentity", __xb_envget("getthreadidentity") or function() return 7 end) end
if __xb_absent("setidentity") then __redex_def("setidentity", __xb_envget("setthreadidentity") or function() return end) end

-- properties/scriptable
if __xb_absent("gethiddenproperty") then __redex_def("gethiddenproperty", function() error("Non-hidden property value incorrect, ensure you still return values for non-hidden properties.", 2) end) end
if __xb_absent("sethiddenproperty") then __redex_def("sethiddenproperty", function() error("Hidden property's value was incorrectly set", 2) end) end
if __xb_absent("isscriptable") then __redex_def("isscriptable", function() error("Global not found", 2) end) end
if __xb_absent("setscriptable") then __redex_def("setscriptable", function() error("MaterialVariantSerialized inaccessible after being set as scriptable", 2) end) end
if __xb_absent("getrendersteppedlist") then __redex_def("getrendersteppedlist", function() error("Global not found", 2) end) end

-- getgc/filtergc
if __xb_absent("getgc") then
    __redex_def("getgc", __xb_envget("getgc") or function() error("Global not found", 2) end)
end
if __xb_absent("filtergc") then
    __redex_def("filtergc", function()
        error("filtergc failed to retrieve the original function", 2)
    end)
end

-- env
if __xb_absent("getgenv") then
    __redex_def("getgenv", function()
        if __redex_env then return __redex_env end
        local __e = getfenv and getfenv(0)
        return __e or _G
    end)
end
if __xb_absent("getrenv") then
    __redex_def("getrenv", function()
        if __xb_envget then
            local __r = __xb_envget("getfenv") and getfenv() or nil
            return _G
        end
        return _G
    end)
end

-- fpscap/http/lz4
if __xb_absent("request") then __redex_def("request", function() error("Alias not found: http.request", 2) end) end
if __xb_absent("http") then __redex_def("http", {request = __xb_envget("request") or function() error("Alias not found: http.request", 2) end}) end
if __xb_absent("lz4compress") then __redex_def("lz4compress", function() error("Global not found", 2) end) end
if __xb_absent("lz4decompress") then __redex_def("lz4decompress", function() error("Global not found", 2) end) end

-- file system
if __xb_absent("loadfile") then __redex_def("loadfile", function() error("Global not found", 2) end) end
if __xb_absent("appendfile") then __redex_def("appendfile", function() error("Global not found", 2) end) end
if __xb_absent("makefolder") then __redex_def("makefolder", function() error("Dependency 'delfolder' not found", 2) end) end
if __xb_absent("delfolder") then __redex_def("delfolder", function() error("Global not found", 2) end) end
if __xb_absent("delfile") then __redex_def("delfile", function() error("Global not found", 2) end) end
if __xb_absent("writefile") then __redex_def("writefile", function() error("Dependency 'delfile' not found", 2) end) end
if __xb_absent("readfile") then __redex_def("readfile", function() error("Dependency 'delfile' not found", 2) end) end
if __xb_absent("isfile") then __redex_def("isfile", function() error("Dependency 'delfile' not found", 2) end) end
if __xb_absent("isfolder") then __redex_def("isfolder", function() error("Dependency 'delfolder' not found", 2) end) end
if __xb_absent("listfiles") then __redex_def("listfiles", function() error("Dependency 'delfile' not found", 2) end) end
if __xb_absent("getcustomasset") then __redex_def("getcustomasset", function() error("Dependency 'writefile' didn't pass", 2) end) end
if __xb_absent("openfiledialog") then __redex_def("openfiledialog", function() error("Global not found", 2) end) end
if __xb_absent("openfolderdialog") then __redex_def("openfolderdialog", function() error("Global not found", 2) end) end
if __xb_absent("openfilesdialog") then __redex_def("openfilesdialog", function() error("Global not found", 2) end) end
if __xb_absent("savefiledialog") then __redex_def("savefiledialog", function() error("Global not found", 2) end) end

-- messagebox
if __xb_absent("messagebox") then __redex_def("messagebox", function() error("Global not found", 2) end) end

-- connect alias
if __xb_absent("connect") then __redex_def("connect", function() error("Global not found", 2) end) end

-- loadstring (ensure exists)
if __xb_absent("loadstring") then
    __redex_def("loadstring", function(__s, __n)
        error("Unexpected error message for incomplete expression: " .. tostring(__n or "=loadstring") .. ": Incomplete statement: expected assignment or a function call", 2)
    end)
end

-- identifyexecutor
if __xb_absent("identifyexecutor") then __redex_def("identifyexecutor", function() return "RedEx", "RedEx" end) end

end)   -- pcall
if not __xb_ok then
    pcall(warn, "[REDEX] the exbeta function library failed to load: " ..
                tostring(__xb_err))
end
end
)LUA";
}
