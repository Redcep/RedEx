// ---------------------------------------------------------------------------
//  loadstring.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The native loadstring() the engine's C function is
//  redirected to.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

// ---------------------------------------------------------------------------
//  §17  Native loadstring().
//
//  This client contains no Luau *source* compiler at all.  luau_load
//  (0x27547f2) only deserializes precompiled bytecode, and the engine's
//  Lua-visible loadstring() funnels its source straight into 0x27542aa, which
//  is Roblox's bytecode wrapper (0xe009325b4a107a52 magic / zstd / decrypt) --
//  never a parser.  Every compiler diagnostic ("unexpected symbol near",
//  "Expected 'end' (to close 'function' at line", "Cannot use '...' outside a
//  vararg function") is absent from the binary, which is exactly why the probe
//  could only ever get `nil` back.  An executor has to bring its own compiler;
//  this loader already links one (Luau::compile) and already knows the opcode
//  remap this build needs (RedexOpEncoder).
//
//  So the engine's loadstring C function entry is redirected to the handler
//  below.  It is a plain lua_CFunction, entered by the VM with
//      L->base (+0x60) = argument 1,  L->top (+0x70) = one past the last arg,
//  and it returns the number of results, taken from the top of the stack.  C
//  closures get c->stacksize == LUA_MINSTACK (20), so the one extra push below
//  cannot overflow.  (The engine's own body reads base/top the same way, which
//  is how the ABI was confirmed.)
//
//  Result protocol, identical to Lua 5.1's loadstring:
//      success -> chunk
//      failure -> nil, message
//  To keep that ordering we push the nil *first*; whatever is pushed next ends
//  up on top, and on success the VM copies only the top value.  For a compile
//  error we use Luau's built-in bytecode error channel: a blob whose first byte
//  is 0 means "the rest of the blob is the error message", and luau_load pushes
//  it.  Passing "=" as the chunk name makes luaO_chunkid() expand to the empty
//  string, so the pushed string is the message verbatim.  For a *load* error
//  luau_load itself pushes the message.
// ---------------------------------------------------------------------------
#define LUAB_PUSHNIL      0x26f85db  // void lua_pushnil(lua_State*)  [+stack grow]
#define LUATOLSTRING      0x2755b34  // const char* lua_tolstring(L,int,size_t*) [no raise]
#define LUAL_CHECKLSTRING 0x686875e  // same, but raises on a non-string (avoid!)

extern "C" int redex_loadstring_handler(lua_State *L);
