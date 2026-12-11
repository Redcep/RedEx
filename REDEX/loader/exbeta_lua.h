// ---------------------------------------------------------------------------
//  exbeta_lua.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The Lua half of exbeta's custom function library.
// ---------------------------------------------------------------------------
#pragma once

// The exbeta-derived Lua chunk that is appended to the executor preamble.
// It is plain Lua source; the native half lives in exbeta.cpp.
const char *redex_preamble_exbeta();
