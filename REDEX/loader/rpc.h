// ---------------------------------------------------------------------------
//  rpc.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The native command dispatcher the preamble talks to.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

int redex_native_rpc(lua_State *L, const std::string &cmd,
                     const std::string &arg, const char *src, size_t srclen,
                     const uint8_t *argbase, redex_tolstring_t tolstring,
                     redex_pushnil_t pushnil, redex_vmload_t vmload);
