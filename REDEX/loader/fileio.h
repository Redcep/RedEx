// ---------------------------------------------------------------------------
//  fileio.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The native file API behind loadstring()'s chunk name.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

// ---------------------------------------------------------------------------
//  §18  Native file API behind loadstring()'s chunk name.
//
//  This client offers no way to install a C function into the payload
//  environment: the Lua C API is address-only here (lua_pushcclosure /
//  lua_setfield have no reachable entry), so an executor's readfile/writefile
//  cannot be real C globals.  Every call is therefore routed through the one C
//  entry point Lua *can* reach -- the loadstring() redirect from §17 -- using
//  the chunk name as the command channel:
//
//      loadstring(data_or_"", "\1RedEx\1" .. cmd .. "\1" .. arg)
//
//  A genuine compile request never matches (the marker starts with 0x01, the
//  same byte an executor's loadstring prepends to its results).  Answers come
//  back exactly the way compile errors already do: luau_load() with a blob
//  whose first byte is 0 pushes the rest as a Lua string, binary-safe, so a
//  file's contents travel verbatim.  Relative paths resolve inside the
//  executor workspace; absolute paths are honoured only when they already point
//  inside that workspace.
// ---------------------------------------------------------------------------

// Default workspace used when the REDEX_WORKSPACE environment variable is not
// set: $HOME/.redex/workspace (with /tmp as the home fallback).  The directory
// is created on first use, so a missing workspace can never turn every
// writefile() into ENOENT again.

typedef const char *(*redex_tolstring_t)(lua_State *, int, size_t *);
typedef void (*redex_pushnil_t)(lua_State *);
typedef int (*redex_vmload_t)(lua_State *, const char *, const void *, size_t,
                              unsigned int);

// ---------------------------------------------------------------------------
//  The file API itself.
// ---------------------------------------------------------------------------

// Resolved, normalised workspace path.  REDEX_WORKSPACE overrides the
// compiled-in default; the directory is created (mkdir -p) the first time it
// is needed, with $HOME/.redex/workspace as a fallback if that fails.
const std::string &redex_workspace();

// True when the path carries an extension the file API must refuse to create
// (native executables / shell scripts).  REDEX_ALLOW_EXT=1 disables the list.
bool redex_extension_blocked(const std::string &p);

std::string redex_ws_path(const std::string &p);
bool redex_path_is_file(const std::string &p);
bool redex_read_whole(const std::string &p, std::string &out);
bool redex_write_whole(const std::string &p, const std::string &data);
bool redex_delete_file(const std::string &p);
bool redex_list_dir(const std::string &p, std::string &out);
bool redex_set_clipboard(const std::string &text);

// Push a Lua string by exploiting luau_load()'s error channel: a blob whose
// first byte is 0 makes the loader push blob[1..] as a string.  That is the
// only "push an arbitrary string" primitive reachable without the Lua API.
void redex_push_via_load(lua_State *L, redex_vmload_t vmload,
                         const std::string &s);
