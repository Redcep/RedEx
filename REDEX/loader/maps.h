// ---------------------------------------------------------------------------
//  maps.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Locating the client's lua_State without guessing at it.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

void load_maps();
const Region *find_region(uint64_t a);
bool is_roblox_code(uint64_t a);
bool read_mem(uint64_t a, void *dst, size_t n);
int  validate(uint64_t L, Cand &c);
void scan_main_states();
