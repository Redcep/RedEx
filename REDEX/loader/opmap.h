// ---------------------------------------------------------------------------
//  opmap.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Roblox's bytecode opcode remap (the S/L decode tables).
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

bool read_lookup_table(std::vector<uint8_t> &out);
void probe_sleep();
bool redex_encode_bytecode(std::vector<uint8_t> &bc, const uint8_t sub[256]);

// Cached opcode remap (filled by redex_load(); see DECODE_TABLE_S/L).
extern uint8_t g_opmap[256];
extern bool    g_opmap_ok;
extern bool    g_ls_logged;
