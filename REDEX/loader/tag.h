// ---------------------------------------------------------------------------
//  tag.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Engine-visible TValue type names.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

const char *tag_name(unsigned int tag);
const char *redex_arg_tag_name(uint32_t tt, char *out, size_t n);
