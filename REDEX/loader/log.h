// ---------------------------------------------------------------------------
//  log.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The loader's only output channel: /tmp/bytecode_loader.log
// ---------------------------------------------------------------------------

#pragma once

void log_msg(const char *fmt, ...);
