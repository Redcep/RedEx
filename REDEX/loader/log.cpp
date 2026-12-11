// ---------------------------------------------------------------------------
//  log.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Appends a line to /tmp/bytecode_loader.log
// ---------------------------------------------------------------------------

#include "log.h"
#include "common.h"

void log_msg(const char *fmt, ...)
{
    va_list args;
    FILE *f = fopen("/tmp/bytecode_loader.log", "a");
    if (!f) return;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
    fclose(f);
}
