// ---------------------------------------------------------------------------
//  tag.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  TValue tag -> human readable name.
// ---------------------------------------------------------------------------

#include "tag.h"

// This build's TValue tag values (low byte of the 32-bit tag word).
const char *tag_name(unsigned int tag)
{
    switch (tag & 0xff) {
        case 0:  return "nil";
        case 1:  return "boolean";
        case 2:  return "userdata";
        case 3:  return "number";
        case 4:  return "integer";
        case 5:  return "vector";
        case 6:  return "string";
        case 7:  return "table";
        case 8:  return "function";
        case 9:  return "userdata2";
        case 10: return "thread";
        case 11: return "buffer";
        default: return "?";
    }
}

// Engine-visible name for a TValue tag.  These are the exact strings the engine
// keeps in its own type-name table (0x725a120, the one luaL_argerror uses),
// read out of a live process because the table is filled in by a runtime
// relocation.  Only used to phrase the "got X" part of a rejected argument, so
// the numeric fallback is perfectly acceptable for an unknown tag.
const char *redex_arg_tag_name(uint32_t tt, char *out, size_t n)
{
    const char *name = nullptr;
    switch (tt & 0xffu) {
        case 0:  name = "nil";      break;
        case 1:  name = "boolean";  break;
        case 2:  name = "userdata"; break;
        case 3:  name = "number";   break;
        case 4:  name = "integer";  break;
        case 5:  name = "vector";   break;
        case 6:  name = "string";   break;
        case 7:  name = "table";    break;
        case 8:  name = "function"; break;
        case 9:  name = "userdata"; break;
        case 10: name = "thread";   break;
        case 11: name = "buffer";   break;
        case 12: name = "class";    break;
        case 13: name = "object";   break;
        default: break;
    }
    if (name) snprintf(out, n, "%s", name);
    else      snprintf(out, n, "tag %u", (unsigned)(tt & 0xffu));
    return out;
}
