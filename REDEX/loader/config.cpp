// ---------------------------------------------------------------------------
//  config.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Reads /tmp/redex_l.txt, /tmp/redex_run and friends.
// ---------------------------------------------------------------------------

#include "config.h"
#include "log.h"

// /tmp/redex_l.txt  : optional hex lua_State address to target
// /tmp/redex_run    : if present, execute the chunk after loading it
// (env REDEX_L / REDEX_RUN still work if the process was launched with them)
uint64_t selected_l_cfg()
{
    std::vector<uint8_t> b;
    if (read_file("/tmp/redex_l.txt", b) && !b.empty()) {
        b.push_back(0);
        return strtoull((const char *)b.data(), nullptr, 0);
    }
    return env_u64("REDEX_L");
}

bool run_requested()
{
    // /tmp/redex_mode.txt ("run" / "load") overrides everything, so the mode
    // can be toggled without touching the (possibly root-owned) flag file.
    std::vector<uint8_t> m;
    if (read_file("/tmp/redex_mode.txt", m) && !m.empty())
        return m[0] == 'r' || m[0] == 'R';
    return file_exists("/tmp/redex_run") || env_u64("REDEX_RUN") != 0;
}
