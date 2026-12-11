// ---------------------------------------------------------------------------
//  opmap.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Reads the engine's two opcode permutation tables.
// ---------------------------------------------------------------------------

#include "opmap.h"
#include "maps.h"
#include "log.h"

bool read_lookup_table(std::vector<uint8_t> &out)
{
    if (!g_base) return false;
    uint8_t S[256], L[256];
    int fd = open("/proc/self/mem", O_RDONLY);
    if (fd < 0) return false;
    bool okS = pread(fd, S, 256, g_base + DECODE_TABLE_S) == 256;
    bool okL = pread(fd, L, 256, g_base + DECODE_TABLE_L) == 256;
    close(fd);
    if (!okS || !okL) return false;

    // S: raw byte -> memory opcode;  L: memory opcode -> standard Luau opcode.
    // So a standard opcode X must be serialized as  raw = Sinv[ Linv[X] ].
    int invL[256], invS[256];
    for (int i = 0; i < 256; i++) { invL[i] = -1; invS[i] = -1; }
    for (int m = 0; m < 256; m++) invL[L[m]] = m;
    for (int r = 0; r < 256; r++) invS[S[r]] = r;

    out.assign(256, 0);
    int mapped = 0;
    for (int std = 0; std < 256; std++) {
        if (invL[std] >= 0 && invS[invL[std]] >= 0) {
            out[std] = (uint8_t)invS[invL[std]];
            mapped++;
        } else {
            out[std] = (uint8_t)std;   // identity fallback (unreachable for valid Luau)
        }
    }
    log_msg("[i] opcode map: %d/91 standard opcodes resolved (S@0x%lx L@0x%lx)\n",
            mapped, (unsigned long)(g_base + DECODE_TABLE_S),
            (unsigned long)(g_base + DECODE_TABLE_L));
    log_msg("[i] sub[65]=0x%02x sub[12]=0x%02x sub[64]=0x%02x sub[4]=0x%02x sub[22]=0x%02x "
            "| S[5]=%u L[5]=%u L[23]=%u L[134]=%u\n",
            out[65], out[12], out[64], out[4], out[22],
            S[5], L[5], L[23], L[134]);
    return mapped >= 91;
}

// Delay (ms) used by the allocation probe after running a payload; lets us give
// deferred/scheduled work time to execute.  Override with /tmp/redex_probe_ms.txt.
// Kept small by default so an injection stays snappy; the probe only needs a
// few frames to observe the spawned closure's allocation.
void probe_sleep()
{
    std::vector<uint8_t> v;
    long ms = 0;   // no blocking by default; opt in with /tmp/redex_probe_ms.txt
    if (read_file("/tmp/redex_probe_ms.txt", v) && !v.empty()) {
        std::string s((const char *)v.data(), v.size());
        long p = strtol(s.c_str(), nullptr, 10);
        if (p > 0 && p <= 10000)
            ms = p;
    }
    usleep((useconds_t)ms * 1000);
}

// Re-map the opcode byte of every instruction in a *serialized* Luau chunk so
// the Roblox deserializer reproduces the stock opcodes.  Walks the same
// instruction stream the engine's decode loop walks (aux words are skipped via
// standard getOpLength), so only the header byte of each instruction changes.
bool redex_encode_bytecode(std::vector<uint8_t> &bc, const uint8_t sub[256])
{
    if (bc.size() < 2) return false;
    uint8_t *d = bc.data();
    size_t n = bc.size(), o = 0;
    bool ok = true;
    auto u8 = [&]() -> uint8_t { if (o + 1 > n) { ok = false; return 0; } return d[o++]; };
    auto varint = [&]() -> uint32_t {
        uint32_t r = 0; int sh = 0; uint8_t b;
        do { if (o + 1 > n) { ok = false; return r; } b = d[o++]; r |= (uint32_t)(b & 127u) << sh; sh += 7; } while (b & 128);
        return r;
    };

    uint8_t version = u8();
    uint8_t typesversion = (version >= 4) ? u8() : 0;

    // v12+ serializes protoSize, which lets us jump straight to the next proto
    // after re-mapping the code array.  v9-v11 would require fully parsing
    // constants/upvalues/lineinfo/debuginfo, which we deliberately don't do.
    if (version < 12) {
        log_msg("[warn] bytecode v%u has no protoSize; use the /tmp/bytecode.lua path "
                "or build the .bin with build/luau-compile (v14)\n", version);
        return false;
    }

    // string table
    uint32_t stringCount = varint();
    for (uint32_t i = 0; i < stringCount && ok; i++) { uint32_t len = varint(); if (o + len > n) { ok = false; break; } o += len; }

    // userdata type remapping (typesversion 3): u8 index, then a string index per entry
    if (typesversion == 3) {
        uint8_t idx;
        do { idx = u8(); if (idx) varint(); } while (idx && ok);
    }

    uint32_t protoCount = varint();
    for (uint32_t p = 0; p < protoCount && ok; p++) {
        uint32_t protoSize = 0;
        if (version >= 12) protoSize = varint();
        size_t protoStart = o;

        u8(); u8(); u8(); u8();            // maxstacksize, numparams, nups, is_vararg
        if (version >= 4) {
            u8();                          // flags
            if (typesversion == 1 || typesversion == 2 || typesversion == 3) {
                uint32_t typesize = varint();
                if (o + typesize > n) { ok = false; break; }
                o += typesize;
            }
        }

        uint32_t sizecode = varint();
        size_t codeStart = o;
        if (!ok || codeStart + (size_t)sizecode * 4 > n) return false;

        for (uint32_t j = 0; j < sizecode; ) {
            uint8_t *w = &bc[codeStart + (size_t)j * 4];
            uint8_t op = w[0];
            w[0] = sub[op];
            j += (uint32_t)Luau::getOpLength((LuauOpcode)op);
        }
        o = codeStart + (size_t)sizecode * 4;
        if (version >= 12 && protoSize) o = protoStart + protoSize;   // skip the rest of the proto
    }

    return ok;
}

// Cached opcode remap (filled by redex_load(); see DECODE_TABLE_S/L).
uint8_t g_opmap[256];
bool    g_opmap_ok = false;
bool    g_ls_logged = false;
