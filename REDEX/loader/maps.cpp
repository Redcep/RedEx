// ---------------------------------------------------------------------------
//  maps.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Reads /proc/self/maps, validates candidate lua_States.
// ---------------------------------------------------------------------------

#include "maps.h"
#include "log.h"

std::vector<Region> g_regions;
std::vector<Cand>   g_cands;
uint64_t            g_base = 0;

void load_maps()
{
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp) return;
    char line[1024];
    while (fgets(line, sizeof(line), fp)) {
        uint64_t lo = 0, hi = 0;
        char prot[8] = {0};
        char path[768] = {0};
        int n = sscanf(line, "%lx-%lx %7s %*s %*s %*s %767[^\n]", &lo, &hi, prot, path);
        if (n < 3) continue;
        Region r;
        r.start = lo;
        r.end = hi;
        r.w = strchr(prot, 'w') != nullptr;
        r.x = strchr(prot, 'x') != nullptr;
        const char *p = path;
        while (*p == ' ') p++;
        r.roblox = str_has_ci(p, "libroblox");
        g_regions.push_back(r);
        if (r.roblox && !g_base) g_base = r.start;
    }
    fclose(fp);
}

const Region *find_region(uint64_t a)
{
    for (const Region &r : g_regions)
        if (a >= r.start && a < r.end) return &r;
    return nullptr;
}

bool is_roblox_code(uint64_t a)
{
    const Region *r = find_region(a);
    return r && r->x && r->roblox;
}

// read our own process memory only if the whole range is mapped
bool read_mem(uint64_t a, void *dst, size_t n)
{
    const Region *r = find_region(a);
    if (!r || a + n > r->end) return false;
    memcpy(dst, (const void *)a, n);
    return true;
}

int validate(uint64_t L, Cand &c)
{
    if (L < 0x1000) return 1;
    if (!find_region(L)) return 2;
    if (!find_region(L + 0x3ff)) return 3;

    uint64_t g = ld64(L + LS_GLOBAL);
    if (g != L + 0x90) return 4;               // self-relative invariant
    if (!find_region(g) || !find_region(g + 0x2ff)) return 5;

    if (!is_roblox_code(ld64(g + GS_ALLOCATOR))) return 6;

    uint64_t tot = ld64(g + GS_TOTALBYTES);
    uint64_t thr = ld64(g + GS_THRESHOLD);
    if (tot == 0 || tot > 0x100000000ull) return 7;
    if (thr == 0 || thr > 0x100000000ull) return 8;
    if (ld64(g + GS_MAINTHREAD) != L) return 9; // main thread -> itself

    uint64_t base = ld64(L + LS_BASE);
    uint64_t top  = ld64(L + LS_TOP);
    if (!find_region(base) || !find_region(top)) return 10;
    uint64_t d = base > top ? base - top : top - base;
    if (d > 0x100000) return 10;   // sanity only; base may sit just above top

    c.L = L; c.g = g; c.tot = tot; c.thr = thr;
    c.base = base; c.top = top; c.ud = ld64(g + GS_UD);
    return 0;
}

void scan_main_states()
{
    int fd = open("/proc/self/mem", O_RDONLY);
    if (fd < 0) { log_msg("[err] open /proc/self/mem failed\n"); return; }

    size_t nregs = 0, nreadfail = 0, nraw = 0, nvalfail = 0, ndbg = 0;
    unsigned int reasons[16] = {0};
    std::vector<uint8_t> buf;
    for (const Region &r : g_regions) {
        if (!r.w) continue;
        nregs++;
        uint64_t size = r.end - r.start;
        if (size < 8) continue;
        for (uint64_t off = 0; off < size; off += 0x800000) {
            size_t n = (size_t)std::min<uint64_t>(0x800000, size - off);
            if (n < 8) break;
            buf.resize(n);
            ssize_t got = pread(fd, buf.data(), n, r.start + off);
            if (got < 8) { nreadfail++; continue; }
            size_t words = ((size_t)got) / 8;
            const uint64_t *q = (const uint64_t *)buf.data();
            for (size_t i = 0; i < words; i++) {
                uint64_t m = r.start + off + (uint64_t)i * 8;
                if (q[i] != m + 0x28) continue;
                nraw++;
                uint64_t L = m - LS_GLOBAL;
                Cand c;
                int why = validate(L, c);
                if (why) {
                    nvalfail++;
                    reasons[why]++;
                    if (ndbg < 3) {
                        log_msg("[dbg] raw m=0x%lx val=0x%lx L=0x%lx why=%d\n",
                                (unsigned long)m, (unsigned long)q[i],
                                (unsigned long)L, why);
                        ndbg++;
                    }
                    continue;
                }
                bool dup = false;
                for (const Cand &e : g_cands) if (e.L == L) { dup = true; break; }
                if (!dup) g_cands.push_back(c);
            }
        }
    }
    close(fd);
    log_msg("[i] scan: writable_regions=%zu read_fail=%zu raw_matches=%zu val_fail=%zu found=%zu\n",
            nregs, nreadfail, nraw, nvalfail, g_cands.size());
    log_msg("[i] scan reasons:");
    for (int i = 0; i < 16; i++)
        if (reasons[i]) log_msg(" %d=%u", i, reasons[i]);
    log_msg("\n");
}
