// ---------------------------------------------------------------------------
//  sec.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Identity / capability elevation and the two-phase
//  dispatch support.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"
#include "log.h"
#include "fault.h"

void *redex_getctx();
long  redex_tid();
uint64_t redex_read_u64(uint64_t a);
void redex_dump_state(const char *tag, uint64_t L);
void redex_log_sec(const char *tag, uint64_t L);
int  redex_requested_identity();
int  redex_write_chain_identity(uint64_t L, uint64_t fieldOff, int id,
                                const char *what);
void redex_raise_identity(uint64_t L, int id);
long redex_now_ms();
int  redex_raise_thread(uint64_t L, int id, const char *what, uint64_t parent);
int  redex_set_proto_caps(uint64_t proto, int depth,
                           std::vector<uint64_t> &visited);
void redex_grant_caps(uint64_t L, uint64_t proto);
void redex_revert_defcaps();
volatile char *redex_parallel_byte(uint64_t L);

// Two-phase dispatch state, shared with the loader's main flow.
extern bool g_two_phase;
extern bool g_prime;
extern bool g_defer_resume;

struct RedexParallelWiden {
    volatile char *pfl;
    char          save;
    bool          sticky;
    bool          ok;

    explicit RedexParallelWiden(uint64_t L)
        : pfl(nullptr), save(0),
          sticky(file_exists("/tmp/redex_parallel_stick.txt")), ok(false)
    {
        RedexFaultGuard guard;
        if (sigsetjmp(g_fault_jmp, 1) != 0) return;
        pfl = redex_parallel_byte(L);
        if (!pfl) {
            log_msg("[parallel] gate byte not resolvable from L=0x%lx "
                    "(chain root *(L+0x28) unusable)\n", (unsigned long)L);
            pfl = nullptr;
            return;
        }
        save = *pfl;
        if (save) *pfl = 0;
        ok = true;
        log_msg("[parallel] ctx+0x515 @0x%lx: %d -> 0 (%s)\n",
                (unsigned long)pfl, (int)save,
                sticky ? "sticky, not restored" : "restored after the call");
    }

    ~RedexParallelWiden()
    {
        if (ok && pfl && !sticky) {
            *pfl = save;
            log_msg("[parallel] ctx+0x515 restored to %d\n", (int)save);
        }
    }
};
