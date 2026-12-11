// ---------------------------------------------------------------------------
//  fault.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Optional in-process fault catcher used while the engine
//  call is on the stack (see /tmp/redex_faultcap.txt).
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

extern sigjmp_buf       g_fault_jmp;
extern volatile sig_atomic_t g_fault_armed;
extern volatile unsigned long g_fault_addr;
extern volatile unsigned long g_fault_rip;
extern volatile int     g_fault_sig;
// Extra registers captured at fault time so we can identify which interpreter
// dispatch (table A @0x725a610 / table B @0x725ae10) jumped to a NULL slot.
extern volatile unsigned long g_fault_rdi;
extern volatile unsigned long g_fault_r12;
extern volatile unsigned long g_fault_rax;
extern volatile unsigned long g_fault_rdx;
extern volatile unsigned long g_fault_r10;
extern volatile unsigned long g_fault_rsi;
extern volatile unsigned long g_fault_rcx;

void redex_fault_handler(int sig, siginfo_t *si, void *uc);

struct RedexFaultGuard {
    struct sigaction old_segv, old_bus, old_ill, old_fpe;
    bool installed = false;

    RedexFaultGuard()
    {
        if (access("/tmp/redex_faultcap.txt", F_OK) != 0)
            return;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = redex_fault_handler;
        sa.sa_flags = SA_SIGINFO | SA_NODEFER;
        sigemptyset(&sa.sa_mask);
        if (sigaction(SIGSEGV, &sa, &old_segv) != 0) return;
        sigaction(SIGBUS, &sa, &old_bus);
        sigaction(SIGILL, &sa, &old_ill);
        sigaction(SIGFPE, &sa, &old_fpe);
        installed = true;
        g_fault_armed = 1;
    }
    ~RedexFaultGuard()
    {
        g_fault_armed = 0;
        if (!installed) return;
        sigaction(SIGSEGV, &old_segv, nullptr);
        sigaction(SIGBUS, &old_bus, nullptr);
        sigaction(SIGILL, &old_ill, nullptr);
        sigaction(SIGFPE, &old_fpe, nullptr);
    }
};
