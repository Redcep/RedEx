// ---------------------------------------------------------------------------
//  fault.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Installs the fault catcher and longjmps back out of it.
// ---------------------------------------------------------------------------

#include "fault.h"

// ---------------------------------------------------------------------------
//  Optional in-process fault catcher.
//
//  When /tmp/redex_faultcap exists we install SIGSEGV/SIGBUS/SIGILL/SIGFPE
//  handlers around the engine call and record the faulting RIP, then longjmp
//  back.  This lets us learn exactly where the VM faults without having to
//  keep gdb attached (and without gdb stealing the engine's own handlers).
// ---------------------------------------------------------------------------

sigjmp_buf       g_fault_jmp;
volatile sig_atomic_t g_fault_armed = 0;
volatile unsigned long g_fault_addr = 0;
volatile unsigned long g_fault_rip = 0;
volatile int     g_fault_sig = 0;
volatile unsigned long g_fault_rdi = 0;
volatile unsigned long g_fault_r12 = 0;
volatile unsigned long g_fault_rax = 0;
volatile unsigned long g_fault_rdx = 0;
volatile unsigned long g_fault_r10 = 0;
volatile unsigned long g_fault_rsi = 0;
volatile unsigned long g_fault_rcx = 0;

void redex_fault_handler(int sig, siginfo_t *si, void *uc)
{
    if (!g_fault_armed)
    {
        signal(sig, SIG_DFL);
        raise(sig);
        return;
    }
    g_fault_sig  = sig;
    g_fault_addr = (unsigned long)(uintptr_t)(si ? si->si_addr : 0);
#ifdef __linux__
    ucontext_t *c = (ucontext_t *)uc;
    g_fault_rip = (unsigned long)c->uc_mcontext.gregs[REG_RIP];
    g_fault_rdi = (unsigned long)c->uc_mcontext.gregs[REG_RDI];
    g_fault_r12 = (unsigned long)c->uc_mcontext.gregs[REG_R12];
    g_fault_rax = (unsigned long)c->uc_mcontext.gregs[REG_RAX];
    g_fault_rdx = (unsigned long)c->uc_mcontext.gregs[REG_RDX];
    g_fault_r10 = (unsigned long)c->uc_mcontext.gregs[REG_R10];
    g_fault_rsi = (unsigned long)c->uc_mcontext.gregs[REG_RSI];
    g_fault_rcx = (unsigned long)c->uc_mcontext.gregs[REG_RCX];
#endif
    g_fault_armed = 0;
    siglongjmp(g_fault_jmp, 1);
}
