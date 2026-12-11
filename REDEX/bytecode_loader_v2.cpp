// ---------------------------------------------------------------------------
//  bytecode_loader_v2.cpp
//
//  Corrected bytecode loader for Roblox (Sober/mocktail, libroblox.so,
//  version 2.741.0.1061, md5 602e6f0a003b940e015a9f7f68303f53).
//
//  WHY THE OLD LOADER CRASHED
//  --------------------------
//  bytecode_loader_final.cpp did:
//        L = *(lua_State **)(base + 0x79653D8);
//  `base + 0x79653D8` is the TaskScheduler singleton (operator new(0x208),
//  guarded by call_once, ctor at 0x237129e).  Its first field is a counter,
//  NOT a lua_State.  LuaVM_Load (luau_load) immediately runs
//        mov r12,[rdi+0x68]          ; L->global
//  on that bogus "L" and faults.
//
//  HOW THIS VERSION FINDS L
//  ------------------------
//  Layout-independent signature: a main lua_State stores, at m = L + 0x68,
//  a pointer equal to m + 0x28 (because global_State == L + 0x90).
//  We scan every writable region for qword m with *m == m + 0x28, then verify
//  the real lua_State/global_State fields:
//      L+0x60 base, L+0x70 top, L+0x68 global == L+0x90
//      g+0x10 GCthreshold, g+0x18 totalbytes, g+0x28 allocator (roblox code),
//      g+0x2e8 main thread == L
//
//  CONFIGURATION (runtime files, because a -p injected process keeps its env)
//  ------------------------------------------------------------------------
//      /tmp/redex_l.txt   optional hex lua_State to target (e.g. 0x7f...5080)
//      /tmp/redex_run     if this file exists, execute the chunk after loading
//  Default target = the main lua_State with the largest totalbytes.
//
//  RUN MECHANISM
//  -------------
//  0x686780e is lua_pcallyieldable(), NOT plain lua_pcall(); calling it from an
//  injected thread corrupts the live CallInfo (ci->errfunc / ci->flags) and
//  crashes the client later.  The real lua_pcall()/luaD_call() were inlined
//  away in this build, so redex_pcall() below rebuilds lua_pcall on top of
//  luaD_pcall (0x2755325) + luaD_callint (0x2755789), which are both present
//  and safe to call from any thread.  See redex_pcall() for details.
//
//  The caller (gdb) should set scheduler-locking on so other threads stay
//  stopped while we touch the VM.
// ---------------------------------------------------------------------------
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <errno.h>
#include <dirent.h>
#include <vector>
#include <string>
#include <fstream>
#include <algorithm>
#include <cctype>
#include <clocale>
#include <sys/mman.h>
#include <iostream>
#include <cerrno>
#include <cstring>
#include <signal.h>
#include <filesystem>
#include <string>
#include <setjmp.h>
#include <sys/syscall.h>
#ifdef __linux__
#include <ucontext.h>
#endif

#include "luacode.h"
#include "Luau/BytecodeUtils.h"   // Luau::getOpLength (instruction length walk)
#include "Luau/BytecodeBuilder.h" // Luau::BytecodeEncoder
#include "Luau/Compiler.h"        // Luau::compile(..., BytecodeEncoder*)

typedef struct lua_State lua_State;

// BytecodeEncoder subclass that re-maps every instruction header's opcode byte
// into the byte the Roblox deserializer expects (raw = Sinv[Linv[std]]).  It is
// handed straight to Luau::compile so the serialized blob is already in the
// client's on-disk form -- no post-pass over the serialized chunk is needed.
// Auxiliary (second) words are skipped using the *standard* instruction length.
class RedexOpEncoder : public Luau::BytecodeEncoder
{
public:
    uint8_t sub[256];

    RedexOpEncoder()
    {
        for (int i = 0; i < 256; i++)
            sub[i] = (uint8_t)i;
    }

    void encode(uint32_t *data, size_t count) override
    {
        size_t i = 0;
        while (i < count)
        {
            uint8_t op = (uint8_t)(data[i] & 0xFFu);
            data[i] = (data[i] & 0xFFFFFF00u) | (uint32_t)sub[op];
            i += (size_t)Luau::getOpLength((LuauOpcode)op);
        }
    }
};

// Parser limits (LUAU_FASTINTVARIABLE in Parser.cpp).  When this object is
// dlopen()ed into the client the FValue<int> dynamic initializers are not
// guaranteed to have run, leaving the values at their zero-initialised BSS
// state (recursion limit 0 rejects even a single nested block).  Declare them
// here so we can pin sane values before compiling.
LUAU_FASTINT(LuauRecursionLimit)
LUAU_FASTINT(LuauParseErrorLimit)
// Set via /tmp/redex_v14.txt to bump Luau::compile to bytecode v14 (the version
// build/luau-compile --binary emits).  The engine accepts 3..14, so v9 (default)
// is fine; this exists purely as an escape hatch.
LUAU_FASTFLAG(LuauCompileFastpcall)
typedef int (*luau_vmload_t)(lua_State *L, const char *chunkname, const void *data,
                             size_t size, unsigned int env);

// libroblox offsets for build 2.741.1061 (payload 3212, elf_build_id
// 913ea9839b6084470a25e4be8feddc88214a26a3) --------------------------------
// All of the following were verified as real function entry points in this
// build by disassembling the payload .so (objdump / .eh_frame FDEs).
#define LUAU_VMLOAD       0x27547f2   // luau_load(L, chunkname, data, size, env)
#define LUAD_PCALL        0x2755325   // int luaD_pcall(L, Pfunc, void*, ptrdiff_t oldtop, ptrdiff_t ef)
#define LUAD_CALLINT      0x2755789   // void luaD_callint(L, StkId func, int nresults, bool preparereentry)
#define LUAB_PCALL        0x6868cf1   // luaB_pcall (the Lua-facing `pcall`)
#define LUAPCALLYIELDABLE 0x686780e   // lua_pcallyieldable  -- NOT usable from an injected
                                      // thread: it does api_check(iscfunction(L->ci->func))
                                      // and cl->c.cont, then writes ci->errfunc / ci->flags.
#define TASK_SPAWN        0x27A7620   // task.spawn (luaB_spawn) - see notes below

// Roblox re-maps every opcode byte while deserializing bytecode.  The engine's
// decode loop (deserializer @ 0x688adea) is, for each instruction header:
//     memop = S[raw];  raw = memop;  len = getOpLength(L[memop])
// where S (T1) is a 256-byte permutation at base+0xcd7af0 and L (T2) is a
// 256-byte permutation at base+0xcd7bf0.  L maps an engine *memory* opcode to
// the standard Luau opcode (0..90), and S maps a serialized byte to a memory
// opcode.  Therefore the byte we must serialize for a standard opcode X is
//     raw = Sinv[ Linv[X] ]
// The client stores its bytecode in exactly that re-mapped form; feeding it a
// stock (unmapped) Luau chunk is why the old loader faulted on a NULL dispatch
// slot.
#define DECODE_TABLE_S    0xcd7af0    // T1: raw byte   -> engine memory opcode
#define DECODE_TABLE_L    0xcd7bf0    // T2: memory op -> standard Luau opcode

// Roblox's client adds a bytecode AUTH/SIGNATURE pre-check that upstream Luau
// does not have.  Inside the real deserializer (loadsafe @ 0x688adea):
//
//     688af90:  call 275492e            ; auth_verify(L, chunkname, data, size, env)
//     688af95:  cmp  eax, 1
//     688af98:  jne  688b003            ; eax != 1  -> parse the bytecode
//     688af9a:  ...                     ; eax == 1  -> push "<chunk>: bytecode corrupted"
//
// 0x688b003+ is the *stock* Luau deserializer (varint string table, protos, ...)
// and it reads the raw input buffer, so the auth routine is a pure pass/fail gate
// and the only thing it decides is which error/path we take.  Turning the
// conditional jump into an unconditional one (75 69 -> EB 69) sends every load
// down the parse path.  We patch it only for the duration of our call and put the
// original bytes back afterwards.
#define BYTECHECK_PATCH    0x688af95
static const uint8_t BYTECHECK_EXPECT[5] = {0x83, 0xf8, 0x01, 0x75, 0x69};
static const uint8_t BYTECHECK_REPL[5]   = {0x83, 0xf8, 0x01, 0xeb, 0x69}; // cmp eax,1 ; jne
static const uint8_t BYTECHECK_PATCHED[5] = {0x83, 0xf8, 0x01, 0xeb, 0x69}; // cmp eax,1 ; jmp

// lua_State / global_State member offsets for this build -------------------
#define LS_BASE        0x60
#define LS_GLOBAL      0x68
#define LS_TOP         0x70
#define LS_STACK       0x78          // lua_State->stack (base of the value stack)
#define LS_CI          0x58          // lua_State->ci
#define GS_THRESHOLD   0x10
#define GS_TOTALBYTES  0x18
#define GS_ALLOCATOR   0x28
#define GS_UD          0x30
#define GS_MAINTHREAD  0x2e8

// ---- identity / capability offsets (build 2.741.1061) ---------------------
//
// The engine keeps a thread-local 0x40-byte security context, reached through
// getctx(base+0x29ebe40) with the descriptor at base+0x7699fd0:
//
//   +0x00  int      identity            <- what printidentity() reports
//   +0x08  void*    "extra"
//   +0x20  void*    current lua_State*
//   +0x30  uint64   capability mask
//   +0x38  void*    capability re-check callback
//
// Instance access is gated by 0x275a19a, which is handed the caller's mask:
//
//   caps = (ctx[+0x30] | ~0xff) & *(*(L+0x28)+0x80) & *f(L)
//
//   * *(L+0x28) is the per-thread script context (0xb8 bytes); +0x80 is its
//     capability mask.  luaE_createthread (0x27522be) clones the parent's
//     script context and sets child[+0x80] = parent[+0x80] & *f(parent), so a
//     spawned coroutine inherits the mask in effect when it was created.
//   * f(L) (0x26fdf13) walks the Lua frames of L and returns a *pointer* to
//     the current Proto's mask (`*(Proto+0x38)`); when that field is 0 it
//     returns &DEFAULT_CAPS (base+0x743d078), which is also 0 at load.
//
// The deserializer leaves Proto+0x38 = 0, so f() falls back to the shared
// default.  Pointing our own protos' +0x38 at a private ~0 mask grants the
// payload without ever touching the shared global.
namespace Capabilities {
    const uintptr_t Check              = 0x6a27fb0;  // capability error raiser
    const uintptr_t IsCoreScriptLookup = 0x523b3b8;
}

#define GETCTX_ADDR       0x29ebe40   // void *getctx(void *descriptor)
#define CTX_DESC_ADDR     0x7699fd0
#define CTX_IDENTITY      0x00
#define CTX_CAPS          0x30
#define PRINTIDENTITY     0x43fd7d6   // engine's PrintIdentity lua_CFunction

#define LUA_STATE_USERDATA 0x48       // lua_State -> extra-space ("userdata")
#define LUA_STATE_EXTRA    0x28       // lua_State -> per-thread script context
#define SEC_IDENTITY       0x18       // int identity inside the above objects
#define SCRIPTCTX_CAPS     0x80       // uint64 cap mask inside the script context

#define PROTO_CAPS         0x38       // Proto -> uint64 capability-mask pointer
#define PROTO_P            0x28       // Proto -> array of child Proto*
#define PROTO_SIZEP        0xa0       // Proto -> number of child protos
#define DEFAULT_CAPS       0x743d078  // shared fallback mask (f() returns &this)

struct Region {
    uint64_t start, end;
    bool w, x, roblox;
};

struct Cand {
    uint64_t L, g, tot, thr, base, top, ud;
};

static std::vector<Region> g_regions;
static std::vector<Cand>   g_cands;
static uint64_t            g_base = 0;

// ---------------------------------------------------------------------------
//  A faithful reimplementation of upstream Luau's lua_pcall() for this build.
//
//  Why we can't just call the engine's pcall:
//    * 0x686780e is lua_pcallyieldable(), which requires the *current* call
//      frame to be a C function that owns a continuation
//      (api_check(iscfunction(L->ci->func)); api_check(cl->c.cont)).  Invoked
//      from an injected thread it writes ci->errfunc / ci->flags on a live Lua
//      frame and later dereferences a garbage continuation, which is what
//      corrupted the VM and crashed the client.
//    * the plain lua_pcall() from lapi.cpp was inlined away in this build, and
//      luaD_call() was inlined too, so there is no single address to call.
//
//  Both primitives we need *are* present:
//    * luaD_pcall (0x2755325): int luaD_pcall(L, Pfunc, void*, oldtop, ef)
//      a normal protected call - safe from any thread.
//    * luaD_callint (0x2755789): void luaD_callint(L, StkId, int, bool)
//      and luaD_call(L,f,n) == luaD_callint(L,f,n,false).
//
//  So we rebuild exactly lua_pcall(L, nargs, nresults, errfunc):
//      struct CallS { StkId func; int nresults; };
//      c.func = L->top - (nargs + 1);
//      c.nresults = nresults;
//      status = luaD_pcall(L, f_call, &c, savestack(L, c.func), <errfunc slot>);
//  with our own f_call trampoline.
// ---------------------------------------------------------------------------
static inline uint64_t redex_ld64(uint64_t a) { return *(volatile uint64_t *)a; }

struct RedexCallS {
    void *func;      // StkId
    int   nresults;
};

// Pfunc passed to luaD_pcall; mirrors lapi.cpp's static f_call().
static void redex_f_call(lua_State *L, void *ud)
{
    RedexCallS *c = (RedexCallS *)ud;
    typedef void (*luaD_callint_t)(lua_State *, void *, int, int);
    ((luaD_callint_t)(g_base + LUAD_CALLINT))(L, c->func, c->nresults, 0);
}

// Uses only cheap lua_State field loads (top/stack), so it is safe to call
// before redex_load() has populated anything else.
static int redex_pcall(lua_State *L, int nargs, int nresults)
{
    RedexCallS c;
    c.func     = (void *)(redex_ld64((uint64_t)L + LS_TOP) - (uint64_t)(nargs + 1) * 16u);
    c.nresults = nresults;

    uint64_t stack = redex_ld64((uint64_t)L + LS_STACK);
    ptrdiff_t oldtop = (char *)c.func - (char *)stack;   // savestack(L, c.func)

    typedef int (*luaD_pcall_t)(lua_State *, void (*)(lua_State *, void *),
                               void *, ptrdiff_t, ptrdiff_t);
    return ((luaD_pcall_t)(g_base + LUAD_PCALL))(L, redex_f_call, &c, oldtop, 0);
}

static void log_msg(const char *fmt, ...)
{
    va_list args;
    FILE *f = fopen("/tmp/bytecode_loader.log", "a");
    if (!f) return;
    va_start(args, fmt);
    vfprintf(f, fmt, args);
    va_end(args);
    fclose(f);
}

// ---------------------------------------------------------------------------
//  Optional in-process fault catcher.
//
//  When /tmp/redex_faultcap exists we install SIGSEGV/SIGBUS/SIGILL/SIGFPE
//  handlers around the engine call and record the faulting RIP, then longjmp
//  back.  This lets us learn exactly where the VM faults without having to
//  keep gdb attached (and without gdb stealing the engine's own handlers).
// ---------------------------------------------------------------------------
static sigjmp_buf       g_fault_jmp;
static volatile sig_atomic_t g_fault_armed = 0;
static volatile unsigned long g_fault_addr = 0, g_fault_rip = 0;
static volatile int     g_fault_sig = 0;
// Extra registers captured at fault time so we can identify which interpreter
// dispatch (table A @0x725a610 / table B @0x725ae10) jumped to a NULL slot.
static volatile unsigned long g_fault_rdi = 0, g_fault_r12 = 0, g_fault_rax = 0,
                              g_fault_rdx = 0, g_fault_r10 = 0, g_fault_rsi = 0,
                              g_fault_rcx = 0;

static void redex_fault_handler(int sig, siginfo_t *si, void *uc)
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

static bool str_has_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == needle[i]) i++;
        if (i == n) return true;
    }
    return false;
}

static void load_maps()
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

static const Region *find_region(uint64_t a)
{
    for (const Region &r : g_regions)
        if (a >= r.start && a < r.end) return &r;
    return nullptr;
}

static bool is_roblox_code(uint64_t a)
{
    const Region *r = find_region(a);
    return r && r->x && r->roblox;
}

// read our own process memory only if the whole range is mapped
static bool read_mem(uint64_t a, void *dst, size_t n)
{
    const Region *r = find_region(a);
    if (!r || a + n > r->end) return false;
    memcpy(dst, (const void *)a, n);
    return true;
}

static inline uint64_t ld64(uint64_t a) { return *(volatile uint64_t *)a; }

static int validate(uint64_t L, Cand &c)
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

static void scan_main_states()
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

static bool read_file(const char *path, std::vector<uint8_t> &out)
{
    std::ifstream f(path, std::ios::binary);
    if (!f.is_open()) return false;
    f.seekg(0, std::ios::end);
    std::streamsize sz = f.tellg();
    f.seekg(0);
    if (sz <= 0) return false;
    out.resize((size_t)sz);
    f.read((char *)out.data(), sz);
    return true;
}

static bool read_lookup_table(std::vector<uint8_t> &out)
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
static void probe_sleep()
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
static bool redex_encode_bytecode(std::vector<uint8_t> &bc, const uint8_t sub[256])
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

static uint64_t env_u64(const char *name)
{
    const char *s = getenv(name);
    if (!s || !*s) return 0;
    return strtoull(s, nullptr, 0);
}

static bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

// Patch `n` bytes at `addr` if they currently equal `expect`.  Returns true on a
// successful write; call again with roles swapped to restore.  Code pages are
// mapped r-x, so we need mprotect() around the write.
static bool code_patch_bytes(uint64_t addr, const uint8_t *expect,
                             const uint8_t *repl, size_t n)
{
    uint8_t cur[64];
    if (n == 0 || n > sizeof(cur)) return false;
    if (!read_mem(addr, cur, n)) {
        log_msg("[err] patch: cannot read %zu bytes @0x%lx\n", n, (unsigned long)addr);
        return false;
    }
    if (memcmp(cur, repl, n) == 0) return true;   // already in the desired state
    if (memcmp(cur, expect, n) != 0) {
        log_msg("[err] patch: @0x%lx is", (unsigned long)addr);
        for (size_t i = 0; i < n; i++) log_msg(" %02x", cur[i]);
        log_msg(" (expected");
        for (size_t i = 0; i < n; i++) log_msg(" %02x", expect[i]);
        log_msg(") - refusing to patch\n");
        return false;
    }

    uintptr_t page  = (uintptr_t)addr & ~(uintptr_t)0xfff;
    uintptr_t endpg = (uintptr_t)(addr + n + 0xfff) & ~(uintptr_t)0xfff;
    if (mprotect((void *)page, endpg - page, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        log_msg("[err] patch: mprotect(0x%lx,+0x%lx) failed\n",
                (unsigned long)page, (unsigned long)(endpg - page));
        return false;
    }
    memcpy((void *)addr, repl, n);
    __builtin___clear_cache((char *)addr, (char *)addr + n);
    mprotect((void *)page, endpg - page, PROT_READ | PROT_EXEC);
    return true;
}

// Same as code_patch_bytes() but aware of an already-redirected *function
// entry*: redex_load() is re-runnable (and a second dlopen() of a fresh copy of
// this .so re-runs it with its own g_eng_patched), so the site may already hold
// `movabs %rax,imm64 ; jmp *%rax` pointing at the older copy.  Re-pointing it at
// the current handler is what keeps behaviour deterministic; anything else is
// refused so a wrong address can never be stomped.
static bool patch_entry_redirect(uint64_t addr, const uint8_t *expect,
                                 const uint8_t *repl, size_t n,
                                 uint64_t target)
{
    uint8_t cur[64];
    if (n == 0 || n > sizeof(cur)) return false;
    if (!read_mem(addr, cur, n)) {
        log_msg("[err] redirect: cannot read %zu bytes @0x%lx\n", n, (unsigned long)addr);
        return false;
    }
    if (memcmp(cur, repl, n) == 0) return true;
    if (memcmp(cur, expect, n) == 0)
        return code_patch_bytes(addr, expect, repl, n);
    if (cur[0] == 0x48 && cur[1] == 0xb8 && cur[n - 2] == 0xff && cur[n - 1] == 0xe0) {
        log_msg("[i] redirect @0x%lx already installed - re-pointing to 0x%lx\n",
                (unsigned long)addr, (unsigned long)target);
        return code_patch_bytes(addr, cur, repl, n);
    }
    log_msg("[err] redirect: @0x%lx is", (unsigned long)addr);
    for (size_t i = 0; i < n; i++) log_msg(" %02x", cur[i]);
    log_msg(" - refusing to patch\n");
    return false;
}

// ---------------------------------------------------------------------------
//  §15  Engine-wide capability + identity patch (default ON)
//
//  1. The capability "low byte" gate.
//
//     The instance-access gate (fn @0x275dd2a) and the API-invoke gate
//     (caps_setup @0x275a0f0) both compute the current thread's capability mask
//     with the very same inlined sequence, and that sequence exists exactly
//     twice in the whole binary:
//
//         caps = (ctx[+0x30] | ~0xff) & *(L+0x28)+0x80 & *proto_caps(L)
//
//     `| ~0xff` keeps the LOW byte - the only byte that carries permission bits
//     (0x8 = RobloxScript, i.e. CoreGui / SetCore / ...) - taken from
//     ctx[+0x30], which is per-OS-thread TLS.  §14 established that the payload
//     may only touch the DataModel from the engine's scheduler thread, and that
//     thread's ctx[+0x30] low byte is 0x00 (another thread's TLS block is
//     unreachable from inside the process), so the deferred payload was refused
//     CoreGui while a task.spawn* on our own widened thread was allowed.
//     Rewriting both `or` sites to `or $-1` drops that dependency entirely:
//     caps becomes extra_mask & proto_caps, i.e. exactly the mask each script's
//     own Proto declares (~0 for the payload, see §13.3).  A normal game script
//     still cannot gain anything its Proto does not already allow.
//
//  2. Identity.
//
//     ctx[+0x00] is the identity printidentity() reads - on whichever thread is
//     running, so it cannot be raised from the injection thread when the payload
//     executes on the engine's scheduler thread (§14).  getctx() is therefore
//     rewritten so that the context belonging to descriptor 0x7699fd0 carries
//     identity 8.  The guard is the descriptor's own bitmap bit (94 here, read
//     back at patch time); bitmap bits are allocated one per registered context,
//     so it identifies this descriptor exactly and no other context's layout is
//     ever touched.  The rewrite keeps the lazy-construction update (now a
//     single `bts`, which also sets CF) and the original epilogue.
//
//  Opt out per part:  /tmp/redex_noengpatch.txt (both)
//                     /tmp/redex_nocapsor.txt  (capability gate only)
//                     /tmp/redex_noid8.txt     (identity only)
// ---------------------------------------------------------------------------
#define ENG_CAPS_OR_1     0x275a131   // caps_setup(L) - API-invoke gate
#define ENG_CAPS_OR_2     0x43bc0dd   // ctx[+0x38] lazy-caps callback
#define ENG_GETCTX_JB     0x29ebe7c   // "already constructed" fast-path jump
#define ENG_GETCTX_BODY   0x29ebe88   // bitmap update + epilogue (40 bytes)
#define CTX_DESC_BIT      0x18        // uint16 bitmap bit   inside the descriptor
#define CTX_DESC_OFF      0x1a        // uint16 TLS offset   inside the descriptor

// ---------------------------------------------------------------------------
//  §16  Executor-library gates: loadstring / HttpGet / request.
//
//  These three are engine entry points that exist in the client but are closed
//  to every script, including ours.  Each one is refused by a single two- or
//  six-byte conditional jump, so a NOPing patch re-opens it.  All four sites
//  are un-gated together (toggle: /tmp/redex_noexecpatch.txt).
//
//  1. loadstring(source)  (fn @0x43fd2d8, incl. the "loadstring() is not
//     available ..." cold paths)
//
//     The body first recomputes ctx[+0x30] through the caps callback and then
//     refuses outright when the result carries the RobloxScript bit:
//
//         43fd323  a8 08                 test   $0x8,%al
//         43fd325  0f 85 bd 02 00 00     jne    43fd5e8   -> raise
//                                                          "loadstring() is not
//                                                           available in
//                                                           RobloxScript context."
//
//     Identity 8 *is* the RobloxScript context (that is the whole point of the
//     capability patch), so this is exactly the branch an executor has to drop.
//
//  2. Game:HttpGetAsync(url)  (storage holder of the bound callable)
//
//         3a1c2c1  83 b8 80 08 00 00 03   cmpl $0x3,0x880(%rax)
//         3a1c2c8  75 17                  jne  3a1c2e1  -> "Game:HttpGetAsync
//                                                         is only available in
//                                                         non-networked DMs"
//
//     The gate wants DataModel+0x880 == 3 (the offline/non-networked mode used
//     by Studio).  NOPing the jump admits every DataModel.
//
//  3. HttpService:GetAsync / PostAsync / RequestAsync
//
//     All three funnel through one precondition check that ends in the shared
//     error block @0x4c6600d ("Http requests can only be executed by game
//     server").  The check reads a script-context flag and, when it is set,
//     additionally demands server-ness:
//
//         4c65de4  0f 84 23 02 00 00     je    4c6600d   (ctx == NULL)
//         4c65df1  0f 85 16 02 00 00     jne   4c6600d   (0x890 != 1)
//
//     Dropping both lets the client's own libcurl-backed HTTP stack run the
//     request.  This is what HttpGet()/request() are built on.
// ---------------------------------------------------------------------------
#define ENG_LOADSTRING_JB 0x43fd325   // test $0x8(RobloxScript) -> "not available"
#define ENG_DM_HTTPGET_JB 0x3a1c2c8   // "non-networked DMs" gate
#define ENG_HTTP_SRV_JB   0x4c65df1   // "only be executed by game server" (jne)
#define ENG_HTTP_SRV_JB2  0x4c65de4   // same error block, ctx==NULL path (je)

//  Patch 6 opens Game:HttpGetAsync's *availability* gate, but the member still
//  refused the request with `Trust check failed` -- a second, deeper check.
//  Its construction is the only one of the three "Trust check failed" sites
//  that carries the URL, which is exactly what Lua reports:
//
//      https://example.com: Trust check failed
//
//  (the other two sites build a bare std::string and are not on this path).
//  The site builds it as
//
//      sprintf("%s: %s", url, "Trust check failed")
//
//  reached only from the shared HTTP entry at base+0x6a4aa12:
//
//      6a4aabf  call 23dda00(url, esi, 0, 0)   ; -> trust verdict in %al
//      6a4aac4  84 c0                 test   %al,%al
//      6a4aac6  74 6c                 je     6a4ab34  -> "%s: %s" + raise
//      6a4aac8  80 7d 18 00           cmpb   $0x0,0x18(%rbp)
//
//  Dropping the two-byte `je` lets a rejected URL fall through to the same
//  continuation the accepted one takes (6a4aac8 onward), i.e. the request is
//  made and a failure surfaces as a real libcurl error instead.
#define ENG_HTTPASYNC_TRUST_JE 0x6a4aac6  // test %al,%al ; je -> "Trust check failed"

//  Patch 6b: accept a bool in HttpGetAsync's HttpRequestType slot.
//
//  The member's declared second parameter is an HttpRequestType enum, so the
//  `nocache` boolean every reanimate script passes is refused by the
//  described-function converter:
//
//      game:HttpGetAsync(url, true)   ->  Unable to cast bool to HttpRequestType
//
//  Lua cannot shadow it: namecall resolves the class member table first and
//  only falls back to __index when the name is unknown (that is why :HttpGet
//  works and :HttpGetAsync did not), and __namecall never sees the method
//  name -- so this has to be fixed in the engine.
//
//  The conversion is done by a generated Lua thunk, one per reflected
//  parameter, and the HttpGetAsync one is at base+0x3a1bfb2:
//
//      3a1bfdb  cmp $0x4,%rax / jb 3a1c06a   ; fewer args -> declared default
//      3a1bffc  call *0x80(%r8)              ; fast path: Lua number -> int
//      3a1c005  je  3a1c00d                  ; not a number -> slow path
//      3a1c03f  call *0x8(%rax)              ; slow path: any -> Variant
//      3a1c047  je  3a1c055                  ; arg absent -> declared default
//      3a1c049  lea -0x78(%rbp),%rdi
//      3a1c04d  call 3a1b7fc                 ; Variant::as<HttpRequestType>
//      3a1c052  mov (%rax),%r15d             ; r15d = the enum value
//      3a1c055  ... release the Variant, then return r15d in %eax
//
//  `as<T>` at base+0x3a1b7fc is where the throw lives, but it is shared with
//  the non-Lua variant_cast path at base+0x4c75010, which some engine callers
//  may use for control flow.  Rather than weaken that function, we neutralise
//  the one call site that only ever serves this parameter: replacing the call
//  plus the immediate dereference (8 bytes) with `xor r15d,r15d` and nops makes
//  every value the fast path rejected resolve to 0, i.e.
//  HttpRequestType::Default.  Nothing else in the engine changes -- the fast
//  path still accepts real numbers and enum values untouched, the Variant is
//  still released by the code that follows, and the declared-default path at
//  3a1c06a is untouched.  (HttpGetAsync's implementation ignores the request
//  type anyway: it hardcodes the GET id at base+0x3a1c33f.)
#define ENG_HTTPREQTYPE_THUNK 0x3a1c04d   // call Variant::as<HttpRequestType> + deref

//  Because §15 makes us a RobloxScript, the engine's own require() refuses to
//  hand a RobloxScript a module that is *not* one:
//      "Cannot require a non-RobloxScript module from a RobloxScript"
//  One conditional jump stands between that error block and the normal path:
//
//      27604a5  cmpb $0x0,0x178(%rax)   ; fast accept
//      27604c8  call 249c9ca            ; al bit 3 = "caller is a RobloxScript"
//      27604cd  mov  0x140(%rbx),%rcx   ; cl bit 0 = "module is a RobloxScript"
//      27604d4  test $0x8,%al
//      27604d6  jne   27604e9
//      27604d8  test $0x1,%cl           ; the opposite direction: non-RobloxScript
//      27604db  je    27604f2           ;   requiring a RobloxScript module
//      27604dd  ...   error "Cannot require a RobloxScript module ..."
//      27604e9  test $0x1,%cl
//      27604ec  je    2760b91           <-- drop this to allow the require
//      27604f2  ...   normal path
#define ENG_REQUIRE_JB    0x27604ec   // je "Cannot require a non-RobloxScript module"

//  ---- §18  real metatables for Lua -----------------------------------------
//  luaB_getmetatable() -- the C function behind the `getmetatable` global --
//  lives at 0x6869120.  Once luau_getmetatable() (0x6867456) has pushed the
//  metatable it reads the "__metatable" *field* to honour Roblox's lock:
//
//      6869140  test %eax,%eax
//      6869142  je   686915a          ; no metatable -> push nil
//      6869144  lea  "__metatable",%rdx        <-- the lock lookup
//      686914b  mov  %rbx,%rdi
//      686914e  mov  $1,%esi
//      6869153  call luaL_getmetafield
//      6869158  jmp  6869162          ; return 1
//      686915a  call lua_pushnil
//      6869162  mov  $1,%eax ; ... ; ret
//
//  Skipping the 20-byte lookup leaves exactly one value on the stack -- the
//  metatable luau_getmetatable() pushed -- so getmetatable(x) hands Lua the
//  real table (this is what an executor's getrawmetatable() does).  Every
//  Roblox metatable answers "The metatable is locked" without this.
#define ENG_GETMT_LOCK    0x6869144

//  After the RobloxScript test the body runs a second, per-script availability
//  check (script/Proto flags reached through the DataModel) before the actual
//  compile.  Failing it raises either "loadstring() is not available in
//  RobloxScript context." (0x43fd5c1) or "loadstring() is not available"
//  (0x43fd5df).  All four deny branches are conditional jumps to those two
//  raise blocks; each is retargeted onto 0x43fd457, the shared "proceed"
//  label, which performs the real `call loadstring` capability check (mask
//  0x20000) -- and our mask is ~0.
#define ENG_LOADSTRING_C1 0x43fd361   // je 0x43fd5c1
#define ENG_LOADSTRING_C2 0x43fd36e   // je 0x43fd5c1
#define ENG_LOADSTRING_C3 0x43fd382   // je 0x43fd5df
#define ENG_LOADSTRING_C4 0x43fd38f   // je 0x43fd5df

//  The gates above only make the engine's own loadstring() *reachable* -- it can
//  still never work (see §17: this client has no Luau source compiler).  So the
//  function's entry point is additionally redirected to our own implementation.
#define ENG_LOADSTRING_ENTRY 0x43fd2c8   // lua_CFunction `loadstring`
extern "C" int redex_loadstring_handler(lua_State *L);

static bool g_eng_patched = false;

static void redex_patch_engine()
{
    if (g_eng_patched || !g_base) return;
    g_eng_patched = true;

    if (file_exists("/tmp/redex_noengpatch.txt")) {
        log_msg("[i] engine patch: disabled by /tmp/redex_noengpatch.txt\n");
        return;
    }

    const bool do_caps = !file_exists("/tmp/redex_nocapsor.txt");
    const bool do_id   = !file_exists("/tmp/redex_noid8.txt");
    int n = 0, ok = 0;

    if (do_caps) {
        // or $0xffffffffffffff00,%r15 -> or $-1,%r15 ; 3x nop
        static const uint8_t e1[7] = {0x49,0x81,0xcf,0x00,0xff,0xff,0xff};
        static const uint8_t r1[7] = {0x49,0x83,0xcf,0xff,0x90,0x90,0x90};
        // or $0xffffffffffffff00,%rbx -> or $-1,%rbx ; 3x nop
        static const uint8_t e2[7] = {0x48,0x81,0xcb,0x00,0xff,0xff,0xff};
        static const uint8_t r2[7] = {0x48,0x83,0xcb,0xff,0x90,0x90,0x90};
        n += 2;
        ok += code_patch_bytes(g_base + ENG_CAPS_OR_1, e1, r1, 7) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_CAPS_OR_2, e2, r2, 7) ? 1 : 0;
    }

    if (do_id) {
        // The context descriptor carries its own bitmap bit (+0x18) and TLS
        // offset (+0x1a); read them back so the guard matches this build.
        uint8_t d[0x20];
        uint16_t bit = 0, off = 0;
        if (read_mem(g_base + CTX_DESC_ADDR, d, sizeof(d))) {
            memcpy(&bit, d + CTX_DESC_BIT, 2);
            memcpy(&off, d + CTX_DESC_OFF, 2);
        }
        log_msg("[i] engine patch: ctx desc 0x%lx bit=%u off=0x%x\n",
                (unsigned long)(g_base + CTX_DESC_ADDR), (unsigned)bit, (unsigned)off);

        if (bit == 0 || off == 0) {
            log_msg("[warn] engine patch: ctx descriptor not initialised yet - "
                    "identity patch skipped\n");
        } else {
            static const uint8_t jb_e[2] = {0x72, 0x22};
            static const uint8_t jb_r[2] = {0x72, 0x0a};
            static const uint8_t body_e[40] = {
                0x41,0x0f,0xb7,0x4e,0x18,                          // movzwl 0x18(%r14),%ecx
                0xb8,0x01,0x00,0x00,0x00, 0x48,0xd3,0xe0,          // mov $1,%eax ; shl %cl,%rax
                0xc1,0xe9,0x06,                                     // shr $6,%ecx
                0x49,0x09,0x84,0xcf,0xf0,0x03,0x00,0x00,           // or %rax,0x3f0(%r15,%rcx,8)
                0x48,0x89,0xd8,                                     // mov %rbx,%rax
                0x48,0x83,0xc4,0x08,                                // add $8,%rsp
                0x5b, 0x41,0x5e, 0x41,0x5f, 0x5d, 0xc3,             // pop ... ; ret
                0xcc,0xcc};                                         // padding

            uint8_t body_r[40];
            size_t p = 0;
            // movzwl 0x18(%r14),%eax    (bit index)
            body_r[p++]=0x41; body_r[p++]=0x0f; body_r[p++]=0xb7;
            body_r[p++]=0x46; body_r[p++]=0x18;
            // bts %rax,0x3f0(%r15)      (set "constructed")
            body_r[p++]=0x49; body_r[p++]=0x0f; body_r[p++]=0xab; body_r[p++]=0x87;
            body_r[p++]=0xf0; body_r[p++]=0x03; body_r[p++]=0x00; body_r[p++]=0x00;
            // cmp $bit,%eax ; jne +6    (only this descriptor's context)
            if (bit <= 0xff) {
                body_r[p++]=0x83; body_r[p++]=0xf8; body_r[p++]=(uint8_t)bit;
            } else {
                body_r[p++]=0x3d;
                body_r[p++]=(uint8_t)(bit & 0xff);
                body_r[p++]=(uint8_t)(bit >> 8);
                body_r[p++]=0x00; body_r[p++]=0x00;
            }
            body_r[p++]=0x75; body_r[p++]=0x06;
            // movl $8,(%rbx)            (ctx[+0x00] = identity 8)
            body_r[p++]=0xc7; body_r[p++]=0x03; body_r[p++]=0x08;
            body_r[p++]=0x00; body_r[p++]=0x00; body_r[p++]=0x00;
            // xchg %rbx,%rax            (return ctx; rbx is popped below)
            body_r[p++]=0x48; body_r[p++]=0x93;
            // add $8,%rsp ; pop rbx ; pop r14 ; pop r15 ; pop rbp ; ret
            body_r[p++]=0x48; body_r[p++]=0x83; body_r[p++]=0xc4; body_r[p++]=0x08;
            body_r[p++]=0x5b;
            body_r[p++]=0x41; body_r[p++]=0x5e;
            body_r[p++]=0x41; body_r[p++]=0x5f;
            body_r[p++]=0x5d;
            body_r[p++]=0xc3;
            while (p < sizeof(body_r)) body_r[p++] = 0x90;
            if (p != sizeof(body_r)) {
                log_msg("[err] engine patch: internal size mismatch (%zu)\n", p);
            } else {
                log_msg("[i] engine patch: identity stub =");
                for (size_t i = 0; i < sizeof(body_r); i++) log_msg(" %02x", body_r[i]);
                log_msg("\n");
                n += 2;
                // Order matters: rewrite the tail first.  Until the 2-byte
                // fast-path jump is flipped it still targets 0x29ebea0, which
                // in both the old and the new tail is a valid "return the ctx"
                // epilogue, so a concurrent getctx() never sees a torn stream.
                ok += code_patch_bytes(g_base + ENG_GETCTX_BODY, body_e, body_r,
                                       sizeof(body_r)) ? 1 : 0;
                ok += code_patch_bytes(g_base + ENG_GETCTX_JB, jb_e, jb_r, 2) ? 1 : 0;
            }
        }
    }

    // §16 executor-library gates (loadstring / HttpGet / request).
    const bool do_exec = !file_exists("/tmp/redex_noexecpatch.txt");
    if (do_exec) {
        static const uint8_t nop6[6]  = {0x90,0x90,0x90,0x90,0x90,0x90};
        static const uint8_t ls_e[6]  = {0x0f,0x85,0xbd,0x02,0x00,0x00};
        static const uint8_t hg_e[2]  = {0x75,0x17};
        static const uint8_t hg_r[2]  = {0x90,0x90};
        static const uint8_t hs_e[6]  = {0x0f,0x85,0x16,0x02,0x00,0x00};
        static const uint8_t hs2_e[6] = {0x0f,0x84,0x23,0x02,0x00,0x00};
        static const uint8_t hgt_e[2] = {0x74,0x6c};   // HttpGetAsync trust je
        // Patch 6b: `call Variant::as<HttpRequestType> ; mov (%rax),%r15d`
        // -> `xor r15d,r15d` + nops, so a rejected value becomes Default(0).
        static const uint8_t hrt_e[8] = {0xe8,0xaa,0xf7,0xff,0xff,0x44,0x8b,0x38};
        static const uint8_t hrt_r[8] = {0x45,0x31,0xff,0x90,0x90,0x90,0x90,0x90};
        // loadstring availability gates -> retarget onto 0x43fd457 (proceed)
        static const uint8_t lc1_e[6] = {0x0f,0x84,0x5a,0x02,0x00,0x00};
        static const uint8_t lc1_r[6] = {0x0f,0x84,0xf0,0x00,0x00,0x00};
        static const uint8_t lc2_e[6] = {0x0f,0x84,0x4d,0x02,0x00,0x00};
        static const uint8_t lc2_r[6] = {0x0f,0x84,0xe3,0x00,0x00,0x00};
        static const uint8_t lc3_e[6] = {0x0f,0x84,0x57,0x02,0x00,0x00};
        static const uint8_t lc3_r[6] = {0x0f,0x84,0xcf,0x00,0x00,0x00};
        static const uint8_t lc4_e[6] = {0x0f,0x84,0x4a,0x02,0x00,0x00};
        static const uint8_t lc4_r[6] = {0x0f,0x84,0xc2,0x00,0x00,0x00};
        static const uint8_t rq_e[6]  = {0x0f,0x84,0x9f,0x06,0x00,0x00};
        n += 11;
        ok += code_patch_bytes(g_base + ENG_LOADSTRING_JB, ls_e,  nop6, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_LOADSTRING_C1, lc1_e, lc1_r, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_LOADSTRING_C2, lc2_e, lc2_r, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_LOADSTRING_C3, lc3_e, lc3_r, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_LOADSTRING_C4, lc4_e, lc4_r, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_DM_HTTPGET_JB, hg_e,  hg_r, 2) ? 1 : 0;
        // Patch 6a: HttpGetAsync's trust verdict -> let the URL through.
        ok += code_patch_bytes(g_base + ENG_HTTPASYNC_TRUST_JE, hgt_e, hg_r, 2) ? 1 : 0;
        // Patch 6b: accept a bool in HttpGetAsync's HttpRequestType slot.
        ok += code_patch_bytes(g_base + ENG_HTTPREQTYPE_THUNK, hrt_e, hrt_r, 8) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_HTTP_SRV_JB,   hs_e,  nop6, 6) ? 1 : 0;
        ok += code_patch_bytes(g_base + ENG_HTTP_SRV_JB2,  hs2_e, nop6, 6) ? 1 : 0;
        // identity 8 makes us a RobloxScript; let require() pull in ordinary
        // modules anyway (see the note on ENG_REQUIRE_JB).
        ok += code_patch_bytes(g_base + ENG_REQUIRE_JB,    rq_e,  nop6, 6) ? 1 : 0;

        // §17: loadstring() needs an actual compiler.  Redirect its entry point
        // to our handler with an absolute jump (the .so can be further than +-2G
        // from the engine).  Clobbering %rax at entry is free: a C function may
        // not assume anything about it on entry.
        static const uint8_t lsb_e[12] = {0x55,0x48,0x89,0xe5,0x41,0x57,
                                          0x41,0x56,0x41,0x55,0x41,0x54};
        uint8_t lsb_r[12];
        lsb_r[0] = 0x48; lsb_r[1] = 0xb8;                // movabs %rax, imm64
        uint64_t lsb_t = (uint64_t)(uintptr_t)&redex_loadstring_handler;
        memcpy(lsb_r + 2, &lsb_t, 8);
        lsb_r[10] = 0xff; lsb_r[11] = 0xe0;              // jmp *%rax
        n += 1;
        ok += patch_entry_redirect(g_base + ENG_LOADSTRING_ENTRY, lsb_e, lsb_r,
                                   12, lsb_t) ? 1 : 0;
    }

    // §18: hand Lua the real metatables (see ENG_GETMT_LOCK above).  Without
    // this every instance metatable answers "The metatable is locked" and no
    // Lua-level __index/__namecall hook is possible.
    const bool do_mt = !file_exists("/tmp/redex_nomtpatch.txt");
    if (do_mt) {
        static const uint8_t mt_e[20] = {
            0x48,0x8d,0x15,0xed,0x6c,0xcd,0xf9,   // lea 0x...(%rip),%rdx  "__metatable"
            0x48,0x89,0xdf,                        // mov %rbx,%rdi
            0xbe,0x01,0x00,0x00,0x00,              // mov $1,%esi
            0xe8,0x2b,0x3e,0xf0,0xfb};             // call luaL_getmetafield
        static const uint8_t mt_r[20] = {
            0xeb,0x1c,                             // jmp 6869162 (return 1)
            0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,
            0x90,0x90,0x90,0x90,0x90,0x90,0x90,0x90,
            0x90,0x90};
        n += 1;
        ok += code_patch_bytes(g_base + ENG_GETMT_LOCK, mt_e, mt_r, 20) ? 1 : 0;
    }

    log_msg("[i] engine patch: %d/%d applied (caps=%d identity=%d exec=%d mt=%d)\n",
            ok, n, (int)do_caps, (int)do_id, (int)do_exec, (int)do_mt);

    // Self-check: our own thread's context must now read identity 8 (the
    // capability low byte already reads ~0 via the *other* path).
    if (n && ok == n) {
        typedef void *(*getctx_t)(void *);
        void *ctx = ((getctx_t)(g_base + GETCTX_ADDR))((void *)(g_base + CTX_DESC_ADDR));
        if (ctx)
            log_msg("[i] engine patch: verify local ctx=0x%p identity=%d caps=0x%lx\n",
                    ctx, *(volatile int *)ctx,
                    (unsigned long)*(volatile uint64_t *)((char *)ctx + CTX_CAPS));
    }
}

// ---------------------------------------------------------------------------
//  Identity / capability elevation.
//
//  Both are applied by default when the payload is run; opt out with
//  /tmp/redex_noidentity.txt and /tmp/redex_nocaps.txt.  The payload runs
//  through the engine's own task.spawn wrapper, so the raising is done on the
//  target state before the wrapper is dispatched:
//
//    * capabilities: the per-thread script context mask (*(L+0x28)+0x80) is
//      widened to ~0, and every Proto of our freshly-loaded chunk is pointed at
//      a private ~0 mask.  luaE_createthread() makes a spawned coroutine inherit
//      parent_ctx_caps & *f(parent), both of which are ~0 here.
//    * identity: the thread-local context (+0x00, what printidentity() reads) is
//      set, and (unless disabled) the two chained identity fields other
//      executors raise are set too - but only when their current value already
//      looks like a real identity, so a garbage heap slot is never clobbered.
// ---------------------------------------------------------------------------
static uint64_t g_redex_caps_mask = ~(uint64_t)0;   // private all-capabilities mask
static bool     g_defcaps_touched = false;
static uint64_t g_defcaps_old     = 0;

static void *redex_getctx()
{
    if (!g_base) return nullptr;
    typedef void *(*getctx_t)(void *);
    return ((getctx_t)(g_base + GETCTX_ADDR))((void *)(g_base + CTX_DESC_ADDR));
}

static long redex_tid()
{
    return (long)syscall(SYS_gettid);
}

static uint64_t redex_read_u64(uint64_t a)
{
    uint64_t v = 0;
    read_mem(a, &v, 8);
    return v;
}

// Full, read-only dump of a lua_State plus the two objects that can carry an
// identity (+0x48 and +0x28, each with the value at +0x18).  Used to settle
// where a *coroutine's* identity actually lives: a fresh thread's +0x48 object
// is NOT the same object the main state has there, so the blind "+0x48 -> +0x18
// is the identity" assumption is not safe for it.
static void redex_dump_state(const char *tag, uint64_t L)
{
    if (!L || !find_region(L + 0x87)) {
        log_msg("[dump] %s: L=0x%lx unmapped\n", tag, (unsigned long)L);
        return;
    }
    uint64_t q[17];
    for (int i = 0; i < 17; i++) q[i] = redex_read_u64(L + (uint64_t)i * 8);
    log_msg("[dump] %s L=0x%lx\n", tag, (unsigned long)L);
    log_msg("[dump]   +00=%016lx +08=%016lx +10=%016lx +18=%016lx\n",
            q[0], q[1], q[2], q[3]);
    log_msg("[dump]   +20=%016lx +28=%016lx +30=%016lx +38=%016lx\n",
            q[4], q[5], q[6], q[7]);
    log_msg("[dump]   +40=%016lx +48=%016lx +50=%016lx +58=%016lx\n",
            q[8], q[9], q[10], q[11]);
    log_msg("[dump]   +60=%016lx +68=%016lx +70=%016lx +78=%016lx\n",
            q[12], q[13], q[14], q[15]);
    log_msg("[dump]   +80=%016lx\n", q[16]);

    uint64_t  cand[2]  = { q[9] /* *(L+0x48) */, q[5] /* *(L+0x28) */ };
    const char *nm[2]  = { "+0x48", "+0x28" };
    for (int k = 0; k < 2; k++) {
        uint64_t o = cand[k];
        if (o < 0x10000 || !find_region(o + 0x5f)) {
            log_msg("[dump]   %s -> 0x%lx unmapped\n", nm[k], (unsigned long)o);
            continue;
        }
        log_msg("[dump]   %s -> obj 0x%lx: +10=%016lx +18=%016lx +20=%016lx "
                "+28=%016lx +30=%016lx +80=%016lx\n",
                nm[k], (unsigned long)o,
                redex_read_u64(o + 0x10), redex_read_u64(o + 0x18),
                redex_read_u64(o + 0x20), redex_read_u64(o + 0x28),
                redex_read_u64(o + 0x30), redex_read_u64(o + 0x80));
    }
}

// Read-only dump of every place identity / capabilities are known to live.
static void redex_log_sec(const char *tag, uint64_t L)
{
    void *ctx = redex_getctx();
    long cid = -1;
    uint64_t ccaps = 0;
    if (ctx) {
        cid   = *(volatile int *)((char *)ctx + CTX_IDENTITY);
        ccaps = *(volatile uint64_t *)((char *)ctx + CTX_CAPS);
    }
    uint64_t ud = L ? redex_read_u64(L + LUA_STATE_USERDATA) : 0;
    uint64_t ex = L ? redex_read_u64(L + LUA_STATE_EXTRA) : 0;
    long udid = -1, exid = -1;
    if (ud && find_region(ud + SEC_IDENTITY))
        udid = *(volatile int *)(ud + SEC_IDENTITY);
    if (ex && find_region(ex + SEC_IDENTITY))
        exid = *(volatile int *)(ex + SEC_IDENTITY);
    uint64_t ex80 = 0;
    if (ex && find_region(ex + SCRIPTCTX_CAPS))
        ex80 = *(volatile uint64_t *)(ex + SCRIPTCTX_CAPS);
    // ctx[+0x20] = the lua_State the engine thinks is "current" here, and
    // ctx[+0x38] = the lazy capability-setup callback: while it is non-null the
    // next capability read recomputes ctx[+0x30] and overwrites whatever mask
    // we installed.  Both matter for whether our elevation survived to the
    // point where the payload touches CoreGui.
    uint64_t curL = 0, lazy = 0;
    if (ctx) {
        curL = *(volatile uint64_t *)((char *)ctx + 0x20);
        lazy = *(volatile uint64_t *)((char *)ctx + CTX_CAPS + 8);
    }
    log_msg("[sec] %-8s tid=%ld L=0x%lx tls_ctx=%p tls_id=%ld tls_caps=0x%lx "
            "curL=0x%lx lazy=0x%lx | "
            "ud(L+0x48)=0x%lx id18=%ld | extra(L+0x28)=0x%lx id18=%ld caps80=0x%lx\n",
            tag, redex_tid(), (unsigned long)L, ctx, cid, (unsigned long)ccaps,
            (unsigned long)curL, (unsigned long)lazy,
            (unsigned long)ud, udid, (unsigned long)ex, exid, (unsigned long)ex80);
}

// Identity to raise.  Defaults to 8 so a plain injection "just works"; opt out
// with /tmp/redex_noidentity.txt.  /tmp/redex_identity.txt overrides the value
// (a negative value also disables).
static int redex_requested_identity()
{
    if (file_exists("/tmp/redex_noidentity.txt")) return -1;
    int v = 8;
    FILE *f = fopen("/tmp/redex_identity.txt", "r");
    if (f) { if (fscanf(f, "%d", &v) != 1) v = 8; fclose(f); }
    if (v > 255) v = 8;
    return v;
}

// Write identity through one chained field (*(L+off) -> +0x18).  The current
// value must already look like an identity (0..64); otherwise the field is not
// the identity slot and writing it would corrupt a heap object.
static int redex_write_chain_identity(uint64_t L, uint64_t fieldOff, int id,
                                      const char *what)
{
    uint64_t obj = redex_read_u64(L + fieldOff);
    if (!obj || !find_region(obj + SEC_IDENTITY)) {
        log_msg("[sec] %s: *(L+0x%lx)=0x%lx unmapped - skipped\n",
                what, (unsigned long)fieldOff, (unsigned long)obj);
        return 0;
    }
    volatile int *slot = (volatile int *)(obj + SEC_IDENTITY);
    int before = *slot;
    if (before < 0 || before > 64) {
        log_msg("[sec] %s: value %d at 0x%lx+0x%x not a sane identity - skipped\n",
                what, before, (unsigned long)obj, SEC_IDENTITY);
        return 0;
    }
    *slot = id;
    log_msg("[sec] %s: identity %d -> %d (L+0x%lx -> 0x%lx+0x%x)\n",
            what, before, *slot, (unsigned long)fieldOff,
            (unsigned long)obj, SEC_IDENTITY);
    return 1;
}

static void redex_raise_identity(uint64_t L, int id)
{
    void *ctx = redex_getctx();
    if (ctx) {
        volatile int *p = (volatile int *)((char *)ctx + CTX_IDENTITY);
        int before = *p;
        *p = id;
        log_msg("[sec] tls identity %d -> %d (ctx=%p)\n", before, *p, ctx);
    } else {
        log_msg("[warn] sec: getctx returned NULL\n");
    }
    if (file_exists("/tmp/redex_id_tls_only.txt")) {
        log_msg("[sec] /tmp/redex_id_tls_only.txt set - chain writes skipped\n");
        return;
    }
    if (!L) return;
    redex_write_chain_identity(L, LUA_STATE_USERDATA, id, "identity[userdata]");
    if (!file_exists("/tmp/redex_id_noextra.txt"))
        redex_write_chain_identity(L, LUA_STATE_EXTRA, id, "identity[extra]");
}

// ---------------------------------------------------------------------------
//  Two-phase dispatch support.
//
//  The identity a script sees lives in its OWN lua_State (L+0x48 -> +0x18),
//  not in the OS thread's TLS block.  Raising it on sel->L therefore only
//  helps code that runs on sel->L: anything that lands on a freshly created
//  coroutine (task.spawn, coroutine.resume, every event handler) is back at
//  identity 0 and gets denied CoreGui even though our TLS mask is ~0.
//
//  This raises exactly that slot on a SECONDARY lua_State -- the payload's
//  own coroutine -- so the payload can be built as a coroutine (which is the
//  only way to run it without wedging the client) and still execute with
//  identity 8.  Returns 1 only if the identity slot itself was written.
//
//  g_two_phase is set when the wrapper emitted the two-phase form, i.e. the
//  loaded chunk is "local th = coroutine.create(f) return th, resume".
// ---------------------------------------------------------------------------
static bool g_two_phase = false;
// True when the wrapper emitted the leading coroutine.yield() (and phase B must
// therefore do a priming resume).  Off by default: the capability mask does not
// depend on the coroutine's identity object at all (see NOTES §13), so the
// extra resume is pure risk.
static bool g_prime = false;
// True in the two-phase form where the resume is scheduled onto the ENGINE's
// scheduler thread (task.defer) instead of being driven by us from the hijacked
// OS thread.  This is required: touching the DataModel from the hijacked thread
// aborts the client with "RBXCRASH: DM Lock Violation", because the DataModel
// lock is owned by the engine's script thread.  Elevation (caps on
// th+0x28+0x80, proto caps) is still done by us before that resume happens.
static bool g_defer_resume = false;

static long redex_now_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + (long)(ts.tv_nsec / 1000000);
}

static int redex_raise_thread(uint64_t L, int id, const char *what, uint64_t parent)
{
    if (!L || L < 0x10000) return 0;

    if (file_exists("/tmp/redex_statedump.txt")) {
        redex_dump_state("main state", parent);
        redex_dump_state("target state", L);
    }

    int ok = redex_write_chain_identity(L, LUA_STATE_USERDATA, id, what);
    if (!ok) {
        // Expected for a coroutine: the engine's identity for
        // printidentity()/permission checks is read from the TLS context
        // (ctx[+0x00], written by redex_raise_identity) and the capability mask
        // comes from (ctx[+0x30] | ~0xff) & *(L+0x28)+0x80 & proto[+0x38] --
        // none of which is this field.  So a failure here is NOT fatal; the
        // caps write below is what actually matters.
        log_msg("[sec] %s: +0x48 chain not an identity object (expected on a "
                "coroutine; caps below are what count)\n", what);
        if (file_exists("/tmp/redex_statedump.txt")) {
            redex_dump_state("main state", parent);
            redex_dump_state("target state", L);
        }

        // Optional escape hatch: point this lua_State's +0x48 at the MAIN
        // state's identity object, which we know is valid and already carries
        // id 8.  Off by default because the object may be typed.
        if (parent && file_exists("/tmp/redex_borrow_id.txt")) {
            uint64_t pobj = redex_read_u64(parent + LUA_STATE_USERDATA);
            uint64_t pval = pobj ? redex_read_u64(pobj + SEC_IDENTITY) : ~0ull;
            if (pobj && pval <= 64 && find_region(L + LUA_STATE_USERDATA)) {
                *(volatile uint64_t *)(L + LUA_STATE_USERDATA) = pobj;
                log_msg("[sec] %s: BORROWED the main state's identity object "
                        "0x%lx (id=%lu) into this lua_State\n",
                        what, (unsigned long)pobj, (unsigned long)pval);
                ok = 1;
            } else {
                log_msg("[sec] %s: borrow refused (main obj 0x%lx id=%lu)\n",
                        what, (unsigned long)pobj, (unsigned long)pval);
            }
        }
    }
    if (!file_exists("/tmp/redex_id_noextra.txt"))
        redex_write_chain_identity(L, LUA_STATE_EXTRA, id, what);

    // Capabilities are per lua_State too: *(lua_State->extra + 0x80).  A
    // coroutine created from a state whose mask is already ~0 usually
    // inherits it (luaE_createthread), but widen it explicitly so the grant
    // does not depend on when the coroutine was born.
    uint64_t ex = redex_read_u64(L + LUA_STATE_EXTRA);
    if (ex && find_region(ex + SCRIPTCTX_CAPS)) {
        volatile uint64_t *p = (volatile uint64_t *)(ex + SCRIPTCTX_CAPS);
        uint64_t before = *p;
        *p = ~(uint64_t)0;
        log_msg("[caps] %s caps *(*(L+0x28)+0x80): 0x%lx -> 0x%lx\n",
                what, (unsigned long)before, (unsigned long)*p);
    } else {
        log_msg("[warn] %s: *(L+0x28)=0x%lx unmapped; caps not widened\n",
                what, (unsigned long)ex);
    }
    return ok;
}

// Point one Proto (and, recursively, all of its children) at the private ~0
// mask.  Returns the number of protos whose +0x38 was rewritten.
static int redex_set_proto_caps(uint64_t proto, int depth,
                                std::vector<uint64_t> &visited)
{
    if (!proto || depth > 64) return 0;
    if (!find_region(proto) || !find_region(proto + PROTO_SIZEP)) return 0;
    for (size_t i = 0; i < visited.size(); i++)
        if (visited[i] == proto) return 0;              // already rewritten
    if (visited.size() > 8192) return 0;
    visited.push_back(proto);

    uint64_t old  = redex_read_u64(proto + PROTO_CAPS);
    uint64_t mptr = (uint64_t)&g_redex_caps_mask;
    *(volatile uint64_t *)(proto + PROTO_CAPS) = mptr;

    uint32_t sizep = 0;
    read_mem(proto + PROTO_SIZEP, &sizep, 4);
    uint64_t parr = redex_read_u64(proto + PROTO_P);
    int n = 1;
    if (parr && sizep > 0 && sizep < 100000) {
        for (uint32_t i = 0; i < sizep; i++)
            n += redex_set_proto_caps(redex_read_u64(parr + (uint64_t)i * 8),
                                      depth + 1, visited);
    }
    log_msg("[caps] proto@0x%lx +0x38 0x%lx -> 0x%lx (sizep=%u p=0x%lx)\n",
            (unsigned long)proto, (unsigned long)old, (unsigned long)mptr,
            sizep, (unsigned long)parr);
    return n;
}

static void redex_grant_caps(uint64_t L, uint64_t proto)
{
    // TLS security-context capability mask (getctx(0x7699fd0)+0x30).  This is
    // the ONLY place the low capability byte survives the gate's `| ~0xff`:
    //
    //   caps = (ctx[+0x30] | ~0xff) & scriptctx[+0x80] & proto_caps
    //
    // The upper bits are forced to 1 by that OR, but the low byte is taken
    // verbatim from ctx[+0x30].  CoreGui / SetCore are gated by `test $0x8,%al`
    // (the RobloxScript bit, 0x8) in that low byte.  The engine leaves
    // ctx[+0x30] = ...00 on a non-script injected thread, so RobloxScript is
    // never granted no matter what we do to the scriptctx/proto masks.  Widen
    // the whole mask to ~0 here so the low byte (incl. 0x8) is set.
    {
        void *ctx = redex_getctx();
        if (ctx) {
            volatile uint64_t *c = (volatile uint64_t *)((char *)ctx + CTX_CAPS);
            uint64_t old = *c;
            *c = ~(uint64_t)0;
            log_msg("[caps] tls ctx[+0x30] mask: 0x%lx -> 0x%lx (low byte incl. RobloxScript 0x8)\n",
                    (unsigned long)old, (unsigned long)*c);

            // ctx[+0x38] is a LAZY setup callback, not data:
            //
            //     ctx = getctx(0x7699fd0)
            //     caps = ctx[+0x30]
            //     if (ctx[+0x38]) { caps = ctx[+0x38](caps, ctx[+0x20]);
            //                       ctx[+0x30] = caps; ctx[+0x38] = 0; }
            //
            // i.e. the very next time anything reads capabilities the engine
            // recomputes them and OVERWRITES the ~0 we just wrote.  The engine
            // itself zeroes the slot once it has run the callback, so clearing
            // it here is exactly "already initialized" and keeps our mask from
            // being replaced by a recomputed (identity-derived) one.
            volatile uint64_t *lazy = (volatile uint64_t *)((char *)ctx + CTX_CAPS + 8);
            uint64_t lz = *lazy;
            if (lz) {
                *lazy = 0;
                log_msg("[caps] tls ctx[+0x38] lazy setup 0x%lx -> 0 "
                        "(ctx[+0x20]=0x%lx) -- mask can no longer be recomputed\n",
                        (unsigned long)lz,
                        (unsigned long)*(volatile uint64_t *)((char *)ctx + 0x20));
            } else {
                log_msg("[caps] tls ctx[+0x38] already 0 (ctx[+0x20]=0x%lx)\n",
                        (unsigned long)*(volatile uint64_t *)((char *)ctx + 0x20));
            }
        } else {
            log_msg("[warn] caps: getctx NULL; TLS ctx[+0x30] not widened\n");
        }
    }

    // Per-thread script context mask.  A task.spawn coroutine created while
    // this is ~0 inherits ~0 (see luaE_createthread).
    uint64_t ex = L ? redex_read_u64(L + LUA_STATE_EXTRA) : 0;
    if (ex && find_region(ex + SCRIPTCTX_CAPS)) {
        volatile uint64_t *p = (volatile uint64_t *)(ex + SCRIPTCTX_CAPS);
        uint64_t old = *p;
        *p = ~(uint64_t)0;
        log_msg("[caps] scriptctx caps *(*(L+0x28)+0x80): 0x%lx -> 0x%lx\n",
                (unsigned long)old, (unsigned long)*p);
    } else {
        log_msg("[warn] caps: scriptctx *(L+0x28)=0x%lx unmapped; field not widened\n",
                (unsigned long)ex);
    }

    // Private mask behind every Proto of the payload chunk.
    if (proto) {
        std::vector<uint64_t> visited;
        int n = redex_set_proto_caps(proto, 0, visited);
        log_msg("[caps] %d payload proto(s) now use the private ~0 mask @0x%lx\n",
                n, (unsigned long)&g_redex_caps_mask);
    } else {
        log_msg("[warn] caps: no loaded Proto; per-Proto mask not set\n");
    }

    // Optional: widen the shared global fallback too (reverted after the call).
    if (file_exists("/tmp/redex_defcaps.txt")) {
        volatile uint64_t *d = (volatile uint64_t *)(g_base + DEFAULT_CAPS);
        g_defcaps_old = *d;
        *d = ~(uint64_t)0;
        g_defcaps_touched = true;
        log_msg("[caps] GLOBAL default mask @0x%lx: 0x%lx -> 0x%lx (reverted after pcall)\n",
                (unsigned long)(g_base + DEFAULT_CAPS),
                (unsigned long)g_defcaps_old, (unsigned long)*d);
    }
}

static void redex_revert_defcaps()
{
    if (!g_defcaps_touched) return;
    *(volatile uint64_t *)(g_base + DEFAULT_CAPS) = g_defcaps_old;
    log_msg("[caps] global default mask restored to 0x%lx\n",
            (unsigned long)g_defcaps_old);
    g_defcaps_touched = false;
}

// ---------------------------------------------------------------------------
// Parallel-job gate suppression
//
// The C-level API gate at base+0x275a405 rejects every "unsafe in parallel"
// call while the calling thread sits inside a parallel Luau job:
//
//     if (desc[+0x18] == 0xf)                       allow
//     r13 = [rdi + 0x28]                            per-thread script context
//     rax = [r13 + 0x18]
//     rax = [rax + 0x10]
//     rax = [rax + 0x100]                           -> ctx (null => allow)
//     if (byte[ctx + 0x515] == 0)                   allow   (0 = serial phase)
//     if (desc[+0x18] == 0x7)                       allow
//     else raise "Function %s.%s is not safe to call in parallel"
//
// Our thread is parked inside such a parallel job, so the first
// game:GetService of a task.spawn'd payload dies right there.  The chain root
// is the script-context object at *(L+0x28) - the same one whose +0x80 mask
// holds the per-thread capabilities - so it is the context the payload runs in.
// Clearing one byte only widens a safety check; nothing else in the gate is
// touched and the original value is put back when the scope ends
// (/tmp/redex_parallel_stick.txt leaves it cleared for the session).
// ---------------------------------------------------------------------------
static volatile char *redex_parallel_byte(uint64_t L)
{
    if (!L || !find_region(L)) return nullptr;
    uint64_t sc = ld64(L + 0x28);
    if (!sc || !find_region(sc)) return nullptr;
    uint64_t b = 0, c = 0, ctx = 0;
    if (!read_mem(sc + 0x18, &b, 8) || !b || !find_region(b)) return nullptr;
    if (!read_mem(b + 0x10, &c, 8) || !c || !find_region(c)) return nullptr;
    if (!read_mem(c + 0x100, &ctx, 8) || !ctx || !find_region(ctx)) return nullptr;
    if (!find_region(ctx + 0x515)) return nullptr;
    return (volatile char *)(ctx + 0x515);
}

// RAII: widen the gate for the duration of our dispatch and put it back on
// every exit path (normal return, early return, fault unwind).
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

// This build's TValue tag values (low byte of the 32-bit tag word).
static const char *tag_name(unsigned int tag)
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

// /tmp/redex_l.txt  : optional hex lua_State address to target
// /tmp/redex_run    : if present, execute the chunk after loading it
// (env REDEX_L / REDEX_RUN still work if the process was launched with them)
static uint64_t selected_l_cfg()
{
    std::vector<uint8_t> b;
    if (read_file("/tmp/redex_l.txt", b) && !b.empty()) {
        b.push_back(0);
        return strtoull((const char *)b.data(), nullptr, 0);
    }
    return env_u64("REDEX_L");
}

static bool run_requested()
{
    // /tmp/redex_mode.txt ("run" / "load") overrides everything, so the mode
    // can be toggled without touching the (possibly root-owned) flag file.
    std::vector<uint8_t> m;
    if (read_file("/tmp/redex_mode.txt", m) && !m.empty())
        return m[0] == 'r' || m[0] == 'R';
    return file_exists("/tmp/redex_run") || env_u64("REDEX_RUN") != 0;
}

// Luau's lexer turns numeric literals into doubles with the C library's
// strtod(), which obeys the *current* LC_NUMERIC locale.  In a locale whose
// decimal separator is ',' (tr_TR.UTF-8, de_DE, ...) every "3.5" literal fails
// to convert and the whole script is rejected with a confusing
// ":N: Malformed number" -- or, in the wild, no script at all.  Force the
// numeric locale to "C" for the duration of a compile and restore it after.
struct RedexNumericLocaleGuard
{
    std::string saved;
    bool changed = false;

    RedexNumericLocaleGuard()
    {
        const char *cur = setlocale(LC_NUMERIC, nullptr);
        if (cur && strcmp(cur, "C") != 0 && strcmp(cur, "POSIX") != 0)
        {
            saved = cur;
            setlocale(LC_NUMERIC, "C");
            changed = true;
        }
    }

    ~RedexNumericLocaleGuard()
    {
        if (changed)
            setlocale(LC_NUMERIC, saved.c_str());
    }
};

// ---------------------------------------------------------------------------
//  §17  Native loadstring().
//
//  This client contains no Luau *source* compiler at all.  luau_load
//  (0x27547f2) only deserializes precompiled bytecode, and the engine's
//  Lua-visible loadstring() funnels its source straight into 0x27542aa, which
//  is Roblox's bytecode wrapper (0xe009325b4a107a52 magic / zstd / decrypt) --
//  never a parser.  Every compiler diagnostic ("unexpected symbol near",
//  "Expected 'end' (to close 'function' at line", "Cannot use '...' outside a
//  vararg function") is absent from the binary, which is exactly why the probe
//  could only ever get `nil` back.  An executor has to bring its own compiler;
//  this loader already links one (Luau::compile) and already knows the opcode
//  remap this build needs (RedexOpEncoder).
//
//  So the engine's loadstring C function entry is redirected to the handler
//  below.  It is a plain lua_CFunction, entered by the VM with
//      L->base (+0x60) = argument 1,  L->top (+0x70) = one past the last arg,
//  and it returns the number of results, taken from the top of the stack.  C
//  closures get c->stacksize == LUA_MINSTACK (20), so the one extra push below
//  cannot overflow.  (The engine's own body reads base/top the same way, which
//  is how the ABI was confirmed.)
//
//  Result protocol, identical to Lua 5.1's loadstring:
//      success -> chunk
//      failure -> nil, message
//  To keep that ordering we push the nil *first*; whatever is pushed next ends
//  up on top, and on success the VM copies only the top value.  For a compile
//  error we use Luau's built-in bytecode error channel: a blob whose first byte
//  is 0 means "the rest of the blob is the error message", and luau_load pushes
//  it.  Passing "=" as the chunk name makes luaO_chunkid() expand to the empty
//  string, so the pushed string is the message verbatim.  For a *load* error
//  luau_load itself pushes the message.
// ---------------------------------------------------------------------------
#define LUAB_PUSHNIL      0x26f85db  // void lua_pushnil(lua_State*)  [+stack grow]
#define LUATOLSTRING      0x2755b34  // const char* lua_tolstring(L,int,size_t*) [no raise]
#define LUAL_CHECKLSTRING 0x686875e  // same, but raises on a non-string (avoid!)

// Engine-visible name for a TValue tag.  These are the exact strings the engine
// keeps in its own type-name table (0x725a120, the one luaL_argerror uses),
// read out of a live process because the table is filled in by a runtime
// relocation.  Only used to phrase the "got X" part of a rejected argument, so
// the numeric fallback is perfectly acceptable for an unknown tag.
static const char *redex_arg_tag_name(uint32_t tt, char *out, size_t n)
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

// Cached opcode remap (filled by redex_load(); see DECODE_TABLE_S/L).
static uint8_t g_opmap[256];
static bool    g_opmap_ok = false;
static bool    g_ls_logged = false;

// ---------------------------------------------------------------------------
//  §18  Native file API behind loadstring()'s chunk name.
//
//  This client offers no way to install a C function into the payload
//  environment: the Lua C API is address-only here (lua_pushcclosure /
//  lua_setfield have no reachable entry), so an executor's readfile/writefile
//  cannot be real C globals.  Every call is therefore routed through the one C
//  entry point Lua *can* reach -- the loadstring() redirect from §17 -- using
//  the chunk name as the command channel:
//
//      loadstring(data_or_"", "\1RedEx\1" .. cmd .. "\1" .. arg)
//
//  A genuine compile request never matches (the marker starts with 0x01, the
//  same byte an executor's loadstring prepends to its results).  Answers come
//  back exactly the way compile errors already do: luau_load() with a blob
//  whose first byte is 0 pushes the rest as a Lua string, binary-safe, so a
//  file's contents travel verbatim.  Relative paths resolve inside the
//  executor workspace; absolute paths are honoured as written.
// ---------------------------------------------------------------------------
static std::string redex_default_workspace()
{
    const char *env = ::getenv("REDEX_WORKSPACE");
    if (env && *env) return env;
    const char *home = ::getenv("HOME");
    return std::string((home && *home) ? home : "/tmp") + "/.redex/workspace";
}

typedef const char *(*redex_tolstring_t)(lua_State *, int, size_t *);
typedef void (*redex_pushnil_t)(lua_State *);
typedef int (*redex_vmload_t)(lua_State *, const char *, const void *, size_t,
                              unsigned int);

static std::string redex_ws_path(const std::string &p)
{
    namespace fs = std::filesystem;

    fs::path workspace(redex_default_workspace());
    
    // If the input is empty, return the workspace path directly
    if (p.empty()) {
        return workspace.lexically_normal().string();
    }

    // Safely join the incoming path with the workspace and normalize it.
    // (Note: in std::filesystem the right side overrides the left even when p
    // is an absolute path. This prevents an arbitrary absolute path supplied
    // from outside.)
    fs::path target = (workspace / p).lexically_normal();

    // --- Path traversal & security check ---
    // Verify that the target path really starts inside the workspace
    auto ws_it = workspace.begin();
    auto ws_end = workspace.end();
    auto t_it = target.begin();
    auto t_end = target.end();

    for (; ws_it != ws_end; ++ws_it, ++t_it) {
        if (t_it == t_end || *ws_it != *t_it) {
            // An attempt was made to escape the workspace (e.g. ../../etc/passwd or /etc/passwd)
            return ""; 
        }
    }

    return target.string();
}

static bool redex_path_is_file(const std::string &p)
{
    struct stat st;
    return ::stat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode);
}

static bool redex_read_whole(const std::string &p, std::string &out)
{
    // File check (you can comment this out if the function is not in the project).
    if (!redex_path_is_file(p)) {
        return false;
    }

    int fd = ::open(p.c_str(), O_RDONLY);
    if (fd < 0) {
        // Log the error so the reason it could not be read is visible.
        std::cerr << "[RedEx Error] Could not open file for reading (" << p << "): " << std::strerror(errno) << std::endl;
        return false;
    }

    out.clear();
    char buf[8192];
    bool success = true;

    while (true) {
        ssize_t n = ::read(fd, buf, sizeof(buf));
        
        if (n < 0) {
            // If the operation was interrupted by a system signal (EINTR), retry the read.
            if (errno == EINTR) continue;
            
            std::cerr << "[RedEx Error] Error while reading file (" << p << "): " << std::strerror(errno) << std::endl;
            success = false;
            break;
        }
        
        if (n == 0) {
            // Reached end of file (EOF).
            break;
        }
        
        // Append the read data to the string safely.
        out.append(buf, static_cast<size_t>(n));
    }

    if (::close(fd) < 0) {
        std::cerr << "[RedEx Error] Could not close file after reading: " << std::strerror(errno) << std::endl;
    }

    return success;
}

static bool redex_write_whole(const std::string &p, const std::string &data)
{
    // 1. Open the file with safe flags (O_TRUNC clears the old content).
    int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        std::cerr << "[RedEx Error] Could not open file (" << p << "): " << std::strerror(errno) << std::endl;
        return false;
    }

    size_t off = 0;
    size_t total_size = data.size();

    // 2. Loop that ensures all of the data is written completely.
    while (off < total_size) {
        ssize_t n = ::write(fd, data.data() + off, total_size - off);
        if (n < 0) {
            // Keep writing on interruption (EINTR); bail out on other errors.
            if (errno == EINTR) continue;
            
            std::cerr << "[RedEx Error] Write error (" << p << "): " << std::strerror(errno) << std::endl;
            ::close(fd);
            return false;
        }
        if (n == 0) {
            // Break out of the loop if nothing could be written.
            break;
        }
        off += (size_t)n;
    }

    // 3. CRITICAL POINT: guarantee the data is not left in RAM but written to
    //    the physical disk/SSD (fsync).
    if (fsync(fd) < 0) {
        std::cerr << "[RedEx Error] Could not synchronize to disk (fsync): " << std::strerror(errno) << std::endl;
        // Even if fsync fails we still try to close the file, but we can treat it as a failure.
    }

    // 4. Close the file safely.
    if (::close(fd) < 0) {
        std::cerr << "[RedEx Error] Could not close file: " << std::strerror(errno) << std::endl;
        return false;
    }

    return true;
}

static bool redex_list_dir(const std::string &p, std::string &out)
{
    DIR *d = ::opendir(p.c_str());
    if (!d) return false;
    out.clear();
    struct dirent *e;
    while ((e = ::readdir(d)) != NULL) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        out.append(e->d_name);
        out.push_back('\n');
    }
    ::closedir(d);
    return true;
}

// ---------------------------------------------------------------------------
//  setclipboard: hand the text to the desktop clipboard through whichever
//  helper tool the session provides.  Roblox offers no scriptable clipboard
//  (the CoreScript one is security-limited), and the Lua C API cannot reach
//  one either, so the standard Linux/macOS pipe tools are used, tried in
//  order: wl-copy (Wayland), xclip and xsel (X11), pbcopy (macOS).  The text
//  travels on loadstring()'s chunk (src/srclen), so it stays binary-safe and
//  needs no escaping.  Returns true when a tool accepted it.
// ---------------------------------------------------------------------------
static bool redex_set_clipboard(const std::string &text)
{
    static const char *const kTools[][5] = {
        {"wl-copy", NULL, NULL, NULL, NULL},
        {"xclip", "-selection", "clipboard", "-in", NULL},
        {"xsel", "--clipboard", "--input", NULL, NULL},
        {"pbcopy", NULL, NULL, NULL, NULL},
    };
    for (const auto &tool : kTools) {
        int pfd[2];
        if (::pipe(pfd) != 0) continue;
        pid_t pid = ::fork();
        if (pid == 0) {
            // child: stdin = pipe, stdout/stderr quiet, exec the tool
            ::dup2(pfd[0], 0);
            ::close(pfd[0]);
            ::close(pfd[1]);
            int devnull = ::open("/dev/null", O_WRONLY);
            if (devnull >= 0) {
                ::dup2(devnull, 1);
                ::dup2(devnull, 2);
                ::close(devnull);
            }
            ::execvp(tool[0], (char *const *)tool);
            ::_exit(127);                       // not installed
        }
        ::close(pfd[0]);
        if (pid < 0) { ::close(pfd[1]); continue; }
        size_t off = 0;
        while (off < text.size()) {
            ssize_t n = ::write(pfd[1], text.data() + off, text.size() - off);
            if (n <= 0) break;
            off += (size_t)n;
        }
        ::close(pfd[1]);
        int st = 0;
        ::waitpid(pid, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 0) return true;
    }
    return false;
}

// Push a Lua string by exploiting luau_load()'s error channel: a blob whose
// first byte is 0 makes the loader push blob[1..] as a string.  That is the
// only "push an arbitrary string" primitive reachable without the Lua API.
static void redex_push_via_load(lua_State *L, redex_vmload_t vmload,
                                const std::string &s)
{
    std::string blob;
    blob.reserve(s.size() + 1);
    blob.push_back('\0');
    blob.append(s);
    vmload(L, "=", blob.data(), blob.size(), 0u);
}

// ---------------------------------------------------------------------------
//  §19  Hidden properties: sethiddenproperty / gethiddenproperty.
//
//  Roblox marks a property "hidden from Lua" by clearing bit 0x10 of
//  PropertyDescriptor+0x8b (Scriptability::None).  Every scriptability gate in
//  the engine tests that single bit on that single byte:
//      setter  0x27711d6 (inside 0x2771197) and 0x277173d (inside 0x27716bb)
//      getter  0x27624e0 (inside 0x2762495) and 0x2762926 (inside 0x27628cd)
//  so a per-call `bit |= 0x10` (restored afterwards) lifts the gate for BOTH
//  directions without patching any code.  The engine's Lua __newindex cannot
//  be reused directly because it refuses before ever reaching the setter --
//  that is exactly the "not scriptable" error executors bypass.
//
//  The rest of the path is the engine's own, called natively:
//    name -> u16 id        0x2755252 (registry lookup, 0xffff = no member;
//                          the registry interns hidden names too -- the
//                          MemberDescriptor base ctor unconditionally interns)
//    id   -> member        vector at 0x7699ae8, entry = begin + id*0x10,
//                          slot 0 is a dummy so ids are 1-based; +8 = flags
//    class range check     (u16)(instClass+0x1b8) - (u16)(declClass+0x1b8)
//                          <= (u16)(declClass+0x1ba), instance class at
//                          instance+0x18, declaring class at member+0x30 --
//                          the identical test 0x2770f05..0x2770f2b performs
//    set                    0x2771197(L, holder*, ctx, member, flags)
//    get                    0x2762495(L, holder*, ctx, member, 0) -> pushes 1
//                          value (read at L index 3 for set -- which is why
//                          the Lua wrapper builds a 3-arg loadstring frame:
//                          loadstring(inst, chunk, value))
//
//  Both engine calls can raise (type mismatch, refusing gate); a raise
//  unwinding out of this handler crashes the client (see §17), so they run
//  inside luaD_pcall -- the engine's own protected call -- and a failure is
//  reported as nil + message instead.
// ---------------------------------------------------------------------------
#define RH_TOINSTANCE  0x2755f9e   // (L, idx, subtype) -> ud payload or 0, no raise
#define RH_INSTTYPE    0x7439b50   // u32 subtype the instance pusher stamps (ud+3)
#define RH_NAME2ID     0x2755252   // (x, name, len) -> u16 member id, 0xffff = none
#define RH_IDVEC_BEG   0x7699ae8   // vector<{member*, flags32}> begin (id * 0x10)
#define RH_IDVEC_END   0x7699af0
#define RH_TRACE_KEY   0x7699fd0   // trace-context key
#define RH_TRACE_MAKE  0x29ebe40   // key -> TraceContext*
#define RH_TRACE_CB    0x43bc0b3   // TraceContext+0x38 lazy-caps callback
#define RH_PROP_SET    0x2771197   // (L, holder*, ctx, member*, flags32) -> bool
#define RH_PROP_GET    0x2762495   // (L, holder*, ctx, member*, kind=0) -> bool (+1 push)

struct RedexHiddenCall {
    void    *ctx;      // TraceContext* built like the engine's own call sites
    void    *member;   // PropertyDescriptor*
    void    *inst;     // Instance*
    uint32_t flags;    // vector entry +8 (0 = property, 4 = event)
    int      ok;       // engine returned true
};

// Pfunc for luaD_pcall.  `holder` is what the engine dereferences to reach the
// Instance* (a pointer to a pointer), kept on this frame on purpose.
static void redex_hidden_set(lua_State *L, void *ud)
{
    RedexHiddenCall *h = (RedexHiddenCall *)ud;
    void *holder = h->inst;
    typedef int (*setter_t)(lua_State *, void *, void *, void *, uint32_t);
    h->ok = ((setter_t)(g_base + RH_PROP_SET))(L, &holder, h->ctx, h->member,
                                               h->flags);
}

static void redex_hidden_get(lua_State *L, void *ud)
{
    RedexHiddenCall *h = (RedexHiddenCall *)ud;
    void *holder = h->inst;
    typedef int (*getter_t)(lua_State *, void *, void *, void *, uint32_t);
    h->ok = ((getter_t)(g_base + RH_PROP_GET))(L, &holder, h->ctx, h->member,
                                               0u);
}

// Dispatch one native command; returns the number of Lua results.
// `argbase` points at argument 1's TValue (value at +0, type tag at +0xc), so a
// command can receive an object by reference instead of by value -- that is how
// the metatable unlock reaches the readonly flag of a live Lua table.
static int redex_native_rpc(lua_State *L, const std::string &cmd,
                            const std::string &arg, const char *src,
                            size_t srclen, const uint8_t *argbase,
                            redex_tolstring_t tolstring, redex_pushnil_t pushnil,
                            redex_vmload_t vmload)
{
    // ---- generic object inspection -------------------------------------
    //   peek  arg="<off_hex>:<len_hex>"  -> hex dump of the object's bytes
    //   poke  arg="<off_hex>:<val_hex>"  -> write one byte, answer "old:new"
    // Both address the object Lua passed as argument 1 (a table or userdata).
    if (cmd == "peek" || cmd == "poke") {
        unsigned long long off = 0, val = 0;
        std::sscanf(arg.c_str(), "%llx:%llx", &off, &val);
        uint64_t obj = 0, tag = 0;
        if (argbase) {
            memcpy(&obj, argbase + 0, 8);
            memcpy(&tag, argbase + 0xc, 4);
        }
        // 7 == LUA_TTABLE, 9 == LUA_TUSERDATA in this build.  Tables are the
        // interesting case (the metatable); userdata is allowed for read-only
        // header inspection of instances.
        if (!obj || (tag != 7 && tag != 9)) {
            pushnil(L);
            redex_push_via_load(L, vmload, "peek: argument 1 is not a table");
            return 2;
        }
        if (tag == 9 && cmd == "poke") {
            pushnil(L);
            redex_push_via_load(L, vmload, "poke: refusing to write a userdata");
            return 2;
        }
        volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)obj + off;
        if (cmd == "peek") {
            char buf[1024];
            size_t n = 0;
            unsigned long long len = val ? val : 32;
            if (len > 256) len = 256;
            for (unsigned long long i = 0; i < len && n + 3 < sizeof(buf); i++) {
                static const char hx[] = "0123456789abcdef";
                uint8_t b = p[i];
                buf[n++] = hx[b >> 4];
                buf[n++] = hx[b & 15];
                buf[n++] = (i + 1 == len) ? '\0' : ' ';
            }
            buf[n] = '\0';
            log_msg("[i] rpc peek %s +0x%llx = %s\n", cmd.c_str(), off, buf);
            redex_push_via_load(L, vmload, buf);
            return 1;
        }
        uint8_t old = *p;
        *p = (uint8_t)val;
        char buf[64];
        snprintf(buf, sizeof(buf), "%02x:%02x", old, (unsigned)val);
        log_msg("[i] rpc poke +0x%llx %s -> %02x\n", off, buf, (unsigned)val);
        redex_push_via_load(L, vmload, buf);
        return 1;
    }

    if (cmd == "readfile") {
        std::string data;
        if (redex_read_whole(redex_ws_path(arg), data)) {
            redex_push_via_load(L, vmload, data);
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload, "readfile: cannot open \"" + arg + "\"");
        return 2;
    }
    if (cmd == "writefile") {
        std::string data(src ? src : "", src ? srclen : 0);
        if (redex_write_whole(redex_ws_path(arg), data)) {
            redex_push_via_load(L, vmload, "1");   // truthy result, Lua wraps it
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload, "writefile: cannot write \"" + arg + "\"");
        return 2;
    }
    if (cmd == "isfile") {
        redex_push_via_load(L, vmload,
                            redex_path_is_file(redex_ws_path(arg)) ? "1" : "0");
        return 1;
    }
    if (cmd == "listfiles") {
        std::string out;
        if (!redex_list_dir(redex_ws_path(arg), out)) out.clear();
        redex_push_via_load(L, vmload, out);
        return 1;
    }
    //  isfolder  arg = path   -> "1" | "0"
    //  makefolder arg = path  -> "1" | nil + error (mkdir -p style parents)
    if (cmd == "isfolder") {
        struct stat st;
        bool isdir = (::stat(redex_ws_path(arg).c_str(), &st) == 0 &&
                      S_ISDIR(st.st_mode));
        redex_push_via_load(L, vmload, isdir ? "1" : "0");
        return 1;
    }
    if (cmd == "makefolder") {
        std::string p = redex_ws_path(arg);
        // create missing parents one by one (mkdir -p without shelling out)
        std::string acc;
        bool ok = true;
        for (size_t i = 1; i <= p.size(); i++) {
            if (i != p.size() && p[i] != '/') continue;
            acc = p.substr(0, i);
            if (::mkdir(acc.c_str(), 0755) != 0 && errno != EEXIST) {
                ok = false;
                break;
            }
        }
        if (ok) {
            redex_push_via_load(L, vmload, "1");
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload, "makefolder: cannot create \"" + arg + "\"");
        return 2;
    }
    //  clipboard  chunk (src) = text to copy -> "1" | nil + error
    if (cmd == "clipboard") {
        std::string data(src ? src : "", src ? srclen : 0);
        if (redex_set_clipboard(data)) {
            redex_push_via_load(L, vmload, "1");
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload,
            "clipboard: no clipboard tool available (install wl-clipboard, "
            "xclip or xsel)");
        return 2;
    }
    // ---- lua_State scan (diagnostic) ------------------------------------
    //   scanstate  arg = needle  -> one line per aligned word of
    //   lua_State[0..0x100]; any word that points at readable memory
    //   containing `needle` is flagged.  Used once to locate
    //   lua_State->namecall in this build (the client's struct layout is not
    //   the upstream one: base/top/global already differ).
    if (cmd == "scanstate") {
        std::string out;
        char line[320];
        uint64_t laddr = (uint64_t)(uintptr_t)L;
        for (unsigned long long off = 0; off <= 0x100; off += 8) {
            uint64_t w = 0;
            if (!read_mem(laddr + off, &w, 8)) continue;
            snprintf(line, sizeof(line), "+0x%02llx = %016llx",
                     off, (unsigned long long)w);
            out += line;
            if (w > 0x1000) {
                uint8_t raw[160];
                if (read_mem(w, raw, sizeof(raw))) {
                    bool hit = false;
                    size_t nl = arg.size();
                    if (nl > 0 && nl <= sizeof(raw)) {
                        for (size_t i = 0; i + nl <= sizeof(raw); i++) {
                            if (memcmp(raw + i, arg.data(), nl) == 0) {
                                hit = true;
                                break;
                            }
                        }
                    }
                    char pv[80];
                    size_t pn = 0;
                    for (size_t i = 0; i < 48 && pn + 1 < sizeof(pv); i++) {
                        unsigned char ch = raw[i];
                        pv[pn++] = (ch >= 32 && ch < 127) ? (char)ch : '.';
                    }
                    pv[pn] = '\0';
                    snprintf(line, sizeof(line), "%s  -> @%016llx \"%s\"",
                             hit ? "  <== HIT" : "",
                             (unsigned long long)w, pv);
                    out += line;
                }
            }
            out += "\n";
        }
        log_msg("[i] rpc scanstate needle=\"%s\"\n", arg.c_str());
        redex_push_via_load(L, vmload, out);
        return 1;
    }

    // ---- current namecall method ---------------------------------------
    //   namecall -> the method name of the OP_NAMECALL currently executing
    //   on this lua_State, or "" outside a namecall.  In this client the
    //   TString* lives at lua_State+0x08 (found empirically with
    //   `scanstate`; the struct layout is not the upstream one).
    if (cmd == "namecall") {
        uint64_t ts = 0;
        std::string res;
        if (read_mem((uint64_t)(uintptr_t)L + 0x08, &ts, 8) && ts > 0x1000) {
            uint8_t hdr[160];
            if (read_mem(ts, hdr, sizeof(hdr))) {
                // Two plausible TString layouts: this client's (len@20,
                // data@24) and upstream's (len@28, data@32).  Accept the
                // first whose length is sane and whose bytes are printable.
                static const size_t lenoff[2] = {20, 28};
                static const size_t dataoff[2] = {24, 32};
                for (int a = 0; a < 2 && res.empty(); a++) {
                    uint32_t len = 0;
                    memcpy(&len, hdr + lenoff[a], 4);
                    if (len < 1 || len > 128) continue;
                    if (dataoff[a] + len > sizeof(hdr)) continue;
                    bool printable = true;
                    for (uint32_t i = 0; i < len; i++) {
                        unsigned char c = hdr[dataoff[a] + i];
                        if (c < 0x20 || c > 0x7e) { printable = false; break; }
                    }
                    if (printable) res.assign((const char *)hdr + dataoff[a], len);
                }
                // Last resort: the longest printable ASCII run in the
                // header.  Method names are identifiers, so this recovers
                // them even if the length field sits elsewhere.
                if (res.empty()) {
                    size_t best = 0, bestlen = 0, cur = 0;
                    for (size_t i = 0; i < 96; i++) {
                        unsigned char c = hdr[i];
                        if (c >= 0x20 && c <= 0x7e) {
                            if (cur == 0) best = i;
                            cur++;
                            if (cur > bestlen) bestlen = cur;
                        } else {
                            cur = 0;
                        }
                    }
                    if (bestlen >= 2) res.assign((const char *)hdr + best,
                                                 bestlen);
                }
            }
        }
        redex_push_via_load(L, vmload, res);
        return 1;
    }

    // ---- userdata direct-access scan (diagnostic) -----------------------
    //   scanudata -> locate lua_UdataDirectAccessData entries in
    //   global_State.  Used to find the instance tag's direct namecall
    //   handler, which is what makes instances bypass the metatable's
    //   __namecall in this build.
    if (cmd == "scanudata") {
        std::string out;
        char line[320];
        uint64_t g = 0;
        uint32_t insttag = 0;
        if (!read_mem((uint64_t)(uintptr_t)L + LS_GLOBAL, &g, 8) ||
            g < 0x1000) {
            redex_push_via_load(L, vmload, "scanudata: no global state");
            return 1;
        }
        read_mem((uint64_t)g_base + RH_INSTTYPE, &insttag, 4);
        snprintf(line, sizeof(line), "g=0x%llx insttag=%u",
                 (unsigned long long)g, insttag);
        out += line;
        for (uint64_t off = 0; off < 0x8000; off += 8) {
            uint64_t e = g + off;
            uint8_t b[0x48];
            if (!read_mem(e, b, sizeof(b))) continue;
            uint64_t tmv;
            uint32_t tmtag;
            uint64_t idxp, nidxp, ncp;
            memcpy(&tmv, b + 0x20, 8);
            memcpy(&tmtag, b + 0x2c, 4);
            memcpy(&idxp, b + 0x30, 8);
            memcpy(&nidxp, b + 0x38, 8);
            memcpy(&ncp, b + 0x40, 8);
            if (tmtag != 8 || tmv < 0x1000) continue;
            if (!is_roblox_code(ncp)) continue;
            if (idxp && !is_roblox_code(idxp)) continue;
            if (nidxp && !is_roblox_code(nidxp)) continue;
            snprintf(line, sizeof(line),
                     "\noff=0x%05llx e=0x%llx tm=0x%llx i=0x%llx n=0x%llx nc=0x%llx",
                     (unsigned long long)off, (unsigned long long)e,
                     (unsigned long long)tmv, (unsigned long long)idxp,
                     (unsigned long long)nidxp, (unsigned long long)ncp);
            out += line;
        }
        log_msg("[i] rpc scanudata\n");
        redex_push_via_load(L, vmload, out);
        return 1;
    }

    // ---- original metatable __index from the direct-access table ---------
    //   origidx -> the engine registered lua_UdataDirectAccessData for the
    //   instance tag; its indextm TValue (+0x00) is the __index value the
    //   metatable had at registration time (i.e. the engine's own handler,
    //   before any executor hook wrapped it).  Pushed as the RPC result.
    if (cmd == "origidx") {
        uint64_t g = 0;
        if (!read_mem((uint64_t)(uintptr_t)L + LS_GLOBAL, &g, 8) ||
            g < 0x1000) {
            pushnil(L);
            return 1;
        }
        for (uint64_t off = 0; off < 0x8000; off += 8) {
            uint64_t e = g + off;
            uint8_t b[0x48];
            if (!read_mem(e, b, sizeof(b))) continue;
            uint64_t tmv, idxp, nidxp, ncp;
            uint32_t tmtag;
            memcpy(&tmv, b + 0x20, 8);
            memcpy(&tmtag, b + 0x2c, 4);
            memcpy(&idxp, b + 0x30, 8);
            memcpy(&nidxp, b + 0x38, 8);
            memcpy(&ncp, b + 0x40, 8);
            if (tmtag != 8 || tmv < 0x1000) continue;
            if (!is_roblox_code(ncp)) continue;
            if (idxp && !is_roblox_code(idxp)) continue;
            if (nidxp && !is_roblox_code(nidxp)) continue;
            uint8_t tv[16];
            memcpy(tv, b + 0x00, 16);
            uint32_t vt = 0;
            memcpy(&vt, tv + 0xc, 4);
            pushnil(L);
            if (vt != 0) {
                uint64_t top = *(volatile uint64_t *)((char *)L + LS_TOP);
                if (top > 16) memcpy((void *)(uintptr_t)(top - 16), tv, 16);
            }
            return 1;
        }
        pushnil(L);
        return 1;
    }

    if (cmd == "udump") {
        uint64_t g = 0;
        if (!read_mem((uint64_t)(uintptr_t)L + LS_GLOBAL, &g, 8) ||
            g < 0x1000) {
            pushnil(L);
            return 1;
        }
        for (uint64_t off = 0; off < 0x8000; off += 8) {
            uint64_t e = g + off;
            uint8_t b[0x48];
            if (!read_mem(e, b, sizeof(b))) continue;
            uint64_t tmv, ncp;
            uint32_t tmtag;
            memcpy(&tmv, b + 0x20, 8);
            memcpy(&tmtag, b + 0x2c, 4);
            memcpy(&ncp, b + 0x40, 8);
            if (tmtag != 8 || tmv < 0x1000) continue;
            if (!is_roblox_code(ncp)) continue;
            char hx[4];
            std::string out;
            char ln[64];
            snprintf(ln, sizeof(ln), "e=0x%llx ",
                     (unsigned long long)e);
            out += ln;
            for (size_t i = 0; i < sizeof(b); i++) {
                snprintf(hx, sizeof(hx), "%02x", b[i]);
                out += hx;
            }
            redex_push_via_load(L, vmload, out);
            return 1;
        }
        pushnil(L);
        return 1;
    }

    if (cmd == "cinfo" || cmd == "pdump") {
        uint32_t tag = 0;
        uint64_t cl = 0;
        if (argbase) {
            memcpy(&tag, argbase + 0xc, 4);
            memcpy(&cl, argbase + 0, 8);
        }
        if (tag != 8 || !cl) {
            pushnil(L);
            return 1;
        }
        std::string out;
        char hx[4];
        auto hexdump = [&](uint64_t addr, size_t n) {
            uint8_t b[0x100];
            if (n > sizeof(b)) n = sizeof(b);
            out.clear();
            if (!read_mem(addr, b, n)) {
                out = "<unreadable>";
                return;
            }
            out.reserve(n * 2);
            for (size_t i = 0; i < n; i++) {
                snprintf(hx, sizeof(hx), "%02x", b[i]);
                out += hx;
            }
        };
        if (cmd == "cinfo") {
            hexdump(cl, 0x80);
            redex_push_via_load(L, vmload, out);
            return 1;
        }
        // pdump: arg = hex byte offset inside the closure holding Proto*
        unsigned long long po = 0;
        std::sscanf(arg.c_str(), "%llx", &po);
        uint64_t proto = 0;
        if (!read_mem(cl + po, &proto, 8) || !proto) {
            pushnil(L);
            return 1;
        }
        hexdump(proto, 0xc0);
        redex_push_via_load(L, vmload, out);
        return 1;
    }
    if (cmd == "upvraw") {
        uint32_t tag = 0;
        uint64_t cl = 0;
        if (argbase) {
            memcpy(&tag, argbase + 0xc, 4);
            memcpy(&cl, argbase + 0, 8);
        }
        if (tag != 8 || !cl || is_roblox_code(cl)) {
            redex_push_via_load(L, vmload, "notlua");
            return 1;
        }
        uint8_t isC = 1, nup = 0;
        read_mem(cl + 0x03, &isC, 1);
        read_mem(cl + 0x04, &nup, 1);
        char ln[120];
        std::string out;
        snprintf(ln, sizeof(ln), "isC=%u nup=%u\n", isC, nup);
        out += ln;
        for (int k = 0; k < (int)nup && k < 12; k++) {
            uint8_t ub[16];
            if (!read_mem(cl + 0x20 + (uint64_t)k * 16, ub, 16)) continue;
            uint32_t vt = 0, rtt = 0;
            uint64_t uv = 0, vp = 0, val = 0;
            memcpy(&vt, ub + 0xc, 4);
            memcpy(&val, ub, 8);
            rtt = vt;
            if (vt == 16) {
                uv = val;
                if (uv && read_mem(uv + 0x08, &vp, 8) && vp) {
                    uint8_t t2[16];
                    if (read_mem(vp, t2, 16)) {
                        memcpy(&rtt, t2 + 0xc, 4);
                        memcpy(&val, t2, 8);
                    }
                }
            }
            snprintf(ln, sizeof(ln), "u%d tt=%u rtt=%u val=0x%llx uv=0x%llx\n", k,
                     vt, rtt, (unsigned long long)val,
                     (unsigned long long)uv);
            out += ln;
        }
        redex_push_via_load(L, vmload, out);
        return 1;
    }

    // ---- closure upvalues (debug.getupvalue for Lua closures) ------------
    //   upvname / upvval, argument 1 = a Lua function, arg = 1-based index.
    //   Empirically verified layout for this client (see cinfo/pdump):
    //     Closure: isC +0x03, nupvalues +0x04, l.p +0x18, l.uprefs +0x20
    //     TValue:  value +0x00, extra +0x08, tt +0x0c (16 bytes)
    //     TString: len +0x14, data +0x18
    //   The Proto field holding the upvalue-name array is located by scanning
    //   for `nup` consecutive pointers to identifier TStrings, which avoids
    //   depending on the (build-specific) Proto layout.
    if (cmd == "upvcount") {
        uint32_t tag = 0;
        uint64_t cl = 0;
        if (argbase) {
            memcpy(&tag, argbase + 0xc, 4);
            memcpy(&cl, argbase + 0, 8);
        }
        uint8_t isC = 1, nup = 0;
        char b[16];
        if (tag == 8 && cl && !is_roblox_code(cl) &&
            read_mem(cl + 0x03, &isC, 1) &&
            read_mem(cl + 0x04, &nup, 1) && !isC)
            snprintf(b, sizeof(b), "%u", (unsigned)nup);
        else
            snprintf(b, sizeof(b), "0");
        redex_push_via_load(L, vmload, b);
        return 1;
    }

    // upvset: args are loadstring(fn, "<mark>upvset\1<idx>", value); the
    // function is arg 1 (argbase), the new value is arg 3 (argbase + 32).
    // Writes through UpVal->v when the slot is an open upvalue reference.
    if (cmd == "upvset") {
        uint32_t tag = 0;
        uint64_t cl = 0;
        if (argbase) {
            memcpy(&tag, argbase + 0xc, 4);
            memcpy(&cl, argbase + 0, 8);
        }
        uint8_t isC = 1, nup = 0;
        int idx = atoi(arg.c_str());
        uint64_t argtop = *(volatile uint64_t *)((char *)L + LS_TOP);
        uint64_t ab = (uint64_t)(uintptr_t)argbase;
        if (tag != 8 || !cl || is_roblox_code(cl) ||
            !read_mem(cl + 0x03, &isC, 1) ||
            !read_mem(cl + 0x04, &nup, 1) || isC || idx < 1 ||
            idx > (int)nup || !ab || argtop < ab + 48) {
            redex_push_via_load(L, vmload, "0");
            return 1;
        }
        uint8_t nv[16];
        if (!read_mem(ab + 32, nv, 16)) {
            redex_push_via_load(L, vmload, "0");
            return 1;
        }
        uint64_t slot = cl + 0x20 + (uint64_t)(idx - 1) * 16;
        uint8_t cur[16];
        uint32_t st = 0;
        if (!read_mem(slot, cur, 16)) {
            redex_push_via_load(L, vmload, "0");
            return 1;
        }
        memcpy(&st, cur + 0xc, 4);
        uint64_t dst = slot;
        if (st == 16) { // LUA_TUPVAL: write through UpVal->v (+0x08)
            uint64_t uv = 0, vp = 0;
            memcpy(&uv, cur, 8);
            if (!uv || !read_mem(uv + 0x08, &vp, 8) || !vp) {
                redex_push_via_load(L, vmload, "0");
                return 1;
            }
            dst = vp;
        }
        memcpy((void *)(uintptr_t)dst, nv, 16);
        redex_push_via_load(L, vmload, "1");
        return 1;
    }

    if (cmd == "upvname" || cmd == "upvval") {
        uint32_t tag = 0;
        uint64_t cl = 0;
        if (argbase) {
            memcpy(&tag, argbase + 0xc, 4);
            memcpy(&cl, argbase + 0, 8);
        }
        uint8_t isC = 1, nup = 0;
        // A light C function's `value` is a code pointer, not a Closure.
        if (tag != 8 || !cl || is_roblox_code(cl) ||
            !read_mem(cl + 0x03, &isC, 1) ||
            !read_mem(cl + 0x04, &nup, 1) || isC || nup == 0 ||
            nup > 200) {
            pushnil(L);
            return 1;
        }
        int idx = atoi(arg.c_str());
        if (idx < 1 || idx > (int)nup) {
            pushnil(L);
            return 1;
        }
        if (cmd == "upvname") {
            uint64_t proto = 0;
            read_mem(cl + 0x18, &proto, 8);
            uint64_t names = 0;
            if (proto) {
                auto ident = [&](uint64_t ts, std::string &s) -> bool {
                    if (!ts) return false;
                    int len = 0;
                    char buf[97];
                    if (!read_mem(ts + 0x14, &len, 4) || len < 1 || len > 96 ||
                        !read_mem(ts + 0x18, buf, (size_t)len))
                        return false;
                    for (int j = 0; j < len; j++) {
                        unsigned char c = (unsigned char)buf[j];
                        if (!(isalnum(c) || c == '_')) return false;
                    }
                    s.assign(buf, (size_t)len);
                    return true;
                };
                // The Proto stores a pointer to the TString* array; scan its
                // fields for a pointer that yields `nup` identifier strings.
                for (int off = 0; off + 8 <= 0x120; off += 8) {
                    uint64_t arr = 0;
                    if (!read_mem(proto + (uint64_t)off, &arr, 8) || !arr ||
                        arr < 0x1000)
                        continue;
                    bool ok = true;
                    for (int k = 0; k < (int)nup; k++) {
                        uint64_t ts = 0;
                        std::string s;
                        if (!read_mem(arr + (uint64_t)k * 8, &ts, 8) ||
                            !ident(ts, s)) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        names = arr;
                        break;
                    }
                }
            }
            uint64_t ns = 0;
            if (names) read_mem(names + (uint64_t)(idx - 1) * 8, &ns, 8);
            std::string nm;
            if (ns) {
                int len = 0;
                if (read_mem(ns + 0x14, &len, 4) && len > 0 && len < 256) {
                    nm.resize((size_t)len);
                    read_mem(ns + 0x18, &nm[0], (size_t)len);
                }
            }
            if (nm.empty()) {
                pushnil(L);
                return 1;
            }
            redex_push_via_load(L, vmload, nm);
            return 1;
        }
        uint8_t tv[16];
        pushnil(L);
        if (read_mem(cl + 0x20 + (uint64_t)(idx - 1) * 16, tv, 16)) {
            uint32_t vt = 0;
            memcpy(&vt, tv + 0xc, 4);
            // LUA_TUPVAL (16): follow UpVal->v (+0x08) to the real value.
            if (vt == 16) {
                uint64_t uv = 0, vp = 0;
                memcpy(&uv, tv, 8);
                if (uv && read_mem(uv + 0x08, &vp, 8) && vp) {
                    uint8_t tv2[16];
                    if (read_mem(vp, tv2, 16)) {
                        memcpy(tv, tv2, 16);
                        memcpy(&vt, tv + 0xc, 4);
                    }
                }
            }
            if (vt != 0) {
                uint64_t top = *(volatile uint64_t *)((char *)L + LS_TOP);
                if (top > 16) memcpy((void *)(uintptr_t)(top - 16), tv, 16);
            }
        }
        return 1;
    }

    // ---- userdata direct namecall (the instance fast path) ---------------
    //   udatanamecall arg="clear" | "restore"
    //   In this client instances resolve `obj:Method()` through a per-tag
    //   native handler (lua_UdataDirectAccessData.namecall, found at
    //   global_State+0x920+tag*0x48 with `scanudata`) and never consult the
    //   metatable's __namecall.  Clearing that pointer makes the VM fall back
    //   to LOP_NAMECALL, which honours the metatable -- that is what makes a
    //   Lua-level hookmetamethod(game, "__namecall", fn) possible.
    if (cmd == "udatanamecall") {
        char line[256];
        uint64_t g = 0;
        if (!read_mem((uint64_t)(uintptr_t)L + LS_GLOBAL, &g, 8) ||
            g < 0x1000) {
            redex_push_via_load(L, vmload, "udatanamecall: no global state");
            return 1;
        }
        static uint64_t saved_addr = 0;
        static uint64_t saved_val = 0;
        if (arg == "restore") {
            if (saved_addr) {
                *(volatile uint64_t *)saved_addr = saved_val;
                snprintf(line, sizeof(line), "restored 0x%llx -> 0x%llx",
                         (unsigned long long)saved_addr,
                         (unsigned long long)saved_val);
            } else {
                snprintf(line, sizeof(line), "nothing to restore");
            }
            log_msg("[i] rpc udatanamecall: %s\n", line);
            redex_push_via_load(L, vmload, line);
            return 1;
        }
        // Locate the single registered direct-namecall entry (only the
        // instance tag has one in this build) and clear its handler.
        int n = 0;
        for (uint64_t off = 0; off < 0x8000; off += 8) {
            uint64_t e = g + off;
            uint8_t b[0x48];
            if (!read_mem(e, b, sizeof(b))) continue;
            uint64_t tmv, idxp, nidxp, ncp;
            uint32_t tmtag;
            memcpy(&tmv, b + 0x20, 8);
            memcpy(&tmtag, b + 0x2c, 4);
            memcpy(&idxp, b + 0x30, 8);
            memcpy(&nidxp, b + 0x38, 8);
            memcpy(&ncp, b + 0x40, 8);
            if (tmtag != 8 || tmv < 0x1000) continue;
            if (!is_roblox_code(ncp)) continue;
            if (idxp && !is_roblox_code(idxp)) continue;
            if (nidxp && !is_roblox_code(nidxp)) continue;
            if (!saved_addr) {
                saved_addr = e + 0x40;
                saved_val = ncp;
            }
            *(volatile uint64_t *)(e + 0x40) = 0;
            n++;
        }
        snprintf(line, sizeof(line), "cleared %d entr%s", n,
                 n == 1 ? "y" : "ies");
        log_msg("[i] rpc udatanamecall: %s\n", line);
        redex_push_via_load(L, vmload, line);
        return 1;
    }

    // ---- hidden properties (§19) ----------------------------------------
    //   sethiddenproperty  arg = property name; arg1 = Instance userdata;
    //                      argument 3 = value (read there by the engine)
    //   gethiddenproperty  arg = property name; arg1 = Instance userdata;
    //                      the getter's push becomes the single result
    if (cmd == "sethiddenproperty" || cmd == "gethiddenproperty") {
        typedef void *(*toinst_t)(lua_State *, int, int);
        typedef uint64_t (*name2id_t)(uint64_t, const char *, uint64_t);
        typedef void *(*tctx_t)(void *);
        typedef int (*pcall_t)(lua_State *, void (*)(lua_State *, void *),
                               void *, ptrdiff_t, ptrdiff_t);

        auto rpc_fail = [&](const std::string &m) -> int {
            log_msg("[i] rpc %s %s: %s\n", cmd.c_str(), arg.c_str(), m.c_str());
            pushnil(L);
            redex_push_via_load(L, vmload, m);
            return 2;
        };

        // Argument 1 must be an Instance userdata.  0x2755f9e is the engine's
        // own core check (TValue tag 9 + subtype byte at UData+3); the subtype
        // at 0x7439b50 is the one the instance pusher stamps (0x26fe01c), so
        // this accepts exactly what the engine accepts -- and it never raises,
        // so a plain Lua value fails as nil + message instead.
        uint32_t subtype = *(volatile uint32_t *)((char *)g_base + RH_INSTTYPE);
        void *payload = ((toinst_t)(g_base + RH_TOINSTANCE))(L, 1, (int)subtype);
        void *inst = payload ? *(void **)payload : NULL;
        if (!inst)
            return rpc_fail(cmd + ": argument 1 is not an Instance");

        if (arg.empty() || arg.size() > 0xff)
            return rpc_fail(cmd + ": property name missing or longer than 255");

        // name -> member id (0xffff = no such reflection member).
        uint64_t id = ((name2id_t)(g_base + RH_NAME2ID))(
            0, arg.data(), (uint64_t)arg.size()) & 0xffffu;
        if (id == 0xffffu)
            return rpc_fail(cmd + ": no reflection member named \"" + arg + "\"");

        // id -> {member, flags} from the registration vector.  Slot 0 is the
        // dummy; ids >= count are rejected exactly like the engine does.
        uint64_t beg = *(volatile uint64_t *)((char *)g_base + RH_IDVEC_BEG);
        uint64_t end = *(volatile uint64_t *)((char *)g_base + RH_IDVEC_END);
        if (end <= beg || id >= (end - beg) / 16)
            return rpc_fail(cmd + ": member id out of range");
        const uint8_t *entry = (const uint8_t *)(beg + id * 16);
        void *member = *(void * const *)entry;
        uint32_t flags = *(const uint32_t *)(entry + 8);
        if (!member)
            return rpc_fail(cmd + ": empty member slot");

        // Ancestor range check, byte for byte what 0x2770f10..0x2770f2b does
        // before Lua is allowed to write a property: the instance's class must
        // lie in [declaring class, declaring class + block).
        void *instcls = *(void * const *)((uint8_t *)inst + 0x18);
        void *declcls = *(void * const *)((uint8_t *)member + 0x30);
        if (!instcls || !declcls)
            return rpc_fail(cmd + ": missing class descriptor");
        uint32_t delta = (uint32_t)(uint16_t)(
            *(uint16_t *)((uint8_t *)instcls + 0x1b8) -
            *(uint16_t *)((uint8_t *)declcls + 0x1b8));
        if (delta > *(uint16_t *)((uint8_t *)declcls + 0x1ba))
            return rpc_fail(cmd + ": \"" + arg +
                            "\" is not a member of this instance's class");

        // Trace context, shaped exactly like every engine call site
        // (0x2770e8c / 0x2770516): key -> context, +0x38 lazy-caps callback,
        // +0x20 the lua_State.
        void *tctx = ((tctx_t)(g_base + RH_TRACE_MAKE))((void *)(g_base + RH_TRACE_KEY));
        if (tctx) {
            *(void **)((uint8_t *)tctx + 0x38) = (void *)(g_base + RH_TRACE_CB);
            *(void **)((uint8_t *)tctx + 0x20) = L;
        }

        // Lift the Lua-writable gate bit (PropertyDescriptor+0x8b, 0x10) for
        // the duration of the engine call; restored on every exit below
        // (luaD_pcall returns normally even when the callee raises).
        uint8_t *gate = (uint8_t *)member + 0x8b;
        uint8_t gate_old = *gate;
        *gate = (uint8_t)(gate_old | 0x10);

        RedexHiddenCall hc;
        hc.ctx    = tctx;
        hc.member = member;
        hc.inst   = inst;
        hc.flags  = flags;
        hc.ok     = 0;

        const bool is_set = (cmd == "sethiddenproperty");
        uint64_t top_before = *(volatile uint64_t *)((char *)L + LS_TOP);
        uint64_t stk = *(volatile uint64_t *)((char *)L + LS_STACK);
        int status = ((pcall_t)(g_base + LUAD_PCALL))(
            L, is_set ? redex_hidden_set : redex_hidden_get, &hc,
            (ptrdiff_t)(top_before - stk), 0);

        *gate = gate_old;

        if (status == 0 && hc.ok) {
            if (!is_set) {
                // The getter pushes the value; require exactly that push so a
                // "success without value" can never echo an argument back.
                uint64_t top_after =
                    *(volatile uint64_t *)((char *)L + LS_TOP);
                if (top_after >= top_before + 16) return 1;
                return rpc_fail(cmd + ": engine produced no value");
            }
            redex_push_via_load(L, vmload, "1");
            return 1;
        }
        if (status != 0) {
            // luaD_pcall left the engine's error object at the saved top.
            size_t elen = 0;
            const char *em = tolstring ? tolstring(L, -1, &elen) : NULL;
            std::string m = cmd + " failed";
            if (em && elen) m += ": " + std::string(em, elen);
            else            m += " (engine error)";
            log_msg("[i] rpc %s %s: %s\n", cmd.c_str(), arg.c_str(), m.c_str());
            pushnil(L);
            redex_push_via_load(L, vmload, m);
            return 2;
        }
        return rpc_fail(cmd + ": engine refused the access");
    }

    pushnil(L);
    redex_push_via_load(L, vmload, "unknown native command: " + cmd);
    return 2;
}

extern "C" int redex_loadstring_handler(lua_State *L)
{
    if (!g_base) return 0;

    typedef const char *(*tolstring_t)(lua_State *, int, size_t *);
    typedef void (*pushnil_t)(lua_State *);
    typedef int (*vmload_t)(lua_State *, const char *, const void *, size_t, unsigned int);

    tolstring_t tolstring = (tolstring_t)(g_base + LUATOLSTRING);
    pushnil_t   pushnil   = (pushnil_t)(g_base + LUAB_PUSHNIL);
    vmload_t    vmload    = (vmload_t)(g_base + LUAU_VMLOAD);

    // Argument 1: the source.  lua_tolstring -- the *non*-raising core -- is
    // used deliberately instead of the engine's luaL_checklstring-shaped
    // helper (0x686875e).  A raise from a C function is not recoverable here:
    // the payload runs as a deferred coroutine on the engine's scheduler
    // thread, and an error the surrounding pcall would normally swallow still
    // turns into
    //     RBXCRASH: UnhandledException (lua_exception ...)
    // which takes the whole client down.  loadstring(nil) must answer
    // nil + a message, exactly like Lua, and never raise.
    size_t srclen = 0;
    const char *src = tolstring(L, 1, &srclen);

    const uint64_t argbase = *(volatile uint64_t *)((char *)L + LS_BASE);
    const uint64_t argtop  = *(volatile uint64_t *)((char *)L + LS_TOP);
    uint32_t arg1tt = 0;
    if (argbase) memcpy(&arg1tt, (const void *)(argbase + 0xc), 4);

    // Argument 2 (optional): the chunk name.  Lua treats an absent/nil second
    // argument as "no name" and falls back to the source text
    // (luaL_optstring(L, 2, s)); anything unconvertible is ignored rather than
    // raised, for the reason above.
    std::string chunkname;
    if (argtop >= argbase + 32) {
        size_t nl = 0;
        const char *n = tolstring(L, 2, &nl);
        if (n) chunkname.assign(n, nl);
    }

    // §18: the chunk name doubles as the native command channel (see
    // redex_native_rpc above).  Checked before the source is even validated so
    // a command never needs a compilable first argument.
    static const char RPC_MARK[] = "\x01RedEx\x01";
    if (chunkname.compare(0, sizeof(RPC_MARK) - 1, RPC_MARK,
                          sizeof(RPC_MARK) - 1) == 0) {
        std::string rest = chunkname.substr(sizeof(RPC_MARK) - 1);
        size_t sep = rest.find('\x01');
        std::string cmd = (sep == std::string::npos) ? rest : rest.substr(0, sep);
        std::string arg = (sep == std::string::npos) ? std::string()
                                                     : rest.substr(sep + 1);
        return redex_native_rpc(L, cmd, arg, src, srclen,
                                (const uint8_t *)(uintptr_t)argbase,
                                tolstring, pushnil, vmload);
    }

    if (!src) {
        char tn[24];
        redex_arg_tag_name(arg1tt, tn, sizeof(tn));
        std::string eb;
        eb.push_back('\0');
        eb.append("loadstring: string expected, got ");
        eb.append(tn);
        pushnil(L);
        vmload(L, "=", eb.data(), eb.size(), 0u);
        return 2;
    }
    if (chunkname.empty()) chunkname.assign(src, srclen);

    if (!g_opmap_ok) {
        // Never hand the engine a chunk with un-remapped opcodes: it would
        // dispatch through the wrong table.  (Only possible if the decode
        // tables could not be read at injection time.)
        pushnil(L);
        std::string eb;
        eb.push_back('\0');
        eb.append("loadstring: opcode map unavailable");
        vmload(L, "=", eb.data(), eb.size(), 0u);
        return 2;
    }

    // Pin the parser limits / fast flags the same way redex_load() does: this
    // object is dlopen()ed, so Luau's FValue initialisers may never have run.
    if ((int)FInt::LuauRecursionLimit < 100) FInt::LuauRecursionLimit.value = 1000;
    if ((int)FInt::LuauParseErrorLimit < 10) FInt::LuauParseErrorLimit.value = 100;
    FFlag::LuauCompileFastpcall.value = file_exists("/tmp/redex_v14.txt");

    // Neutralise a comma-decimal LC_NUMERIC for the compile.
    RedexNumericLocaleGuard numeric_locale;

    RedexOpEncoder enc;
    memcpy(enc.sub, g_opmap, sizeof(enc.sub));

    Luau::CompileOptions copts;
    copts.optimizationLevel = 1;
    copts.debugLevel = 1;
    std::string blob = Luau::compile(std::string(src, srclen), copts,
                                     Luau::ParseOptions{}, &enc);

    if (!g_ls_logged) {
        g_ls_logged = true;
        log_msg("[i] loadstring: first call (%zu bytes source, name \"%s\") -> %s\n",
                srclen, chunkname.c_str(),
                (!blob.empty() && (unsigned char)blob[0] != 0)
                    ? "compiled"
                    : (!blob.empty() ? blob.c_str() + 1 : "empty"));
    }

    pushnil(L);   // placeholder: keeps (nil, message) in that order on failure

    if (blob.empty() || (unsigned char)blob[0] == 0) {
        // Compile error.  Luau's format is byte 0 followed by the message.
        std::string eb;
        eb.push_back('\0');
        if (!blob.empty() && blob.size() > 1)
            eb.append(blob.data() + 1, blob.size() - 1);
        else
            eb.append("loadstring: compilation failed");
        vmload(L, "=", eb.data(), eb.size(), 0u);
        return 2;
    }

    int r = vmload(L, chunkname.c_str(), blob.data(), blob.size(), 0u);
    return r == 0 ? 1 : 2;    // on failure luau_load pushed the message
}

// ---------------------------------------------------------------------------
//  §16  Executor-library preamble.
//
//  loadstring() is native: §17 redirects the engine's C function entry to our
//  compiler-backed handler, so the global simply works.  The two HTTP entry
//  points need no new native code at all: the engine already binds
//  HttpService:GetAsync/RequestAsync, so HttpGet() and request() are thin
//  wrappers.  Prepending this chunk to the payload defines them in the
//  payload's own environment before the user's script runs -- the same slot an
//  executor writes its globals into.
//
//  The definitions go through rawset/setreadonly because the script environment
//  is usually protected by a __newindex sandbox (and sometimes flagged
//  read-only outright); plain assignment then raises instead of defining.
// ---------------------------------------------------------------------------
static const char *redex_preamble()
{
    return
        "--== RedEx executor library "
        "==========================================\n"
        "local __redex_env = getfenv and getfenv(1) or nil\n"
        "local function __redex_def(__n, __f)\n"
        "    local __e = __redex_env\n"
        "    if not __e then return false end\n"
        "    if pcall(function() __e[__n] = __f end) then return true end\n"
        "    if pcall(rawset, __e, __n, __f) then return true end\n"
        "    if pcall(setreadonly, __e, false) and "
        "pcall(rawset, __e, __n, __f) then return true end\n"
        "    return false\n"
        "end\n"
        "-- executor-style globals: every executor provides _G and getgenv().\n"
        "-- The payload environment is the engine's script global table but does\n"
        "-- not define _G, so scripts that use _G.X / getgenv() break without\n"
        "-- this.  _G is the environment itself, which is exactly what\n"
        "-- getgenv() returns in an executor.\n"
        "if __redex_env then\n"
        "    if rawget(__redex_env, \"_G\") == nil then\n"
        "        pcall(function() __redex_env._G = __redex_env end)\n"
        "        if rawget(__redex_env, \"_G\") == nil then\n"
        "            pcall(rawset, __redex_env, \"_G\", __redex_env)\n"
        "        end\n"
        "    end\n"
        "    if rawget(__redex_env, \"getgenv\") == nil then\n"
        "        __redex_def(\"getgenv\", function() return __redex_env end)\n"
        "    end\n"
        "    if rawget(__redex_env, \"getrenv\") == nil then\n"
        "        __redex_def(\"getrenv\", function() return __redex_env end)\n"
        "    end\n"
        "end\n"
        "-- compatibility aliases that obfuscated payloads (PSU/Luraph/etc.)\n"
        "-- expect: Lua 5.1's load(), plus closure-kind predicates.\n"
        "if rawget(__redex_env, \"load\") == nil then\n"
        "    __redex_def(\"load\", function(__s, __n) return loadstring(__s, __n) end)\n"
        "end\n"
        "if rawget(__redex_env, \"iscclosure\") == nil then\n"
        "    __redex_def(\"iscclosure\", function(__f)\n"
        "        return type(__f) == \"function\" and not islclosure(__f)\n"
        "    end)\n"
        "end\n"
        "if rawget(__redex_env, \"iscfunction\") == nil then\n"
        "    __redex_def(\"iscfunction\", function(__f)\n"
        "        return type(__f) == \"function\" and not islclosure(__f)\n"
        "    end)\n"
        "end\n"
        "local __redex_hs\n"
        "pcall(function() __redex_hs = game:GetService(\"HttpService\") end)\n"
        "if __redex_hs then\n"
        "    pcall(function()\n"
        "        if not __redex_hs.HttpEnabled then "
        "__redex_hs.HttpEnabled = true end\n"
        "    end)\n"
        "    local __redex_req = function(__opts)\n"
        "        return __redex_hs:RequestAsync(__opts)\n"
        "    end\n"
        "    __redex_def(\"HttpGet\", function(__url)\n"
        "        return __redex_hs:GetAsync(__url)\n"
        "    end)\n"
        "    __redex_def(\"request\", __redex_req)\n"
        "    __redex_def(\"http_request\", __redex_req)\n"
        "end\n"
        "--== RedEx: executor file API ========================================\n"
        "-- readfile/writefile/isfile/listfiles are native: the command travels on\n"
        "-- loadstring()'s chunk name (see bytecode_loader_v2.cpp section 18).\n"
        "local __redex_rpc = loadstring\n"
        "local __redex_mark = \"\\1RedEx\\1\"\n"
        "local function __redex_native(__c, __a, __d)\n"
        "    if type(__redex_rpc) ~= \"function\" then "
        "return nil, \"loadstring unavailable\" end\n"
        "    return __redex_rpc(__d or \"\", __redex_mark .. __c .. "
        "\"\\1\" .. tostring(__a))\n"
        "end\n"
        "__redex_def(\"readfile\", function(__p)\n"
        "    local __v, __e = __redex_native(\"readfile\", __p)\n"
        "    if __v == nil then error(__e or (\"readfile: cannot open \" .. "
        "tostring(__p)), 2) end\n"
        "    return __v\n"
        "end)\n"
        "__redex_def(\"writefile\", function(__p, __d)\n"
        "    local __v, __e = __redex_native(\"writefile\", __p, tostring(__d))\n"
        "    if __v == nil then error(__e or \"writefile failed\", 2) end\n"
        "    return true\n"
        "end)\n"
        "__redex_def(\"isfile\", function(__p)\n"
        "    return __redex_native(\"isfile\", __p) == \"1\"\n"
        "end)\n"
        "__redex_def(\"listfiles\", function(__d)\n"
        "    local __v = __redex_native(\"listfiles\", __d or \"\")\n"
        "    local __t = {}\n"
        "    if type(__v) == \"string\" then\n"
        "        for __s in string.gmatch(__v, \"[^\\n]+\") do "
        "__t[#__t + 1] = __s end\n"
        "    end\n"
        "    return __t\n"
        "end)\n"
        "--== RedEx: general executor compatibility (SimpleSpy etc.) =======\n"
        "-- isfolder/makefolder/setclipboard ride the same loadstring RPC as\n"
        "-- the file API above (see §18).  setclipboard hands the text to the\n"
        "-- desktop clipboard through wl-copy/xclip/xsel/pbcopy.\n"
        "local __redex_isfolder = function(__p)\n"
        "    return __redex_native(\"isfolder\", __p) == \"1\"\n"
        "end\n"
        "local __redex_makefolder = function(__p)\n"
        "    return __redex_native(\"makefolder\", __p) ~= nil\n"
        "end\n"
        "local __redex_setclip = function(__t)\n"
        "    local __v, __e = __redex_native(\"clipboard\", \"\", tostring(__t))\n"
        "    if __v == nil then error(__e or \"setclipboard failed\", 2) end\n"
        "    return true\n"
        "end\n"
        "__redex_def(\"isfolder\", __redex_isfolder)\n"
        "__redex_def(\"makefolder\", __redex_makefolder)\n"
        "__redex_def(\"setclipboard\", __redex_setclip)\n"
        "__redex_def(\"toclipboard\", __redex_setclip)\n"
        "__redex_def(\"set_clipboard\", __redex_setclip)\n"
        "-- filesystem aliases\n"
        "__redex_def(\"writefile\", writefile)\n"
        "__redex_def(\"readfile\", readfile)\n"
        "__redex_def(\"isfile\", isfile)\n"
        "__redex_def(\"listfiles\", listfiles)\n"
        "-- checkcaller\n"
        "local __redex_main_thread = (coroutine.running())\n"
        "__redex_def(\"checkcaller\", function()\n"
        "    return (coroutine.running()) == __redex_main_thread\n"
        "end)\n"
        "__redex_def(\"identifyexecutor\", function()\n"
        "    return \"RedEx\", \"RedEx\"\n"
        "end)\n"
        "__redex_def(\"getexecutorname\", function() return \"RedEx\" end)\n"
        "-- thread identity (best-effort)\n"
        "__redex_def(\"getthreadidentity\", function() return 8 end)\n"
        "__redex_def(\"setthreadidentity\", function() return 8 end)\n"
        "__redex_def(\"get_thread_identity\", function() return 8 end)\n"
        "__redex_def(\"set_thread_identity\", function() return 8 end)\n"
        "-- cloneref\n"
        "__redex_def(\"cloneref\", function(o) return o end)\n"
        "-- readonly helpers (setreadonly exists via native)\n"
        "__redex_def(\"isreadonly\", function(t)\n"
        "    if type(t) ~= \"table\" then return true end\n"
        "    local ok, v = pcall(getreadonly, t)\n"
        "    if ok then return v end\n"
        "    return false\n"
        "end)\n"
        "__redex_def(\"makereadonly\", function(t) return setreadonly(t, true) end)\n"
        "__redex_def(\"makewriteable\", function(t) return setreadonly(t, false) end)\n"
        "__redex_def(\"makewritable\", function(t) return setreadonly(t, false) end)\n"
        "-- hookfunction / hookmetamethod / newcclosure\n"
        "-- hookfunction: the mechanism SimpleSpy's FireServer/InvokeServer path\n"
        "-- relies on.  The instance metatable's __namecall is dropped and __index\n"
        "-- is wrapped (below), so `obj:Method()` resolves the member through our\n"
        "-- __hook WITH the real method name.  hookfunction records old->new in\n"
        "-- __redex_fhooks and __hook swaps it in -- exactly what a real executor's\n"
        "-- C-closure hook achieves for reflected methods, with no engine patching.\n"
        "-- The return value is the ORIGINAL function (SimpleSpy stores it and\n"
        "-- calls it to forward the real FireServer/InvokeServer).\n"
        "local __redex_fhooks = {}\n"
        "local __redex_hookon = false\n"
        "local __redex_hooklog = {}\n"
        "__redex_def(\"hookfunction\", function(old, newf)\n"
        "    if type(old) ~= \"function\" or type(newf) ~= \"function\" then return old end\n"
        "    if __redex_fhooks[old] ~= nil then\n"
        "        __redex_fhooks[old] = newf\n"
        "        return old\n"
        "    end\n"
        "    -- old may itself be an already-installed hook: SimpleSpy passes\n"
        "    -- Instance.new(\"RemoteEvent\").FireServer, which __hook has swapped\n"
        "    -- for the live hook.  In that case rewrite the existing slot (a\n"
        "    -- restore) rather than registering a new, unreachable one.\n"
        "    for __k, __v in pairs(__redex_fhooks) do\n"
        "        if __v == old then\n"
        "            __redex_fhooks[__k] = newf\n"
        "            return __k\n"
        "        end\n"
        "    end\n"
        "    __redex_fhooks[old] = newf\n"
        "    __redex_hookon = true\n"
        "    return old\n"
        "end)\n"
        "-- live diagnostics for the remote-hook path (temporary)\n"
        "__redex_def(\"__REDEX_HOOKDIAG\", function()\n"
        "    local n = 0\n"
        "    for _ in pairs(__redex_fhooks) do n = n + 1 end\n"
        "    local d = { fhooks = n, hookon = tostring(__redex_hookon) }\n"
        "    local mt\n"
        "    pcall(function() mt = getmetatable(game) end)\n"
        "    d.mt = type(mt)\n"
        "    if type(mt) == \"table\" then\n"
        "        local idx = rawget(mt, \"__index\")\n"
        "        d.index = type(idx)\n"
        "        d.namecall = tostring(rawget(mt, \"__namecall\"))\n"
        "        local ref = getgenv()[\"__REDEX_HOOKREF\"]\n"
        "        d.index_is_ours = tostring(idx ~= nil and idx == ref)\n"
        "        d.index_fired = tostring(type(idx) == \"function\")\n"
        "        if type(idx) == \"function\" then\n"
        "            local ok, v = pcall(idx, game, \"HttpGet\")\n"
        "            d.httget_via_index = tostring(ok) .. \":\" .. type(v)\n"
        "        end\n"
        "    end\n"
        "    -- behavioural probe: register then read back through the metatable\n"
        "    local probe = Instance.new(\"RemoteEvent\")\n"
        "    local before = probe.FireServer\n"
        "    local hf = function() end\n"
        "    local orig = hookfunction(probe.FireServer, hf)\n"
        "    local after = probe.FireServer\n"
        "    d.probe_before = type(before)\n"
        "    d.probe_orig_is_before = tostring(orig == before)\n"
        "    d.probe_after_is_hf = tostring(after == hf)\n"
        "    d.probe_after_type = type(after)\n"
        "    hookfunction(probe.FireServer, orig)\n"
        "    return d\n"
        "end)\n"
        "__redex_def(\"__REDEX_HOOKLOG\", __redex_hooklog)\n"
        "-- hookmetamethod: writing __namecall/__index/__newindex on the shared\n"
        "-- instance metatable would hijack EVERY method/property call and, since\n"
        "-- RedEx cannot recover the namecall method name from Lua, would break\n"
        "-- the whole client (getnamecallmethod() returns \"\").  So those three\n"
        "-- metamethods are refused and a callable stub is returned instead --\n"
        "-- enough for scripts like SimpleSpy that only guard on the return value.\n"
        "-- Remote-call interception genuinely needs a native getnamecallmethod;\n"
        "-- see the notes in redex_gui/README for why it is not wired up here.\n"
        "__redex_def(\"hookmetamethod\", function(obj, mt, newf)\n"
        "    if mt == \"__namecall\" then\n"
        "        if type(__REDEX_NC_INSTALL) ~= \"function\" then\n"
        "            return function(...) return nil end\n"
        "        end\n"
        "        if newf == nil then return __REDEX_NC_UNINSTALL() end\n"
        "        return __REDEX_NC_INSTALL(newf)\n"
        "    end\n"
        "    if mt == \"__index\" or mt == \"__newindex\" then\n"
        "        return function(...) return nil end\n"
        "    end\n"
        "    if type(obj) ~= \"userdata\" and type(obj) ~= \"table\" then return nil end\n"
        "    local m = getrawmetatable(obj)\n"
        "    if type(m) ~= \"table\" then return nil end\n"
        "    local old = m[mt]\n"
        "    if newf ~= nil then\n"
        "        pcall(makewriteable, m)\n"
        "        m[mt] = newf\n"
        "        pcall(makereadonly, m)\n"
        "    end\n"
        "    return old\n"
        "end)\n"
        "__redex_def(\"newcclosure\", function(f) return f end)\n"
        "__redex_def(\"clonefunction\", function(f) return f end)\n"
        "__redex_def(\"islclosure\", function(f)\n"
        "    if type(f) ~= \"function\" then return false end\n"
        "    if type(debug) == \"table\" and type(debug.info) == \"function\" then\n"
        "        local ok, src = pcall(debug.info, f, \"s\")\n"
        "        if ok then return type(src) == \"string\" and src ~= \"[C]\" end\n"
        "    end\n"
        "    return true\n"
        "end)\n"
        "__redex_def(\"is_l_closure\", function(f) return islclosure(f) end)\n"
        "-- debug helpers\n"
        "-- Roblox's debug library exposes debug.info but NOT the executor-only\n"
        "-- getinfo/getupvalues/getconstants family.  Defining them from a nil\n"
        "-- field would leave nil globals and scripts that call them\n"
        "-- unconditionally would die; these safe fallbacks avoid that.\n"
        "--\n"
        "-- Upvalue access is real: the closure layout is known (isC at +0x03,\n"
        "-- nupvalues at +0x04, uprefs at +0x20, a LUA_TUPVAL slot followed\n"
        "-- through UpVal->v), so the upvcount/upvname/upvval/upvset RPCs read\n"
        "-- and write the live VM directly.  Constant/proto walking still needs\n"
        "-- Proto offsets this dump does not carry, so it degrades to empty\n"
        "-- results instead of erroring.\n"
        "__redex_def(\"getinfo\", function(__f, ...)\n"
        "    if select(\"#\", ...) > 0 and type((...)) == \"string\" then\n"
        "        if type(debug) == \"table\" and type(debug.info) == \"function\" then\n"
        "            return debug.info(__f, ...)\n"
        "        end\n"
        "        return nil\n"
        "    end\n"
        "    local __info = { what = \"Lua\", source = \"?\", currentline = -1 }\n"
        "    if type(debug) == \"table\" and type(debug.info) == \"function\" then\n"
        "        local __ok1, __src = pcall(debug.info, __f, \"s\")\n"
        "        if __ok1 and __src ~= nil then\n"
        "            __info.source = __src\n"
        "            __info.short_src = __src\n"
        "            if __src == \"[C]\" then __info.what = \"C\"; __info.short_src = \"[C]\" end\n"
        "        end\n"
        "        local __ok2, __nm = pcall(debug.info, __f, \"n\")\n"
        "        if __ok2 then __info.name = __nm end\n"
        "    end\n"
        "    return __info\n"
        "end)\n"
        "local __redex_upvpin = {}\n"
        "local function __redex_upvcount(__f)\n"
        "    return tonumber(__redex_native(\"upvcount\", \"\", __f)) or 0\n"
        "end\n"
        "local function __redex_upvname(__f, __i)\n"
        "    local __n = __redex_native(\"upvname\", __i, __f)\n"
        "    if __n == nil then __n = \"upvalue\" .. tostring(__i) end\n"
        "    return __n\n"
        "end\n"
        "__redex_def(\"getupvalue\", function(__f, __i)\n"
        "    if type(__f) ~= \"function\" or type(__i) ~= \"number\" then return nil end\n"
        "    if __i < 1 or __i > __redex_upvcount(__f) then return nil end\n"
        "    return __redex_upvname(__f, __i), __redex_native(\"upvval\", __i, __f)\n"
        "end)\n"
        "__redex_def(\"getupvalues\", function(__f)\n"
        "    local __t = {}\n"
        "    if type(__f) ~= \"function\" then return __t end\n"
        "    for __i = 1, __redex_upvcount(__f) do\n"
        "        __t[__redex_upvname(__f, __i)] = __redex_native(\"upvval\", __i, __f)\n"
        "    end\n"
        "    return __t\n"
        "end)\n"
        "__redex_def(\"setupvalue\", function(__f, __i, __v)\n"
        "    if type(__f) ~= \"function\" or type(__i) ~= \"number\" then return nil end\n"
        "    if __i < 1 or __i > __redex_upvcount(__f) then return nil end\n"
        "    -- Pin the new value strongly: the closure may already be black in\n"
        "    -- this GC cycle and there is no reachable write barrier here.\n"
        "    __redex_upvpin[#__redex_upvpin + 1] = __v\n"
        "    if loadstring(__f, __redex_mark .. \"upvset\" .. \"\\1\" ..\n"
        "                  tostring(__i), __v) == nil then return nil end\n"
        "    return __redex_upvname(__f, __i)\n"
        "end)\n"
        "__redex_def(\"setupvalues\", function(__f, __t)\n"
        "    if type(__f) ~= \"function\" or type(__t) ~= \"table\" then return false end\n"
        "    for __i = 1, __redex_upvcount(__f) do\n"
        "        if __t[__i] ~= nil then\n"
        "            __redex_upvpin[#__redex_upvpin + 1] = __t[__i]\n"
        "            loadstring(__f, __redex_mark .. \"upvset\" .. \"\\1\" ..\n"
        "                      tostring(__i), __t[__i])\n"
        "        end\n"
        "    end\n"
        "    return true\n"
        "end)\n"
        "__redex_def(\"getconstants\", function(__f) return {} end)\n"
        "__redex_def(\"getconstant\", function(__f, __n) return nil end)\n"
        "__redex_def(\"getprotos\", function(__f) return {} end)\n"
        "__redex_def(\"getproto\", function(__f, __n) return nil end)\n"
        "__redex_def(\"getstack\", function(__f, __n) return nil end)\n"
        "-- The engine's debug table is readonly, so plain rawset() silently\n"
        "-- fails.  Flip the readonly bit with makewriteable(), install the\n"
        "-- executor reflection helpers, then restore the original flag.\n"
        "if type(debug) == \"table\" then\n"
        "    pcall(function()\n"
        "        local __ro = isreadonly(debug)\n"
        "        makewriteable(debug)\n"
        "        rawset(debug, \"getupvalue\", getupvalue)\n"
        "        rawset(debug, \"getupvalues\", getupvalues)\n"
        "        rawset(debug, \"setupvalue\", setupvalue)\n"
        "        rawset(debug, \"setupvalues\", setupvalues)\n"
        "        rawset(debug, \"getinfo\", getinfo)\n"
        "        rawset(debug, \"getconstants\", getconstants)\n"
        "        rawset(debug, \"getconstant\", getconstant)\n"
        "        rawset(debug, \"getprotos\", getprotos)\n"
        "        rawset(debug, \"getproto\", getproto)\n"
        "        rawset(debug, \"getstack\", getstack)\n"
        "        if __ro then makereadonly(debug) end\n"
        "    end)\n"
        "end\n"
        "-- callingscript\n"
        "__redex_def(\"getcallingscript\", function()\n"
        "    local ok, info = pcall(debug.getinfo, 2, \"s\")\n"
        "    if not ok or type(info) ~= \"table\" then return nil end\n"
        "    if info.source and type(info.source) == \"string\" and string.sub(info.source,1,1) == \"@\" then\n"
        "        return game:GetService(\"CoreGui\"):WaitForChild(string.sub(info.source,2))\n"
        "    end\n"
        "    return nil\n"
        "end)\n"
        "-- namecall method: backed by the native \"namecall\" RPC, which reads\n"
        "-- lua_State->namecall (offset 0x08 in this build).  Outside one of our\n"
        "-- __namecall dispatches the value is stale, so return nil then.\n"
        "local __redex_ncm = \"\"\n"
        "local __redex_nc_active = false\n"
        "__redex_def(\"getnamecallmethod\", function()\n"
        "    if not __redex_nc_active then return nil end\n"
        "    local __m = __redex_native(\"namecall\", \"\")\n"
        "    if type(__m) == \"string\" then __redex_ncm = __m end\n"
        "    return __redex_ncm\n"
        "end)\n"
        "__redex_def(\"setnamecallmethod\", function(m) if type(m)==\"string\" then __redex_ncm = m end return m end)\n"
        "__redex_def(\"getnamecallmetamethod\", function() return getnamecallmethod() end)\n"
        "-- connections/callbacks (best-effort stubs)\n"
        "__redex_def(\"getconnections\", function(s)\n"
        "    if typeof(s) == \"RBXScriptSignal\" then\n"
        "        return {}\n"
        "    end\n"
        "    return {}\n"
        "end)\n"
        "__redex_def(\"getcallbackmember\", function() return nil end)\n"
        "-- decompile (not supported natively)\n"
        "__redex_def(\"decompile\", function(f)\n"
        "    if type(f) ~= \"function\" then return \"-- not a function\" end\n"
        "    return \"-- decompile not available in RedEx; use getinfo/upvalues/constants\"\n"
        "end)\n"
        "-- getsynasset/getcustomasset\n"
        "__redex_def(\"getsynasset\", function(id) return \"rbxassetid://\"..tostring(id) end)\n"
        "__redex_def(\"getcustomasset\", getsynasset)\n"
        "-- getnilinstances\n"
        "__redex_def(\"getnilinstances\", function() return {} end)\n"
        "--== RedEx: hidden properties (§19) =================================\n"
        "-- sethiddenproperty(inst, name, value) -> true | false\n"
        "-- gethiddenproperty(inst, name)       -> value | nil\n"
        "-- The native side lifts the scriptability bit for the duration of the\n"
        "-- engine call, so properties with Scriptability::None (hidden from\n"
        "-- Lua) become readable/writable exactly like a real executor's\n"
        "-- sethiddenproperty/gethiddenproperty.  The SET frame is deliberately\n"
        "-- 3-argument: the engine setter reads its value from stack index 3 of\n"
        "-- the loadstring call itself.\n"
        "__redex_def(\"sethiddenproperty\", function(__i, __p, __v)\n"
        "    if type(__redex_rpc) ~= \"function\" or type(__i) ~= \"userdata\" "
        "or type(__p) ~= \"string\" then return false end\n"
        "    local __r = __redex_rpc(__i, __redex_mark .. "
        "\"sethiddenproperty\\1\" .. __p, __v)\n"
        "    return __r ~= nil\n"
        "end)\n"
        "__redex_def(\"gethiddenproperty\", function(__i, __p)\n"
        "    if type(__redex_rpc) ~= \"function\" or type(__i) ~= \"userdata\" "
        "or type(__p) ~= \"string\" then return nil end\n"
        "    local __v, __e = __redex_rpc(__i, __redex_mark .. "
        "\"gethiddenproperty\\1\" .. __p)\n"
        "    if __e ~= nil then return nil end\n"
        "    return __v\n"
        "end)\n"
        "--== RedEx: executor instance APIs ===================================\n"
        "__redex_def(\"getrawmetatable\", getmetatable)\n"
        "-- setreadonly/getreadonly drive LuaTable's flag byte (+7, bit 0) through\n"
        "-- the same native poke the unlock above uses, so an executor-style\n"
        "-- `local mt = getrawmetatable(g); setreadonly(mt, false)` really works.\n"
        "__redex_def(\"setreadonly\", function(__t, __b)\n"
        "    if type(__redex_rpc) ~= \"function\" or type(__t) ~= \"table\" then "
        "return false end\n"
        "    local __v = __redex_rpc(__t, __redex_mark .. \"poke\" .. \"\\1\" .. "
        "(__b and \"7:1\" or \"7:0\"))\n"
        "    return __v ~= nil\n"
        "end)\n"
        "__redex_def(\"getreadonly\", function(__t)\n"
        "    if type(__redex_rpc) ~= \"function\" or type(__t) ~= \"table\" then "
        "return false end\n"
        "    local __v = __redex_rpc(__t, __redex_mark .. \"peek\" .. \"\\1\" .. "
        "\"7:1\")\n"
        "    return type(__v) == \"string\" and (tonumber(__v, 16) or 0) % 2 == 1\n"
        "end)\n"
        "__redex_def(\"gethui\", function() return "
        "game:GetService(\"CoreGui\") end)\n"
        "__redex_def(\"cloneref\", function(__o) return __o end)\n"
        "__redex_def(\"getlocalplayer\", function() return "
        "game:GetService(\"Players\").LocalPlayer end)\n"
        "__redex_def(\"getcharacter\", function()\n"
        "    local __lp = getlocalplayer()\n"
        "    if __lp == nil then return nil end\n"
        "    return __lp.Character\n"
        "end)\n"
        "--== RedEx: best-effort compatibility shims ========================\n"
        "-- sethiddenproperty/gethiddenproperty are NOT these: they are native\n"
        "-- (§19, defined earlier in this preamble) and really do read/write\n"
        "-- Scriptability::None members through the reflection database.\n"
        "--\n"
        "-- The shims below stay best-effort: everything that is a valid Lua\n"
        "-- member is already settable once RedEx has raised the thread to\n"
        "-- identity 8 with full capabilities (Player.SimulationRadius, the\n"
        "-- property netless reanimation actually relies on, works that way --\n"
        "-- verified live), while genuinely unscriptable members simply fail,\n"
        "-- exactly like the dead `or function() end` fallback the reanimation\n"
        "-- scripts already ship with.\n"
        "-- setscriptable/getscriptable: there is no scriptability flag to toggle, so\n"
        "-- report whether the member is reachable at the current identity instead.\n"
        "__redex_def(\"getscriptable\", function(__o, __p)\n"
        "    if __o == nil or __p == nil then return false end\n"
        "    return (pcall(function() return __o[__p] end))\n"
        "end)\n"
        "__redex_def(\"setscriptable\", function(__o, __p, __b)\n"
        "    return getscriptable(__o, __p)\n"
        "end)\n"
        "-- setfflag: this client answers DefineFastFlag (the reanimation scripts use\n"
        "-- it only for physics timestep tweaks).\n"
        "__redex_def(\"setfflag\", function(__f, __b)\n"
        "    if type(__f) ~= \"string\" then return false end\n"
        "    return (pcall(function() game:DefineFastFlag(__f, __b) end))\n"
        "end)\n"
        "-- firesignal(signal, ...): best effort, never raises.  This client's\n"
        "-- RBXScriptSignal exposes no Fire(), so a real implementation would need a\n"
        "-- native connection-list walk; scripts that merely guard on `if firesignal`\n"
        "-- (the reanimation scripts do) still work, and a call fails softly.\n"
        "__redex_def(\"firesignal\", function(__s, ...)\n"
        "    if __s == nil then return false end\n"
        "    local __a = table.pack(...)\n"
        "    if type(__s) == \"table\" then\n"
        "        local __f = __s.Fire or __s.fire\n"
        "        if type(__f) == \"function\" then "
        "return (pcall(__f, __s, table.unpack(__a, 1, __a.n))) end\n"
        "        return false\n"
        "    end\n"
        "    return (pcall(function() "
        "return __s:Fire(table.unpack(__a, 1, __a.n)) end))\n"
        "end)\n"
        "-- firetouchinterest(part1, part2, toggle): this client's RBXScriptSignal\n"
        "-- has no Fire(), so reproduce the engine's touch physically -- move the\n"
        "-- target onto the other part for a couple of physics steps.  Verified\n"
        "-- live: an anchored coin moved onto an unanchored body fires Touched on\n"
        "-- *both* parts.  toggle 0 = TouchEnded? (Roblox: 0 = start, 1 = end).\n"
        "-- The move is restored if the part survived (a collected coin usually\n"
        "-- destroys itself from its Touched handler, so the restore is skipped).\n"
        "__redex_def(\"firetouchinterest\", function(__p1, __p2, __toggle)\n"
        "    if __p1 == nil or __p2 == nil then return false end\n"
        "    if __toggle == 1 then return true end\n"
        "    return (pcall(function()\n"
        "        local __old = __p2.CFrame\n"
        "        __p2.CFrame = __p1.CFrame\n"
        "        task.wait(0.06)\n"
        "        if __p2.Parent then __p2.CFrame = __old end\n"
        "    end))\n"
        "end)\n"
        "-- game:HttpGet.  Loader patch 18 hands Lua the real instance metatable,\n"
        "-- so __index can be wrapped in plain Lua; __namecall is dropped because\n"
        "-- :method() only consults it when the metatable defines one.\n"
        "do\n"
        "    local __mt\n"
        "    pcall(function() __mt = getmetatable(game) end)\n"
        "    if type(__mt) == \"table\" then\n"
        "        -- The instance metatable is read-only, so rawset on it raises.\n"
        "        -- LuaTable's flag byte sits at +7 and bit 0 is the read-only bit:\n"
        "        -- confirmed with table.freeze(), which turns a 00 into 01 there and\n"
        "        -- makes writes raise \"attempt to modify a readonly table\".  The\n"
        "        -- native side clears the byte (bit 1 is only a tag-method cache\n"
        "        -- flag that Luau recomputes).  All instances share this one table,\n"
        "        -- so a single write covers game, workspace, every service, ...\n"
        "        if type(__redex_rpc) == \"function\" then\n"
        "            pcall(__redex_rpc, __mt, __redex_mark .. \"poke\" .. \"\\1\" .. "
        "\"7:0\")\n"
        "        end\n"
        "        -- Idempotency: remember the engine's original __index in a\n"
        "        -- global the first time, so repeated injections wrap that\n"
        "        -- instead of stacking hook-on-hook (which would make every\n"
        "        -- method resolve through N old __hook layers and fire each\n"
        "        -- installed hook N times).\n"
        "        local __idx = getgenv().__REDEX_ORIG_INDEX\n"
        "        if type(__idx) ~= \"function\" and type(__idx) ~= \"table\" then\n"
        "            __idx = rawget(__mt, \"__index\")\n"
        "            getgenv().__REDEX_ORIG_INDEX = __idx\n"
        "        end\n"
        "        local __ti = type(__idx)\n"
        "        if __ti == \"function\" or __ti == \"table\" then\n"
        "            local __lookup\n"
        "            if __ti == \"function\" then\n"
        "                __lookup = function(__s, __k) return __idx(__s, __k) end\n"
        "            else\n"
        "                __lookup = function(__s, __k) return __idx[__k] end\n"
        "            end\n"
        "            local __hg = function(__self, __url, ...)\n"
        "                if type(__url) == \"string\" then return HttpGet(__url) end\n"
        "                if type(__self) == \"string\" then return HttpGet(__self) end\n"
        "                return HttpGet(tostring(__url))\n"
        "            end\n"
        "            local __hook = function(self, __k)\n"
        "                if __k == \"HttpGet\" or __k == \"HttpGetAsync\" then "
        "return __hg end\n"
        "                local __v = __lookup(self, __k)\n"
        "                if __k == \"FireServer\" or __k == \"InvokeServer\" then\n"
        "                    __redex_hooklog[#__redex_hooklog + 1] =\n"
        "                        __k .. \"|\" .. tostring(__v) .. \"|hit=\" ..\n"
        "                        tostring(__redex_fhooks[__v] ~= nil)\n"
        "                end\n"
        "                if __redex_hookon and type(__v) == \"function\" then\n"
        "                    local __h = __redex_fhooks[__v]\n"
        "                    if __h ~= nil then return __h end\n"
        "                end\n"
        "                return __v\n"
        "            end\n"
        "            if pcall(rawset, __mt, \"__index\", __hook) then\n"
        "                pcall(rawset, __mt, \"__namecall\", nil)\n"
        "                __redex_def(\"__REDEX_HTTPGET_HOOKED\", true)\n"
        "                __redex_def(\"__REDEX_HOOKREF\", __hook)\n"
        "            else\n"
        "                print(\"[RedEx] instance metatable is read-only; \" ..\n"
        "                      \"game:HttpGet not installed\")\n"
        "            end\n"
        "            -- Instances dispatch obj:Method() through a per-tag native\n"
        "            -- handler that ignores the metatable.  Clear it once so the\n"
        "            -- VM falls back to __namecall/__index and Lua can see calls.\n"
        "            pcall(__redex_rpc, __mt, __redex_mark .. \"udatanamecall\" ..\n"
        "                  \"\\1clear\")\n"
        "            local __nc_hook = nil   -- current user hook (nil = forward)\n"
        "            local __nc_prev = nil   -- hook to hand back on restore\n"
        "            local __nc_forward\n"
        "            local __nc_dispatch\n"
        "            -- The engine's own __namecall (nil in this build; instances\n"
        "            -- use the per-tag direct handlers we clear below).  Remember\n"
        "            -- it once so a restore can put the real metamethod back.\n"
        "            local __nc_orig = getgenv().__REDEX_ORIG_NC\n"
        "            if __nc_orig == nil then\n"
        "                __nc_orig = rawget(__mt, \"__namecall\")\n"
        "                getgenv().__REDEX_ORIG_NC = __nc_orig or false\n"
        "            elseif __nc_orig == false then\n"
        "                __nc_orig = nil\n"
        "            end\n"
        "            __nc_dispatch = function(self, ...)\n"
        "                if __nc_hook == nil then return __nc_forward(self, ...) end\n"
        "                __redex_nc_active = true\n"
        "                local __r = table.pack(pcall(__nc_hook, self, ...))\n"
        "                __redex_nc_active = false\n"
        "                if not __r[1] then error(__r[2], 0) end\n"
        "                return table.unpack(__r, 2, __r.n)\n"
        "            end\n"
        "            __nc_forward = function(self, ...)\n"
        "                local __m = __redex_native(\"namecall\", \"\")\n"
        "                if type(__m) ~= \"string\" then __m = \"\" end\n"
        "                -- No method name means the call came from C++, not from\n"
        "                -- a VM OP_NAMECALL.  Raising here crosses a C/DataModel\n"
        "                -- boundary and crashes the client (\"DM Lock Violation\"),\n"
        "                -- so fall back to the engine metamethod or fail softly.\n"
        "                if __m == \"\" then\n"
        "                    if type(__nc_orig) == \"function\" then\n"
        "                        return __nc_orig(self, ...)\n"
        "                    end\n"
        "                    return nil\n"
        "                end\n"
        "                if __m == \"HttpGet\" or __m == \"HttpGetAsync\" then\n"
        "                    return __hg(self, ...)\n"
        "                end\n"
        "                local __f = __lookup(self, __m)\n"
        "                if type(__f) ~= \"function\" then\n"
        "                    if type(__nc_orig) == \"function\" then\n"
        "                        return __nc_orig(self, ...)\n"
        "                    end\n"
        "                    return nil\n"
        "                end\n"
        "                return __f(self, ...)\n"
        "            end\n"
        "            -- hookmetamethod contract: return the previous hook, and treat\n"
        "            -- passing back the returned value as \"restore\".  The token\n"
        "            -- we return is __nc_forward itself (executors return their\n"
        "            -- own forwarder too); SimpleSpy relies on this to unhook.\n"
        "            __redex_def(\"__REDEX_NC_INSTALL\", function(newf)\n"
        "                local __p = __nc_prev\n"
        "                if newf == nil or newf == __nc_forward then\n"
        "                    __nc_hook = nil\n"
        "                    __nc_prev = nil\n"
        "                    pcall(rawset, __mt, \"__namecall\", __nc_orig)\n"
        "                    pcall(__redex_rpc, __mt,\n"
        "                          __redex_mark .. \"udatanamecall\" .. \"\\1clear\")\n"
        "                    return __p or __nc_forward\n"
        "                end\n"
        "                __nc_prev = newf\n"
        "                __nc_hook = newf\n"
        "                pcall(rawset, __mt, \"__namecall\", __nc_dispatch)\n"
        "                pcall(__redex_rpc, __mt,\n"
        "                      __redex_mark .. \"udatanamecall\" .. \"\\1clear\")\n"
        "                return __p or __nc_forward\n"
        "            end)\n"
        "            __redex_def(\"__REDEX_NC_UNINSTALL\", function()\n"
        "                __nc_hook = nil\n"
        "                __nc_prev = nil\n"
        "                pcall(rawset, __mt, \"__namecall\", __nc_orig)\n"
        "                return true\n"
        "            end)\n"
        "            __redex_def(\"__REDEX_NC_DISPATCH\", __nc_dispatch)\n"
        "        end\n"
        "    end\n"
        "end\n"
        "--== end RedEx executor library "
        "=======================================--\n";
}

// Re-runnable entry point: after injecting the .so once you can invoke this
// repeatedly from gdb with:  call redex_load()
extern "C" void redex_load(void)
{
    log_msg("=== redex_load ===\n");
    load_maps();
    for (const Region &r : g_regions)
        if (r.roblox) { g_base = r.start; break; }
    if (!g_base) { log_msg("[err] libroblox base not found\n"); return; }
    log_msg("[i] libroblox base = 0x%lx\n", (unsigned long)g_base);

    // §15: widen the capability low-byte gate and give the engine's security
    // context identity 8.  Idempotent; runs once per process.
    redex_patch_engine();

    // Fast path: a configured lua_State that still validates skips the heap
    // scan entirely.  The scan costs seconds and stalls the client (its
    // Vulkan/swapchain watchdog then trips a restart); worse, its default pick
    // -- the largest state -- is the LuaApp VM, and loading the payload there
    // crashes the client.  The address is stable for the client's lifetime, so
    // a validated warm value is enough.
    uint64_t want = selected_l_cfg();
    g_cands.clear();          // redex_load() is re-runnable: drop stale candidates
    if (want) {
        Cand c;
        int why = validate(want, c);
        if (!why) {
            g_cands.push_back(c);
            log_msg("[i] fast path: configured L=0x%lx validated; scan skipped\n",
                    (unsigned long)want);
        } else {
            log_msg("[warn] configured L=0x%lx invalid (why=%d)\n",
                    (unsigned long)want, why);
        }
    }

    /* Refuse to guess.  Without a validated L we would scan and then default to
       the largest state, which is the LuaApp VM -- loading into it crashes the
       client.  Pick the game DataModel state with the read-only scanner first:
           ./redex_inject_fast --scan          (lists states, never stops it)
           ./redex_inject_fast --scan --set N  (writes /tmp/redex_l.txt)
       (the game state is the ~88-99 MB one; the ~155-190 MB one is LuaApp and
       must never be targeted).  Force the old behaviour with:
           touch /tmp/redex_allow_scan.txt                                   */
    if (g_cands.empty() && !file_exists("/tmp/redex_allow_scan.txt")) {
        log_msg("[err] no validated /tmp/redex_l.txt -- refusing to guess a "
                "lua_State.\n"
                "      Run:  ./redex_inject_fast --scan\n"
                "            ./redex_inject_fast --scan --set N\n"
                "      Force a guess with: touch /tmp/redex_allow_scan.txt\n");
        return;
    }
    if (g_cands.empty() && file_exists("/tmp/redex_allow_scan.txt"))
        log_msg("[warn] /tmp/redex_allow_scan.txt present; scanning anyway\n");

    if (g_cands.empty()) scan_main_states();
    if (g_cands.empty()) { log_msg("[err] no lua_State found\n"); return; }

    std::sort(g_cands.begin(), g_cands.end(),
              [](const Cand &a, const Cand &b) { return a.tot > b.tot; });

    log_msg("[i] %zu main lua_State(s):\n", g_cands.size());
    for (size_t i = 0; i < g_cands.size(); i++) {
        const Cand &c = g_cands[i];
        unsigned int status = *(volatile unsigned char *)((char *)c.L + 0x3);
        unsigned long ci = *(volatile unsigned long *)((char *)c.L + 0x58);
        log_msg("    #%zu L=0x%lx g=0x%lx totalbytes=%lu threshold=%lu base=0x%lx top=0x%lx owner_ud=0x%lx status=%u ci=0x%lx\n",
                i, (unsigned long)c.L, (unsigned long)c.g,
                (unsigned long)c.tot, (unsigned long)c.thr,
                (unsigned long)c.base, (unsigned long)c.top, (unsigned long)c.ud,
                status, ci);
    }

    const Cand *sel = nullptr;
    if (want) {
        for (const Cand &c : g_cands)
            if (c.L == want) { sel = &c; break; }
        if (!sel) log_msg("[warn] 0x%lx is not a validated main state; using largest\n",
                          (unsigned long)want);
    }
    if (!sel) sel = &g_cands.front();      // largest totalbytes by default
    log_msg("[i] selected L = 0x%lx (totalbytes=%lu)\n",
            (unsigned long)sel->L, (unsigned long)sel->tot);

    // ---- bytecode ------------------------------------------------------
    std::vector<uint8_t> bc;
    std::vector<uint8_t> lookup;
    bool have_map = read_lookup_table(lookup);
    bool skip_enc = file_exists("/tmp/redex_noencode.txt");
    // The §17 loadstring handler compiles at call time and needs the same remap.
    if (have_map && lookup.size() == 256) {
        memcpy(g_opmap, lookup.data(), 256);
        g_opmap_ok = true;
    }

    // A .bin path override (/tmp/redex_bytecode.txt) wins, then /tmp/bytecode.bin,
    // then the /tmp/bytecode.lua source fallback.
    std::vector<uint8_t> bcpath;
    std::string binpath;
    if (read_file("/tmp/redex_bytecode.txt", bcpath) && !bcpath.empty()) {
        size_t n = bcpath.size();
        while (n > 0 && (bcpath[n - 1] == '\n' || bcpath[n - 1] == '\r' || bcpath[n - 1] == ' '))
            n--;
        binpath.assign((const char *)bcpath.data(), n);
    }
    bool from_bin = false;
    std::string srcpath;                 // ".lua" source path (explicit or default)
    auto ends_lua = [](const std::string &p) {
        return p.size() >= 4 && p.compare(p.size() - 4, 4, ".lua") == 0;
    };
    if (!binpath.empty() && ends_lua(binpath)) {
        srcpath = binpath;               // explicit source file -> compile path
    } else if (!binpath.empty() && read_file(binpath.c_str(), bc)) {
        log_msg("[i] read %s (%zu bytes)\n", binpath.c_str(), bc.size());
        from_bin = true;
    } else if (read_file("/tmp/bytecode.bin", bc)) {
        log_msg("[i] read /tmp/bytecode.bin (%zu bytes)\n", bc.size());
        from_bin = true;
    }

    bool encoded_at_compile = false;
    g_two_phase = false;   // never trust a value left over from a previous run
    g_prime = false;
    g_defer_resume = false;
    if (bc.empty()) {
        std::vector<uint8_t> src;
        if (srcpath.empty())
            srcpath = "/tmp/bytecode.lua";
        if (read_file(srcpath.c_str(), src)) {
            log_msg("[i] read source %s (%zu bytes)\n", srcpath.c_str(), src.size());
            // The payload must NOT run directly on sel->L.  A top-level yield
            // inside luaD_pcall on the main lua_State wedges the client: the
            // loader log ends at "method=redex_pcall pre" with no "ret" line
            // and the whole process dies (input stops, no new client log).
            // Verified 2026-10-18 with the 12 kB Fly-GUI script.
            //
            // So the DEFAULT is a two-phase dispatch that still gets identity 8:
            //
            //   phase A (Lua)  local th = coroutine.create(function() ... end)
            //                  return th, coroutine.resume
            //                  -> builds the coroutine, does NOT run it
            //   phase B (C)    raise identity 8 + caps ~0 on TH's own
            //                  lua_State, then turn the two returned stack
            //                  slots into a [func][arg] frame and call
            //                  coroutine.resume(th) through luaD_pcall.
            //
            // coroutine.resume never throws (it returns false, err), so
            // driving it from C is safe, and the body still runs as identity 8
            // because we raised it on that exact lua_State.
            //
            //   /tmp/redex_trampoline.txt -> old task.spawn wrapper; the body
            //        runs on a state we never reach -> identity 0 -> CoreGui
            //        denied.  Kept only as an experiment.
            //   /tmp/redex_nowrap.txt     -> call directly on sel->L: fast and
            //        identity 8, but a yielding payload kills the client.
            //
            // A UTF-8 BOM (editors / "copy script" buttons on the web happily
            // add one) is not valid Luau and makes the lexer reject the very
            // first token.  Drop it before doing anything else.
            if (src.size() >= 3 && src[0] == 0xEF && src[1] == 0xBB && src[2] == 0xBF) {
                src.erase(src.begin(), src.begin() + 3);
                log_msg("[i] stripped UTF-8 BOM from source\n");
            }

            const bool scheduler_wrap = file_exists("/tmp/redex_trampoline.txt");
            const bool two_phase = !scheduler_wrap && !file_exists("/tmp/redex_nowrap.txt");
            // Default two-phase flavour: schedule the resume on the ENGINE's
            // scheduler thread.  Driving coroutine.resume ourselves runs the
            // payload on the hijacked OS thread, which does not own the
            // DataModel lock -> "RBXCRASH: DM Lock Violation" the moment the
            // payload touches game/CoreGui/Instance.  /tmp/redex_cresume.txt
            // restores the C-driven resume (only useful for scripts that never
            // touch the DataModel).
            const bool defer_resume = two_phase && !file_exists("/tmp/redex_cresume.txt");
            const bool prime_on = two_phase && !defer_resume &&
                                  file_exists("/tmp/redex_prime.txt");
            std::string payload(redex_preamble());
            payload.append((const char *)src.data(), src.size());
            log_msg("[i] executor preamble: %zu bytes prepended "
                    "(HttpGet/request wrappers; loadstring is native, see §17)\n",
                    payload.size() - src.size());
            std::string wrapped = payload;
            std::string body;      // payload body inside a wrapper (both flavours)
            if (scheduler_wrap || two_phase) {
                // Which scheduler keyword dispatches the body (scheduler form
                // only; the two-phase form always uses coroutine.create):
                //
                //   task.spawn (default) -> runs f synchronously in the CALLER's
                //       phase, i.e. on the very lua_State we just gave identity 8
                //       and a ~0 capability mask.  The engine computes a script's
                //       mask as  (ctx[+0x30] | ~0xff) & *(L+0x28)+0x80
                //       & proto[+0x38]  (see NOTES §13), so the permission low
                //       byte is always 0xff and only the upper bits depend on the
                //       *state's own* extra object.  A body dispatched onto a
                //       thread the engine owns (task.defer / a real scheduler
                //       coroutine) carries an extra object whose +0x80 is 0 and
                //       which we cannot reach, hence "Current thread doesn't have
                //       permissions to access child CoreGui of class DataModel".
                //       Two-phase avoids this by raising/widening the coroutine's
                //       OWN state before resuming it.
                //         /tmp/redex_defer.txt        -> old task.defer() behaviour
                //   spawn (legacy) -> /tmp/redex_legacy_spawn.txt (body never
                //       runs in this client; kept for experiments only).
                const bool legacy  = file_exists("/tmp/redex_legacy_spawn.txt");
                const bool t_defer = file_exists("/tmp/redex_defer.txt");
                const char *kw = legacy ? "spawn" : (t_defer ? "task.defer" : "task.spawn");
                // Report payload errors instead of letting them vanish inside
                // an async coroutine: xpcall -> warn() shows up in the client
                // log as "Warning [FLog::CreatorWarning] ... [REDEX-ERR] ...".
                //         /tmp/redex_noerrwrap.txt   -> plain wrapper.
                if (!file_exists("/tmp/redex_noerrwrap.txt")) {
                    body.assign(R"REDEX(local __redex_ok, __redex_err = xpcall(function(...)
)REDEX");
                    body += payload;
                    body += R"REDEX(
end, function(__e)
    local __tb = ""
    local __ok, __r = pcall(function() return debug.traceback("", 2) end)
    if __ok and type(__r) == "string" then __tb = __r end
    if __tb ~= "" then return tostring(__e) .. "\n" .. __tb end
    return tostring(__e)
end)
if not __redex_ok then
    warn("[REDEX-ERR] " .. tostring(__redex_err))
end
)REDEX";
                } else {
                    body.assign(payload);
                    body += "\n";
                }
                if (two_phase) {
                    // /tmp/redex_prime.txt -> open the body with a bare
                    // coroutine.yield() and let phase B do a priming resume
                    // before raising.  Off by default: the capability mask is
                    // (ctx[+0x30] | ~0xff) & *(L+0x28)+0x80 & proto[+0x38] and
                    // the identity printidentity() reports is ctx[+0x00], so
                    // neither needs the coroutine's own +0x48 object to exist
                    // yet -- and the extra resume is pure risk.
                    //
                    // Default (defer_resume): hand the resume to task.defer so
                    // it runs on the engine's scheduler thread, which owns the
                    // DataModel lock.  /tmp/redex_cresume.txt -> return
                    // coroutine.resume instead and drive it from C (hijacked
                    // thread; DataModel access then aborts the client).
                    // NOTE: the wrapper is vararg so payloads that use a
                    // top-level `...` (obfuscated single-chunk loaders do)
                    // compile inside it instead of falling back to the
                    // unsafe "direct on sel->L" raw path.
                    wrapped.assign("local __redex_th = coroutine.create(function(...)\n");
                    if (prime_on)
                        wrapped += "coroutine.yield()\n";
                    wrapped += body;
                    wrapped += "end)\n";
                    if (defer_resume) {
                        wrapped += "task.defer(function()\n";
                        wrapped += "    local __redex_rok, __redex_rerr = coroutine.resume(__redex_th)\n";
                        wrapped += "    if not __redex_rok then\n";
                        wrapped += "        warn(\"[REDEX-ERR] resume: \" .. tostring(__redex_rerr))\n";
                        wrapped += "    end\n";
                        wrapped += "end)\n";
                        wrapped += "return __redex_th\n";
                    } else {
                        wrapped += "return __redex_th, coroutine.resume\n";
                    }
                } else {
                    wrapped.assign(kw);
                    wrapped += "(function(...)\n";
                    wrapped += body;
                    wrapped += "end)\n";
                }
                g_two_phase = two_phase;
                g_prime = prime_on;
                g_defer_resume = defer_resume;
                log_msg("[i] wrapper: %s\n",
                        two_phase ? (defer_resume
                                         ? "two-phase coroutine.create + task.defer resume"
                                         : (prime_on
                                                ? "two-phase coroutine.create (+ priming yield)"
                                                : "two-phase coroutine.create + return th, resume"))
                                  : "scheduler trampoline");
            } else {
                g_two_phase = false;
                g_prime = false;
                g_defer_resume = false;
                log_msg("[i] wrapper: direct call on sel->L "
                        "(/tmp/redex_nowrap.txt - a top-level yield kills it)\n");
            }

            // Encode opcodes during compilation (hand the encoder to Luau).
            RedexOpEncoder enc;
            Luau::BytecodeEncoder *encp = nullptr;
            if (have_map && !skip_enc) {
                memcpy(enc.sub, lookup.data(), sizeof(enc.sub));
                encp = &enc;
                encoded_at_compile = true;
            }

            // Pin parser limits in case static initialisers did not run.
            log_msg("[i] parser limits: recursion=%d parseError=%d (defaults 1000/100)\n",
                    (int)FInt::LuauRecursionLimit, (int)FInt::LuauParseErrorLimit);
            if ((int)FInt::LuauRecursionLimit < 100)
                FInt::LuauRecursionLimit.value = 1000;
            if ((int)FInt::LuauParseErrorLimit < 10)
                FInt::LuauParseErrorLimit.value = 100;
            FFlag::LuauCompileFastpcall.value = file_exists("/tmp/redex_v14.txt");

            // Neutralise a comma-decimal LC_NUMERIC for the compile (see
            // RedexNumericLocaleGuard); restore the caller's locale afterwards.
            RedexNumericLocaleGuard numeric_locale;
            if (numeric_locale.changed)
            {
                const struct lconv *lc = localeconv();
                log_msg("[i] LC_NUMERIC '%s' (decimal point '%s') -> 'C' for compile\n",
                        numeric_locale.saved.c_str(),
                        (lc && lc->decimal_point) ? lc->decimal_point : "?");
            }

            Luau::CompileOptions copts;
            copts.optimizationLevel = 1;
            copts.debugLevel = 1;
            std::string blob = Luau::compile(wrapped, copts, Luau::ParseOptions{}, encp);

            // If the two-phase wrapper is what broke the parse (the usual
            // cause is a stray top-level `return` in the payload, which the
            // function wrapper turns into an early block terminator ->
            // "Expected <eof>, got '<x>'"), retry -- but NEVER with a bare
            // synchronous chunk, because a top-level yield in one wedges the
            // client outright.  Fall back to the task.spawn wrapper: identity
            // 0 there, but the client survives.
            bool used_direct = !g_two_phase;
            if (!blob.empty() && (unsigned char)blob[0] == 0 && g_two_phase) {
                log_msg("[warn] two-phase compile failed: %s -- retrying with task.spawn wrapper\n",
                        blob.c_str() + 1);
                std::string sched;
                sched.assign("task.spawn(function(...)\n");
                sched += body;
                sched += "end)\n";
                blob = Luau::compile(sched, copts, Luau::ParseOptions{}, encp);
                g_two_phase = false;
                g_prime = false;
                g_defer_resume = false;
                if (!blob.empty() && (unsigned char)blob[0] == 0) {
                    // still broken -> last resort, the raw payload, so the
                    // error message points at the user's own line numbers.
                    log_msg("[warn] task.spawn retry failed too: %s -- retrying raw payload\n",
                            blob.c_str() + 1);
                    blob = Luau::compile(payload, copts, Luau::ParseOptions{}, encp);
                    used_direct = true;
                }
            }

            if (!blob.empty() && (unsigned char)blob[0] == 0) {
                log_msg("[err] compile failed: %s\n", blob.c_str() + 1);
                // Dump exactly what we tried, so the offending line can still
                // be inspected after /tmp/bytecode.lua is overwritten.
                const std::string &bad = used_direct ? payload : wrapped;
                FILE *df = fopen("/tmp/redex_compile_dump.lua", "wb");
                if (df) {
                    fwrite(bad.data(), 1, bad.size(), df);
                    fclose(df);
                }
                log_msg("[err] source dumped to /tmp/redex_compile_dump.lua (%zu bytes)\n",
                        bad.size());
                const char *msg = blob.c_str() + 1;
                const char *c1 = strchr(msg, ':');
                long line = c1 ? strtol(c1 + 1, nullptr, 10) : -1;
                if (line > 0) {
                    size_t start = 0;
                    long n = 1;
                    for (size_t i = 0; i < bad.size() && n < line; i++)
                        if (bad[i] == '\n') {
                            n++;
                            start = i + 1;
                        }
                    size_t end = bad.find('\n', start);
                    if (end == std::string::npos) end = bad.size();
                    log_msg("[err] line %ld: %s\n", line, bad.substr(start, end - start).c_str());
                }
            } else if (!blob.empty()) {
                bc.assign(blob.begin(), blob.end());
                log_msg("[i] compiled %s -> %zu bytes (version %u, %s%s)\n",
                        srcpath.c_str(), bc.size(), (unsigned)blob[0],
                        g_two_phase
                            ? "two-phase: coroutine.create, identity 8 on the coroutine"
                            : (used_direct
                                   ? "direct on sel->L (unsafe if it yields)"
                                   : (file_exists("/tmp/redex_legacy_spawn.txt")
                                          ? "legacy spawn() wrapper"
                                          : (file_exists("/tmp/redex_defer.txt")
                                                 ? "task.defer() wrapper"
                                                 : "task.spawn() wrapper"))),
                        encoded_at_compile ? ", opcodes encoded" : "");
            }
        }
    }

    if (bc.empty()) { log_msg("[err] no bytecode (/tmp/bytecode.bin or .lua)\n"); return; }

    // A .bin payload carries stock (unmapped) opcodes, so re-map them here.
    // Source compiled above is already mapped by RedexOpEncoder.
    if (from_bin) {
        if (skip_enc) {
            log_msg("[i] opcode encoding skipped (/tmp/redex_noencode.txt)\n");
        } else if (!have_map) {
            log_msg("[warn] opcode tables unavailable - payload left untouched\n");
        } else if (redex_encode_bytecode(bc, lookup.data())) {
            log_msg("[i] encoded opcodes (bin payload -> %zu bytes)\n", bc.size());
        } else {
            log_msg("[warn] opcode re-map failed - payload left untouched\n");
        }
    } else {
        log_msg("[i] opcodes encoded at compile time\n");
    }


    // ---- optional: widen the running thread's Lua capability mask ------
    // The injected thread's TLS capability context (getctx descriptor at
    // base+0x7699fd0) carries a mask at +0x30 whose low byte is 0, so gated
    // services/properties ("Players", "AvatarBehavior", ...) are refused with
    // "lacking capability X".  With /tmp/redex_caps.txt present we widen that
    // mask to all-ones.  Only meaningful for the no-wrapper path where the
    // payload runs synchronously on this very thread.
    if (file_exists("/tmp/redex_caps.txt")) {
        typedef void *(*getctx_t)(void *);
        getctx_t getctx = (getctx_t)(g_base + 0x29ebe40);
        void *ctx = getctx((void *)(g_base + 0x7699fd0));
        log_msg("[caps] ctx=%p\n", ctx);
        if (ctx) {
            volatile uint64_t *c30 = (volatile uint64_t *)((char *)ctx + 0x30);
            uint64_t old = *c30;
            *c30 = ~0ULL;
            log_msg("[caps] ctx+0x30 0x%lx -> 0x%lx\n",
                    (unsigned long)old, (unsigned long)*c30);
        }
        // caps_setup is called with obj == L (captured in ctx+0x20), and the
        // low byte of its mask comes only from *(*(obj+0x28)+0x80), which is 0
        // for an injected call -> the thread ends up with caps=0.  Measure it
        // (and the default mask caps_setup falls back to) first; widen only
        // when /tmp/redex_capswrite.txt is present.
        if (sel) {
            uint64_t Lx = (uint64_t)sel->L;
            uint64_t p28 = *(volatile uint64_t *)(Lx + 0x28);
            uint64_t dflt = *(volatile uint64_t *)(g_base + 0x743d078);
            log_msg("[caps] L=0x%lx L+0x28=0x%lx field=0x%lx default_caps=0x%lx\n",
                    (unsigned long)Lx, (unsigned long)p28,
                    p28 > 0x10000000ULL
                        ? (unsigned long)*(volatile uint64_t *)(p28 + 0x80)
                        : 0UL,
                    (unsigned long)dflt);
            bool nowrap_on = file_exists("/tmp/redex_nowrap.txt");
            bool keep_on = file_exists("/tmp/redex_capskeep.txt");
            if (file_exists("/tmp/redex_capswrite.txt") &&
                (nowrap_on || keep_on) && p28 > 0x10000000ULL) {
                uint64_t *f80 = (uint64_t *)(p28 + 0x80);
                uint64_t oldv = *f80;
                *f80 = ~0ULL;
                log_msg("[caps] write *(L+0x28)+0x80 0x%lx -> 0x%lx\n",
                        (unsigned long)oldv, (unsigned long)*f80);
                // caps_setup computes r12 = *(*(L+0x28)+0x80) & *f(L); both
                // operands are 0, so widening either one alone is a no-op.
                // Widen the default mask f(L) falls back to as well -- it is
                // restored right after the payload (see the post-run block) so
                // the global mask only differs for the duration of our pcall.
                volatile uint64_t *pdflt =
                    (volatile uint64_t *)(g_base + 0x743d078);
                uint64_t old_default = *pdflt;
                *pdflt = ~0ULL;
                log_msg("[caps] write default_caps 0x%lx -> 0x%lx (revert after pcall)\n",
                        (unsigned long)old_default, (unsigned long)*pdflt);
            }
        }
    }

    // ---- load (save/restore the game's stack top) ----------------------
    luau_vmload_t vmload = (luau_vmload_t)(g_base + LUAU_VMLOAD);
    void **top_ptr = (void **)(sel->L + LS_TOP);
    void *old_top = *top_ptr;

    // Bypass Roblox's bytecode auth pre-check for the duration of our call.
    uint8_t store[sizeof(BYTECHECK_EXPECT)];
    uint64_t bp = g_base + BYTECHECK_PATCH;
    bool patched = code_patch_bytes(bp, BYTECHECK_EXPECT, BYTECHECK_REPL,
                                    sizeof(BYTECHECK_EXPECT));
    memcpy(store, BYTECHECK_EXPECT, sizeof(store));
    log_msg("[i] bytecode auth pre-check @0x%lx: %s\n", (unsigned long)bp,
            patched ? "bypassed (jne -> jmp)" : "NOT patched - load will likely fail");

    int res = vmload((lua_State *)sel->L, "=bytecode_loader", bc.data(), bc.size(), 0u);
    void *new_top = *top_ptr;
    uint64_t g_proto = 0;   // Lua closure's Proto (set below when a closure was pushed)

    if (patched) {
        code_patch_bytes(bp, BYTECHECK_REPL, store, sizeof(store));
        log_msg("[i] bytecode auth pre-check restored\n");
    }
    log_msg("[i] LuaVM_Load ret=%d  top 0x%lx -> 0x%lx (delta=%ld bytes)\n",
            res, (unsigned long)old_top, (unsigned long)new_top,
            (long)((char *)new_top - (char *)old_top));
    if ((char *)new_top > (char *)old_top) {
        unsigned char *tv = (unsigned char *)old_top;
        unsigned long v0, v1;
        memcpy(&v0, tv + 0, 8);
        memcpy(&v1, tv + 8, 8);
        unsigned int tag;
        memcpy(&tag, tv + 0xc, 4);
        log_msg("[i] slot@top: %016lx %016lx  tag=%u (%s)\n", v0, v1, tag, tag_name(tag));

        // dump the pushed object (if it's a GC object) so strings/messages show up
        unsigned char obj[96];
        if (read_mem(v0, obj, sizeof(obj))) {
            char hex[sizeof(obj) * 2 + 1];
            for (size_t i = 0; i < sizeof(obj); i++)
                snprintf(hex + i * 2, 3, "%02x", obj[i]);
            log_msg("[i] obj@0x%lx: %s\n", v0, hex);

            char pr[sizeof(obj) + 1];
            for (size_t i = 0; i < sizeof(obj); i++) {
                unsigned char ch = obj[i];
                pr[i] = (ch >= 32 && ch < 127) ? (char)ch : '.';
            }
            pr[sizeof(obj)] = 0;
            log_msg("[i] obj ascii: %s\n", pr);
        }

        // The pushed value should be a Lua closure; inspect its Proto and the
        // engine's native-execution callback.  Roblox's luau_load may mark the
        // Proto as having native code (execdata/exectarget at +0x60/+0x68); if
        // the global_State has no ecb.enter (native codegen disabled) then
        // luau_precall sets LUA_CALLINFO_NATIVE and luau_execute jumps through
        // the NULL global->ecb.enter -- that is the crash we are chasing.
        if (read_mem(v0 + 0x18, &g_proto, 8) && g_proto) {
            uint64_t pf[8];
            if (read_mem(g_proto + 0x40, pf, sizeof(pf)))
                log_msg("[i] proto@0x%lx: +40=%016lx +48=%016lx +50=%016lx +58=%016lx +60=%016lx +68=%016lx +70=%016lx +78=%016lx\n",
                        (unsigned long)g_proto,
                        (unsigned long)pf[0], (unsigned long)pf[1], (unsigned long)pf[2],
                        (unsigned long)pf[3], (unsigned long)pf[4], (unsigned long)pf[5],
                        (unsigned long)pf[6], (unsigned long)pf[7]);
            uint64_t g = ld64(sel->L + LS_GLOBAL);
            uint64_t ecbctx = 0, ecbenter = 0;
            read_mem(g + 0x6d8, &ecbctx, 8);
            read_mem(g + 0x6f0, &ecbenter, 8);
            log_msg("[i] L+5=%u global=0x%lx  ecb.context=0x%lx  ecb.enter=0x%lx\n",
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 5),
                    (unsigned long)g, (unsigned long)ecbctx, (unsigned long)ecbenter);
            log_msg("[i] L bytes +0..+7: %02x %02x %02x %02x %02x %02x %02x %02x\n",
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 0),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 1),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 2),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 3),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 4),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 5),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 6),
                    (unsigned)*(volatile unsigned char *)((char *)sel->L + 7));

            // The interpreter reads the opcode byte straight from proto->code
            // (`movzbl (%savedpc),%edi`), so dump the first instruction words
            // exactly as they live in memory right after luau_load.
            uint64_t code = pf[2]; // proto+0x50 == instruction stream
            unsigned char cb[16];
            if (code && read_mem(code, cb, sizeof(cb))) {
                char hex[sizeof(cb) * 3 + 1];
                for (size_t i = 0; i < sizeof(cb); i++)
                    snprintf(hex + i * 3, 4, "%02x ", cb[i]);
                log_msg("[i] code@0x%lx: %s (op0=%u)\n",
                        (unsigned long)code, hex, (unsigned)cb[0]);
            }

            // Which opcode slots are NULL in each interpreter dispatch table?
            // A NULL slot means that opcode byte dispatches into memset(0).
            for (int which = 0; which < 2; which++) {
                uint64_t tbase = g_base + (which == 0 ? 0x725a610 : 0x725ae10);
                uint64_t tbl[256];
                if (!read_mem(tbase, tbl, sizeof(tbl))) continue;
                int nulls = 0;
                char idx[1024];
                size_t ip = 0;
                idx[0] = 0;
                for (int i = 0; i < 256; i++) {
                    if (!tbl[i]) {
                        nulls++;
                        if (ip < 1000) ip += (size_t)snprintf(idx + ip, sizeof(idx) - ip, "%d,", i);
                    }
                }
                log_msg("[i] dispatch table %c @0x%lx: nulls=%d [%s]  [4]=0x%lx [31]=0x%lx\n",
                        which == 0 ? 'A' : 'B', (unsigned long)tbase, nulls, idx,
                        (unsigned long)tbl[4], (unsigned long)tbl[31]);
            }
        }
    }

    // ---- run (optional) ------------------------------------------------
    // The payload is dispatched onto the engine's own task.spawn: the .lua path
    // wraps it as `task.spawn(function() ... end)`, so executing the wrapper
    // chunk is what hands the real work to the engine scheduler.
    //
    //   'p' (default) -> redex_pcall(closure): a faithful lua_pcall built on
    //                    luaD_pcall/luaD_callint.  This is only the *trampoline*
    //                    that invokes the wrapper through the VM -- the payload
    //                    itself never runs under pcall, it runs on the coroutine
    //                    task.spawn creates.  Working path.
    //   't'           -> call the engine's task.spawn(closure) as a bare C
    //                    function from the injected thread.  Measured: does NOT
    //                    schedule our closure (luaB_spawn needs a real call
    //                    frame, so it reads arguments from a stale L->ci).
    //                    Kept for experimentation only.
    //
    // Either way the stack top is restored at the end of redex_load().
    if (run_requested()) {
        // ---- diagnostic: do the two "identity" TLS descriptors alias? ----
        // printidentity() reads getctx(0x7699fd0)+0x00; the engine's own
        // setIdentity(int) (fn at base+0x6c73865) writes getctx(0x791ecd0)+0x00.
        // If those resolve to the same slot, one write covers both.
        {
            // getctx(desc) is:  slot = tls_block + *(uint16*)(desc+0x1a)
            //                   ok   = bitmap[ *(uint16*)(desc+0x18) ]
            //                   !ok  -> call *(desc+8)(slot, *(desc+0))
            //
            // DO NOT call getctx(0x791ecd0): that descriptor (the engine's
            // setIdentity context) is not yet constructed for our thread, so
            // getctx() would invoke its constructor while the hijacked thread
            // is inside engine code holding locks -> the thread deadlocks and
            // the whole client stops taking input (observed!).  Compare the
            // two descriptors by reading those uint16 fields instead.
            uint64_t dA = g_base + 0x7699fd0, dB = g_base + 0x791ecd0;
            uint16_t a_off = *(volatile uint16_t *)(dA + 0x1a);
            uint16_t a_bit = *(volatile uint16_t *)(dA + 0x18);
            uint16_t b_off = *(volatile uint16_t *)(dB + 0x1a);
            uint16_t b_bit = *(volatile uint16_t *)(dB + 0x18);
            log_msg("[sec] desc(7699fd0) bit=%u off=0x%x ctor=0x%lx | "
                    "desc(791ecd0) bit=%u off=0x%x ctor=0x%lx -> %s\n",
                    a_bit, a_off, (unsigned long)*(volatile uint64_t *)(dA + 8),
                    b_bit, b_off, (unsigned long)*(volatile uint64_t *)(dB + 8),
                    (a_bit == b_bit && a_off == b_off) ? "SAME TLS SLOT"
                                                       : "distinct slots");
        }
        // ---- diagnostic: where in the per-thread script-context does the
        //      identity live?  Dump the 0xb8-byte object at *(L+0x28).
        if (sel) {
            uint64_t sc = *(volatile uint64_t *)((char *)sel->L + 0x28);
            if (sc > 0x10000000ULL) {
                RedexFaultGuard guard;
                if (sigsetjmp(g_fault_jmp, 1) == 0) {
                    for (int row = 0; row < 0xb8; row += 32) {
                        log_msg("[sec] scriptctx+0x%03x: %016lx %016lx %016lx %016lx\n",
                                row,
                                (unsigned long)*(volatile uint64_t *)(sc + row + 0),
                                (unsigned long)*(volatile uint64_t *)(sc + row + 8),
                                (unsigned long)*(volatile uint64_t *)(sc + row + 16),
                                (unsigned long)*(volatile uint64_t *)(sc + row + 24));
                    }
                } else {
                    log_msg("[sec] scriptctx dump faulted @0x%lx (addr 0x%lx) -- stopped\n",
                            (unsigned long)sc, (unsigned long)g_fault_addr);
                }
            }
        }
        // ---- elevation (on by default, opt out via /tmp files) -----------
        // Capabilities: widen the target state's script-context mask and point
        // every Proto of our freshly-loaded chunk at a private ~0 mask, so the
        // task.spawn coroutine inherits full capabilities.  Identity: set the
        // TLS identity (what printidentity() reads) and, unless disabled, the
        // two chained identity fields other executors raise.
        if (!file_exists("/tmp/redex_nocaps.txt")) {
            redex_log_sec("pre-caps", sel->L);
            redex_grant_caps(sel->L, g_proto);
            redex_log_sec("post-caps", sel->L);
        } else {
            log_msg("[caps] /tmp/redex_nocaps.txt set - capabilities untouched\n");
        }
        {
            int id = redex_requested_identity();
            if (id >= 0) {
                redex_log_sec("pre-id", sel->L);
                redex_raise_identity(sel->L, id);
                redex_log_sec("post-id", sel->L);
            } else {
                log_msg("[sec] /tmp/redex_noidentity.txt set - identity untouched\n");
            }
        }

        // Widen the parallel-job gate for the duration of our dispatch: the
        // thread is inside a parallel Luau job, and task.spawn(f) runs f
        // synchronously in that same phase, so without this the payload's
        // first game:GetService raises "not safe to call in parallel".
        RedexParallelWiden widen((uint64_t)sel->L);

        std::vector<uint8_t> mtd;
        read_file("/tmp/redex_method.txt", mtd);
        char mm = mtd.empty() ? 'p' : (char)mtd[0];
        bool use_cspawn = (mm == 't' || mm == 'T');
        unsigned char st = *(volatile unsigned char *)((char *)sel->L + 3);
        uint64_t cif = *(volatile uint64_t *)((char *)sel->L + LS_CI);

        if ((char *)new_top > (char *)old_top) {
            volatile uint64_t tot_before = ld64(sel->g + GS_TOTALBYTES);
            if (use_cspawn) {
                typedef int (*task_spawn_t)(lua_State *);
                task_spawn_t spawn = (task_spawn_t)(g_base + TASK_SPAWN);
                uint64_t *base_ptr = (uint64_t *)((char *)sel->L + LS_BASE);
                uint64_t old_base = *base_ptr;

                *base_ptr = (uint64_t)old_top;   // arg1 = the loaded closure
                log_msg("[i] method=C-task.spawn  pre: status=%u ci=0x%lx base 0x%lx -> 0x%lx top=0x%lx\n",
                        (unsigned)st, (unsigned long)cif,
                        (unsigned long)old_base, (unsigned long)old_top,
                        (unsigned long)new_top);
                // Same SIGSEGV guard as the pcall path: if task.spawn touches
                // something unmapped we log and unwind instead of dying.
                volatile int sr = -999;
                volatile bool faulted = false;
                {
                    RedexFaultGuard guard;
                    if (sigsetjmp(g_fault_jmp, 1) == 0) {
                        sr = spawn((lua_State *)sel->L);
                    } else {
                        faulted = true;
                        log_msg("[FAULT] sig=%d addr=0x%lx rip=0x%lx (base+0x%lx) -- task.spawn faulted\n",
                                g_fault_sig, g_fault_addr, g_fault_rip,
                                (unsigned long)(g_fault_rip - g_base));
                    }
                }
                log_msg("[i] task.spawn %s sr=%d; base=0x%lx top=0x%lx\n",
                        faulted ? "FAULTED" : "returned",
                        sr, (unsigned long)*base_ptr,
                        (unsigned long)*(uint64_t *)((char *)sel->L + LS_TOP));
                *base_ptr = old_base;
                if (faulted) {
                    redex_revert_defcaps();
                    *top_ptr = old_top;
                    return;
                }
                // The wrapper body runs asynchronously on the scheduler, so give
                // it a beat and compare the allocator counter -- a jump in
                // global->totalbytes is proof the spawned closure executed.
                probe_sleep();
                {
                    uint64_t tot_after = ld64(sel->g + GS_TOTALBYTES);
                    log_msg("[i] alloc probe: totalbytes %lu -> %lu (%+ld) %s\n",
                            (unsigned long)tot_before, (unsigned long)tot_after,
                            (long)tot_after - (long)tot_before,
                            tot_after != tot_before ? "-- spawned closure ran"
                                                    : "-- no allocation change");
                }
            } else {
                log_msg("[i] method=redex_pcall  pre: status=%u ci=0x%lx top=0x%lx\n",
                        (unsigned)st, (unsigned long)cif, (unsigned long)new_top);
                // Disable native-code dispatch for our freshly loaded Proto: its
                // execdata/exectarget fields (+0x60/+0x68) make luau_precall set
                // LUA_CALLINFO_NATIVE, after which luau_execute calls
                // global->ecb.enter(L, proto) -- NULL in this client -- and jumps
                // to 0.  Zeroing those two fields forces the bytecode interpreter.
                // Safe because this Proto belongs only to our injected chunk.
                if (file_exists("/tmp/redex_clearnative.txt") && g_proto) {
                    uint64_t zero = 0;
                    memcpy((void *)(g_proto + 0x60), &zero, 8);
                    memcpy((void *)(g_proto + 0x68), &zero, 8);
                    log_msg("[i] clearnative: zeroed proto@0x%lx +0x60/+0x68\n",
                            (unsigned long)g_proto);
                }

                // nresults=1 (2 in the two-phase form: the chunk returns
                // thread, resume) so the chunk's first return value lands at
                // old_top and can be inspected below.
                int nres = g_two_phase ? (g_defer_resume ? 1 : 2) : 1;
                int pr = -999;
                RedexFaultGuard guard;
                if (sigsetjmp(g_fault_jmp, 1) == 0) {
                    pr = redex_pcall((lua_State *)sel->L, 0, nres);
                } else {
                    log_msg("[FAULT] sig=%d addr=0x%lx rip=0x%lx (base+0x%lx) -- VM call faulted\n",
                            g_fault_sig, g_fault_addr, g_fault_rip,
                            (unsigned long)(g_fault_rip - g_base));
                    log_msg("        rdi=0x%lx r12=0x%lx rax=0x%lx rdx=0x%lx r10=0x%lx rsi=0x%lx rcx=0x%lx\n",
                            (unsigned long)g_fault_rdi, (unsigned long)g_fault_r12,
                            (unsigned long)g_fault_rax, (unsigned long)g_fault_rdx,
                            (unsigned long)g_fault_r10, (unsigned long)g_fault_rsi,
                            (unsigned long)g_fault_rcx);
                    // If r12 is one of the two interpreter dispatch tables, the
                    // NULL slot index is the opcode byte the VM tried to run.
                    unsigned long tblB = g_base + 0x725ae10, tblA = g_base + 0x725a610;
                    if (g_fault_r12 == tblB || g_fault_r12 == tblA) {
                        long idx = (long)(g_fault_rdi - g_fault_r12) / 8;
                        log_msg("        dispatch: table %c base=0x%lx index=%ld (r10/pc=0x%lx)\n",
                                g_fault_r12 == tblB ? 'B' : 'A',
                                (unsigned long)g_fault_r12, idx,
                                (unsigned long)g_fault_r10);
                    }
                    redex_revert_defcaps();
                    *top_ptr = old_top;
                    return;
                }
                log_msg("[i] redex_pcall ret=%d  post: status=%u ci=0x%lx top=0x%lx\n",
                        pr,
                        (unsigned)*(volatile unsigned char *)((char *)sel->L + 3),
                        (unsigned long)*(volatile uint64_t *)((char *)sel->L + LS_CI),
                        (unsigned long)*top_ptr);
                // ---- two-phase dispatch on the payload coroutine ----------
                // Phase A only BUILT the coroutine (coroutine.create); the
                // payload has not run yet.  Raise + widen caps on that
                // coroutine's own lua_State (a scheduler-spawned body lands on a
                // state we cannot reach) and then let it run.
                //
                // Default: the wrapper already handed the resume to task.defer,
                // so the payload runs on the ENGINE's scheduler thread, which
                // owns the DataModel lock.  Driving the resume ourselves from
                // this hijacked thread makes the first DataModel touch abort the
                // process with "RBXCRASH: DM Lock Violation".
                //
                // /tmp/redex_cresume.txt: wrapper returns coroutine.resume and we
                // swap the two returned slots into a [func][arg] frame and
                // dispatch it through luaD_pcall (hijacked thread; DataModel
                // access then aborts).
                if (g_two_phase) {
                    if (pr != 0) {
                        log_msg("[i] two-phase: phase A failed (pr=%d) - payload never created\n",
                                pr);
                    } else {
                        unsigned char *tv2 = (unsigned char *)old_top;
                        unsigned long vv0, vv1, vv2, vv3;
                        unsigned int tt0, tt2;
                        memcpy(&vv0, tv2 + 0, 8);  memcpy(&vv1, tv2 + 8, 8);
                        memcpy(&tt0, tv2 + 0xc, 4);
                        memcpy(&vv2, tv2 + 16, 8); memcpy(&vv3, tv2 + 24, 8);
                        memcpy(&tt2, tv2 + 0x1c, 4);
                        log_msg("[i] two-phase: slot0=0x%lx tag=%u (%s)  slot1=0x%lx tag=%u (%s)\n",
                                vv0, tt0, tag_name(tt0), vv2, tt2, tag_name(tt2));
                        bool slots_ok = (tt0 == 10 /* LUA_TTHREAD */ && vv0 > 0x10000);
                        if (slots_ok && !g_defer_resume)
                            slots_ok = (tt2 == 8 /* LUA_TFUNCTION */ && vv2 > 0x10000);
                        if (!slots_ok) {
                            log_msg("[i] two-phase: slots are not (thread, resume) - "
                                    "payload NOT executed\n");
                        } else {
                            if (!g_defer_resume) {
                                // [thread][resume] -> [resume][thread] == a call
                                // frame.  redex_pcall(L, nargs=1, ...) computes
                                // func = top - 32 = old_top.
                                memcpy(tv2 + 0,  &vv2, 8); memcpy(tv2 + 8,  &vv3, 8);
                                memcpy(tv2 + 16, &vv0, 8); memcpy(tv2 + 24, &vv1, 8);
                            }

                            uint64_t co = (uint64_t)vv0;
                            uint64_t ud0 = redex_read_u64(co + LUA_STATE_USERDATA);
                            uint64_t ex0 = redex_read_u64(co + LUA_STATE_EXTRA);
                            log_msg("[i] two-phase: co=0x%lx  +0x48(identity obj)=0x%lx  "
                                    "+0x28(extra)=0x%lx\n",
                                    (unsigned long)co, (unsigned long)ud0,
                                    (unsigned long)ex0);

                            long t0 = redex_now_ms();

                            // PRIME (opt-in, /tmp/redex_prime.txt, C-driven form
                            // only): the wrapper then opens with
                            // coroutine.yield(), so this resume runs only the
                            // engine's thread-entry code and then parks.  A fresh
                            // lua_State can have L+0x48 == NULL until it is first
                            // entered.  NOT needed for the capability mask (that
                            // is (ctx[+0x30] | ~0xff) & *(L+0x28)+0x80 &
                            // proto[+0x38]) and NOT needed for printidentity
                            // (ctx[+0x00]), so it is OFF by default.
                            if (g_prime && !g_defer_resume) {
                                *top_ptr = (char *)old_top + 32;
                                int cr1 = -999;
                                if (sigsetjmp(g_fault_jmp, 1) == 0) {
                                    cr1 = redex_pcall((lua_State *)sel->L, 1, 0);
                                } else {
                                    log_msg("[FAULT] sig=%d addr=0x%lx rip=0x%lx (base+0x%lx) -- prime resume faulted\n",
                                            g_fault_sig, g_fault_addr,
                                            (unsigned long)g_fault_rip,
                                            (unsigned long)(g_fault_rip - g_base));
                                    cr1 = -666;
                                }
                                uint64_t ud1 = redex_read_u64(co + LUA_STATE_USERDATA);
                                log_msg("[i] two-phase prime: cr=%d t=%ldms "
                                        "+0x48 was 0x%lx now 0x%lx%s\n",
                                        cr1, redex_now_ms() - t0,
                                        (unsigned long)ud0, (unsigned long)ud1,
                                        ud1 != ud0 ? "  <-- materialised" : "");
                            }

                            // Raise identity 8 + caps ~0 on the coroutine's own
                            // lua_State.  The caps write is the part that
                            // matters; the identity write only helps if +0x48
                            // really is an identity object (it is for the main
                            // state, it is not for a coroutine).  Either way we
                            // still resume.
                            int raised = redex_raise_thread(co, 8, "coroutine identity",
                                                             (uint64_t)sel->L);
                            long t1 = redex_now_ms();
                            log_msg("[i] two-phase: raise=%d after %ldms\n",
                                    raised, t1 - t0);

                            if (g_defer_resume) {
                                // The wrapper already queued
                                // task.defer(coroutine.resume(th)); it will run
                                // on the engine's scheduler thread after this
                                // injection returns.  Nothing more to do here.
                                log_msg("[i] two-phase: payload coroutine 0x%lx handed to "
                                        "task.defer (engine thread); total %ldms\n",
                                        (unsigned long)co, redex_now_ms() - t0);
                            } else {
                            // REAL RUN.
                            *top_ptr = (char *)old_top + 32;
                            int cr = -999;
                            if (sigsetjmp(g_fault_jmp, 1) == 0) {
                                cr = redex_pcall((lua_State *)sel->L, 1, 0);
                            } else {
                                log_msg("[FAULT] sig=%d addr=0x%lx rip=0x%lx (base+0x%lx) -- coroutine.resume faulted\n",
                                        g_fault_sig, g_fault_addr,
                                        (unsigned long)g_fault_rip,
                                        (unsigned long)(g_fault_rip - g_base));
                                cr = -666;
                            }
                            log_msg("[i] two-phase resume: cr=%d  top=0x%lx  took %ldms (total %ldms)\n",
                                    cr, (unsigned long)*top_ptr,
                                    redex_now_ms() - t1, redex_now_ms() - t0);
                            }
                        }
                    }
                    *top_ptr = old_top;
                }
                // ---- read-only capture of caps_setup's obj --------------
                // caps_setup() (base+0x275a0f0) records its first argument in
                // ctx+0x20 and the computed mask in ctx+0x30.  The payload has
                // just exercised the gate, so read those back.  Pure reads:
                // nothing here can disturb the running client.
                if (file_exists("/tmp/redex_caps.txt")) {
                    typedef void *(*getctx_t)(void *);
                    getctx_t getctx = (getctx_t)(g_base + 0x29ebe40);
                    void *ctx = getctx((void *)(g_base + 0x7699fd0));
                    if (ctx) {
                        uint64_t obj20 = *(volatile uint64_t *)((char *)ctx + 0x20);
                        uint64_t c30 = *(volatile uint64_t *)((char *)ctx + 0x30);
                        log_msg("[caps] after-run ctx=%p ctx+0x20 obj=0x%lx ctx+0x30=0x%lx\n",
                                ctx, (unsigned long)obj20, (unsigned long)c30);
                        if (obj20 > 0x10000000ULL) {
                            uint64_t p28 = *(volatile uint64_t *)(obj20 + 0x28);
                            log_msg("[caps] obj+0x28=0x%lx\n", (unsigned long)p28);
                            if (p28 > 0x10000000ULL) {
                                uint64_t m = *(volatile uint64_t *)(p28 + 0x80);
                                log_msg("[caps] *(*(obj+0x28)+0x80)=0x%lx\n",
                                        (unsigned long)m);
                                // revert the grant as soon as the payload is
                                // done, so the process never runs long with a
                                // widened global capability mask.
                                if (file_exists("/tmp/redex_capswrite.txt") &&
                                    file_exists("/tmp/redex_nowrap.txt") &&
                                    !file_exists("/tmp/redex_capskeep.txt")) {
                                    *(volatile uint64_t *)(p28 + 0x80) = 0;
                                    *(volatile uint64_t *)(g_base + 0x743d078) = 0;
                                    log_msg("[caps] reverted field+default to 0\n");
                                }
                            }
                        }
                    }
                }
                // dump the first result slot (if any) before restoring
                unsigned char *tv = (unsigned char *)old_top;
                unsigned long r0, r1;
                unsigned int rtag;
                memcpy(&r0, tv + 0, 8);
                memcpy(&r1, tv + 8, 8);
                memcpy(&rtag, tv + 0xc, 4);
                log_msg("[i] result@old_top: %016lx %016lx tag=%u (%s)\n",
                        r0, r1, rtag, tag_name(rtag));
                // TString: length @+0x14, chars @+0x18 (verified against the
                // engine's own error strings).  Handy for reading pcall errors.
                if (rtag == 6 && r0) {
                    const char *so = (const char *)(uintptr_t)r0;
                    int slen = *(const int *)(so + 0x14);
                    if (slen > 0 && slen < 1024)
                        log_msg("[i] string: %.*s\n", slen, so + 0x18);
                }
                {
                    // Give any spawned/queued work a beat before measuring.
                    probe_sleep();
                    uint64_t tot_after = ld64(sel->g + GS_TOTALBYTES);
                    log_msg("[i] alloc probe: totalbytes %lu -> %lu (%+ld) [pcall, sync]\n",
                            (unsigned long)tot_before, (unsigned long)tot_after,
                            (long)tot_after - (long)tot_before);
                }
            }
        } else {
            log_msg("[warn] nothing on stack; not running\n");
        }
    } else {
        log_msg("[i] load-only; run via /tmp/redex_run or /tmp/redex_mode.txt=run\n");
    }

    redex_log_sec("post-run", sel->L);
    redex_revert_defcaps();
    *top_ptr = old_top;
    log_msg("[i] top restored\n");
}

// ---------------------------------------------------------------------------
//  NOTE: the loader is *not* started from a constructor in this translation
//  unit any more.
//
//  redex_load() calls Luau::compile(), which walks FValue/FInt/FFlag globals
//  that Luau populates from C++ dynamic initializers.  A constructor living in
//  this object runs FIRST (this object is the first thing on the link line),
//  i.e. *before* those Luau initializers, so the parse ran on a half-built
//  runtime and rejected valid scripts with a bogus
//
//      :12: Expected <eof>, got 'local'
//
//  (or crashed outright).  That is exactly the "recursion=0" case seen in the
//  log: the FInt reads 0 because its initializer had not run yet.
//
//  The startup hook therefore lives in redex_entry.cpp, which the Makefile
//  links LAST so its constructor is the final entry in .init_array and only
//  runs after every Luau initializer.  When the injector instead resolves
//  redex_load() itself (dlsym after dlopen()) the ordering is safe too, because
//  dlopen() has already run all initializers by then.
// ---------------------------------------------------------------------------
