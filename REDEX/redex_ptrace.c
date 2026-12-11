// redex_ptrace.c -- fast ptrace injector for the RedEx bytecode loader
//
// Replaces the gdb-based injector (redex_inject.sh) with one small helper:
// attach, hand the client a fresh copy of the loader .so through dlopen(),
// restore every register and detach.  No gdb startup, no inferior symbol
// loading -- a few milliseconds instead of seconds.
//
//   ./redex_inject_fast [PID] [loader.so]
//
// With no PID it scans /proc for the client (same rule as redex_inject.sh).
//
// How it stays safe (no crash in the live client):
//  * No byte of the target's code is ever modified.  There is no int3 in a
//    shared page, so no other thread can trip over our patch.
//  * A private RWX scratch page is created by injecting an mmap() *syscall*
//    (PTRACE_SYSCALL, no "return" problem), and used for the argument string
//    plus a single int3 that only our own page contains.
//  * Every register -- RIP, RSP, RAX and the argument registers -- is saved
//    with PTRACE_GETREGS and written back verbatim, so the hijacked thread
//    resumes exactly where it was (including a syscall that was in flight,
//    which the kernel restarts).
//  * The scratch page is munmap()ed and the temporary .so copy unlinked
//    before detaching.
//  * Every wait has a hard timeout.  SIGALRM is installed WITHOUT SA_RESTART:
//    with it, waitpid() was silently restarted, so a hopeless injection hung
//    forever and left the client's thread ptraced -- its watchdog then
//    restarted the process.  That, not the injection, was what killed the
//    client.  On any failure the registers are restored and the thread is
//    detached, so the client is always left running.
//  * The call is made on a thread executing userspace code (state 'R').  A
//    thread parked in a blocking syscall has its RIP rewound by the kernel on
//    resume, so a call injected there silently never runs; such a thread is
//    skipped (main thread last) and the whole sweep is time-bounded.
//
// The loader's constructor runs from dlopen() and reads /tmp/redex_* exactly
// as it does under gdb, so the rest of the pipeline is unchanged.
//
// Build:  gcc -O2 -Wall -o redex_inject_fast redex_ptrace.c -ldl
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <signal.h>
#include <fcntl.h>
#include <stddef.h>
#include <time.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/time.h>
#include <sys/user.h>
#include <sys/uio.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <dlfcn.h>

/* ---------------------------------------------------------------- helpers */

static void warn_errno(const char *m) { fprintf(stderr, "[-] %s: %s\n", m, strerror(errno)); }

static double now_s(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

static volatile sig_atomic_t g_timed_out;
static void on_alarm(int sig) { (void)sig; g_timed_out = 1; }

/* Install the handler the right way.  BUG (fixed): signal() sets SA_RESTART,
   so when SIGALRM fired, waitpid() was transparently restarted -- the timeout
   never triggered.  A call whose injected RIP the kernel had rewound (syscall
   restart) therefore hung forever, and worse: we never detached, so the
   client's thread stayed ptraced and its watchdog restarted the process.
   Without SA_RESTART, EINTR actually reaches us and we can bail out cleanly. */
static void install_alarm(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_alarm;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;                       /* deliberately NOT SA_RESTART */
    sigaction(SIGALRM, &sa, NULL);
}

/* waitpid() with a hard timeout so a wedged/never-returning call cannot hang.
   Uses setitimer(ITIMER_REAL) rather than alarm() so the timeout has
   millisecond resolution: a failed redirect really is detected in ~150 ms
   instead of burning a whole second (the GUI re-injects in a hot loop, and a
   parked main thread used to cost 1 s before falling back to gdb). */
static int wait_stop(pid_t pid, int *status, int ms)
{
    g_timed_out = 0;
    struct itimerval it, off;
    memset(&it, 0, sizeof it);
    memset(&off, 0, sizeof off);
    it.it_value.tv_sec  = ms / 1000;
    it.it_value.tv_usec = (ms % 1000) * 1000;
    if (it.it_value.tv_sec == 0 && it.it_value.tv_usec == 0)
        it.it_value.tv_usec = 1;
    setitimer(ITIMER_REAL, &it, NULL);
    pid_t w;
    do { w = waitpid(pid, status, 0); }
    while (w < 0 && errno == EINTR && !g_timed_out);
    setitimer(ITIMER_REAL, &off, NULL);
    if (w < 0) return -1;
    if (g_timed_out) { errno = ETIMEDOUT; return -1; }
    return 0;
}

/* Wait for a stop whose stop-signal matches `want` under `mask`, resuming
   every other signal stop.  The client is heavily threaded and delivers
   signals while our call is in flight; taking one of those as completion
   handed back a bogus result.  With PTRACE_O_TRACESYSGOOD syscall stops
   report 0x85 and our int3 a plain 0x05, so they are distinguishable.
   want/mask: 0x80/0x80 = syscall stop, 5/0xff = our int3.
   `ms` is a TOTAL budget in milliseconds, not per-stop -- otherwise a stream
   of signal stops could keep us spinning forever. */
static int wait_stop_if(pid_t pid, int *status, int ms, int want, int mask)
{
    double deadline = now_s() + (double)ms / 1000.0;
    for (;;) {
        double left = deadline - now_s();
        if (left <= 0) { errno = ETIMEDOUT; return -1; }
        int s = (int)(left * 1000.0 + 0.999);
        if (s < 1) s = 1;
        if (wait_stop(pid, status, s) < 0) return -1;
        if (!WIFSTOPPED(*status)) return -1;
        if ((WSTOPSIG(*status) & mask) == want) return 0;
        if (ptrace(PTRACE_CONT, pid, 0, 0) < 0) return -1;
    }
}

/* first r-x mapping whose path contains `needle` (base + end) */
static int find_map(pid_t pid, const char *needle, uint64_t *base, uint64_t *end)
{
    char path[64], line[512];
    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, needle)) continue;
        unsigned long a, b;
        char perm[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perm) != 3) continue;
        if (perm[0] != 'r' || perm[2] != 'x') continue;   /* need executable text */
        *base = a; *end = b;
        found = 1;
        break;
    }
    fclose(f);
    return found ? 0 : -1;
}

/* address of `name` in our own process, plus the library that holds it */
static uint64_t local_sym(const char *name, char *libpath, size_t libpath_sz)
{
    void *p = dlsym(RTLD_DEFAULT, name);
    Dl_info info;
    if (!p || !dladdr(p, &info)) return 0;
    if (libpath && libpath_sz) {
        libpath[0] = 0;
        if (info.dli_fname) {
            const char *slash = strrchr(info.dli_fname, '/');
            snprintf(libpath, libpath_sz, "%s", slash ? slash + 1 : info.dli_fname);
        }
    }
    return (uint64_t)p;
}

static uint64_t local_base_of(const char *libfile)
{
    char line[512];
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 0;
    uint64_t base = 0;
    while (fgets(line, sizeof line, f)) {
        if (!strstr(line, libfile)) continue;
        unsigned long a, b; char perm[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perm) != 3) continue;
        if (perm[0] != 'r' || perm[2] != 'x') continue;
        base = a; break;
    }
    fclose(f);
    return base;
}

/* ----------------------------------------------------- target memory r/w */

/* process_vm_writev/readv is just a copy_from/to_user on the target and
   needs no ptrace stop; fall back to PEEK/POKE if it is unavailable.     */
static ssize_t vm_write(pid_t pid, uint64_t addr, const void *buf, size_t len)
{
    struct iovec local = { (void *)buf, len }, remote = { (void *)addr, len };
    ssize_t n = process_vm_writev(pid, &local, 1, &remote, 1, 0);
    if (n >= 0) return n;
    const unsigned char *p = (const unsigned char *)buf;
    size_t off = 0;
    for (; off < len; off += sizeof(long)) {
        long word = 0;
        size_t chunk = len - off < sizeof(long) ? len - off : sizeof(long);
        memcpy(&word, p + off, chunk);
        if (ptrace(PTRACE_POKEDATA, pid, addr + off, word) < 0) return -1;
    }
    return (ssize_t)len;
}

static ssize_t vm_read(pid_t pid, uint64_t addr, void *buf, size_t len)
{
    struct iovec local = { buf, len }, remote = { (void *)addr, len };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n >= 0) return n;
    unsigned char *p = (unsigned char *)buf;
    size_t off = 0;
    for (; off < len; off += sizeof(long)) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, addr + off, 0);
        if (errno) return -1;
        size_t chunk = len - off < sizeof(long) ? len - off : sizeof(long);
        memcpy(p + off, &word, chunk);
    }
    return (ssize_t)len;
}

/* ------------------------------------------------- raw syscall injection */

/* Find a `syscall` opcode (0f 05) in the target's text so we can park RIP
   there and change RAX/RDI/... to perform an arbitrary kernel call.      */
static uint64_t find_syscall_insn(pid_t pid, uint64_t base, uint64_t end)
{
    size_t want = (size_t)(end - base);
    if (want > 0x200000) want = 0x200000;          /* first 2 MiB is plenty */
    unsigned char *buf = malloc(want);
    if (!buf) return 0;
    uint64_t found = 0;
    if (vm_read(pid, base, buf, want) == (ssize_t)want) {
        for (size_t i = 0; i + 1 < want; i++) {
            if (buf[i] == 0x0f && buf[i + 1] == 0x05) { found = base + i; break; }
        }
    }
    free(buf);
    return found;
}

/* Run one syscall in the target and restore its registers afterwards. */
static long do_syscall(pid_t pid, uint64_t insn, long nr,
                       uint64_t a1, uint64_t a2, uint64_t a3,
                       uint64_t a4, uint64_t a5)
{
    struct user_regs_struct saved, r;
    int st;
    if (ptrace(PTRACE_GETREGS, pid, 0, &saved) < 0) return -1;
    r = saved;
    r.rip = insn;
    r.rax = (unsigned long)nr;
    r.rdi = a1; r.rsi = a2; r.rdx = a3; r.r10 = a4; r.r8 = a5; r.r9 = 0;
    if (ptrace(PTRACE_SETREGS, pid, 0, &r) < 0) return -1;

    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) goto fail;
    if (wait_stop_if(pid, &st, 3000, 0x80, 0x80) < 0) goto fail;   /* enter */
    if (ptrace(PTRACE_SYSCALL, pid, 0, 0) < 0) goto fail;
    if (wait_stop_if(pid, &st, 3000, 0x80, 0x80) < 0) goto fail;    /* exit  */

    long ret = -1;
    if (ptrace(PTRACE_GETREGS, pid, 0, &r) == 0) ret = (long)r.rax;
    ptrace(PTRACE_SETREGS, pid, 0, &saved);
    return ret;

fail:
    ptrace(PTRACE_SETREGS, pid, 0, &saved);
    return -1;
}

/* ------------------------------------------------------- function call */

/* Scratch page (set once in main).  +0x740 stub  +0x7f0 "call started" flag
   +0x800 int3 return trap. */
static uint64_t g_page;

/* Stub the hijacked thread runs first: record that the call has begun, then
   jump to the real function.  This is what makes aborting *safe*.  If the
   kernel rewound RIP (the thread was parked in a syscall) the stub never runs
   and the flag stays 0, so we know nothing was started and can restore the
   registers and retry elsewhere.  If the flag is 1 the call is in flight and
   must NOT be torn down -- doing that mid-dlopen is what crashed the client. */
static void write_stub(pid_t pid, uint64_t fn)
{
    unsigned char b[32];
    int n = 0;
    uint64_t flag = g_page + 0x7f0;
    b[n++] = 0x48; b[n++] = 0xB8;                  /* mov rax, flag */
    memcpy(b + n, &flag, 8); n += 8;
    b[n++] = 0xC6; b[n++] = 0x00; b[n++] = 0x01;   /* mov byte [rax], 1 */
    b[n++] = 0x48; b[n++] = 0xB8;                  /* mov rax, fn */
    memcpy(b + n, &fn, 8); n += 8;
    b[n++] = 0xFF; b[n++] = 0xE0;                  /* jmp rax */
    vm_write(pid, g_page + 0x740, b, n);
}

/* Call fn(a1,a2,a3) in the target.  The return address is an int3 placed on
   our private scratch page, so the call ends on a trap we fully control.  */
static long call_fn(pid_t pid, uint64_t fn, uint64_t a1, uint64_t a2,
                    uint64_t a3, uint64_t trap)
{
    struct user_regs_struct saved, r;
    int st;
    if (ptrace(PTRACE_GETREGS, pid, 0, &saved) < 0) return -1;

    /* Emulate a real `call`: at function entry RSP must be 16-byte aligned
       *minus 8*, otherwise the callee's aligned SSE spills (movaps) fault.
       A stack pointer interrupted at an arbitrary instruction does not
       guarantee that -- and a fault inside dlopen is caught by the client's
       own crash handler, which feedback-loops the game into a restart.
       This was the intermittent "dlopen returned -1 and the client is gone"
       failure.                                                              */
    uint64_t rsp = (saved.rsp - 0x80) & ~(uint64_t)0xf;
    rsp -= 8;
    uint64_t ret = trap;
    if (vm_write(pid, rsp, &ret, sizeof ret) != (ssize_t)sizeof ret) return -1;

    unsigned char zero = 0;
    vm_write(pid, g_page + 0x7f0, &zero, 1);       /* clear "started" */
    write_stub(pid, fn);

    r = saved;
    r.rip = g_page + 0x740;
    r.rdi = a1; r.rsi = a2; r.rdx = a3;
    r.rsp = rsp;
    if (ptrace(PTRACE_SETREGS, pid, 0, &r) < 0) return -1;

    if (ptrace(PTRACE_CONT, pid, 0, 0) < 0) goto fail;
    /* Total budget for the call.  A thread parked in a blocking syscall gets
       its RIP rewound by the kernel on resume, so the injected call never
       starts and we reach this timeout; it is generous enough for a real
       loader run (fast path a few ms, in-target scan ~1.8 s) but short enough
       that retrying on another thread stays quick. */
    for (int round = 0; round < 25; round++) {         /* hard cap ~120 s */
        /* First probe is short: if the redirect took effect the stub runs
           within microseconds, so 150 ms is ample.  A rewound RIP never runs
           it, and failing fast keeps the gdb fallback snappy.  Once the stub
           has run the call is real and we wait in 5 s steps (never aborting a
           call in flight -- that corrupted the client). */
        int t_ms = (round == 0) ? 150 : 5000;
        if (wait_stop_if(pid, &st, t_ms, 5, 0xff) == 0) { /* our int3: done */
            long res = -1;
            if (ptrace(PTRACE_GETREGS, pid, 0, &r) == 0) res = (long)r.rax;
            ptrace(PTRACE_SETREGS, pid, 0, &saved);      /* exact resume */
            return res;
        }
        /* Timeout or a fatal wait error.  Only abort when the stub never ran:
           if it did, the function is still executing, and tearing it down
           mid-dlopen is exactly what corrupted the client. */
        unsigned char started = 0;
        if (vm_read(pid, g_page + 0x7f0, &started, 1) != 1 || !started)
            goto fail;
    }
    goto fail;        /* still running after ~120 s: bail out cleanly */

fail:
    ptrace(PTRACE_SETREGS, pid, 0, &saved);
    return -1;
}

/* Which thread should we redirect?  The kernel rewinds RIP when a task that
   was stopped inside a syscall is resumed (the syscall restarts), so an
   injected call on such a thread silently never runs.  A thread executing
   user code has state 'R'; those are tried first, the main thread last.  The
   order only biases the choice -- every candidate is still attempted.
   Currently unused (we force the main thread in main -- see the comment there),
   kept for the freeze-all experiments. */
__attribute__((unused))
static int list_threads(pid_t pid, pid_t *out, int max)
{
    char dir[64];
    snprintf(dir, sizeof dir, "/proc/%d/task", (int)pid);
    DIR *d = opendir(dir);
    if (!d) return 0;

    pid_t run[64], other[64];
    int nr = 0, no = 0;
    struct dirent *e;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        pid_t t = (pid_t)atoi(e->d_name);
        char sp[80];
        snprintf(sp, sizeof sp, "/proc/%d/task/%d/stat", (int)pid, (int)t);
        FILE *f = fopen(sp, "r");
        if (!f) continue;
        char line[512];
        int isR = 0;
        if (fgets(line, sizeof line, f)) {
            char *p = strrchr(line, ')');           /* state follows "comm)" */
            if (p && p[1] == ' ' && p[2] == 'R') isR = 1;
        }
        fclose(f);
        if (isR) { if (nr < 64) run[nr++] = t; }
        else     { if (no < 64) other[no++] = t; }
    }
    closedir(d);

    int n = 0;
    /* Userspace-running threads first (main thread ahead of its peers): those
       are the ones whose RIP the kernel will not rewind.  Blocked threads,
       main last, remain as a fallback. */
    for (int i = 0; i < nr && n < max; i++) if (run[i] == pid) out[n++] = run[i];
    for (int i = 0; i < nr && n < max; i++) if (run[i] != pid) out[n++] = run[i];
    for (int i = 0; i < no && n < max; i++) if (other[i] == pid) out[n++] = other[i];
    for (int i = 0; i < no && n < max; i++) if (other[i] != pid) out[n++] = other[i];
    return n;
}

/* Run the load sequence on one attached thread.  Returns 0 when every call
   reached the trap (the work really ran) and -1 when our call machinery
   failed -- almost always because the thread was parked in a syscall and the
   kernel rewound RIP, so nothing we injected executed.  On -1 the caller
   detaches and tries the next thread. */
static int load_on_thread(pid_t tid, long page, uint64_t dlopen_target,
                          uint64_t dlsym_target, uint64_t trap,
                          int *reused_out, long *handle_out)
{
    long handle = 0;

    /* 1) Is this exact build already loaded?  RTLD_NOW|RTLD_NOLOAD answers
       without mapping a second copy.  -1 here is *our* machinery failing and
       must never be read as "not loaded": falling through to a plain dlopen
       would return the existing handle WITHOUT running the constructor, a
       silent no-op that executes nothing. */
    if (dlsym_target) {
        handle = call_fn(tid, dlopen_target, (uint64_t)page, 2 | 4, 0, trap);
        if (handle == -1) return -1;
        if (handle > 0) {
            /* Already mapped: the constructor will not run again, so call the
               exported entry point ourselves (redex_load() is re-entrant). */
            long entry = call_fn(tid, dlsym_target, (uint64_t)handle,
                                 (uint64_t)page + 0x200, 0, trap);
            if (entry <= 0) return -1;
            call_fn(tid, entry, 0, 0, 0, trap);
            *reused_out = 1;
            *handle_out = handle;
            return 0;
        }
    }

    /* 2) Fresh load: dlopen() runs bytecode_loader_v2_init() -> redex_load(). */
    handle = call_fn(tid, dlopen_target, (uint64_t)page, 2 /* RTLD_NOW */, 0, trap);
    if (handle <= 0) return -1;
    *reused_out = 0;
    *handle_out = handle;
    return 0;
}

/* ------------------------------------------------- read-only state scan */
/* Same candidate rule as the loader, but executed from *outside* the target
   with process_vm_readv.  Nothing is stopped and no thread is hijacked, so a
   scan can no longer stall the client's render thread (stalling it for the
   ~1.8 s the in-target scan takes was what pushed it into a Vulkan
   swapchain failure loop / crash).  Output feeds /tmp/redex_l.txt, after
   which every injection takes the loader's 2 ms fast path. */
typedef struct { uint64_t start, end; int w, x, roblox; } Reg;

static Reg  g_regs[4096];
static int  g_nregs;

static void load_regs(pid_t pid)
{
    char path[64], line[600];
    snprintf(path, sizeof path, "/proc/%d/maps", (int)pid);
    FILE *f = fopen(path, "r");
    g_nregs = 0;
    if (!f) return;
    while (fgets(line, sizeof line, f) && g_nregs < (int)(sizeof g_regs / sizeof g_regs[0])) {
        unsigned long a, b;
        char perm[8] = {0};
        if (sscanf(line, "%lx-%lx %7s", &a, &b, perm) != 3) continue;
        Reg *r = &g_regs[g_nregs++];
        r->start = a; r->end = b;
        r->w = perm[1] == 'w';
        r->x = perm[2] == 'x';
        r->roblox = strstr(line, "libroblox.so") != NULL;
    }
    fclose(f);
}

static const Reg *reg_of(uint64_t a)
{
    for (int i = 0; i < g_nregs; i++)
        if (a >= g_regs[i].start && a < g_regs[i].end) return &g_regs[i];
    return NULL;
}

static int rd64(pid_t pid, uint64_t a, uint64_t *v)
{
    return vm_read(pid, a, v, 8) == 8;
}

/* mirrors validate() in bytecode_loader_v2.cpp */
static int scan_validate(pid_t pid, uint64_t L, uint64_t *tot)
{
    const Reg *r;
    uint64_t g, alloc, t, th, mt, base, top;
    if (L < 0x1000) return 0;
    if (!(r = reg_of(L)) || !reg_of(L + 0x3ff)) return 0;
    if (!rd64(pid, L + 0x68, &g) || g != L + 0x90) return 0;      /* LS_GLOBAL */
    if (!reg_of(g) || !reg_of(g + 0x2ff)) return 0;
    if (!rd64(pid, g + 0x28, &alloc)) return 0;                   /* GS_ALLOCATOR */
    if (!(r = reg_of(alloc)) || !r->x || !r->roblox) return 0;
    if (!rd64(pid, g + 0x18, &t) || !rd64(pid, g + 0x10, &th)) return 0;
    if (!rd64(pid, g + 0x2e8, &mt)) return 0;                     /* GS_MAINTHREAD */
    if (t == 0 || t > 0x100000000ULL || th == 0 || th > 0x100000000ULL) return 0;
    if (mt != L) return 0;
    if (!rd64(pid, L + 0x60, &base) || !rd64(pid, L + 0x70, &top)) return 0;
    if (!reg_of(base) || !reg_of(top)) return 0;
    uint64_t d = base > top ? base - top : top - base;
    if (d > 0x100000) return 0;
    *tot = t;
    return 1;
}

static int scan_states(pid_t pid, uint64_t *Ls, uint64_t *tots, int maxout)
{
    load_regs(pid);
    int n = 0;
    const size_t CH = 8u << 20;
    unsigned char *buf = malloc(CH);
    if (!buf) return 0;
    for (int i = 0; i < g_nregs; i++) {
        if (!g_regs[i].w) continue;
        uint64_t size = g_regs[i].end - g_regs[i].start;
        for (uint64_t off = 0; off < size; off += CH) {
            size_t want = (size_t)(size - off < CH ? size - off : CH);
            if (want < 8) break;
            ssize_t got = vm_read(pid, g_regs[i].start + off, buf, want);
            if (got < 8) continue;
            size_t words = (size_t)got / 8;
            const uint64_t *q = (const uint64_t *)buf;
            for (size_t k = 0; k < words; k++) {
                uint64_t m = g_regs[i].start + off + k * 8;
                if (q[k] != m + 0x28) continue;         /* lua_State self-ptr */
                uint64_t L = m - 0x68, tot = 0;
                if (!scan_validate(pid, L, &tot)) continue;
                int dup = 0;
                for (int j = 0; j < n; j++) if (Ls[j] == L) { dup = 1; break; }
                if (dup) continue;
                if (n < maxout) { Ls[n] = L; tots[n] = tot; n++; }
            }
        }
    }
    free(buf);
    return n;
}

/* If no L is configured, automatically pick the game DataModel state instead of
   falling back to LuaApp.  The second largest main state is almost always the
   game (first is LuaApp). */
static uint64_t pick_auto_game_l(pid_t pid)
{
    uint64_t Ls[64], ts[64];
    int n = scan_states(pid, Ls, ts, 64);
    if (n <= 0) return 0;
    struct Pair { int idx; uint64_t tot; } a[64];
    for (int i = 0; i < n; i++) { a[i].idx = i; a[i].tot = ts[i]; }
    for (int i = 0; i < n; i++) {
        for (int j = i + 1; j < n; j++) {
            if (a[j].tot > a[i].tot) {
                struct Pair t = a[i]; a[i] = a[j]; a[j] = t;
            }
        }
    }
    int pick = (n >= 2) ? 1 : 0;
    return Ls[a[pick].idx];
}

/* --------------------------------------------------------------- main */

static pid_t find_client(void)
{
    /* same rule as redex_inject.sh: the process mapping libroblox.so.
       Walk /proc directly -- PIDs go far past 511 on this box, so a plain
       numeric range misses the client and reported "no running client". */
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *e;
    pid_t found = 0;
    while ((e = readdir(d))) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9') continue;
        pid_t p = (pid_t)atoi(e->d_name);
        if (p <= 0) continue;
        char path[64];
        snprintf(path, sizeof path, "/proc/%d/maps", (int)p);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char line[512];
        int hit = 0;
        while (fgets(line, sizeof line, f)) { if (strstr(line, "libroblox.so")) { hit = 1; break; } }
        fclose(f);
        if (hit) { found = p; break; }
    }
    closedir(d);
    return found;
}

int main(int argc, char **argv)
{
    install_alarm();

    pid_t pid = 0;
    const char *so_arg = NULL;
    int scan_only = 0, set_idx = -1, logcheck = 1;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--scan")) { scan_only = 1; continue; }
        if (!strcmp(argv[i], "--set") && i + 1 < argc) { set_idx = atoi(argv[++i]); continue; }
        if (!strcmp(argv[i], "--no-logcheck")) { logcheck = 0; continue; }
        if (argv[i][0] == '-') continue;
        if (!pid) { pid = (pid_t)atoi(argv[i]); continue; }
        so_arg = argv[i];
    }
    if (!pid) pid = find_client();
    if (!pid) { fprintf(stderr, "[-] no running client found\n"); return 1; }

    /* Auto-pick game DataModel L if /tmp/redex_l.txt is missing or stale. This
       lets GUI "Inject" just work without running --scan first. */
    if (!scan_only) {
        struct stat sl;
        int need_auto = 1;
        if (stat("/tmp/redex_l.txt", &sl) == 0 && sl.st_size > 0) {
            FILE *f = fopen("/tmp/redex_l.txt", "r");
            char buf[64] = {0};
            if (f) {
                if (fgets(buf, sizeof buf, f)) {
                    uint64_t wantv = strtoull(buf, NULL, 0);
                    uint64_t tot = 0;
                    /* Single-address check instead of a full scan: a still-valid
                       L already points at a live lua_State, so there is nothing
                       to search for.  The full scan walks the whole heap (~1.5 s)
                       and used to run on *every* inject, even when the cached
                       value was perfectly good. */
                    load_regs(pid);
                    if (scan_validate(pid, wantv, &tot)) need_auto = 0;
                }
                fclose(f);
            }
        }
        if (need_auto) {
            uint64_t auto_l = pick_auto_game_l(pid);
            if (auto_l) {
                FILE *f = fopen("/tmp/redex_l.txt", "w");
                if (f) { fprintf(f, "0x%llx\n", (unsigned long long)auto_l); fclose(f); }
                printf("[auto] selected DataModel L=0x%llx (written /tmp/redex_l.txt)\n",
                       (unsigned long long)auto_l);
            }
        }
    }

    if (scan_only) {
        /* Read-only, client keeps running.  Numbers match the loader's own
           listing so a "canonical" state (whose LS_GLOBAL self-pointer sits
           in a low, stable region) can be recognised at a glance. */
        uint64_t Ls[64], ts[64];
        int n = scan_states(pid, Ls, ts, 64);
        for (int i = 0; i < n; i++)
            printf("#%d L=0x%llx totalbytes=%llu\n", i,
                   (unsigned long long)Ls[i], (unsigned long long)ts[i]);
        if (set_idx >= 0 && set_idx < n) {
            FILE *f = fopen("/tmp/redex_l.txt", "w");
            if (f) { fprintf(f, "0x%llx\n", (unsigned long long)Ls[set_idx]); fclose(f); }
            printf("[+] /tmp/redex_l.txt = 0x%llx\n", (unsigned long long)Ls[set_idx]);
        }
        printf("[i] %d state(s) in pid %d (client was never stopped)\n", n, (int)pid);
        return n > 0 ? 0 : 1;
    }

    char self[256], so[256];
    ssize_t sl = readlink("/proc/self/exe", self, sizeof self - 1);
    if (sl > 0) {
        self[sl] = 0;
        char *slash = strrchr(self, '/');
        if (slash) *slash = 0;
        snprintf(so, sizeof so, "%s/libbytecode_loader.so", self);
    } else {
        snprintf(so, sizeof so, "libbytecode_loader.so");
    }
    if (so_arg) snprintf(so, sizeof so, "%s", so_arg);

    /* Reuse a single loaded copy.  The file name is derived from the .so
       contents, so a rebuilt loader gets a new path and a fresh load, while an
       unchanged one reuses the image the client already has.  This keeps
       repeated injections at a couple of milliseconds and stops the client
       from accumulating a fresh ~1 MB image on every hit.                  */
    char buf[65536];
    uint64_t h = 1469598103934665603ULL;
    {
        int in = open(so, O_RDONLY);
        if (in < 0) { warn_errno(so); return 1; }
        ssize_t n;
        while ((n = read(in, buf, sizeof buf)) > 0)
            for (ssize_t i = 0; i < n; i++) { h ^= (unsigned char)buf[i]; h *= 1099511628211ULL; }
        close(in);
    }
    char copy[192];
    snprintf(copy, sizeof copy, "/tmp/.redex_loader_%016llx.so", (unsigned long long)h);
    struct stat stt;
    if (stat(copy, &stt) != 0) {                  /* copy once, reuse after */
        int in = open(so, O_RDONLY), out = open(copy, O_WRONLY | O_CREAT | O_TRUNC, 0700);
        if (in < 0 || out < 0) { warn_errno("copy loader"); if (in >= 0) close(in); return 1; }
        ssize_t n;
        while ((n = read(in, buf, sizeof buf)) > 0) { if (write(out, buf, n) != n) break; }
        close(in); close(out);
        chmod(copy, 0700);
    }

    double t_start = now_s(), t_dl = 0;
    if (ptrace(PTRACE_ATTACH, pid, 0, 0) < 0) {
        warn_errno("ptrace attach (yama ptrace_scope? root?)");
        return 1;
    }
    int st;
    if (wait_stop(pid, &st, 5000) < 0) { warn_errno("wait for attach"); ptrace(PTRACE_DETACH, pid, 0, 0); return 1; }
    if (!WIFSTOPPED(st)) { fprintf(stderr, "[-] target not stopped\n"); ptrace(PTRACE_DETACH, pid, 0, 0); return 1; }
    /* Report syscall stops as 0x85 so they can be told apart from our own
       int3 (plain 0x05); without this a stray signal stop is indistinguishable
       from completion and we would read a stale RAX as the result. */
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESYSGOOD) < 0)
        fprintf(stderr, "[warn] PTRACE_O_TRACESYSGOOD unavailable\n");

    /* Resolve dlopen in *our* libc first, then locate the same library in
       the target.  Use the exact basename from dladdr ("libc.so.6") -- a bare
       "libc.so" also matches the client's tiny bundled libc.so stub, which
       does not export dlopen.  Both sides run the same system library, so
       the symbol offset within it is identical.                            */
    char libname[128];
    uint64_t dlopen_local = local_sym("dlopen", libname, sizeof libname);
    if (!dlopen_local || !libname[0]) { fprintf(stderr, "[-] cannot resolve dlopen locally\n"); goto detach_fail; }
    uint64_t dlopen_base = local_base_of(libname);
    if (!dlopen_base) { fprintf(stderr, "[-] cannot find %s in our maps\n", libname); goto detach_fail; }

    uint64_t libc_base = 0, libc_end = 0;
    if (find_map(pid, libname, &libc_base, &libc_end) < 0) {
        fprintf(stderr, "[-] cannot find %s text in target\n", libname);
        goto detach_fail;
    }
    uint64_t insn = find_syscall_insn(pid, libc_base, libc_end);
    if (!insn) { fprintf(stderr, "[-] cannot find syscall opcode in %s\n", libname); goto detach_fail; }
    uint64_t dlopen_target = libc_base + (dlopen_local - dlopen_base);

    /* dlsym() lives in the same libc; it is only needed on the reuse path
       (the constructor already runs redex_load() on a fresh load). */
    char dlsym_lib[128] = {0};
    uint64_t dlsym_local = local_sym("dlsym", dlsym_lib, sizeof dlsym_lib);
    uint64_t dlsym_target = (dlsym_local && strcmp(dlsym_lib, libname) == 0)
                                ? libc_base + (dlsym_local - dlopen_base) : 0;

    /* private RWX scratch page: +0x000 .so path, +0x200 symbol, +0x800 int3 */
    long page = do_syscall(pid, insn, 9 /* mmap */, 0, 0x1000,
                           PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS, (uint64_t)-1);
    if (page <= 0) { fprintf(stderr, "[-] mmap injection failed (%ld)\n", page); goto detach_fail; }

    const char *symname = "redex_load";
    size_t plen = strlen(copy) + 1, slen = strlen(symname) + 1;
    if (vm_write(pid, (uint64_t)page, copy, plen) != (ssize_t)plen ||
        vm_write(pid, (uint64_t)page + 0x200, symname, slen) != (ssize_t)slen) {
        fprintf(stderr, "[-] cannot write strings into target\n");
        goto detach_fail;
    }
    unsigned char trap_byte = 0xcc;
    uint64_t trap = (uint64_t)page + 0x800;
    g_page = (uint64_t)page;                 /* for the stub/flag in call_fn */
    vm_write(pid, trap, &trap_byte, 1);

    struct stat lb;
    if (stat("/tmp/bytecode_loader.log", &lb) != 0) lb.st_size = 0;

    double t_setup = now_s();
    int reused = 0, tried = 0;
    long handle = 0;
    pid_t used_tid = -1;

    /* Candidate threads, userspace-running ones first (see list_threads).
       `pid` is already attached; the others are attached on demand and
       detached again if they do not work out.  Every failure path detaches,
       so a hopeless injection can never leave a thread stopped -- that (not
       the injection itself) is what used to make the client's watchdog
       restart it. */
    /* Main thread ONLY.  Driving lua_State from a worker thread races with the
       game's own Lua thread and crashes the client, so we never pick one: if
       the main thread's RIP gets rewound (it was parked in a syscall) the call
       reports failure and redex_inject.sh falls back to the gdb path, which
       freezes every thread. */
    pid_t cand[64];
    int nc = 1;
    cand[0] = pid;

    /* Hard ceiling on the whole retry sweep: even if every candidate is
       parked, we never spend minutes here. */
    double sweep_deadline = now_s() + 60.0;

    for (int i = 0; i < nc && used_tid < 0; i++) {
        if (now_s() > sweep_deadline) break;
        pid_t t = cand[i];
        int attached_here = 0;
        if (t != pid) {
            if (ptrace(PTRACE_ATTACH, t, 0, 0) < 0) continue;
            int st2;
            if (wait_stop(t, &st2, 5000) < 0 || !WIFSTOPPED(st2)) {
                ptrace(PTRACE_DETACH, t, 0, 0);
                continue;
            }
            ptrace(PTRACE_SETOPTIONS, t, 0, PTRACE_O_TRACESYSGOOD);
            attached_here = 1;
        }
        tried++;
        if (load_on_thread(t, page, dlopen_target, dlsym_target, trap,
                           &reused, &handle) == 0)
            used_tid = t;
        else if (attached_here)
            ptrace(PTRACE_DETACH, t, 0, 0);
    }

    if (used_tid < 0) {
        ptrace(PTRACE_DETACH, pid, 0, 0);
        fprintf(stderr, "[-] injection did not complete after %d thread(s); "
                        "target left running\n", tried);
        return 1;
    }
    t_dl = now_s();

    /* Proof of work: redex_load() appends to /tmp/bytecode_loader.log on every
       entry.  If the file did not grow, nothing ran -- report it instead of
       claiming success. */
    struct stat la;
    if (stat("/tmp/bytecode_loader.log", &la) != 0) la.st_size = 0;
    int ran = !logcheck || (la.st_size > lb.st_size);

    do_syscall(used_tid, insn, 11 /* munmap */, (uint64_t)page, 0x1000, 0, 0, 0);
    if (used_tid != pid) ptrace(PTRACE_DETACH, used_tid, 0, 0);
    ptrace(PTRACE_DETACH, pid, 0, 0);

    if (!ran) {
        fprintf(stderr, "[-] loader did not run in pid %d (no payload executed)\n", (int)pid);
        return 1;
    }
    printf("[+] %s %s into pid %d (handle 0x%lx)\n",
           reused ? "reused" : "loaded", copy, (int)pid, (unsigned long)handle);
    double t_end = now_s();
    printf("[t] attach+setup %.0f ms | dlopen+loader %.0f ms | tail %.0f ms | total %.0f ms\n",
           (t_setup - t_start) * 1e3, (t_dl - t_setup) * 1e3,
           (t_end - t_dl) * 1e3, (t_end - t_start) * 1e3);
    return 0;

detach_fail:
    ptrace(PTRACE_DETACH, pid, 0, 0);
    return 1;
}
