// ---------------------------------------------------------------------------
//  sec.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Raises the thread-local identity and the capability masks.
// ---------------------------------------------------------------------------

#include "sec.h"
#include "maps.h"
#include "log.h"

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

void *redex_getctx()
{
    if (!g_base) return nullptr;
    typedef void *(*getctx_t)(void *);
    return ((getctx_t)(g_base + GETCTX_ADDR))((void *)(g_base + CTX_DESC_ADDR));
}

long redex_tid()
{
    return (long)syscall(SYS_gettid);
}

uint64_t redex_read_u64(uint64_t a)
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
void redex_dump_state(const char *tag, uint64_t L)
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
void redex_log_sec(const char *tag, uint64_t L)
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
int redex_requested_identity()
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
int redex_write_chain_identity(uint64_t L, uint64_t fieldOff, int id,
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

void redex_raise_identity(uint64_t L, int id)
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
bool g_two_phase = false;
// True when the wrapper emitted the leading coroutine.yield() (and phase B must
// therefore do a priming resume).  Off by default: the capability mask does not
// depend on the coroutine's identity object at all (see NOTES §13), so the
// extra resume is pure risk.
bool g_prime = false;
// True in the two-phase form where the resume is scheduled onto the ENGINE's
// scheduler thread (task.defer) instead of being driven by us from the hijacked
// OS thread.  This is required: touching the DataModel from the hijacked thread
// aborts the client with "RBXCRASH: DM Lock Violation", because the DataModel
// lock is owned by the engine's script thread.  Elevation (caps on
// th+0x28+0x80, proto caps) is still done by us before that resume happens.
bool g_defer_resume = false;

long redex_now_ms()
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + (long)(ts.tv_nsec / 1000000);
}

int redex_raise_thread(uint64_t L, int id, const char *what, uint64_t parent)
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
int redex_set_proto_caps(uint64_t proto, int depth,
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

void redex_grant_caps(uint64_t L, uint64_t proto)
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

void redex_revert_defcaps()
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
volatile char *redex_parallel_byte(uint64_t L)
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
