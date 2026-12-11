// ---------------------------------------------------------------------------
//  load.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  The re-runnable entry point: compile, load, dispatch.
// ---------------------------------------------------------------------------

#include "common.h"
#include "log.h"
#include "maps.h"
#include "opmap.h"
#include "patch.h"
#include "pcall.h"
#include "fault.h"
#include "sec.h"
#include "tag.h"
#include "config.h"
#include "fileio.h"
#include "rpc.h"
#include "loadstring.h"
#include "preamble.h"

// The bytecode AUTH/SIGNATURE pre-check bytes (see BYTECHECK_PATCH in
// common.h).  Only the loader's own load path patches them.
static const uint8_t BYTECHECK_EXPECT[5] = {0x83, 0xf8, 0x01, 0x75, 0x69};
static const uint8_t BYTECHECK_REPL[5]   = {0x83, 0xf8, 0x01, 0xeb, 0x69}; // cmp eax,1 ; jne
static const uint8_t BYTECHECK_PATCHED[5] = {0x83, 0xf8, 0x01, 0xeb, 0x69}; // cmp eax,1 ; jmp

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

                            volatile long t0 = redex_now_ms();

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
