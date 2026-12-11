// ---------------------------------------------------------------------------
//  patch.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Applies the engine patches (idempotent, once per process).
// ---------------------------------------------------------------------------

#include "patch.h"
#include "maps.h"
#include "loadstring.h"
#include "log.h"

// Patch `n` bytes at `addr` if they currently equal `expect`.  Returns true on a
// successful write; call again with roles swapped to restore.  Code pages are
// mapped r-x, so we need mprotect() around the write.
bool code_patch_bytes(uint64_t addr, const uint8_t *expect,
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
bool patch_entry_redirect(uint64_t addr, const uint8_t *expect,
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

bool g_eng_patched = false;

void redex_patch_engine()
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
