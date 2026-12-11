// ---------------------------------------------------------------------------
//  pcall.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  A faithful reimplementation of upstream Luau's lua_pcall()
//  for this build (luaD_pcall + luaD_callint).
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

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
