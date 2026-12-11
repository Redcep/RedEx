// ---------------------------------------------------------------------------
//  patch.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Engine-wide patches: the capability gate, the identity
//  context, and the executor-library gates.
// ---------------------------------------------------------------------------

#pragma once

#include "common.h"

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

// ---------------------------------------------------------------------------
//  Patch helpers and the idempotent engine patch driver.
// ---------------------------------------------------------------------------
bool code_patch_bytes(uint64_t addr, const uint8_t *expect,
                      const uint8_t *repl, size_t n);
bool patch_entry_redirect(uint64_t addr, const uint8_t *expect,
                          const uint8_t *repl, size_t n, uint64_t target);
void redex_patch_engine();

extern bool g_eng_patched;
