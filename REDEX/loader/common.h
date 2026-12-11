// ---------------------------------------------------------------------------
//  common.h
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Shared types, engine offsets, inline helpers and the
//  mutable globals every other module needs.
// ---------------------------------------------------------------------------
#pragma once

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

// ---------------------------------------------------------------------------
//  Shared mutable state.
//
//  These were file-scope `static` in the monolithic loader; after the split
//  they live in maps.cpp / opmap.cpp / sec.cpp / patch.cpp and are declared
//  extern here so every module sees the same object.
// ---------------------------------------------------------------------------
extern std::vector<Region> g_regions;
extern std::vector<Cand>   g_cands;
extern uint64_t            g_base;

// ---------------------------------------------------------------------------
//  Small shared helpers (were `static inline` in the monolithic loader).
// ---------------------------------------------------------------------------
static inline uint64_t redex_ld64(uint64_t a) { return *(volatile uint64_t *)a; }
static inline uint64_t ld64(uint64_t a) { return *(volatile uint64_t *)a; }

static inline bool str_has_ci(const char *hay, const char *needle)
{
    size_t n = strlen(needle);
    for (const char *p = hay; *p; p++) {
        size_t i = 0;
        while (i < n && p[i] && tolower((unsigned char)p[i]) == needle[i]) i++;
        if (i == n) return true;
    }
    return false;
}

static inline bool file_exists(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0;
}

static inline uint64_t env_u64(const char *name)
{
    const char *s = getenv(name);
    if (!s || !*s) return 0;
    return strtoull(s, nullptr, 0);
}

static inline bool read_file(const char *path, std::vector<uint8_t> &out)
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

// ---------------------------------------------------------------------------
//  Function-pointer typedefs shared by the file API, the RPC dispatcher and
//  the loadstring handler.  The Lua C API itself has no reachable entry point
//  in this client, so these are the only handles we have on the VM.
// ---------------------------------------------------------------------------
typedef const char *(*redex_tolstring_t)(lua_State *, int, size_t *);
typedef void (*redex_pushnil_t)(lua_State *);
typedef int (*redex_vmload_t)(lua_State *, const char *, const void *, size_t,
                              unsigned int);
