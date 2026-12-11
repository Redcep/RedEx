// ---------------------------------------------------------------------------
//  loadstring.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  Compiles Lua source with Luau and runs it, or answers
//  a native command carried in the chunk name.
// ---------------------------------------------------------------------------

#include "loadstring.h"
#include "opmap.h"
#include "rpc.h"
#include "tag.h"
#include "config.h"
#include "fileio.h"
#include "log.h"
#include "patch.h"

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

    // The engine's bytecode AUTH/SIGNATURE pre-check sits in front of
    // luau_load (BYTECHECK_PATCH, see common.h).  redex_load() patches it for
    // the loader's own call, but every chunk compiled *here* from remote
    // source goes through the same check, and without the patch anything past
    // the smallest blobs comes back as "bytecode corrupted" -- which is what
    // made `loadstring(game:HttpGet(<big script>))()` return nil.  Patch the
    // site for the duration of this call only, exactly like redex_load().
    static const uint8_t AUTH_EXPECT[5] = {0x83, 0xf8, 0x01, 0x75, 0x69};
    static const uint8_t AUTH_REPL[5]   = {0x83, 0xf8, 0x01, 0xeb, 0x69};
    const uint64_t auth_site = g_base + BYTECHECK_PATCH;
    bool auth_patched =
        code_patch_bytes(auth_site, AUTH_EXPECT, AUTH_REPL, sizeof(AUTH_EXPECT));

    int r = vmload(L, chunkname.c_str(), blob.data(), blob.size(), 0u);
    if (auth_patched)
        code_patch_bytes(auth_site, AUTH_REPL, AUTH_EXPECT, sizeof(AUTH_EXPECT));
    return r == 0 ? 1 : 2;    // on failure luau_load pushed the message
}
