// ---------------------------------------------------------------------------
//  rpc.cpp
//
//  Part of the RedEx bytecode loader (split out of bytecode_loader_v2.cpp).
//
//  peek/poke/readfile/writefile/sethiddenproperty/... - the
//  native commands reachable from Lua.
// ---------------------------------------------------------------------------

#include "rpc.h"
#include "maps.h"
#include "fileio.h"
#include "log.h"
#include "exbeta.h"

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
void redex_hidden_set(lua_State *L, void *ud)
{
    RedexHiddenCall *h = (RedexHiddenCall *)ud;
    void *holder = h->inst;
    typedef int (*setter_t)(lua_State *, void *, void *, void *, uint32_t);
    h->ok = ((setter_t)(g_base + RH_PROP_SET))(L, &holder, h->ctx, h->member,
                                               h->flags);
}

void redex_hidden_get(lua_State *L, void *ud)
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
int redex_native_rpc(lua_State *L, const std::string &cmd,
                            const std::string &arg, const char *src,
                            size_t srclen, const uint8_t *argbase,
                            redex_tolstring_t tolstring, redex_pushnil_t pushnil,
                            redex_vmload_t vmload)
{
    // ---- exbeta-derived commands ---------------------------------------
    //   §20: hashing, base64, ECMAScript regex, random bytes and the
    //   frame-rate cap.  The module owns its own command names (all of them
    //   start with "exbeta_"), so it can simply decline anything else.
    {
        const int n = redex_exbeta_rpc(L, cmd, arg, src, srclen, pushnil,
                                       vmload);
        if (n >= 0) return n;
    }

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
        std::string p = redex_ws_path(arg);
        if (!p.empty() && redex_read_whole(p, data)) {
            redex_push_via_load(L, vmload, data);
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload, "readfile: cannot open \"" + arg + "\"");
        return 2;
    }
    if (cmd == "writefile") {
        std::string data(src ? src : "", src ? srclen : 0);
        std::string p = redex_ws_path(arg);
        if (!p.empty() && redex_write_whole(p, data)) {
            redex_push_via_load(L, vmload, "1");   // truthy result, Lua wraps it
            return 1;
        }
        pushnil(L);
        std::string msg = "writefile: cannot write \"" + arg + "\"";
        if (redex_extension_blocked(p.empty() ? arg : p))
            msg = "writefile: blocked extension \"" + arg + "\"";
        redex_push_via_load(L, vmload, msg);
        return 2;
    }
    if (cmd == "delfile") {
        std::string p = redex_ws_path(arg);
        if (!p.empty() && redex_delete_file(p)) {
            redex_push_via_load(L, vmload, "1");
            return 1;
        }
        pushnil(L);
        redex_push_via_load(L, vmload, "delfile: cannot delete \"" + arg + "\"");
        return 2;
    }
    if (cmd == "isfile") {
        std::string p = redex_ws_path(arg);
        redex_push_via_load(L, vmload,
                            (!p.empty() && redex_path_is_file(p)) ? "1" : "0");
        return 1;
    }
    if (cmd == "listfiles") {
        std::string p = redex_ws_path(arg);
        std::string out;
        if (p.empty() || !redex_list_dir(p, out)) out.clear();
        // The documented API returns paths relative to the workspace, so a
        // listing of "folder" yields "folder/name", not just "name".  An
        // absolute path inside the workspace is normalised to the same form.
        std::string prefix;
        if (!p.empty()) {
            std::error_code ec;
            prefix = std::filesystem::relative(p, redex_workspace(), ec).string();
            if (ec || prefix == ".") prefix.clear();
        }
        if (!prefix.empty() && !out.empty()) {
            std::string prefixed;
            size_t start = 0;
            while (start < out.size()) {
                size_t nl = out.find('\n', start);
                if (nl == std::string::npos) nl = out.size();
                prefixed += prefix;
                prefixed.push_back('/');
                prefixed.append(out, start, nl - start);
                prefixed.push_back('\n');
                start = nl + 1;
            }
            out.swap(prefixed);
        }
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
        // An empty result means the path escaped the workspace (or was empty
        // after normalisation) -- never report that as success.
        bool ok = !p.empty();
        // create missing parents one by one (mkdir -p without shelling out)
        std::string acc;
        for (size_t i = 1; ok && i <= p.size(); i++) {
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
