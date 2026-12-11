# RedShed injection: capability gate findings

Status: **diagnosis complete, grant not solved**. Do not enable the experimental
grant: it crashed the client (see below).

## 1. The loader was injecting into the wrong DataModel

There are 4 "main" `lua_State`s in the client. The loader's default (largest
`totalbytes`) picks the **LuaApp** home-screen DataModel:

| # | L | DataModel | PlaceId |
|---|---|---|---|
| 0 | 0x...a435080 | `LuaApp` (home screen) | 0 |
| 1 | 0x...9f6c080 | **game** (`Ugc`) | 17266170394 |
| 2 | 0x...9f7b080 | game helper | 17266170394 |
| 3 | 0x...a430080 | `LuaApp` helper | 0 |

Probe evidence: in state #0, `game.PlaceId` is 0 and `game:GetService("Players")`
returns `nil`; in state #1, `game.JobId` matches the join log
(`9cd813f4-8b7e-4a9f-b531-151087681da1`) and `Players` exists as a child.

Force a state with `/tmp/redex_l.txt` (hex), e.g. `echo 0x... > /tmp/redex_l.txt`.
`/tmp/redex_L_cache.txt` must be deleted to force a fresh scan.

## 2. Even in the right state, capabilities block everything

The injected chunk runs with an **empty capability set**. Working vs blocked:

- works: `game`, `game.ClassName`, `game.Name`, `game.PlaceId`, `game.JobId`,
  `game:GetChildren()`, `c[i].ClassName`, `c[i].Name`, `workspace`,
  `workspace:GetChildren()`, `model:FindFirstChildOfClass("Humanoid")`
- blocked (uncatchable raise, kills the whole payload):
  - `game:GetService("Players")` / `game:FindFirstChild("Players")`
    -> `cannot access 'Players' (lacking capability Players)`
  - `players.LocalPlayer` -> `cannot read 'LocalPlayer' (lacking capability Players)`
  - `tostring(playersInstance)` -> `cannot access 'Players' (...)`
  - `workspace.CurrentCamera` -> `cannot read 'CurrentCamera' (lacking capability Players)`
  - `humanoid.Health` -> `cannot read 'Health' (lacking capability AvatarBehavior)`
  - `humanoid.Jump = true` -> `cannot write 'Jump' (lacking capability AvatarBehavior)`

`pcall` does **not** catch these; they longjmp out of the payload.

Conclusion: there is **no pure-Lua workaround**. Infinite jump needs the
`AvatarBehavior` capability (and `Players`), so a capability grant is required.

## 3. How the capability mask is computed

Instance property access goes through the index handler at `0x2759bda`:

```
2759ca2  mov %r14,%rdi
2759ca5  call 275a0f0        ; caps_setup(ctx)   -> rdx = caller caps
2759caa  mov %rdx,%rbx
...
2759d4a  mov %r14,%rdi       ; ctx
2759d4d  mov %rbx,%rdx       ; caller caps
2759d50  call 275a19a        ; gate(ctx, inst, caps, desc, flags)
```

`caps_setup` at `0x275a0f0` (decoded, verified against the file):

```
r14 = getctx();  r15 = [r14+0x30]            ; TLS caps
if (obj) {
    r12 = *(*(obj+0x28) + 0x80);
    rax = f(obj);                            ; f = 0x26fdf13
    if (rax) r12 &= *rax;
    r15 = (r15 | ~0xff) & r12;
}
[r14+0x38] = 0;  [r14+0x30] = r15;  [r14+0x20] = obj;
return {rax=r14, rdx=r15};
```

`f(obj)` (`0x26fdf13`) scans frames `[obj+0x50]..[obj+0x58]` (stride 0x30) for one
with `+0xc == 8` (identity 8) and chunk `+0x6 == 0`, returning
`*(*(frame+8)+0x18)+0x38`; otherwise it returns the default mask global at
`base+0x743d078` (in .bss, zero at load).

Because `obj` is non-null, `caps = (TLS | ~0xff) & *(*(obj+0x28)+0x80) & *f(obj)`.
Measured for the injected state: `*(*(L+0x28)+0x80) = 0` -> the mask collapses
to **0** -> every gated access denied. `L+0x18` is the constant `0x80000002d`
(not a pointer), so the gates' first argument is *not* the `lua_State`.

The two error raisers: `0x275a388` (qword caps, `cannot access`) and
`0x276e220` (byte caps). Neither has any direct caller in the file
(`e8/e9/jcc` scan) nor an 8-byte pointer reference; they are reached
indirectly. `.rela.dyn` is `ANDROID_RELA`, so a plain RELA scan finds nothing.

## 4. Failed experiment (crash) - do not repeat blindly

`redex_grant_caps()` (opt-in via `/tmp/redex_grant.txt`) wrote `~0` to
`*(*(L+0x28)+0x80)`, `base+0x743d078`, and the TLS `ctx+0x30`. The load +
compile + bytecode diagnostics all completed, then the **client crashed while
the payload executed**. Most likely cause: those fields are global engine state
(other threads read them concurrently), so widening them is not thread-local
and destabilises the process. The old "make the 5 guard branches unconditional"
patch crashed the same way.

## 5. Safe direction for the next attempt

Something that only affects the injected thread, not global state or globally
shared code paths. Two candidates:

1. **Temporary, reverted grant.** Widen the mask fields, run the payload,
   immediately restore the original bytes. The window is one `redex_pcall`, but
   the game loop runs concurrently, so a pure-global write is still risky.
2. **Stop `caps_setup` from narrowing.** Patch the single 3-byte
   `and %r12,%r15` at `0x275a138` (and `and (%rax),%r12` at `0x275a12e`) so the
   function returns the thread's own TLS caps, then set the TLS caps to `~0`
   for the injected thread only. Other threads keep their own TLS caps. Still a
   code patch (shared), so test with the client restartable and one change at a
   time.

Either way: **one change per run**, verify with a trivial payload first, and
check the client is alive before running the real payload.

## 5b. Implemented mask-method elevation (opt-in)

Instead of patching `caps_setup`'s `and` instructions, the loader now raises the
masks the *gate itself* consumes, only for our state and our Proto. Both steps
run **by default** on every `run`; opt out with `/tmp/redex_noidentity.txt`
and/or `/tmp/redex_nocaps.txt`.

- **Capabilities**: set `*(L+0x28)+0x80` (per-thread script-context mask) to
  `~0`, and point every Proto of the freshly-loaded chunk at a **private `~0`
  mask** through `Proto+0x38`. `f(L)` returns `*(Proto+0x38)` when set, so the
  gate sees `~0`. `luaE_createthread` sets
  `child[+0x80] = parent[+0x80] & *f(parent)`, so the `task.spawn` coroutine
  inherits full capabilities. The shared global default (`+0x743d078`) is left
  alone unless `/tmp/redex_defcaps.txt` is set (and then reverted).
- **Identity** (value from `/tmp/redex_identity.txt`, default `8`): set the TLS
  identity `getctx(desc)+0x00` (what `printidentity()` reads) and, unless
  disabled, the chained fields `*(*(L+0x48)+0x18)` and `*(*(L+0x28)+0x18)` — but
  only when the existing value already looks like an identity (`0..64`), so a
  heap slot is never clobbered.

Note: `getctx` (`0x29ebe40`) is a per-OS-thread lazy TLS allocator, so identity
lives on whatever thread actually runs the code. The payload is executed
synchronously from the injected constructor thread, so this matches.

`redex_log_sec()` dumps every one of these locations before/after each step, so
the log shows exactly what changed. Test order: (1) `printidentity()` -> 8,
(2) `Players` / `workspace.CurrentCamera`, (3) `humanoid.Health`.

## 5c. CoreGui / SetCore needs the RobloxScript bit in the ctx LOW BYTE

`game.CoreGui` and `StarterGui:SetCore(...)` are gated by the **RobloxScript**
capability = bit `0x8`, tested in the low byte of the *effective* mask at the
gate (`test $0x8,%al`). `caps_setup` builds that mask as:

```
r15 = (ctx[+0x30] | ~0xff) & scriptctx[+0x80] & proto_caps
```

`| ~0xff` forces every **upper** bit to 1 and leaves the **low byte** exactly as
it already was in `ctx[+0x30]`. So the *only* place the `0x8` bit can survive is
the low byte of the TLS `ctx[+0x30]`. The injected thread has
`ctx[+0x30] = ...00` (low byte `0x00`), so no matter what we write to the
script-context (`+0x80`) and Proto masks (both `~0`), the effective low byte
stays `0x00` -> RobloxScript **never** granted -> CoreGui denied. This was the
missing piece: earlier elevation raised identity + the two upper-bit masks but
left `ctx[+0x30]`'s low byte at `0x00`.

Fix (`redex_grant_caps`, runs by default before the pcall): write `~0` into the
**thread-local** `ctx[+0x30]` (via `getctx`), so the low byte becomes `0xff`
(incl. `0x8`). `caps_setup` then computes `(~0 | ~0xff) & ~0 & ~0 = ~0` and
writes it back, and the gate's `test $0x8,%al` passes.

- Safety: this is the *thread-local* security context that `caps_setup` itself
  writes on every script entry — **not** the global default mask `base+0x743d078`
  whose concurrent-write was the real cause of the earlier §4 crash. Only our
  own injection thread's ctx is touched.
- Threading caveat: this only helps if the payload executes on the injection
  thread (where `ctx[+0x30] = ~0`). `task.spawn` may resume the coroutine on a
  worker thread whose own `ctx[+0x30]` is `...00`; in that case CoreGui is still
  denied and the next step is the `d`/nowrap method (direct execution on the
  elevated injection thread) — now safe since the getctx-deadlock bug is fixed.

## 6. Loader controls (all opt-in, absent file = default behaviour)

| file | effect |
|---|---|
| `/tmp/redex_bytecode.txt` | path to the `.lua`/`.bin` payload |
| `/tmp/redex_l.txt` | force `lua_State` (hex) |
| `/tmp/redex_L_cache.txt` | cached state for this client session |
| `/tmp/redex_identity.txt` | override identity value (default `8`) |
| `/tmp/redex_noidentity.txt` | opt out: leave identity untouched |
| `/tmp/redex_nocaps.txt` | opt out: leave capability masks untouched |
| `/tmp/redex_id_tls_only.txt` | set the TLS identity only, skip the chained identity writes |
| `/tmp/redex_id_noextra.txt` | skip the `*(L+0x28)+0x18` chained identity write |
| `/tmp/redex_defcaps.txt` | also widen the shared global default mask (reverted after the call) |
| `/tmp/redex_capskeep.txt` | do not revert the widened fields after the run |
| `/tmp/redex_legacy_spawn.txt` | wrap with legacy `spawn()` instead of `task.spawn()` |
| `/tmp/redex_nowrap.txt` | disable the `task.spawn` wrapper |
| `/tmp/redex_clearnative.txt` | zero Proto +0x60/+0x68 before running |
| `/tmp/redex_method.txt` | `p` (default, pcall trampoline) `t` (direct C task.spawn) |
| `/tmp/redex_mode.txt` | `run` \| `load` |
| `/tmp/redex_allow_scan.txt` | allow scanning for a `lua_State` (else require `/tmp/redex_l.txt`) |
| `/tmp/redex_faultcap.txt` | enable the fault addresses capture |

`/tmp/redex_bytecode.txt` is also the clean way to run a **one-off probe**: write
the probe to e.g. `/tmp/opencode/probe.lua`, put that path in the file, inject,
read the log, then put `/tmp/bytecode.lua` back.  A `.lua` override goes through
exactly the same path as the default payload (BOM strip, preamble prepend,
compile, two-phase dispatch), so a probe never has to overwrite the payload you
are working on.  A `.bin` override is used verbatim as Roblox bytecode instead.

## 7. "Expected <eof>, got 'local'" was a *startup ordering* bug, not a parser bug

A payload that compiles fine on its own was intermittently rejected with

```
[i] parser limits: recursion=0 parseError=0 (defaults 1000/100)
[err] compile failed: :12: Expected <eof>, got 'local'
```

even though the very same 9829 bytes compile to 7182 bytes when fed to a
stand-alone harness built from the same `build_pic` Luau. The tell is
`recursion=0`: the `FInt` read 0 because **Luau's own dynamic initialisers had
not run yet**.

Cause: the startup hook was

```cpp
extern "C" __attribute__((constructor)) void bytecode_loader_v2_init(void) { redex_load(); }
```

inside `bytecode_loader_v2.cpp` -- which the Makefile lists **first** on the link
line. `.init_array` entries run in link order, so that constructor ran *before*
LibLuau's `FValue` / `FInt` / `FFlag` initialisers. `Luau::compile()` then walked
a half-initialised runtime and produced garbage (a bogus `Expected <eof>`, or a
SIGSEGV on other inputs). `redex_load()`'s own "pin the parser limits" step could
not help: the breakage is not the recursion number, it is the rest of the runtime
state.

Reproduction (link the object first, dlopen, compile the dump):

```
[early-ctor] recursion=0 parseError=0
[early-ctor] COMPILE FAILED: :12: Expected <eof>, got 'local'    <-- exact match
[tail-ctor]  recursion=1000
```

Two fixes, both required:

1. **Move the hook into its own object, linked LAST.** `.init_array` is emitted in
   link order, so a constructor in the final object is the final constructor to
   run and is guaranteed to see a fully initialised runtime. The real entry point
   the injector resolves is `redex_load()` itself (`dlsym` after `dlopen()`), so
   the hook needs no external linkage.
2. **Make that hook `static`, not `extern "C"`.** GCC does **not** emit an
   `.init_array` entry for a non-static `extern "C"` function with the
   constructor attribute; a global `extern "C"` hook is silently never called.
   (The old code only "worked" because it was dragged into
   `bytecode_loader_v2.cpp`'s own `_GLOBAL__sub_I_*`, i.e. it really *was* running
   at the wrong time.)

With the hook linked last and static, `parser limits` logs `recursion=1000` and
every payload compiles.

## 8. A comma-decimal locale breaks `Luau::compile` too

Luau's lexer converts numeric literals with the C library's `strtod()`, which
obeys the process `LC_NUMERIC`. Under `tr_TR.UTF-8` (decimal separator `,`) every
`.`-decimal in a payload is rejected:

```
locale 'tr_TR.UTF-8' -> COMPILE FAILED: :5: Malformed number   (line 5 = `Duration = 3.5`)
```

This is a distinct failure from §7 (`:5: Malformed number` vs `:12: Expected
<eof>`) but the same symptom class -- "a script that compiles everywhere else is
rejected". `redex_load()` now wraps the compile in a `RedexNumericLocaleGuard`
that forces `LC_NUMERIC` to `"C"` and restores the previous value afterwards, and
logs the switch when it happens:

```
[i] LC_NUMERIC 'tr_TR.UTF-8' (decimal point ',') -> 'C' for compile
```

## 9. The Execute-time freeze: `d`/nowrap runs the payload on the hijacked thread

`/tmp/redex_nowrap.txt` (the GUI's `d` method) drops the `task.spawn` wrapper, so
the **bare** chunk runs synchronously inside `redex_pcall()` on the injected
thread. The loader's log then stops dead at

```
[i] method=redex_pcall  pre: status=0 ci=... top=...
```

with no `redex_pcall ret=`, i.e. the payload never returns. A payload that calls
a yielding CoreGui API (`StarterGui:SetCore(...)`) or otherwise suspends has no
scheduler to resume it there, so the client's input loop stops taking input while
rendering keeps going -- exactly the reported "input almaz" freeze.

`p` (the default) keeps the scheduler wrapper, which queues the payload onto a
real Roblox coroutine and returns immediately, so it does not freeze. The trade-off
documented in §5c still applies: if that coroutine lands on a worker thread whose
own `ctx[+0x30]` lacks the `0x8` bit, CoreGui/`SetCore` is denied. Prefer `p`;
use `d` only for short, non-yielding payloads.

## 10. "GUI does not show up": `task.spawn` ran the payload in a *parallel* Luau phase

The client's own log (read it live: `~/.config/redshed/shared/data/android/data/
files/appData/logs/<ver>_<ts>_Player_<id>_last.log`, UTC timestamps; the host is
UTC+3) held the smoking gun:

```
Error [FLog::CreatorError] Error: Function ServiceProvider.GetService is not safe to call in parallel
    Stack Begin
    Script 'bytecode_loader', Line 3
    Stack End
```

Line 3 of the wrapper is the payload's **first** statement, i.e. the very first
`game:GetService(...)` call. So the payload was not failing on CoreGui at all --
it died before it could build anything, because it was running in a parallel Luau
execution phase where parallel-unsafe bound functions raise. The little
`alloc probe` also betrayed it: a full CoreGui payload allocates tens of KB, but
these runs only moved ~2.7 KB.

Cause: `task.spawn(f)` runs `f` **synchronously in the caller's phase**. If the
hijacked thread happens to be inside a parallel job, the whole payload inherits
that phase. `task.defer(f)` instead queues `f` onto the engine's serial deferred
list and still returns immediately, so the fix is:

* the wrapper is now `task.defer(function() ... end)` by default;
* `/tmp/redex_task_spawn.txt` restores the old `task.spawn()` behaviour;
* `/tmp/redex_legacy_spawn.txt` still emits legacy `spawn()` (does not run).

Because payload errors used to vanish into the async coroutine, the wrapper now
also runs the body under `xpcall` and `warn()`s the error (plus `debug.traceback`)
as `[REDEX-ERR] ...`, which lands in the client log as
`Warning [FLog::CreatorWarning]`. Disable with `/tmp/redex_noerrwrap.txt`.
Grep the live log for `REDEX-ERR` / `bytecode_loader` to see any payload failure.


## 11. `task.defer` can never grant CoreGui: it runs on a thread we cannot elevate

The §5c caveat is exactly what the last round hit. The probe proved the
`task.defer` body *does* run — the reported failure moved from
`not safe to call in parallel` to:

```
Warning [FLog::CreatorWarning] Warning: Current thread doesn't have permissions
to access child CoreGui of class DataModel
  Script 'bytecode_loader', Line 16
```

That is `game:GetService("CoreGui")` inside the deferred body. Everything else
passed: `StarterGui:SetCore` worked, `GetService` worked. Only the bit `0x8`
(RobloxScript) was missing, because per §5c it comes **solely** from the running
thread's TLS `ctx[+0x30]`. `task.defer` hands the body to the engine's scheduler,
which is a *different OS thread*:

* `getctx` builds each thread's security context lazily, so a worker thread gets
  a fresh `ctx[+0x30] = ...00` (low byte `0x00`);
* we only ever raise the TLS of the injection thread, and we cannot reach another
  thread's TLS block from inside the process;
* the Proto masks and the `scriptctx[+0x80]` mask are `~0`, but both are ANDed in
  `caps_setup`, so they can only *remove* bits, never restore `0x8`.

So `task.defer` is a dead end for anything needing RobloxScript, and no amount of
mask widening on our side changes that.

### Fix: run on our own thread, and neutralise the parallel gate

`task.spawn(f)` runs `f` **synchronously in the caller's phase** — i.e. on the
injection thread with `ctx[+0x30] = ~0` and identity 8, so `caps_setup` yields
`~0` and CoreGui is granted. It returns at the first yield, so the Execute-time
freeze stays fixed. Its only problem was the parallel phase, now handled.

The gate at `base+0x275a405` was decoded exactly (objdump, verified offsets):

```
if (desc[+0x18] == 0xf)                    allow
r13 = [rdi + 0x28]                         per-thread script context
rax = [r13 + 0x18]
rax = [rax + 0x10]
rax = [rax + 0x100]                        -> ctx (null => allow)
if (byte[ctx + 0x515] == 0)                allow   (0 = serial phase)
if (desc[+0x18] == 0x7)                    allow
else raise "Function %s.%s is not safe to call in parallel"
```

`rdi` is the running `lua_State`, so the root `*(L+0x28)` is the same
per-thread script context whose `+0x80` mask holds the capabilities. The loader
now walks that chain with `find_region`/`read_mem` validation
(`redex_parallel_byte`) and clears the one byte for the duration of the dispatch
(`RedexParallelWiden`, RAII so every exit path — normal, early `return`, fault
unwind — restores it). Clearing the byte only widens a safety check; no engine
code is hooked or patched.

### Controls (defaults changed)

* wrapper default is **`task.spawn`** again; `/tmp/redex_defer.txt` restores the
  old `task.defer()` behaviour (kept for experiments only);
* `/tmp/redex_parallel_stick.txt` leaves the `ctx+0x515` byte cleared for the
  whole session instead of restoring it after the call;
* `/tmp/redex_noerrwrap.txt` removed again, so payload errors are `warn()`ed as
  `[REDEX-ERR] ...` and show up in the client log.

Loader log lines to look for: `[parallel] ctx+0x515 @0x...: 1 -> 0 (...)`,
`task.spawn() wrapper`. If the chain ever fails to resolve, the loader logs
`gate byte not resolvable` and simply does not clear anything (no crash, you just
get the old parallel error).

---

## 12. Identity lives in the *lua_State*, not the OS thread — the trampoline was the bug

This is the correction that finally closed the "Current thread doesn't have
permissions to access child CoreGui of class DataModel" problem, and it
supersedes the TLS-centric view in §5c.

### What the live client proved

Run A (wrapper removed, payload executed directly on `sel->L`):

```
[sec] tls identity 0 -> 8
[sec] identity[userdata]: identity 0 -> 8 (L+0x48 -> 0x7f7d05f53f58+0x18)
[sec] post-id  tls_id=8 tls_caps=0xffffffffffffffff id18=8 caps80=0xffffffffffffffff
[parallel] ctx+0x515 @0x7f7d065ff595: 0 -> 0
[i] method=redex_pcall  redex_pcall ret=0
```

→ **no** `doesn't have permissions` warning anywhere in the client log.

Run B (`task.spawn()` wrapper, same payload, same elevation):

```
[sec] tls identity 0 -> 8      (TLS raised identically)
[i] compiled ... (task.spawn() wrapper)
```

→ `Current thread doesn't have permissions to access child CoreGui of class
DataModel` is back, and `printidentity()` from inside the payload reports a
non-8 identity.

### Why

The identity a script *sees* — and the one the permission gate consults for the
running chunk — is the one stored **inside its own `lua_State`**:

```
lua_State(+0x48) -> userdata -> +0x18   (int identity)
```

`redex_grant_identity()` writes that slot, but only for the state it is handed,
which is `sel->L`.  `task.spawn(f)` hands the body to a **freshly created
coroutine** — a brand new `lua_State` with its own `+0x48` userdata whose
identity is 0.  That object is not reachable from our C code, so the trampoline
runs with identity 0 no matter what we wrote into the injection thread's TLS
block (`getctx(0x7699fd0)+0x00/+0x30`).  The TLS writes are real, but they are
not what gates this check.

Corroborating detail from the same logs: `ctx[+0x20]` (the engine's "current
lua_State" slot) reads `0x0` on the injected thread — the engine does not consider
it a script thread at all, so nothing about that thread's TLS is consulted for a
chunk running on a different `lua_State`.

### Fix (updated 2026-10-18): direct execution **killed the client** — two-phase instead

§12 originally concluded that the payload should be dispatched *directly* on the
elevated `sel->L`, on the theory that `redex_pcall` (`luaD_pcall` =
`luaD_rawrunprotected`) would turn a top-level yield into a reported error.

**That theory was wrong.**  Live test with the 12 kB Fly-GUI script:

```
[parallel] ctx+0x515 @0x7f97d92b4b95: 0 -> 0 (restored after the call)
[i] method=redex_pcall  pre: status=0 ci=0x7f97db46fe68 top=0x7f97c4762000
                        <-- end of /tmp/bytecode_loader.log
```

No `redex_pcall ret=` line, no alloc probe, no `[sec] post-run`, no new client
log, and `pidof libroblox.so` returned nothing.  The call never returned: the
client froze and died with it.  A `luaD_rawrunprotected` frame is **not** a
yield boundary, and the main `lua_State` is live while the game loop drives it
from another thread — mutating it synchronously from the injection thread is a
data race on top of that.

So: **never call `luaD_pcall` on `sel->L` with a payload chunk.**  Run it on a
coroutine instead, and raise identity on *that* `lua_State`.

### The two-phase dispatch (now the default)

The payload is wrapped as

```lua
local __redex_th = coroutine.create(function()
    <xpcall-wrapped payload>
end)
return __redex_th, coroutine.resume
```

Phase A is one `redex_pcall(L, 0, 2)` — it only **builds** the coroutine and
returns `(thread, resume)` as two stack slots; the payload has not run yet.
`coroutine.create` never runs the body, so nothing can yield or hang here.

Phase B is pure C, on the same stack, **no second compile**:

1. read the two `TValue`s at `old_top` — `[+0x00/+0x08]` thread, `[+0x10/+0x1c]`
   `coroutine.resume` (tags `10` and `8`);
2. **prime** the coroutine with one `coroutine.resume(th)`;
3. raise identity 8 and caps `~0` on the coroutine's own `lua_State` via
   `redex_raise_thread()` — same `L+0x48 → +0x18` and `L+0x28 → +0x80` chains,
   with the same sanity checks;
4. swap the two 16-byte slots into a `[func][arg]` frame and call
   `redex_pcall(L, 1, 0)` (= `luaD_callint` on `old_top`), which resumes the
   coroutine **synchronously**, still on our injection thread and still under
   our TLS identity/caps.

The body therefore runs as identity 8, on a `lua_State` that is *ours* rather
than the game's live main state, and a top-level yield is a normal
`coroutine.resume` outcome (`cr=0`, coroutine suspended) instead of a hang.

#### Why the priming resume (step 2) is mandatory

A freshly created `lua_State` has **`L+0x48 == NULL`**: the per-thread identity
object is only materialised when the thread is first *entered*, not by
`coroutine.create`.  Writing identity 8 therefore failed intermittently —
`[warn] two-phase: could not raise the coroutine's identity` — and the payload
silently ran at identity 0.

So the wrapper opens the coroutine body with a bare `coroutine.yield()`:

```lua
local __redex_th = coroutine.create(function()
    coroutine.yield()
    <xpcall-wrapped payload>
end)
return __redex_th, coroutine.resume
```

Phase B resumes once, which runs the engine's thread-entry code, materialises
`L+0x48`, and immediately parks at the yield.  The loader logs the pointer
before and after (`+0x48(identity obj)=0x0 …`, `+0x48 after prime = 0x… <--
materialised by the prime`) and only then raises identity and does the second,
real resume.  The extra resume is a single interpreter entry with no payload
code in it.

`coroutine.resume` cannot throw — it returns `false, err` — and the body is
already inside an `xpcall`, so phase B needs no extra protection beyond the
existing `RedexFaultGuard`.

If the two-phase compile fails (a payload with a top-level `return`/fragment
makes the function wrapper an early block terminator), the loader retries with
the `task.spawn` wrapper and then, as a last resort, with the raw payload —
never with a bare synchronous chunk as the *first* fallback.

### Toggles

| file | effect |
|---|---|
| *(none)* | **default: two-phase coroutine, identity 8 on the coroutine** |
| `/tmp/redex_nowrap.txt` | direct call on `sel->L` — fast, identity 8, **but a top-level yield kills the client** |
| `/tmp/redex_trampoline.txt` | old `task.spawn` wrapper (body runs on a state we never reach → identity 0 → CoreGui denied) |
| `/tmp/redex_defer.txt` | with the above: `task.defer()` flavour |
| `/tmp/redex_legacy_spawn.txt` | with the above: plain `spawn()` flavour |
| `/tmp/redex_noerrwrap.txt` | drop the `xpcall` error wrapper (any flavour) |

Loader log lines to look for:

```
[i] wrapper: two-phase coroutine.create + return th, resume
[i] compiled ... (version 9, two-phase: coroutine.create, identity 8 on the coroutine, opcodes encoded)
[i] two-phase: slot0=0x... tag=10 (thread)  slot1=0x... tag=8 (function)
[i] two-phase: co=0x...  +0x48(identity obj)=0x0  +0x28(extra)=0x...
[i] two-phase prime: cr=0 (parked at the leading yield)
[i] two-phase: +0x48 after prime = 0x...  <-- materialised by the prime
[sec] coroutine identity: identity 0 -> 8 (L+0x48 -> 0x...+0x18)
[caps] coroutine identity caps *(*(L+0x28)+0x80): ... -> 0xffffffffffffffff
[i] two-phase resume: cr=0  top=0x...
```

`cr=0` on the prime and the real resume, plus no `permission` warning in the
client log, is success.  A `slot0`/`slot1` tag mismatch means the chunk did not
return the expected pair and the payload was never executed.

### Open risk: resumed event handlers

`coroutine.resume` covers the **top level** of the payload.  Connections made
inside it (`.MouseButton1Click:Connect`, `RunService.Heartbeat:Connect`, ...)
are resumed later by the engine's scheduler on its own threads, and those
coroutines are created from the same global state but are *not* the one we
elevated.  If a handler needs `CoreGui`/`SetCore`, it will need the same
treatment (a `ctx[+0x38]` lazy-caps callback that raises `+0x18` on whatever
`ctx[+0x20]` points at) or the sensitive work hoisted into the elevated top
level.

## 13. `printidentity` reads `ctx[+0x00]`, caps come from the ctx *low byte* —
        so the coroutine's `+0x48` object is a red herring and the priming
        resume is not needed (it was the freeze/crash risk)

Disassembled the two engine functions that actually decide what identity and
what capabilities a running script sees.

### 13.1 `printidentity` — base+`0x43fd7d6`

```
43fd7e3: lea  0x329c7e6(%rip),%rdi   # rdi = &ctx descriptor (base+0x7699fd0)
43fd7ea: call 29ebe40                # getctx(&descriptor) -> ctx
43fd7ef: lea  -0x41743(%rip),%rcx    # rcx = base+0x43bc0b3  (caps callback)
43fd7f6: mov  %rcx,0x38(%rax)        # ctx[+0x38] = caps callback  (armed)
43fd7fa: mov  %r15,0x20(%rax)        # ctx[+0x20] = the running lua_State
43fd7fe: mov  (%rax),%r14d           # r14d = ctx[+0x00]  <-- THE IDENTITY
```

Two facts fall out of this, and they change the whole recovery strategy:

1. **The identity `printidentity()` reports is `ctx[+0x00]`** — the per-OS-thread
   context, i.e. exactly what `redex_raise_identity` already writes.  It is
   *not* `lua_State+0x48 -> +0x18`.  Our two-phase payload runs on the
   injected OS thread, so as long as `redex_raise_identity` ran there,
   `printidentity()` prints 8 regardless of what the coroutine's `+0x48` holds.
2. Every script entry arms `ctx[+0x38]` with a callback and points `ctx[+0x20]`
   at the running `lua_State`.  The callback is what computes the mask lazily.

### 13.2 The caps callback — base+`0x43bc0b3`

This is the function stored in `ctx[+0x38]`.  It is called as
`cb(caps, L)` and its result is stored back into `ctx[+0x30]`:

```
43bc0ba: mov  %rdi,%rbx              # rbx = arg1 = ctx[+0x30] (previous mask)
43bc0bd: test %rsi,%rsi
43bc0c2: mov  0x28(%rsi),%rax        # rax = L->extra
43bc0c6: mov  0x80(%rax),%r14        # r14 = extra[+0x80]  <-- script-context mask
43bc0d0: call 26fdf13                # f(L) -> &proto caps (or null)
43bc0da: and  (%rax),%r14            # r14 &= *f  (proto[+0x38])
43bc0dd: or   $0xffffffffffffff00,%rbx   # <<< LOW BYTE FORCED TO 0xff
43bc0e4: and  %r14,%rbx
43bc0e7: mov  %rbx,%rax              # return
```

So the mask a script actually gets is

```
caps = (ctx[+0x30] | 0xffffffffffffff00) & *(L+0x28)+0x80 & proto_caps
```

The **low byte — which holds every permission bit, including RobloxScript /
CoreGui / SetCore — is unconditionally `0xff`** whenever a mask is computed;
only the *upper* bits depend on `extra[+0x80]` and the proto caps.  Both of
those are things the loader already forces to `~0` for the payload
(`redex_grant_caps` + the per-Proto `+0x38` rewrite).

### 13.3 `proto_caps(L)` — base+`0x26fdf13`

Walks the call stack (`L+0x50` ci-base .. `L+0x58` ci-top, 0x30-byte
`CallInfo`) looking for a function TValue (`tag == 8`), takes its `LClosure`,
and returns `Proto[+0x38]`.  When the proto caps are null it substitutes the
engine's `DEFAULT_CAPS` at base+`0x743d078`.  This is exactly why rewriting
every payload `Proto`'s `+0x38` to a private `~0` mask works.

### 13.4 Consequences

* **The `+0x48 -> +0x18` identity write is not needed for CoreGui.**  For the
  main state that object happens to be an identity-bearing object (we can
  write 8 into it); for a fresh coroutine it is a *different* object whose
  `+0x18` holds a pointer-ish value (the log line
  `[sec] coroutine identity: value -743871360 ... not a sane identity -
  skipped`), which is why `redex_raise_thread` guards the write.  That warning
  is **not** a failure and must not be treated as one.
* **The priming `coroutine.resume` is unnecessary and was the risk.**  It was
  added only to materialise that `+0x48` object.  Nothing in the identity or
  capability path needs it, so it is now opt-in: `/tmp/redex_prime.txt`
  restores the old wrapper + prime sequence for experiments.  Default flow is
  a **single** resume.
* The caps write inside `redex_raise_thread` (`*(*(co+0x28)+0x80) = ~0`) is the
  load-bearing part and still runs unconditionally, before the resume.

### 13.5 Default flow (no toggles)

```
[i] wrapper: two-phase coroutine.create + return th, resume
[i] two-phase: slot0=0x... tag=10 (thread)  slot1=0x... tag=8 (function)
[i] two-phase: co=0x...  +0x48(identity obj)=0x...  +0x28(extra)=0x...
[sec] coroutine identity: +0x48 chain not an identity object (expected on a coroutine; caps below are what count)
[caps] coroutine identity caps *(*(L+0x28)+0x80): ... -> 0xffffffffffffffff
[i] two-phase: raise=0 after 0ms
[i] two-phase resume: cr=0  top=0x...  took 12ms (total 12ms)
```

`cr=0`, a `~0` caps line, and no `permission` warning in the client log is
success.  The `took`/`total` timings say which stage hung if the client ever
freezes again: a large `raise` delta means the state-walk/raise, a large
`resume` delta means the payload itself.

### 13.6 Extra diagnostics (off by default)

* `/tmp/redex_statedump.txt` — full read-only dump of both `lua_State`s plus
  the `+0x48` and `+0x28` objects.  Pure reads; safe to leave on.
* `/tmp/redex_borrow_id.txt` — if the `+0x48` chain is not an identity object,
  point the coroutine's `+0x48` at the **main** state's identity object (which
  we know is valid and carries 8).  Off by default because that object may be
  typed and a foreign pointer there could crash the engine.

## 14. The second wall: "RBXCRASH: DM Lock Violation" — the payload must run on
        the engine's scheduler thread, not on the hijacked OS thread

With §13 in place the two-phase payload finally got identity/caps, stopped
being rejected by the permission gate, and then **killed the client the moment
it touched the DataModel**:

* `/tmp/bytecode_loader.log` ended at `[i] two-phase: raise=0 after 0ms` with
  **no** `[i] two-phase resume:` line, i.e. the process died inside the real
  `coroutine.resume`.
* the client log had exactly one relevant line:
  `[LOGCHANNELS + 1] RBXCRASH: DM Lock Violation`, timestamped against the
  injection.

`DM Lock Violation` is an engine `RBXCRASH`: the DataModel is guarded by a lock
owned by the engine's script thread, and any `game`/`Instance`/`CoreGui` access
from a thread that does not own it aborts the process.

Why this never showed up before: every earlier attempt died **in the permission
gate** (`Current thread doesn't have permissions to access child CoreGui ...`),
which runs *before* the DataModel is touched.  Fixing caps simply moved us past
that gate and into this one.

Consequences:

* **The C-driven resume is unusable.**  The injection lands on a fresh OS thread
  (`tls_id=0`, no DataModel lock).  Driving `coroutine.resume` from C runs the
  payload there → instant abort.
* **`task.spawn` is equally unusable.**  It runs the body synchronously in the
  *caller's* phase, i.e. still on our thread.
* **`task.defer` is the fix.**  It queues the callback onto the engine's
  DeferredLuaJob, which runs on the script thread that owns the DataModel lock.

### 14.1 New default wrapper

```
local __redex_th = coroutine.create(function()
<elevation is done in C on __redex_th while this thread is still parked>
... body ...
end)
task.defer(function()
    local __redex_rok, __redex_rerr = coroutine.resume(__redex_th)
    if not __redex_rok then
        warn("[REDEX-ERR] resume: " .. tostring(__redex_rerr))
    end
end)
return __redex_th
```

Phase A runs on our thread and only *builds* the coroutine; we then raise the
caps mask on `__redex_th` in C (`*(th+0x28)+0x80`, plus the payload protos), and
return.  Deferred work cannot start until the current resumption ends, so the
elevation always lands before `coroutine.resume` runs — on the engine's thread,
with the DataModel lock held.

Expected log tail:

```
[i] wrapper: two-phase coroutine.create + task.defer resume
[i] two-phase: slot0=0x... tag=10 (thread)  slot1=0x... tag=0 (nil)
[caps] coroutine identity caps *(*(L+0x28)+0x80): 0xffffffffffffffff -> 0xffffffffffffffff
[i] two-phase: raise=0 after 0ms
[i] two-phase: payload coroutine 0x... handed to task.defer (engine thread); total 0ms
```

and **no `RBXCRASH`** and no `permission` warning in the client log; the
payload's own `print`/`warn` output should appear there.

### 14.2 Toggles

| toggle | effect |
| --- | --- |
| *(none)* | two-phase + `task.defer` resume (DM lock safe) — default |
| `/tmp/redex_cresume.txt` | two-phase but the C-driven `coroutine.resume` (old behaviour; **aborts on DataModel access**) |
| `/tmp/redex_prime.txt` | adds the leading `coroutine.yield()` + priming resume (C-driven form only) |
| `/tmp/redex_trampoline.txt` | old `task.spawn`/`task.defer` wrapper with no elevation on the state |
| `/tmp/redex_nowrap.txt` | run the chunk directly on `sel->L` (fast, identity 8, kills the client on a yield) |

### 14.3 Open item (resolved in §15): `printidentity()` shows the *engine thread's* identity

Elevation now happens on the engine's scheduler thread, whose `ctx[+0x00]`
(what `printidentity()` reads, §13.1) is set by the engine for whatever script
it is running there — not by us.  Resolved in §15 by rewriting `getctx()` so the
context of descriptor `0x7699fd0` always carries identity 8.

---

## 15. The permission gate and the identity, solved at the engine level

Everything in §11-§14 came down to two per-OS-thread TLS fields that we can
never write on the engine's scheduler thread, and one inlined three-instruction
sequence.  Both are now patched in the engine binary itself, once per process,
at `redex_load()` time (default on, see toggles).

### 15.1 The capability formula, exactly

`caps_setup(L)` (`base+0x275a0f0`, used by the API-invoke gate) and the
`ctx[+0x38]` lazy callback (`base+0x43bc0b3`, armed by the instance gate and by
`printidentity`) contain the *same* inlined sequence — and it occurs exactly
twice in the entire 120 MB image (`grep 'or $0xffffffffffffff00'`):

```
caps = (ctx[+0x30] | 0xffffffffffffff00) & *(L+0x28)+0x80 & *proto_caps(L)
        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
        low byte comes from ctx[+0x30]  <- per-thread TLS, 0x00 on the engine
```

`0xffffffffffffff00` = `~0xff`: only the **low byte** is taken from
`ctx[+0x30]`, and the low byte is the only one that carries permission bits
(`0x8` = RobloxScript → CoreGui / SetCore).  That is precisely why the
`task.defer` payload was refused while `task.spawn` on our own, widened thread
was not.

### 15.2 Patch 1 — the capability low-byte gate  (default ON)

Both `or` sites become `or $-1` (7 bytes -> `48/49 83 c? ff` + 3 NOPs):

| site | function | bytes |
| --- | --- | --- |
| `0x275a131` | `caps_setup(L)` (API gate) | `49 81 cf 00 ff ff ff` -> `49 83 cf ff 90 90 90` |
| `0x43bc0dd` | `ctx[+0x38]` callback (instance gate) | `48 81 cb 00 ff ff ff` -> `48 83 cb ff 90 90 90` |

The formula collapses to `caps = extra_mask & proto_caps`, i.e. exactly the mask
each script's own Proto declares.  For the payload that is `~0` (§13.3: both
inputs were forced to `~0`), so CoreGui/SetCore pass on **any** thread.  A normal
game script still cannot gain anything its Proto mask does not already allow —
the thread-level low-byte gate was only ever a second lock on the same door.

### 15.3 Patch 2 — identity 8 inside `getctx()`  (default ON)

`ctx[+0x00]` is read by `printidentity` (`0x43fd7fe`: `mov (%rax),%r14d`) on
*the running thread*, so it has to be written inside the engine.

`getctx()` is `base+0x29ebe40`:

```
sub_29ebe40(descriptor):
    tls   = *(call_29e6a30() + 0x58)
    ctx   = tls + *(u16*)(descriptor+0x1a)
    bit   = *(u16*)(descriptor+0x18)
    if bitmap[bit]:  goto ret                 ; 0x29ebe7c jb 0x29ebea0
    *(descriptor+8)(ctx, *(descriptor))       ; lazy constructor
    bitmap[bit] = 1
ret:
    mov %rbx,%rax ; add $8,%rsp ; pop rbx ; pop r14 ; pop r15 ; pop rbp ; ret
```

Two patches, applied together (they are byte-verified before writing):

* `0x29ebe7c`: `72 22` -> `72 0a` — retarget the "already constructed" jump from
  the old epilogue to the start of the rewritten tail.
* `0x29ebe88` (40 bytes, the bitmap update + epilogue) -> a runtime-assembled
  stub:

```
 41 0f b7 46 18           movzwl 0x18(%r14),%eax     ; this descriptor's bit
 49 0f ab 87 f0 03 00 00  bts    %rax,0x3f0(%r15)   ; bitmap: set "constructed"
 83 f8 5e                 cmp    $0x5e,%eax         ; bit 94 == 0x7699fd0 only
 75 06                    jne    .skip
 c7 03 08 00 00 00        movl   $0x8,(%rbx)        ; ctx[+0x00] = identity 8
.skip:
 48 93                    xchg   %rbx,%rax          ; return the ctx
 48 83 c4 08 5b 41 5e 41 5f 5d c3   ; add $8,%rsp ; pop rbx/r14/r15/rbp ; ret
```

Notes:

* `bts` replaces the four-instruction `mov $1/shl/shr/or` bitmap update: with a
  memory destination it computes `bitbase + (bit/64)*8` and sets `bit%64`, which
  is byte-for-byte the same word as `0x3f0(%r15,%rcx,8)` with `rcx = bit>>6`.
  `bts` also runs on the fast path now; the bit is already set there, so it is a
  no-op.  On the construction path the bit is still set *after* the constructor.
* Bitmap bits are allocated one per registered context, so `bit == 94` identifies
  descriptor `0x7699fd0` **exactly**; every other descriptor's context keeps its
  own layout untouched.  The bit is read back from the descriptor at patch time,
  so the stub always matches the build (an `imm32` form is emitted if the bit
  ever exceeds 255).  If the descriptor is not yet initialised (`bit == 0` or
  `off == 0`) the identity patch is skipped and logged.
* `%rbx` still returns the ctx (`xchg`), and `rbx` itself is restored by the
  following `pop %rbx`, so the callee-saved set is intact.

The 40-byte region is exactly `0x29ebe88..0x29ebeaf` (the tail of the old
function plus its two `cc` pad bytes); the function after it starts at
`0x29ebeb0` and is untouched.  Verified by re-disassembling the patched bytes
out of the image before shipping.

### 15.4 Self-check line

`redex_load()` calls `getctx(0x7699fd0)` again right after patching, so the log
must contain:

```
[i] engine patch: ctx desc 0x7f.. bit=94 off=0x1f0
[i] engine patch: identity stub = 41 0f b7 46 18 49 0f ab 87 f0 03 00 00 83 f8 5e 75 06 ...
[i] engine patch: 4/4 applied (caps=1 identity=1)
[i] engine patch: verify local ctx=0x.. identity=8 caps=0xffffffffffffffff
```

`identity=8` there is proof the stub executes.  (Note: each Execute `dlopen`s a
*fresh* copy of the loader, so the patches are re-applied every run; the patch
helper treats "already equal to the replacement" as success, so a second run
logs `4/4` again instead of "refusing to patch".)

### 15.5 Toggles

| toggle | effect |
| --- | --- |
| *(none)* | both engine patches applied — default |
| `/tmp/redex_noengpatch.txt` | skip both (back to the §14 behaviour) |
| `/tmp/redex_nocapsor.txt` | skip the capability low-byte gate only |
| `/tmp/redex_noid8.txt` | skip the identity-8 stub only |

### 15.6 Risk notes

* Patch 1 affects every script's capability low byte, but the result is bounded
  by that script's own `extra & proto` mask, so nothing gains a capability its
  Proto does not already declare.
* Patch 2 makes every context of descriptor `0x7699fd0` report identity 8 on
  every thread.  Engine paths that branch on the identity (e.g. the
  `0x2651b9d` telemetry guard `if (id != 0 && id != 9)`) will now take the
  "script" branch.  If the client misbehaves, drop
  `/tmp/redex_noid8.txt` and keep the capability fix.

---

## 16. The executor library: `loadstring` / `HttpGet` / `request`

Identity 8 plus full capabilities (§15) is *not* enough for the three globals an
executor is expected to provide, because they are closed by **separate**, hard
coded gates that never consult the identity.  Nine small rewrites open them;
the ninth is `require`, which the engine only refuses because the caller is not
seen as a RobloxScript (patch 9).

### 16.1 The gates

| # | site | original | becomes | what it is |
| --- | --- | --- | --- | --- |
| 1 | `0x43fd325` | `0f 85 bd 02 00 00` | `90 x6` | `test $0x8,%eax` -> "loadstring is not available" (RobloxScript-only) |
| 2 | `0x43fd361` | `0f 84 5a 02 00 00` | `0f 84 f0 00 00 00` | `je 0x43fd5c1` -> `je 0x43fd457` (skip the closure/env argument checks) |
| 3 | `0x43fd36e` | `0f 84 4d 02 00 00` | `0f 84 e3 00 00 00` | same retarget |
| 4 | `0x43fd382` | `0f 84 57 02 00 00` | `0f 84 cf 00 00 00` | same retarget |
| 5 | `0x43fd38f` | `0f 84 4a 02 00 00` | `0f 84 c2 00 00 00` | same retarget |
| 6 | `0x3a1c2c8` | `75 17` | `90 90` | `game:HttpGetAsync` "non-networked DataModel" gate |
| 7 | `0x4c65df1` | `0f 85 16 02 00 00` | `90 x6` | "Http requests can only be executed by game server" (jne) |
| 8 | `0x4c65de4` | `0f 84 23 02 00 00` | `90 x6` | same error block, `ctx == NULL` path (je) |
| 9 | `0x27604ec` | `0f 84 9f 06 00 00` | `90 x6` | `require`: "Cannot require a non-RobloxScript module from a RobloxScript" |
| 10 | `0x6a4aac6` | `74 6c` | `90 90` | `game:HttpGetAsync`: second gate, the `Trust check failed` verdict (`test %al,%al; je` after `call 0x23dda00(url, esi, 0, 0)` in the shared HTTP entry at `0x6a4aa12`) |
| 11 | `0x3a1c04d` | `e8 aa f7 ff ff 44 8b 38` | `45 31 ff` + `90 x5` | `game:HttpGetAsync(url, X)`: the generated Lua thunk for its second parameter (`HttpRequestType`) called `Variant::as<HttpRequestType>` and raised `Unable to cast <T> to HttpRequestType` for anything that was not a Lua number or enum value.  Replacing that call plus its immediate dereference with `xor r15d,r15d` makes a rejected value resolve to `0` = `HttpRequestType::Default`.  Deliberately done at this single call site rather than inside `as<T>` (`0x3a1b7fc`), which is shared with the non-Lua `variant_cast` path at `0x4c75010`.  The fast path for numbers/enums and the declared-default path (`0x3a1c06a`) are untouched, and the `Variant` is still released. |

`0x43fd457` is the shared "proceed" label of the engine's own `loadstring`; the
four retargets keep its argument handling but skip the closure/environment
validation that a plain string chunk can never satisfy.  The HTTP pair is
bypassed outright, which is what makes `HttpService:GetAsync/RequestAsync`
(whence `HttpGet`/`request`) reach libcurl.  A successful call now fails with a
real curl error (`HttpError: ConnectFail` for `http://127.0.0.1:1/`), which is
the proof the gate is open and the request really left the process.

Patch 9 is different in kind: `require` is refused with "Cannot require a
non-RobloxScript module from a RobloxScript" purely because the caller is not
seen as a RobloxScript, so opening it is simply what identity 8 would have done
had the check consulted the identity at all.

### 16.2 The Luau preamble

`HttpGet`, `request` and `http_request` need no native code at all: they are
thin wrappers over `HttpService:GetAsync` / `HttpService:RequestAsync`.  The
same chunk also installs the environment globals every executor is expected to
have: `_G`, `getgenv()` and `getrenv()`.  A 1832-byte chunk
(`redex_preamble()`, 45 lines) is prepended to the payload so these names exist
in the payload's own environment *before* the user's script runs, exactly where
an executor writes them.  It goes through `rawset` / `setreadonly` fallbacks
because the script environment is usually protected by a `__newindex` sandbox.
It also `pcall`s `HttpEnabled = true` first.

`_G` is the payload environment itself, so `_G.IY_DEBUG = x` and plain
`IY_DEBUG = x` are the same slot; `getgenv()` returns that same environment.
`getrenv()` is currently an alias for `getgenv()` — it returns the payload
environment, *not* the engine's real global table.

The payload environment is the **same table on every run**: `_G`, `getgenv()`
and `getfenv(1)` all resolve to it, and a global one run writes is still there
for the next one.  Measured on the live client: a probe sets `P29_GUARD = true`,
the following probe sees `P29_GUARD == true` and its top-level
`if P29_GUARD then return end` fires; likewise `IY_LOADED`, written by IY's
line 6, is still `true` in later runs and IY's own guard then refuses to build a
second GUI (a third IY injection left the CoreGui label count unchanged at 2).

> Correction: §16.2 originally recorded the opposite ("own fresh environment
> table", ~132 keys per run, globals not visible to the next run).  That
> observation was taken while the payload still ran on a hijacked thread that
> did not carry the state's `L->gt`; with the current two-phase/task.defer path
> the chunk is loaded with `env = 0`, and Luau's `loadsafe()` resolves that to
> `L->gt` (`luau/VM/src/lvmload.cpp`: `(env == 0) ? L->gt : hvalue(...)`), i.e.
> the steady global table.  Anything a script must persist can live in a global,
> exactly as on a real executor.

The prepend (45 lines) plus the two-line `xpcall` wrapper shift every payload
line number by exactly **47**.  Subtract 47 from any `bytecode_loader:NNNN`
position the client reports to get the line in *your* script.

### 16.3 Toggles

| toggle | effect |
| --- | --- |
| *(none)* | all nine patches applied — default |
| `/tmp/redex_noengpatch.txt` | skip the whole §15 + §16 + §17 group |
| `/tmp/redex_noexecpatch.txt` | skip the §16 group only |

### 16.4 `_G` note

The payload environment ships **without** `_G` (`rawget(env, "_G") == nil`), so
a script doing `_G.x` used to die with `attempt to index nil with 'x'` — that was
the first error Infinite Yield hit.  The preamble (§16.2) now installs
`_G` = the payload environment, so `_G[name]` is an ordinary global read/write
again.  Plain global access and `getfenv(1)` still work.

### 16.5 Verifying the patches in a live client

All rewrites are in live memory, so they can be checked without touching the
running game: take the base of the first `libroblox.so` mapping (offset
`00000000`) from `/proc/<pid>/maps`, then read `/proc/<pid>/mem` at
`base + site`.  A healthy client shows

| site | bytes |
| --- | --- |
| `0x27604ec` (require) | `90 90 90 90 90 90` |
| `0x43fd2c8` (loadstring entry) | `48 b8 .. .. .. .. .. .. .. .. ff e0` |
| `0x275a131` / `0x43bc0dd` (caps) | `49 83 cf ff` / `48 83 cb ff` |
| `0x29ebe7c` (identity) | `72 0a` |
| `0x43fd325`, `0x3a1c2c8` (gates) | `90 x6`, `90 90` |

Reading `/proc/<pid>/mem` of a sibling process needs `ptrace_scope <= 1` for the
same user; otherwise verify from inside the client (the loader's own log/stderr).

---

## 17. Native `loadstring` — the client ships no source compiler

### 17.1 The finding

The engine's `loadstring` (`0x43fd2c8`) does **not** compile source.  Its
implementation funnels the input straight into `0x27542aa`, which is Roblox's
*bytecode* wrapper: magic `0xe009325b4a107a52` (`RSB1`), zstd, decrypt.  It only
ever deserializes precompiled chunks.

Decisive evidence: every Luau compiler diagnostic is **absent** from the binary
("Expected 'end' ...", "Expected identifier ...", "unexpected symbol near",
"<eof>' expected near", "Cannot use '...' outside a vararg function", "Unknown
require", "Bytecode version mismatch").  Only a handful of unrelated strings
("Malformed number", "Unexpected token", "SyntaxError") exist elsewhere.  There
is no source parser to un-gate: `loadstring("return 1")` can only ever come back
`nil`.  Note this also means patch #1 in §16 can never make `loadstring` *work*;
it only makes it *reachable*.

### 17.2 The fix — redirect the C function entry

This loader already links a real Luau compiler plus the opcode remapper this
build needs (`RedexOpEncoder`, `Sinv[Linv[std]]`).  So `redex_load()` rewrites
the *entry point* of the engine's `loadstring`:

```
0x43fd2c8:  48 b8 <imm64 handler>   movabs %rax, &redex_loadstring_handler
             ff e0                    jmp    *%rax
```

(12 bytes, replacing `push rbp; mov rbp,rsp; push r15; push r14; push r13;
push r12` — the original prologue is far longer, so no other code is disturbed.
The rewrite is `patch_entry_redirect()`, which also accepts and re-points an
already-installed redirect, because each Execute `dlopen`s a fresh copy of the
loader.)

The handler is a plain `lua_CFunction`, entered by the VM with
`L->base (+0x60)` = argument 1 and `L->top (+0x70)` = one past the last argument
(the engine's own body reads the same fields, which is how the ABI was
confirmed); it returns the number of results, taken from the top of the stack.
C closures get `c->stacksize == LUA_MINSTACK` (20), so a single extra push is
safe.

It does:

1. `lua_tolstring(L, 1, &len)` — see 17.3 for why *not* `0x686875e`.
2. `lua_tolstring(L, 2, &nlen)` for the optional chunk name (absent/nil ->
   fall back to the source, `luaL_optstring(L, 2, s)` semantics).
3. `Luau::compile(source, {opt=1,debug=1}, ParseOptions{}, &encoder)` after
   pinning `FInt::LuauRecursionLimit` / `LuauParseErrorLimit` and neutralising a
   comma-decimal `LC_NUMERIC`.
4. `lua_pushnil` (`0x26f85db`) **first**, then `luau_load` (`0x27547f2`, env 0 =>
   `L->gt`, i.e. the caller's environment), returning 1 on success / 2 on
   failure.  Pushing the nil first is what keeps the Lua 5.1
   `(nil, message)` ordering, and on success the VM copies only the top value.

Compile errors are delivered through Luau's built-in bytecode error channel: a
blob whose byte 0 is `0` means "the rest of the blob is the error message", and
`luau_load` pushes it.  The handler passes `"="` as the chunk name for that
channel, which makes `luaO_chunkid()` expand to the empty string, so the message
arrives verbatim (`:1: Expected identifier when parsing expression, got ')'`).

The opcode remap table is cached in `g_opmap[256]` / `g_opmap_ok` by
`redex_load()` (the handler must compile on demand, and `pread`ing
`/proc/self/mem` per call would be wasteful).  If the map could not be read the
handler refuses to hand the engine a chunk instead of mis-dispatching:
`loadstring: opcode map unavailable`.

### 17.3 A raise out of a C function is **fatal** here

`0x686875e` is the engine's raising string accessor: it raises
`invalid argument #1 to 'loadstring' (string expected, got nil)`.  That raise is
**not recoverable from the payload**:

```
RBXCRASH: UnhandledException (13lua_exception invalid argument #1 to 'loadstring' (string expected, got nil))
```

— and it fires **even inside `pcall`**, because the payload is a deferred
coroutine on the engine's scheduler thread and a `lua_exception` thrown out of a
C function escapes the protected frame as an unhandled C++ exception, taking the
whole client down.  (`pcall` *does* catch genuine Lua-level errors raised from
compiled bytecode, e.g. `error('boom')` inside a loaded chunk — it is only the
C-function `lua_exception` path that is fatal.)

Therefore the handler uses `lua_tolstring` (`0x2755b34`) — the same core,
out of which `0x686875e` is built — which answers `NULL` instead of raising, and
reports a non-string argument as `nil, "loadstring: string expected, got <type>"`
instead.  Type names come from a small table that mirrors the engine's own type
name table (`0x725a120`; it is filled in by a runtime relocation, so it cannot be
read from the file).

### 17.4 Verified behaviour

```
types      | function | function | function | function     (loadstring, HttpGet, request, http_request)
basic      | true | function ; run | true | 42            loadstring("return 6 * 7")()
syntaxerr  | true | nil | :1: Expected identifier when parsing expression, got ')'
badarg-nil | true | nil | loadstring: string expected, got nil
badarg-bool| true | nil | loadstring: string expected, got boolean
badarg-tab | true | nil | loadstring: string expected, got table
number     | true | nil | :1: Expected identifier ... got '12345'   (numbers still convert)
numname    | true | function                                   loadstring(src, 12345)
named      | true | function                                   loadstring(src, "=named")
```

Plus, from earlier runs: the loaded chunk sees the caller's environment
(`type(game)`, `type(workspace)`, `type(print)`), a runtime error inside a
loaded chunk is catchable and carries the right chunk id
(`[string "error('boom')"]:1: boom`), `loadstring` inside a loaded chunk works
(nested), varargs work, `printidentity()` still reports 8, and `HttpGet` /
`request` still reach libcurl.

### 17.5 Log lines

```
[i] redirect @0x7f....d2c8 already installed - re-pointing to 0x7f....
[i] engine patch: 14/14 applied (caps=1 identity=1 exec=1)
[i] executor preamble: 1832 bytes prepended (HttpGet/request/_G/getgenv/getrenv; loadstring is native, see §17)
[i] loadstring: first call (12 bytes source, name "return 6 * 7") -> compiled
```

### 17.6 Toggles / reset

| action | effect |
| --- | --- |
| restart the client | `0x43fd2c8` returns to the original prologue (patches are in live memory only) |
| `/tmp/redex_noexecpatch.txt` | skip §16 **and** the §17 redirect |

If a future client build changes `0x43fd2c8`, the redirect is refused (the bytes
match neither the expected prologue nor an existing `48 B8 ... FF E0`) and
`loadstring` degrades to returning `nil` — never a crash.

### 17.7 Limitation: `getfenv` inside a chunk created by this `loadstring`

`getfenv` and the other introspection builtins run through Roblox's capability
verifier (`Capabilities::Check`, `0x6a27fb0`), and a chunk produced by our
handler is not a RobloxScript closure, so the verifier refuses:

```
The current thread cannot call 'getfenv' - the target uses APIs not available
in the current sandbox
```

The refusal happens *before* the function runs, so it is an ordinary Lua error
and `pcall` catches it.  It is not currently a blocker for Infinite Yield: its
single `getfenv(v).script` call (source line 8707) executes in the payload
context, not inside a chunk created by our `loadstring`.

---

## 18. Reading a payload error in the client log

The loader's payload wrapper catches a top-level error and reports it as

```
Warning: [REDEX-ERR] bytecode_loader:<line>: <message>
  <one traceback line per frame, innermost first, ending at the wrapper>
```

`<line>` is the line in the **wrapped** source, i.e. *your* line + 47 (§16.2).
The wrapper's error handler is itself the last function in that source, which is
why the traceback's first line is a `bytecode_loader:134xx`-style line that does
not exist in your script.

Two engine error shapes are worth recognising:

| message | meaning |
| --- | --- |
| `Unable to assign property X. <T> expected, got <U>` | an ordinary property write with the wrong value type |
| `invalid argument #2 (string expected, got number)` | the **property name** was a number: a descriptor's props table has a stray array element, e.g. `{currentShade1, Name="x"}` where `BackgroundColor3=currentShade1` was meant |
| `invalid argument #3 (Instance expected, got number)` | `Parent = <non-instance>` |

The reason the second row is argument 2 and not 3: `Instance.__newindex` is
entered as `(self, key, value)`, so a bad *key* is reported as argument 2 while a
value rejected by a dedicated setter is reported as argument 2 as well — only
the generic `Parent` path mentions argument 3.  `pairs()` iterates a table's
array part first, so a stray leading element is the very first thing such a
descriptor applies.

---

## 19. Infinite Yield (the end-to-end test payload)

The payload used to validate §16/§17 is Infinite Yield's `source` — the script
kept at `/tmp/bytecode.lua`.  Pristine — i.e. with the typo below — it is
487 773 bytes, md5 `b2bf702da7f9ec83fc469f89c850c2bd`, kept at
`/tmp/opencode/bak/bytecode.lua`; with the one-line fix it is 487 790 bytes,
md5 `6bc68c85d076fb9e6a17298abbc1fc86`, kept at
`/tmp/opencode/bak/bytecode_fixed.lua`.  Four findings from that run are worth
keeping:

* **A stray array element in a props table is fatal.**  IY source line 2356 read
  `{49,"Frame",{currentShade1,BorderSizePixel=0,...}}`; it must read
  `{49,"Frame",{BackgroundColor3=currentShade1,...}}`.  `pairs()` visits the
  array part first, so the numeric key `1` reaches `Instance.__newindex`, which
  raises `invalid argument #2 (string expected, got number)` and aborts the
  payload at the very first GUI.  The sibling descriptors (2305, 2348, 2358,
  2359) all spell the property out, and a brace/string-aware scan of both
  `create({...})` blocks finds no other such element — so the copy was otherwise
  structurally sound (that scanner is kept at `/tmp/opencode/scan_descriptors.py`
  and walks every `create({...})` call site with a brace/string-aware tokenizer).
  See §18 for how that error reads in the log.
* **`IY_LOADED` does block a re-run** (and should).  IY's first statement is
  `if IY_LOADED and not _G.IY_DEBUG then return end`, and line 6 does
  `pcall(function() getgenv().IY_LOADED = true end)`.  `getgenv()` is the
  persistent payload environment (§16.2), so after one injection the flag is
  still set and the next injection returns immediately — verified: a third IY
  injection left the CoreGui "Infinite Yield" label count at 2, unchanged.  To
  load IY again in the same client, either run `IY_LOADED = nil` once or set
  `_G.IY_DEBUG = true` (IY's own documented override).
* **Network.**  IY fetches assets, the command list and thumbnails from
  `raw.githubusercontent.com`, `games.roblox.com` and `thumbnails.roblox.com`
  (12 `game:HttpGet` sites).  Those fail with real `HttpError`s on a machine
  without internet; with the gates open (§16.1) the failure is an ordinary
  catchable error from libcurl instead of a hard gate.  `game:HttpGet` itself
  did not exist before §20, so every one of those call sites raised
  `HttpGet is not a valid member of DataModel "Ugc"`.
* **Verified end to end.**  With line 2356 fixed, an instrumented copy — three
  `print`s: after the guard, just inside the `reference` builder (i.e. after the
  `eventEditor` builder had returned), and at the final line — ran to the end
  with **no** `[REDEX-ERR]` at all and printed `eventEditor=table`.  That is the
  very `create()` call which used to raise, now returning a finished GUI; the
  client stayed alive and responsive.  Both runs used the same loader
  (`14/14` patches live), so the only variable was the one-line fix.

---

## 20. `game:HttpGet`: the read-only instance metatable, and how it is opened

§16 gave the payload a global `HttpGet()`/`request()`, which is enough for
scripts that were written against an executor's globals.  Infinite Yield is not:
12 of its sites call the **engine method** `game:HttpGet(url)`, and this build
simply has no `HttpGet` member on `DataModel` (the member-name table at
`0x2e61b1` does not contain it), while the nearest relative fails too:

```
game.HttpGet                 -> HttpGet is not a valid member of DataModel "Ugc"
game:HttpGetAsync(url)       -> Trust check failed          (http and https)
```

The only remaining route is to *add* the method in Lua by wrapping the instance
metatable's `__index`.  Two engine-side facts blocked that, both now handled.

### 20.1 Seeing the real metatable (§18)

`getmetatable` is `luaB_getmetatable` at `0x6869120`.  It always routes through
`luaL_getmetafield(L, 1, "__metatable")`; the engine fills that field with the
string `"The metatable is locked"`, so Lua only ever saw a string.  §18 patches
the function to skip the `__metatable` lookup (`ENG_GETMT_LOCK 0x6869144`,
toggle `/tmp/redex_nomtpatch.txt`), after which
`getmetatable(game)` returns a real table.  `lua_getmetatable` (`0x6867456`) is
unchanged, so `typeof`/reflection are unaffected — `typeof(game)` is still
`Instance`.

### 20.2 The flag byte: `LuaTable + 0x7`, bit 0

The table is **read-only**, so `rawset(mt, "__index", f)` raised
`attempt to modify a readonly table` (the message is raised by the single thunk
at `0x686f9cb`).  All ten of that thunk's call sites test the same byte:

```
26f6dcf:  80 7a 07 00     cmpb $0x0,0x7(%rdx)
26f6dd3:  0f 85 ...        jne  <error block>
```

Determined empirically rather than from headers, because the client's `Luau`
revision differs from the tree in `luau/`:

* `table.freeze({x=1})` makes writes raise the same error and changes exactly
  one byte versus an identical unfrozen table: `+0x7` goes `00` → `01`.
* The instance metatable's byte reads `03` (bit 0 read-only, bit 1 "array
  carries a tag-method cache" — a cache flag Luau recomputes, so clearing the
  whole byte is safe), a plain table's reads `00`.
* `+0x1` is the type tag (`07` table / `09` userdata), `+0xc` is `lsizenode`
  (1 for a one-entry table, 3 for the metatable), and `+0x10/+0x18/+0x20` hold
  the `metatable`/`array`/`node` pointers — which is why the peek below can be
  read as a check.
* Every instance shares this one metatable: `getmetatable(game)`,
  `getmetatable(workspace)` and `getmetatable(game:GetService("Players"))` are
  the same table, so one write covers the whole class hierarchy.

### 20.3 Two new native commands: `peek` / `poke`

The chunk name of the redirected `loadstring` is already a command channel
(§17), and argument 1 is reachable as a raw `TValue` at `L->base` (`value` at
`+0`, tag at `+0xc`).  That lets a command receive an **object by reference**,
which is what the unlock needs:

```
loadstring(tbl, "\1RedEx\1poke\1" .. "7:0")     -- writes the byte, answers "03:00"
loadstring(tbl, "\1RedEx\1peek\1" .. "6:4")     -- hex dump, answers "00 03 00 00"
```

`redex_native_rpc()` accepts only tag `7` (`LUA_TTABLE`) and `9`
(`LUA_TUSERDATA`), and refuses `poke` on a userdata, so the write cannot land on
an instance.  Every other command (`readfile`, `writefile`, `isfile`,
`listfiles`) is unchanged and still keys off the `\1RedEx\1` marker.

### 20.4 The preamble now opens and hooks the metatable

```lua
local mt = getmetatable(game)
loadstring(mt, "\1RedEx\1poke\17:0")                  -- clear read-only
mt.__index = function(self, k)                        -- works now
    if k == "HttpGet" then return __hg end
    return oldindex(self, k)
end
mt.__namecall = nil                                   -- route :method() via __index
```

`__namecall` is dropped because Luau's NAMECALL only consults it *when
present*; with it gone, `game:HttpGet(url)` resolves through `__index` and the
method comes back to Lua.  `__hg` accepts both spellings
(`game:HttpGet(u)` and `game.HttpGet(game, u)`): it fetches the first string
argument, so IY's `game:HttpGet(url)` works unchanged.  `setreadonly` and
`getreadonly` are implemented over the same `poke`/`peek` pair, so an
executor-style `local mt = getrawmetatable(game); setreadonly(mt, false)` does
what scripts expect.

### 20.5 Verified on the live client (01:03–01:07 UTC, PID 31892)

| check | result |
| --- | --- |
| `printidentity()` | `Current identity is 8` |
| `getmetatable(game)` | `table` (was a string) |
| unlock | `rpc poke +0x7 03:00 -> 00`, then `rawset(mt, …)` succeeds |
| hook | `__REDEX_HTTPGET_HOOKED = true`, `type(game.HttpGet) == "function"` |
| `game:HttpGet("https://example.com/")` | `string`, 577 bytes |
| `game.HttpGet(game, url)` | `string`, 577 bytes |
| `request{...}` | `table`, `StatusCode 200`, body 577 bytes |
| file API | `writefile`/`readfile` round trip, `isfile` true/false, `listfiles` 1 |
| `gethui()` | `CoreGui`; `game.CoreGui.RobloxGui` reachable |
| `StarterGui:SetCore("SendNotification", …)` | no error (identity 8 path) |
| engine sanity | `typeof(game)=Instance`, `GetService`, `IsClient`, `Instance.new` |
| Infinite Yield | `CoreGui` label `Infinite Yield FE v6.4.2`, no `[REDEX-ERR]` |
| client | never crashed or froze; PID unchanged throughout |

Toggles: `/tmp/redex_nomtpatch.txt` disables §18 (the `getmetatable` patch), and
`/tmp/redex_noengpatch.txt` disables the whole §15–§18 group.  With §18 off,
`getmetatable(game)` returns the lock string again and the preamble falls back
to printing `[RedEx] instance metatable is read-only; game:HttpGet not
installed` — the same message the failed first attempts produced.


## 21. Asset / animation loading and `game:HttpGetAsync`

Measured on the live client 01:50–01:55 UTC (client was restarted by RedShed,
new PID **25130**, new session log, `/tmp` wiped → the loader was re-injected).
Probes: `/tmp/opencode/probe33.lua` … `probe37.lua`.

| call (identity 8 + caps) | result |
|---|---|
| `game:GetObjects("rbxassetid://…")` | **method does not exist**: raises `GetObjects is not a valid member of DataModel "Ugc"` (catchable with `pcall`, the payload survives) |
| `KeyframeSequenceProvider:GetKeyframeSequenceAsync(url)` | raises `Animation failed to load, assetId: %s` → unusable |
| `KeyframeSequenceProvider` / `AnimationClipProvider` / `InsertService` | services exist (`FindFirstChild` → `ClassName`) |
| `Animator:LoadAnimation(Animation{AnimationId="rbxassetid://…"}):Play()` | **works** on R6 (`Priority = Action4`), track observable via `GetPlayingAnimationTracks()` |
| `game:HttpGet(url)` | works from every tested context: direct, `task.spawn`, `task.defer`, `RunService.Heartbeat` (each returned the 1345-byte remote script) |
| `game:HttpGetAsync(url)` | **works** as of §21.1 (gates 10 + 11 in §16.1); a bad scheme surfaces as a real `HttpError: InvalidUrl` |
| `game:HttpGetAsync(url, true)` | **works** — gate 11 (see §16.1).  This is the form every reanimate script uses, and the engine's declared `HttpRequestType` second parameter is what rejected the boolean. |

Consequences:

* The classic "fun animation" pattern — fetch the `KeyframeSequence` through
  `game:GetObjects` (or `KeyframeSequenceProvider`) and tween the `Motor6D`
  `Transform`s by hand — **cannot work in this client**, regardless of
  identity/caps.  The supported route is the engine's own player:
  `Animator:LoadAnimation` + `track:Play()`.
* Scripts that call `game:HttpGetAsync` internally (e.g.
  `newnetlessreanimate.lua` → `ZendeyReanimate.lua`) used to fail at their own
  fetch step.  Both blockers are now removed in the engine (§16.1 gates 10 and
  11), so that chain can get past its `loadstring(game:HttpGetAsync(url, true))`
  line.  `HttpGetAsync` is also on the preamble's `__index` alias list, so the
  dot form and the global form work too.
* **`firesignal` cannot fire real engine signals.**  It works for anything that
  actually has a `Fire` member — an `Instance.new("BindableEvent")`, or a table
  with a `Fire` field — but a genuine `RBXScriptSignal` has **no** `Fire`
  member, so `firesignal(lp.CharacterAdded, …)` returns `false` and no callback
  runs.  Firing an engine signal from Lua needs the signal's internal
  `RBX::Signal`, or a `getconnections(signal)` implementation to invoke each
  connection's `Function`; neither is reachable from Lua alone, and neither is
  implemented.  (An earlier attempt to intercept `__namecall` for this was
  proven useless: the engine resolves real class members natively and bypasses
  `__namecall` *and* `__index`.)
* `ZendeyReanimate.lua` additionally wants `sethiddenproperty` (×12),
  `gethiddenproperty`, `setfflag`, `firesignal`.  As of §22 the two hidden-
  property functions are **natively implemented**; `setfflag`/`firesignal`
  remain unavailable, so that remote script still cannot finish end to end
  (it died at its own line ~152, `v[1](unpack(v[2]))` inside its
  `SteppedSingleEvents` queue).
* One `Function HttpService.GetAsync is not safe to call in parallel` error was
  seen once (01:50:47) and did not reproduce; the loader already saves and
  restores the parallel flag (`[parallel] ctx+0x515 restored to 0`).

Fixed user script: `REDEX/eglenceli_animasyonlar_fixed.lua`
(md5 `bdee0a50f205947a25e5b27517cd734e`), verified live: GUI
`CoreGui.CustomAnimationGui`, six buttons `LayoutOrder` 1…6, `Play("4966833843")`
→ exactly one playing track `rbxassetid://4966833843`, `Stop()` → zero tracks and
`Animate.Disabled = false`.

## 22. `sethiddenproperty` / `gethiddenproperty` — native (loader §19)

Implemented in `bytecode_loader_v2.cpp` §19 (native RPC commands
`sethiddenproperty` / `gethiddenproperty`, preamble wrappers
`__redex_def`'d after `listfiles`).  Replaces the earlier pcall-based
stub that could only echo plain Lua members.

How it works (all offsets build 2.741.0.1061):

* The Lua wrapper calls `__redex_rpc(inst, "\1RedEx\1<cmd>\1<prop>" [, value])`,
  so the RPC frame is `loadstring(inst, chunk)` for get and
  `loadstring(inst, chunk, value)` for set — the engine setter reads its
  value from **Lua stack index 3** of the current frame in every type branch,
  hence the deliberate 3-arg frame.
* Argument 1 → Instance: engine `0x2755f9e(L, idx, *(u32*)0x7439b50)` — the
  exact toInstance core the reflection bindings use (tag global `0x7439b50`
  is what the instance pusher `0x26fe01c` stamps; payload[0] = Instance*).
  NULL → `nil, "…not an Instance"` (no raise).
* Property name → u16 member id via `0x2755252` (registry lookup; 0xffff =
  no member).  Id → `{PropertyDescriptor*, flags}` via the registration
  vector (`begin = *(u64*)0x7699ae8`, entry stride 0x10, slot 0 dummy).
  Class range check identical to `__newindex`'s:
  `(u16)(instClass+0x1b8) − (u16)(declClass+0x1b8) ≤ (u16)(declClass+0x1ba)`
  with `instClass = *(inst+0x18)`, `declClass = *(member+0x30)`.
* Scriptability gate: single flag bit `PropertyDescriptor+0x8b & 0x10`.
  The handler flips it per call (`|= 0x10`, restored after) — every gate
  site in setter (`0x27711d6`, `0x277173d`) and getter (`0x27624e0`,
  `0x2762926`) tests that same bit.
* Engine calls run inside `luaD_pcall` (`0x2755325`) via pfuncs
  `redex_hidden_set` / `redex_hidden_get` (raises C++ `lua_exception` on
  type mismatch; a raise escaping the RPC handler would RBXCRASH, see §17):
  set → `0x2771197(L, &holder, ctx, member, flags)`; get →
  `0x2762495(L, &holder, ctx, member, 0)` which pushes exactly one value.
  Trace context built as the engine does (`0x29ebe40(0x7699fd0)`, +0x38 =
  `0x43bc0b3`, +0x20 = L).
* Results: set → `true` / `nil+msg`; get → the pushed value, or `nil+msg`
  on failure (the native side verifies the getter actually pushed before
  returning 1, so a failed get can never echo an argument).  All failures
  are logged to `/tmp/bytecode_loader.log` as `rpc <cmd> <prop>: <msg>`.
* `ZendeyReanimate.lua`'s 12 `sethiddenproperty` calls and its
  `gethiddenproperty` use now have a real implementation to hit; live test
  still pending a RedShed relaunch (client was down at build time).



---

## 23. Upvalue reflection — `getupvalue` / `setupvalue` / `debug.*`

Added 2026-10-19 (loader rebuilt at 21:10 local).  Verified live on PID 14769
(place 123974602339071).

### 23.1 Closure layout in this client

The client's `Closure` is **not** upstream Luau's layout.  Measured from
`LClosure` objects created by the live VM:

| offset | field | notes |
|---|---|---|
| `+0x00` | CommonHeader | `tt`/`marked`/`memcat` |
| `+0x03` | `isC` byte | 0 = Lua closure, 1 = C closure |
| `+0x04` | **`nupvalues`** | one byte, authoritative |
| `+0x05` | `stacksize` | |
| `+0x06` | `preload` | |
| `+0x08` | `gclist` (8 B) | |
| `+0x10` | `env` (8 B) | |
| `+0x18` | `l.p` Proto\* (8 B) | |
| `+0x20` | `uprefs[]` | 16 bytes per upvalue |

Each `upref` is a 16-byte record: `TValue.value @+0x00` (8 B),
`TValue.extra @+0x08` (4 B), `TValue.tt @+0x0c` (4 B).
Open upvalues are stored indirectly: `tt == 16` (UPVAL) means `value` is an
`UpVal*` and the real value lives at `UpVal->v` (verified: `upvraw` reported
`u0 tt=16 rtt=3 val=0x0 uv=0x7fe8...`).

**Gotcha:** Luau constant-propagates simple captures.  `local a = 1;
local function f() return a end` really does produce `nupvalues == 0`; an
earlier "nupvalues offset is broken" diagnosis was a false alarm.  Use a
**mutated** upvalue (`counter = counter + 1`) to force real captures.

### 23.2 Native RPCs

Added next to the existing RPC family (chunk-name protocol, §17):

| RPC | args | result |
|---|---|---|
| `upvcount` | func | `nupvalues` as decimal string (0 for C/light funcs) |
| `upvname` | func, index | upvalue name, `nil` if the name array is not resolvable |
| `upvval` | func, index | current value (dereferences open UpVals) |
| `upvset` | func, index, value | writes through `UpVal->v` (arg3 = new TValue at `argbase+32`) |
| `upvraw` | func | one-line diagnostic dump (`isC`, `nup`, per-upref tt)` |
| `cinfo` | func | 128-byte hex dump of the closure header (debug only) |

Upvalue **names** are still not resolvable: this client's Proto layout
(`source@0x08`, `debugname@0x20`, `p@0x28`, `caps@0x38`, `sizep@0xa0`) does not
match upstream Luau's upvalue-name array, so the Lua layer falls back to
`"upvalue"..i`.

### 23.3 `debug` is a readonly table

`rawset(debug, ...)` silently failed.  The preamble now does:

```lua
local ro = isreadonly(debug)
makewriteable(debug)
rawset(debug, "getupvalue",   getupvalue)
rawset(debug, "getupvalues",  getupvalues)
rawset(debug, "setupvalue",   setupvalue)
rawset(debug, "setupvalues",  setupvalues)
rawset(debug, "getinfo",      getinfo)
rawset(debug, "getconstants", getconstants)
rawset(debug, "getconstant",  getconstant)
rawset(debug, "getprotos",    getprotos)
rawset(debug, "getproto",     getproto)
rawset(debug, "getstack",     getstack)
if ro then makereadonly(debug) end
```

`makewriteable`/`makereadonly` are the executor's `setreadonly` wrappers and
work on the engine `debug` table.  The readonly bit is restored afterwards.

`setupvalue` pins the new value in `__redex_upvpin` because there is no
reachable GC write barrier on this path.

### 23.4 Verified output

```
upv get=true,upvalue1,0 set=true,upvalue1 call=100
upvs {upvalue1=100}
debug.getupvalue ok=true upvalue1=0
debug.setupvalue ok=true -> inc()=78
debug.getupvalues type=table v=78
debug readonly restored=true
```

## 24. Obfuscated payloads — PSU Obfuscator 4.5.A end-to-end

Two compatibility aliases were missing and are now defined in the preamble:

* `load` → `loadstring` (Lua 5.1 style; several obfuscators emit `load(...)()`)
* `iscclosure` / `iscfunction` → `type(f) == "function" and not islclosure(f)`

A 66 KB PSU Obfuscator 4.5.A payload (a self-contained VM interpreter with an
embedded constant table) was used as the acceptance test.

Result on a clean client:

```
ok=true e=nil
O:Hello world!
FG=FingerGui place=123974602339071
E:Players.<name>.PlayerGui.FingerGui.Frame.TextBox.LocalScript
E:Players.<name>.PlayerGui.FingerGui.Frame.TextBox.TextButton.LocalScript
E:Players.<name>.PlayerGui.FingerGui.Frame.LocalScript
```

The payload executes with **no executor-side errors**: the VM decodes its
constant table, runs, prints `Hello world!`, and builds its `FingerGui`.

The three error lines are **not** executor failures:

* `Script.Source` is not replicated, so GUI templates cloned from the server
  arrive with **empty** `Source` (verified by reading them back: `src=`).
* Roblox does not execute `LocalScript`s created at runtime.  A controlled
  test (`Instance.new("LocalScript")` + `Source = "print('LS_RAN')"` +
  parent to `PlayerGui`) produced the same path-only error and never printed
  `LS_RAN`, on both RedEx-created and payload-created scripts.

### 24.1 Remaining gaps (not needed by PSU 4.5.A)

`string.dump` is `nil` on this client.  Some obfuscators use it for
integrity checks/serialisation; implementing it would require a Luau Proto
serialiser.  Also still absent (reported by the API probe):

`getreg`, `getgc`, `getinstances`, `syn`, `getscriptbytecode`, `getsenv`,
`getloadedmodules`, `getscripthash`, `messagebox`, `dumpstring`,
`firetouchinterest`, `fireclickdetector`.

Everything else in the executor surface is present (307 globals), including
`loadstring`, `getfenv`/`setfenv`, `newcclosure`, `hookfunction`,
`hookmetamethod`, `getrawmetatable`, `setreadonly`, `getconnections` (stub),
`request`/`http_request`, `newproxy`, `bit32`, `buffer`, and the full
upvalue/constant reflection family.

### 24.2 Reproducing

```sh
# payload = harness (pcall + LogService capture) + obfuscated body
cat prefix.lua script.lua suffix.lua > /tmp/bytecode.lua
./build/luau-compile --binary /tmp/bytecode.lua > /dev/null
./redex_inject.sh <PID> run
# read workspace/<test>.txt
```

Note: the wrapper around the payload must be vararg (`function(...)`) — the
PSU top-level chunk uses `...` in its table constructor, which is illegal in a
non-vararg closure.

## 25. Payload wrapper is vararg — raw single-chunk scripts no longer crash

### 25.1 The bug

The loader builds the executable chunk as

```lua
local __redex_th = coroutine.create(function()          -- phase A
    local __redex_ok, __redex_err = xpcall(function()   -- phase B
        <payload>
    end, __redex_handler)
    ...
end)
```

Both wrapper closures were **non-vararg**.  A payload that uses `...` at its
top level (obfuscated single-chunk loaders do, e.g. PSU's
`(function(l,...) ... end)({...}, ...)`) therefore fails to **parse** inside
the wrapper.  The loader's retry chain then fell through to the
`task.spawn(function() ... end)` form (same parse failure) and finally to the
**raw payload on `sel->L`** ("direct" path).  Raw execution is unsafe: it
runs on the selected state with no `xpcall` boundary and no two-phase
identity/context widening.

Observed symptom on the PSU 4.5.A payload:

* normal (harness/capture) run: `ok=true`, `Hello world!`, `FingerGui`
  created, client alive;
* raw run: payload line errors (`<random> is not a valid member of Players`,
  `attempt to index number with 'Velocity'`) followed by
  `RBXCRASH: DM Lock Violation` and client death.

### 25.2 The fix

All three wrappers are now **vararg**:

* `xpcall(function(...) ... end, handler)`
* `coroutine.create(function(...) ... end)` (two-phase)
* `task.spawn(function(...) ... end)`
* the non-two-phase `(function(...) ... end)`

The wrapper is called with zero arguments, so the payload's `...` is empty
exactly as before — but the chunk now **compiles inside the wrapper**, so the
two-phase path is used and the raw fallback is never reached for such
payloads.  `/tmp/redex_nowrap.txt` still forces the direct path explicitly.

Verified on PID 20069 (place 123974602339071):

```
[i] wrapper: two-phase coroutine.create + task.defer resume
[i] compiled /tmp/bytecode.lua -> 104893 bytes (two-phase, identity 8)
raw_result=FG=FingerGui count=1
client alive
```

## 26. GUI paste-and-run: capture mode

`redex_gui.py` now has a **"Ciktiyi yakala"** checkbutton (default ON).

When enabled, the text in the editor is wrapped before it is written to
`/tmp/bytecode.lua`:

```lua
-- RedEx GUI runner (capture)
local __g_out, __g_n = {}, 0
local __g_print, __g_warn = print, warn
print = function(...) ... __g_add(table.concat(t, "\t")) ... return __g_print(...) end
warn  = function(...) ... __g_add("[warn] " .. ...) ... return __g_warn(...) end
local __g_conn
pcall(function()
    __g_conn = game:GetService("LogService").MessageOut:Connect(function(m, t)
        if t == Enum.MessageType.MessageError then __g_add("[err] " .. m)
        elseif t == Enum.MessageType.MessageWarning then __g_add("[warn] " .. m) end
    end)
end)
local __g_ok, __g_err = pcall(function(...)
<user script>
end)
task.delay(1.5, function()
    print, warn = __g_print, __g_warn
    if __g_conn then __g_conn:Disconnect() end
    pcall(writefile, "redex_gui_out.txt",
          ((__g_ok and "OK" or "ERROR") .. "\n" .. tostring(__g_err or "")) ..
          "\n----- output -----\n" .. table.concat(__g_out, "\n"))
end)
```

Key points:

* the `pcall` closure is **vararg** — the same requirement as §25; without it
  an obfuscated payload is a syntax error;
* `print`/`warn` are overridden only for the captured run and restored after a
  1.5 s grace window (so `task.defer`/fast `task.delay` output is caught);
* `LogService.MessageOut` adds engine error/warning lines (`[err]`/`[warn]`),
  while FMOD noise (`too many channels`, `Failed to load sound`,
  `Fmod failed`) is dropped so it cannot flood the 500-line buffer;
* the connection is disconnected before the file is written.

The GUI:

1. removes `workspace/redex_gui_out.txt`,
2. writes the wrapped source to `/tmp/bytecode.lua` and runs `redex_inject.sh`,
3. polls for the output file for up to 10 s,
4. prints `----- script ciktisi -----` followed by the captured lines in the
   log pane (`OK` green, `[err]` red, `[warn]` yellow),
5. reports `istemci AYAKTA` / `istemci OLU`.

With capture OFF the editor contents are written verbatim (raw execution).

Verified end-to-end with the 66 KB PSU payload pasted into the editor:

```
OK
----- output -----
Hello world!
[err] Players.<name>.PlayerGui.FingerGui.Frame.TextBox.LocalScript
[err] Players.<name>.PlayerGui.FingerGui.Frame.TextBox.TextButton.LocalScript
[err] Players.<name>.PlayerGui.FingerGui.Frame.LocalScript
client alive
```

### 26.1 `hookmetamethod(game, "__namecall", ...)` restore semantics

A related crash path was fixed at the same time.  `hookmetamethod` now
returns the **previous** hook (or a forwarder token when there was none) and
treats passing that token back as "restore":

```lua
local orig = hookmetamethod(game, "__namecall", hook)  -- orig = forwarder token
...
hookmetamethod(game, "__namecall", orig)               -- restores: mt.__namecall = nil
```

Previously the "restore" call re-installed the forwarder as a **user hook**,
leaving the dispatcher armed forever.  A later namecall whose method name was
not readable (`lua_State->namecall` empty, e.g. a C++-initiated call) then hit
`error("<m> is not a valid member of ...")` inside the metamethod and crashed
the client with `DM Lock Violation`.  The forwarder now:

* uses the engine's saved `__namecall` if one exists (`getgenv().__REDEX_ORIG_NC`),
* otherwise returns `nil` instead of raising — a metamethod must never raise
  across a C/DataModel boundary.

Verified:

```
nc_before=nil
orig_type=function
call1 seen=GetChildren n=20
nc_after=nil
call2 seen='' n=20          -- dispatcher fully disarmed
client alive
```

## 27. `firetouchinterest` — physical-touch fallback

The SAKI Ball VS Ball UI (§28) guards its coin collector with
`if firetouchinterest then`.  It was the only executor global that script used
and the loader did not provide (`gethui`, `unpack`, `gethui()` → `CoreGui`
parenting and `StarterGui:SetCore` were already verified working).

### 27.1 Why not fire the signal directly

This client's `RBXScriptSignal` has no `Fire` member:

```
typeof(sig)=RBXScriptSignal
sig.Fire=false:Fire is not a valid member of RBXScriptSignal
getrawmetatable(sig) -> { __type, __eq, __tostring, __metatable,
                          __index, __newindex }   -- no connection list
getconnections(sig) -> {}                          -- stub
firesignal(sig) -> false
```

Firing the signal would require a native connection-list walk, which this
build does not expose.  Physics, however, produces a **real** touch event:
an anchored part moved onto an unanchored part fires `Touched` on **both**
parts (verified live).

### 27.2 Implementation

```lua
firetouchinterest(part1, part2, toggle)
-- toggle == 1 (TouchEnded) -> no physical work
-- toggle == 0 (Touched)    -> move part2 onto part1, wait 0.06 s,
--                             restore part2's CFrame if it still exists
```

The restore is skipped when the part was destroyed by its own `Touched`
handler (the usual coin-collection pattern), and the whole body is `pcall`ed
so odd targets (welded/anchored models) fail softly.

Verified live (PID 27601):

```
fti=function
call_ok=true err=true      -- pcall returned true
hit=true                   -- coin.Touched fired
restored=0, 600, 0         -- original CFrame restored
client alive
```

## 28. SAKI Ball VS Ball UI — acceptance test

The 943-line user script (executor globals used: `gethui`, `firetouchinterest`,
`unpack`) was run through the GUI capture path unchanged.

```
OK
----- output -----
[SAKI SCRIPTS] Ball VS Ball Master Hub Loaded Successfully!
gui=SakiScriptsBallVsBallUI main=Main size={0, 235}, {0, 265}
client alive
```

The game's FMOD/sound-channel failures (`too many channels`) are engine
noise; §26's filter drops them from the captured output.  The `ScreenGui` is parented to `CoreGui` via `gethui()` and
the 235×265 `Main` frame is present; all toggles/sliders are engine `Instance`
code and need no extra executor surface.
