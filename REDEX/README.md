# RedEx — loading Lua bytecode into the RedShed/Roblox client

Inject a `.so` into the running `libroblox.so` client that compiles Lua source
(or re-encodes serialized bytecode) **with the engine's own opcode scrambling**,
loads it through the engine's `luau_load`, runs it on the engine's `task.spawn`,
and restores the Lua stack top — without crashing the client.

---

## TL;DR — how to use it

### GUI (the easiest way)

```bash
cd REDEX
./redex_gui.sh
```

A simple GTK3 window — paste your script and press **Ctrl+Enter** to run it:

* **PID** field — finds the client automatically (press `Refresh` to search again)
* **Script (Lua)** box — write/**paste** your script here (Ctrl+V).
  Large obfuscated chunks (single-line, using a top-level `...`) can also be
  pasted directly.
* **Capture output** (enabled by default) — the script runs inside `pcall`;
  the `print`/`warn` output and any error messages are written to the **Log**
  box below. A script error does not crash the client. If you turn it off, the
  script runs raw (faster, but no error capture/output).
* **Inject** (`Ctrl+I`) — injects the loader into the game; the script is
  compiled and loaded into the VM, **not executed**
* **Execute** (`Ctrl+Enter`) — writes the script to `/tmp/bytecode.lua`,
  injects the loader and **executes** it; when done, `OK`/`ERROR` and whatever
  the script printed appear under `----- script output -----`
* **Log** box — injector output + `/tmp/bytecode_loader.log`
  (errors in red, warnings in yellow, `ret=0` in green)

If you want a desktop shortcut, copy `redex-gui.desktop` into
`~/.local/share/applications/`.

Requirements: `python3-gi`, `gir1.2-gtk-3.0`, `gdb`.

### Command line

```bash
cd REDEX

# 1) run a Lua file (auto-detects the client PID)
./redex_run.sh myscript.lua

# 2) explicit PID / .bin payload
./redex_test.sh myscript.lua 12345          # p = default method
./redex_test.sh payloads/bin42.bin 12345    # serialized bytecode (v12+)

# 3) load only, no execution
./redex_inject.sh 12345 load

# logs
cat /tmp/bytecode_loader.log
```

The loader is a constructor in `libbytecode_loader.so`; injecting the library
runs it immediately.

---

## Files in this folder

| file | what it is |
|---|---|
| `bytecode_loader_v2.cpp` | **the loader** — everything: state scan, opcode map, encoder, load, run, top restore |
| `Makefile` | builds `libbytecode_loader.so` (reaches into `../luau` and `../build_pic`) |
| `libbytecode_loader.so` | the built loader, ready to inject |
| `redex_inject.sh` | inject into the client (no sudo needed) |
| `redex_test.sh` | run a payload + report log tail + alive/dead |
| `redex_run.sh` | convenience wrapper: run a `.lua` file |
| `payloads/example.lua` | `return 42` |
| `payloads/bin42.bin` | serialized bytecode version 14 (stock opcodes) for the `.bin` path |

Build: `cd REDEX && make` (override the parent tree with `make ROOT=/path/to/RedEx`).

---

## The problem that had to be solved

Roblox ships a *scrambled* Luau bytecode format. The serialized opcode byte is
**not** the standard opcode. Feeding stock bytecode straight to `luau_load`
either errors (`bytecode version mismatch`) or segfaults inside the interpreter:

> the old raw payload `[0x41, 0x04, 0x16]` (= `PREPVARARGS`, `LOADN`, `RETURN`)
> made the deserializer dispatch to memory slots `31` and `236`, which are
> `NULL` entries in the interpreter's dispatch tables → `SIGSEGV` at
> `rdi = tableB + 31*8`.

Two engine tables in `.rodata` describe the scramble:

| table | address | meaning |
|---|---|---|
| `S` = T1 | `base + 0xcd7af0` | serialized byte → engine memory/dispatch slot |
| `L` = T2 | `base + 0xcd7bf0` | memory/dispatch slot → standard Luau opcode |

The engine's deserialize/run loop is effectively:

```
dispatch = S[raw]                 # raw byte from the chunk
std      = L[dispatch]            # standard opcode
len      = getOpLength(std)       # 1 or 2 words
```

so the **correct serialized byte for standard opcode X is**

```
raw = S⁻¹[ L⁻¹[X] ]
```

`L[m]` is a bijection onto `0..90` for exactly **91 valid memory slots**
(165 of the 256 slots are `NULL`, i.e. no handler). The loader builds this
`sub[]` table at runtime by `pread()`ing the two tables out of `/proc/self/mem`,
so it follows whatever the client ships.

Verified end-to-end. Example: `PREPVARARGS (65)` → `L⁻¹=5` → `raw=S⁻¹[5]=0xa3`;
the engine reads `S[0xa3]=5`, `L[5]=65` → back to `PREPVARARGS`. ✓

---

## The flow (what actually runs)

For the `.lua` path the loader:

1. reads `/tmp/bytecode.lua`;
2. wraps it as a **two-phase coroutine** on the engine's scheduler:
   `coroutine.create(function(...) local ok,e = xpcall(function(...) <source> end, handler) ... end)`
   (`task.defer` resumes it).  The wrapper functions are **vararg** on purpose:
   obfuscated single-chunk payloads use a top-level `...`, and a non-vararg
   wrapper fails to parse, which used to drop the loader onto the unsafe
   "direct on `sel->L`" path.  `/tmp/redex_nowrap.txt` still forces that
   direct path explicitly;
3. compiles it in-process with `Luau::compile(..., &RedexOpEncoder)`, where
   `RedexOpEncoder` subclasses `Luau::BytecodeEncoder` and substitutes **only
   instruction header bytes**, walking the stream with `Luau::getOpLength`
   (aux words skipped);
4. calls the engine's `luau_load`;
5. runs it, then **restores `L->top`** to its previous value.

The payload is therefore handed to the engine's own `task.spawn`, i.e. it runs
on a Roblox coroutine — not synchronously inside the injected (non-script) call.

For the `.bin` path the serialized stream is re-mapped in place by
`redex_encode_bytecode()` — it parses the header/protos and rewrites each
instruction's header byte with `sub[]`, using `protoSize` (bytecode v12+) to
skip from one proto to the next.

---

## Verified results

Client: RedShed `Main` (pid varies). All runs left the client **ALIVE** and
`top restored`.

| test | payload | result |
|---|---|---|
| `.lua` encode + execute | `return 42` (no wrapper) | `LuaVM_Load ret=0`, `redex_pcall ret=0`, `result@old_top = 4045000000000000 tag=3 (number)` → **42.0** |
| `.bin` re-encode + execute | `luau-compile --binary` v14, 42 bytes | `encoded opcodes (bin payload -> 42 bytes)`, `ret=0` → **42.0** |
| `task.spawn` wrapper | body allocates a big table | body **ran** (`totalbytes +130056`), client ALIVE |
| crash guard | malformed payload | fault logged, client stays alive |

Offline cross-check: for the wrapped chunk every encoded instruction decodes
back to the correct standard opcode and lands on a **valid** memory slot
(`LOADN`, `RETURN`, `PREPVARARGS`, `GETIMPORT`+AUX, `DUPCLOSURE`, `CALL`).

---

## Runtime offsets used (client build `libroblox.so`)

```
libroblox base            found by scanning /proc/self/maps for the roblox module

luau_load                 0x27547f2
luaD_pcall                0x2755325
luaD_callint              0x2755789
luaB_pcall                0x6868cf1
task.spawn                0x27A7620
bytecode auth pre-check   0x688af95   (patched 83 f8 01 75 69 -> ... eb 69, restored)
deserializer decode loop  0x688b692
decode table S (T1)       0xcd7af0
decode table L (T2)       0xcd7bf0

lua_State: base +0x60, global +0x68, top +0x70, stack +0x78, ci +0x58
global_State: totalbytes +0x18, threshold +0x10
bytecode version check accepts [3..14] (plus 100 = classes)
```

---

## Controls (`/tmp/redex_*` files the loader reads)

| file | effect |
|---|---|
| `/tmp/bytecode.lua` | Lua source (default if no path override) |
| `/tmp/bytecode.bin` | serialized bytecode (fallback) |
| `/tmp/redex_bytecode.txt` | explicit path; ending in `.lua` ⇒ treated as source |
| `/tmp/redex_mode.txt` | `run` \| `load` |
| `/tmp/redex_run` | (existence) also triggers run |
| `/tmp/redex_method.txt` | `p` (default) \| `t` |
| `/tmp/redex_nowrap.txt` | no `task.spawn` wrapper — run the source directly |
| `/tmp/redex_legacy_spawn.txt` | wrap with legacy `spawn()` instead of `task.spawn()` |
| `/tmp/redex_v14.txt` | force `Luau::compile` to emit bytecode v14 |
| `/tmp/redex_noencode.txt` | skip opcode re-encoding (diagnostics) |
| `/tmp/redex_faultcap.txt` | install SIGSEGV/SIGBUS/SIGILL/SIGFPE guards |
| `/tmp/redex_clearnative.txt` | zero proto `+0x60/+0x68` before running |
| `/tmp/redex_probe_ms.txt` | alloc-probe window in ms (default 300) |
| `/tmp/redex_l.txt` | pin which `lua_State` to use |

Log: `/tmp/bytecode_loader.log`

---

## Gotchas worth knowing

* **`Luau::compile` returned an error blob here.** The FInt parser limits
  (`FInt::LuauRecursionLimit`, `FInt::LuauParseErrorLimit`) live in BSS and their
  dynamic initialisers do **not** run when the `.so` is `dlopen`ed into the
  client, so they read as `0` and every parse fails with
  *"Exceeded allowed recursion depth"*. The loader pins them to `1000`/`100`
  before compiling. (Measured: `parser limits: recursion=0 parseError=0`.)

* **Bytecode version.** `Luau::compile` in this tree emits **v9**; the engine
  accepts **3..14**, so v9 loads fine. `luau-compile --binary` emits v14.
  Force v14 with `/tmp/redex_v14.txt` if ever needed.

* **`spawn` vs `task.spawn`.** The wrapper uses `task.spawn`, because
  `task.spawn` runs the thread *immediately* whereas the legacy `spawn`
  *defers* it to the scheduler. (See the idle note below.)

* **The client must be in a live game for yielding payloads.** With the client
  sitting at a menu (`game.PlaceId == 0`) the allocator moves **0 bytes in 3 s**
  and the task scheduler is idle, so a payload that yields
  (`task.wait`, `wait`, `task.delay`, `Instance:Wait`) suspends and is never
  resumed — verified: `coroutine.status → "suspended"` and the code after the
  yield never runs. Non-yielding payloads run fine. This is an idle-client
  artifact, not a loader bug; test yielding payloads while a place is running.

* **`_G` is `nil`** in the chunk's environment here, but `spawn`, `print`,
  `task`, `game` are all present. (This surprised a test payload:
  *"attempt to index nil with 'REDEX_KEEP'"*.)

* **Method `t` (bare C call to the engine's `task.spawn`) does not schedule our
  closure.** `luaB_spawn` needs a real call frame and reads its arguments via
  `L->ci`, which is stale when we call it directly from the injected thread.
  The supported way to reach the engine's `task.spawn` is to execute the
  wrapper chunk through the VM (method `p`, the default) — the payload itself
  never runs under pcall; it runs on the coroutine `task.spawn` creates.

* **Injected faults are contained.** With `/tmp/redex_faultcap.txt` present the
  loader installs a `sigsetjmp`/signal guard around the VM call, logs
  `[FAULT] sig=... rip=... (base+0x...)` plus the dispatch-table index, and
  unwinds instead of taking the client down. Leave it **absent** for normal runs.

---

## Rebuilding

```bash
cd REDEX
make                      # -> libbytecode_loader.so
./redex_test.sh payloads/example.lua    # smoke test (client must be running)
```

Prerequisites: the parent `RedEx/` tree with `luau/` headers and the prebuilt
PIC libraries in `../build_pic/`.
