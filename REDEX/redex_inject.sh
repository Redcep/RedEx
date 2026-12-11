#!/usr/bin/env bash
# Inject the RedEx bytecode loader into the running Roblox/RedShed client.
#
# Needs no sudo: /proc/sys/kernel/yama/ptrace_scope is 0 and the client runs as
# the same user, so gdb can attach directly.
#
#   ./redex_inject.sh              # auto-find the client PID, run mode
#   ./redex_inject.sh <PID>        # explicit PID, run mode
#   ./redex_inject.sh <PID> load   # load only (no execution)
#
# Everything is driven through /tmp/redex_* files that the loader reads:
#   /tmp/bytecode.lua        Lua source to compile+run        (preferred)
#   /tmp/bytecode.bin        serialized bytecode to re-encode+run
#   /tmp/redex_bytecode.txt  path override for the above (.lua => source path)
#   /tmp/redex_mode.txt      "run" | "load"
#   /tmp/redex_method.txt    "p" (default) | "t"
#   /tmp/redex_run|redex_mode.txt=run   => execute the payload after loading
#   /tmp/redex_nowrap.txt        disable the task.spawn wrapper
#   /tmp/redex_legacy_spawn.txt  wrap with legacy spawn() instead of task.spawn()
#   /tmp/redex_v14.txt           force bytecode v14 from Luau::compile
#   /tmp/redex_noencode.txt      skip opcode re-encoding
#   /tmp/redex_probe_ms.txt      alloc-probe window in ms (default 300)
#   /tmp/redex_clearnative.txt   zero proto +0x60/+0x68 before running
#
# Log: /tmp/bytecode_loader.log
set -u
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PID="${1:-}"
MODE="${2:-run}"

if [ -z "$PID" ]; then
    for p in /proc/[0-9]*; do
        if grep -q libroblox.so "$p/maps" 2>/dev/null; then PID="${p#/proc/}"; break; fi
    done
fi
if [ -z "$PID" ]; then echo "[-] no running client found"; exit 1; fi

echo "$MODE" > /tmp/redex_mode.txt

SO="$DIR/.redex_$(date +%s%N).so"
rm -f /tmp/bytecode_loader.log

# Fast path: the ptrace injector does the whole attach/dlopen/detach dance in a
# few milliseconds instead of gdb's ~2.4 s.  It never leaves a thread stopped,
# so on any failure we simply fall back to the gdb path below.
if [ -x "$DIR/redex_inject_fast" ]; then
    rm -f /tmp/bytecode_loader.log
    if "$DIR/redex_inject_fast" "$PID" "$DIR/libbytecode_loader.so" \
            >/tmp/redex_fast.out 2>&1; then
        cat /tmp/redex_fast.out
        cat /tmp/bytecode_loader.log 2>/dev/null
        exit 0
    fi
    echo "[!] fast injector failed -- falling back to gdb" >&2
    sed 's/^/    /' /tmp/redex_fast.out >&2
fi

cp -f "$DIR/libbytecode_loader.so" "$SO"
rm -f /tmp/bytecode_loader.log

gdb -nx -q -p "$PID" --batch \
    -ex "set confirm off" \
    -ex "set scheduler-locking on" \
    -ex "set pagination off" \
    -ex "handle SIGSEGV nostop noprint pass" \
    -ex "handle SIGBUS  nostop noprint pass" \
    -ex "handle SIGILL  nostop noprint pass" \
    -ex "handle SIGFPE  nostop noprint pass" \
    -ex "handle SIGABRT nostop noprint pass" \
    -ex "print (void*)dlopen(\"$SO\", 2)" \
    -ex detach -ex quit >/dev/null 2>&1 || true

rm -f "$SO"
echo "[*] pid=$PID mode=$MODE"
cat /tmp/bytecode_loader.log 2>/dev/null || echo "[-] no log produced"
