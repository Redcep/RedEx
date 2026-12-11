#!/usr/bin/env bash
# One-shot test harness for the RedEx bytecode loader.
#
#   ./redex_test.sh <payload.lua|payload.bin> [PID] [method p|t] [faultcap y|n]
#
#   payload.lua -> compiled in-process by Luau::compile with the RedexOpEncoder
#                  and wrapped as: task.spawn(function() <source> end)
#   payload.bin -> serialized bytecode (v12+, i.e. what `luau-compile --binary`
#                  emits); the loader re-maps its opcode bytes on the fly
#
#   method p (default) -> redex_pcall trampoline; the payload is dispatched to
#                         the engine's own task.spawn by the wrapper chunk
#   method t           -> bare C call to the engine's task.spawn (does NOT
#                         schedule our closure in this client; experimental)
#   faultcap y         -> install SIGSEGV/SIGBUS/SIGILL/SIGFPE guards around the
#                         VM call and log the faulting RIP instead of dying
#
# Output: /tmp/bytecode_loader.log
set -u
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PAY="${1:?usage: redex_test.sh <payload.lua|payload.bin> [PID] [method p|t] [faultcap y|n]}"
PID="${2:-}"
METHOD="${3:-p}"
FAULTCAP="${4:-y}"

if [ -z "$PID" ]; then
    for p in /proc/[0-9]*; do
        if grep -q libroblox.so "$p/maps" 2>/dev/null; then PID="${p#/proc/}"; break; fi
    done
fi
if [ -z "$PID" ]; then echo "[-] no running client found"; exit 1; fi

case "$PAY" in
    /*) ABS="$PAY" ;;
    *)  ABS="$DIR/$PAY" ;;
esac
[ -f "$ABS" ] || { echo "[-] payload not found: $ABS"; exit 1; }

printf '%s' "$ABS" > /tmp/redex_bytecode.txt
printf '%s' "$METHOD" > /tmp/redex_method.txt
printf 'run' > /tmp/redex_mode.txt
if [ "$FAULTCAP" = "y" ]; then : > /tmp/redex_faultcap.txt; else rm -f /tmp/redex_faultcap.txt; fi

"$DIR/redex_inject.sh" "$PID" run

echo
if [ -d "/proc/$PID" ]; then echo "[+] client ALIVE pid=$PID"; else echo "[-] client DEAD pid=$PID"; fi
