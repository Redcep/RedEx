#!/usr/bin/env bash
# Run a Lua source file inside the live Roblox/RedShed client.
#
#   ./redex_run.sh script.lua            # auto-find the client
#   ./redex_run.sh script.lua 12345      # explicit PID
#   echo 'return 42' | ./redex_run.sh -  # read source from stdin
#
# The source is compiled in-process, wrapped as task.spawn(function() ... end)
# and executed on a Roblox coroutine.  Log: /tmp/bytecode_loader.log
set -eu
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${1:?usage: redex_run.sh <script.lua|-> [PID]}"
PID="${2:-}"

TMP=/tmp/redex_run_$$.lua
case "$SRC" in
    -) cat > "$TMP" ;;
    *) cp -f "$SRC" "$TMP" ;;
esac

# A couple of common toggles can be preset by the caller via the environment.
[ "${REDEX_NOWRAP:-0}" = "1" ] && : > /tmp/redex_nowrap.txt || rm -f /tmp/redex_nowrap.txt
[ "${REDEX_V14:-0}"    = "1" ] && : > /tmp/redex_v14.txt    || rm -f /tmp/redex_v14.txt

if [ -n "$PID" ]; then
    exec "$DIR/redex_test.sh" "$TMP" "$PID"
else
    exec "$DIR/redex_test.sh" "$TMP"
fi
