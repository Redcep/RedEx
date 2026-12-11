#!/usr/bin/env bash
# Start the RedEx GUI.
#
#   ./redex_gui.sh
#
# Requirements: python3 + PyGObject (python3-gi), GTK3, gdb, and a running
# Roblox/RedShed client (the GUI finds it automatically).
set -eu
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if ! python3 -c "import gi" 2>/dev/null; then
    echo "[-] PyGObject is missing. Install:  sudo apt install python3-gi gir1.2-gtk-3.0"
    exit 1
fi
if ! command -v gdb >/dev/null; then
    echo "[-] gdb is missing. Install:  sudo apt install gdb"
    exit 1
fi

exec python3 "$DIR/redex_gui.py" "$@"
