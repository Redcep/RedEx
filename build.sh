#!/usr/bin/env bash
# Build the RedEx source package from scratch:
#   1) Luau PIC static libraries           -> build_pic/
#   2) libbytecode_loader.so               -> REDEX/
#   3) redex_inject_fast (ptrace injector) -> REDEX/
#
# Usage:
#   ./build.sh              # full build
#   JOBS=4 ./build.sh       # limit the number of parallel jobs
set -euo pipefail

PKG="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUILD="$PKG/build_pic"
JOBS="${JOBS:-$(nproc)}"

echo "[1/3] Building Luau PIC static libraries..."
cmake -S "$PKG/luau" -B "$BUILD" \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
    -DLUAU_BUILD_CLI=OFF \
    -DLUAU_BUILD_TESTS=OFF \
    -DLUAU_BUILD_WEB=OFF
cmake --build "$BUILD" --parallel "$JOBS" --target \
    Luau.Common Luau.Ast Luau.Bytecode Luau.Compiler Luau.VM

echo "[2/3] Building libbytecode_loader.so..."
make -C "$PKG/REDEX" ROOT="$PKG"

echo "[3/3] Building redex_inject_fast..."
gcc -O2 -Wall -o "$PKG/REDEX/redex_inject_fast" \
    "$PKG/REDEX/redex_ptrace.c" -ldl

echo
echo "Build complete:"
ls -l "$PKG/REDEX/libbytecode_loader.so" "$PKG/REDEX/redex_inject_fast"
