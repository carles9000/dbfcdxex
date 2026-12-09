#!/usr/bin/env bash
# --------------------------------------------------------------
# go_lib_gcc.sh - Compile dbfcdxex library on Linux/gcc (WSL)
# --------------------------------------------------------------

set -e
cd "$(dirname "$(readlink -f "$0")")"

: "${HB_ROOT:=$HOME/harbour-core}"

HBMK2="$HB_ROOT/bin/linux/gcc/hbmk2"
if [ ! -x "$HBMK2" ]; then
    echo "ERROR: hbmk2 not found at $HBMK2" >&2
    echo "Set HB_ROOT to your Harbour build directory." >&2
    exit 1
fi

export PATH="$HB_ROOT/bin/linux/gcc:$PATH"

mkdir -p lib/gcc

"$HBMK2" dbfcdxex.hbp -olib/gcc/dbfcdxex

if [ -f lib/gcc/libdbfcdxex.a ]; then
    echo
    ls -la lib/gcc/libdbfcdxex.a
    echo "OK: lib/gcc/libdbfcdxex.a built."
else
    echo "ERROR: lib/gcc/libdbfcdxex.a not produced." >&2
    exit 1
fi
