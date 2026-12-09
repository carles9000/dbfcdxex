#!/usr/bin/env bash
# --------------------------------------------------------------
# go_gcc.sh - Compile and run a sample on Linux/gcc (equivalent of go.bat)
#
# Usage:
#   ./go_gcc.sh sample01              compile + run
#   ./go_gcc.sh sample15 main 100     extra args are passed to the sample
#
# Requires: Harbour at $HB_ROOT (default $HOME/harbour-core) and
# the library already built (../go_lib_gcc.sh).
# --------------------------------------------------------------

set -e
cd "$(dirname "$(readlink -f "$0")")"

S="$1"
if [ -z "$S" ] || [ ! -f "$S.prg" ]; then
    echo "Error: $S.prg does not exist" >&2
    exit 1
fi

: "${HB_ROOT:=$HOME/harbour-core}"
HBMK2="$HB_ROOT/bin/linux/gcc/hbmk2"
if [ ! -x "$HBMK2" ]; then
    echo "ERROR: hbmk2 not found at $HBMK2" >&2
    echo "Set HB_ROOT to your Harbour build directory." >&2
    exit 1
fi

rm -f "$S"
"$HBMK2" sample.hbp "$S.prg" -o"$S"

if [ -f "$S" ]; then
    shift
    ./"$S" "$@"
fi
