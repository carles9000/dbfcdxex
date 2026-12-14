#!/bin/bash
# Run non-interactive samples sequentially and record result.
set -u
cd "$(dirname "$0")"
LOG=/tmp/samples.log
> "$LOG"
for N in 07 08 09 10 11 12 13 14 16 17; do
   f="sample${N}"
   rm -f ${f}.exe
   echo "=========================================" >> "$LOG"
   echo "=== $f ===" >> "$LOG"
   cmd //c ".\\go_msvc64.bat $f" < /dev/null >> "$LOG" 2>&1 &
   PID=$!
   # wait max 90s for build+run
   for _ in $(seq 1 90); do
      sleep 1
      if ! kill -0 $PID 2>/dev/null; then break; fi
   done
   if kill -0 $PID 2>/dev/null; then
      echo "*** TIMEOUT -- killing ***" >> "$LOG"
      taskkill //F //IM ${f}.exe > /dev/null 2>&1
      taskkill //F //IM hbmk2.exe > /dev/null 2>&1
      sleep 1
      kill -9 $PID 2>/dev/null
   fi
   wait $PID 2>/dev/null
   echo "--- end $f ---" >> "$LOG"
done
echo "all done"
