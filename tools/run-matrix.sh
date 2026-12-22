#!/usr/bin/env bash
# run-matrix.sh [app-glob] - launch each lab app, auto-request its flag, and
# print the headless detector report from logcat.
set -u
source "$(dirname "$0")/env.sh"
LAB="$LAB_ROOT"
FILTER="${1:-app}"

MODS=$(ls -d "$LAB"/${FILTER}*/ 2>/dev/null | xargs -n1 basename)
for MOD in $MODS; do
  # read the real applicationId out of the module's build file
  PKG=$(grep -m1 'applicationId = ' "$LAB/$MOD/build.gradle.kts" 2>/dev/null | sed 's/.*"\(.*\)".*/\1/')
  [ -z "$PKG" ] && continue
  if ! adb shell pm list packages 2>/dev/null | grep -q "package:$PKG$"; then
    echo "### $MOD  -- not installed, skipping"
    continue
  fi
  adb logcat -c >/dev/null 2>&1
  adb shell am force-stop "$PKG" >/dev/null 2>&1
  adb shell am start -n "$PKG/.MainActivity" --ez autoflag true >/dev/null 2>&1
  # native sweeps can take a few seconds
  python3 -c "import time;time.sleep(${WAIT:-7})"
  echo "################ $MOD ($PKG)"
  adb logcat -d -s RASPLAB 2>/dev/null | sed 's/^.*RASPLAB *: //' | grep -v '^---------'
  CRASH=$(adb logcat -d 2>/dev/null | grep -A3 "FATAL EXCEPTION" | head -8)
  [ -n "$CRASH" ] && echo "!!! CRASH:" && echo "$CRASH"
  echo
done
