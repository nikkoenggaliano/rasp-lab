#!/usr/bin/env bash
# matrix-reaction.sh - exercise the three reaction apps (12-14) end to end:
# launch, read the disarmed report, press ARM, and record whether/how the
# process dies. The ARM button sits at (540,1196) on a 1080x2400 screen.
set -u
source "$(dirname "$0")/env.sh"
ARM_X=${ARM_X:-540}; ARM_Y=${ARM_Y:-1196}
for SPEC in "app12-tripwire|tripwire|8" "app13-deadman|deadman|10" "app14-slowburn|slowburn|30"; do
  MOD="${SPEC%%|*}"; REST="${SPEC#*|}"; SUF="${REST%%|*}"; WAIT="${REST#*|}"
  PKG="id.nikko.rasplab.$SUF"
  echo "################ $MOD ($PKG)"
  adb logcat -c >/dev/null 2>&1
  adb shell am force-stop "$PKG" >/dev/null 2>&1
  adb shell am start -n "$PKG/.MainActivity" >/dev/null 2>&1
  python3 -c "import time;time.sleep(8)"
  echo "--- disarmed ---"
  adb logcat -d -s RASPLAB 2>/dev/null | sed 's/^.*RASPLAB *: //' | grep -E '^(===|PASS|HIT|INFO|ERR)' | tail -20
  PID_BEFORE=$(adb shell pidof "$PKG" | tr -d '\r')
  echo "--- arming (pid $PID_BEFORE) ---"
  adb shell input tap "$ARM_X" "$ARM_Y"
  python3 -c "import time;time.sleep($WAIT)"
  PID_AFTER=$(adb shell pidof "$PKG" | tr -d '\r')
  echo "pid before=$PID_BEFORE  after=${PID_AFTER:-<DEAD>}"
  adb logcat -d -s RASPLAB 2>/dev/null | sed 's/^.*RASPLAB *: //' | grep -E 'ARMED|REACTION|FUSE|SIGKILL SENT' | head -6
  adb logcat -d 2>/dev/null | grep -iE "$SUF" | grep -iE 'Fatal signal|has died' | head -2
  echo
done
