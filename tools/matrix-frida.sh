#!/usr/bin/env bash
# matrix-frida.sh - spawn every lab app with frida inside and record the report.
set -u
source "$(dirname "$0")/env.sh"
for MOD in $(ls -d "$LAB_ROOT"/app*/ | xargs -n1 basename | sort); do
  PKG=$(grep -m1 'applicationId = ' "$LAB_ROOT/$MOD/build.gradle.kts" 2>/dev/null | sed 's/.*"\(.*\)".*/\1/')
  [ -z "$PKG" ] && continue
  echo "################ $MOD ($PKG)"
  python3 "$(dirname "$0")/frida-spawn.py" "$PKG" "${WAIT:-12}" 2>&1 | grep -vE '^\s*$'
  echo
done
