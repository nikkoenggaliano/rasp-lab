#!/usr/bin/env bash
# install-all.sh - build every lab app and push the release APKs to the device
set -e
source "$(dirname "$0")/env.sh"
cd "$LAB_ROOT"
"$GRADLE_BIN" assembleRelease --console=plain "$@" | tail -3
mkdir -p "$LAB_ROOT/../dist"
find "$LAB_ROOT" -path '*/outputs/apk/release/*.apk' -print0 | while IFS= read -r -d '' apk; do
  cp "$apk" "$LAB_ROOT/../dist/"
  echo "installing $(basename "$apk")"
  adb install -r -g "$apk" >/dev/null 2>&1 || echo "  FAILED"
done
ls -la "$LAB_ROOT/../dist"
