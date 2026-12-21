#!/usr/bin/env bash
# build-agents.sh - bundle frida/agent/*.js into standalone frida/scripts/*.js
#
# Since frida 17 the JS runtime no longer ships the Java bridge, so a script
# that touches `Java` must be bundled with frida-java-bridge. The output here
# runs under BOTH the frida CLI and the Python bindings.
set -e
cd "$(dirname "$0")/../frida"
mkdir -p scripts
for src in agent/*.js; do
  out="scripts/$(basename "$src")"
  ./node_modules/.bin/frida-compile "$src" -o "$out"
  printf '  %-28s -> %-34s %6s bytes\n' "$src" "$out" "$(wc -c < "$out" | tr -d ' ')"
done
