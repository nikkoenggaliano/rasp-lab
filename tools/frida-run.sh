#!/usr/bin/env bash
# frida-run.sh <pkg> <seconds> <bundled-script.js> [more.js ...]
#
# Spawns the app with frida inside it, loads the bundled agents, waits, then
# prints both the agent's console output and the app's own detector report.
#
# Uses the Python bindings rather than the `frida` CLI on purpose: this device
# restricts package visibility, so the CLI's `-f <pkg>` cannot resolve the
# launcher activity ("unable to find a front-door activity") while
# device.spawn() works fine.
set -u
source "$(dirname "$0")/env.sh"
PKG="$1"; WAIT="$2"; shift 2
python3 "$(dirname "$0")/frida-spawn.py" "$PKG" "$WAIT" "$@"
