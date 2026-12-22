#!/usr/bin/env bash
# RASP_EXPLORE lab environment.
# Every value below can be overridden from your own shell before sourcing this,
# e.g.  ANDROID_HOME=~/Android/sdk source tools/env.sh
_here="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
export REPO_ROOT="$(cd "$_here/.." && pwd)"
export LAB_ROOT="$REPO_ROOT/lab"

export JAVA_HOME="${JAVA_HOME:-/opt/homebrew/opt/openjdk@17/libexec/openjdk.jdk/Contents/Home}"
export ANDROID_HOME="${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}"
export ANDROID_SDK_ROOT="$ANDROID_HOME"
export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/27.2.12479018}"
# durable location: a scratch dir gets wiped between sessions
export GRADLE_BIN="${GRADLE_BIN:-$HOME/.local/share/rasplab/gradle-8.11.1/bin/gradle}"
export PATH="$JAVA_HOME/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/build-tools/35.0.0:$PATH"
