#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-android}"
OUT_ARG="${2:-}"

ensure_gobind() {
  TMPBIN="$(mktemp -d)"
  trap 'rm -rf "$TMPBIN"' EXIT
  (cd "$ROOT" && go build -o "$TMPBIN/gobind" golang.org/x/mobile/cmd/gobind)
  export PATH="$TMPBIN:$PATH"
}

ensure_java() {
  if command -v javac >/dev/null 2>&1; then
    return
  fi
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
    return
  fi
  if command -v java >/dev/null 2>&1; then
    local jbin
    jbin="$(dirname "$(readlink -f "$(command -v java)" 2>/dev/null || command -v java)")"
    if [ -x "$jbin/javac" ]; then
      export JAVA_HOME="$(dirname "$jbin")"
      export PATH="$jbin:$PATH"
    fi
  fi
}

ensure_android_ndk() {
  if [ -z "${ANDROID_HOME:-}" ]; then
    for cand in "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
      if [ -d "$cand" ]; then
        export ANDROID_HOME="$cand"
        break
      fi
    done
  fi
  if [ -z "${ANDROID_HOME:-}" ] || [ ! -d "$ANDROID_HOME" ]; then
    echo "error: ANDROID_HOME not found" >&2
    exit 1
  fi
  if [ -z "${ANDROID_NDK_HOME:-}" ] && [ -d "$ANDROID_HOME/ndk" ]; then
    local latest
    latest="$(ls -1 "$ANDROID_HOME/ndk" | sort -V | tail -n 1)"
    if [ -n "$latest" ]; then
      export ANDROID_NDK_HOME="$ANDROID_HOME/ndk/$latest"
    fi
  fi
  if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "$ANDROID_NDK_HOME" ]; then
    echo "error: ANDROID_NDK_HOME not found under $ANDROID_HOME/ndk" >&2
    exit 1
  fi
}

build_android() {
  ensure_java
  ensure_android_ndk
  local out="${OUT_ARG:-${OBEX_MOBILECORE_AAR:-$ROOT/apps/android/app/libs/obexcore.aar}}"
  mkdir -p "$(dirname "$out")"
  local targets="${OBEX_ANDROID_TARGETS:-android/arm64,android/amd64}"
  echo "[mobilecore] building $out ($targets)"
  (cd "$ROOT" && go tool gomobile bind -ldflags="-s -w" -target="$targets" -androidapi 28 -o "$out" ./pkg/obexcore)
}

build_ios() {
  if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: iOS xcframework builds require macOS with Xcode" >&2
    exit 1
  fi
  local out="${OUT_ARG:-${OBEX_MOBILECORE_XCFRAMEWORK:-$ROOT/apps/ios/Frameworks/Obexcore.xcframework}}"
  mkdir -p "$(dirname "$out")"
  rm -rf "$out"
  local targets="${OBEX_IOS_TARGETS:-ios,iossimulator}"
  echo "[mobilecore] building $out ($targets)"
  (cd "$ROOT" && go tool gomobile bind -ldflags="-s -w" -target="$targets" -iosversion 17.0 -o "$out" ./pkg/obexcore)
}

ensure_gobind

case "$TARGET" in
  android)
    build_android
    ;;
  ios)
    build_ios
    ;;
  all)
    build_android
    build_ios
    ;;
  *)
    echo "usage: $0 [android|ios|all] [output-path]" >&2
    exit 2
    ;;
esac
