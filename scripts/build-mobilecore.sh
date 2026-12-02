#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:-android}"
OUT_ARG="${2:-}"

WORK_ROOT=""
STAGE_SRC=""

prepare_workspace() {
  if [ -n "$STAGE_SRC" ]; then
    return
  fi
  if [ -d /tmp ] && [ -w /tmp ]; then
    WORK_ROOT="$(mktemp -d /tmp/obex-mobilecore.XXXXXX)"
  else
    WORK_ROOT="$(mktemp -d)"
  fi
  trap 'rm -rf "$WORK_ROOT"' EXIT
  STAGE_SRC="$WORK_ROOT/src"
  mkdir -p "$WORK_ROOT/bin" "$STAGE_SRC" "$WORK_ROOT/tmp"
  cp "$ROOT/go.mod" "$ROOT/go.sum" "$STAGE_SRC/"
  cp -R "$ROOT/pkg" "$ROOT/internal" "$STAGE_SRC/"
  export TMPDIR="$WORK_ROOT/tmp"
  (cd "$STAGE_SRC" && go build -o "$WORK_ROOT/bin/gobind" golang.org/x/mobile/cmd/gobind)
  export PATH="$WORK_ROOT/bin:$PATH"
}

resolve_output_path() {
  local raw="${1%/}"
  local base
  base="$(basename "$raw")"
  if [ -z "$raw" ] || [ "$base" = "." ] || [ "$base" = ".." ] || [ "$base" = "/" ]; then
    echo "error: refusing unsafe output path: $1" >&2
    exit 2
  fi
  local dir resolved
  dir="$(dirname "$raw")"
  mkdir -p "$dir"
  resolved="$(cd "$dir" && pwd)/$base"
  if [ "$resolved" = "/" ] || [ "$resolved" = "$HOME" ] || [ "$resolved" = "$ROOT" ]; then
    echo "error: refusing unsafe output path: $1" >&2
    exit 2
  fi
  printf '%s\n' "$resolved"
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
  local out
  out="$(resolve_output_path "${OUT_ARG:-${OBEX_MOBILECORE_AAR:-$ROOT/apps/android/app/libs/obexcore.aar}}")"
  prepare_workspace
  local targets="${OBEX_ANDROID_TARGETS:-android/arm64,android/amd64}"
  echo "[mobilecore] building $out ($targets)"
  (cd "$STAGE_SRC" && go tool gomobile bind -trimpath -ldflags="-s -w" -target="$targets" -androidapi 28 -o "$out" ./pkg/obexcore)
}

build_ios() {
  if [ "$(uname -s)" != "Darwin" ]; then
    echo "error: iOS xcframework builds require macOS with Xcode" >&2
    exit 1
  fi
  local out
  out="$(resolve_output_path "${OUT_ARG:-${OBEX_MOBILECORE_XCFRAMEWORK:-$ROOT/apps/ios/Frameworks/Obexcore.xcframework}}")"
  prepare_workspace
  rm -rf "$out"
  local targets="${OBEX_IOS_TARGETS:-ios,iossimulator}"
  echo "[mobilecore] building $out ($targets)"
  (cd "$STAGE_SRC" && go tool gomobile bind -trimpath -ldflags="-s -w" -target="$targets" -iosversion 17.0 -o "$out" ./pkg/obexcore)
}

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
