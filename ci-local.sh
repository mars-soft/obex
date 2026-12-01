#!/usr/bin/env bash
set -euo pipefail

unset $(git rev-parse --local-env-vars) 2>/dev/null || true

ROOT="$(git rev-parse --show-toplevel 2>/dev/null || true)"
if [ -z "$ROOT" ] || [ ! -f "$ROOT/go.mod" ]; then
  ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
cd "$ROOT"

BASE_REF="${CI_BASE_REF:-origin/main}"
CHANGED=""
if [ "${CI_FULL:-0}" != "1" ] && git rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
  CHANGED="$(git diff --name-only "$BASE_REF"...HEAD 2>/dev/null || true)"
  if [ "$(git rev-parse --is-inside-work-tree 2>/dev/null || true)" = "true" ]; then
    DIRTY="$(git status --porcelain | awk '{print $2}')"
    if [ -n "$DIRTY" ]; then
      CHANGED="${CHANGED}${CHANGED:+$'\n'}${DIRTY}"
    fi
  fi
fi

run_go=0
run_ts=0
run_sh=0
run_android=0
if [ "${CI_FULL:-0}" = "1" ] || [ -z "$CHANGED" ]; then
  run_go=1
  run_ts=1
  run_sh=1
  run_android=1
else
  if echo "$CHANGED" | grep -qE '(^go\.mod$|\.go$)'; then
    run_go=1
  fi
  if echo "$CHANGED" | grep -qE '^(sdk/ts/|pkg/keyring/)'; then
    run_ts=1
  fi
  if echo "$CHANGED" | grep -qE '(\.sh$)'; then
    run_sh=1
  fi
  if echo "$CHANGED" | grep -qE '^(apps/android/|pkg/obexcore/|internal/playbook/|scripts/build-mobilecore\.sh)'; then
    run_android=1
  fi
fi

if [ "$run_sh" = "1" ]; then
  echo "[ci-local] checking shell script syntax"
  shopt -s nullglob
  for f in ci-local.sh scripts/*.sh deploy/*.sh; do
    bash -n "$f"
  done
  shopt -u nullglob
fi

if [ "$run_go" = "1" ]; then
  echo "[ci-local] running go vet and go test -race"
  go vet ./...
  go test -race -count=1 ./...
fi

if [ "$run_ts" = "1" ]; then
  if command -v node >/dev/null 2>&1; then
    echo "[ci-local] running sdk/ts keyring tests"
    (cd "$ROOT/sdk/ts" && node --test keyring.test.mjs)
  else
    echo "[ci-local] ERROR: sdk/ts files changed but node is not installed" >&2
    exit 1
  fi
fi

if [ "$run_android" = "1" ]; then
  if [ -z "${JAVA_HOME:-}" ] && command -v java >/dev/null 2>&1; then
    jbin="$(dirname "$(readlink -f "$(command -v java)" 2>/dev/null || command -v java)")"
    if [ -x "$jbin/javac" ]; then
      export JAVA_HOME="$(dirname "$jbin")"
      export PATH="$jbin:$PATH"
    fi
  fi
  if [ -z "${ANDROID_HOME:-}" ] && [ -d "$HOME/Android/Sdk" ]; then
    export ANDROID_HOME="$HOME/Android/Sdk"
  fi
  if [ -n "${ANDROID_HOME:-}" ] && [ -d "$ANDROID_HOME" ] && [ -d "$ANDROID_HOME/ndk" ]; then
    tmp_dir="$(mktemp -d)"
    trap 'rm -rf "$tmp_dir"' EXIT
    aar_out="${OBEX_MOBILECORE_AAR:-$tmp_dir/obexcore.aar}"
    android_build_dir="${OBEX_ANDROID_BUILD_DIR:-$tmp_dir/android-build}"
    echo "[ci-local] building obexcore.aar ($aar_out)"
    "$ROOT/scripts/build-mobilecore.sh" android "$aar_out"
    echo "[ci-local] running Android unit tests and assembleDebug"
    (cd "$ROOT/apps/android" && OBEX_ANDROID_BUILD_DIR="$android_build_dir" OBEX_MOBILECORE_AAR="$aar_out" ./gradlew testDebugUnitTest assembleDebug --no-daemon)
  elif [ "${CI_REQUIRE_ANDROID:-0}" = "1" ]; then
    echo "[ci-local] ERROR: Android/mobilecore files changed but ANDROID_HOME/ndk is not installed" >&2
    exit 1
  else
    echo "[ci-local] skipping Android build (ANDROID_HOME/ndk not installed on this host)"
  fi
fi

echo "[ci-local] PASS"
