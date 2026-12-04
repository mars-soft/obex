#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
README="$ROOT/README.md"
CHANGELOG="$ROOT/CHANGELOG.md"
SKILL="$ROOT/skills/obex-break-glass/SKILL.md"
MIGRATE_SKILL="$ROOT/skills/obex-migrate/SKILL.md"
ANDROID_GRADLE="$ROOT/apps/android/app/build.gradle.kts"
IOS_PROJECT="$ROOT/apps/ios/project.yml"

fail=0

ANDROID_VER="$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' "$ANDROID_GRADLE" | head -n 1)"
IOS_VER="$(sed -n 's/.*MARKETING_VERSION: "\([^"]*\)".*/\1/p' "$IOS_PROJECT" | head -n 1)"

if [ -z "$ANDROID_VER" ] || [ "$ANDROID_VER" != "$IOS_VER" ]; then
  echo "[docs-sync] FAIL: Android versionName ($ANDROID_VER) != iOS MARKETING_VERSION ($IOS_VER)" >&2
  fail=1
fi

if [ ! -f "$MIGRATE_SKILL" ]; then
  echo "[docs-sync] FAIL: missing skills/obex-migrate/SKILL.md" >&2
  fail=1
fi
if [ ! -f "$CHANGELOG" ]; then
  echo "[docs-sync] FAIL: missing CHANGELOG.md" >&2
  fail=1
elif ! grep -Fq "## [v${ANDROID_VER}]" "$CHANGELOG"; then
  echo "[docs-sync] FAIL: CHANGELOG.md missing section for v${ANDROID_VER}" >&2
  fail=1
fi

if ! grep -Fq "https://github.com/mars-soft/obex/releases/latest" "$README"; then
  echo "[docs-sync] FAIL: README.md missing GitHub Releases latest link" >&2
  fail=1
fi
for asset in \
  "obex_v${ANDROID_VER}_android.apk" \
  "obex_v${ANDROID_VER}_ios_unsigned.ipa" \
  "obex_v${ANDROID_VER}_linux_amd64.tar.gz" \
  "obex_v${ANDROID_VER}_linux_arm64.tar.gz" \
  "obex_v${ANDROID_VER}_darwin_arm64.tar.gz" \
  "obex_v${ANDROID_VER}_darwin_amd64.tar.gz" \
  "SHA256SUMS"; do
  url="https://github.com/mars-soft/obex/releases/download/v${ANDROID_VER}/${asset}"
  if ! grep -Fq "$url" "$README"; then
    echo "[docs-sync] FAIL: README.md missing direct download link: $url" >&2
    fail=1
  fi
done

if ! grep -Fq "./scripts/build-release.sh v${ANDROID_VER}" "$README"; then
  echo "[docs-sync] FAIL: README.md build example does not match v${ANDROID_VER}" >&2
  fail=1
fi
STALE_VERS="$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' "$README" | sort -u | grep -vx "v${ANDROID_VER}" || true)"
if [ -n "$STALE_VERS" ]; then
  echo "[docs-sync] FAIL: stale version string(s) in README.md (expected only v${ANDROID_VER}): $STALE_VERS" >&2
  fail=1
fi

for stale in "Incident Mode" "Phone Token Vault" "Approve & pin on phone" "Test preflight (dry run)"; do
  if grep -Fq "$stale" "$README" "$SKILL" "$MIGRATE_SKILL"; then
    echo "[docs-sync] FAIL: stale pre-v0.2.1 UI label found in README/SKILL: $stale" >&2
    fail=1
  fi
done

if [ "$fail" != "0" ]; then
  exit 1
fi
echo "[docs-sync] OK: README.md direct links, CHANGELOG.md, mobile versions (v${ANDROID_VER}), and skills are in sync"
