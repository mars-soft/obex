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
IOS_VER="$(sed -n 's/.*MARKETING_VERSION:[[:space:]]*"\{0,1\}\([^"[:space:]]*\)"\{0,1\}.*/\1/p' "$IOS_PROJECT" | head -n 1)"
ANDROID_CODE="$(sed -n 's/.*versionCode = \([0-9][0-9]*\).*/\1/p' "$ANDROID_GRADLE" | head -n 1)"
IOS_CODE="$(sed -n 's/.*CURRENT_PROJECT_VERSION:[[:space:]]*"\{0,1\}\([0-9][0-9]*\)"\{0,1\}.*/\1/p' "$IOS_PROJECT" | head -n 1)"

if [ -z "$ANDROID_VER" ] || [ "$ANDROID_VER" != "$IOS_VER" ]; then
  echo "[docs-sync] FAIL: Android versionName ($ANDROID_VER) != iOS MARKETING_VERSION ($IOS_VER)" >&2
  fail=1
fi

if [[ ! "$ANDROID_CODE" =~ ^[0-9]+$ ]] || [ "$ANDROID_CODE" != "$IOS_CODE" ]; then
  echo "[docs-sync] FAIL: Android versionCode ($ANDROID_CODE) != iOS CURRENT_PROJECT_VERSION ($IOS_CODE)" >&2
  fail=1
fi

BASE_REF="${CI_BASE_REF:-${SHIP_QUEUE_ONTO:-${SHIP_QUEUE_BASE_REF:-origin/main}}}"
if git -C "$ROOT" rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
  BASE_GRADLE="$(git -C "$ROOT" show "${BASE_REF}:apps/android/app/build.gradle.kts" 2>/dev/null || true)"
  if [ -n "$BASE_GRADLE" ]; then
    BASE_VER="$(printf '%s\n' "$BASE_GRADLE" | sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' | head -n 1)"
    BASE_CODE="$(printf '%s\n' "$BASE_GRADLE" | sed -n 's/.*versionCode = \([0-9][0-9]*\).*/\1/p' | head -n 1)"
    if [ -n "$BASE_VER" ] && [ -n "$ANDROID_VER" ] && [ "$ANDROID_VER" != "$BASE_VER" ] && [[ "$BASE_CODE" =~ ^[0-9]+$ ]] && [[ "$ANDROID_CODE" =~ ^[0-9]+$ ]]; then
      if [ "$ANDROID_CODE" -le "$BASE_CODE" ]; then
        echo "[docs-sync] FAIL: versionName changed (${BASE_VER} -> ${ANDROID_VER}) without incrementing versionCode/CURRENT_PROJECT_VERSION (${BASE_CODE} -> ${ANDROID_CODE})" >&2
        fail=1
      fi
    fi
  fi
fi

CHANGED="${OBEX_CHECK_CHANGED_FILES:-}"
if [ -z "$CHANGED" ] && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git -C "$ROOT" rev-parse --verify "$BASE_REF" >/dev/null 2>&1; then
    CHANGED="$(git -C "$ROOT" diff --name-only "$BASE_REF"...HEAD 2>/dev/null || true)"
  fi
  DIRTY="$(git -C "$ROOT" status --porcelain | awk '{print $NF}')"
  if [ -n "$DIRTY" ]; then
    CHANGED="${CHANGED}${CHANGED:+$'\n'}${DIRTY}"
  fi
fi

if [ -n "$ANDROID_VER" ] && printf '%s\n' "$CHANGED" | grep -qE '^(cmd/|internal/|pkg/|sdk/|apps/android/|apps/ios/|go\.mod$|go\.sum$)'; then
  HEAD_SHA="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || true)"
  TAG_COMMIT="$(git -C "$ROOT" rev-parse -q --verify "refs/tags/v${ANDROID_VER}^{commit}" 2>/dev/null || true)"
  if [ -z "$TAG_COMMIT" ] && [ "${OBEX_CHECK_REMOTE_TAGS:-0}" = "1" ] && git -C "$ROOT" remote get-url origin >/dev/null 2>&1; then
    REMOTE_TAGS="$(git -C "$ROOT" ls-remote --tags origin "refs/tags/v${ANDROID_VER}" "refs/tags/v${ANDROID_VER}^{}" 2>/dev/null || true)"
    TAG_COMMIT="$(printf '%s\n' "$REMOTE_TAGS" | awk -v t="refs/tags/v${ANDROID_VER}" '
      $2 == t "^{}" { peeled = $1 }
      $2 == t { direct = $1 }
      END { print (peeled != "" ? peeled : direct) }
    ')"
  fi
  if [ -n "$TAG_COMMIT" ] && [ "$TAG_COMMIT" != "$HEAD_SHA" ]; then
    echo "[docs-sync] FAIL: release tag v${ANDROID_VER} already exists at ${TAG_COMMIT:0:12}, and shipped product files changed" >&2
    echo "[docs-sync] REQUIRED: bump versionName/versionCode in apps/android/app/build.gradle.kts, MARKETING_VERSION/CURRENT_PROJECT_VERSION in apps/ios/project.yml, add ## [vX.Y.Z] to CHANGELOG.md, and update README.md links" >&2
    fail=1
  fi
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
else
  NOTES_BODY="$(awk -v ver="## [v${ANDROID_VER}]" '
    index($0, ver) == 1 { in_sec = 1; next }
    in_sec && /^## \[/ { exit }
    in_sec { print }
  ' "$CHANGELOG")"
  if ! printf '%s\n' "$NOTES_BODY" | grep -q '[^[:space:]]'; then
    echo "[docs-sync] FAIL: CHANGELOG.md section for v${ANDROID_VER} is empty" >&2
    fail=1
  fi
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
echo "[docs-sync] OK: README.md direct links, CHANGELOG.md, mobile versions (v${ANDROID_VER} build ${ANDROID_CODE}), and skills are in sync"
