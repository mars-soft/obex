#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
README="$ROOT/README.md"
SECURITY="$ROOT/SECURITY.md"
CHANGELOG="$ROOT/CHANGELOG.md"
SKILL="$ROOT/skills/obex-break-glass/SKILL.md"
MIGRATE_SKILL="$ROOT/skills/obex-migrate/SKILL.md"
ANDROID_GRADLE="$ROOT/apps/android/app/build.gradle.kts"
IOS_PROJECT="$ROOT/apps/ios/project.yml"

fail=0

ANDROID_VER="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$ANDROID_GRADLE" | head -n 1)"
IOS_VER="$(sed -n 's/^[[:space:]]*MARKETING_VERSION:[[:space:]]*"\{0,1\}\([^"[:space:]]*\)"\{0,1\}[[:space:]]*$/\1/p' "$IOS_PROJECT" | head -n 1)"
ANDROID_CODE="$(sed -n 's/^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' "$ANDROID_GRADLE" | head -n 1)"
IOS_CODE="$(sed -n 's/^[[:space:]]*CURRENT_PROJECT_VERSION:[[:space:]]*"\{0,1\}\([0-9][0-9]*\)"\{0,1\}[[:space:]]*$/\1/p' "$IOS_PROJECT" | head -n 1)"

if [ -z "$ANDROID_VER" ] || [ "$ANDROID_VER" != "$IOS_VER" ]; then
  echo "[docs-sync] FAIL: Android versionName ($ANDROID_VER) != iOS MARKETING_VERSION ($IOS_VER)" >&2
  fail=1
fi

if [[ ! "$ANDROID_CODE" =~ ^[0-9]+$ ]] || [ "$ANDROID_CODE" != "$IOS_CODE" ]; then
  echo "[docs-sync] FAIL: Android versionCode ($ANDROID_CODE) != iOS CURRENT_PROJECT_VERSION ($IOS_CODE)" >&2
  fail=1
fi

BASE_REF=""
EXPLICIT_BASE=0
if [ -n "${CI_BASE_REF:-}" ]; then
  BASE_REF="$CI_BASE_REF"
  EXPLICIT_BASE=1
elif [ -n "${SHIP_QUEUE_ONTO:-}" ]; then
  BASE_REF="$SHIP_QUEUE_ONTO"
  EXPLICIT_BASE=1
elif [ -n "${SHIP_QUEUE_BASE_REF:-}" ]; then
  BASE_REF="$SHIP_QUEUE_BASE_REF"
  EXPLICIT_BASE=1
else
  BASE_REF="origin/main"
fi

if git -C "$ROOT" rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
  BASE_GRADLE="$(git -C "$ROOT" show "${BASE_REF}:apps/android/app/build.gradle.kts" 2>/dev/null || true)"
  if [ -n "$BASE_GRADLE" ]; then
    BASE_VER="$(printf '%s\n' "$BASE_GRADLE" | sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' | head -n 1)"
    BASE_CODE="$(printf '%s\n' "$BASE_GRADLE" | sed -n 's/^[[:space:]]*versionCode[[:space:]]*=[[:space:]]*\([0-9][0-9]*\)[[:space:]]*$/\1/p' | head -n 1)"
    if [ -n "$BASE_VER" ] && [ -n "$ANDROID_VER" ] && [ "$ANDROID_VER" != "$BASE_VER" ] && [[ "$BASE_CODE" =~ ^[0-9]+$ ]] && [[ "$ANDROID_CODE" =~ ^[0-9]+$ ]]; then
      if [ "$ANDROID_CODE" -le "$BASE_CODE" ]; then
        echo "[docs-sync] FAIL: versionName changed (${BASE_VER} -> ${ANDROID_VER}) without incrementing versionCode/CURRENT_PROJECT_VERSION (${BASE_CODE} -> ${ANDROID_CODE})" >&2
        fail=1
      fi
    fi
  fi
elif [ "$EXPLICIT_BASE" = "1" ] && [ -z "${OBEX_CHECK_CHANGED_FILES:-}" ]; then
  echo "[docs-sync] FAIL: cannot resolve explicit base ref '$BASE_REF'" >&2
  fail=1
fi

CHANGED="${OBEX_CHECK_CHANGED_FILES:-}"
DIRTY_FILES=""
if [ -z "$CHANGED" ] && git -C "$ROOT" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  if git -C "$ROOT" rev-parse --verify "${BASE_REF}^{commit}" >/dev/null 2>&1; then
    CHANGED="$(git -C "$ROOT" -c core.quotepath=false diff --no-renames --name-only "$BASE_REF"...HEAD 2>/dev/null || true)"
  fi
  STAGED="$(git -C "$ROOT" -c core.quotepath=false diff --cached --no-renames --name-only HEAD 2>/dev/null || true)"
  UNSTAGED="$(git -C "$ROOT" -c core.quotepath=false diff --no-renames --name-only HEAD 2>/dev/null || true)"
  UNTRACKED="$(git -C "$ROOT" -c core.quotepath=false ls-files --others --exclude-standard 2>/dev/null || true)"
  [ -n "$STAGED" ] && DIRTY_FILES="${DIRTY_FILES}${DIRTY_FILES:+$'\n'}${STAGED}"
  [ -n "$UNSTAGED" ] && DIRTY_FILES="${DIRTY_FILES}${DIRTY_FILES:+$'\n'}${UNSTAGED}"
  [ -n "$UNTRACKED" ] && DIRTY_FILES="${DIRTY_FILES}${DIRTY_FILES:+$'\n'}${UNTRACKED}"
  [ -n "$DIRTY_FILES" ] && CHANGED="${CHANGED}${CHANGED:+$'\n'}${DIRTY_FILES}"
fi

PRODUCT_RE='^(cmd/|internal/|pkg/|sdk/|apps/android/|apps/ios/|go\.mod$|go\.sum$)'
if [ -n "$ANDROID_VER" ] && printf '%s\n' "$CHANGED" | grep -qE "$PRODUCT_RE"; then
  DIRTY_PRODUCT=0
  if [ -n "$DIRTY_FILES" ] && printf '%s\n' "$DIRTY_FILES" | grep -qE "$PRODUCT_RE"; then
    DIRTY_PRODUCT=1
  fi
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
  if [ -n "$TAG_COMMIT" ] && { [ "$TAG_COMMIT" != "$HEAD_SHA" ] || [ "$DIRTY_PRODUCT" = "1" ]; }; then
    echo "[docs-sync] FAIL: release tag v${ANDROID_VER} already exists at ${TAG_COMMIT:0:12}, and shipped product files changed" >&2
    echo "[docs-sync] REQUIRED: bump versionName/versionCode in apps/android/app/build.gradle.kts, MARKETING_VERSION/CURRENT_PROJECT_VERSION in apps/ios/project.yml, add ## [vX.Y.Z] to CHANGELOG.md, and update README.md links" >&2
    fail=1
  fi
fi

if [ ! -f "$SECURITY" ]; then
  echo "[docs-sync] FAIL: missing SECURITY.md" >&2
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
else
  NOTES_BODY="$(awk -v ver="## [v${ANDROID_VER}]" '
    index($0, ver) == 1 { in_sec = 1; next }
    in_sec && /^## / { exit }
    in_sec { print }
  ' "$CHANGELOG")"
  if ! printf '%s\n' "$NOTES_BODY" | grep -q '[^[:space:]]'; then
    echo "[docs-sync] FAIL: CHANGELOG.md section for v${ANDROID_VER} is empty" >&2
    fail=1
  fi
  for internal_note in "ship-queue" ".tree-guard.conf" "ship-steps.sh" "deploy-release.sh"; do
    if printf '%s\n' "$NOTES_BODY" | grep -Fq "$internal_note"; then
      echo "[docs-sync] FAIL: internal shipping tooling must not appear in CHANGELOG.md v${ANDROID_VER} release notes: $internal_note" >&2
      fail=1
    fi
  done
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

for internal_doc in "scripts/build-release.sh" "Building Release Archives" "ship-queue" ".tree-guard.conf" "ship-steps.sh" "deploy-release.sh"; do
  if [ -f "$README" ] && grep -Fq "$internal_doc" "$README"; then
    echo "[docs-sync] FAIL: internal shipping/release tooling must not be documented in README.md: $internal_doc" >&2
    fail=1
  fi
done
STALE_VERS="$(grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?' "$README" | sort -u | grep -Fvx "v${ANDROID_VER}" || true)"
if [ -n "$STALE_VERS" ]; then
  echo "[docs-sync] FAIL: stale version string(s) in README.md (expected only v${ANDROID_VER}): $STALE_VERS" >&2
  fail=1
fi

DOC_FILES=()
for doc_f in "$README" "$SECURITY" "$SKILL" "$MIGRATE_SKILL"; do
  [ -f "$doc_f" ] && DOC_FILES+=("$doc_f")
done

if [ "${#DOC_FILES[@]}" -gt 0 ]; then
  DEPRECATED_HYBRID_AUTH="ES""256+HS256"
  for stale in "Incident Mode" "Phone Token Vault" "Approve & pin on phone" "Test preflight (dry run)" "$DEPRECATED_HYBRID_AUTH" "OBEX_REQUIRE_PQ_AUTH"; do
    if grep -Fq "$stale" "${DOC_FILES[@]}"; then
      echo "[docs-sync] FAIL: stale UI or deprecated auth label found in docs/skills: $stale" >&2
      fail=1
    fi
  done
fi

if [ "$fail" != "0" ]; then
  exit 1
fi
echo "[docs-sync] OK: README.md direct links, CHANGELOG.md, mobile versions (v${ANDROID_VER} build ${ANDROID_CODE}), and skills are in sync"
