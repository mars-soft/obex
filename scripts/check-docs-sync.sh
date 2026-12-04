#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
README="$ROOT/README.md"
SKILL="$ROOT/skills/obex-break-glass/SKILL.md"
MIGRATE_SKILL="$ROOT/skills/obex-migrate/SKILL.md"

fail=0

if [ ! -f "$MIGRATE_SKILL" ]; then
  echo "[docs-sync] FAIL: missing skills/obex-migrate/SKILL.md" >&2
  fail=1
fi
if ! grep -q "https://github.com/mars-soft/obex/releases/latest" "$README"; then
  echo "[docs-sync] FAIL: README.md missing GitHub Releases latest link" >&2
  fail=1
fi
if ! grep -q "obex_v\*_android.apk" "$README" || ! grep -q "obex_v\*_ios_unsigned.ipa" "$README"; then
  echo "[docs-sync] FAIL: README.md missing Android APK or iOS IPA download table rows" >&2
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
echo "[docs-sync] OK: README.md and skills match current release labels and installer links"
