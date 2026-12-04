#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STEPS="$ROOT/scripts/ship/steps/ship-steps.sh"
DEPLOY="$ROOT/scripts/ship/deploy-release.sh"
DOCS_SYNC="$ROOT/scripts/check-docs-sync.sh"

TMP_ROOT="$(mktemp -d)"
trap 'rm -rf "$TMP_ROOT"' EXIT

fail() {
  echo "[ship-steps.test] FAIL: $*" >&2
  exit 1
}

assert_fails() {
  local desc="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    fail "$desc (expected non-zero exit)"
  fi
}

assert_passes() {
  local desc="$1"
  shift
  if ! "$@" >/dev/null 2>&1; then
    fail "$desc (expected zero exit)"
  fi
}

sed_inplace() {
  local expr="$1" file="$2"
  sed "$expr" "$file" > "${file}.tmp"
  mv "${file}.tmp" "$file"
}

make_fixture_repo() {
  local dir="$1"
  local remote="$2"
  mkdir -p "$dir/scripts" "$dir/apps/android/app" "$dir/apps/ios" "$dir/skills/obex-break-glass" "$dir/skills/obex-migrate" "$dir/cmd/obex"
  cp "$DOCS_SYNC" "$dir/scripts/check-docs-sync.sh"
  chmod +x "$dir/scripts/check-docs-sync.sh"
  cp "$ROOT/README.md" "$dir/README.md"
  cp "$ROOT/CHANGELOG.md" "$dir/CHANGELOG.md"
  cp "$ROOT/skills/obex-break-glass/SKILL.md" "$dir/skills/obex-break-glass/SKILL.md"
  cp "$ROOT/skills/obex-migrate/SKILL.md" "$dir/skills/obex-migrate/SKILL.md"
  cp "$ROOT/apps/android/app/build.gradle.kts" "$dir/apps/android/app/build.gradle.kts"
  cp "$ROOT/apps/ios/project.yml" "$dir/apps/ios/project.yml"
  printf 'package main\n' > "$dir/cmd/obex/main.go"

  git init -q --bare "$remote"
  git -C "$dir" init -q -b main
  git -C "$dir" remote add origin "$remote"
  git -C "$dir" add -A
  git -C "$dir" -c user.name=test -c user.email=test@example.com commit -q -m "base"
  local cur_ver
  cur_ver="$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' "$dir/apps/android/app/build.gradle.kts" | head -n 1)"
  git -C "$dir" -c user.name=test -c user.email=test@example.com tag -a "v${cur_ver}" -m "v${cur_ver}"
  git -C "$dir" push -q origin main --tags
}

STUB_BIN="$TMP_ROOT/bin"
mkdir -p "$STUB_BIN"
cat > "$STUB_BIN/gh" <<'EOF'
#!/usr/bin/env bash
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "list" ]; then
  printf '%s\n' "${FAKE_GH_MERGED:-}"
  exit 0
fi
exit 1
EOF
chmod +x "$STUB_BIN/gh"

FIXTURE="$TMP_ROOT/repo"
REMOTE="$TMP_ROOT/origin.git"
make_fixture_repo "$FIXTURE" "$REMOTE"

BODY_BAD="$TMP_ROOT/body-bad.md"
BODY_GOOD="$TMP_ROOT/body-good.md"
printf 'Refactored scripts without issue reference.\n' > "$BODY_BAD"
printf 'Enforce mandatory ship pipeline.\n\nCloses #33\n' > "$BODY_GOOD"

assert_fails "body rejects missing issue link" env \
  PATH="$STUB_BIN:$PATH" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex \
  SHIP_QUEUE_BRANCH=feat/test \
  bash -c "cd '$FIXTURE' && bash '$STEPS' body '$BODY_BAD'"

assert_passes "body accepts Closes #33 with no product changes" env \
  PATH="$STUB_BIN:$PATH" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex \
  SHIP_QUEUE_BRANCH=feat/test \
  bash -c "cd '$FIXTURE' && bash '$STEPS' body '$BODY_GOOD'"

assert_fails "body rejects branch already merged" env \
  PATH="$STUB_BIN:$PATH" \
  FAKE_GH_MERGED=42 \
  SHIP_QUEUE_GH_REPO=mars-soft/obex \
  SHIP_QUEUE_BRANCH=feat/test \
  bash -c "cd '$FIXTURE' && bash '$STEPS' body '$BODY_GOOD'"

git -C "$FIXTURE" checkout -q -b feat/product-change
printf 'package main\nfunc noop() {}\n' > "$FIXTURE/cmd/obex/main.go"
git -C "$FIXTURE" add cmd/obex/main.go
git -C "$FIXTURE" -c user.name=test -c user.email=test@example.com commit -q -m "touch product code"

assert_fails "body rejects product change on already-tagged version" env \
  PATH="$STUB_BIN:$PATH" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex \
  SHIP_QUEUE_BRANCH=feat/product-change \
  SHIP_QUEUE_BASE_REF=origin/main \
  bash -c "cd '$FIXTURE' && bash '$STEPS' body '$BODY_GOOD'"

assert_fails "check-docs-sync rejects product change on already-tagged version" env \
  CI_BASE_REF=origin/main \
  bash "$FIXTURE/scripts/check-docs-sync.sh"

sed_inplace 's/versionName = "[^"]*"/versionName = "9.9.9"/' "$FIXTURE/apps/android/app/build.gradle.kts"
sed_inplace 's/MARKETING_VERSION: "[^"]*"/MARKETING_VERSION: "9.9.9"/' "$FIXTURE/apps/ios/project.yml"
git -C "$FIXTURE" add apps/android/app/build.gradle.kts apps/ios/project.yml
git -C "$FIXTURE" -c user.name=test -c user.email=test@example.com commit -q -m "bump marketing version only"

assert_passes "body accepts product change once version is bumped past tagged release" env \
  PATH="$STUB_BIN:$PATH" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex \
  SHIP_QUEUE_BRANCH=feat/product-change \
  SHIP_QUEUE_BASE_REF=origin/main \
  bash -c "cd '$FIXTURE' && bash '$STEPS' body '$BODY_GOOD'"

assert_fails "check-docs-sync rejects versionName bump without versionCode increment" env \
  CI_BASE_REF=origin/main \
  bash "$FIXTURE/scripts/check-docs-sync.sh"

FIXTURE_CODE="$TMP_ROOT/repo-code"
REMOTE_CODE="$TMP_ROOT/origin-code.git"
make_fixture_repo "$FIXTURE_CODE" "$REMOTE_CODE"
sed_inplace 's/CURRENT_PROJECT_VERSION: "[0-9]*"/CURRENT_PROJECT_VERSION: "999"/' "$FIXTURE_CODE/apps/ios/project.yml"
assert_fails "check-docs-sync rejects mismatched Android versionCode and iOS CURRENT_PROJECT_VERSION" env \
  OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh \
  bash "$FIXTURE_CODE/scripts/check-docs-sync.sh"

FIXTURE_NOTES="$TMP_ROOT/repo-notes"
REMOTE_NOTES="$TMP_ROOT/origin-notes.git"
make_fixture_repo "$FIXTURE_NOTES" "$REMOTE_NOTES"
CUR_VER="$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' "$FIXTURE_NOTES/apps/android/app/build.gradle.kts" | head -n 1)"
printf '# Changelog\n\n## [v%s] - 2026-12-04\n\n## [v0.0.1] - 2026-01-01\n- old\n' "$CUR_VER" > "$FIXTURE_NOTES/CHANGELOG.md"
assert_fails "check-docs-sync rejects empty CHANGELOG section" env \
  OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh \
  bash "$FIXTURE_NOTES/scripts/check-docs-sync.sh"

assert_fails "deploy refuses execution outside SHIP_QUEUE_JOB=deploy" env \
  SHIP_QUEUE_JOB="" \
  bash -c "cd '$FIXTURE' && bash '$STEPS' deploy"

assert_fails "deploy refuses execution when HEAD != origin/main" env \
  SHIP_QUEUE_JOB=deploy \
  bash -c "cd '$FIXTURE' && bash '$STEPS' deploy"

assert_passes "check-docs-sync passes on current repo" env \
  OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh \
  bash "$DOCS_SYNC"

assert_passes "deploy-release --check passes on current repo" env \
  OBEX_CHECK_CHANGED_FILES=scripts/ship/deploy-release.sh \
  bash "$DEPLOY" --check

echo "[ship-steps.test] PASS"
