#!/usr/bin/env bash
set -euo pipefail

unset CI_BASE_REF SHIP_QUEUE_ONTO SHIP_QUEUE_BASE_REF SHIP_QUEUE_GH_REPO SHIP_QUEUE_BRANCH SHIP_QUEUE_TIP SHIP_QUEUE_JOB SHIP_QUEUE_REASON_FILE SHIP_QUEUE_OVERRIDE_OK OBEX_CHECK_CHANGED_FILES OBEX_CHECK_REMOTE_TAGS

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
STEPS="$ROOT/scripts/ship/steps/ship-steps.sh"
DEPLOY="$ROOT/scripts/ship/deploy-release.sh"
DOCS_SYNC="$ROOT/scripts/check-docs-sync.sh"

TMP_ROOT="$(mktemp -d)"
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'rm -rf "$TMP_ROOT"' EXIT

fail() {
  echo "[ship-steps.test] FAIL: $*" >&2
  exit 1
}

assert_fails_matching() {
  local desc="$1" expected="$2"
  shift 2
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -eq 0 ]; then
    fail "$desc (expected non-zero exit)"
  fi
  if ! grep -Fq "$expected" <<< "$out"; then
    fail "$desc (expected output containing '$expected', got: $out)"
  fi
}

assert_exit_code() {
  local desc="$1" want_rc="$2"
  shift 2
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -ne "$want_rc" ]; then
    fail "$desc (expected exit $want_rc, got $rc: $out)"
  fi
}

assert_passes() {
  local desc="$1"
  shift
  local out rc=0
  out="$("$@" 2>&1)" || rc=$?
  if [ "$rc" -ne 0 ]; then
    fail "$desc (expected exit 0, got $rc: $out)"
  fi
}

sed_inplace() {
  local expr="$1" file="$2"
  sed "$expr" "$file" > "${file}.tmp"
  mv "${file}.tmp" "$file"
}

run_in_dir() {
  local dir="$1"
  shift
  (cd "$dir" && "$@")
}

make_fixture_repo() {
  local dir="$1" remote="$2" tag_style="${3:-annotated}"
  mkdir -p "$dir/scripts" "$dir/apps/android/app" "$dir/apps/ios" "$dir/skills/obex-break-glass" "$dir/skills/obex-migrate" "$dir/cmd/obex" "$dir/docs"
  cp "$DOCS_SYNC" "$dir/scripts/check-docs-sync.sh"
  chmod +x "$dir/scripts/check-docs-sync.sh"
  cp "$ROOT/README.md" "$dir/README.md"
  cp "$ROOT/SECURITY.md" "$dir/SECURITY.md"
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
  cur_ver="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$dir/apps/android/app/build.gradle.kts" | head -n 1)"
  if [ "$tag_style" = "lightweight" ]; then
    git -C "$dir" tag "v${cur_ver}"
  else
    git -C "$dir" -c user.name=test -c user.email=test@example.com tag -a "v${cur_ver}" -m "v${cur_ver}"
  fi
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
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "merge" ]; then
  if [ -n "${FAKE_GH_MERGE_OUT:-}" ]; then
    printf '%s\n' "$FAKE_GH_MERGE_OUT"
  fi
  exit "${FAKE_GH_MERGE_RC:-0}"
fi
if [ "${1:-}" = "pr" ] && [ "${2:-}" = "view" ]; then
  printf '%s\n' "${FAKE_GH_PR_STATE:-OPEN}"
  exit 0
fi
exit 1
EOF
chmod +x "$STUB_BIN/gh"

FIXTURE="$TMP_ROOT/repo"
REMOTE="$TMP_ROOT/origin.git"
make_fixture_repo "$FIXTURE" "$REMOTE" annotated
BASE_SHA="$(git -C "$FIXTURE" rev-parse HEAD)"

BODY_BAD="$TMP_ROOT/body-bad.md"
BODY_GOOD="$TMP_ROOT/body-good.md"
printf 'Refactored scripts without issue reference.\n' > "$BODY_BAD"
printf 'Enforce mandatory ship pipeline.\n\nCloses #33\n' > "$BODY_GOOD"

assert_fails_matching "body rejects missing issue link" 'the PR body names no issue' \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/test \
  bash "$STEPS" body "$BODY_BAD"

assert_passes "body accepts Closes #33 on tagged HEAD commit (idempotent)" \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/test OBEX_CHECK_CHANGED_FILES=cmd/obex/main.go \
  bash "$STEPS" body "$BODY_GOOD"

assert_fails_matching "body rejects branch already merged" 'already merged' \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" FAKE_GH_MERGED=42 SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/test \
  bash "$STEPS" body "$BODY_GOOD"

git -C "$FIXTURE" checkout -q -b feat/product-change
printf 'package main\nfunc noop() {}\n' > "$FIXTURE/cmd/obex/main.go"
git -C "$FIXTURE" add cmd/obex/main.go
git -C "$FIXTURE" -c user.name=test -c user.email=test@example.com commit -q -m "touch product code"

assert_fails_matching "body rejects product change on already-tagged annotated version" 'already exists at' \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/product-change SHIP_QUEUE_BASE_REF=origin/main \
  bash "$STEPS" body "$BODY_GOOD"

assert_fails_matching "check-docs-sync rejects product change on already-tagged version" 'already exists at' \
  env CI_BASE_REF=origin/main bash "$FIXTURE/scripts/check-docs-sync.sh"

assert_fails_matching "body fails closed on unresolvable explicit base ref" 'cannot resolve base ref' \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/product-change SHIP_QUEUE_ONTO=0000000000000000000000000000000000000000 \
  bash "$STEPS" body "$BODY_GOOD"

OLD_VER="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$FIXTURE/apps/android/app/build.gradle.kts" | head -n 1)"
sed_inplace 's/versionName = "[^"]*"/versionName = "9.9.9"/' "$FIXTURE/apps/android/app/build.gradle.kts"
sed_inplace 's/MARKETING_VERSION: "[^"]*"/MARKETING_VERSION: "9.9.9"/' "$FIXTURE/apps/ios/project.yml"
sed_inplace "s/v${OLD_VER}/v9.9.9/g" "$FIXTURE/README.md"
printf '# Changelog\n\n## [v9.9.9] - 2026-12-04\n- Test bump\n' > "$FIXTURE/CHANGELOG.md"
git -C "$FIXTURE" add apps/android/app/build.gradle.kts apps/ios/project.yml README.md CHANGELOG.md
git -C "$FIXTURE" -c user.name=test -c user.email=test@example.com commit -q -m "bump marketing version only"

assert_passes "body accepts product change once version is bumped past tagged release" \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/product-change SHIP_QUEUE_BASE_REF=origin/main \
  bash "$STEPS" body "$BODY_GOOD"

assert_fails_matching "check-docs-sync rejects versionName bump without versionCode increment" 'without incrementing versionCode/CURRENT_PROJECT_VERSION' \
  env CI_BASE_REF=origin/main bash "$FIXTURE/scripts/check-docs-sync.sh"

FIXTURE_LW="$TMP_ROOT/repo-lw"
REMOTE_LW="$TMP_ROOT/origin-lw.git"
make_fixture_repo "$FIXTURE_LW" "$REMOTE_LW" lightweight
git -C "$FIXTURE_LW" checkout -q -b feat/rename-product
git -C "$FIXTURE_LW" mv cmd/obex/main.go "docs/moved file.txt"
git -C "$FIXTURE_LW" -c user.name=test -c user.email=test@example.com commit -q -m "rename product file out of cmd"

assert_fails_matching "body catches renamed product file against lightweight tag" 'already exists at' \
  run_in_dir "$FIXTURE_LW" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_BRANCH=feat/rename-product SHIP_QUEUE_BASE_REF=origin/main \
  bash "$STEPS" body "$BODY_GOOD"

assert_fails_matching "check-docs-sync catches renamed product file against lightweight tag" 'already exists at' \
  env CI_BASE_REF=origin/main bash "$FIXTURE_LW/scripts/check-docs-sync.sh"

FIXTURE_SPACE="$TMP_ROOT/repo-space"
REMOTE_SPACE="$TMP_ROOT/origin-space.git"
make_fixture_repo "$FIXTURE_SPACE" "$REMOTE_SPACE" annotated
printf 'package main\n' > "$FIXTURE_SPACE/cmd/obex/has space.go"
assert_fails_matching "check-docs-sync catches untracked product file with spaces in name" 'already exists at' \
  env CI_BASE_REF=origin/main bash "$FIXTURE_SPACE/scripts/check-docs-sync.sh"

FIXTURE_CODE="$TMP_ROOT/repo-code"
REMOTE_CODE="$TMP_ROOT/origin-code.git"
make_fixture_repo "$FIXTURE_CODE" "$REMOTE_CODE" annotated
sed_inplace 's/CURRENT_PROJECT_VERSION: "[0-9]*"/CURRENT_PROJECT_VERSION: "999"/' "$FIXTURE_CODE/apps/ios/project.yml"
assert_fails_matching "check-docs-sync rejects mismatched Android versionCode and iOS CURRENT_PROJECT_VERSION" 'Android versionCode' \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$FIXTURE_CODE/scripts/check-docs-sync.sh"

FIXTURE_NOTES="$TMP_ROOT/repo-notes"
REMOTE_NOTES="$TMP_ROOT/origin-notes.git"
make_fixture_repo "$FIXTURE_NOTES" "$REMOTE_NOTES" annotated
CUR_VER="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$FIXTURE_NOTES/apps/android/app/build.gradle.kts" | head -n 1)"
printf '# Changelog\n\n## [v%s] - 2026-12-04\n\n## Unreleased\n- should not leak\n' "$CUR_VER" > "$FIXTURE_NOTES/CHANGELOG.md"
assert_fails_matching "check-docs-sync rejects empty CHANGELOG section before non-bracket ## heading" 'section for v' \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$FIXTURE_NOTES/scripts/check-docs-sync.sh"

FIXTURE_STALE="$TMP_ROOT/repo-stale"
REMOTE_STALE="$TMP_ROOT/origin-stale.git"
make_fixture_repo "$FIXTURE_STALE" "$REMOTE_STALE" annotated
DEPRECATED_AUTH_LABEL="ES""256+HS256"
printf '\nLegacy %s note\n' "$DEPRECATED_AUTH_LABEL" >> "$FIXTURE_STALE/SECURITY.md"
assert_fails_matching "check-docs-sync rejects deprecated hybrid auth copy in SECURITY.md" "$DEPRECATED_AUTH_LABEL" \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$FIXTURE_STALE/scripts/check-docs-sync.sh"

FIXTURE_README_INTERNAL="$TMP_ROOT/repo-readme-internal"
REMOTE_README_INTERNAL="$TMP_ROOT/origin-readme-internal.git"
make_fixture_repo "$FIXTURE_README_INTERNAL" "$REMOTE_README_INTERNAL" annotated
printf '\n## Building Release Archives\n./scripts/build-release.sh v0.2.7\n' >> "$FIXTURE_README_INTERNAL/README.md"
assert_fails_matching "check-docs-sync rejects internal release scripts in README.md" 'must not be documented in README.md' \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$FIXTURE_README_INTERNAL/scripts/check-docs-sync.sh"

FIXTURE_CL_INTERNAL="$TMP_ROOT/repo-cl-internal"
REMOTE_CL_INTERNAL="$TMP_ROOT/origin-cl-internal.git"
make_fixture_repo "$FIXTURE_CL_INTERNAL" "$REMOTE_CL_INTERNAL" annotated
CUR_VER_CL="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$FIXTURE_CL_INTERNAL/apps/android/app/build.gradle.kts" | head -n 1)"
printf '# Changelog\n\n## [v%s] - 2026-12-04\n- Wired ship-queue deploy step\n' "$CUR_VER_CL" > "$FIXTURE_CL_INTERNAL/CHANGELOG.md"
assert_fails_matching "check-docs-sync rejects internal shipping tooling in CHANGELOG.md release notes" 'must not appear in CHANGELOG.md' \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$FIXTURE_CL_INTERNAL/scripts/check-docs-sync.sh"

REASON_FILE="$TMP_ROOT/merge-reason.txt"
TIP_SHA="$(git -C "$FIXTURE" rev-parse HEAD)"

assert_exit_code "merge returns 75 when origin base moved" 75 \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" SHIP_QUEUE_BASE_REF=origin/main SHIP_QUEUE_ONTO=deadbeefdeadbeefdeadbeefdeadbeefdeadbeef \
  SHIP_QUEUE_TIP="$TIP_SHA" SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_REASON_FILE="$REASON_FILE" \
  bash "$STEPS" merge 99
grep -Fq "main moved during the gate" "$REASON_FILE" || fail "merge 75 did not write reason file"

assert_exit_code "merge returns 76 on transient timeout while PR stays OPEN" 76 \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" FAKE_GH_MERGE_RC=1 FAKE_GH_MERGE_OUT="HTTP 502 Bad Gateway" FAKE_GH_PR_STATE=OPEN \
  SHIP_QUEUE_BASE_REF=origin/main SHIP_QUEUE_ONTO="$BASE_SHA" SHIP_QUEUE_TIP="$TIP_SHA" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_REASON_FILE="$REASON_FILE" \
  bash "$STEPS" merge 99
grep -Fq "failed transiently" "$REASON_FILE" || fail "merge 76 did not write reason file"

assert_exit_code "merge returns 0 on transient timeout when PR already MERGED" 0 \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" FAKE_GH_MERGE_RC=1 FAKE_GH_MERGE_OUT="connection reset by peer" FAKE_GH_PR_STATE=MERGED \
  SHIP_QUEUE_BASE_REF=origin/main SHIP_QUEUE_ONTO="$BASE_SHA" SHIP_QUEUE_TIP="$TIP_SHA" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_REASON_FILE="$REASON_FILE" \
  bash "$STEPS" merge 99

assert_exit_code "merge returns 0 on clean squash merge" 0 \
  run_in_dir "$FIXTURE" env PATH="$STUB_BIN:$PATH" FAKE_GH_MERGE_RC=0 \
  SHIP_QUEUE_BASE_REF=origin/main SHIP_QUEUE_ONTO="$BASE_SHA" SHIP_QUEUE_TIP="$TIP_SHA" \
  SHIP_QUEUE_GH_REPO=mars-soft/obex SHIP_QUEUE_REASON_FILE="$REASON_FILE" \
  bash "$STEPS" merge 99

assert_fails_matching "deploy refuses execution outside SHIP_QUEUE_JOB=deploy" 'Publication is managed by the queue' \
  run_in_dir "$FIXTURE" env SHIP_QUEUE_JOB="" bash "$STEPS" deploy

assert_fails_matching "deploy refuses execution when HEAD != origin/main" 'not at the tip of origin/main' \
  run_in_dir "$FIXTURE" env SHIP_QUEUE_JOB=deploy bash "$STEPS" deploy

assert_fails_matching "socials refuses execution outside SHIP_QUEUE_JOB=deploy" 'Publication is managed by the queue' \
  run_in_dir "$FIXTURE" env SHIP_QUEUE_JOB="" bash "$STEPS" socials

assert_fails_matching "socials refuses execution when HEAD != origin/main" 'not at the tip of origin/main' \
  run_in_dir "$FIXTURE" env SHIP_QUEUE_JOB=deploy bash "$STEPS" socials

assert_passes "check-docs-sync passes on current repo" \
  env OBEX_CHECK_CHANGED_FILES=scripts/check-docs-sync.sh bash "$DOCS_SYNC"

assert_passes "deploy-release --check passes on current repo" \
  env OBEX_CHECK_CHANGED_FILES=scripts/ship/deploy-release.sh bash "$DEPLOY" --check

echo "[ship-steps.test] PASS"
