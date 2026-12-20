#!/usr/bin/env bash
set -u

check_release_version_bump() {
  local android_gradle="apps/android/app/build.gradle.kts"
  [ -f "$android_gradle" ] || return 0
  local ver
  ver="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$android_gradle" | head -n 1)"
  [ -n "$ver" ] || { echo "cannot read Android versionName from $android_gradle"; return 1; }

  local changed="${OBEX_CHECK_CHANGED_FILES:-}" dirty_files=""
  if [ -z "$changed" ]; then
    local base_ref="" explicit_base=0
    if [ -n "${CI_BASE_REF:-}" ]; then
      base_ref="$CI_BASE_REF"
      explicit_base=1
    elif [ -n "${SHIP_QUEUE_ONTO:-}" ]; then
      base_ref="$SHIP_QUEUE_ONTO"
      explicit_base=1
    elif [ -n "${SHIP_QUEUE_BASE_REF:-}" ]; then
      base_ref="$SHIP_QUEUE_BASE_REF"
      explicit_base=1
    else
      base_ref="origin/main"
    fi
    if git rev-parse --verify "${base_ref}^{commit}" >/dev/null 2>&1; then
      changed="$(git -c core.quotepath=false diff --no-renames --name-only "$base_ref"...HEAD 2>/dev/null || true)"
    elif [ "$explicit_base" = "1" ]; then
      echo "cannot resolve base ref '$base_ref' to check shipped product changes"
      return 1
    fi
    if [ "$(git rev-parse --is-inside-work-tree 2>/dev/null || true)" = "true" ]; then
      local staged unstaged untracked
      staged="$(git -c core.quotepath=false diff --cached --no-renames --name-only HEAD 2>/dev/null || true)"
      unstaged="$(git -c core.quotepath=false diff --no-renames --name-only HEAD 2>/dev/null || true)"
      untracked="$(git -c core.quotepath=false ls-files --others --exclude-standard 2>/dev/null || true)"
      [ -n "$staged" ] && dirty_files="${dirty_files}${dirty_files:+$'\n'}${staged}"
      [ -n "$unstaged" ] && dirty_files="${dirty_files}${dirty_files:+$'\n'}${unstaged}"
      [ -n "$untracked" ] && dirty_files="${dirty_files}${dirty_files:+$'\n'}${untracked}"
      [ -n "$dirty_files" ] && changed="${changed}${changed:+$'\n'}${dirty_files}"
    fi
  fi

  local product_re='^(cmd/|internal/|pkg/|sdk/|apps/android/|apps/ios/|go\.mod$|go\.sum$)'
  if ! printf '%s\n' "$changed" | grep -qE "$product_re"; then
    return 0
  fi

  local dirty_product=0
  if [ -n "$dirty_files" ] && printf '%s\n' "$dirty_files" | grep -qE "$product_re"; then
    dirty_product=1
  fi

  local head_sha tag_sha="" remote_out=""
  head_sha="$(git rev-parse HEAD 2>/dev/null || true)"
  if git remote get-url origin >/dev/null 2>&1; then
    remote_out="$(git ls-remote --tags origin "refs/tags/v${ver}" "refs/tags/v${ver}^{}" 2>/dev/null)" || {
      echo "cannot ask origin whether release tag v${ver} already exists"
      return 1
    }
    tag_sha="$(printf '%s\n' "$remote_out" | awk -v t="refs/tags/v${ver}" '
      $2 == t "^{}" { peeled = $1 }
      $2 == t { direct = $1 }
      END { print (peeled != "" ? peeled : direct) }
    ')"
  else
    tag_sha="$(git rev-parse -q --verify "refs/tags/v${ver}^{commit}" 2>/dev/null || true)"
  fi

  if [ -n "$tag_sha" ] && { [ "$tag_sha" != "$head_sha" ] || [ "$dirty_product" = "1" ]; }; then
    echo "release tag v${ver} already exists at ${tag_sha:0:12}, and this PR changes shipped product code"
    echo "update apps/android/app/build.gradle.kts (versionName/versionCode), apps/ios/project.yml (MARKETING_VERSION/CURRENT_PROJECT_VERSION), CHANGELOG.md, and README.md before shipping"
    return 1
  fi
  return 0
}

body() {
  local body_file="${1:?usage: ship-steps.sh body BODYFILE}" merged
  [ "${SHIP_QUEUE_OVERRIDE_OK:-}" = 1 ] || grep -qiE '(^|[^[:alnum:]_])(close[sd]?|fix(e[sd])?|resolve[sd]?):?[[:space:]]+(([[:alnum:]_.-]+/[[:alnum:]_.-]+)?#[0-9]+|https://github\.com/[^/[:space:]]+/[^/[:space:]]+/issues/[0-9]+)' "$body_file" ||
    { echo 'the PR body names no issue: write "Closes #N"'; return 1; }
  merged=$(gh pr list -R "${SHIP_QUEUE_GH_REPO:?the host queue gives the GitHub repo}" \
    --head "${SHIP_QUEUE_BRANCH:?the host queue gives the branch}" --state merged \
    --json number -q '.[0].number // empty') ||
    { echo "cannot ask GitHub whether $SHIP_QUEUE_BRANCH already merged"; return 1; }
  [ -z "$merged" ] || { echo "PR #$merged already merged $SHIP_QUEUE_BRANCH: start a new branch for new work"; return 1; }
  check_release_version_bump
}

ci() {
  local t0=$SECONDS rc=0
  bash ci-local.sh || rc=$?
  printf '[ci-timing] ci-entry: %ds (exit %d)\n' "$((SECONDS - t0))" "$rc"
  [ "$rc" -eq 0 ] || return "$rc"
  if [ -f playbook.json ]; then
    t0=$SECONDS
    playbook check --ship || rc=$?
    printf '[ci-timing] playbook: %ds (exit %d)\n' "$((SECONDS - t0))" "$rc"
  fi
  return "$rc"
}

merge() {
  local pr="${1:?usage: ship-steps.sh merge PR}" branch head out state rc=0
  local reason="${SHIP_QUEUE_REASON_FILE:-/dev/null}"
  branch=${SHIP_QUEUE_BASE_REF:?the host queue gives the base ref}
  branch=${branch#*/}
  head=$(git ls-remote origin "refs/heads/$branch" 2>/dev/null | cut -f1)
  [ -n "$head" ] || { echo "cannot read origin $branch" | tee "$reason"; return 76; }
  if [ "$head" != "${SHIP_QUEUE_ONTO:?the host queue gives the rebase base}" ]; then
    echo "$branch moved during the gate" | tee "$reason"
    return 75
  fi
  out=$(cd / && gh pr merge "$pr" -R "${SHIP_QUEUE_GH_REPO:?}" --squash \
    --match-head-commit "${SHIP_QUEUE_TIP:?the host queue gives the pushed head}" 2>&1) || rc=$?
  printf '%s\n' "$out"
  [ "$rc" -eq 0 ] && return 0
  case "$out" in
    *"timed out"*|*timeout*|*"HTTP 50"[0-9]*|*"connection reset"*)
      state=$(cd / && gh pr view "$pr" -R "$SHIP_QUEUE_GH_REPO" --json state -q .state 2>/dev/null)
      [ "$state" = MERGED ] && return 0
      echo "gh pr merge failed transiently (exit $rc)" > "$reason"
      return 76 ;;
  esac
  echo "gh pr merge exited $rc: $(printf '%s\n' "$out" | tail -n 1)" > "$reason"
  return "$rc"
}

deploy() {
  [ "${SHIP_QUEUE_JOB:-}" = deploy ] ||
    { echo "Publication is managed by the queue: ship-queue deploy obex"; return 1; }
  local branch="${SHIP_QUEUE_BASE_REF:-origin/main}" tip
  branch="${branch#*/}"
  tip=$(git ls-remote origin "refs/heads/$branch" 2>/dev/null | cut -f1)
  [ -n "$tip" ] && [ "$(git rev-parse HEAD)" = "$tip" ] ||
    { echo "Not published: this checkout is not at the tip of origin/$branch (${tip:-unknown})"; return 1; }
  bash scripts/ship/deploy-release.sh --publish
}

socials() {
  [ "${SHIP_QUEUE_JOB:-}" = deploy ] ||
    { echo "Publication is managed by the queue: ship-queue deploy obex --env socials"; return 1; }
  local branch="${SHIP_QUEUE_BASE_REF:-origin/main}" tip
  branch="${branch#*/}"
  tip=$(git ls-remote origin "refs/heads/$branch" 2>/dev/null | cut -f1)
  [ -n "$tip" ] && [ "$(git rev-parse HEAD)" = "$tip" ] ||
    { echo "Not published: this checkout is not at the tip of origin/$branch (${tip:-unknown})"; return 1; }
  if command -v mars-social-deploy >/dev/null 2>&1; then
    mars-social-deploy run
  else
    echo "mars-social-deploy not installed on PATH; skipping optional release-socials hook"
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  case "${1:-}" in
    body) body "${2:-}" ;;
    ci) ci ;;
    merge) merge "${2:-}" ;;
    deploy) deploy ;;
    socials) socials ;;
    *) echo "usage: ship-steps.sh <body BODYFILE|ci|merge PR|deploy|socials>" >&2; exit 2 ;;
  esac
fi
