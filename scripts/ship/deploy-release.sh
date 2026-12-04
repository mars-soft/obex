#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MODE="${1:-}"
WORK_DIR=""
INSTALL_TMP=""
REMOTE_TMP=""
IOS_HOST_CLEANUP=""
VERIFIED_TAG_SHA=""

cleanup() {
  if [ -n "$REMOTE_TMP" ] && [ -n "$IOS_HOST_CLEANUP" ]; then
    case "$REMOTE_TMP" in
      /tmp/obex-ios-release.*)
        if [[ "$REMOTE_TMP" =~ ^/tmp/obex-ios-release\.[A-Za-z0-9._-]+$ ]]; then
          ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$IOS_HOST_CLEANUP" "rm -rf -- '$REMOTE_TMP'" >/dev/null 2>&1 || true
        fi
        ;;
    esac
  fi
  if [ -n "$INSTALL_TMP" ] && [ -e "$INSTALL_TMP" ]; then
    rm -f "$INSTALL_TMP"
  fi
  if [ -n "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap 'exit 130' INT
trap 'exit 143' TERM
trap cleanup EXIT

usage() {
  echo "usage: deploy-release.sh <--check|--publish>" >&2
  exit 2
}

validate_ssh_host() {
  local host="$1"
  if [[ ! "$host" =~ ^([A-Za-z0-9][A-Za-z0-9._-]*@)?[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "error: invalid OBEX_IOS_BUILD_HOST value: '$host'" >&2
    exit 1
  fi
}

read_version() {
  local android_gradle="$ROOT/apps/android/app/build.gradle.kts"
  local ver
  ver="$(sed -n 's/^[[:space:]]*versionName[[:space:]]*=[[:space:]]*"\([^"]*\)"[[:space:]]*$/\1/p' "$android_gradle" | head -n 1)"
  if [[ ! "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9._-]+)?$ ]]; then
    echo "error: invalid or missing Android versionName from $android_gradle: '$ver'" >&2
    exit 1
  fi
  printf 'v%s\n' "$ver"
}

extract_release_notes() {
  local version="$1" out_file="$2"
  awk -v ver="## [${version}]" '
    index($0, ver) == 1 { in_sec = 1; next }
    in_sec && /^## / { exit }
    in_sec { print }
  ' "$ROOT/CHANGELOG.md" > "$out_file"
  if ! grep -q '[^[:space:]]' "$out_file"; then
    echo "error: CHANGELOG.md section for ${version} is missing or empty" >&2
    exit 1
  fi
}

run_self_check() {
  local out
  if ! out="$(cd "$ROOT" && go run ./cmd/obex check -profile pq-hybrid-2026 -repo .)"; then
    printf '%s\n' "$out" >&2
    exit 1
  fi
}

check_config_permissions() {
  local file="$1" strict="$2" perms=""
  if stat -c '%a' "$file" >/dev/null 2>&1; then
    perms="$(stat -c '%a' "$file")"
  else
    perms="$(stat -f '%Lp' "$file")"
  fi
  local mode=$((8#$perms))
  if [ "$strict" = "1" ]; then
    if [ $((mode & 077)) -ne 0 ]; then
      echo "error: refusing insecure permissions ($perms) on $file; run chmod 600 $file" >&2
      exit 1
    fi
  else
    if [ $((mode & 022)) -ne 0 ]; then
      echo "error: refusing group/world-writable permissions ($perms) on $file; run chmod 600 $file" >&2
      exit 1
    fi
  fi
}

load_local_configs() {
  local cfg_dir="${OBEX_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/obex-release}"
  unset OBEX_POST_RELEASE_HOOK
  if [ -f "$cfg_dir/signing.env" ]; then
    check_config_permissions "$cfg_dir/signing.env" 1
    set -a
    source "$cfg_dir/signing.env"
    set +a
  fi
  if [ -f "$cfg_dir/deploy.env" ]; then
    check_config_permissions "$cfg_dir/deploy.env" 0
    set -a
    source "$cfg_dir/deploy.env"
    set +a
  fi
}

detect_android_toolchains() {
  if [ -z "${JAVA_HOME:-}" ]; then
    if [ "$(uname -s)" = "Darwin" ] && [ -x /usr/libexec/java_home ]; then
      local mac_java
      mac_java="$(/usr/libexec/java_home 2>/dev/null || true)"
      if [ -n "$mac_java" ] && [ -x "$mac_java/bin/javac" ]; then
        export JAVA_HOME="$mac_java"
      fi
    fi
  fi
  if [ -z "${JAVA_HOME:-}" ] && command -v javac >/dev/null 2>&1; then
    local jbin cand
    jbin="$(dirname "$(readlink -f "$(command -v javac)" 2>/dev/null || command -v javac)")"
    cand="$(dirname "$jbin")"
    if [ "$cand" != "/" ] && [ "$cand" != "/usr" ] && [ -x "$cand/bin/javac" ]; then
      export JAVA_HOME="$cand"
    fi
  fi
  if [ -z "${JAVA_HOME:-}" ] && [ -x "$HOME/Android/jdk/bin/javac" ]; then
    export JAVA_HOME="$HOME/Android/jdk"
  fi
  if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/javac" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
  fi

  if [ -z "${ANDROID_HOME:-}" ]; then
    local cand
    for cand in "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
      if [ -d "$cand" ]; then
        export ANDROID_HOME="$cand"
        break
      fi
    done
  fi
}

require_android_signing() {
  detect_android_toolchains
  if [ -z "${OBEX_KEYSTORE_PATH:-}" ] || [ -z "${OBEX_KEYSTORE_PASSWORD:-}" ] || [ -z "${OBEX_KEY_ALIAS:-}" ] || [ -z "${OBEX_KEY_PASSWORD:-}" ]; then
    echo "error: Android release signing env vars are required (set OBEX_KEYSTORE_PATH, OBEX_KEYSTORE_PASSWORD, OBEX_KEY_ALIAS, OBEX_KEY_PASSWORD or configure signing.env)" >&2
    exit 1
  fi
  if [ ! -f "$OBEX_KEYSTORE_PATH" ]; then
    echo "error: Android keystore file not found: $OBEX_KEYSTORE_PATH" >&2
    exit 1
  fi
  if [ -z "${ANDROID_HOME:-}" ] || [ ! -d "$ANDROID_HOME/ndk" ]; then
    echo "error: ANDROID_HOME/ndk is required to build the signed Android APK" >&2
    exit 1
  fi
}

verify_remote_tag_matches_head() {
  local version="$1" head_sha="$2"
  local remote_tags tag_sha
  remote_tags="$(git -C "$ROOT" ls-remote --tags origin "refs/tags/${version}" "refs/tags/${version}^{}" 2>/dev/null)" || {
    echo "error: cannot query origin tags for ${version}" >&2
    exit 1
  }
  tag_sha="$(printf '%s\n' "$remote_tags" | awk -v t="refs/tags/${version}" '
    $2 == t "^{}" { peeled = $1 }
    $2 == t { direct = $1 }
    END { print (peeled != "" ? peeled : direct) }
  ')"
  if [ -n "$tag_sha" ] && [ "$tag_sha" != "$head_sha" ]; then
    echo "error: release tag ${version} already points to ${tag_sha:0:12}, not HEAD (${head_sha:0:12})" >&2
    echo "bump apps/android/app/build.gradle.kts, apps/ios/project.yml, CHANGELOG.md, and README.md before deploying" >&2
    exit 1
  fi
  VERIFIED_TAG_SHA="$tag_sha"
}

build_ios_ipa_local() {
  local version="$1" out_ipa="$2"
  local derived="$WORK_DIR/ios-derived"
  local payload_root="$WORK_DIR/ios-payload"
  "$ROOT/scripts/build-mobilecore.sh" ios "$ROOT/apps/ios/Frameworks/Obexcore.xcframework"
  (
    cd "$ROOT/apps/ios"
    xcodegen generate
    xcodebuild \
      -project ObexMobile.xcodeproj \
      -scheme ObexMobile \
      -configuration Release \
      -sdk iphoneos \
      -destination 'generic/platform=iOS' \
      -derivedDataPath "$derived" \
      CODE_SIGNING_ALLOWED=NO \
      CODE_SIGNING_REQUIRED=NO \
      CODE_SIGN_IDENTITY="" \
      build
  )
  local app_dir="$derived/Build/Products/Release-iphoneos/ObexMobile.app"
  if [ ! -d "$app_dir" ]; then
    echo "error: iOS build did not produce $app_dir" >&2
    exit 1
  fi
  mkdir -p "$payload_root/Payload"
  cp -R "$app_dir" "$payload_root/Payload/"
  (cd "$payload_root" && zip -qry "$out_ipa" Payload)
}

build_ios_ipa_remote() {
  local host="$1" version="$2" out_ipa="$3"
  validate_ssh_host "$host"
  local bundle="$WORK_DIR/repo.bundle"
  git -C "$ROOT" bundle create "$bundle" HEAD >/dev/null
  IOS_HOST_CLEANUP="$host"
  REMOTE_TMP="$(ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$host" 'mktemp -d /tmp/obex-ios-release.XXXXXX')"
  if [[ ! "$REMOTE_TMP" =~ ^/tmp/obex-ios-release\.[A-Za-z0-9._-]+$ ]]; then
    echo "error: unexpected remote temp directory from $host: $REMOTE_TMP" >&2
    exit 1
  fi
  scp -q -o BatchMode=yes -o ConnectTimeout=10 -- "$bundle" "${host}:${REMOTE_TMP}/repo.bundle"
  ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$host" "env REMOTE_TMP='$REMOTE_TMP' VERSION='$version' bash -s" <<'REMOTE_EOF'
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.local/bin:$HOME/go/bin:$HOME/.local/go/bin:/usr/local/go/bin:$PATH"
git clone -q "$REMOTE_TMP/repo.bundle" "$REMOTE_TMP/src"
cd "$REMOTE_TMP/src"
./scripts/build-mobilecore.sh ios "$REMOTE_TMP/src/apps/ios/Frameworks/Obexcore.xcframework"
cd apps/ios
xcodegen generate
xcodebuild \
  -project ObexMobile.xcodeproj \
  -scheme ObexMobile \
  -configuration Release \
  -sdk iphoneos \
  -destination 'generic/platform=iOS' \
  -derivedDataPath "$REMOTE_TMP/derived" \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGN_IDENTITY="" \
  build
app_dir="$REMOTE_TMP/derived/Build/Products/Release-iphoneos/ObexMobile.app"
if [ ! -d "$app_dir" ]; then
  echo "error: remote iOS build did not produce $app_dir" >&2
  exit 1
fi
mkdir -p "$REMOTE_TMP/payload/Payload"
cp -R "$app_dir" "$REMOTE_TMP/payload/Payload/"
(cd "$REMOTE_TMP/payload" && zip -qry "$REMOTE_TMP/obex_${VERSION}_ios_unsigned.ipa" Payload)
REMOTE_EOF
  scp -q -o BatchMode=yes -o ConnectTimeout=10 -- "${host}:${REMOTE_TMP}/obex_${version}_ios_unsigned.ipa" "$out_ipa"
  ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$host" "rm -rf -- '$REMOTE_TMP'" >/dev/null 2>&1 || true
  REMOTE_TMP=""
  IOS_HOST_CLEANUP=""
}

verify_checksums() {
  local out_dir="$1"
  shift
  local expected=("$@")
  local f
  for f in "${expected[@]}"; do
    if [ ! -s "$out_dir/$f" ]; then
      echo "error: expected release asset missing or empty: $out_dir/$f" >&2
      exit 1
    fi
  done
  (
    cd "$out_dir"
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "${expected[@]}" | sort -k2 > SHA256SUMS
      sha256sum -c SHA256SUMS >/dev/null
    else
      shasum -a 256 "${expected[@]}" | sort -k2 > SHA256SUMS
      shasum -a 256 -c SHA256SUMS >/dev/null
    fi
  )
}

install_local_cli() {
  local version="$1" out_dir="$2"
  local install_bin="${OBEX_INSTALL_BIN:-$HOME/.local/bin/obex}"
  if [ "$install_bin" = "none" ]; then
    return 0
  fi
  if [ -d "$install_bin" ]; then
    echo "error: OBEX_INSTALL_BIN points to a directory: $install_bin" >&2
    exit 1
  fi
  local goos goarch archive stage_dir parent_dir target_dir target_bin actual_ver
  goos="$(go env GOHOSTOS)"
  goarch="$(go env GOHOSTARCH)"
  archive="$out_dir/obex_${version}_${goos}_${goarch}.tar.gz"
  if [ ! -f "$archive" ]; then
    echo "error: matching CLI archive not found for ${goos}/${goarch}: $archive" >&2
    exit 1
  fi
  stage_dir="$WORK_DIR/install-cli"
  mkdir -p "$stage_dir"
  tar -xzf "$archive" -C "$stage_dir" obex
  parent_dir="$(dirname "$install_bin")"
  mkdir -p "$parent_dir"
  target_dir="$(cd "$parent_dir" && pwd)"
  target_bin="$target_dir/$(basename "$install_bin")"
  INSTALL_TMP="$(mktemp "${target_dir}/.obex.tmp.XXXXXX")"
  cp "$stage_dir/obex" "$INSTALL_TMP"
  chmod 0755 "$INSTALL_TMP"
  mv -f "$INSTALL_TMP" "$target_bin"
  INSTALL_TMP=""
  actual_ver="$("$target_bin" version)"
  if [ "$actual_ver" != "$version" ]; then
    echo "error: installed $target_bin reported version '$actual_ver' (expected '$version')" >&2
    exit 1
  fi
  echo "[deploy-release] installed $target_bin ($actual_ver)"
}

run_check() {
  local version
  version="$(read_version)"
  WORK_DIR="$(mktemp -d)"
  bash "$ROOT/scripts/check-docs-sync.sh"
  extract_release_notes "$version" "$WORK_DIR/release-notes.md"
  run_self_check
  echo "[deploy-release] check OK (${version})"
}

run_publish() {
  load_local_configs
  local gh_repo="${SHIP_QUEUE_GH_REPO:-mars-soft/obex}"
  local base_branch="${SHIP_QUEUE_BASE_REF:-origin/main}"
  base_branch="${base_branch#*/}"
  local cmd
  for cmd in git go gh tar; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "error: required command missing: $cmd" >&2; exit 1; }
  done

  if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
    echo "error: deploy checkout has uncommitted changes" >&2
    exit 1
  fi
  local head_sha origin_sha
  head_sha="$(git -C "$ROOT" rev-parse HEAD)"
  origin_sha="$(git -C "$ROOT" ls-remote origin "refs/heads/${base_branch}" 2>/dev/null | cut -f1)" || {
    echo "error: cannot query origin refs/heads/${base_branch}" >&2
    exit 1
  }
  if [ -z "$origin_sha" ] || [ "$head_sha" != "$origin_sha" ]; then
    echo "error: HEAD ($head_sha) does not match origin/${base_branch} (${origin_sha:-unknown})" >&2
    exit 1
  fi

  local version
  version="$(read_version)"
  WORK_DIR="$(mktemp -d)"
  local notes_file="$WORK_DIR/release-notes.md"
  local out_dir="$WORK_DIR/dist"

  bash "$ROOT/scripts/check-docs-sync.sh"
  extract_release_notes "$version" "$notes_file"
  run_self_check
  verify_remote_tag_matches_head "$version" "$head_sha"

  require_android_signing

  local build_ios="none"
  if [ "$(uname -s)" = "Darwin" ]; then
    for cmd in xcodegen xcodebuild zip; do
      command -v "$cmd" >/dev/null 2>&1 || { echo "error: macOS deploy requires $cmd" >&2; exit 1; }
    done
    build_ios="local"
  elif [ -n "${OBEX_IOS_BUILD_HOST:-}" ]; then
    validate_ssh_host "$OBEX_IOS_BUILD_HOST"
    for cmd in ssh scp; do
      command -v "$cmd" >/dev/null 2>&1 || { echo "error: remote iOS build requires $cmd" >&2; exit 1; }
    done
    ssh -o BatchMode=yes -o ConnectTimeout=10 -- "$OBEX_IOS_BUILD_HOST" 'true' || {
      echo "error: cannot reach OBEX_IOS_BUILD_HOST ($OBEX_IOS_BUILD_HOST) over non-interactive SSH" >&2
      exit 1
    }
    build_ios="remote"
  elif [ "${OBEX_ALLOW_NO_IOS:-0}" != "1" ]; then
    echo "error: iOS IPA build requires macOS or OBEX_IOS_BUILD_HOST in deploy.env (set OBEX_ALLOW_NO_IOS=1 only to bypass intentionally)" >&2
    exit 1
  fi

  "$ROOT/scripts/build-release.sh" "$version" "$out_dir"

  local expected_assets=(
    "obex_${version}_linux_amd64.tar.gz"
    "obex_${version}_linux_arm64.tar.gz"
    "obex_${version}_darwin_amd64.tar.gz"
    "obex_${version}_darwin_arm64.tar.gz"
    "obex_${version}_android.apk"
  )

  if [ "$build_ios" = "local" ]; then
    echo "[deploy-release] building iOS unsigned IPA locally (${version})"
    build_ios_ipa_local "$version" "$out_dir/obex_${version}_ios_unsigned.ipa"
    expected_assets+=("obex_${version}_ios_unsigned.ipa")
  elif [ "$build_ios" = "remote" ]; then
    echo "[deploy-release] building iOS unsigned IPA on $OBEX_IOS_BUILD_HOST (${version})"
    build_ios_ipa_remote "$OBEX_IOS_BUILD_HOST" "$version" "$out_dir/obex_${version}_ios_unsigned.ipa"
    expected_assets+=("obex_${version}_ios_unsigned.ipa")
  fi

  verify_checksums "$out_dir" "${expected_assets[@]}"
  verify_remote_tag_matches_head "$version" "$head_sha"

  local upload_paths=() asset
  for asset in "${expected_assets[@]}"; do
    upload_paths+=("$out_dir/$asset")
  done
  upload_paths+=("$out_dir/SHA256SUMS")

  local is_draft
  if is_draft="$(gh release view --repo "$gh_repo" "$version" --json isDraft -q '.isDraft' 2>/dev/null)"; then
    if [ "$is_draft" = "true" ]; then
      echo "[deploy-release] publishing draft GitHub Release ${version} at ${head_sha:0:12}"
      gh release upload --repo "$gh_repo" --clobber "$version" "${upload_paths[@]}"
      gh release edit --repo "$gh_repo" --target "$head_sha" --draft=false --title "obex ${version}" --notes-file "$notes_file" "$version"
    else
      if [ -z "$VERIFIED_TAG_SHA" ] || [ "$VERIFIED_TAG_SHA" != "$head_sha" ]; then
        echo "error: published GitHub Release ${version} exists without matching tag at HEAD (${head_sha:0:12})" >&2
        exit 1
      fi
      echo "[deploy-release] updating existing GitHub Release ${version} at ${head_sha:0:12}"
      gh release upload --repo "$gh_repo" --clobber "$version" "${upload_paths[@]}"
      gh release edit --repo "$gh_repo" --title "obex ${version}" --notes-file "$notes_file" "$version"
    fi
  else
    echo "[deploy-release] creating GitHub Release ${version} at ${head_sha:0:12}"
    gh release create --repo "$gh_repo" \
      --target "$head_sha" \
      --title "obex ${version}" \
      --notes-file "$notes_file" \
      "$version" "${upload_paths[@]}"
  fi

  local live_draft live_assets
  live_draft="$(gh release view --repo "$gh_repo" "$version" --json isDraft -q '.isDraft')"
  if [ "$live_draft" != "false" ]; then
    echo "error: GitHub Release ${version} is still a draft after publish" >&2
    exit 1
  fi
  live_assets="$(gh release view --repo "$gh_repo" "$version" --json assets -q '.assets[].name')"
  for asset in "${expected_assets[@]}" "SHA256SUMS"; do
    if ! printf '%s\n' "$live_assets" | grep -Fxq "$asset"; then
      echo "error: published GitHub Release ${version} is missing asset: $asset" >&2
      exit 1
    fi
  done

  install_local_cli "$version" "$out_dir"

  if [ -n "${OBEX_POST_RELEASE_HOOK:-}" ]; then
    OBEX_RELEASE_VERSION="$version" OBEX_RELEASE_SHA="$head_sha" bash -c "$OBEX_POST_RELEASE_HOOK"
  fi

  echo "[deploy-release] PUBLISHED ${gh_repo} ${version} (${head_sha:0:12}) with ${#expected_assets[@]} binaries + SHA256SUMS"
}

case "$MODE" in
  --check) run_check ;;
  --publish) run_publish ;;
  *) usage ;;
esac
