#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
MODE="${1:-}"
WORK_DIR=""
REMOTE_TMP=""
IOS_HOST_CLEANUP=""

cleanup() {
  if [ -n "$REMOTE_TMP" ] && [ -n "$IOS_HOST_CLEANUP" ]; then
    case "$REMOTE_TMP" in
      /tmp/obex-ios-release.*)
        if [[ "$REMOTE_TMP" =~ ^/tmp/obex-ios-release\.[A-Za-z0-9._-]+$ ]]; then
          ssh -o BatchMode=yes -o ConnectTimeout=10 "$IOS_HOST_CLEANUP" "rm -rf -- '$REMOTE_TMP'" >/dev/null 2>&1 || true
        fi
        ;;
    esac
  fi
  if [ -n "$WORK_DIR" ]; then
    rm -rf "$WORK_DIR"
  fi
}
trap cleanup EXIT

usage() {
  echo "usage: deploy-release.sh <--check|--publish>" >&2
  exit 2
}

read_version() {
  local android_gradle="$ROOT/apps/android/app/build.gradle.kts"
  local ver
  ver="$(sed -n 's/.*versionName = "\([^"]*\)".*/\1/p' "$android_gradle" | head -n 1)"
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
    in_sec && /^## \[/ { exit }
    in_sec { print }
  ' "$ROOT/CHANGELOG.md" > "$out_file"
  if ! grep -q '[^[:space:]]' "$out_file"; then
    echo "error: CHANGELOG.md section for ${version} is missing or empty" >&2
    exit 1
  fi
}

load_local_configs() {
  local cfg_dir="${OBEX_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/obex-release}"
  local cfg
  for cfg in "$cfg_dir/signing.env" "$cfg_dir/deploy.env"; do
    if [ -f "$cfg" ]; then
      set -a
      source "$cfg"
      set +a
    fi
  done
}

detect_android_toolchains() {
  if [ -z "${JAVA_HOME:-}" ]; then
    if command -v javac >/dev/null 2>&1; then
      local jbin
      jbin="$(dirname "$(readlink -f "$(command -v javac)" 2>/dev/null || command -v javac)")"
      export JAVA_HOME="$(dirname "$jbin")"
    elif [ -x "$HOME/Android/jdk/bin/javac" ]; then
      export JAVA_HOME="$HOME/Android/jdk"
    fi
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
  local bundle="$WORK_DIR/repo.bundle"
  git -C "$ROOT" bundle create "$bundle" HEAD >/dev/null
  IOS_HOST_CLEANUP="$host"
  REMOTE_TMP="$(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" 'mktemp -d /tmp/obex-ios-release.XXXXXX')"
  if [[ ! "$REMOTE_TMP" =~ ^/tmp/obex-ios-release\.[A-Za-z0-9._-]+$ ]]; then
    echo "error: unexpected remote temp directory from $host: $REMOTE_TMP" >&2
    exit 1
  fi
  scp -q -o BatchMode=yes "$bundle" "${host}:${REMOTE_TMP}/repo.bundle"
  ssh -o BatchMode=yes "$host" "REMOTE_TMP='$REMOTE_TMP' VERSION='$version' bash -s" <<'REMOTE_EOF'
set -euo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/go/bin:/usr/local/go/bin:$PATH"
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
  scp -q -o BatchMode=yes "${host}:${REMOTE_TMP}/obex_${version}_ios_unsigned.ipa" "$out_ipa"
  ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" "rm -rf -- '$REMOTE_TMP'" >/dev/null 2>&1 || true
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
  local goos goarch archive stage_dir target_dir tmp_bin actual_ver
  goos="$(go env GOOS)"
  goarch="$(go env GOARCH)"
  archive="$out_dir/obex_${version}_${goos}_${goarch}.tar.gz"
  if [ ! -f "$archive" ]; then
    echo "error: matching CLI archive not found for ${goos}/${goarch}: $archive" >&2
    exit 1
  fi
  stage_dir="$WORK_DIR/install-cli"
  mkdir -p "$stage_dir"
  tar -xzf "$archive" -C "$stage_dir" obex
  target_dir="$(dirname "$install_bin")"
  mkdir -p "$target_dir"
  tmp_bin="${install_bin}.tmp.$$"
  cp "$stage_dir/obex" "$tmp_bin"
  chmod 0755 "$tmp_bin"
  mv -f "$tmp_bin" "$install_bin"
  actual_ver="$("$install_bin" version)"
  if [ "$actual_ver" != "$version" ]; then
    echo "error: installed $install_bin reported version '$actual_ver' (expected '$version')" >&2
    exit 1
  fi
  echo "[deploy-release] installed $install_bin ($actual_ver)"
}

run_check() {
  local version
  version="$(read_version)"
  WORK_DIR="$(mktemp -d)"
  bash "$ROOT/scripts/check-docs-sync.sh"
  extract_release_notes "$version" "$WORK_DIR/release-notes.md"
  (cd "$ROOT" && go run ./cmd/obex check -profile pq-hybrid-2026 -repo . >/dev/null)
  echo "[deploy-release] check OK (${version})"
}

run_publish() {
  load_local_configs
  local gh_repo="${SHIP_QUEUE_GH_REPO:-mars-soft/obex}"
  local cmd
  for cmd in git go gh tar; do
    command -v "$cmd" >/dev/null 2>&1 || { echo "error: required command missing: $cmd" >&2; exit 1; }
  done

  if [ -n "$(git -C "$ROOT" status --porcelain)" ]; then
    echo "error: deploy checkout has uncommitted changes" >&2
    exit 1
  fi
  local head_sha origin_main_sha
  head_sha="$(git -C "$ROOT" rev-parse HEAD)"
  origin_main_sha="$(git -C "$ROOT" ls-remote origin refs/heads/main 2>/dev/null | cut -f1)"
  if [ -z "$origin_main_sha" ] || [ "$head_sha" != "$origin_main_sha" ]; then
    echo "error: HEAD ($head_sha) does not match origin/main (${origin_main_sha:-unknown})" >&2
    exit 1
  fi

  local version
  version="$(read_version)"
  WORK_DIR="$(mktemp -d)"
  local notes_file="$WORK_DIR/release-notes.md"
  local out_dir="$WORK_DIR/dist"

  bash "$ROOT/scripts/check-docs-sync.sh"
  extract_release_notes "$version" "$notes_file"
  (cd "$ROOT" && go run ./cmd/obex check -profile pq-hybrid-2026 -repo . >/dev/null)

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

  require_android_signing

  local build_ios="none"
  if [ "$(uname -s)" = "Darwin" ]; then
    for cmd in xcodegen xcodebuild zip; do
      command -v "$cmd" >/dev/null 2>&1 || { echo "error: macOS deploy requires $cmd" >&2; exit 1; }
    done
    build_ios="local"
  elif [ -n "${OBEX_IOS_BUILD_HOST:-}" ]; then
    for cmd in ssh scp; do
      command -v "$cmd" >/dev/null 2>&1 || { echo "error: remote iOS build requires $cmd" >&2; exit 1; }
    done
    ssh -o BatchMode=yes -o ConnectTimeout=10 "$OBEX_IOS_BUILD_HOST" 'true' || {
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

  local upload_paths=() asset
  for asset in "${expected_assets[@]}"; do
    upload_paths+=("$out_dir/$asset")
  done
  upload_paths+=("$out_dir/SHA256SUMS")

  if gh release view "$version" --repo "$gh_repo" >/dev/null 2>&1; then
    echo "[deploy-release] updating existing GitHub Release ${version} at ${head_sha:0:12}"
    gh release upload "$version" "${upload_paths[@]}" --repo "$gh_repo" --clobber
    gh release edit "$version" --repo "$gh_repo" --title "obex ${version}" --notes-file "$notes_file"
  else
    echo "[deploy-release] creating GitHub Release ${version} at ${head_sha:0:12}"
    gh release create "$version" "${upload_paths[@]}" \
      --repo "$gh_repo" \
      --target "$head_sha" \
      --title "obex ${version}" \
      --notes-file "$notes_file"
  fi

  local live_assets
  live_assets="$(gh release view "$version" --repo "$gh_repo" --json assets -q '.assets[].name')"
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
