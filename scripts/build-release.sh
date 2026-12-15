#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-${OBEX_VERSION:-dev}}"
RAW_OUT_DIR="${2:-$ROOT/dist}"

if [[ ! "$VERSION" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "error: invalid version string: $VERSION" >&2
  exit 2
fi
if [ -z "$RAW_OUT_DIR" ] || [ "$RAW_OUT_DIR" = "/" ] || [ "$RAW_OUT_DIR" = "$HOME" ]; then
  echo "error: refusing unsafe output directory: $RAW_OUT_DIR" >&2
  exit 2
fi

mkdir -p "$RAW_OUT_DIR"
OUT_DIR="$(cd "$RAW_OUT_DIR" && pwd)"
if [ "$OUT_DIR" = "/" ] || [ "$OUT_DIR" = "$HOME" ]; then
  echo "error: refusing unsafe output directory: $OUT_DIR" >&2
  exit 2
fi

"$ROOT/scripts/check-docs-sync.sh"

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT

rm -f "$OUT_DIR"/obex_*.tar.gz "$OUT_DIR"/obex_*_android.apk "$OUT_DIR"/SHA256SUMS

TARGETS=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
)

TAR_FLAGS=()
if tar --version 2>/dev/null | grep -qi gnu; then
  TAR_FLAGS=(--sort=name --owner=0 --group=0 --numeric-owner --mtime='@0')
fi

cd "$ROOT"

for entry in "${TARGETS[@]}"; do
  read -r goos goarch <<<"$entry"
  stage="$STAGE_ROOT/${goos}_${goarch}"
  mkdir -p "$stage"
  bin_name="obex"
  echo "[release] building ${goos}/${goarch} (${VERSION})"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" go build -trimpath \
    -ldflags="-s -w -X main.version=${VERSION}" \
    -o "$stage/$bin_name" ./cmd/obex
  cp "$ROOT/LICENSE" "$ROOT/README.md" "$stage/"
  archive="obex_${VERSION}_${goos}_${goarch}.tar.gz"
  tar "${TAR_FLAGS[@]}" -C "$stage" -czf "$OUT_DIR/$archive" "$bin_name" LICENSE README.md
done

ANDROID_STATUS="skipped (set ANDROID_HOME + all 4 OBEX_KEYSTORE_*/OBEX_KEY_* vars to build signed APK)"
if [ -n "${OBEX_KEYSTORE_PATH:-}" ]; then
  if [ -z "${OBEX_KEYSTORE_PASSWORD:-}" ] || [ -z "${OBEX_KEY_ALIAS:-}" ] || [ -z "${OBEX_KEY_PASSWORD:-}" ]; then
    echo "error: OBEX_KEYSTORE_PATH is set, but OBEX_KEYSTORE_PASSWORD, OBEX_KEY_ALIAS, and OBEX_KEY_PASSWORD are all required" >&2
    exit 2
  fi
  if [ -z "${ANDROID_HOME:-}" ] || [ ! -d "$ANDROID_HOME/ndk" ]; then
    echo "error: OBEX_KEYSTORE_PATH is set, but ANDROID_HOME/ndk is missing" >&2
    exit 2
  fi
  if [ -n "${JAVA_HOME:-}" ]; then
    export PATH="$JAVA_HOME/bin:$PATH"
  fi
  APKSIGNER="$(find "$ANDROID_HOME/build-tools" -maxdepth 2 -name apksigner 2>/dev/null | sort -V | tail -n 1 || true)"
  if [ -z "$APKSIGNER" ]; then
    echo "error: apksigner not found under $ANDROID_HOME/build-tools" >&2
    exit 2
  fi
  AAR_OUT="${OBEX_MOBILECORE_AAR:-$STAGE_ROOT/obexcore.aar}"
  ANDROID_BUILD_DIR="${OBEX_ANDROID_BUILD_DIR:-$STAGE_ROOT/android-build}"
  echo "[release] building Android obexcore.aar and signed APK (${VERSION})"
  OBEX_ANDROID_TARGETS="${OBEX_ANDROID_TARGETS:-android/arm64}" "$ROOT/scripts/build-mobilecore.sh" android "$AAR_OUT"
  (
    cd "$ROOT/apps/android"
    OBEX_ANDROID_BUILD_DIR="$ANDROID_BUILD_DIR" OBEX_MOBILECORE_AAR="$AAR_OUT" ./gradlew --no-daemon testDebugUnitTest assembleRelease
  )
  APK_OUT="$OUT_DIR/obex_${VERSION}_android.apk"
  cp "$ANDROID_BUILD_DIR/outputs/apk/release/app-release.apk" "$APK_OUT"
  CERT_INFO="$("$APKSIGNER" verify --print-certs "$APK_OUT")"
  printf '%s\n' "$CERT_INFO" | grep -E "certificate (DN|SHA-256)" || printf '%s\n' "$CERT_INFO"
  ANDROID_STATUS="built & verified ($APK_OUT)"
fi

(
  cd "$OUT_DIR"
  shopt -s nullglob
  FILES=(obex_*.tar.gz obex_*_android.apk obex_*_ios_unsigned.ipa)
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${FILES[@]}" | sort -k2 > SHA256SUMS
  else
    shasum -a 256 "${FILES[@]}" | sort -k2 > SHA256SUMS
  fi
)

echo "[release] wrote artifacts to $OUT_DIR"
ls -lh "$OUT_DIR"
cat <<EOF

=== Obex Ship & Release Receipt (${VERSION}) ===
- CLI archives (linux/darwin amd64/arm64): built in ${OUT_DIR}
- Android signed APK: ${ANDROID_STATUS}
- iOS unsigned IPA: build on macOS (./scripts/build-mobilecore.sh ios + xcodegen + xcodebuild) and upload to release ${VERSION}
- GitHub README & Skill sync: verified by scripts/check-docs-sync.sh
- Product website: verify/update product page and deploy if features or copy changed
EOF
