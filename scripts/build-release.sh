#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-${OBEX_VERSION:-dev}}"
OUT_DIR="${2:-$ROOT/dist}"

if [[ ! "$VERSION" =~ ^[A-Za-z0-9._+-]+$ ]]; then
  echo "error: invalid version string: $VERSION" >&2
  exit 2
fi
if [ -z "$OUT_DIR" ] || [ "$OUT_DIR" = "/" ] || [ "$OUT_DIR" = "$HOME" ]; then
  echo "error: refusing unsafe output directory: $OUT_DIR" >&2
  exit 2
fi

STAGE_ROOT="$(mktemp -d)"
trap 'rm -rf "$STAGE_ROOT"' EXIT

mkdir -p "$OUT_DIR"
rm -f "$OUT_DIR"/obex_*.tar.gz "$OUT_DIR"/SHA256SUMS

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

(
  cd "$OUT_DIR"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum obex_*.tar.gz > SHA256SUMS
  else
    shasum -a 256 obex_*.tar.gz > SHA256SUMS
  fi
)

echo "[release] wrote artifacts to $OUT_DIR"
ls -lh "$OUT_DIR"
