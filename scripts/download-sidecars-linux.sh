#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=1.14.6
ARCHIVE="sing-box-${VERSION}-linux-amd64.tar.gz"
EXPECTED_SHA256=273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b
DEST="$ROOT/src-tauri/binaries/sing-box-x86_64-unknown-linux-gnu"

if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
  echo 'Este download suporta Linux x86_64.' >&2
  exit 1
fi
TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
curl --fail --location --proto '=https' --tlsv1.2 --retry 3 \
  "https://github.com/SagerNet/sing-box/releases/download/v${VERSION}/${ARCHIVE}" \
  --output "$TMP_DIR/$ARCHIVE"
printf '%s  %s\n' "$EXPECTED_SHA256" "$TMP_DIR/$ARCHIVE" | sha256sum --check --strict
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" -- "sing-box-${VERSION}-linux-amd64/sing-box"
mkdir -p -- "$(dirname -- "$DEST")"
install -m 755 -- "$TMP_DIR/sing-box-${VERSION}-linux-amd64/sing-box" "$DEST"
"$DEST" version
