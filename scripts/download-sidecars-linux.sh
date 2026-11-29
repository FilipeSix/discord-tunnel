#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
VERSION=1.14.6
if [[ $(uname -s) != Linux ]]; then
  echo 'Este download exige Linux.' >&2
  exit 1
fi
case $(uname -m) in
  x86_64)
    ARCH=amd64; TARGET=x86_64-unknown-linux-gnu
    EXPECTED_SHA256=273e16c1c7881bee94d71e2e38f5bbb5e14971995fd8dd4e145394bf6d23311b ;;
  aarch64|arm64)
    ARCH=arm64; TARGET=aarch64-unknown-linux-gnu
    EXPECTED_SHA256=7c38264607307de3d2d715f231833b329d84720da4cfd820400ff7ec7ca0d5ea ;;
  *) echo 'Arquitetura Linux não suportada.' >&2; exit 1 ;;
esac
ARCHIVE="sing-box-${VERSION}-linux-${ARCH}.tar.gz"
DEST="$ROOT/src-tauri/binaries/discord-tunnel-sing-box-${TARGET}"
TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
curl --fail --location --proto '=https' --tlsv1.2 --retry 3 \
  "https://github.com/SagerNet/sing-box/releases/download/v${VERSION}/${ARCHIVE}" \
  --output "$TMP_DIR/$ARCHIVE"
printf '%s  %s\n' "$EXPECTED_SHA256" "$TMP_DIR/$ARCHIVE" | sha256sum --check --strict
tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR" -- "sing-box-${VERSION}-linux-${ARCH}/sing-box"
mkdir -p -- "$(dirname -- "$DEST")"
install -m 755 -- "$TMP_DIR/sing-box-${VERSION}-linux-${ARCH}/sing-box" "$DEST"
"$DEST" version
