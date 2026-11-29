#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
pnpm build
bash scripts/stage-linux-helper.sh
pnpm tauri build --bundles appimage,deb -- --locked
bash scripts/package-linux-rpm.sh
bash scripts/package-linux-tar.sh
