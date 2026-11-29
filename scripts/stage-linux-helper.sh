#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
TARGET=$(rustc -vV | sed -n 's/^host: //p')
cargo build --locked --release --manifest-path src-tauri/Cargo.toml --bin discord-tunnel-helper
mkdir -p src-tauri/target/linux-package
install -m755 src-tauri/target/release/discord-tunnel-helper src-tauri/target/linux-package/tun-helper
install -m755 "src-tauri/binaries/discord-tunnel-sing-box-$TARGET" src-tauri/target/linux-package/sing-box
