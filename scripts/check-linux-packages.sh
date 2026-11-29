#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
deb=$(find src-tauri/target/release/bundle/deb -maxdepth 1 -name '*.deb' -print -quit)
rpm=$(find src-tauri/target/release/bundle/rpm -maxdepth 1 -name '*.rpm' -print -quit)
test -n "$deb" && test -n "$rpm"
dpkg-deb --extract "$deb" "$TMP_DIR"
test -x "$TMP_DIR/usr/lib/discord-tunnel/tun-helper"
test -x "$TMP_DIR/usr/lib/discord-tunnel/sing-box"
test -f "$TMP_DIR/usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy"
cmp src-tauri/target/linux-package/sing-box "$TMP_DIR/usr/lib/discord-tunnel/sing-box"
dpkg-deb --contents "$deb"
! dpkg-deb --field "$deb" Depends | grep -F libsecret-tools
rpm -qpl "$rpm" | grep -Fx /usr/lib/discord-tunnel/tun-helper
rpm -qpl "$rpm" | grep -Fx /usr/lib/discord-tunnel/sing-box
rpm -qp --requires "$rpm"
python3 - "$TMP_DIR" <<'PY'
import pathlib, stat, sys, xml.etree.ElementTree as ET
root = pathlib.Path(sys.argv[1])
for name in ('tun-helper', 'sing-box'):
    mode = (root / 'usr/lib/discord-tunnel' / name).stat().st_mode
    assert stat.S_ISREG(mode) and not mode & 0o022 and mode & 0o111
policy = ET.parse(root / 'usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy')
assert policy.find('.//allow_active').text == 'auth_admin_keep'
assert policy.find('.//annotate[@key="org.freedesktop.policykit.exec.path"]').text == '/usr/lib/discord-tunnel/tun-helper'
PY
