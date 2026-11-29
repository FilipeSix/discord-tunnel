#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
VERSION=$(node -p 'JSON.parse(require("fs").readFileSync("package.json", "utf8")).version')
case $(uname -m) in
  x86_64) ARCH=x86_64; DEBARCH=amd64 ;;
  aarch64|arm64) ARCH=aarch64; DEBARCH=arm64 ;;
  *) echo 'Arquitetura não suportada.' >&2; exit 1 ;;
esac
DEB="$ROOT/src-tauri/target/release/bundle/deb/Discord Tunnel_${VERSION}_${DEBARCH}.deb"
TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
dpkg-deb --extract "$DEB" "$TMP_DIR/payload"
NAME="discord-tunnel-${VERSION}-linux-${ARCH}"
BUNDLE="$TMP_DIR/$NAME"
mkdir -p "$BUNDLE/"{bin,lib,share}
install -m755 "$TMP_DIR/payload/usr/bin/discord-tunnel" "$BUNDLE/bin/discord-tunnel"
install -m755 "$TMP_DIR/payload/usr/lib/discord-tunnel/sing-box" "$BUNDLE/lib/sing-box"
install -m755 "$TMP_DIR/payload/usr/lib/discord-tunnel/tun-helper" "$BUNDLE/lib/tun-helper"
ln -s ../lib/sing-box "$BUNDLE/bin/discord-tunnel-sing-box"
install -m644 packaging/linux/com.discordtunnel.desktop.tun.policy "$BUNDLE/share/tun.policy"
install -m644 src-tauri/icons/icon.png "$BUNDLE/share/icon.png"
install -m755 packaging/linux/install.sh "$BUNDLE/install.sh"
cat > "$BUNDLE/share/discord-tunnel.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Discord Tunnel
Comment=Uma rota dedicada ao Discord
Exec=/usr/local/bin/discord-tunnel
Icon=com.discordtunnel.desktop
Terminal=false
Categories=Network;
EOF
cat > "$BUNDLE/LEIA-ME.txt" <<'EOF'
Confira o SHA256SUMS.txt da release antes de extrair/executar.
Proxy portátil: ./bin/discord-tunnel (sem sudo).
Instalação nativa: ./install.sh --check; sudo ./install.sh
Execute a GUI sem sudo. O helper root só executa o sing-box instalado e verificado.
Requer glibc >= 2.35, GTK3, WebKitGTK 4.1, D-Bus; TUN requer Polkit/iproute2.
Não substitui uma integração específica de NixOS ou sistemas imutáveis.
Feche o app antes de instalar. Não misture com instalação via .deb/.rpm/pacman.
EOF
(cd "$BUNDLE" && sha256sum bin/discord-tunnel lib/* share/* install.sh LEIA-ME.txt > SHA256SUMS.txt && bash install.sh --check)
mkdir -p src-tauri/target/release/bundle/tar
tar --sort=name --owner=0 --group=0 --numeric-owner -C "$TMP_DIR" -czf "src-tauri/target/release/bundle/tar/$NAME.tar.gz" "$NAME"
echo "Bundle tar.gz gerado: $NAME"
