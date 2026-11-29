#!/usr/bin/env bash
# Tauri currently injects a build-host-specific tray dependency. Package the
# identical Debian payload with explicit cross-distro RPM capabilities instead.
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"
VERSION=$(node -p 'JSON.parse(require("fs").readFileSync("package.json", "utf8")).version')
case $(uname -m) in
  x86_64) ARCH=x86_64; DEBARCH=amd64 ;;
  aarch64|arm64) ARCH=aarch64; DEBARCH=arm64 ;;
  *) echo 'Arquitetura RPM não suportada.' >&2; exit 1 ;;
esac
DEB="$ROOT/src-tauri/target/release/bundle/deb/Discord Tunnel_${VERSION}_${DEBARCH}.deb"
test -f "$DEB"
TMP_DIR=$(mktemp -d)
trap 'rm -rf -- "$TMP_DIR"' EXIT
mkdir -p "$TMP_DIR"/{BUILD,BUILDROOT,RPMS,SOURCES,SPECS,SRPMS,payload}
dpkg-deb --extract "$DEB" "$TMP_DIR/payload"
tar -C "$TMP_DIR/payload" -czf "$TMP_DIR/SOURCES/payload.tar.gz" usr
cat > "$TMP_DIR/SPECS/discord-tunnel.spec" <<EOF
Name: discord-tunnel
Version: $VERSION
Release: 1
Summary: Uma rota dedicada ao Discord
License: LicenseRef-Unspecified
URL: https://github.com/FilipeSix/discord-tunnel
Source0: payload.tar.gz
BuildArch: $ARCH
Requires: libgtk-3.so.0()(64bit)
Requires: libwebkit2gtk-4.1.so.0()(64bit)
Requires: polkit
Requires: /usr/sbin/ip
Recommends: (libayatana-appindicator3.so.1()(64bit) or libappindicator3.so.1()(64bit))

%description
Split tunneling gratuito para Discord, com Proxy leve e TUN via Polkit.

%prep
%setup -q -c -T
tar -xzf %{SOURCE0}

%build

%install
mkdir -p %{buildroot}
cp -a usr %{buildroot}/

%files
%defattr(-,root,root,-)
/usr/bin/*
/usr/lib/discord-tunnel
/usr/share/*
EOF
# Stripping/relinking would invalidate the helper's embedded sidecar hash.
rpmbuild -bb --target "$ARCH" --define "_topdir $TMP_DIR" \
  --define '_binary_filedigest_algorithm 8' \
  --define '__os_install_post %{nil}' --define 'debug_package %{nil}' \
  "$TMP_DIR/SPECS/discord-tunnel.spec"
DEST="$ROOT/src-tauri/target/release/bundle/rpm"
mkdir -p "$DEST"
install -m644 "$TMP_DIR/RPMS/$ARCH/discord-tunnel-${VERSION}-1.${ARCH}.rpm" \
  "$DEST/Discord Tunnel-${VERSION}-1.${ARCH}.rpm"
