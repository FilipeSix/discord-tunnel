#!/usr/bin/env bash
# Runs only inside the disposable, digest-pinned Arch build container.
set -euo pipefail
[[ -f /.dockerenv ]] || { echo 'Run in the Arch container.' >&2; exit 1; }
pacman -Syu --noconfirm --needed python gtk3 webkit2gtk-4.1 dbus polkit iproute2 xdg-utils
useradd --create-home --uid 1000 builder
install -d -m755 -o builder -g builder /home/builder/package
install -m644 -o builder -g builder /source/packaging/aur/PKGBUILD /home/builder/package/PKGBUILD
cd /home/builder/package
runuser -u builder -- env SOURCE_DATE_EPOCH=1795950003 PKGEXT=.pkg.tar.zst makepkg --noconfirm --cleanbuild --force
runuser -u builder -- makepkg --printsrcinfo > /output/discord-tunnel-bin.SRCINFO
printf '\nSRCINFO_BEGIN\n'
cat /output/discord-tunnel-bin.SRCINFO
printf 'SRCINFO_END\n'
package=discord-tunnel-bin-0.5.0-1-x86_64.pkg.tar.zst
python /source/scripts/test-arch-package.py "$package" "discord-tunnel-0.5.0-amd64.deb"
pacman -U --noconfirm "$package"
pacman -Qkk discord-tunnel-bin
for binary in /usr/bin/discord-tunnel /usr/lib/discord-tunnel/tun-helper; do
  ldd -r "$binary" > /tmp/discord-tunnel-ldd.log 2>&1
  cat /tmp/discord-tunnel-ldd.log
  if grep -E 'not found|undefined symbol' /tmp/discord-tunnel-ldd.log; then
    echo 'Unresolved Arch runtime dependency.' >&2; exit 1
  fi
  # GTK/WebKit can depend on the distro's crypto library. The app/helper must
  # not directly require libssl/libcrypto for their own vendored native TLS.
  readelf -d "$binary" > /tmp/discord-tunnel-dynamic.log
  if grep -E 'NEEDED.*lib(ssl|crypto)\.so' /tmp/discord-tunnel-dynamic.log; then
    echo 'Unexpected dynamic TLS dependency.' >&2; exit 1
  fi
done
install -m644 "$package" /output/
(cd /output && sha256sum -- *.pkg.tar.zst > SHA256SUMS-arch-x64.txt)
printf 'Arch installation and binary integrity checks passed.\n'
