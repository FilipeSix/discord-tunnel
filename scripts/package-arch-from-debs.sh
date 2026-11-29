#!/usr/bin/env bash
# Assemble binary-only packages with the real makepkg. ARM binaries come from
# the native ARM64 Linux build; this x64 container does not emulate ARM desktops.
set -euo pipefail
[[ -f /.dockerenv ]] || exit 1
pacman -Syu --noconfirm --needed python gtk3 webkit2gtk-4.1 dbus polkit iproute2 xdg-utils
useradd --create-home --uid 1000 builder
for arch in x86_64 aarch64; do
  debarch=amd64; [[ $arch == aarch64 ]] && debarch=arm64
  work="/home/builder/package-$arch"
  install -d -m755 -o builder -g builder "$work"
  deb=$(find /input -maxdepth 1 -type f -name "*_${debarch}.deb" -print -quit)
  [[ -n $deb ]]
  # The Tauri version is provided by the CI job; do not infer an arbitrary
  # filename as shell code or use a remote checksum at build time.
  [[ ${DISCORD_TUNNEL_VERSION:-} =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]
  version=$DISCORD_TUNNEL_VERSION
  install -m644 -o builder -g builder "$deb" "$work/discord-tunnel-${version}-${debarch}.deb"
  install -m644 -o builder -g builder /source/packaging/aur/PKGBUILD "$work/PKGBUILD"
  python - "$work" "$arch" "$debarch" "$version" <<'PY'
import hashlib, pathlib, re, sys
root, arch, debarch, version = sys.argv[1:]
root = pathlib.Path(root)
name = f'discord-tunnel-{version}-{debarch}.deb'
text = (root / 'PKGBUILD').read_text()
text = re.sub(r'^pkgver=.*$', f'pkgver={version}', text, flags=re.M)
text = re.sub(r'^pkgrel=.*$', 'pkgrel=2', text, flags=re.M)
text = re.sub(rf'^source_{arch}=.*$', f"source_{arch}=('{name}')", text, flags=re.M)
digest = hashlib.file_digest((root / name).open('rb'), 'sha256').hexdigest()
text = re.sub(rf'^sha256sums_{arch}=.*$', f"sha256sums_{arch}=('{digest}')", text, flags=re.M)
(root / 'PKGBUILD').write_text(text)
PY
  cp /etc/makepkg.conf "$work/makepkg.conf"
  printf '\nCARCH=%s\n' "$arch" >> "$work/makepkg.conf"
  chown builder:builder "$work/PKGBUILD" "$work/makepkg.conf"
  (cd "$work" && runuser -u builder -- env SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1795950003}" PKGEXT=.pkg.tar.zst makepkg --config "$work/makepkg.conf" --nodeps --ignorearch --noconfirm --cleanbuild --force)
  package="$work/discord-tunnel-bin-${version}-2-${arch}.pkg.tar.zst"
  python /source/scripts/test-arch-package.py "$package" "$work/discord-tunnel-${version}-${debarch}.deb" "$arch" "$version-2"
  if [[ $arch == x86_64 ]]; then
    pacman -U --noconfirm "$package"
    pacman -Qkk discord-tunnel-bin
    for binary in /usr/bin/discord-tunnel /usr/lib/discord-tunnel/tun-helper; do
      ldd -r "$binary" > /tmp/discord-tunnel-ldd.log 2>&1
      ! grep -E 'not found|undefined symbol' /tmp/discord-tunnel-ldd.log
    done
  fi
  install -m644 "$package" /output/
done
(cd /output && sha256sum -- *.pkg.tar.zst > SHA256SUMS-arch.txt)
