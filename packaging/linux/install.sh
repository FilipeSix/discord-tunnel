#!/usr/bin/env bash
# Fixed system paths: no root execution of a helper from the extracted archive.
set -euo pipefail
cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")"
for file in bin/discord-tunnel lib/sing-box lib/tun-helper share/tun.policy share/icon.png share/discord-tunnel.desktop; do
  [[ -f $file && ! -L $file ]] || { echo "Arquivo inválido: $file" >&2; exit 1; }
done
sha256sum --check SHA256SUMS.txt
if [[ ${1:-} == --check ]]; then
  echo 'Arquivos conferidos. Instalação não executada.'
  exit 0
fi
[[ $# == 0 ]] || { echo 'Uso: ./install.sh [--check]' >&2; exit 1; }
[[ $EUID == 0 ]] || { echo 'Confira a origem/checksum da release e execute sudo ./install.sh.' >&2; exit 1; }
[[ ! -e /usr/bin/discord-tunnel ]] || { echo 'Remova o pacote .deb/.rpm/pacman existente antes de instalar o tar.gz.' >&2; exit 1; }
# A normal user must not be able to redirect root's destination paths.
trusted_dir() {
  local current=$1
  while [[ $current != / ]]; do
    if [[ -e $current || -L $current ]]; then
      if [[ ! -d $current || -L $current || $(stat -c %u "$current") != 0 ]]; then
        echo "Diretório não confiável: $current (proprietário/tipo)" >&2
        return 1
      fi
      local mode; mode=$(stat -c %a "$current")
      if (( (8#$mode & 0022) != 0 )); then
        echo "Diretório não confiável: $current (modo $mode)" >&2
        return 1
      fi
    fi
    current=$(dirname -- "$current")
  done
}
copy_file() {
  local source=$1 target=$2 mode=$3
  trusted_dir "$(dirname -- "$target")" || { echo "Diretório de destino inseguro: $target" >&2; exit 1; }
  [[ ! -L $target ]] || { echo "Destino não pode ser um link: $target" >&2; exit 1; }
  install -d -o root -g root -m755 "$(dirname -- "$target")"
  install -T -o root -g root -m"$mode" -- "$source" "$target"
}
# Preflight every destination before copying the first executable. A later
# policy/icon permission error must not leave a partially upgraded application.
for target in /usr/local/bin/discord-tunnel /usr/local/bin/discord-tunnel-sing-box /usr/lib/discord-tunnel/tun-helper /usr/lib/discord-tunnel/sing-box /usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy /usr/local/share/icons/hicolor/256x256/apps/com.discordtunnel.desktop.png /usr/local/share/applications/com.discordtunnel.desktop.desktop; do
  trusted_dir "$(dirname -- "$target")" || { echo "Diretório de destino inseguro: $target" >&2; exit 1; }
  [[ ! -L $target ]] || { echo "Destino não pode ser um link: $target" >&2; exit 1; }
done
copy_file bin/discord-tunnel /usr/local/bin/discord-tunnel 755
copy_file lib/sing-box /usr/local/bin/discord-tunnel-sing-box 755
copy_file lib/tun-helper /usr/lib/discord-tunnel/tun-helper 755
copy_file lib/sing-box /usr/lib/discord-tunnel/sing-box 755
copy_file share/tun.policy /usr/share/polkit-1/actions/com.discordtunnel.desktop.tun.policy 644
copy_file share/icon.png /usr/local/share/icons/hicolor/256x256/apps/com.discordtunnel.desktop.png 644
copy_file share/discord-tunnel.desktop /usr/local/share/applications/com.discordtunnel.desktop.desktop 644
command -v update-desktop-database >/dev/null && update-desktop-database /usr/local/share/applications || true
echo 'Instalado. Abra discord-tunnel como usuário comum, sem sudo.'
echo 'TUN depende de /dev/net/tun, pkexec e um agente Polkit; WireGuard salvo depende de Secret Service.'
