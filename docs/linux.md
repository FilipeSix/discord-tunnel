# Linux — prévia 0.5.0

O mesmo código atende Windows e Linux. Esta versão acrescenta pacotes Linux x86_64 e aarch64, chaveiro por D-Bus e helper TUN via Polkit. A compatibilidade real de voz, Go Live e dos desktops abaixo continua sujeita à matriz de validação; geração de pacote e testes automatizados não significam certificação em todas as distros.

[Baixar a prévia Linux publicada](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-linux-preview.4) — AppImage, .deb, .rpm, .tar.gz com install.sh e pacman para x64/ARM64, com SHA256SUMS.txt.

A prévia Linux 4 mantém o novo visual e corrige a conexão inicial: aguarda até 40 segundos pela prontidão do endpoint e tenta até três servidores Quick após falhas de resolução/verificação, somente depois de confirmar o encerramento da tentativa anterior. Cancelar ou negar Polkit interrompe a operação. Consulte [detalhes e limites](tun-connection-retries.md). Se já instalou outra prévia 0.5.0, feche o app e reinstale o pacote; no Debian/Ubuntu, use `sudo apt install --reinstall ./discord-tunnel_0.5.0_amd64.deb` (ajuste a arquitetura).

## Escolha do pacote

| Sistema | Formato | TUN |
| --- | --- | --- |
| Ubuntu 22.04+, Debian 12+, Mint 21+, Pop!_OS 22.04+ | `.deb` | Helper instalado pelo pacote + Polkit |
| Fedora, Nobara, openSUSE | `.rpm` | Helper instalado pelo pacote + Polkit |
| Arch, Manjaro, EndeavourOS, CachyOS x86_64/aarch64 | `.pkg.tar.zst` com pacman | Helper instalado pelo pacote + Polkit |
| Outros desktops compatíveis | `.AppImage` | Proxy leve; TUN requer pacote nativo |
| NixOS, Gentoo, sistemas imutáveis | AppImage ou integração nativa da distro | AppImage em Proxy; helper exige instalação root protegida |

A GUI roda como usuário comum. Não execute AppImage/GUI com `sudo`, não use `setcap` em binários graváveis pelo usuário e não copie helpers para `/tmp` para elevá-los.

Os builds usam Ubuntu 22.04/glibc 2.35. OpenSSL é compilado estaticamente apenas no Linux; certificados CA vêm do sistema, descobertos por `openssl-probe`. WebKitGTK/GTK continuam dependências do desktop. Isso não torna o binário compatível com musl/Alpine ou glibc anterior a 2.35. NixOS e sistemas imutáveis podem exigir `appimage-run`/integração própria; não há promessa de TUN em um sandbox.

## Instalação

Baixe os arquivos e `SHA256SUMS.txt` da mesma versão e confira o checksum antes de instalar.

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo apt install ./discord-tunnel_0.5.0_amd64.deb
# Fedora: sudo dnf install ./discord-tunnel-0.5.0-1.x86_64.rpm
# openSUSE: sudo zypper install ./arquivo.rpm
```

O nome exato depende da arquitetura; use o arquivo correspondente da release. Há pacotes pacman x86_64 e aarch64 na prévia 4. O x86_64 foi instalado e testado no Arch; no aarch64 foram verificados metadados, permissões e payload, sem teste de desktop Arch ARM real. A receita `packaging/aur/PKGBUILD` e a `.SRCINFO` continuam fixadas nos hashes da preview.1; não houve publicação no servidor AUR.


### Arch, Manjaro, EndeavourOS e CachyOS

Baixe [discord-tunnel-bin-0.5.0-2-x86_64.pkg.tar.zst](https://github.com/FilipeSix/discord-tunnel/releases/download/v0.5.0-linux-preview.4/discord-tunnel-bin-0.5.0-2-x86_64.pkg.tar.zst) e o SHA256SUMS.txt da mesma release. Em ARM64, escolha `discord-tunnel-bin-0.5.0-2-aarch64.pkg.tar.zst` na mesma release. No diretório dos downloads:

```bash
sha256sum --check --ignore-missing SHA256SUMS.txt
sudo pacman -U ./discord-tunnel-bin-0.5.0-2-x86_64.pkg.tar.zst
discord-tunnel
```

O pacman instala as dependências e registra os arquivos do app. A GUI abre sem sudo; para TUN, selecione TUN Completo e autorize a solicitação Polkit do desktop. O pacote inclui `/usr/lib/discord-tunnel/tun-helper`, o sing-box verificado e a política Polkit, sem serviço root permanente. Sessões mínimas precisam de um agente Polkit ativo. WireGuard também exige um chaveiro Secret Service desbloqueado.

Não é necessário compilar nem usar um helper AUR para instalar esses arquivos. Os pacotes da prévia 4 foram produzidos a partir dos .deb aprovados pelo script `scripts/package-arch-from-debs.sh`. A receita AUR preservada em `packaging/aur` ainda se refere à preview.1; não há pacote publicado no servidor AUR.

### AppImage e FUSE

```bash
chmod +x './discord-tunnel-0.5.0-linux-x86_64.AppImage'
APPIMAGE_EXTRACT_AND_RUN=1 './discord-tunnel-0.5.0-linux-x86_64.AppImage'
```

`APPIMAGE_EXTRACT_AND_RUN=1` dispensa FUSE2; outra opção é instalar o pacote de compatibilidade FUSE2 da distro. O TUN fica desativado com uma explicação na interface, mesmo quando o AppImage é extraído. O modo Proxy continua disponível. Para TUN, instale `.deb`, `.rpm` ou um pacote nativo com o helper.

## Discord nativo, Flatpak e Snap

A descoberta inclui binários reais de Discord/PTB/Canary e Vesktop em `/usr/lib`, `/usr/lib64`, `/usr/share`, `/opt`, caminhos XDG e launchers conhecidos do NixOS. Symlinks são deduplicados. Os runtimes de atualizadores do Arch continuam sendo pesquisados com limites de profundidade/quantidade; abra o Discord normalmente uma vez antes de conectar.

Flatpak aceita somente `com.discordapp.Discord`, `com.discordapp.DiscordCanary` e `dev.vencord.Vesktop`, com execução por argv (`flatpak run`) e encerramento pelo ID exato. Snap usa `/snap/bin/discord`. Não existe `sh -c` nem encerramento por nome genérico. Processos nativos precisam corresponder ao caminho e ao UID da sessão.

Proxy leve envia flags Chromium de proxy SOCKS e resolução remota de DNS. Ele não garante voz/transmissão UDP pelo túnel. TUN usa regras de processo/caminho no sing-box e precisa de validação de mídia nas instalações alvo, inclusive Flatpak/Snap. Launchers incomuns podem exigir que o Discord seja fechado manualmente; desde a prévia Linux 2, Preferências permite escolher o binário nativo manualmente. Scripts/atalhos não são aceitos pelo seletor. A prévia publicada anteriormente mantém seu comportamento original.

## Chaveiro

Perfis WireGuard usam Secret Service nativo por D-Bus com sessão criptografada DH. Não é necessário `secret-tool`/`libsecret-tools`. Ative e desbloqueie GNOME Keyring, KWallet com serviço `org.freedesktop.secrets`, ou KeePassXC com integração Secret Service. Um desktop Sway/Hyprland mínimo pode não ter nenhum deles ativo.

Sem um chaveiro disponível, a importação falha com uma explicação; o app não grava a chave em texto plano. `settings.json` contém referências aleatórias. A codificação dos itens da prévia anterior é preservada. Perfis DPAPI do Windows precisam ser importados novamente no Linux. Desde a prévia Linux 2, é possível optar explicitamente por usar o perfil somente nesta sessão, sem chaveiro nem persistência do perfil. Consulte [a continuidade da 0.5.0](continuidade-0.5.0.md); os downloads atuais incluem esse recurso.

## Segurança e ciclo de vida do TUN

O botão fica disponível quando há `/dev/net/tun`, `/usr/bin/pkexec` e instalação protegida do helper/sidecar. AppImage e sandbox Flatpak não são elegíveis. Um agente Polkit precisa estar ativo no desktop.

O pacote instala `/usr/lib/discord-tunnel/tun-helper`, `/usr/lib/discord-tunnel/sing-box` e a política `com.discordtunnel.desktop.tun`. A política pede `auth_admin_keep` apenas para uma sessão local ativa. A GUI envia configuração e token por pipe anônimo herdado; eles não aparecem em `ps`/`/proc/.../cmdline`. O helper verifica UID/PID da GUI com pidfd, dono/permissões dos caminhos instalados, hash do sidecar e valida novamente IP público, autenticação da sonda, cifras OpenVPN e dados WireGuard.

Configuração e log efêmeros ficam em `/run/discord-tunnel` (root, `0700`, arquivos `0600`), removidos na saída normal e no encerramento supervisionado. O processo para em STOP/EOF ou morte da GUI, com SIGTERM antes de SIGKILL. O sidecar recebe PDEATHSIG; o log é limitado em tamanho e higienizado antes de ser gravado ou enviado à GUI por pipe. A interface mantém somente um buffer limitado em memória. Regras usam a tabela `20235` e prioridades `30235–30245`; colisões impedem iniciar. O supervisor limpa as regras da sessão após a parada/queda do sidecar. O TUN inclui apenas o UID da sessão e não modifica DNS global do systemd-resolved. Um SIGKILL no próprio supervisor ou pane de kernel não executa destructors; recuperação desse cenário extremo ainda exige teste e pode exigir reiniciar a sessão/sistema.

## Desktop

Wayland + NVIDIA proprietário pode precisar de `discord-tunnel --software-render` (ou a mesma flag no AppImage). Ela define `WEBKIT_DISABLE_DMABUF_RENDERER=1` antes de GTK; há fallback automático somente em Wayland com driver NVIDIA detectado, preservando uma escolha já definida pelo usuário. Nenhuma flag desativa o sandbox do WebKit.

Sem bandeja disponível, a janela permanece visível e fechar encerra o app. Autostart usa XDG e preserva o caminho do AppImage original.

## Desenvolvimento e verificação

No Arch:

```bash
sudo pacman -S --needed base-devel curl file webkit2gtk-4.1 libayatana-appindicator librsvg patchelf polkit iproute2 dpkg rpm-tools
pnpm install --frozen-lockfile
bash scripts/download-sidecars-linux.sh
pnpm tauri dev
# Gera AppImage, .deb e RPM com dependências compatíveis entre distros:
pnpm bundle:linux
```

O comando `pnpm bundle:linux` empacota o RPM a partir do mesmo payload do .deb com rpmbuild. Ele evita a dependência exclusiva de bandeja que o empacotador padrão do Tauri adiciona conforme a máquina de build; o RPM recomenda Ayatana ou AppIndicator e o app mantém a janela quando a biblioteca de bandeja não existe. Use esse comando para distribuição Linux, em vez do bundle RPM padrão do Tauri. Os binários e hashes do sidecar são preservados sem strip/relink. OpenSSL vendored exige compilador C, make e Perl. O downloader escolhe a arquitetura nativa e verifica SHA-256 pinado de sing-box 1.14.6. Para testes com perfis, execute a suíte dentro de uma sessão D-Bus com chaveiro de teste, como faz `.github/workflows/linux.yml`.

O workflow de release combina instaladores Windows e pacotes Linux, verifica/consolida hashes e atesta todos os arquivos publicados. Builds têm `contents: read`; apenas o job final de publicação recebe escrita.

O usuário relatou voz e tela funcionando por 30 minutos no Arch Linux. Desktop, formato de instalação do Discord e transporte de cada teste não foram especificados. Veja [a matriz de aceitação](linux-validation.md) para os demais cenários e para confirmar a nova correção de conexão; duas distros e Wayland ainda exigem registros de desktop/rede reais.
