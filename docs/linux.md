# Linux — prévia 0.5.0

Esta primeira implementação oferece Proxy leve em Linux x86_64, com VPNGate/OpenVPN e perfis WireGuard. A aplicação não precisa rodar como root. O TUN está desativado na interface e também é recusado pelo backend: o helper elevado atual foi feito para Windows.

## Arch Linux

Use o Discord instalado nativamente (por exemplo, o pacote `discord` da distribuição). Flatpak, Snap e clientes alternativos ainda não são detectados. Os caminhos pesquisados incluem `/opt/discord/Discord`, `/usr/share/discord/discord`, `/usr/bin/discord` quando aponta para um binário e os equivalentes PTB/Canary. O app também procura runtimes nas pastas XDG de configuração e dados do Discord, sem seguir links de diretórios e com limites de profundidade e quantidade. Para instalações com bootstrap/atualizador, abra o Discord normalmente uma vez antes de usar o túnel.

Dependências para desenvolvimento:

```bash
sudo pacman -S --needed base-devel curl wget file openssl webkit2gtk-4.1 libayatana-appindicator librsvg libsecret patchelf
```

Instale também Rust e Node.js com pnpm. Para salvar e ler perfis WireGuard, a sessão precisa de um serviço Secret Service desbloqueado, como GNOME Keyring ou KeePassXC configurado para esse serviço. O `secret-tool` acompanha o pacote `libsecret` no Arch. O modo rápido não exige chaveiro.

```bash
pnpm install --frozen-lockfile
bash scripts/download-sidecars-linux.sh
pnpm tauri dev
```

Para gerar pacotes:

```bash
pnpm tauri build --bundles appimage,deb -- --locked
```

O AppImage é a opção de teste para Arch. Depois de extrair o ZIP do artefato, permita a execução do arquivo. Para abri-lo sem depender de FUSE:

```bash
chmod +x "Discord Tunnel_0.5.0_amd64.AppImage"
APPIMAGE_EXTRACT_AND_RUN=1 "./Discord Tunnel_0.5.0_amd64.AppImage"
```

Os pacotes do workflow são compilados em Ubuntu 24.04 e exigem bibliotecas compatíveis. O `.deb` destina-se a sistemas Debian/Ubuntu compatíveis com essa base; não é um pacote Arch.

## Integração com o desktop

- Inicialização com a sessão usa um arquivo em `$XDG_CONFIG_HOME/autostart` (ou `~/.config/autostart`). Para AppImage, o início automático deve apontar para o AppImage original, não para o ponto temporário de montagem.
- Preferências e histórico usam a pasta de dados fornecida pelo Tauri/XDG. Configurações temporárias e logs ficam em uma pasta privada, com diretórios `0700` e arquivos `0600`.
- Perfis ficam no chaveiro; o JSON contém somente referências aleatórias. Um chaveiro indisponível produz um erro e não faz o app salvar a chave em texto aberto. Perfis protegidos pelo DPAPI do Windows precisam ser importados novamente no Linux.
- Se a bandeja não puder ser criada, a janela permanece visível e fechá-la encerra o aplicativo. Ambientes GNOME podem precisar de suporte a AppIndicator para mostrar a bandeja.
- A saída do processo sing-box é encerrada ao desconectar, fechar o app ou perder o processo pai.

## Validação

O workflow `Linux Preview` testa o código em Ubuntu x86_64, usando um chaveiro de sessão isolado, e tenta gerar AppImage e `.deb`. Isso não substitui testar no Arch, no ambiente gráfico e na rede do usuário.

Validação da prévia: 49 testes Rust aprovados no Linux, 53 no Windows e 18 testes da interface; dois testes de rede ignorados em cada suíte Rust. AppImage e `.deb` gerados no CI, com sidecar incluído e teste de inicialização do AppImage aprovado. Pacotes disponíveis no artefato `linux-x64-preview` da [execução aprovada](https://github.com/FilipeSix/discord-tunnel/actions/runs/46199198027).

Antes de considerar o suporte estável, testar no Arch: abertura do AppImage, detecção e reinício do Discord, conexão e cancelamento nos dois protocolos, reconexão, chaveiro bloqueado/desbloqueado, início com a sessão, bandeja, Wayland/X11, chamada de voz e transmissão por pelo menos dez minutos. Proxy Chromium não garante que toda a mídia UDP do Discord passe pelo túnel; o TUN Linux ainda precisa de implementação e validação próprias.
