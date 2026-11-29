# Matriz de aceitação Linux 0.5.0

Não marcar testes de desktop/mídia como aprovados apenas porque o build passou.

## Automatizados

- [x] TypeScript, testes React, cargo fmt.
- [x] Rust Windows + instaladores NSIS/MSI.
- [x] Rust Linux x64 e ARM64 com Secret Service real isolado.
- [x] sing-box check em OpenVPN/WireGuard, Proxy/TUN, nos dois sistemas.
- [x] ABI glibc <= 2.35 e ausência de libssl/libcrypto dinâmicas.
- [x] Conteúdo .deb/.rpm, política Polkit e hashes de artefatos.
- [x] Startup AppImage com Xvfb (não certifica Wayland nem interação gráfica).
- [x] TUN em namespace isolado: STOP, morte da GUI/sidecar e ausência de rotas órfãs.


Validação automatizada aprovada no commit `f456b8140381e3a524922e59d002e55abe45a9e0`: [execução completa](https://github.com/FilipeSix/discord-tunnel/actions/runs/46253286422).

| Verificação | Resultado |
| --- | --- |
| React / TypeScript / Vite / Rust fmt | 19 testes React aprovados; demais checks aprovados |
| Rust Windows | 55 aprovados; 2 testes de rede ignorados |
| Rust Linux x64 e ARM64 | 55 aprovados por arquitetura; 3 testes especiais ignorados na suíte principal |
| Testes especiais Linux executados separadamente | TLS VPNGate real e TUN elevado em namespace isolado aprovados nas duas arquiteturas |
| TUN isolado | Autenticação obrigatória, parada por pipe, morte da GUI, queda do motor, UID e limpeza aprovados |
| Distribuição | AppImage, .deb e .rpm gerados nas duas arquiteturas; NSIS e MSI gerados no Windows |
| RPM | Sem dependência exclusiva de Ayatana; executáveis com hash preservado e proprietário root |
| Abertura | React confirmou carregamento no AppImage sob Xvfb; não é teste de Wayland |

Downloads do CI: [x86_64](https://github.com/FilipeSix/discord-tunnel/actions/runs/46253286422/artifacts/15307082164) e [ARM64](https://github.com/FilipeSix/discord-tunnel/actions/runs/46253286422/artifacts/15307092009). Cada ZIP contém AppImage, .deb, .rpm e manifesto SHA-256; os artefatos têm a retenção do GitHub Actions.

O E2E externo de conexão Quick com um servidor VPNGate público continua ignorado. A [prévia Linux v0.5.0-linux-preview.1](https://github.com/FilipeSix/discord-tunnel/releases/tag/v0.5.0-linux-preview.1) foi publicada com seis pacotes, SHA256SUMS.txt e [attestation da preparação/publicação](https://github.com/FilipeSix/discord-tunnel/attestations/73673495). A [publicação foi aprovada](https://github.com/FilipeSix/discord-tunnel/actions/runs/46254990586), reutilizando os bytes do build verificado sem recompilação. A release final conjunta 0.5.0 e a publicação no servidor AUR continuam pendentes. O pacote nativo Arch foi acrescentado depois, conforme os testes abaixo; a receita já contém hashes reais da prévia, sem `SKIP`.


## Pacote nativo Arch x86_64 — aprovado

[Build, instalação e publicação aprovados](https://github.com/FilipeSix/discord-tunnel/actions/runs/46256283914), com makepkg num contêiner oficial Arch fixado por digest. O `.pkg.tar.zst` está na mesma prévia Linux publicada.

- Metadados `.PKGINFO`, `.BUILDINFO` e `.MTREE` gerados pelo makepkg e verificados.
- Instalação pelo pacman, dependências e integridade com `pacman -Qkk` aprovadas.
- Executáveis idênticos aos da prévia aprovada; helper/sidecar pertencem a root, com permissões 0755, e política Polkit instalada.
- Bibliotecas/símbolos da GUI e do helper resolvidos no Arch; TLS do app continua vendored.
- Helper instalado testado numa rede isolada: autenticação, bloqueio real de destino privado, STOP, morte da GUI, queda do motor e remoção de interface/regras/configuração privada.
- O teste respeita a resposta SOCKS otimista: verifica o fluxo de dados e um destino escutando, em vez de inferir acesso apenas pelo handshake.
- Checksums e attestation adicionados à release. Nenhum binário foi recompilado ou recebeu strip.

Esses testes não substituem voz/Go Live, Wayland e autenticação Polkit interativa num desktop real. O pacote nativo foi validado em x86_64; não há `.pkg.tar.zst` ARM64 publicado. A receita AUR está pronta no repositório com `.SRCINFO`, mas ainda não foi enviada ao servidor AUR.

## Desktop real — pendente

| Cenário | Ambiente / versão | Resultado |
| --- | --- | --- |
| AppImage abre em Ubuntu 22.04/Mint 21 | A registrar | Pendente |
| AppImage abre em Arch/Fedora | A registrar | Pendente |
| Wayland, incluindo NVIDIA/software-render | A registrar | Pendente |
| Discord nativo: voz + Go Live >= 10 min | A registrar | Pendente |
| Discord Flatpak: voz + Go Live >= 10 min | A registrar | Pendente |
| Snap e Vesktop: reinício + proxy | A registrar | Pendente |
| GNOME Keyring, KWallet 6 e KeePassXC | A registrar | Pendente |
| Browser/ping permanecem com IP brasileiro no TUN | A registrar | Pendente |
| Desconectar/cancelar/fechar: interface e regras removidas | A registrar | Pendente |
| Falha de autenticação e chaveiro bloqueado | A registrar | Pendente |
| Autostart + bandeja ausente | A registrar | Pendente |
| NixOS, SteamOS/Bazzite e openSUSE | A registrar | Pendente |

Antes/durante/depois do TUN, registrar `ip -4 rule`, `ip -6 rule`, `ip -4 route show table 20235`, `ip -6 route show table 20235` e `ip link show discord-tun`. Comparar IP externo de um navegador fora do Discord; a sonda autenticada do app deve sair pelo endpoint estrangeiro. Nunca colar chaves ou configs completas nos relatórios.

Com perfil WireGuard descartável, conferir que chave privada, senha da sonda e token não aparecem em settings, logs exportados, WebView ou cmdline da GUI/helper/sidecar. Somente arquivos efêmeros privados do motor contêm a configuração necessária. Testar também cancelamento durante o prompt Polkit e queda forçada do sidecar; executar SIGKILL do supervisor apenas numa VM descartável, pois destructors não executam sob SIGKILL.
