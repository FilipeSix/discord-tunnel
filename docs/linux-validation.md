# Matriz de aceitação Linux 0.5.0

Não marcar testes de desktop/mídia como aprovados apenas porque o build passou.

## Automatizados

- [ ] TypeScript, testes React, cargo fmt.
- [ ] Rust Windows + instaladores NSIS/MSI.
- [ ] Rust Linux x64 e ARM64 com Secret Service real isolado.
- [ ] sing-box check em OpenVPN/WireGuard, Proxy/TUN, nos dois sistemas.
- [ ] ABI glibc <= 2.35 e ausência de libssl/libcrypto dinâmicas.
- [ ] Conteúdo .deb/.rpm, política Polkit e hashes de artefatos.
- [ ] Startup AppImage com Xvfb (não certifica Wayland nem interação gráfica).
- [ ] TUN em namespace isolado: STOP, morte da GUI/sidecar e ausência de rotas órfãs.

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
