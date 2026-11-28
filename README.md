# Discord Tunnel

Aplicativo desktop gratuito para Windows (Tauri v2 + Rust + `sing-box` v1.14) que faz *split tunneling* apenas para o Discord, permitindo compartilhar tela sem colocar jogos ou o resto do PC em uma VPN completa.

## Modos disponíveis (custo zero)

1. **Modo Rápido (1-clique, sem conta):** busca servidores gratuitos fora do Brasil via API do VPNGate, prioriza nós próximos e rápidos (ex.: Argentina/EUA) e conecta via `openvpn-client` nativo do `sing-box` com failover automático e botão **Trocar servidor**.
2. **Modo Estável (WireGuard / Proton VPN Free):** importe um arquivo `.conf` gratuito do Proton VPN Free (dados ilimitados e alta estabilidade para vídeo) usando o guia em 4 passos dentro do próprio app.

## Transportes

- **Proxy Leve (padrão — sem Admin):** inicia o `sing-box` em *userspace* e relança o `Discord.exe` com `--proxy-server` + `--host-resolver-rules`. Nenhum pacote de jogo toca o túnel e o Discord é restaurado automaticamente ao desconectar.
- **TUN Completo (TCP+UDP — opcional):** usa `Wintun` com regras por processo do Discord e isolamento contra vazamento IPv6/DNS (pede elevação de administrador sob demanda).

## Como desenvolver e gerar o instalador

```powershell
# 1. Instalar dependências e baixar sing-box + wintun.dll
pnpm.cmd install
powershell -ExecutionPolicy Bypass -File scripts/download-sidecars.ps1

# 2. Rodar em modo desenvolvimento
pnpm.cmd tauri dev

# 3. Rodar todos os testes
pnpm.cmd typecheck
pnpm.cmd test
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 4. Gerar instalador Windows (.exe / .msi)
pnpm.cmd tauri build
```
