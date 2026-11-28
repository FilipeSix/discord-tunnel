# Discord Tunnel

Aplicativo desktop **100% gratuito e open-source** para Windows (Tauri v2 + Rust + `sing-box` v1.14) que faz *split tunneling* apenas para o Discord — liberando o compartilhamento de tela no Brasil **sem colocar jogos, navegador ou downloads na VPN**.

## Recursos

- **Modo Rápido (1-clique, sem conta):** busca servidores gratuitos fora do Brasil via VPNGate, prioriza nós próximos/rápidos (ex.: Argentina/EUA), mostra lista visual de servidores com Mbps/ping e troca de nó em 1 clique.
- **Modo Estável (WireGuard / Proton VPN Free):** importe um `.conf` gratuito do Proton VPN Free (dados ilimitados e alta estabilidade para vídeo 1080p60) seguindo o guia em 4 passos no próprio app.
- **Dois transportes:**
  - **Proxy Leve (sem Admin):** *userspace* com impacto zero nos jogos.
  - **TUN Completo (TCP+UDP, Admin):** isola todos os Discords (`Normal`, `PTB`, `Canary`) incluindo vídeo UDP e bloqueando vazamentos IPv6/DNS.
- **Uso diário sem dor de cabeça:**
  - Instância única (*Single Instance*) + bandeja do sistema (*System Tray*).
  - Reinicia automaticamente **todos** os Discords abertos (`Normal` + `PTB` + `Canary`) ao conectar/desconectar.
  - Reconexão automática caso um servidor gratuito caia no meio da call.
  - Opção de iniciar minimizado com o Windows e visualizador de logs do `sing-box`.

## Aviso do Windows SmartScreen (ao instalar)

Por ser um projeto open-source sem certificado pago da Microsoft (*Code Signing*), o Windows Defender SmartScreen pode exibir **"O Windows protegeu o computador"** na primeira execução do instalador:

1. Clique em **Mais informações**.
2. Clique em **Executar assim mesmo**.

Todo o código-fonte é aberto e o instalador é compilado de forma transparente pelo GitHub Actions (`.github/workflows/release.yml`).

## Como desenvolver e gerar o instalador

```powershell
# 1. Instalar dependências e baixar sing-box + wintun.dll
pnpm.cmd install
powershell -ExecutionPolicy Bypass -File scripts/download-sidecars.ps1

# 2. Rodar em modo desenvolvimento
pnpm.cmd tauri dev

# 3. Rodar todos os testes (35 Rust + 9 Frontend)
pnpm.cmd typecheck
pnpm.cmd test
cargo test --manifest-path src-tauri/Cargo.toml --lib

# 4. Gerar instaladores Windows (.exe / .msi)
pnpm.cmd tauri build
```

## Como publicar uma nova versão no GitHub

Crie uma tag `v0.1.0` (ou `v0.2.0`) e faça `git push origin v0.1.0` — o workflow em `.github/workflows/release.yml` executa todos os testes, compila os instaladores `.exe` e `.msi` no Windows e cria a Release automaticamente.
