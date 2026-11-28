# Design: Ferramenta de Split Tunneling Gratuito para Discord (Windows)

> **Documento histórico.** A implementação atual usa VPNGate/OpenVPN no sing-box 1.14.6, com WireGuard opcional. O `warp-plus` e o helper PowerShell não fazem parte da versão atual. O TUN usa um helper Rust elevado com canal local autenticado; o Proxy mantém a porta local durante reconexões. Consulte o [estado atual no README](../../../README.md#estado-atual-040) antes de usar as propostas abaixo como referência de implementação. O teste manual de transmissão não está documentado como concluído neste arquivo.

## 1. Intenção e Porquê

No Brasil, o compartilhamento de tela no Discord está bloqueado regionalmente. Hoje, os usuários precisam ligar uma VPN no computador inteiro para contornar a restrição, o que dá trabalho para configurar e prejudica o ping em jogos e a navegação normal.

O objetivo deste projeto é criar uma ferramenta desktop **simples e 100% gratuita** (custo zero tanto para quem desenvolve quanto para quem usa) que mantém o usuário dentro do próprio Discord e roteia **apenas o tráfego do Discord** por um IP fora do Brasil.

## 2. Metas, Não-Metas e Anti-Metas

### Metas
- **Isolamento por processo (*split tunneling*):** rotear apenas `Discord.exe` (e variantes `DiscordPTB.exe`, `DiscordCanary.exe`) pelo túnel, mantendo jogos, navegador e resto do sistema na conexão normal.
- **Custo zero:** sem servidor próprio pago pelo desenvolvedor e sem assinatura obrigatória para o usuário.
- **Experiência híbrida (1 clique + opção estável):**
  - **Modo Rápido (padrão):** conectar com 1 clique usando saída gratuita sem precisar criar conta.
  - **Modo Estável (opcional):** importar um arquivo `.conf` WireGuard gratuito (como o do Proton VPN Free, que tem dados ilimitados e alta estabilidade para vídeo) com um passo a passo curto dentro do app.
- **Uso simples no dia a dia:** tela única minimalista, status claro (conectado/desconectado, país do túnel, detecção se o Discord está aberto), opção de trocar servidor rapidamente e ícone na bandeja do sistema (*System Tray*).
- **Tratamento da sessão do Discord:** avisar (ou oferecer botão para reiniciar o Discord automaticamente) ao conectar, já que o cliente do Discord pode manter em cache a região detectada antes do túnel subir.

### Não-Metas
- Criar uma alternativa de chamadas/transmissão fora do Discord.
- Funcionar como VPN para o sistema operacional inteiro.
- Suporte inicial a macOS, Linux ou celulares (v1 focada em Windows 10/11).
- Sistema de contas próprias, backend próprio, telemetria ou monetização.

### Anti-Metas
- **Nunca travar a internet do usuário:** se o app fechar ou der erro, a conexão normal do Windows deve continuar funcionando imediatamente (sem deixar proxy do sistema ou rotas permanentes presas).
- **Não piorar o ping dos jogos** rodando em paralelo ao Discord.
- **Não exigir configuração manual** de firewall, variáveis de ambiente ou linha de comando pelo usuário final.

## 3. Restrições Técnicas e Validação Inicial (Spike)

1. **Privilégios no Windows:** criar a interface virtual de rede (`Wintun`) para capturar tráfego por processo exige elevação de administrador (UAC) na execução do túnel.
2. **Spike obrigatório antes da implementação completa (teste de 5 minutos):**
   - Validar empiricamente se o bloqueio de transmissão de tela no Discord verifica o país **apenas na API/Gateway (TCP/HTTPS/WSS)** ou **também nos servidores de mídia/vídeo (UDP/WebRTC)**.
   - **Impacto:**
     - Se for **apenas TCP/HTTPS**, o Modo Rápido pode usar um túnel TCP leve (ex.: `psiphon-tunnel-core` expondo SOCKS5 local para o `sing-box`), com consumo mínimo de banda e vídeo passando direto em baixa latência.
     - Se incluir **UDP**, o túnel precisa encaminhar UDP também (WireGuard nativo no `sing-box` ou proxy com suporte a UDP).
3. **Compatibilidade do motor de rede:** o `sing-box` suporta nativamente `WireGuard`, `SOCKS5`, `HTTP`, `Shadowsocks`, `VLESS` e `Trojan` com regra nativa de `process_name` no Windows via `Wintun`. Ele **não** suporta OpenVPN (`.ovpn`). Por isso, o Modo Rápido usa um outbound compatível com `sing-box` (como SOCKS5 local via Psiphon ou lista validada de nós gratuitos compatíveis), e o Modo Estável usa `WireGuard` nativo.

## 4. Abordagens Consideradas

| Abordagem | Como funciona | Trade-off |
|---|---|---|
| **1. Apenas servidores públicos gratuitos** | App busca e conecta automaticamente em nós gratuitos sem conta. | Zero fricção, mas velocidade/estabilidade varia muito para vídeo em 1080p60. |
| **2. Apenas WireGuard gratuito (ex.: Proton Free)** | Usuário importa um `.conf` WireGuard da conta grátis do Proton e o app aplica só no Discord. | Vídeo muito mais estável e dados ilimitados, mas exige criar conta grátis no Proton na 1ª vez. |
| **3. Híbrida (Escolhida)** | Mesma base `sing-box` + `Wintun` filtrando só o Discord, com **Modo Rápido (1 clique)** como padrão e **Modo Estável (importar `.conf` WireGuard)** opcional. | Une entrada imediata sem conta com caminho gratuito de alta qualidade para quem transmite tela com frequência. |

## 5. Decisões de Arquitetura *(Propostas para sua confirmação)*

Como você deixou a parte técnica em aberto, propus estas escolhas (você pode ajustar qualquer uma):

- **Plataforma:** Windows 10/11 (64 bits).
- **Stack do App:** **Tauri v2 (Rust + React/TypeScript)** — gera um executável leve (~10 MB), tem suporte nativo a *System Tray* e gerenciamento de processos filhos (*sidecar*), e sua máquina já tem o ambiente Tauri/Rust/Node pronto.
- **Pasta do projeto:** Repositório dedicado e isolado para o projeto.
- **Motor de Rede:** `sing-box.exe` + `wintun.dll` gerenciados como *sidecar* pelo backend Rust.
  - O backend gera o JSON do `sing-box` dinamicamente em tempo de execução:
    - Tráfego de `Discord.exe`, `DiscordPTB.exe`, `DiscordCanary.exe` → enviado ao *outbound* ativo (Modo Rápido ou WireGuard importado).
    - Todo o restante do tráfego do Windows → `direct` (rede normal).
  - Ao desconectar ou encerrar o app, o `sing-box` é finalizado de forma limpa e o adaptador `Wintun` é removido automaticamente pelo Windows.
- **Interface (tela única + Tray):**
  ```text
  +--------------------------------------+
  |  Discord Tunnel (BR -> US)       [_] |
  +--------------------------------------+
  |  Modo: [ Rápido (1-clique) | WireGuard ]
  |                                      |
  |          (  CONECTAR  )              |
  |                                      |
  |  Status: Desconectado                |
  |  Discord: Detectado (rodando)        |
  |  [x] Reiniciar Discord ao conectar   |
  |                                      |
  |  [Trocar servidor]  [Importar .conf] |
  +--------------------------------------+
  ```

## 6. O que fica a cargo da implementação

- Paleta visual, tipografia, ícones e animações da interface.
- Formato exato de persistência local das configurações no `%APPDATA%` (incluindo armazenamento local do `.conf` importado).
- Lógica de teste de latência/disponibilidade para selecionar o melhor nó no Modo Rápido.
- Organização interna dos módulos Rust/React e testes automatizados para o gerador de configuração do `sing-box` e parser de `.conf` WireGuard.

## 7. Adendo Técnico (Resoluções da Revisão de Arquitetura)

Para eliminar ambiguidades antes do plano de implementação, quatro pontos levantados na revisão técnica ficam definidos assim:

1. **Upstream concreto do Modo Rápido (custo zero, sem conta, sem backend):** `bepass-org/warp-plus` empacotado como *sidecar* em modo Psiphon sobre Cloudflare WARP (`warp-plus --cfon --country US -b 127.0.0.1:<porta>`), expondo um proxy SOCKS5 local sem autenticação e com seleção direta de país (`US`, `NL`, `DE`, `CA`, `GB`, `PT`).
2. **Dois transportes — Proxy Leve (padrão sem Admin) vs. TUN Completo (opcional TCP+UDP):**
   - **Transporte Proxy (padrão):** o `sing-box` expõe um *inbound* `mixed` local (`127.0.0.1:<porta>`) em *userspace* (inclusive para WireGuard com `"system": false`) e o app reinicia o `Discord.exe` com `--proxy-server="socks5://127.0.0.1:<porta>"` e `--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`. Isso elimina a necessidade de privilégios de administrador (UAC), garante **impacto zero em jogos** (nenhum pacote de jogo passa por *userspace* ou `Wintun`) e permite reinício sem elevação do Discord.
   - **Transporte TUN (opcional / fallback se o Spike indicar bloqueio em UDP):** o `sing-box` sobe o adaptador `Wintun` com elevação sob demanda, `find_process: true`, regras por `process_name` (incluindo `Discord.exe`, `discord.exe`, `DiscordPTB.exe`, `DiscordCanary.exe`, `DiscordSystemHelper.exe`, `Update.exe`) e `route_exclude_address` para sub-redes privadas e IP do servidor WireGuard.
3. **Execução do Spike antes da UI:** a Tarefa 1 executa empiricamente o teste de 5 minutos com `warp-plus` + `--proxy-server` no Discord real para confirmar se o Transporte Proxy já libera a transmissão de tela no Brasil ou se o Transporte TUN deve vir ativado por padrão.
4. **Segurança contra processos órfãos e empacotamento:** o app roda como executável normal sem elevação (suportando *System Tray* e reinício não-elevado do Discord) e associa os processos filhos (`sing-box`, `warp-plus`) a um *Win32 Job Object* (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`), garantindo que qualquer fechamento inesperado encerre os túneis automaticamente.

