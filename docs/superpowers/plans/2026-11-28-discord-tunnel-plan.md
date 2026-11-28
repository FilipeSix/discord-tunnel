# Discord Tunnel Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Construir um aplicativo desktop Windows (Tauri v2) gratuito e custo-zero que roteia apenas o tráfego do Discord por um IP fora do Brasil usando modo híbrido (1-clique sem conta via `warp-plus` + importação de `.conf` WireGuard gratuito como Proton VPN Free).

**Architecture:** O backend Rust gerencia dois sidecars empacotados — `sing-box` (v1.12+, schema moderno com `endpoints` WireGuard e `dns.servers` tipados) e `warp-plus` (modo `--cfon` Psiphon sobre WARP) — presos a um Win32 Job Object para teardown automático. Por padrão (sujeito à confirmação do Spike na Tarefa 1), o app usa **Transporte Proxy (userspace, sem Admin, zero impacto em jogos)** relançando o `Discord.exe` com `--proxy-server` + `--host-resolver-rules` apontando para o `mixed` inbound local do `sing-box`; opcionalmente oferece **Transporte TUN (`Wintun`, TCP+UDP)** com regras `process_name` e `find_process: true`.

**Tech Stack:** Rust (1.100+, edition 2021), Tauri v2 (`tauri`, `tauri-plugin-dialog`, `tray-icon`), `tokio`, `reqwest` (com feature `socks`), `serde`/`serde_json`, `windows-sys` (Job Object + processos), React 19 + TypeScript + Vite + Vitest, `sing-box` v1.12+, `bepass-org/warp-plus`, `wintun.dll`.

**Spec:** [discord-tunnel-design.md](file:///C:/Users/Filipe/.gemini/antigravity/brain/b02ab4ea-1f82-497d-9745-fdbe726328f1/discord-tunnel-design.md) *(copiada para `d:\discord-tunnel\docs\superpowers\specs\2026-11-28-discord-tunnel-design.md` na Tarefa 1)*.

## Global Constraints

- Plataforma alvo v1: Windows 10/11 x64 (`x86_64-pc-windows-msvc`).
- Novo repositório isolado em `d:\discord-tunnel` — nunca modificar arquivos em `d:\myJarvis`.
- Custo zero: nenhum servidor próprio, nenhuma API paga, nenhuma conta obrigatória no Modo Rápido.
- No Windows PowerShell deste ambiente, executar `pnpm.cmd` / `npm.cmd` (política de execução bloqueia `.ps1` globais).
- Schema `sing-box` v1.12+: WireGuard sempre em top-level `endpoints` (nunca em `outbounds`), `dns.servers` sempre com campo `type` explícito, e `route.rules` usando `{ "action": "sniff" }` antes de `{ "protocol": "dns", "action": "hijack-dns" }`.
- Todos os textos voltados ao usuário na interface e mensagens de erro devem estar em português (pt-BR).

## Review Focus

1. **Arquivos `.conf` WireGuard malformados ou com variações reais (Proton VPN Free):** comentários `#`, quebras CRLF (`\r\n`), `Address` dual-stack (`IPv4/32, IPv6/128`), `Endpoint` com hostname ou `[IPv6]:porta`, campos extras (`DNS`, `MTU`, `PresharedKey`) e campos obrigatórios ausentes -> parser deve aceitar variações válidas e retornar erro claro em pt-BR sem pânico (pinado na Tarefa 2).
2. **Loop de roteamento ou vazamento de case em `process_name` no modo TUN:** omitir o IP do servidor WireGuard ou faixas RFC1918 em `route_exclude_address`, ou usar só `"discord.exe"` em minúsculas (no Windows `sing-box` é case-sensitive) -> gerador deve incluir todas as variantes exatas de processo do Discord, `find_process: true`, RFC1918 e `/32` do peer (pinado na Tarefa 3).
3. **Múltiplos processos `Discord.exe` e múltiplas pastas `app-1.0.xxxx`:** o Discord roda 5+ processos simultâneos e mantém versões antigas em `%LocalAppData%\Discord\app-*` -> resolvedor deve escolher a maior versão semver contendo `Discord.exe` válido, construir argumentos exatos de proxy e reportar ausência sem falhar (pinado na Tarefa 4).
4. **Processos sidecar órfãos após crash da GUI:** se a janela fechar abruptamente, `sing-box.exe` ou `warp-plus.exe` não podem ficar presos na porta ou segurando `Wintun` -> processos filhos são atribuídos a um Win32 Job Object com `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (pinado na Tarefa 5).
5. **IP de saída ainda no Brasil (`BR`) ou timeout do `warp-plus` no Modo Rápido:** `warp-plus` pode falhar no bootstrap ou sair com IP `BR` -> supervisor deve validar o IP/país através do proxy SOCKS5 com timeout limitado, rejeitar `country == "BR"` e encerrar os sidecars antes de reportar erro acionável (pinado na Tarefa 5).

---

## File Structure

- `d:\discord-tunnel\scripts\download-sidecars.ps1` — baixa binários `sing-box`, `warp-plus` e `wintun.dll` para `src-tauri\binaries\`.
- `d:\discord-tunnel\scripts\spike-proxy-test.ps1` — executa o Spike empírico de 5 minutos (proxy SOCKS5 + `--proxy-server` no Discord).
- `d:\discord-tunnel\src-tauri\src\wireguard.rs` — parser e validador de `.conf` WireGuard.
- `d:\discord-tunnel\src-tauri\src\singbox_config.rs` — gerador puro de JSON `sing-box` v1.12+ (Modos Proxy Rápido, Proxy WireGuard e TUN WireGuard).
- `d:\discord-tunnel\src-tauri\src\settings.rs` — persistência atômica de preferências em `%APPDATA%\discord-tunnel\settings.json`.
- `d:\discord-tunnel\src-tauri\src\discord.rs` — descoberta de instalações Discord/PTB/Canary, encerramento limpo e relançamento com flags Electron.
- `d:\discord-tunnel\src-tauri\src\job_object.rs` — wrapper seguro Win32 Job Object (`KILL_ON_JOB_CLOSE`).
- `d:\discord-tunnel\src-tauri\src\tunnel.rs` — máquina de estados do túnel, ciclo de vida de sidecars, preflight `sing-box check` e verificação de IP/país via SOCKS5.
- `d:\discord-tunnel\src-tauri\src\lib.rs` & `main.rs` — comandos Tauri v2, eventos de estado, System Tray e elevação opcional para modo TUN.
- `d:\discord-tunnel\src\types.ts` & `src\api.ts` — contratos TypeScript dos comandos e eventos Tauri.
- `d:\discord-tunnel\src\App.tsx` + `src\components\ModeTabs.tsx` + `src\components\StatusPanel.tsx` + `src\components\WireGuardModal.tsx` — interface minimalista de tela única + onboarding do Proton Free.

---

### Task 1: Project Scaffold, Sidecar Bootstrap & Empirical Discord Spike

**Files:**
- Create: `d:\discord-tunnel\package.json`, `tsconfig.json`, `vite.config.ts`, `vitest.config.ts`, `index.html`, `src\main.tsx`, `src\App.tsx`
- Create: `d:\discord-tunnel\src-tauri\Cargo.toml`, `build.rs`, `tauri.conf.json`, `capabilities\default.json`, `src\main.rs`, `src\lib.rs`
- Create: `d:\discord-tunnel\scripts\download-sidecars.ps1`
- Create: `d:\discord-tunnel\scripts\spike-proxy-test.ps1`
- Create: `d:\discord-tunnel\docs\superpowers\specs\2026-11-28-discord-tunnel-design.md`
- Create: `d:\discord-tunnel\docs\superpowers\plans\2026-11-28-discord-tunnel-plan.md`

**Interfaces:**
- Produces: repositório git inicializado em `d:\discord-tunnel` com `cargo test` e `pnpm.cmd test` verdes, sidecars presentes em `src-tauri\binaries\sing-box-x86_64-pc-windows-msvc.exe`, `src-tauri\binaries\warp-plus-x86_64-pc-windows-msvc.exe` e `src-tauri\binaries\wintun.dll`, e resultado documentado do Spike (`default_transport = Proxy | Tun`).

- [ ] **Step 1: Inicializar repositório e scaffold mínimo Tauri v2 + React + Vitest em `d:\discord-tunnel`**

Criar `d:\discord-tunnel` com `git init`, `.gitignore` (ignorando `node_modules/`, `dist/`, `src-tauri/target/`, `src-tauri/binaries/*.exe`, `src-tauri/binaries/*.dll`), copiar spec e plano para `docs\superpowers\`, e configurar `package.json` (`react`, `react-dom`, `@tauri-apps/api`, `@tauri-apps/plugin-dialog`, `vitest`, `@testing-library/react`, `@testing-library/jest-dom`, `jsdom`, `vite`, `typescript`) e `src-tauri\Cargo.toml` (`tauri = { version = "2", features = ["tray-icon"] }`, `tauri-plugin-dialog = "2"`, `serde`, `serde_json`, `tokio = { version = "1", features = ["full"] }`, `reqwest = { version = "0.12", features = ["json", "socks", "rustls-tls"], default-features = false }`, `thiserror = "2"`, `windows-sys = { version = "0.59", features = ["Win32_Foundation", "Win32_System_JobObjects", "Win32_System_Threading", "Win32_UI_Shell"] }`).

- [ ] **Step 2: Instalar dependências e validar toolchain vazia**

Run: `cd d:\discord-tunnel; pnpm.cmd install; cargo check --manifest-path src-tauri\Cargo.toml`
Expected: `pnpm.cmd install` termina com código 0 e `cargo check` compila sem erros.

- [ ] **Step 3: Criar `scripts\download-sidecars.ps1` e baixar sidecars**

O script consulta as releases oficiais no GitHub (`SagerNet/sing-box` windows-amd64, `bepass-org/warp-plus` windows-amd64, e `wintun.net` `wintun-0.14.1.zip` `amd64/wintun.dll`), extrai os binários e salva em `src-tauri\binaries\` com os nomes com target triple exigidos pelo Tauri (`sing-box-x86_64-pc-windows-msvc.exe`, `warp-plus-x86_64-pc-windows-msvc.exe`, `wintun.dll`).

Run: `powershell -ExecutionPolicy Bypass -File d:\discord-tunnel\scripts\download-sidecars.ps1`
Expected: os 3 arquivos existem em `src-tauri\binaries\`, e `.\src-tauri\binaries\sing-box-x86_64-pc-windows-msvc.exe version` imprime `sing-box version 1.12` ou superior.

- [ ] **Step 4: Criar e executar o Spike empírico (`scripts\spike-proxy-test.ps1`)**

O script inicia `warp-plus --cfon --country US -b 127.0.0.1:10808`, confirma via `curl.exe --socks5-hostname 127.0.0.1:10808 https://ipinfo.io/json` que `country` != `"BR"`, encerra o Discord atual e relança o `Discord.exe` com `--proxy-server="socks5://127.0.0.1:10808" --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"`. Pedir ao usuário para abrir uma call e testar o botão de compartilhar tela por 10 segundos.
- Registrar o resultado do Spike no topo de `docs\superpowers\specs\2026-11-28-discord-tunnel-design.md`: se o botão liberar e transmitir tela -> `TransportMode::Proxy` é o padrão; se o vídeo travar/bloquear em UDP -> `TransportMode::Tun` (com WireGuard) vira o padrão.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add .gitignore package.json pnpm-lock.yaml tsconfig.json vite.config.ts vitest.config.ts index.html src src-tauri scripts docs
git commit -m "chore: scaffold tauri project, sidecar bootstrap, and spike script"
```

---

### Task 2: WireGuard `.conf` Parser & Validator

**Files:**
- Create: `d:\discord-tunnel\src-tauri\src\wireguard.rs`
- Modify: `d:\discord-tunnel\src-tauri\src\lib.rs` (exportar `pub mod wireguard;`)

**Interfaces:**
- Produces:
  - `pub struct WireGuardConfig { pub private_key: String, pub addresses: Vec<String>, pub dns: Vec<String>, pub mtu: Option<u16>, pub public_key: String, pub preshared_key: Option<String>, pub endpoint_host: String, pub endpoint_port: u16, pub allowed_ips: Vec<String>, pub persistent_keepalive: Option<u16> }`
  - `pub enum WireGuardParseError { MissingField(&'static str), InvalidEndpoint(String), InvalidPort(String), InvalidAddress(String), EmptyConfig }` (com `Display` em pt-BR)
  - `pub fn parse_wireguard_conf(content: &str) -> Result<WireGuardConfig, WireGuardParseError>`

- [ ] **Step 1: Escrever os testes que falham em `src-tauri\src\wireguard.rs` (`#[cfg(test)] mod tests`)**

```rust
#[test]
fn parses_proton_free_wireguard_config_with_crlf_and_comments() {
    let raw = "# Proton VPN Free\r\n[Interface]\r\nPrivateKey = AAAA1111=\r\nAddress = 10.2.0.2/32, fc00::2/128\r\nDNS = 10.2.0.1\r\nMTU = 1380\r\n\r\n[Peer]\r\n# US-FREE#42\r\nPublicKey = BBBB2222=\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = 149.40.50.10:51820\r\n";
    let cfg = parse_wireguard_conf(raw).expect("valid config");
    assert_eq!(cfg.private_key, "AAAA1111=");
    assert_eq!(cfg.addresses, vec!["10.2.0.2/32", "fc00::2/128"]);
    assert_eq!(cfg.dns, vec!["10.2.0.1"]);
    assert_eq!(cfg.mtu, Some(1380));
    assert_eq!(cfg.public_key, "BBBB2222=");
    assert_eq!(cfg.endpoint_host, "149.40.50.10");
    assert_eq!(cfg.endpoint_port, 51820);
    assert_eq!(cfg.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
    assert_eq!(cfg.persistent_keepalive, None);
}

#[test]
fn parses_ipv6_bracketed_endpoint_and_hostname_endpoint() {
    let v6 = "[Interface]\nPrivateKey = k=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = [2001:db8::1]:51820\n";
    let cfg6 = parse_wireguard_conf(v6).unwrap();
    assert_eq!(cfg6.endpoint_host, "2001:db8::1");
    assert_eq!(cfg6.endpoint_port, 51820);

    let host = "[Interface]\nPrivateKey = k=\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = us-free.example.com:51820\n";
    let cfgh = parse_wireguard_conf(host).unwrap();
    assert_eq!(cfgh.endpoint_host, "us-free.example.com");
    assert_eq!(cfgh.endpoint_port, 51820);
}

#[test]
fn rejects_missing_required_fields_with_portuguese_message() {
    let missing_pk = "[Interface]\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = 1.2.3.4:51820\n";
    let err = parse_wireguard_conf(missing_pk).unwrap_err();
    assert!(matches!(err, WireGuardParseError::MissingField("PrivateKey")));
    assert!(err.to_string().contains("PrivateKey"));

    let bad_ep = "[Interface]\nPrivateKey = k=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = 1.2.3.4\n";
    assert!(matches!(parse_wireguard_conf(bad_ep), Err(WireGuardParseError::InvalidEndpoint(_))));
}
```

- [ ] **Step 2: Rodar os testes para confirmar a falha**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml wireguard`
Expected: FAIL (função/tipos não implementados).

- [ ] **Step 3: Implementar `parse_wireguard_conf` e tipos em `src-tauri\src\wireguard.rs`**

Parse linha a linha (ignorando linhas vazias e comentários `#` ou `;`), rastreando seção atual `[Interface]` / `[Peer]` (case-insensitive), dividindo apenas no primeiro `=` (chaves base64 terminam em `=`), separando listas por vírgula com trim, suportando `Endpoint` em `host:port`, `ipv4:port` e `[ipv6]:port`, preenchendo `allowed_ips` default `["0.0.0.0/0", "::/0"]` quando omitido, e retornando erros legíveis em pt-BR via `thiserror`.

- [ ] **Step 4: Rodar os testes para verificar que passam**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml wireguard`
Expected: PASS (todos os testes de `wireguard` verdes).

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src-tauri\src\wireguard.rs src-tauri\src\lib.rs
git commit -m "feat: add WireGuard .conf parser and validator"
```

---

### Task 3: `sing-box` v1.12+ Config Generator

**Files:**
- Create: `d:\discord-tunnel\src-tauri\src\singbox_config.rs`
- Modify: `d:\discord-tunnel\src-tauri\src\lib.rs` (exportar `pub mod singbox_config;`)

**Interfaces:**
- Consumes: `crate::wireguard::WireGuardConfig`
- Produces:
  - `pub const DISCORD_PROCESS_NAMES: &[&str] = &["Discord.exe", "discord.exe", "DiscordPTB.exe", "DiscordCanary.exe", "DiscordSystemHelper.exe", "Update.exe"];`
  - `pub enum SingboxMode<'a> { QuickProxy { listen_port: u16, warp_socks_port: u16 }, WireGuardProxy { listen_port: u16, wg: &'a WireGuardConfig }, WireGuardTun { wg: &'a WireGuardConfig, resolved_peer_ip: &'a str } }`
  - `pub fn build_singbox_config(mode: SingboxMode<'_>) -> serde_json::Value`

- [ ] **Step 1: Escrever os testes que falham em `src-tauri\src\singbox_config.rs`**

```rust
#[test]
fn wireguard_proxy_uses_endpoints_userspace_and_mixed_inbound() {
    let wg = sample_wg("149.40.50.10", 51820);
    let cfg = build_singbox_config(SingboxMode::WireGuardProxy { listen_port: 10808, wg: &wg });
    assert_eq!(cfg["inbounds"][0]["type"], "mixed");
    assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
    assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
    assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
    assert_eq!(cfg["endpoints"][0]["system"], false);
    assert_eq!(cfg["endpoints"][0]["tag"], "tunnel-out");
    assert_eq!(cfg["route"]["final"], "tunnel-out");
    // WireGuard nunca pode estar em outbounds no sing-box 1.12+
    let outbounds = cfg["outbounds"].as_array().unwrap();
    assert!(!outbounds.iter().any(|o| o["type"] == "wireguard"));
}

#[test]
fn quick_proxy_chains_to_local_warp_socks5() {
    let cfg = build_singbox_config(SingboxMode::QuickProxy { listen_port: 10808, warp_socks_port: 10809 });
    assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
    assert_eq!(cfg["outbounds"][0]["type"], "socks");
    assert_eq!(cfg["outbounds"][0]["server"], "127.0.0.1");
    assert_eq!(cfg["outbounds"][0]["server_port"], 10809);
    assert_eq!(cfg["route"]["final"], "tunnel-out");
}

#[test]
fn wireguard_tun_includes_case_variants_find_process_typed_dns_and_loop_exclusion() {
    let wg = sample_wg("149.40.50.10", 51820);
    let cfg = build_singbox_config(SingboxMode::WireGuardTun { wg: &wg, resolved_peer_ip: "149.40.50.10" });
    let tun = &cfg["inbounds"][0];
    assert_eq!(tun["type"], "tun");
    let excludes: Vec<&str> = tun["route_exclude_address"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert!(excludes.contains(&"149.40.50.10/32"));
    assert!(excludes.contains(&"192.168.0.0/16"));
    assert!(excludes.contains(&"10.0.0.0/8"));
    assert_eq!(cfg["route"]["find_process"], true);
    assert_eq!(cfg["route"]["final"], "direct-out");
    assert_eq!(cfg["dns"]["servers"][0]["type"], "local");
    assert_eq!(cfg["dns"]["servers"][1]["type"], "udp");
    let rules = cfg["route"]["rules"].as_array().unwrap();
    assert_eq!(rules[0]["action"], "sniff");
    assert_eq!(rules[1]["action"], "hijack-dns");
    let proc_rule = rules.iter().find(|r| r.get("process_name").is_some()).unwrap();
    let procs: Vec<&str> = proc_rule["process_name"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
    assert!(procs.contains(&"Discord.exe"));
    assert!(procs.contains(&"discord.exe"));
    assert!(procs.contains(&"DiscordSystemHelper.exe"));
}

#[test]
fn generated_configs_pass_real_singbox_check_binary() {
    // Executa `sing-box check -c <temp.json>` contra os 3 modos gerados usando o binário em binaries/
}
```

- [ ] **Step 2: Rodar os testes para confirmar a falha**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml singbox_config`
Expected: FAIL.

- [ ] **Step 3: Implementar `build_singbox_config` em `src-tauri\src\singbox_config.rs`**

Gerar o JSON conforme o schema v1.12+:
- `dns.servers`: `{ "tag": "local-dns", "type": "local" }` e `{ "tag": "remote-dns", "type": "udp", "server": "1.1.1.1", "detour": "tunnel-out" }`, com regra DNS enviando `process_name: DISCORD_PROCESS_NAMES` para `remote-dns` no modo TUN e `final: "local-dns"`.
- `route`: `auto_detect_interface: true`, `default_domain_resolver: "local-dns"`; no modo TUN adicionar `find_process: true`, regra `0: { "action": "sniff" }`, regra `1: { "protocol": "dns", "action": "hijack-dns" }`, regra `2: { "ip_is_private": true, "outbound": "direct-out" }`, regra `3: { "process_name": DISCORD_PROCESS_NAMES, "outbound": "tunnel-out" }`, `final: "direct-out"`.
- `endpoints`: `type: "wireguard"`, `tag: "tunnel-out"`, `system: false`, `mtu` (default `1280` se ausente), `address`, `private_key`, `peers: [{ address, port, public_key, pre_shared_key (opcional), allowed_ips, persistent_keepalive_interval: wg.persistent_keepalive.unwrap_or(25) }]`.
- `tun`: `interface_name: "discord-tun"`, `address: ["172.19.0.1/30"]`, `auto_route: true`, `strict_route: true`, `stack: "mixed"`, `route_exclude_address: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", format!("{resolved_peer_ip}/32")]` (usando `/128` se IPv6).

- [ ] **Step 4: Rodar os testes (incluindo validação real no `sing-box check`)**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml singbox_config`
Expected: PASS — todos os 3 JSONs passam inclusive no `sing-box check -c`.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src-tauri\src\singbox_config.rs src-tauri\src\lib.rs
git commit -m "feat: add sing-box v1.12+ config generator with schema validation test"
```

---

### Task 4: Settings Persistence & Discord Process Manager

**Files:**
- Create: `d:\discord-tunnel\src-tauri\src\settings.rs`
- Create: `d:\discord-tunnel\src-tauri\src\discord.rs`
- Modify: `d:\discord-tunnel\src-tauri\src\lib.rs` (exportar `pub mod settings; pub mod discord;`)

**Interfaces:**
- Produces (`settings.rs`):
  - `pub enum TunnelMode { Quick, WireGuard }`
  - `pub enum TransportMode { Proxy, Tun }`
  - `pub struct AppSettings { pub mode: TunnelMode, pub transport: TransportMode, pub country: String, pub auto_restart_discord: bool, pub wireguard_conf_raw: Option<String>, pub wireguard_label: Option<String> }`
  - `pub fn load_settings(path: &Path) -> AppSettings`
  - `pub fn save_settings(path: &Path, settings: &AppSettings) -> std::io::Result<()>`
- Produces (`discord.rs`):
  - `pub struct DiscordInstallation { pub channel: String, pub exe_path: PathBuf, pub running_pids: Vec<u32> }`
  - `pub fn find_latest_discord_exe(channel_root: &Path, exe_name: &str) -> Option<PathBuf>`
  - `pub fn build_proxy_launch_args(socks_port: u16) -> Vec<String>`
  - `pub fn detect_installations() -> Vec<DiscordInstallation>`
  - `pub fn restart_discord(exe_path: &Path, socks_port: Option<u16>) -> Result<(), String>`

- [ ] **Step 1: Escrever os testes que falham em `settings.rs` e `discord.rs`**

```rust
// settings.rs
#[test]
fn returns_defaults_when_file_missing_and_roundtrips_saved_settings() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("settings.json");
    let def = load_settings(&path);
    assert_eq!(def.mode, TunnelMode::Quick);
    assert_eq!(def.country, "US");
    assert!(def.auto_restart_discord);
    // salvar e recarregar preserva todos os campos
}

// discord.rs
#[test]
fn selects_highest_semver_app_directory_with_existing_exe() {
    let root = tempfile::tempdir().unwrap();
    // cria app-1.0.9269\Discord.exe, app-1.0.9270\Discord.exe e app-1.0.9999 (sem .exe)
    let found = find_latest_discord_exe(root.path(), "Discord.exe").unwrap();
    assert!(found.ends_with("app-1.0.9270\\Discord.exe"));
}

#[test]
fn builds_exact_chromium_proxy_and_dns_resolver_args() {
    let args = build_proxy_launch_args(10808);
    assert_eq!(args, vec![
        "--proxy-server=socks5://127.0.0.1:10808",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    ]);
}
```

*(Adicionar `tempfile = "3"` em `[dev-dependencies]` no `Cargo.toml`.)*

- [ ] **Step 2: Rodar os testes para confirmar a falha**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml "settings|discord"`
Expected: FAIL.

- [ ] **Step 3: Implementar `settings.rs` e `discord.rs`**

- `settings.rs`: escrita atômica (grava em `.tmp` e faz `rename`), cria diretórios pai automaticamente, fallback para `AppSettings::default()` se arquivo ausente ou corrompido (com `country: "US"`, `transport` definido conforme resultado do Spike da Tarefa 1).
- `discord.rs`: varre `%LocalAppData%\Discord`, `DiscordPTB`, `DiscordCanary`; ordena pastas `app-X.Y.Z` numericamente por tupla `(u32, u32, u32)` ignorando pastas sem executável; para `restart_discord`, encerra processos pelo nome usando `taskkill /F /IM <exe_name>` (ignorando exit code 128 quando não há processo rodando), aguarda 500ms e inicia `Command::new(exe_path)` com `args(build_proxy_launch_args(port))` quando `Some(port)` (ou sem args quando `None`), usando `CREATE_NO_WINDOW`.

- [ ] **Step 4: Rodar os testes para verificar que passam**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src-tauri\Cargo.toml src-tauri\Cargo.lock src-tauri\src\settings.rs src-tauri\src\discord.rs src-tauri\src\lib.rs
git commit -m "feat: add settings persistence and Discord process manager"
```

---

### Task 5: Win32 Job Object & Tunnel Supervisor

**Files:**
- Create: `d:\discord-tunnel\src-tauri\src\job_object.rs`
- Create: `d:\discord-tunnel\src-tauri\src\tunnel.rs`
- Modify: `d:\discord-tunnel\src-tauri\src\lib.rs` (exportar `pub mod job_object; pub mod tunnel;`)

**Interfaces:**
- Consumes: `wireguard::parse_wireguard_conf`, `singbox_config::build_singbox_config`, `settings::{AppSettings, TunnelMode, TransportMode}`
- Produces:
  - `job_object.rs`: `pub struct KillOnCloseJob`, `KillOnCloseJob::new() -> io::Result<Self>`, `KillOnCloseJob::assign(&self, child: &std::process::Child) -> io::Result<()>`
  - `tunnel.rs`:
    - `pub enum TunnelState { Disconnected, Connecting { step: String }, Connected { exit_ip: String, country: String, latency_ms: u64, mode: TunnelMode, transport: TransportMode, proxy_port: Option<u16> }, Error { message: String } }`
    - `pub struct IpCheckResult { pub ip: String, pub country: String }`
    - `pub fn parse_and_validate_exit_ip(json_body: &str) -> Result<IpCheckResult, String>` (rejeita `country == "BR"`)
    - `pub fn pick_free_loopback_port() -> io::Result<u16>`
    - `pub struct TunnelManager` com `async fn connect(&self, settings: &AppSettings, binaries_dir: &Path, runtime_dir: &Path) -> Result<TunnelState, String>`, `async fn disconnect(&self) -> TunnelState`, `async fn state(&self) -> TunnelState`

- [ ] **Step 1: Escrever os testes que falham em `job_object.rs` e `tunnel.rs`**

```rust
// job_object.rs
#[test]
fn dropping_job_object_terminates_assigned_child_process() {
    let job = KillOnCloseJob::new().unwrap();
    let mut child = std::process::Command::new("cmd").args(["/C", "ping -n 30 127.0.0.1 >nul"]).spawn().unwrap();
    job.assign(&child).unwrap();
    drop(job);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(child.try_wait().unwrap().is_some());
}

// tunnel.rs
#[test]
fn rejects_brazilian_exit_ip_and_accepts_foreign_ip() {
    let br = r#"{"ip":"200.1.2.3","country":"BR"}"#;
    let err = parse_and_validate_exit_ip(br).unwrap_err();
    assert!(err.contains("Brasil"));

    let us = r#"{"ip":"104.28.1.2","country":"US"}"#;
    let ok = parse_and_validate_exit_ip(us).unwrap();
    assert_eq!(ok.country, "US");
    assert_eq!(ok.ip, "104.28.1.2");
}

#[test]
fn picks_available_loopback_port() {
    let port = pick_free_loopback_port().unwrap();
    assert!(port >= 1024);
}
```

- [ ] **Step 2: Rodar os testes para confirmar a falha**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml "job_object|tunnel"`
Expected: FAIL.

- [ ] **Step 3: Implementar `job_object.rs` e `tunnel.rs`**

- `job_object.rs`: encapsular `CreateJobObjectW(null, null)`, configurar `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` com `BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, `AssignProcessToJobObject(handle, child.as_raw_handle())`, e `CloseHandle` no `Drop`.
- `tunnel.rs`:
  - `connect`: garante teardown prévio; escolhe portas livres (`proxy_port`, e `warp_port` se `TunnelMode::Quick`); se `Quick`, sobe `warp-plus --cfon --country <CC> -b 127.0.0.1:<warp_port>` preso ao `KillOnCloseJob` e aguarda TCP connect na `warp_port` (timeout 20s); gera JSON com `build_singbox_config`, salva em `runtime_dir/config.json`, executa `sing-box check -c config.json` como preflight; sobe `sing-box run -c config.json` preso ao `KillOnCloseJob` (ou elevado via `ShellExecuteW("runas")` quando `TransportMode::Tun`); verifica IP de saída via `reqwest` usando `Proxy::all(format!("socks5h://127.0.0.1:{proxy_port}"))` contra `https://ipinfo.io/json` (fallback `https://api.country.is/`) medindo latência e passando por `parse_and_validate_exit_ip`. Em qualquer erro, mata os sidecars antes de retornar `Err(msg_pt_br)`.
  - `disconnect`: finaliza os processos filhos, dropa o `KillOnCloseJob` e retorna `TunnelState::Disconnected`.

- [ ] **Step 4: Rodar os testes para verificar que passam**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src-tauri\src\job_object.rs src-tauri\src\tunnel.rs src-tauri\src\lib.rs
git commit -m "feat: add Win32 job object and tunnel sidecar supervisor"
```

---

### Task 6: Tauri v2 Commands, System Tray & Clean Shutdown

**Files:**
- Modify: `d:\discord-tunnel\src-tauri\src\lib.rs`
- Modify: `d:\discord-tunnel\src-tauri\src\main.rs`
- Modify: `d:\discord-tunnel\src-tauri\tauri.conf.json`
- Modify: `d:\discord-tunnel\src-tauri\capabilities\default.json`

**Interfaces:**
- Consumes: `wireguard`, `settings`, `discord`, `tunnel`
- Produces (Tauri IPC commands):
  - `get_state() -> TunnelState`
  - `get_settings() -> AppSettings`
  - `save_settings(settings: AppSettings) -> Result<AppSettings, String>`
  - `import_wireguard_conf(raw: String, label: String) -> Result<AppSettings, String>` (valida via `parse_wireguard_conf` antes de salvar)
  - `connect() -> Result<TunnelState, String>` (conecta túnel e, se `auto_restart_discord == true` e `TransportMode::Proxy`, reinicia o Discord com `--proxy-server`)
  - `disconnect() -> TunnelState` (desconecta túnel e, se estava em Proxy e `auto_restart_discord`, oferece/restaura Discord sem proxy)
  - `switch_country(country: String) -> Result<TunnelState, String>`
  - `detect_discord() -> Vec<DiscordInstallation>`
  - `restart_discord_now() -> Result<(), String>`
- Produces (Tauri event): `"tunnel-state-changed"` com payload `TunnelState`.

- [ ] **Step 1: Escrever teste unitário para validação no fluxo de importação e serialização JSON do `TunnelState` em `lib.rs`**

Testar que `TunnelState::Connected` serializa com `#[serde(tag = "status", rename_all = "camelCase")]` produzindo `"status": "connected"`, `"exitIp"`, `"country"`, `"latencyMs"` (exatamente o contrato consumido pelo frontend).

- [ ] **Step 2: Rodar o teste para confirmar a falha**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml state_serialization`
Expected: FAIL.

- [ ] **Step 3: Implementar comandos Tauri, System Tray e encerramento seguro em `src-tauri\src\lib.rs` e `tauri.conf.json`**

- Configurar janela `width: 420, height: 560, resizable: false, title: "Discord Tunnel"`.
- Registrar `externalBin` em `tauri.conf.json` para `binaries/sing-box` e `binaries/warp-plus`, e `resources` para `binaries/wintun.dll`.
- Criar System Tray com itens `"Abrir"`, `"Conectar / Desconectar"` e `"Sair"`; clicar no X da janela minimiza para a bandeja; clicar em `"Sair"` chama `tunnel.disconnect()` sincronamente antes de `app.exit(0)`.
- Emitir `"tunnel-state-changed"` em toda mudança de estado.

- [ ] **Step 4: Verificar compilação e testes Rust**

Run: `cargo test --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml; cargo check --manifest-path d:\discord-tunnel\src-tauri\Cargo.toml`
Expected: PASS e zero erros de compilação.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src-tauri
git commit -m "feat: wire Tauri v2 commands, system tray, and clean shutdown"
```

---

### Task 7: Minimalist Single-Screen UI & Proton Free Guide

**Files:**
- Create: `d:\discord-tunnel\src\types.ts`
- Create: `d:\discord-tunnel\src\api.ts`
- Create: `d:\discord-tunnel\src\components\ModeTabs.tsx`
- Create: `d:\discord-tunnel\src\components\StatusPanel.tsx`
- Create: `d:\discord-tunnel\src\components\WireGuardModal.tsx`
- Modify: `d:\discord-tunnel\src\App.tsx`
- Create: `d:\discord-tunnel\src\App.css`
- Create: `d:\discord-tunnel\src\App.test.tsx`

**Interfaces:**
- Consumes: todos os comandos IPC e evento `"tunnel-state-changed"` da Tarefa 6 via `src\api.ts`.
- Produces: interface completa em pt-BR fiel ao wireframe da spec (tela única 420x560, botão principal Conectar/Desconectar, abas `Rápido (1-clique)` vs `WireGuard (Proton)`, seletor de país + botão `Trocar servidor`, status do Discord detectado, checkbox `Reiniciar Discord ao conectar`, modal de importação `.conf` com guia em 4 passos do Proton VPN Free, e seletor avançado `Proxy Leve (sem Admin)` vs `TUN Completo (TCP+UDP)`).

- [ ] **Step 1: Escrever os testes que falham em `src\App.test.tsx`**

```tsx
it("renders disconnected state, connects in Quick mode, and shows foreign exit IP", async () => {
  // mocka api.getSettings, api.getState, api.detectDiscord e api.connect
  // clica no botão "CONECTAR" -> exibe "Conectado", país "US", IP e latência
});

it("blocks connect in WireGuard mode when no .conf is imported and opens import modal", async () => {
  // troca para aba "WireGuard" sem .conf salvo -> botão abre modal/guia do Proton Free
});

it("displays actionable error message when connection fails", async () => {
  // mocka api.connect rejeitando com erro pt-BR -> renderiza alerta de erro com botão "Trocar servidor"
});
```

- [ ] **Step 2: Rodar os testes para confirmar a falha**

Run: `cd d:\discord-tunnel; pnpm.cmd test`
Expected: FAIL.

- [ ] **Step 3: Implementar `types.ts`, `api.ts`, componentes e `App.tsx`**

Implementar em tema escuro limpo inspirado no Discord (`#1e1f22` / `#2b2d31` / `#5865f2` / `#23a559`), com:
- `ModeTabs`: alterna `quick` vs `wireguard`.
- `StatusPanel`: mostra status atual, país + IP de saída + latência quando conectado, estado do Discord (`Detectado (rodando)` / `Instalado` / `Não encontrado`), checkbox `Reiniciar Discord ao conectar`, e seletor de país (`US`, `NL`, `DE`, `CA`, `GB`, `PT`).
- `WireGuardModal`: permite escolher arquivo `.conf` via `@tauri-apps/plugin-dialog` (ou colar texto), mostra guia curto em 4 passos de como baixar o `.conf` gratuito no Proton VPN Free, e exibe erro amigável caso o parser rejeite o arquivo.
- Botão avançado discreto para alternar `Proxy Leve (sem Admin)` vs `TUN Completo (TCP+UDP)`.

- [ ] **Step 4: Rodar testes frontend, testes backend e build de produção do app**

Run: `cd d:\discord-tunnel; pnpm.cmd test; pnpm.cmd build; cargo test --manifest-path src-tauri\Cargo.toml; pnpm.cmd tauri build --debug`
Expected: todos os testes Vitest e Cargo passam, e o executável Tauri compila em `src-tauri\target\debug\`.

- [ ] **Step 5: Commit**

```powershell
cd d:\discord-tunnel
git add src package.json
git commit -m "feat: add minimalist single-screen UI and Proton Free onboarding"
```
