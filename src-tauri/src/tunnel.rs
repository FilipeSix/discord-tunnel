use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io;
use std::net::{IpAddr, TcpListener};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};

use crate::job_object::KillOnCloseJob;
use crate::settings::{AppSettings, TransportMode, TunnelMode};
use crate::singbox_config::{build_singbox_config, SingboxMode};
use crate::vpngate::{parse_vpngate_csv, rank_servers, VpnGateServer};
use crate::wireguard::parse_wireguard_conf;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";
const VPNGATE_CACHE_TTL: Duration = Duration::from_secs(180);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "camelCase")]
pub enum TunnelState {
    Disconnected,
    Connecting {
        step: String,
    },
    Connected {
        #[serde(rename = "exitIp")]
        exit_ip: String,
        country: String,
        #[serde(rename = "serverName")]
        server_name: String,
        #[serde(rename = "latencyMs")]
        latency_ms: u64,
        mode: TunnelMode,
        transport: TransportMode,
        #[serde(rename = "proxyPort")]
        proxy_port: Option<u16>,
    },
    Error {
        message: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCheckResult {
    pub ip: String,
    pub country: String,
}

#[derive(Deserialize)]
struct RawIpResponse {
    ip: Option<String>,
    country: Option<String>,
}

pub fn parse_and_validate_exit_ip(json_body: &str) -> Result<IpCheckResult, String> {
    let parsed: RawIpResponse = serde_json::from_str(json_body)
        .map_err(|_| "Resposta inválida ao verificar o IP de saída.".to_string())?;
    let ip = parsed.ip.unwrap_or_default().trim().to_string();
    let country = parsed
        .country
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();

    if ip.is_empty() || country.is_empty() {
        return Err("Não foi possível identificar o IP ou país de saída do túnel.".to_string());
    }
    if country == "BR" {
        return Err(
            "O servidor retornou um IP do Brasil (BR). Tente trocar de servidor ou país."
                .to_string(),
        );
    }

    Ok(IpCheckResult { ip, country })
}

pub fn pick_free_loopback_port() -> io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

pub fn find_singbox_binary(binaries_dir: &Path) -> Result<PathBuf, String> {
    let candidates = [
        binaries_dir.join("sing-box-x86_64-pc-windows-msvc.exe"),
        binaries_dir.join("sing-box.exe"),
    ];
    for c in candidates {
        if c.is_file() {
            return Ok(c);
        }
    }
    Err(format!(
        "Binário sing-box não encontrado em {}. Execute scripts/download-sidecars.ps1.",
        binaries_dir.display()
    ))
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

enum ActiveProcess {
    Direct {
        child: Child,
        _job: KillOnCloseJob,
    },
    ElevatedTun {
        stop_flag: PathBuf,
    },
}

impl ActiveProcess {
    fn terminate(&mut self) {
        match self {
            ActiveProcess::Direct { child, .. } => {
                let _ = child.kill();
                let _ = child.wait();
            }
            ActiveProcess::ElevatedTun { stop_flag } => {
                let _ = std::fs::write(stop_flag, b"stop");
            }
        }
    }

    fn has_exited(&mut self) -> bool {
        match self {
            ActiveProcess::Direct { child, .. } => child.try_wait().ok().flatten().is_some(),
            ActiveProcess::ElevatedTun { .. } => false,
        }
    }
}

struct TunnelInner {
    state: TunnelState,
    active: Option<ActiveProcess>,
    cached_vpngate: Option<(Instant, Vec<VpnGateServer>)>,
    tried_hosts: Vec<String>,
}

#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<Mutex<TunnelInner>>,
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

impl TunnelManager {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(TunnelInner {
                state: TunnelState::Disconnected,
                active: None,
                cached_vpngate: None,
                tried_hosts: Vec::new(),
            })),
        }
    }

    pub async fn state(&self) -> TunnelState {
        self.inner.lock().await.state.clone()
    }

    pub async fn disconnect(&self) -> TunnelState {
        let mut guard = self.inner.lock().await;
        if let Some(mut active) = guard.active.take() {
            active.terminate();
        }
        guard.state = TunnelState::Disconnected;
        TunnelState::Disconnected
    }

    pub fn disconnect_blocking(&self) {
        let mut guard = self.inner.blocking_lock();
        if let Some(mut active) = guard.active.take() {
            active.terminate();
        }
        guard.state = TunnelState::Disconnected;
    }

    async fn set_state<F>(&self, state: TunnelState, on_state: &F)
    where
        F: Fn(TunnelState),
    {
        self.inner.lock().await.state = state.clone();
        on_state(state);
    }

    async fn get_vpngate_servers(&self) -> Result<Vec<VpnGateServer>, String> {
        {
            let guard = self.inner.lock().await;
            if let Some((fetched_at, list)) = &guard.cached_vpngate {
                if fetched_at.elapsed() < VPNGATE_CACHE_TTL && !list.is_empty() {
                    return Ok(list.clone());
                }
            }
        }

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .user_agent("discord-tunnel/0.1")
            .build()
            .map_err(|e| format!("Falha ao preparar cliente HTTP: {e}"))?;

        let body = client
            .get(VPNGATE_API_URL)
            .send()
            .await
            .map_err(|e| format!("Não foi possível consultar servidores gratuitos (VPNGate): {e}"))?
            .error_for_status()
            .map_err(|e| format!("Erro na API do VPNGate: {e}"))?
            .text()
            .await
            .map_err(|e| format!("Falha ao ler lista do VPNGate: {e}"))?;

        let servers = parse_vpngate_csv(&body);
        if servers.is_empty() {
            return Err("Nenhum servidor gratuito fora do Brasil disponível no VPNGate agora.".to_string());
        }

        let mut guard = self.inner.lock().await;
        guard.cached_vpngate = Some((Instant::now(), servers.clone()));
        Ok(servers)
    }

    pub async fn connect<F>(
        &self,
        settings: &AppSettings,
        binaries_dir: &Path,
        runtime_dir: &Path,
        rotate_server: bool,
        on_state: F,
    ) -> Result<TunnelState, String>
    where
        F: Fn(TunnelState) + Send + Sync + 'static,
    {
        self.disconnect().await;
        std::fs::create_dir_all(runtime_dir)
            .map_err(|e| format!("Não foi possível criar pasta temporária: {e}"))?;

        let singbox = find_singbox_binary(binaries_dir)?;

        match settings.mode {
            TunnelMode::Quick => {
                self.connect_quick(settings, &singbox, binaries_dir, runtime_dir, rotate_server, &on_state)
                    .await
            }
            TunnelMode::WireGuard => {
                self.connect_wireguard(settings, &singbox, binaries_dir, runtime_dir, &on_state)
                    .await
            }
        }
    }

    async fn connect_quick<F>(
        &self,
        settings: &AppSettings,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        rotate_server: bool,
        on_state: &F,
    ) -> Result<TunnelState, String>
    where
        F: Fn(TunnelState),
    {
        self.set_state(
            TunnelState::Connecting {
                step: "Buscando servidores gratuitos fora do Brasil...".to_string(),
            },
            on_state,
        )
        .await;

        let all_servers = self.get_vpngate_servers().await.map_err(|e| e)?;
        let ranked = rank_servers(&all_servers, &settings.country);

        let skipped: Vec<String> = {
            let mut guard = self.inner.lock().await;
            if !rotate_server {
                guard.tried_hosts.clear();
            }
            guard.tried_hosts.clone()
        };

        let mut candidates: Vec<VpnGateServer> = ranked
            .iter()
            .filter(|s| !skipped.contains(&s.hostname))
            .cloned()
            .collect();

        if candidates.is_empty() {
            self.inner.lock().await.tried_hosts.clear();
            candidates = ranked;
        }

        let max_attempts = candidates.len().min(3);
        let mut last_err = "Nenhum servidor gratuito respondeu.".to_string();

        for (idx, server) in candidates.into_iter().take(max_attempts).enumerate() {
            self.inner.lock().await.tried_hosts.push(server.hostname.clone());

            self.set_state(
                TunnelState::Connecting {
                    step: format!(
                        "Conectando em {} ({}) [tentativa {}/{}]...",
                        server.hostname,
                        server.country_short,
                        idx + 1,
                        max_attempts
                    ),
                },
                on_state,
            )
            .await;

            let port = pick_free_loopback_port()
                .map_err(|e| format!("Falha ao alocar porta local: {e}"))?;

            let cfg = match settings.transport {
                TransportMode::Proxy => build_singbox_config(SingboxMode::OpenVpnProxy {
                    listen_port: port,
                    ovpn: &server.openvpn,
                }),
                TransportMode::Tun => {
                    let peer_ip = resolve_peer_ip(&server.openvpn.server)
                        .await
                        .unwrap_or_else(|_| server.ip.clone());
                    build_singbox_config(SingboxMode::OpenVpnTun {
                        ovpn: &server.openvpn,
                        resolved_peer_ip: &peer_ip,
                        probe_port: Some(port),
                    })
                }
            };

            match self
                .launch_and_verify(
                    singbox,
                    binaries_dir,
                    runtime_dir,
                    &cfg,
                    port,
                    settings.mode,
                    settings.transport,
                    &server.hostname,
                )
                .await
            {
                Ok(connected) => {
                    self.set_state(connected.clone(), on_state).await;
                    return Ok(connected);
                }
                Err(err) => {
                    last_err = err;
                }
            }
        }

        let err_state = TunnelState::Error {
            message: last_err.clone(),
        };
        self.set_state(err_state, on_state).await;
        Err(last_err)
    }

    async fn connect_wireguard<F>(
        &self,
        settings: &AppSettings,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        on_state: &F,
    ) -> Result<TunnelState, String>
    where
        F: Fn(TunnelState),
    {
        let raw = settings
            .wireguard_conf_raw
            .as_deref()
            .ok_or_else(|| "Importe primeiro um arquivo .conf WireGuard (ex.: Proton VPN Free).".to_string())?;

        let wg = parse_wireguard_conf(raw).map_err(|e| e.to_string())?;
        let label = settings
            .wireguard_label
            .clone()
            .unwrap_or_else(|| wg.endpoint_host.clone());

        self.set_state(
            TunnelState::Connecting {
                step: format!("Iniciando túnel WireGuard ({label})..."),
            },
            on_state,
        )
        .await;

        let port = pick_free_loopback_port()
            .map_err(|e| format!("Falha ao alocar porta local: {e}"))?;

        let cfg = match settings.transport {
            TransportMode::Proxy => build_singbox_config(SingboxMode::WireGuardProxy {
                listen_port: port,
                wg: &wg,
            }),
            TransportMode::Tun => {
                let peer_ip = resolve_peer_ip(&wg.endpoint_host).await?;
                build_singbox_config(SingboxMode::WireGuardTun {
                    wg: &wg,
                    resolved_peer_ip: &peer_ip,
                    probe_port: Some(port),
                })
            }
        };

        match self
            .launch_and_verify(
                singbox,
                binaries_dir,
                runtime_dir,
                &cfg,
                port,
                settings.mode,
                settings.transport,
                &label,
            )
            .await
        {
            Ok(connected) => {
                self.set_state(connected.clone(), on_state).await;
                Ok(connected)
            }
            Err(err) => {
                let err_state = TunnelState::Error {
                    message: err.clone(),
                };
                self.set_state(err_state, on_state).await;
                Err(err)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_and_verify(
        &self,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        cfg: &serde_json::Value,
        probe_port: u16,
        mode: TunnelMode,
        transport: TransportMode,
        server_name: &str,
    ) -> Result<TunnelState, String> {
        let cfg_path = runtime_dir.join("config.json");
        let cfg_text = serde_json::to_string_pretty(cfg)
            .map_err(|e| format!("Falha ao serializar config sing-box: {e}"))?;
        std::fs::write(&cfg_path, cfg_text)
            .map_err(|e| format!("Falha ao salvar config.json: {e}"))?;

        let check = Command::new(singbox)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Falha ao validar config no sing-box: {e}"))?;
        if !check.status.success() {
            let stderr = String::from_utf8_lossy(&check.stderr);
            return Err(format!("Configuração rejeitada pelo sing-box: {}", stderr.trim()));
        }

        let mut active = match transport {
            TransportMode::Proxy => spawn_direct_singbox(singbox, binaries_dir, &cfg_path)?,
            TransportMode::Tun => spawn_elevated_tun_singbox(singbox, binaries_dir, runtime_dir, &cfg_path)?,
        };

        // Wait for local loopback port to accept connections
        let mut ready = false;
        for _ in 0..25 {
            if active.has_exited() {
                active.terminate();
                return Err("O túnel encerrou antes de concluir a conexão.".to_string());
            }
            if TcpStream::connect(("127.0.0.1", probe_port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        if !ready {
            active.terminate();
            return Err("Tempo esgotado aguardando o túnel iniciar.".to_string());
        }

        // Give OpenVPN/WireGuard handshake a brief moment before probing
        tokio::time::sleep(Duration::from_millis(1200)).await;

        match verify_exit_ip_via_socks5(probe_port).await {
            Ok((ip_res, latency_ms)) => {
                let proxy_port = match transport {
                    TransportMode::Proxy => Some(probe_port),
                    TransportMode::Tun => None,
                };
                let state = TunnelState::Connected {
                    exit_ip: ip_res.ip,
                    country: ip_res.country,
                    server_name: server_name.to_string(),
                    latency_ms,
                    mode,
                    transport,
                    proxy_port,
                };
                let mut guard = self.inner.lock().await;
                guard.active = Some(active);
                Ok(state)
            }
            Err(err) => {
                active.terminate();
                Err(err)
            }
        }
    }
}

fn spawn_direct_singbox(
    singbox: &Path,
    binaries_dir: &Path,
    cfg_path: &Path,
) -> Result<ActiveProcess, String> {
    let job = KillOnCloseJob::new()
        .map_err(|e| format!("Falha ao criar Win32 Job Object: {e}"))?;
    let child = Command::new(singbox)
        .args(["run", "-c"])
        .arg(cfg_path)
        .current_dir(binaries_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Falha ao iniciar sing-box: {e}"))?;
    if let Err(e) = job.assign(&child) {
        return Err(format!("Falha ao vincular sing-box ao Job Object: {e}"));
    }
    Ok(ActiveProcess::Direct { child, _job: job })
}

fn spawn_elevated_tun_singbox(
    singbox: &Path,
    binaries_dir: &Path,
    runtime_dir: &Path,
    cfg_path: &Path,
) -> Result<ActiveProcess, String> {
    let stop_flag = runtime_dir.join("tun-stop.flag");
    let _ = std::fs::remove_file(&stop_flag);
    let runner_script = runtime_dir.join("tun-runner.ps1");
    let gui_pid = std::process::id();

    let script = format!(
        r#"$ErrorActionPreference = "Stop"
$GuiPid = {gui_pid}
$StopFlag = "{stop}"
$Singbox = "{singbox}"
$Cfg = "{cfg}"
$WorkDir = "{workdir}"
$Proc = Start-Process -FilePath $Singbox -ArgumentList @("run", "-c", $Cfg) -WorkingDirectory $WorkDir -PassThru -WindowStyle Hidden
try {{
    while (-not $Proc.HasExited) {{
        if (Test-Path $StopFlag) {{ break }}
        if (-not (Get-Process -Id $GuiPid -ErrorAction SilentlyContinue)) {{ break }}
        Start-Sleep -Milliseconds 500
    }}
}} finally {{
    if ($Proc -and -not $Proc.HasExited) {{
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }}
    Remove-Item -Path $StopFlag -Force -ErrorAction SilentlyContinue
}}
"#,
        stop = stop_flag.display(),
        singbox = singbox.display(),
        cfg = cfg_path.display(),
        workdir = binaries_dir.display(),
    );

    std::fs::write(&runner_script, script)
        .map_err(|e| format!("Falha ao preparar script TUN elevado: {e}"))?;

    let verb = to_wide_null("runas");
    let file = to_wide_null("powershell.exe");
    let params_str = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"",
        runner_script.display()
    );
    let params = to_wide_null(&params_str);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 0; // SW_HIDE

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err(
            "Permissão de administrador cancelada. Use o modo Proxy Leve para conectar sem administrador."
                .to_string(),
        );
    }
    if !sei.hProcess.is_null() {
        unsafe { CloseHandle(sei.hProcess) };
    }

    Ok(ActiveProcess::ElevatedTun { stop_flag })
}

async fn resolve_peer_ip(host: &str) -> Result<String, String> {
    if host.parse::<IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    let addrs = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| format!("Não foi possível resolver o endereço do servidor '{host}': {e}"))?;
    let mut fallback: Option<IpAddr> = None;
    for addr in addrs {
        let ip = addr.ip();
        if ip.is_ipv4() {
            return Ok(ip.to_string());
        }
        if fallback.is_none() {
            fallback = Some(ip);
        }
    }
    fallback
        .map(|ip| ip.to_string())
        .ok_or_else(|| format!("Nenhum IP encontrado para o servidor '{host}'."))
}

async fn verify_exit_ip_via_socks5(socks_port: u16) -> Result<(IpCheckResult, u64), String> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}"))
        .map_err(|e| format!("Falha ao configurar proxy SOCKS5 local: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(Duration::from_secs(12))
        .user_agent("discord-tunnel/0.1")
        .build()
        .map_err(|e| format!("Falha ao criar cliente de verificação: {e}"))?;

    let endpoints = ["https://ipinfo.io/json", "https://api.country.is/"];
    let mut last_err = "Sem resposta do servidor de verificação de IP.".to_string();

    for url in endpoints {
        let start = Instant::now();
        match client.get(url).send().await {
            Ok(resp) => match resp.text().await {
                Ok(body) => match parse_and_validate_exit_ip(&body) {
                    Ok(res) => return Ok((res, start.elapsed().as_millis() as u64)),
                    Err(e) => return Err(e),
                },
                Err(e) => last_err = format!("Falha ao ler resposta de IP: {e}"),
            },
            Err(e) => last_err = format!("O túnel não respondeu ao teste de conexão: {e}"),
        }
    }

    Err(last_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_brazilian_exit_ip_and_accepts_foreign_ip() {
        let br = r#"{"ip":"200.1.2.3","country":"BR"}"#;
        let err = parse_and_validate_exit_ip(br).unwrap_err();
        assert!(err.contains("Brasil"));

        let br_lower = r#"{"ip":"200.1.2.3","country":"br"}"#;
        assert!(parse_and_validate_exit_ip(br_lower).is_err());

        let us = r#"{"ip":"104.28.1.2","country":"US"}"#;
        let ok = parse_and_validate_exit_ip(us).expect("foreign IP must pass");
        assert_eq!(ok.country, "US");
        assert_eq!(ok.ip, "104.28.1.2");

        assert!(parse_and_validate_exit_ip("{}").is_err());
    }

    #[test]
    fn picks_available_loopback_port() {
        let port = pick_free_loopback_port().expect("free port");
        assert!(port >= 1024);
    }

    #[test]
    fn tunnel_state_serializes_with_expected_camel_case_contract() {
        let state = TunnelState::Connected {
            exit_ip: "186.22.54.113".to_string(),
            country: "AR".to_string(),
            server_name: "vpn295622396".to_string(),
            latency_ms: 42,
            mode: TunnelMode::Quick,
            transport: TransportMode::Proxy,
            proxy_port: Some(10808),
        };
        let v = serde_json::to_value(&state).unwrap();
        assert_eq!(v["status"], "connected");
        assert_eq!(v["exitIp"], "186.22.54.113");
        assert_eq!(v["country"], "AR");
        assert_eq!(v["serverName"], "vpn295622396");
        assert_eq!(v["latencyMs"], 42);
        assert_eq!(v["mode"], "quick");
        assert_eq!(v["transport"], "proxy");
        assert_eq!(v["proxyPort"], 10808);
    }
}
