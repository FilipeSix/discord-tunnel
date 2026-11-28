use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::net::{IpAddr, TcpListener};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickServerSummary {
    pub hostname: String,
    pub ip: String,
    pub country_short: String,
    pub country_long: String,
    pub speed_mbps: u64,
    pub ping_ms: u32,
    pub protocol: String,
}

impl From<&VpnGateServer> for QuickServerSummary {
    fn from(s: &VpnGateServer) -> Self {
        Self {
            hostname: s.hostname.clone(),
            ip: s.ip.clone(),
            country_short: s.country_short.clone(),
            country_long: s.country_long.clone(),
            speed_mbps: s.speed_bps / 1_000_000,
            ping_ms: s.ping_ms,
            protocol: s.openvpn.network.to_ascii_uppercase(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpCheckResult {
    pub ip: String,
    pub country: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitIpError {
    BrazilIp(String),
    InvalidResponse(String),
}

impl ExitIpError {
    pub fn into_message(self) -> String {
        match self {
            ExitIpError::BrazilIp(m) | ExitIpError::InvalidResponse(m) => m,
        }
    }
}

#[derive(Deserialize)]
struct RawIpResponse {
    ip: Option<String>,
    country: Option<String>,
}

pub fn classify_exit_ip_response(json_body: &str) -> Result<IpCheckResult, ExitIpError> {
    let parsed: RawIpResponse = serde_json::from_str(json_body).map_err(|_| {
        ExitIpError::InvalidResponse("Resposta inválida ao verificar o IP de saída.".to_string())
    })?;
    let ip = parsed.ip.unwrap_or_default().trim().to_string();
    let country = parsed
        .country
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();

    if ip.is_empty() || country.is_empty() {
        return Err(ExitIpError::InvalidResponse(
            "Não foi possível identificar o IP ou país de saída do túnel.".to_string(),
        ));
    }
    if country == "BR" {
        return Err(ExitIpError::BrazilIp(
            "O servidor retornou um IP do Brasil (BR). Tente trocar de servidor ou país."
                .to_string(),
        ));
    }

    Ok(IpCheckResult { ip, country })
}

pub fn parse_and_validate_exit_ip(json_body: &str) -> Result<IpCheckResult, String> {
    classify_exit_ip_response(json_body).map_err(ExitIpError::into_message)
}

pub fn pick_free_loopback_port() -> io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

pub fn read_tail_lines(path: &Path, max_lines: usize) -> Vec<String> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.trim_end().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() <= max_lines {
        lines
    } else {
        lines[lines.len() - max_lines..].to_vec()
    }
}

pub fn select_quick_candidates(
    ranked: &[VpnGateServer],
    skipped: &[String],
    preferred_hostname: Option<&str>,
) -> Vec<VpnGateServer> {
    let mut out = Vec::new();
    if let Some(pref) = preferred_hostname {
        if let Some(found) = ranked.iter().find(|s| s.hostname == pref) {
            out.push(found.clone());
        }
    }
    for s in ranked {
        if preferred_hostname == Some(s.hostname.as_str()) {
            continue;
        }
        if !skipped.contains(&s.hostname) {
            out.push(s.clone());
        }
    }
    if out.is_empty() {
        ranked.to_vec()
    } else {
        out
    }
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

fn ps_single_quoted(path: &Path) -> String {
    let raw = path.to_string_lossy();
    format!("'{}'", raw.replace('\'', "''"))
}

pub fn build_tun_runner_script(
    gui_pid: u32,
    stop_flag: &Path,
    singbox: &Path,
    cfg_path: &Path,
    workdir: &Path,
    log_path: &Path,
) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$GuiPid = {gui_pid}
$StopFlag = {stop}
$Singbox = {singbox}
$Cfg = {cfg}
$WorkDir = {workdir}
$LogFile = {log_file}
$QuotedCfg = '"' + $Cfg.Replace('"', '\"') + '"'
$Proc = Start-Process -FilePath $Singbox -ArgumentList @('run', '-c', $QuotedCfg) -WorkingDirectory $WorkDir -RedirectStandardError $LogFile -PassThru -WindowStyle Hidden
try {{
    while (-not $Proc.HasExited) {{
        if (Test-Path -LiteralPath $StopFlag) {{ break }}
        if (-not (Get-Process -Id $GuiPid -ErrorAction SilentlyContinue)) {{ break }}
        Start-Sleep -Milliseconds 300
    }}
}} finally {{
    if ($Proc -and -not $Proc.HasExited) {{
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
    }}
    Remove-Item -LiteralPath $StopFlag -Force -ErrorAction SilentlyContinue
}}
"#,
        stop = ps_single_quoted(stop_flag),
        singbox = ps_single_quoted(singbox),
        cfg = ps_single_quoted(cfg_path),
        workdir = ps_single_quoted(workdir),
        log_file = ps_single_quoted(log_path),
    )
}

struct OwnedWinHandle(HANDLE);

unsafe impl Send for OwnedWinHandle {}
unsafe impl Sync for OwnedWinHandle {}

impl OwnedWinHandle {
    fn is_signaled(&self) -> bool {
        if self.0.is_null() {
            return true;
        }
        unsafe { WaitForSingleObject(self.0, 0) == WAIT_OBJECT_0 }
    }

    fn wait_ms(&self, ms: u32) {
        if !self.0.is_null() {
            unsafe {
                WaitForSingleObject(self.0, ms);
            }
        }
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

enum ActiveProcess {
    Direct {
        child: Child,
        _job: KillOnCloseJob,
        session_files: Vec<PathBuf>,
    },
    ElevatedTun {
        stop_flag: PathBuf,
        process_handle: OwnedWinHandle,
        session_files: Vec<PathBuf>,
    },
}

impl ActiveProcess {
    fn terminate(&mut self) {
        match self {
            ActiveProcess::Direct {
                child,
                session_files,
                ..
            } => {
                let _ = child.kill();
                let _ = child.wait();
                for f in session_files.drain(..) {
                    let _ = std::fs::remove_file(f);
                }
            }
            ActiveProcess::ElevatedTun {
                stop_flag,
                process_handle,
                session_files,
            } => {
                let _ = std::fs::write(&*stop_flag, b"stop");
                process_handle.wait_ms(4000);
                let _ = std::fs::remove_file(&*stop_flag);
                for f in session_files.drain(..) {
                    let _ = std::fs::remove_file(f);
                }
            }
        }
    }

    fn has_exited(&mut self) -> bool {
        match self {
            ActiveProcess::Direct { child, .. } => child.try_wait().ok().flatten().is_some(),
            ActiveProcess::ElevatedTun { process_handle, .. } => process_handle.is_signaled(),
        }
    }
}

struct TunnelInner {
    state: TunnelState,
    active: Option<ActiveProcess>,
    cached_vpngate: Option<(Instant, Vec<VpnGateServer>)>,
    tried_hosts: Vec<String>,
    last_log_path: Option<PathBuf>,
}

#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<Mutex<TunnelInner>>,
    op_lock: Arc<Mutex<()>>,
    generation: Arc<AtomicU64>,
}

impl Default for TunnelManager {
    fn default() -> Self {
        Self::new()
    }
}

fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut parts = vec![err.to_string()];
    let mut cur = err.source();
    while let Some(src) = cur {
        parts.push(src.to_string());
        cur = src.source();
    }
    parts.join(" -> ")
}

async fn measure_tcp_ping_ms(host: &str, port: u16) -> Option<u64> {
    let start = Instant::now();
    let res = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await;
    match res {
        Ok(Ok(_stream)) => Some(start.elapsed().as_millis().max(1) as u64),
        _ => None,
    }
}

fn cleanup_old_logs(runtime_dir: &Path, keep: &Path) {
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep {
            continue;
        }
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.starts_with("singbox-") && name.ends_with(".log") {
                let _ = std::fs::remove_file(path);
            }
        }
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
                last_log_path: None,
            })),
            op_lock: Arc::new(Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
        }
    }

    pub async fn state(&self) -> TunnelState {
        self.inner.lock().await.state.clone()
    }

    pub async fn recent_logs(&self, max_lines: usize) -> Vec<String> {
        let log_path = self.inner.lock().await.last_log_path.clone();
        match log_path {
            Some(path) => read_tail_lines(&path, max_lines),
            None => Vec::new(),
        }
    }

    pub async fn list_quick_servers(
        &self,
        preferred_country: &str,
    ) -> Result<Vec<QuickServerSummary>, String> {
        let servers = self.get_vpngate_servers().await?;
        let ranked = rank_servers(&servers, preferred_country);
        Ok(ranked.iter().take(12).map(QuickServerSummary::from).collect())
    }

    pub async fn disconnect(&self) -> TunnelState {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let _op = self.op_lock.lock().await;
        let active = {
            let mut guard = self.inner.lock().await;
            guard.state = TunnelState::Disconnected;
            guard.active.take()
        };
        if let Some(mut proc) = active {
            let _ = tokio::task::spawn_blocking(move || proc.terminate()).await;
        }
        TunnelState::Disconnected
    }

    pub fn disconnect_blocking(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let mut guard = self.inner.blocking_lock();
        if let Some(mut active) = guard.active.take() {
            active.terminate();
        }
        guard.state = TunnelState::Disconnected;
    }

    async fn set_state(
        &self,
        state: TunnelState,
        on_state: &Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) {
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
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(35))
            .user_agent("discord-tunnel/0.1")
            .build()
            .map_err(|e| format!("Falha ao preparar cliente HTTP: {e}"))?;

        let mut last_err = String::new();
        let mut body_opt = None;
        for _ in 0..2 {
            match client.get(VPNGATE_API_URL).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok_resp) => match ok_resp.text().await {
                        Ok(text) => {
                            body_opt = Some(text);
                            break;
                        }
                        Err(e) => {
                            last_err = format!(
                                "Falha ao ler lista do VPNGate: {}",
                                format_error_chain(&e)
                            );
                        }
                    },
                    Err(e) => {
                        last_err = format!("Erro na API do VPNGate: {}", format_error_chain(&e));
                    }
                },
                Err(e) => {
                    last_err = format!(
                        "Não foi possível consultar servidores gratuitos (VPNGate): {}",
                        format_error_chain(&e)
                    );
                }
            }
        }
        let body = body_opt.ok_or(last_err)?;

        let servers = parse_vpngate_csv(&body);
        if servers.is_empty() {
            return Err(
                "Nenhum servidor gratuito fora do Brasil disponível no VPNGate agora.".to_string(),
            );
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
        preferred_hostname: Option<String>,
        on_state: F,
    ) -> Result<TunnelState, String>
    where
        F: Fn(TunnelState) + Send + Sync + 'static,
    {
        let on_state: Arc<dyn Fn(TunnelState) + Send + Sync> = Arc::new(on_state);
        self.connect_with_callback(
            settings,
            binaries_dir,
            runtime_dir,
            rotate_server,
            preferred_hostname,
            on_state,
        )
        .await
    }

    async fn connect_with_callback(
        &self,
        settings: &AppSettings,
        binaries_dir: &Path,
        runtime_dir: &Path,
        rotate_server: bool,
        preferred_hostname: Option<String>,
        on_state: Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) -> Result<TunnelState, String> {
        let gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let _op = self.op_lock.lock().await;

        let prev = self.inner.lock().await.active.take();
        if let Some(mut proc) = prev {
            let _ = tokio::task::spawn_blocking(move || proc.terminate()).await;
        }

        let result = self
            .connect_locked(
                settings,
                binaries_dir,
                runtime_dir,
                rotate_server,
                preferred_hostname.as_deref(),
                gen,
                &on_state,
            )
            .await;

        match result {
            Ok(connected) => {
                self.spawn_exit_watcher(
                    gen,
                    settings.clone(),
                    binaries_dir.to_path_buf(),
                    runtime_dir.to_path_buf(),
                    Arc::clone(&on_state),
                );
                Ok(connected)
            }
            Err(err) => {
                if self.generation.load(Ordering::SeqCst) == gen {
                    self.set_state(
                        TunnelState::Error {
                            message: err.clone(),
                        },
                        &on_state,
                    )
                    .await;
                }
                Err(err)
            }
        }
    }

    fn spawn_exit_watcher(
        &self,
        gen: u64,
        settings: AppSettings,
        binaries_dir: PathBuf,
        runtime_dir: PathBuf,
        on_state: Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) {
        let manager = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(2)).await;
                if manager.generation.load(Ordering::SeqCst) != gen {
                    break;
                }
                let mut guard = manager.inner.lock().await;
                if manager.generation.load(Ordering::SeqCst) != gen {
                    break;
                }
                let crashed = guard
                    .active
                    .as_mut()
                    .map(|p| p.has_exited())
                    .unwrap_or(false);
                if crashed {
                    if let Some(mut proc) = guard.active.take() {
                        proc.terminate();
                    }
                    if settings.auto_reconnect && settings.transport == TransportMode::Proxy {
                        let reconnecting = TunnelState::Connecting {
                            step: "Conexão caiu — reconectando automaticamente...".to_string(),
                        };
                        guard.state = reconnecting.clone();
                        drop(guard);
                        on_state(reconnecting);
                        let _ = manager
                            .connect_with_callback(
                                &settings,
                                &binaries_dir,
                                &runtime_dir,
                                true,
                                None,
                                Arc::clone(&on_state),
                            )
                            .await;
                    } else {
                        let err_state = TunnelState::Error {
                            message: "A conexão com o servidor caiu inesperadamente. Clique em Trocar servidor ou reconecte.".to_string(),
                        };
                        guard.state = err_state.clone();
                        drop(guard);
                        on_state(err_state);
                    }
                    break;
                }
            }
        });
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_locked(
        &self,
        settings: &AppSettings,
        binaries_dir: &Path,
        runtime_dir: &Path,
        rotate_server: bool,
        preferred_hostname: Option<&str>,
        gen: u64,
        on_state: &Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) -> Result<TunnelState, String> {
        std::fs::create_dir_all(runtime_dir)
            .map_err(|e| format!("Não foi possível criar pasta temporária: {e}"))?;

        let singbox = find_singbox_binary(binaries_dir)?;

        match settings.mode {
            TunnelMode::Quick => {
                self.connect_quick(
                    settings,
                    &singbox,
                    binaries_dir,
                    runtime_dir,
                    rotate_server,
                    preferred_hostname,
                    gen,
                    on_state,
                )
                .await
            }
            TunnelMode::WireGuard => {
                self.connect_wireguard(settings, &singbox, binaries_dir, runtime_dir, gen, on_state)
                    .await
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_quick(
        &self,
        settings: &AppSettings,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        rotate_server: bool,
        preferred_hostname: Option<&str>,
        gen: u64,
        on_state: &Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) -> Result<TunnelState, String> {
        self.set_state(
            TunnelState::Connecting {
                step: "Buscando servidores gratuitos fora do Brasil...".to_string(),
            },
            on_state,
        )
        .await;

        let all_servers = self.get_vpngate_servers().await?;
        let ranked = rank_servers(&all_servers, &settings.country);

        let skipped: Vec<String> = {
            let mut guard = self.inner.lock().await;
            if !rotate_server && preferred_hostname.is_none() {
                guard.tried_hosts.clear();
            }
            guard.tried_hosts.clone()
        };

        let mut candidates = select_quick_candidates(&ranked, &skipped, preferred_hostname);
        if candidates.is_empty() {
            self.inner.lock().await.tried_hosts.clear();
            candidates = ranked;
        }

        let attempt_cap = match settings.transport {
            TransportMode::Proxy => 3,
            TransportMode::Tun => 1,
        };
        let max_attempts = candidates.len().min(attempt_cap);
        let mut last_err = "Nenhum servidor gratuito respondeu.".to_string();

        for (idx, server) in candidates.into_iter().take(max_attempts).enumerate() {
            if self.generation.load(Ordering::SeqCst) != gen {
                return Err("Conexão cancelada.".to_string());
            }
            self.inner
                .lock()
                .await
                .tried_hosts
                .push(server.hostname.clone());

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
                    (&server.openvpn.server, server.openvpn.server_port),
                    Some(server.ping_ms as u64),
                    gen,
                    idx,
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

        Err(last_err)
    }

    async fn connect_wireguard(
        &self,
        settings: &AppSettings,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        gen: u64,
        on_state: &Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) -> Result<TunnelState, String> {
        let raw = settings.wireguard_conf_raw.as_deref().ok_or_else(|| {
            "Importe primeiro um arquivo .conf WireGuard (ex.: Proton VPN Free).".to_string()
        })?;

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

        let connected = self
            .launch_and_verify(
                singbox,
                binaries_dir,
                runtime_dir,
                &cfg,
                port,
                settings.mode,
                settings.transport,
                &label,
                (&wg.endpoint_host, wg.endpoint_port),
                None,
                gen,
                0,
            )
            .await?;

        self.set_state(connected.clone(), on_state).await;
        Ok(connected)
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
        ping_target: (&str, u16),
        reported_ping_ms: Option<u64>,
        gen: u64,
        attempt: usize,
    ) -> Result<TunnelState, String> {
        let session_id = format!("{gen}-{attempt}");
        let cfg_path = runtime_dir.join(format!("config-{session_id}.json"));
        let log_path = runtime_dir.join(format!("singbox-{session_id}.log"));
        cleanup_old_logs(runtime_dir, &log_path);
        self.inner.lock().await.last_log_path = Some(log_path.clone());

        let cfg_text = serde_json::to_string_pretty(cfg)
            .map_err(|e| format!("Falha ao serializar config sing-box: {e}"))?;
        std::fs::write(&cfg_path, cfg_text)
            .map_err(|e| format!("Falha ao salvar configuração temporária: {e}"))?;

        let check = Command::new(singbox)
            .args(["check", "-c"])
            .arg(&cfg_path)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|e| format!("Falha ao validar config no sing-box: {e}"))?;
        if !check.status.success() {
            let _ = std::fs::remove_file(&cfg_path);
            let stderr = String::from_utf8_lossy(&check.stderr);
            return Err(format!(
                "Configuração rejeitada pelo sing-box: {}",
                stderr.trim()
            ));
        }

        let mut active = match transport {
            TransportMode::Proxy => {
                spawn_direct_singbox(singbox, binaries_dir, &cfg_path, &log_path)?
            }
            TransportMode::Tun => spawn_elevated_tun_singbox(
                singbox,
                binaries_dir,
                runtime_dir,
                &cfg_path,
                &log_path,
                &session_id,
            )?,
        };

        let mut ready = false;
        for _ in 0..25 {
            if self.generation.load(Ordering::SeqCst) != gen {
                active.terminate();
                return Err("Conexão cancelada.".to_string());
            }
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

        tokio::time::sleep(Duration::from_millis(1200)).await;

        if self.generation.load(Ordering::SeqCst) != gen {
            active.terminate();
            return Err("Conexão cancelada.".to_string());
        }

        match verify_exit_ip_via_socks5(probe_port).await {
            Ok((ip_res, http_latency_ms)) => {
                if self.generation.load(Ordering::SeqCst) != gen {
                    active.terminate();
                    return Err("Conexão cancelada.".to_string());
                }
                // Measure real TCP RTT to the VPN node (or use probe RTT / server ping)
                let real_latency_ms = measure_tcp_ping_ms(ping_target.0, ping_target.1)
                    .await
                    .or(reported_ping_ms.filter(|&p| p > 0 && p < 900))
                    .unwrap_or(http_latency_ms);

                let proxy_port = match transport {
                    TransportMode::Proxy => Some(probe_port),
                    TransportMode::Tun => None,
                };
                let state = TunnelState::Connected {
                    exit_ip: ip_res.ip,
                    country: ip_res.country,
                    server_name: server_name.to_string(),
                    latency_ms: real_latency_ms,
                    mode,
                    transport,
                    proxy_port,
                };
                let mut guard = self.inner.lock().await;
                if let Some(mut stale) = guard.active.replace(active) {
                    stale.terminate();
                }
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
    log_path: &Path,
) -> Result<ActiveProcess, String> {
    let job = KillOnCloseJob::new().map_err(|e| format!("Falha ao criar Win32 Job Object: {e}"))?;
    let stderr_stdio = File::create(log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut child = Command::new(singbox)
        .args(["run", "-c"])
        .arg(cfg_path)
        .current_dir(binaries_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_stdio)
        .spawn()
        .map_err(|e| format!("Falha ao iniciar sing-box: {e}"))?;
    if let Err(e) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("Falha ao vincular sing-box ao Job Object: {e}"));
    }
    Ok(ActiveProcess::Direct {
        child,
        _job: job,
        session_files: vec![cfg_path.to_path_buf()],
    })
}

fn spawn_elevated_tun_singbox(
    singbox: &Path,
    binaries_dir: &Path,
    runtime_dir: &Path,
    cfg_path: &Path,
    log_path: &Path,
    session_id: &str,
) -> Result<ActiveProcess, String> {
    let stop_flag = runtime_dir.join(format!("tun-stop-{session_id}.flag"));
    let _ = std::fs::remove_file(&stop_flag);
    let runner_script = runtime_dir.join(format!("tun-runner-{session_id}.ps1"));
    let gui_pid = std::process::id();

    let script = build_tun_runner_script(
        gui_pid,
        &stop_flag,
        singbox,
        cfg_path,
        binaries_dir,
        log_path,
    );
    std::fs::write(&runner_script, script)
        .map_err(|e| format!("Falha ao preparar script TUN elevado: {e}"))?;

    let verb = to_wide_null("runas");
    let file = to_wide_null("powershell.exe");
    let escaped_script = runner_script.to_string_lossy().replace('"', "\\\"");
    let params_str = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{escaped_script}\""
    );
    let params = to_wide_null(&params_str);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.nShow = 0;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        let _ = std::fs::remove_file(&runner_script);
        let _ = std::fs::remove_file(cfg_path);
        return Err(
            "Permissão de administrador cancelada. Use o modo Proxy Leve para conectar sem administrador."
                .to_string(),
        );
    }

    Ok(ActiveProcess::ElevatedTun {
        stop_flag,
        process_handle: OwnedWinHandle(sei.hProcess),
        session_files: vec![cfg_path.to_path_buf(), runner_script],
    })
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
    let proxy = reqwest::Proxy::all(format!("http://127.0.0.1:{socks_port}"))
        .map_err(|e| format!("Falha ao configurar proxy local: {e}"))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(12))
        .user_agent("discord-tunnel/0.1")
        .build()
        .map_err(|e| format!("Falha ao criar cliente de verificação: {e}"))?;

    let endpoints = ["https://ipinfo.io/json", "https://api.country.is/"];
    let mut last_err = "Sem resposta do servidor de verificação de IP.".to_string();

    for round in 0..3 {
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        for url in endpoints {
            let start = Instant::now();
            match client.get(url).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        last_err = format!("Verificador de IP retornou HTTP {}.", resp.status());
                        continue;
                    }
                    match resp.text().await {
                        Ok(body) => match classify_exit_ip_response(&body) {
                            Ok(res) => return Ok((res, start.elapsed().as_millis() as u64)),
                            Err(ExitIpError::BrazilIp(msg)) => return Err(msg),
                            Err(ExitIpError::InvalidResponse(msg)) => last_err = msg,
                        },
                        Err(e) => {
                            last_err =
                                format!("Falha ao ler resposta de IP: {}", format_error_chain(&e));
                        }
                    }
                }
                Err(e) => {
                    last_err = format!(
                        "O túnel não respondeu ao teste de conexão: {}",
                        format_error_chain(&e)
                    );
                }
            }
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

    #[test]
    fn reads_tail_lines_from_log_file_and_handles_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let log_path = dir.path().join("singbox.log");
        assert!(read_tail_lines(&log_path, 50).is_empty());

        let content = (1..=10)
            .map(|i| format!("line-{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&log_path, content).unwrap();
        assert_eq!(
            read_tail_lines(&log_path, 3),
            vec!["line-8", "line-9", "line-10"]
        );
    }

    #[test]
    fn prioritizes_explicitly_selected_hostname_in_quick_candidates() {
        let make = |host: &str, cc: &str| VpnGateServer {
            hostname: host.to_string(),
            ip: "1.2.3.4".to_string(),
            ping_ms: 40,
            speed_bps: 100_000_000,
            country_long: cc.to_string(),
            country_short: cc.to_string(),
            openvpn: crate::vpngate::OpenVpnConfig {
                server: "1.2.3.4".to_string(),
                server_port: 443,
                network: "udp".to_string(),
                data_ciphers: vec!["AES-128-CBC".to_string()],
                auth: "SHA1".to_string(),
                ca_pem: String::new(),
                client_cert_pem: String::new(),
                client_key_pem: String::new(),
            },
        };
        let ranked = vec![make("ar-1", "AR"), make("us-2", "US"), make("jp-3", "JP")];
        let picked = select_quick_candidates(&ranked, &[], Some("us-2"));
        assert_eq!(picked[0].hostname, "us-2");

        let summary = QuickServerSummary::from(&ranked[1]);
        assert_eq!(summary.hostname, "us-2");
        assert_eq!(summary.speed_mbps, 100);
    }

    #[test]
    fn tun_runner_script_safely_escapes_spaces_quotes_and_dollar_injection() {
        let script = build_tun_runner_script(
            4321,
            Path::new(r"C:\Users\João Silva\O'Brien $(calc)\stop.flag"),
            Path::new(r"C:\Program Files\Discord Tunnel\sing-box.exe"),
            Path::new(r"C:\Users\João Silva\AppData\Roaming\config.json"),
            Path::new(r"C:\Program Files\Discord Tunnel"),
            Path::new(r"C:\Users\João Silva\AppData\Roaming\singbox.log"),
        );
        assert!(script.contains(r"$StopFlag = 'C:\Users\João Silva\O''Brien $(calc)\stop.flag'"));
        assert!(script.contains(r"$Cfg = 'C:\Users\João Silva\AppData\Roaming\config.json'"));
        assert!(script.contains(r"$LogFile = 'C:\Users\João Silva\AppData\Roaming\singbox.log'"));
        assert!(!script.contains(r#"@("run", "-c", $Cfg)"#));
        assert!(script.contains(r#"$QuotedCfg = '"' + $Cfg"#));
    }

    #[test]
    fn classifies_brazil_ip_separately_from_rate_limit_or_invalid_json() {
        assert!(matches!(
            classify_exit_ip_response(r#"{"ip":"200.1.2.3","country":"BR"}"#),
            Err(ExitIpError::BrazilIp(_))
        ));
        assert!(matches!(
            classify_exit_ip_response("<html>429 Too Many Requests</html>"),
            Err(ExitIpError::InvalidResponse(_))
        ));
    }

    #[tokio::test]
    async fn failed_connect_transitions_state_to_error_instead_of_staying_connecting() {
        let manager = TunnelManager::new();
        let dir = tempfile::tempdir().unwrap();
        let settings = AppSettings {
            mode: TunnelMode::WireGuard,
            wireguard_conf_raw: None,
            ..AppSettings::default()
        };
        let res = manager
            .connect(&settings, dir.path(), dir.path(), false, None, |_| {})
            .await;
        assert!(res.is_err());
        assert!(matches!(manager.state().await, TunnelState::Error { .. }));
    }

    #[tokio::test]
    async fn exit_watcher_detects_unexpected_sidecar_crash() {
        let manager = TunnelManager::new();
        let job = KillOnCloseJob::new().unwrap();
        let child = Command::new("cmd")
            .args(["/C", "exit 1"])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();

        let gen = manager.generation.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut guard = manager.inner.lock().await;
            guard.active = Some(ActiveProcess::Direct {
                child,
                _job: job,
                session_files: Vec::new(),
            });
            guard.state = TunnelState::Connected {
                exit_ip: "1.2.3.4".to_string(),
                country: "US".to_string(),
                server_name: "test".to_string(),
                latency_ms: 10,
                mode: TunnelMode::Quick,
                transport: TransportMode::Proxy,
                proxy_port: Some(10808),
            };
        }

        let observed = Arc::new(std::sync::Mutex::new(None::<TunnelState>));
        let obs_clone = Arc::clone(&observed);
        let dir = tempfile::tempdir().unwrap();
        let mut settings = AppSettings::default();
        settings.auto_reconnect = false;
        manager.spawn_exit_watcher(
            gen,
            settings,
            dir.path().to_path_buf(),
            dir.path().to_path_buf(),
            Arc::new(move |st| {
                *obs_clone.lock().unwrap() = Some(st);
            }),
        );

        tokio::time::sleep(Duration::from_millis(2400)).await;
        assert!(matches!(manager.state().await, TunnelState::Error { .. }));
        assert!(matches!(
            observed.lock().unwrap().as_ref(),
            Some(TunnelState::Error { .. })
        ));
    }

    #[tokio::test]
    #[ignore = "live network check against vpngate.net TLS"]
    async fn live_vpngate_fetch_succeeds_with_native_tls() {
        let manager = TunnelManager::new();
        let servers = manager
            .get_vpngate_servers()
            .await
            .expect("native-tls must connect to vpngate.net");
        assert!(!servers.is_empty());
    }

    #[tokio::test]
    #[ignore = "live E2E Quick Proxy connect + exit IP verification"]
    async fn live_quick_proxy_connect_and_disconnect() {
        let manager = TunnelManager::new();
        let bins = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries");
        let rt = tempfile::tempdir().unwrap();
        let settings = AppSettings::default();
        let state = manager
            .connect(&settings, &bins, rt.path(), false, None, |_| {})
            .await
            .expect("live quick proxy connect must succeed");
        println!("CONNECTED_STATE={state:?}");
        match state {
            TunnelState::Connected {
                country, exit_ip, ..
            } => {
                assert_ne!(country, "BR");
                assert!(!exit_ip.is_empty());
            }
            other => panic!("expected Connected, got {other:?}"),
        }
        assert_eq!(manager.disconnect().await, TunnelState::Disconnected);
    }
}
