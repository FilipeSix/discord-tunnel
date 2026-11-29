#[cfg(target_os = "linux")]
use crate::job_object::PlatformCommandExt;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
#[cfg(windows)]
use std::ffi::OsStr;
use std::io;
#[cfg(windows)]
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpListener};
#[cfg(windows)]
use std::os::windows::{ffi::OsStrExt, process::CommandExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

#[cfg(windows)]
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0},
    System::Threading::WaitForSingleObject,
    UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
};

use crate::diagnostics::{sanitize_logs, HealthSnapshot};
use crate::job_object::KillOnCloseJob;
use crate::quality::{now_secs, ProbeStats, ServerHistory};
use crate::session_secrets::unprotect as unprotect_secret;
use crate::settings::{AppSettings, TransportMode, TunnelMode};
use crate::singbox_config::ProbeConfig;
use crate::singbox_config::{build_singbox_config, SingboxMode};
#[cfg(windows)]
use crate::tun_helper::elevated_runtime_dir;
use crate::tun_protocol::TunEndpointPayload;
use crate::tun_protocol::TunHelperRequest;
use crate::vpngate::{is_public_unicast_ip, parse_vpngate_csv, VpnGateServer};
use crate::wireguard::parse_wireguard_conf;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const VPNGATE_API_URL: &str = "https://www.vpngate.net/api/iphone/";
const VPNGATE_CACHE_TTL: Duration = Duration::from_secs(180);
const MAX_VPNGATE_BYTES: usize = 4 * 1024 * 1024;
const MAX_GEOIP_BYTES: usize = 16 * 1024;

/// Only endpoint failures may rotate servers. Authorization, local setup and
/// cancellation must stop without opening another elevation prompt.
#[derive(Debug)]
enum AttemptError {
    NextServer(String),
    Stop(String),
}

impl From<String> for AttemptError {
    fn from(message: String) -> Self {
        Self::Stop(message)
    }
}

impl From<AttemptError> for String {
    fn from(error: AttemptError) -> Self {
        match error {
            AttemptError::NextServer(message) | AttemptError::Stop(message) => message,
        }
    }
}

async fn try_quick_candidates<S, T, C, F, Fut>(
    candidates: Vec<S>,
    cancelled: C,
    mut attempt: F,
) -> Result<T, String>
where
    C: Fn() -> bool,
    F: FnMut(usize, usize, S) -> Fut,
    Fut: std::future::Future<Output = Result<T, AttemptError>>,
{
    let max_attempts = candidates.len().min(3);
    let mut last_error = "Nenhum servidor gratuito respondeu.".to_string();
    for (index, candidate) in candidates.into_iter().take(max_attempts).enumerate() {
        if cancelled() {
            return Err("Conexão cancelada.".into());
        }
        match attempt(index, max_attempts, candidate).await {
            Ok(connected) => return Ok(connected),
            Err(AttemptError::NextServer(message)) => last_error = message,
            Err(AttemptError::Stop(message)) => return Err(message),
        }
    }
    Err(last_error)
}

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
    pub measured_latency_ms: Option<u64>,
    pub variation_ms: Option<u64>,
    pub failed_samples: u32,
    pub successful_samples: u32,
    pub successful_connections: u32,
    pub cooling_down: bool,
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
            measured_latency_ms: None,
            variation_ms: None,
            failed_samples: 0,
            successful_samples: 0,
            successful_connections: 0,
            cooling_down: false,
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

    let parsed_ip: IpAddr = ip.parse().map_err(|_| {
        ExitIpError::InvalidResponse(
            "IP de saída retornado pelo verificador é inválido.".to_string(),
        )
    })?;
    if !is_public_unicast_ip(parsed_ip) {
        return Err(ExitIpError::InvalidResponse(
            "O túnel retornou um IP não público.".to_string(),
        ));
    }
    if country.len() != 2 || !country.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(ExitIpError::InvalidResponse(
            "Código de país inválido na verificação de IP.".to_string(),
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

pub fn random_hex_token(num_bytes: usize) -> Result<String, String> {
    let mut buf = vec![0u8; num_bytes];
    getrandom::getrandom(&mut buf)
        .map_err(|e| format!("Falha ao gerar token aleatório seguro: {e}"))?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in buf {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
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

pub fn cleanup_stale_runtime_files(runtime_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(runtime_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let is_stale_config = name.starts_with("config-") && name.ends_with(".json");
            let is_legacy_script = (name.starts_with("tun-runner-") && name.ends_with(".ps1"))
                || (name.starts_with("tun-stop-") && name.ends_with(".flag"));
            if is_stale_config || is_legacy_script {
                let _ = std::fs::remove_file(path);
            }
        }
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

/// Spread new measurements across countries rather than spending every slot on
/// one region. The caller's measured ranking is retained within each pass.
fn candidate_shortlist(ranked: &[VpnGateServer], cap: usize) -> Vec<VpnGateServer> {
    let mut chosen = Vec::new();
    let mut countries = HashMap::<String, usize>::new();
    for server in ranked {
        let count = countries.entry(server.country_short.clone()).or_default();
        if *count < 2 && chosen.len() < cap {
            chosen.push(server.clone());
            *count += 1;
        }
    }
    for server in ranked {
        if chosen.len() == cap {
            break;
        }
        if !chosen.iter().any(|s| s.hostname == server.hostname) {
            chosen.push(server.clone());
        }
    }
    chosen
}

fn order_by_route_quality(
    candidates: &mut [VpnGateServer],
    measured: &HashMap<String, ProbeStats>,
    country: &str,
) {
    candidates.sort_by_key(|s| {
        let stats = measured
            .get(&s.hostname)
            .filter(|s| s.successful_samples >= 2);
        let score = stats
            .and_then(ProbeStats::score)
            .map(|score| score.saturating_add(if s.openvpn.network == "tcp" { 20 } else { 0 }))
            .unwrap_or(u64::MAX);
        (
            country != "AUTO" && !s.country_short.eq_ignore_ascii_case(country),
            score,
        )
    });
}

struct ProbeWorkspace(PathBuf);
impl Drop for ProbeWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0.join("singbox-0-0.log"));
        let _ = std::fs::remove_dir(&self.0);
    }
}

pub fn find_singbox_binary(binaries_dir: &Path) -> Result<PathBuf, String> {
    #[cfg(windows)]
    let candidates = [
        binaries_dir.join("sing-box-x86_64-pc-windows-msvc.exe"),
        binaries_dir.join("sing-box.exe"),
    ];
    #[cfg(target_os = "linux")]
    let candidates = [
        binaries_dir.join(format!(
            "discord-tunnel-sing-box-{}-unknown-linux-gnu",
            std::env::consts::ARCH
        )),
        binaries_dir.join("discord-tunnel-sing-box"),
        binaries_dir.join(format!(
            "sing-box-{}-unknown-linux-gnu",
            std::env::consts::ARCH
        )),
        binaries_dir.join("sing-box"),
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

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
struct OwnedWinHandle(HANDLE);

#[cfg(windows)]
unsafe impl Send for OwnedWinHandle {}
#[cfg(windows)]
unsafe impl Sync for OwnedWinHandle {}

#[cfg(windows)]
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

#[cfg(windows)]
impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CloseHandle(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

enum ActiveProcess {
    #[cfg(target_os = "linux")]
    LinuxTun(crate::tun_helper::Session),
    Direct {
        child: Child,
        _job: KillOnCloseJob,
        session_files: Vec<PathBuf>,
    },
    #[cfg(windows)]
    ElevatedTun {
        ctrl_stream: Option<std::net::TcpStream>,
        process_handle: OwnedWinHandle,
    },
}

impl Drop for ActiveProcess {
    fn drop(&mut self) {
        self.terminate();
    }
}

#[derive(Clone)]
struct HealthProbe {
    port: u16,
    auth: Option<(String, String)>,
}

impl ActiveProcess {
    fn terminate(&mut self) {
        match self {
            #[cfg(target_os = "linux")]
            ActiveProcess::LinuxTun(session) => session.stop(),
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
            #[cfg(windows)]
            ActiveProcess::ElevatedTun {
                ctrl_stream,
                process_handle,
            } => {
                if let Some(mut stream) = ctrl_stream.take() {
                    let _ = stream.write_all(b"STOP\n");
                    let _ = stream.flush();
                    let _ = stream.shutdown(std::net::Shutdown::Both);
                }
                process_handle.wait_ms(4000);
            }
        }
    }

    fn has_exited(&mut self) -> bool {
        match self {
            #[cfg(target_os = "linux")]
            ActiveProcess::LinuxTun(session) => session.exited(),
            ActiveProcess::Direct { child, .. } => child.try_wait().ok().flatten().is_some(),
            #[cfg(windows)]
            ActiveProcess::ElevatedTun { process_handle, .. } => process_handle.is_signaled(),
        }
    }
}

/// Do not start another privileged helper while the previous session might
/// still own its TUN interface or routing rules.
fn stop_failed_attempt(mut active: ActiveProcess, message: String) -> AttemptError {
    // Keep the connection operation locked until shutdown finishes. Detached
    // cleanup would let a cancelled click overlap a new privileged session.
    active.terminate();
    let stopped = active.has_exited();
    if stopped {
        AttemptError::NextServer(message)
    } else {
        AttemptError::Stop(format!(
            "{message} Não foi possível confirmar o encerramento do túnel anterior; a troca automática foi interrompida."
        ))
    }
}

struct TunnelInner {
    state: TunnelState,
    active: Option<ActiveProcess>,
    proxy_port: Option<u16>,
    cached_vpngate: Option<(Instant, Vec<VpnGateServer>)>,
    tried_hosts: Vec<String>,
    last_log_path: Option<PathBuf>,
    #[cfg(target_os = "linux")]
    last_tun_logs: Option<crate::tun_helper::Logs>,
    history: ServerHistory,
    measured: HashMap<String, (Instant, ProbeStats)>,
    route_measured: HashMap<String, (Instant, ProbeStats)>,
    network_hint: Option<IpAddr>,
    route_quality: ProbeStats,
    health_probe: Option<HealthProbe>,
    health: HealthSnapshot,
    events: Vec<String>,
}

#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<Mutex<TunnelInner>>,
    op_lock: Arc<Mutex<()>>,
    generation: Arc<AtomicU64>,
    auto_reconnect: Arc<AtomicBool>,
    history_path: Option<PathBuf>,
    health_interval: Duration,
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

async fn read_response_limited(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<String, String> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("Falha ao ler resposta HTTP: {}", format_error_chain(&e)))?
    {
        if buf.len() + chunk.len() > max_bytes {
            return Err(format!(
                "Resposta excedeu o limite seguro de {} KB.",
                max_bytes / 1024
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf).map_err(|_| "Resposta HTTP não é UTF-8 válido.".to_string())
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
        Self::from_history(None)
    }

    pub fn with_history_path(path: PathBuf) -> Self {
        Self::from_history(Some(path))
    }

    fn from_history(history_path: Option<PathBuf>) -> Self {
        let history = history_path
            .as_deref()
            .map(ServerHistory::load)
            .unwrap_or_default();
        Self {
            inner: Arc::new(Mutex::new(TunnelInner {
                state: TunnelState::Disconnected,
                active: None,
                proxy_port: None,
                cached_vpngate: None,
                tried_hosts: Vec::new(),
                last_log_path: None,
                #[cfg(target_os = "linux")]
                last_tun_logs: None,
                history,
                measured: HashMap::new(),
                route_measured: HashMap::new(),
                network_hint: crate::network_quality::network_hint(),
                route_quality: ProbeStats::default(),
                health_probe: None,
                health: HealthSnapshot::default(),
                events: Vec::new(),
            })),
            op_lock: Arc::new(Mutex::new(())),
            generation: Arc::new(AtomicU64::new(0)),
            auto_reconnect: Arc::new(AtomicBool::new(true)),
            history_path,
            health_interval: Duration::from_secs(30),
        }
    }

    pub fn set_auto_reconnect(&self, enabled: bool) {
        self.auto_reconnect.store(enabled, Ordering::SeqCst);
    }

    pub fn cancel_pending(&self) {
        self.generation.fetch_add(1, Ordering::SeqCst);
    }

    async fn cancelled(&self, gen: u64) {
        while self.generation.load(Ordering::SeqCst) == gen {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn record_quality(&self, host: &str, latency: Option<u64>) {
        let mut guard = self.inner.lock().await;
        guard.history.record(host, latency, now_secs());
        if let Some(path) = &self.history_path {
            if guard.history.save(path).is_err() {
                guard
                    .events
                    .push("Não foi possível salvar o histórico local de servidores.".into());
            }
        }
    }

    pub async fn health(&self) -> HealthSnapshot {
        self.inner.lock().await.health.clone()
    }

    pub async fn route_quality(&self) -> ProbeStats {
        self.inner.lock().await.route_quality.clone()
    }

    async fn refresh_network_hint(&self) {
        let hint = crate::network_quality::network_hint();
        self.observe_network_hint(hint).await;
    }

    async fn observe_network_hint(&self, hint: Option<IpAddr>) {
        let mut guard = self.inner.lock().await;
        if hint != guard.network_hint {
            guard.network_hint = hint;
            guard.measured.clear();
            guard.route_measured.clear();
            // Failures on the old access network must not blacklist a server.
            for record in guard.history.servers.values_mut() {
                record.consecutive_failures = 0;
                record.latency_ms = None;
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn compare_candidate_routes(
        &self,
        candidates: &mut [VpnGateServer],
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        country: &str,
        gen: u64,
    ) -> Result<(), String> {
        let mut tasks = tokio::task::JoinSet::new();
        let limit = Arc::new(tokio::sync::Semaphore::new(2));
        for (index, server) in candidates.iter().take(3).cloned().enumerate() {
            if self
                .inner
                .lock()
                .await
                .route_measured
                .get(&server.hostname)
                .is_some_and(|(at, stats)| {
                    at.elapsed() < VPNGATE_CACHE_TTL && stats.successful_samples >= 2
                })
            {
                continue;
            }
            let singbox = singbox.to_path_buf();
            let binaries = binaries_dir.to_path_buf();
            let runtime = runtime_dir.join(format!("candidate-probe-{gen}-{index}"));
            let limit = Arc::clone(&limit);
            tasks.spawn(async move {
                let _permit = limit.acquire_owned().await.ok()?;
                crate::private_fs::create_private_dir(&runtime).ok()?;
                let _workspace = ProbeWorkspace(runtime.clone());
                let probe = TunnelManager::new();
                let port = pick_free_loopback_port().ok()?;
                let peer = resolve_openvpn_peer(&server.openvpn).await.ok()?;
                let cfg = build_singbox_config(SingboxMode::OpenVpnProxy {
                    listen_port: port,
                    ovpn: &peer,
                });
                let result = tokio::time::timeout(
                    Duration::from_secs(14),
                    probe.launch_proxy_and_verify(
                        &singbox,
                        &binaries,
                        &runtime,
                        &cfg,
                        port,
                        TunnelMode::Quick,
                        &server.hostname,
                        (&server.openvpn.server, server.openvpn.server_port),
                        None,
                        0,
                        0,
                    ),
                )
                .await;
                let stats = probe.route_quality().await;
                probe.disconnect().await;
                match result {
                    Ok(Ok(_)) if stats.successful_samples >= 2 => Some((server.hostname, stats)),
                    _ => None,
                }
            });
        }
        let deadline = tokio::time::sleep(Duration::from_secs(20));
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                biased;
                _ = self.cancelled(gen) => {
                    tasks.shutdown().await;
                    return Err("Conexão cancelada.".into());
                },
                _ = &mut deadline => break,
                result = tasks.join_next() => match result {
                    Some(Ok(Some((host, stats)))) => {
                        self.inner.lock().await.route_measured.insert(host, (Instant::now(), stats));
                    }
                    Some(_) => {},
                    None => break,
                }
            }
        }
        // Await cancellation so all engines and scratch logs are gone before TUN starts.
        tasks.shutdown().await;
        let guard = self.inner.lock().await;
        let measured = guard
            .route_measured
            .iter()
            .filter(|(_, (at, _))| at.elapsed() < VPNGATE_CACHE_TTL)
            .map(|(host, (_, stats))| (host.clone(), stats.clone()))
            .collect();
        order_by_route_quality(candidates, &measured, country);
        Ok(())
    }

    pub async fn diagnostic_lines(&self) -> Vec<String> {
        let guard = self.inner.lock().await;
        let mut lines = vec![
            format!("Discord Tunnel {}", env!("CARGO_PKG_VERSION")),
            format!("Conexão: {}", guard.health.message),
        ];
        lines.extend(guard.events.clone());
        drop(guard);
        lines.extend(self.recent_logs(120).await);
        sanitize_logs(lines)
    }

    pub async fn state(&self) -> TunnelState {
        self.inner.lock().await.state.clone()
    }

    async fn connection_port(&self, transport: TransportMode) -> Result<u16, String> {
        let mut guard = self.inner.lock().await;
        if transport == TransportMode::Proxy {
            // Discord keeps its --proxy-server argument across automatic reconnects.
            // Keep the local endpoint stable until the user explicitly disconnects.
            if let Some(port) = guard.proxy_port {
                return Ok(port);
            }
        }
        let port =
            pick_free_loopback_port().map_err(|e| format!("Falha ao alocar porta local: {e}"))?;
        if transport == TransportMode::Proxy {
            guard.proxy_port = Some(port);
        }
        Ok(port)
    }

    pub async fn recent_logs(&self, max_lines: usize) -> Vec<String> {
        #[cfg(target_os = "linux")]
        if let Some(logs) = self.inner.lock().await.last_tun_logs.clone() {
            return sanitize_logs(logs.snapshot(max_lines));
        }
        let log_path = self.inner.lock().await.last_log_path.clone();
        match log_path {
            Some(path) => sanitize_logs(read_tail_lines(&path, max_lines)),
            None => Vec::new(),
        }
    }

    pub async fn list_quick_servers(
        &self,
        preferred_country: &str,
    ) -> Result<Vec<QuickServerSummary>, String> {
        let servers = self.get_vpngate_servers().await?;
        let ranked = self.prepare_candidates(&servers, preferred_country).await;
        let guard = self.inner.lock().await;
        Ok(ranked
            .iter()
            .take(16)
            .map(|s| {
                let mut summary = QuickServerSummary::from(s);
                summary.measured_latency_ms = guard
                    .measured
                    .get(&s.hostname)
                    .filter(|(at, _)| at.elapsed() < VPNGATE_CACHE_TTL)
                    .and_then(|(_, stats)| stats.median_ms);
                if let Some((_, stats)) = guard.measured.get(&s.hostname) {
                    summary.variation_ms = stats.variation_ms;
                    summary.failed_samples = stats.failed_samples;
                    summary.successful_samples = stats.successful_samples;
                }
                summary.successful_connections = guard
                    .history
                    .servers
                    .get(&s.hostname)
                    .map(|r| r.successes)
                    .unwrap_or(0);
                summary.cooling_down = guard.history.cooling_down(&s.hostname, now_secs());
                summary
            })
            .collect())
    }

    pub async fn disconnect(&self) -> TunnelState {
        self.generation.fetch_add(1, Ordering::SeqCst);
        let _op = self.op_lock.lock().await;
        let active = {
            let mut guard = self.inner.lock().await;
            guard.state = TunnelState::Disconnected;
            guard.proxy_port = None;
            guard.health_probe = None;
            guard.health = HealthSnapshot::default();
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
        guard.proxy_port = None;
        guard.health_probe = None;
        guard.health = HealthSnapshot::default();
    }

    async fn set_state(
        &self,
        state: TunnelState,
        on_state: &Arc<dyn Fn(TunnelState) + Send + Sync>,
    ) {
        let mut guard = self.inner.lock().await;
        let description = match &state {
            TunnelState::Disconnected => "Desconectado".to_string(),
            TunnelState::Connecting { step } => step.clone(),
            TunnelState::Connected {
                country,
                server_name,
                ..
            } => format!("Conectado: {server_name} ({country})"),
            TunnelState::Error { message } => message.clone(),
        };
        guard.events.push(format!("[{}] {description}", now_secs()));
        if guard.events.len() > 100 {
            guard.events.remove(0);
        }
        guard.state = state.clone();
        drop(guard);
        on_state(state);
    }

    async fn prepare_candidates(
        &self,
        servers: &[VpnGateServer],
        country: &str,
    ) -> Vec<VpnGateServer> {
        self.refresh_network_hint().await;
        let now = now_secs();
        let (history, mut measured) = {
            let mut guard = self.inner.lock().await;
            guard
                .measured
                .retain(|_, (at, _)| at.elapsed() < VPNGATE_CACHE_TTL);
            guard
                .route_measured
                .retain(|_, (at, _)| at.elapsed() < VPNGATE_CACHE_TTL);
            (
                guard.history.clone(),
                guard
                    .measured
                    .iter()
                    .filter(|(_, (at, _))| at.elapsed() < VPNGATE_CACHE_TTL)
                    .filter_map(|(host, (_, stats))| {
                        stats.score().map(|score| (host.clone(), score))
                    })
                    .collect::<HashMap<_, _>>(),
            )
        };
        let preliminary = history.rank(servers, country, &measured, now);
        let semaphore = Arc::new(tokio::sync::Semaphore::new(4));
        let mut tasks = tokio::task::JoinSet::new();
        for server in candidate_shortlist(&preliminary, 16) {
            if self
                .inner
                .lock()
                .await
                .measured
                .get(&server.hostname)
                .is_some_and(|(at, _)| at.elapsed() < VPNGATE_CACHE_TTL)
            {
                continue;
            }
            let server = server.clone();
            let limit = Arc::clone(&semaphore);
            tasks.spawn(async move {
                let _permit = limit.acquire_owned().await.ok()?;
                // A UDP OpenVPN port cannot be tested by opening a TCP socket.
                // TCP/443 is only a latency hint; an unanswered probe never excludes a UDP server.
                let port = if server.openvpn.network == "tcp" {
                    server.openvpn.server_port
                } else {
                    443
                };
                let stats = match tokio::time::timeout(Duration::from_secs(4), async {
                    let ip = resolve_peer_ip(&server.openvpn.server).await.ok()?;
                    Some(crate::network_quality::tcp_samples(&ip, port).await)
                })
                .await
                {
                    Ok(Some(stats)) => stats,
                    _ => ProbeStats::from_samples(&[None, None, None]),
                };
                Some((server.hostname, stats))
            });
        }
        while let Some(Ok(result)) = tasks.join_next().await {
            if let Some((host, stats)) = result {
                if let Some(score) = stats.score() {
                    measured.insert(host.clone(), score);
                }
                self.inner
                    .lock()
                    .await
                    .measured
                    .insert(host, (Instant::now(), stats));
            }
        }
        history.rank(servers, country, &measured, now)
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
            .user_agent(concat!("discord-tunnel/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("Falha ao preparar cliente HTTP: {e}"))?;

        let mut last_err = String::new();
        let mut body_opt = None;
        for _ in 0..2 {
            match client.get(VPNGATE_API_URL).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok_resp) => match read_response_limited(ok_resp, MAX_VPNGATE_BYTES).await {
                        Ok(text) => {
                            body_opt = Some(text);
                            break;
                        }
                        Err(e) => last_err = format!("Falha ao ler lista do VPNGate: {e}"),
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
        crate::settings::validate_transport(settings.transport)?;
        self.set_auto_reconnect(settings.auto_reconnect);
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
        if self.generation.load(Ordering::SeqCst) != gen {
            return Err("Conexão cancelada.".into());
        }

        let prev = self.inner.lock().await.active.take();
        if let Some(mut proc) = prev {
            let _ = tokio::task::spawn_blocking(move || proc.terminate()).await;
        }
        {
            let mut guard = self.inner.lock().await;
            guard.health_probe = None;
            guard.health = HealthSnapshot {
                message: "Verificando nova conexão...".into(),
                ..HealthSnapshot::default()
            };
        }

        let result = tokio::select! {
            biased;
            _ = self.cancelled(gen) => Err("Conexão cancelada.".to_string()),
            result = self.connect_locked(
                settings,
                binaries_dir,
                runtime_dir,
                rotate_server,
                preferred_hostname.as_deref(),
                gen,
                &on_state,
            ) => result,
        };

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
            let mut next_health_check = Instant::now() + manager.health_interval;
            let mut slow_checks = 0u32;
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
                let probe = if !crashed && Instant::now() >= next_health_check {
                    guard.health_probe.clone()
                } else {
                    None
                };
                drop(guard);
                let mut unusable = crashed;
                let mut known_brazil_exit = false;
                if let Some(probe) = probe {
                    next_health_check = Instant::now() + manager.health_interval;
                    let auth = probe.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
                    let result = tokio::select! {
                        biased;
                        _ = manager.cancelled(gen) => break,
                        result = check_exit_ip(probe.port, auth, 1, 6) => result,
                    };
                    let brazil_exit =
                        matches!(&result, Err(detail) if detail.contains("IP do Brasil (BR)"));
                    known_brazil_exit = brazil_exit;
                    let discord_responds = if result.is_err() && !brazil_exit {
                        tokio::select! {
                            biased;
                            _ = manager.cancelled(gen) => break,
                            responds = discord_https_reachable(probe.port, auth) => responds,
                        }
                    } else {
                        false
                    };
                    let route_stats = if result.is_ok() {
                        tokio::select! {
                            biased;
                            _ = manager.cancelled(gen) => break,
                            stats = crate::network_quality::discord_samples(probe.port, auth) => Some(stats),
                        }
                    } else {
                        None
                    };
                    let mut guard = manager.inner.lock().await;
                    if manager.generation.load(Ordering::SeqCst) != gen {
                        break;
                    }
                    match result {
                        Ok(_) => {
                            slow_checks = if route_stats.as_ref().is_some_and(|stats| {
                                stats.materially_slower_than(&guard.route_quality)
                            }) {
                                slow_checks.saturating_add(1)
                            } else {
                                0
                            };
                            guard.health = HealthSnapshot {
                                status: "healthy".into(),
                                message:
                                    "Túnel funcionando; IP de saída verificado fora do Brasil."
                                        .into(),
                                checked_at: Some(now_secs()),
                                consecutive_failures: 0,
                            };
                            if slow_checks >= 3 {
                                guard.health.status = "degraded".into();
                                guard.health.message = "O acesso HTTPS ao Discord ficou mais lento em três verificações. A conexão foi mantida; compare outros servidores ou perfis quando puder interromper a chamada.".into();
                            }
                        }
                        Err(detail) => {
                            let failures = if brazil_exit {
                                3
                            } else if discord_responds {
                                0
                            } else {
                                guard.health.consecutive_failures.saturating_add(1)
                            };
                            let message = if discord_responds {
                                "O site do Discord responde pelo túnel, mas os verificadores de IP falharam. Mantendo a conexão; o país não foi reconfirmado.".into()
                            } else {
                                format!("Verificação falhou ({failures}/3). Aguardando confirmação antes de trocar o servidor.")
                            };
                            guard.health = HealthSnapshot {
                                status: "degraded".into(),
                                message,
                                checked_at: Some(now_secs()),
                                consecutive_failures: failures,
                            };
                            guard.events.push(format!("[{}] {detail}", now_secs()));
                            if guard.events.len() > 100 {
                                guard.events.remove(0);
                            }
                            unusable = failures >= 3;
                        }
                    }
                }
                if !unusable {
                    continue;
                }
                // During a local internet outage, rotating public VPN nodes cannot help.
                if !crashed
                    && !known_brazil_exit
                    && tokio::time::timeout(
                        Duration::from_secs(2),
                        TcpStream::connect(("1.1.1.1", 443)),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .is_none()
                {
                    manager.inner.lock().await.health.message = "Sem resposta da rede externa. Aguardando a internet voltar; a VPN não foi trocada.".into();
                    continue;
                }
                let mut guard = manager.inner.lock().await;
                if manager.generation.load(Ordering::SeqCst) != gen {
                    break;
                }
                let active = guard.active.take();
                guard.health_probe = None;
                guard.health.status = "degraded".into();
                guard.health.message =
                    "O processo do túnel encerrou ou a conexão deixou de responder.".into();
                let host = match &guard.state {
                    TunnelState::Connected {
                        server_name,
                        mode: TunnelMode::Quick,
                        ..
                    } => Some(server_name.clone()),
                    _ => None,
                };
                drop(guard);
                if let Some(mut process) = active {
                    let _ = tokio::task::spawn_blocking(move || process.terminate()).await;
                }
                if let Some(host) = host {
                    manager.record_quality(&host, None).await;
                }
                if manager.auto_reconnect.load(Ordering::SeqCst)
                    && settings.transport == TransportMode::Proxy
                {
                    let mut recovery_gen = gen;
                    let mut recovered = false;
                    for attempt in 0..3 {
                        if !manager.auto_reconnect.load(Ordering::SeqCst)
                            || manager.generation.load(Ordering::SeqCst) != recovery_gen
                        {
                            break;
                        }
                        manager
                            .set_state(
                                TunnelState::Connecting {
                                    step: format!("Recuperando conexão ({}/3)...", attempt + 1),
                                },
                                &on_state,
                            )
                            .await;
                        tokio::select! {
                            biased;
                            _ = manager.cancelled(recovery_gen) => break,
                            _ = tokio::time::sleep(Duration::from_secs(1 + attempt * 2)) => {}
                        }
                        let mut retry_settings = settings.clone();
                        retry_settings.auto_reconnect =
                            manager.auto_reconnect.load(Ordering::SeqCst);
                        let result = manager
                            .connect_with_callback(
                                &retry_settings,
                                &binaries_dir,
                                &runtime_dir,
                                true,
                                None,
                                Arc::clone(&on_state),
                            )
                            .await;
                        if result.is_ok() {
                            recovered = true;
                            break;
                        }
                        let expected = recovery_gen + 1;
                        if manager.generation.load(Ordering::SeqCst) != expected {
                            break;
                        }
                        recovery_gen = expected;
                    }
                    if !recovered && manager.generation.load(Ordering::SeqCst) == recovery_gen {
                        manager.set_state(TunnelState::Error { message: "Não foi possível recuperar a conexão automaticamente. Verifique a internet e tente conectar novamente; os detalhes estão no diagnóstico.".into() }, &on_state).await;
                    }
                } else {
                    manager.set_state(TunnelState::Error { message: "A conexão caiu. Reconecte manualmente; o modo TUN pode solicitar permissão de administrador.".into() }, &on_state).await;
                }
                break;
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
        crate::private_fs::create_private_dir(runtime_dir)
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
        self.set_state(
            TunnelState::Connecting {
                step: "Medindo latência dos candidatos na sua conexão...".into(),
            },
            on_state,
        )
        .await;
        let ranked = tokio::select! {
            biased;
            _ = self.cancelled(gen) => return Err("Conexão cancelada.".into()),
            ranked = self.prepare_candidates(&all_servers, &settings.country) => ranked,
        };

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

        if preferred_hostname.is_none() && candidates.len() > 1 {
            self.set_state(TunnelState::Connecting {
                step: "Comparando as melhores rotas até o Discord; isso pode levar até 20 segundos...".into(),
            }, on_state).await;
            self.compare_candidate_routes(
                &mut candidates,
                singbox,
                binaries_dir,
                runtime_dir,
                &settings.country,
                gen,
            )
            .await?;
        }

        try_quick_candidates(
            candidates,
            || self.generation.load(Ordering::SeqCst) != gen,
            |idx, max_attempts, server| async move {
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

                let port = self.connection_port(settings.transport).await?;

                // DNS/peer failures belong to this candidate, not the whole click.
                let launch_res = async {
                    match settings.transport {
                        TransportMode::Proxy => {
                            let peer = resolve_openvpn_peer(&server.openvpn)
                                .await
                                .map_err(AttemptError::NextServer)?;
                            let cfg = build_singbox_config(SingboxMode::OpenVpnProxy {
                                listen_port: port,
                                ovpn: &peer,
                            });
                            self.launch_proxy_and_verify(
                                singbox,
                                binaries_dir,
                                runtime_dir,
                                &cfg,
                                port,
                                settings.mode,
                                &server.hostname,
                                (&server.openvpn.server, server.openvpn.server_port),
                                Some(server.ping_ms as u64),
                                gen,
                                idx,
                            )
                            .await
                        }
                        TransportMode::Tun => {
                            let peer_ip = resolve_peer_ip(&server.openvpn.server)
                                .await
                                .map_err(AttemptError::NextServer)?;
                            self.launch_tun_and_verify(
                                TunEndpointPayload::OpenVpn {
                                    ovpn: server.openvpn.clone(),
                                },
                                &peer_ip,
                                port,
                                settings.mode,
                                &server.hostname,
                                (&peer_ip, server.openvpn.server_port),
                                Some(server.ping_ms as u64),
                                gen,
                                settings,
                            )
                            .await
                        }
                    }
                }
                .await;

                match launch_res {
                    Ok(connected) => {
                        if let TunnelState::Connected { latency_ms, .. } = &connected {
                            self.record_quality(&server.hostname, Some(*latency_ms))
                                .await;
                        }
                        self.set_state(connected.clone(), on_state).await;
                        Ok(connected)
                    }
                    Err(err) => {
                        if self.generation.load(Ordering::SeqCst) != gen {
                            return Err(AttemptError::Stop("Conexão cancelada.".into()));
                        }
                        if matches!(&err, AttemptError::NextServer(_)) {
                            self.record_quality(&server.hostname, None).await;
                        }
                        let message = match &err {
                            AttemptError::NextServer(message) | AttemptError::Stop(message) => {
                                message
                            }
                        };
                        let mut guard = self.inner.lock().await;
                        guard.events.push(format!(
                            "[{}] {}: {}",
                            now_secs(),
                            server.hostname,
                            message
                        ));
                        if guard.events.len() > 100 {
                            guard.events.remove(0);
                        }
                        Err(err)
                    }
                }
            },
        )
        .await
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
        let stored = settings.wireguard_conf_raw.as_deref().ok_or_else(|| {
            "Importe primeiro um arquivo .conf WireGuard (ex.: Proton VPN Free).".to_string()
        })?;
        let raw = unprotect_secret(stored)?;

        let wg = parse_wireguard_conf(&raw).map_err(|e| e.to_string())?;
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

        let port = self.connection_port(settings.transport).await?;

        let connected = match settings.transport {
            TransportMode::Proxy => {
                let _ = resolve_peer_ip(&wg.endpoint_host).await?;
                let cfg = build_singbox_config(SingboxMode::WireGuardProxy {
                    listen_port: port,
                    wg: &wg,
                });
                self.launch_proxy_and_verify(
                    singbox,
                    binaries_dir,
                    runtime_dir,
                    &cfg,
                    port,
                    settings.mode,
                    &label,
                    (&wg.endpoint_host, wg.endpoint_port),
                    None,
                    gen,
                    0,
                )
                .await?
            }
            TransportMode::Tun => {
                let peer_ip = resolve_peer_ip(&wg.endpoint_host).await?;
                self.launch_tun_and_verify(
                    TunEndpointPayload::WireGuard { wg: wg.clone() },
                    &peer_ip,
                    port,
                    settings.mode,
                    &label,
                    (&peer_ip, wg.endpoint_port),
                    None,
                    gen,
                    settings,
                )
                .await?
            }
        };

        self.set_state(connected.clone(), on_state).await;
        Ok(connected)
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_proxy_and_verify(
        &self,
        singbox: &Path,
        binaries_dir: &Path,
        runtime_dir: &Path,
        cfg: &serde_json::Value,
        socks_port: u16,
        mode: TunnelMode,
        server_name: &str,
        ping_target: (&str, u16),
        reported_ping_ms: Option<u64>,
        gen: u64,
        attempt: usize,
    ) -> Result<TunnelState, AttemptError> {
        let session_id = format!("{gen}-{attempt}");
        let log_path = runtime_dir.join(format!("singbox-{session_id}.log"));
        cleanup_old_logs(runtime_dir, &log_path);
        self.inner.lock().await.last_log_path = Some(log_path.clone());
        #[cfg(target_os = "linux")]
        {
            self.inner.lock().await.last_tun_logs = None;
        }

        let cfg_text = serde_json::to_string_pretty(cfg)
            .map_err(|e| format!("Falha ao serializar config sing-box: {e}"))?;
        crate::engine_config::check(singbox, cfg_text.as_bytes())?;
        let active = spawn_direct_singbox(singbox, binaries_dir, cfg_text.as_bytes(), &log_path)?;
        self.wait_and_verify_active(
            active,
            socks_port,
            None,
            mode,
            TransportMode::Proxy,
            server_name,
            ping_target,
            reported_ping_ms,
            gen,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn launch_tun_and_verify(
        &self,
        endpoint: TunEndpointPayload,
        resolved_peer_ip: &str,
        probe_port: u16,
        mode: TunnelMode,
        server_name: &str,
        ping_target: (&str, u16),
        reported_ping_ms: Option<u64>,
        gen: u64,
        settings: &AppSettings,
    ) -> Result<TunnelState, AttemptError> {
        {
            let probe_password = random_hex_token(16)?;
            let probe = ProbeConfig {
                port: probe_port,
                username: "probe".to_string(),
                password: probe_password,
            };
            let req = TunHelperRequest {
                endpoint,
                resolved_peer_ip: resolved_peer_ip.to_string(),
                probe: probe.clone(),
                custom_discord_path: settings.custom_discord_path.clone(),
                session_only: settings
                    .wireguard_conf_raw
                    .as_deref()
                    .is_some_and(crate::session_secrets::is_session)
                    && settings.mode == TunnelMode::WireGuard,
            };

            #[cfg(windows)]
            {
                self.inner.lock().await.last_log_path =
                    Some(elevated_runtime_dir().join("singbox-tun.log"));
            }

            let active = tokio::task::spawn_blocking(move || spawn_native_elevated_tun_helper(req))
                .await
                .map_err(|e| format!("Erro interno ao iniciar helper TUN: {e}"))??;

            #[cfg(target_os = "linux")]
            if let ActiveProcess::LinuxTun(session) = &active {
                let mut state = self.inner.lock().await;
                state.last_log_path = None;
                state.last_tun_logs = Some(session.logs.clone());
            }

            self.wait_and_verify_active(
                active,
                probe.port,
                Some((probe.username.as_str(), probe.password.as_str())),
                mode,
                TransportMode::Tun,
                server_name,
                ping_target,
                reported_ping_ms,
                gen,
            )
            .await
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn wait_and_verify_active(
        &self,
        mut active: ActiveProcess,
        probe_port: u16,
        probe_auth: Option<(&str, &str)>,
        mode: TunnelMode,
        transport: TransportMode,
        server_name: &str,
        _ping_target: (&str, u16),
        _reported_ping_ms: Option<u64>,
        gen: u64,
    ) -> Result<TunnelState, AttemptError> {
        let mut ready = false;
        // Allow time for the Linux desktop authentication agent. Cancellation
        // remains checked every 400 ms, including while its prompt is visible.
        let attempts = if cfg!(target_os = "linux") && transport == TransportMode::Tun {
            300
        } else {
            25
        };
        for _ in 0..attempts {
            if self.generation.load(Ordering::SeqCst) != gen {
                active.terminate();
                return Err(AttemptError::Stop("Conexão cancelada.".into()));
            }
            if active.has_exited() {
                if transport == TransportMode::Proxy {
                    return Err(stop_failed_attempt(
                        active,
                        "O túnel encerrou antes de concluir a conexão.".into(),
                    ));
                }
                active.terminate();
                return Err(AttemptError::Stop("O túnel encerrou antes de concluir a conexão. Se a autorização foi cancelada, clique em conectar para tentar novamente.".into()));
            }
            if TcpStream::connect(("127.0.0.1", probe_port)).await.is_ok() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
        if !ready {
            if transport == TransportMode::Proxy {
                return Err(stop_failed_attempt(
                    active,
                    "Tempo esgotado aguardando o túnel iniciar.".into(),
                ));
            }
            active.terminate();
            return Err(AttemptError::Stop(
                "Tempo esgotado aguardando o túnel iniciar.".into(),
            ));
        }

        tokio::time::sleep(Duration::from_millis(1200)).await;

        if self.generation.load(Ordering::SeqCst) != gen {
            active.terminate();
            return Err(AttemptError::Stop("Conexão cancelada.".into()));
        }

        match verify_exit_ip_via_socks5(probe_port, probe_auth).await {
            Ok((ip_res, http_latency_ms)) => {
                if self.generation.load(Ordering::SeqCst) != gen {
                    active.terminate();
                    return Err(AttemptError::Stop("Conexão cancelada.".into()));
                }
                let stats = tokio::select! {
                    biased;
                    _ = self.cancelled(gen) => {
                        active.terminate();
                        return Err(AttemptError::Stop("Conexão cancelada.".into()));
                    },
                    stats = crate::network_quality::discord_samples(probe_port, probe_auth) => stats,
                };
                let real_latency_ms = stats.median_ms.unwrap_or(http_latency_ms);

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
                if self.generation.load(Ordering::SeqCst) != gen {
                    active.terminate();
                    return Err(AttemptError::Stop("Conexão cancelada.".into()));
                }
                guard.route_quality = stats;
                guard.health_probe = Some(HealthProbe {
                    port: probe_port,
                    auth: probe_auth.map(|(u, p)| (u.into(), p.into())),
                });
                guard.health = HealthSnapshot {
                    status: "healthy".into(),
                    message: "Túnel verificado: acesso HTTPS e IP fora do Brasil.".into(),
                    checked_at: Some(now_secs()),
                    consecutive_failures: 0,
                };
                if let Some(mut stale) = guard.active.replace(active) {
                    stale.terminate();
                }
                Ok(state)
            }
            Err(err) => Err(stop_failed_attempt(active, err)),
        }
    }
}

fn spawn_direct_singbox(
    singbox: &Path,
    binaries_dir: &Path,
    config: &[u8],
    log_path: &Path,
) -> Result<ActiveProcess, String> {
    let job = KillOnCloseJob::new().map_err(|e| format!("Falha ao criar Win32 Job Object: {e}"))?;
    let stderr_stdio = crate::private_fs::private_file(log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut child = Command::new(singbox)
        .args(["run", "-c", "stdin"])
        .current_dir(binaries_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(stderr_stdio)
        .spawn()
        .map_err(|e| format!("Falha ao iniciar sing-box: {e}"))?;
    if let Err(e) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("Falha ao vincular sing-box ao Job Object: {e}"));
    }
    crate::engine_config::feed(&mut child, config)?;
    Ok(ActiveProcess::Direct {
        child,
        _job: job,
        session_files: Vec::new(),
    })
}

/// Launches `discord-tunnel.exe --tun-helper` elevated via UAC and transfers the validated
/// endpoint payload over a token-authenticated loopback socket (zero .ps1 files in %APPDATA%).
#[cfg(windows)]
fn spawn_native_elevated_tun_helper(req: TunHelperRequest) -> Result<ActiveProcess, String> {
    let current_exe = std::env::current_exe()
        .map_err(|e| format!("Não foi possível localizar o executável do app: {e}"))?;
    let exe_dir = current_exe
        .parent()
        .ok_or_else(|| "Diretório do executável inválido.".to_string())?;

    let ctrl_listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Falha ao abrir canal local de controle TUN: {e}"))?;
    let ctrl_port = ctrl_listener
        .local_addr()
        .map_err(|e| format!("Falha ao obter porta de controle TUN: {e}"))?
        .port();
    ctrl_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Falha ao configurar listener TUN: {e}"))?;

    let token = random_hex_token(16)?;
    let gui_pid = std::process::id();
    let params_str =
        format!("--tun-helper --gui-pid {gui_pid} --ctrl-port {ctrl_port} --token {token}");

    let verb = to_wide_null("runas");
    let file = to_wide_null(&current_exe.to_string_lossy());
    let dir = to_wide_null(&exe_dir.to_string_lossy());
    let params = to_wide_null(&params_str);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params.as_ptr();
    sei.lpDirectory = dir.as_ptr();
    sei.nShow = 0;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        return Err(
            "Permissão de administrador cancelada. Use o modo Proxy Leve para conectar sem administrador."
                .to_string(),
        );
    }

    let process_handle = OwnedWinHandle(sei.hProcess);
    let deadline = Instant::now() + Duration::from_secs(15);
    let req_json = serde_json::to_string(&req)
        .map_err(|e| format!("Falha ao serializar requisição TUN: {e}"))?;

    while Instant::now() < deadline {
        if process_handle.is_signaled() {
            return Err("O helper TUN elevado encerrou antes de concluir o handshake.".to_string());
        }
        match ctrl_listener.accept() {
            Ok((mut stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let mut line = String::new();
                let mut reader = BufReader::new(
                    stream
                        .try_clone()
                        .map_err(|e| format!("Falha ao clonar canal TUN: {e}"))?,
                );
                if reader.read_line(&mut line).is_ok() && line.trim() == token {
                    stream
                        .write_all(format!("{req_json}\n").as_bytes())
                        .map_err(|e| format!("Falha ao enviar configuração ao helper TUN: {e}"))?;
                    let _ = stream.flush();
                    return Ok(ActiveProcess::ElevatedTun {
                        ctrl_stream: Some(stream),
                        process_handle,
                    });
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(format!("Erro no canal de controle TUN: {e}")),
        }
    }

    Err("Tempo esgotado aguardando o helper TUN elevado responder.".to_string())
}

#[cfg(target_os = "linux")]
fn spawn_native_elevated_tun_helper(req: TunHelperRequest) -> Result<ActiveProcess, String> {
    crate::tun_helper::spawn(req).map(ActiveProcess::LinuxTun)
}

async fn resolve_openvpn_peer(
    ovpn: &crate::vpngate::OpenVpnConfig,
) -> Result<crate::vpngate::OpenVpnConfig, String> {
    let mut pinned = ovpn.clone();
    pinned.server = resolve_peer_ip(&ovpn.server).await?;
    Ok(pinned)
}

async fn resolve_peer_ip(host: &str) -> Result<String, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        if !is_public_unicast_ip(ip) {
            return Err("O endereço do servidor VPN não pode ser local ou privado.".to_string());
        }
        return Ok(ip.to_string());
    }
    let addrs = tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| format!("Não foi possível resolver o endereço do servidor '{host}': {e}"))?;
    let mut fallback: Option<IpAddr> = None;
    for addr in addrs {
        let ip = addr.ip();
        if !is_public_unicast_ip(ip) {
            continue;
        }
        if ip.is_ipv4() {
            return Ok(ip.to_string());
        }
        if fallback.is_none() {
            fallback = Some(ip);
        }
    }
    fallback
        .map(|ip| ip.to_string())
        .ok_or_else(|| format!("Nenhum IP público válido encontrado para o servidor '{host}'."))
}

async fn verify_exit_ip_via_socks5(
    socks_port: u16,
    auth: Option<(&str, &str)>,
) -> Result<(IpCheckResult, u64), String> {
    // A listening SOCKS socket only proves that sing-box started. OpenVPN can
    // still be negotiating and reject requests immediately with EOF/not-ready.
    // Give the endpoint a bounded startup window instead of counting two fast
    // failures as a fully initialized but unusable tunnel.
    wait_for_verified_exit(Duration::from_secs(40), Duration::from_secs(2), || {
        check_exit_ip_detail(socks_port, auth, 1, 8)
    })
    .await
}

async fn wait_for_verified_exit<F, Fut>(
    budget: Duration,
    interval: Duration,
    mut check: F,
) -> Result<(IpCheckResult, u64), String>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<(IpCheckResult, u64), ExitIpError>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let mut last_error = "O endpoint ainda não respondeu à verificação de saída.".to_string();
    loop {
        match tokio::time::timeout_at(deadline, check()).await {
            Ok(Ok(result)) => return Ok(result),
            Ok(Err(ExitIpError::BrazilIp(message))) => return Err(message),
            Ok(Err(ExitIpError::InvalidResponse(message))) => last_error = message,
            Err(_) => break,
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        tokio::time::sleep_until((now + interval).min(deadline)).await;
        if tokio::time::Instant::now() >= deadline {
            break;
        }
    }
    Err(format!(
        "O túnel não ficou pronto no tempo limite. Último diagnóstico: {last_error}"
    ))
}

async fn check_exit_ip(
    socks_port: u16,
    auth: Option<(&str, &str)>,
    rounds: usize,
    timeout_secs: u64,
) -> Result<(IpCheckResult, u64), String> {
    check_exit_ip_detail(socks_port, auth, rounds, timeout_secs)
        .await
        .map_err(ExitIpError::into_message)
}

async fn check_exit_ip_detail(
    socks_port: u16,
    auth: Option<(&str, &str)>,
    rounds: usize,
    timeout_secs: u64,
) -> Result<(IpCheckResult, u64), ExitIpError> {
    let client =
        socks_client(socks_port, auth, timeout_secs).map_err(ExitIpError::InvalidResponse)?;

    let endpoints = ["https://ipinfo.io/json", "https://api.country.is/"];
    let mut failures = Vec::new();

    for round in 0..rounds {
        if round > 0 {
            tokio::time::sleep(Duration::from_millis(1500)).await;
        }
        for url in endpoints {
            let start = Instant::now();
            let last_err;
            match client.get(url).send().await {
                Ok(resp) => {
                    if !resp.status().is_success() {
                        let last_err =
                            format!("Verificador de IP retornou HTTP {}.", resp.status());
                        failures.push(format!("{url}: {last_err}"));
                        continue;
                    }
                    match read_response_limited(resp, MAX_GEOIP_BYTES).await {
                        Ok(body) => match classify_exit_ip_response(&body) {
                            Ok(res) => return Ok((res, start.elapsed().as_millis() as u64)),
                            Err(error @ ExitIpError::BrazilIp(_)) => return Err(error),
                            Err(ExitIpError::InvalidResponse(msg)) => last_err = msg,
                        },
                        Err(e) => last_err = format!("Falha ao ler resposta de IP: {e}"),
                    }
                }
                Err(e) => {
                    last_err = format!(
                        "O túnel não respondeu ao teste de conexão: {}",
                        format_error_chain(&e)
                    )
                }
            }
            failures.push(format!("{url}: {last_err}"));
        }
    }
    Err(ExitIpError::InvalidResponse(format!("Não foi possível confirmar o IP de saída. O servidor VPN, a rota ou os verificadores podem estar indisponíveis. Tente outro servidor. Diagnóstico: {}", failures.join(" | "))))
}

async fn discord_https_reachable(port: u16, auth: Option<(&str, &str)>) -> bool {
    let Ok(client) = socks_client(port, auth, 4) else {
        return false;
    };
    client
        .get("https://discord.com")
        .send()
        .await
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

pub(crate) fn socks_client(
    socks_port: u16,
    auth: Option<(&str, &str)>,
    timeout_secs: u64,
) -> Result<reqwest::Client, String> {
    let proxy_url = match auth {
        Some((user, pass)) => format!("socks5h://{user}:{pass}@127.0.0.1:{socks_port}"),
        None => format!("socks5h://127.0.0.1:{socks_port}"),
    };
    let proxy = reqwest::Proxy::all(&proxy_url)
        .map_err(|e| format!("Falha ao configurar proxy SOCKS5 local: {e}"))?;
    reqwest::Client::builder()
        .proxy(proxy)
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(timeout_secs))
        .user_agent(concat!("discord-tunnel/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| format!("Falha ao criar cliente de verificação: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quality_node(host: &str, country: &str, network: &str) -> VpnGateServer {
        VpnGateServer {
            hostname: host.into(),
            ip: "198.51.100.10".into(),
            ping_ms: 1,
            speed_bps: 1_000_000_000,
            country_long: country.into(),
            country_short: country.into(),
            openvpn: crate::vpngate::OpenVpnConfig {
                server: "198.51.100.10".into(),
                server_port: 443,
                network: network.into(),
                data_ciphers: vec!["AES-128-GCM".into()],
                auth: "SHA256".into(),
                ca_pem: String::new(),
                client_cert_pem: String::new(),
                client_key_pem: String::new(),
            },
        }
    }

    #[tokio::test]
    async fn route_tests_and_final_proxy_pin_only_validated_public_peers() {
        let mut peer = quality_node("node", "US", "tcp").openvpn;
        assert_eq!(
            resolve_openvpn_peer(&peer).await.unwrap().server,
            "198.51.100.10"
        );
        for private in ["127.0.0.1", "10.1.2.3", "::1", "192.168.1.1"] {
            peer.server = private.into();
            assert!(resolve_openvpn_peer(&peer).await.is_err());
        }
        assert!(resolve_openvpn_peer(&peer).await.is_err());
    }

    #[test]
    fn measured_routes_reward_stability_keep_country_choice_and_fallback_order() {
        let nodes = vec![
            quality_node("spiky", "US", "tcp"),
            quality_node("stable", "US", "udp"),
            quality_node("other", "AR", "udp"),
        ];
        let stats = HashMap::from([
            (
                "spiky".into(),
                ProbeStats::from_samples(&[Some(10), Some(50), Some(600)]),
            ),
            (
                "stable".into(),
                ProbeStats::from_samples(&[Some(80), Some(81), Some(82)]),
            ),
            ("other".into(), ProbeStats::from_samples(&[Some(20); 3])),
        ]);
        let mut ranked = nodes.clone();
        order_by_route_quality(&mut ranked, &stats, "US");
        assert_eq!(ranked[0].hostname, "stable");
        order_by_route_quality(&mut ranked, &stats, "AUTO");
        assert_eq!(ranked[0].hostname, "other");
        let mut fallback = nodes.clone();
        order_by_route_quality(&mut fallback, &HashMap::new(), "AUTO");
        assert_eq!(fallback, nodes);
        let mut flaky = nodes.clone();
        order_by_route_quality(
            &mut flaky,
            &HashMap::from([(
                "spiky".into(),
                ProbeStats::from_samples(&[Some(1), None, None]),
            )]),
            "AUTO",
        );
        assert_eq!(flaky, nodes);
    }

    #[test]
    fn shortlist_explores_other_countries_without_duplicating_hosts() {
        let nodes = vec![
            quality_node("a", "JP", "tcp"),
            quality_node("b", "JP", "tcp"),
            quality_node("c", "JP", "tcp"),
            quality_node("d", "AR", "udp"),
        ];
        let short = candidate_shortlist(&nodes, 3);
        assert_eq!(
            short
                .iter()
                .map(|s| s.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["a", "b", "d"]
        );
        assert_eq!(candidate_shortlist(&nodes, 10).len(), 4);
    }

    #[tokio::test]
    async fn network_change_invalidates_measurements_but_does_not_disconnect() {
        let manager = TunnelManager::new();
        manager
            .observe_network_hint(Some("192.0.2.1".parse().unwrap()))
            .await;
        let stats = ProbeStats::from_samples(&[Some(30); 3]);
        {
            let mut state = manager.inner.lock().await;
            state
                .measured
                .insert("node".into(), (Instant::now(), stats.clone()));
            state
                .route_measured
                .insert("node".into(), (Instant::now(), stats));
            state.history.record("node", None, 100);
            state.state = TunnelState::Connecting {
                step: "unchanged".into(),
            };
        }
        manager
            .observe_network_hint(Some("192.0.2.1".parse().unwrap()))
            .await;
        assert_eq!(manager.inner.lock().await.measured.len(), 1);
        manager
            .observe_network_hint(Some("192.0.2.2".parse().unwrap()))
            .await;
        let state = manager.inner.lock().await;
        assert!(state.measured.is_empty() && state.route_measured.is_empty());
        assert_eq!(state.history.servers["node"].consecutive_failures, 0);
        assert!(matches!(state.state, TunnelState::Connecting { .. }));
    }

    #[tokio::test]
    async fn cancelling_candidate_comparison_keeps_active_state_and_reaps_probe_processes() {
        let manager = TunnelManager::new();
        manager.cancel_pending();
        let dir = tempfile::tempdir().unwrap();
        let mut nodes = vec![quality_node("test", "US", "tcp")];
        let result = manager
            .compare_candidate_routes(
                &mut nodes,
                &dir.path().join("missing-engine"),
                dir.path(),
                dir.path(),
                "AUTO",
                0,
            )
            .await;
        assert!(result.unwrap_err().contains("cancelada"));
        assert!(manager.inner.lock().await.active.is_none());
        assert_eq!(manager.state().await, TunnelState::Disconnected);
    }

    fn sleeping_command() -> Command {
        #[cfg(windows)]
        {
            let mut cmd = Command::new("powershell");
            cmd.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"]);
            cmd
        }
        #[cfg(target_os = "linux")]
        {
            let mut cmd = Command::new("/bin/sleep");
            cmd.arg("30");
            cmd
        }
    }

    fn failing_command() -> Command {
        #[cfg(windows)]
        {
            let mut cmd = Command::new("cmd");
            cmd.args(["/C", "exit 1"]);
            cmd
        }
        #[cfg(target_os = "linux")]
        {
            Command::new("/bin/false")
        }
    }

    #[tokio::test]
    async fn startup_waits_through_fast_eof_until_foreign_exit_is_verified() {
        let attempts = AtomicU64::new(0);
        let started = Instant::now();
        let (exit, latency) =
            wait_for_verified_exit(Duration::from_secs(2), Duration::from_millis(15), || {
                let attempt = attempts.fetch_add(1, Ordering::SeqCst);
                std::future::ready(if attempt < 2 {
                    Err(ExitIpError::InvalidResponse(
                        "unexpected EOF during handshake: endpoint is not ready yet".into(),
                    ))
                } else {
                    Ok((
                        IpCheckResult {
                            ip: "198.51.100.2".into(),
                            country: "US".into(),
                        },
                        45,
                    ))
                })
            })
            .await
            .unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(started.elapsed() >= Duration::from_millis(30));
        assert_eq!(exit.country, "US");
        assert_eq!(latency, 45);
    }

    #[tokio::test]
    async fn startup_timeout_retains_diagnostic_without_spinning_on_fast_failures() {
        let attempts = AtomicU64::new(0);
        let error =
            wait_for_verified_exit(Duration::from_millis(80), Duration::from_millis(20), || {
                attempts.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err(ExitIpError::InvalidResponse(
                    "ipinfo.io and api.country.is: endpoint is not ready yet".into(),
                )))
            })
            .await
            .unwrap_err();
        assert!(error.contains("tempo limite"));
        assert!(error.contains("ipinfo.io and api.country.is"));
        assert!(attempts.load(Ordering::SeqCst) <= 4);
    }

    #[tokio::test]
    async fn startup_budget_also_bounds_a_verifier_that_never_returns() {
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            wait_for_verified_exit(
                Duration::from_millis(30),
                Duration::from_millis(10),
                std::future::pending,
            ),
        )
        .await
        .expect("startup budget must bound the entire check");
        assert!(result.unwrap_err().contains("tempo limite"));
    }

    #[tokio::test]
    async fn startup_rejects_brazil_immediately_without_waiting_for_another_response() {
        let attempts = AtomicU64::new(0);
        let error = wait_for_verified_exit(Duration::from_secs(40), Duration::from_secs(2), || {
            attempts.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(ExitIpError::BrazilIp("IP do Brasil (BR)".into())))
        })
        .await
        .unwrap_err();
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(error, "IP do Brasil (BR)");
    }

    #[tokio::test]
    async fn quick_rotates_after_verification_failure_only_after_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config-failed-candidate.json");
        std::fs::write(&config, "private runtime data").unwrap();
        let config = &config;
        let connected = try_quick_candidates(
            vec!["us-first", "us-second", "jp-third"],
            || false,
            |index, total, host| async move {
                assert_eq!(total, 3);
                if index == 0 {
                    let job = KillOnCloseJob::new().unwrap();
                    let child = sleeping_command()
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn()
                        .unwrap();
                    job.assign(&child).unwrap();
                    let active = ActiveProcess::Direct {
                        child,
                        _job: job,
                        session_files: vec![config.clone()],
                    };
                    return Err(stop_failed_attempt(
                        active,
                        "lookup ipinfo.io: context deadline exceeded".into(),
                    ));
                }
                assert!(
                    !config.exists(),
                    "previous session must be cleaned before retry"
                );
                Ok(host)
            },
        )
        .await
        .unwrap();
        assert_eq!(connected, "us-second");
    }

    #[tokio::test]
    async fn quick_never_retries_authorization_or_local_setup_errors() {
        for message in [
            "Permissão de administrador cancelada",
            "Polkit indisponível",
            "configuração inválida",
        ] {
            let attempts = AtomicU64::new(0);
            let error = try_quick_candidates(
                vec![1, 2, 3],
                || false,
                |_, _, _| {
                    attempts.fetch_add(1, Ordering::SeqCst);
                    std::future::ready(Err::<(), _>(AttemptError::from(message.to_string())))
                },
            )
            .await
            .unwrap_err();
            assert_eq!(error, message);
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn quick_caps_endpoint_failures_at_three_and_keeps_last_diagnostic() {
        let attempts = AtomicU64::new(0);
        let error = try_quick_candidates(
            vec![1, 2, 3, 4, 5],
            || false,
            |index, total, host| {
                assert_eq!(total, 3);
                assert_eq!(host, index + 1);
                attempts.fetch_add(1, Ordering::SeqCst);
                std::future::ready(Err::<(), _>(AttemptError::NextServer(format!(
                    "DNS timeout: server {host}"
                ))))
            },
        )
        .await
        .unwrap_err();
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert_eq!(error, "DNS timeout: server 3");
    }

    #[tokio::test]
    async fn quick_cancellation_between_candidates_prevents_next_elevation() {
        let cancelled = AtomicBool::new(false);
        let attempts = AtomicU64::new(0);
        let error = try_quick_candidates(
            vec![1, 2, 3],
            || cancelled.load(Ordering::SeqCst),
            |_, _, _| {
                attempts.fetch_add(1, Ordering::SeqCst);
                cancelled.store(true, Ordering::SeqCst);
                std::future::ready(Err::<(), _>(AttemptError::NextServer("DNS timeout".into())))
            },
        )
        .await
        .unwrap_err();
        assert!(error.contains("cancelada"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tun_helper_exit_before_probe_readiness_stops_without_retry() {
        let manager = TunnelManager::new();
        let job = KillOnCloseJob::new().unwrap();
        let child = failing_command()
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();
        let active = ActiveProcess::Direct {
            child,
            _job: job,
            session_files: vec![],
        };
        let error = manager
            .wait_and_verify_active(
                active,
                pick_free_loopback_port().unwrap(),
                None,
                TunnelMode::Quick,
                TransportMode::Tun,
                "denied-helper",
                ("198.51.100.1", 443),
                None,
                0,
            )
            .await
            .unwrap_err();
        assert!(matches!(error, AttemptError::Stop(_)));
        assert!(manager.inner.lock().await.active.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn failed_verification_cannot_rotate_if_helper_shutdown_is_unconfirmed() {
        // An ordinary disposable child models an unresponsive helper. This
        // test never elevates or creates a TUN/network configuration.
        let job = KillOnCloseJob::new().unwrap();
        let mut child = sleeping_command()
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();
        let handle = unsafe {
            windows_sys::Win32::System::Threading::OpenProcess(0x0010_0000, 0, child.id())
        };
        assert!(!handle.is_null());
        let active = ActiveProcess::ElevatedTun {
            ctrl_stream: None,
            process_handle: OwnedWinHandle(handle),
        };
        let error = stop_failed_attempt(active, "DNS timeout".into());
        let _ = child.kill();
        let _ = child.wait();
        assert!(matches!(error, AttemptError::Stop(_)));
        assert!(String::from(error).contains("encerramento do túnel anterior"));
    }

    #[tokio::test]
    async fn cancellation_prevents_a_queued_connect_from_starting_and_ending_in_error() {
        let manager = TunnelManager::new();
        let lock = manager.op_lock.lock().await;
        let queued = manager.clone();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().to_path_buf();
        let task = tokio::spawn(async move {
            queued
                .connect(&AppSettings::default(), &path, &path, false, None, |_| {})
                .await
        });
        while manager.generation.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        manager.cancel_pending();
        drop(lock);
        assert!(task.await.unwrap().unwrap_err().contains("cancelada"));
        assert_eq!(manager.disconnect().await, TunnelState::Disconnected);
        assert_eq!(manager.state().await, TunnelState::Disconnected);
    }

    #[test]
    fn dropping_an_active_process_removes_private_runtime_configuration() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("config-test.json");
        std::fs::write(&config, "private runtime data").unwrap();
        let job = KillOnCloseJob::new().unwrap();
        let child = sleeping_command()
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();
        let process = ActiveProcess::Direct {
            child,
            _job: job,
            session_files: vec![config.clone()],
        };
        drop(process);
        assert!(!config.exists());
    }

    #[tokio::test]
    async fn diagnostics_preserve_errors_from_both_ip_verifiers() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = check_exit_ip(port, None, 1, 1).await.unwrap_err();
        assert!(error.contains("ipinfo.io"));
        assert!(error.contains("api.country.is"));
        assert!(error.contains("Não foi possível confirmar"));
    }

    #[tokio::test]
    async fn health_monitor_detects_a_dead_tunnel_even_while_the_process_is_alive() {
        let mut manager = TunnelManager::new();
        manager.health_interval = Duration::from_millis(1);
        manager.set_auto_reconnect(false);
        let job = KillOnCloseJob::new().unwrap();
        let child = sleeping_command()
            .creation_flags(CREATE_NO_WINDOW)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.assign(&child).unwrap();
        let port = pick_free_loopback_port().unwrap();
        let gen = manager.generation.fetch_add(1, Ordering::SeqCst) + 1;
        {
            let mut guard = manager.inner.lock().await;
            guard.active = Some(ActiveProcess::Direct {
                child,
                _job: job,
                session_files: vec![],
            });
            guard.health_probe = Some(HealthProbe { port, auth: None });
            guard.state = TunnelState::Connected {
                exit_ip: "198.51.100.4".into(),
                country: "US".into(),
                server_name: "test".into(),
                latency_ms: 40,
                mode: TunnelMode::Quick,
                transport: TransportMode::Proxy,
                proxy_port: Some(port),
            };
        }
        let dir = tempfile::tempdir().unwrap();
        let settings = AppSettings {
            auto_reconnect: false,
            ..AppSettings::default()
        };
        manager.spawn_exit_watcher(
            gen,
            settings,
            dir.path().into(),
            dir.path().into(),
            Arc::new(|_| {}),
        );
        // Windows may take >500 ms to reject a closed loopback SOCKS socket.
        // Wait for the observable first health result instead of a scheduler race.
        tokio::time::timeout(Duration::from_secs(20), async {
            while manager.health().await.status != "degraded" {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("health check did not report the dead tunnel");
        assert_eq!(manager.health().await.status, "degraded");
        assert_eq!(manager.health().await.consecutive_failures, 1);
        assert!(matches!(
            manager.state().await,
            TunnelState::Connected { .. }
        ));
        manager.disconnect().await;
        assert_eq!(manager.health().await.status, "idle");
    }

    #[test]
    fn rejects_brazilian_private_and_malformed_exit_ip_and_accepts_foreign_ip() {
        let br = r#"{"ip":"192.0.2.3","country":"BR"}"#;
        let err = parse_and_validate_exit_ip(br).unwrap_err();
        assert!(err.contains("Brasil"));

        let br_lower = r#"{"ip":"192.0.2.3","country":"br"}"#;
        assert!(parse_and_validate_exit_ip(br_lower).is_err());

        assert!(parse_and_validate_exit_ip(r#"{"ip":"127.0.0.1","country":"US"}"#).is_err());
        assert!(parse_and_validate_exit_ip(r#"{"ip":"not-an-ip","country":"US"}"#).is_err());
        assert!(parse_and_validate_exit_ip(r#"{"ip":"198.51.100.2","country":"USA"}"#).is_err());

        let us = r#"{"ip":"198.51.100.2","country":"US"}"#;
        let ok = parse_and_validate_exit_ip(us).expect("foreign IP must pass");
        assert_eq!(ok.country, "US");
        assert_eq!(ok.ip, "198.51.100.2");

        assert!(parse_and_validate_exit_ip("{}").is_err());
    }

    #[test]
    fn picks_available_loopback_port_and_generates_random_token() {
        let port = pick_free_loopback_port().expect("free port");
        assert!(port >= 1024);
        let t1 = random_hex_token(16).unwrap();
        let t2 = random_hex_token(16).unwrap();
        assert_eq!(t1.len(), 32);
        assert_ne!(t1, t2);
    }

    #[tokio::test]
    async fn proxy_retries_keep_the_endpoint_already_used_by_discord() {
        let manager = TunnelManager::new();
        let port = manager.connection_port(TransportMode::Proxy).await.unwrap();
        // Model a running sidecar: a retry must reuse its endpoint even while
        // that port is bound, rather than selecting another available port.
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        assert_eq!(
            manager.connection_port(TransportMode::Proxy).await.unwrap(),
            port
        );
        // A TUN probe must not replace the Discord proxy endpoint.
        assert_ne!(
            manager.connection_port(TransportMode::Tun).await.unwrap(),
            port
        );
        assert_eq!(
            manager.connection_port(TransportMode::Proxy).await.unwrap(),
            port
        );
        drop(listener);
    }

    #[tokio::test]
    async fn explicit_disconnect_starts_a_new_proxy_session() {
        let manager = TunnelManager::new();
        let port = manager.connection_port(TransportMode::Proxy).await.unwrap();
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        manager.disconnect().await;
        assert_ne!(
            manager.connection_port(TransportMode::Proxy).await.unwrap(),
            port
        );
        drop(listener);
    }

    #[test]
    fn cleans_up_orphaned_configs_and_legacy_scripts_on_startup() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("config-1-0.json");
        let ps1 = dir.path().join("tun-runner-1-0.ps1");
        let flag = dir.path().join("tun-stop-1-0.flag");
        let log = dir.path().join("singbox-1-0.log");
        for f in [&cfg, &ps1, &flag, &log] {
            std::fs::write(f, "x").unwrap();
        }
        cleanup_stale_runtime_files(dir.path());
        assert!(!cfg.exists());
        assert!(!ps1.exists());
        assert!(!flag.exists());
        assert!(log.exists());
    }

    #[test]
    fn tunnel_state_serializes_with_expected_camel_case_contract() {
        let state = TunnelState::Connected {
            exit_ip: "198.51.100.10".to_string(),
            country: "AR".to_string(),
            server_name: "vpn-sample-ar".to_string(),
            latency_ms: 42,
            mode: TunnelMode::Quick,
            transport: TransportMode::Proxy,
            proxy_port: Some(10808),
        };
        let v = serde_json::to_value(&state).unwrap();
        assert_eq!(v["status"], "connected");
        assert_eq!(v["exitIp"], "198.51.100.10");
        assert_eq!(v["country"], "AR");
        assert_eq!(v["serverName"], "vpn-sample-ar");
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
            ip: "198.51.100.10".to_string(),
            ping_ms: 40,
            speed_bps: 100_000_000,
            country_long: cc.to_string(),
            country_short: cc.to_string(),
            openvpn: crate::vpngate::OpenVpnConfig {
                server: "198.51.100.10".to_string(),
                server_port: 443,
                network: "udp".to_string(),
                data_ciphers: vec!["AES-128-CBC".to_string()],
                auth: "SHA1".to_string(),
                ca_pem: "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----".to_string(),
                client_cert_pem: "-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----"
                    .to_string(),
                client_key_pem: "-----BEGIN RSA PRIVATE KEY-----\nC\n-----END RSA PRIVATE KEY-----"
                    .to_string(),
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
    fn classifies_brazil_ip_separately_from_rate_limit_or_invalid_json() {
        assert!(matches!(
            classify_exit_ip_response(r#"{"ip":"192.0.2.3","country":"BR"}"#),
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
        let child = failing_command()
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
                exit_ip: "198.51.100.4".to_string(),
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
        manager.set_auto_reconnect(false);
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
