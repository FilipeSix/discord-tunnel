//! Fixed, root-owned Polkit helper. Private anonymous pipes carry the request and
//! STOP; no credentials, JSON, tokens or arbitrary executable paths enter argv.
use crate::{
    job_object::PlatformCommandExt,
    singbox_config::{build_singbox_config, SingboxMode},
    tun_protocol::{validate_tun_request, TunEndpointPayload, TunHelperRequest},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

pub const HELPER: &str = "/usr/lib/discord-tunnel/tun-helper";
const SIDECAR: &str = "/usr/lib/discord-tunnel/sing-box";
const MAX_REQUEST: usize = 256 * 1024;
static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Envelope {
    gui_pid: u32,
    token: String,
    request: TunHelperRequest,
}

fn trusted(path: &Path) -> Result<PathBuf, String> {
    let canonical = path
        .canonicalize()
        .map_err(|_| "Arquivo do sistema ausente.")?;
    for component in canonical.ancestors() {
        let m = fs::symlink_metadata(component).map_err(|_| "Instalação inválida.")?;
        if m.uid() != 0 || m.mode() & 0o022 != 0 || m.file_type().is_symlink() {
            return Err("O helper TUN e seus diretórios devem pertencer a root e impedir escrita por outros usuários.".into());
        }
    }
    Ok(canonical)
}

pub fn unavailable_reason() -> Option<String> {
    let reason = if std::env::var_os("APPIMAGE").is_some() {
        "Para usar TUN Completo, instale o pacote .deb, .rpm ou AUR. AppImage usa uma montagem isolada que não permite elevação segura."
    } else if Path::new("/.flatpak-info").exists() {
        "O sandbox Flatpak não permite TUN. Instale o pacote nativo .deb, .rpm ou AUR."
    } else if !Path::new("/dev/net/tun").exists() {
        "O dispositivo /dev/net/tun não está disponível neste sistema."
    } else if trusted(Path::new("/usr/bin/pkexec")).is_err() {
        "Instale Polkit (pkexec) e ative um agente de autenticação na sessão."
    } else if trusted(Path::new(HELPER)).is_err() || trusted(Path::new(SIDECAR)).is_err() {
        "Instale o pacote nativo para disponibilizar o helper TUN protegido pelo sistema."
    } else {
        return None;
    };
    Some(reason.into())
}

pub struct Session {
    child: Child,
    cancelled: Arc<AtomicBool>,
    writer: Option<std::thread::JoinHandle<()>>,
    stopped: bool,
    pub logs: Logs,
}

#[derive(Clone, Default)]
pub struct Logs(Arc<Mutex<VecDeque<String>>>);
impl Logs {
    pub fn snapshot(&self, max: usize) -> Vec<String> {
        self.0
            .lock()
            .map(|lines| {
                lines
                    .iter()
                    .skip(lines.len().saturating_sub(max))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
}
impl Session {
    pub fn exited(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_some()
    }
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.cancelled.store(true, Ordering::Relaxed);
        if let Some(writer) = self.writer.take() {
            let _ = writer.join();
        }
        // Before authentication pkexec is still owned by the GUI's user. After
        // authentication STOP/EOF and pidfd are handled by the root supervisor.
        if fs::metadata(format!("/proc/{}", self.child.id()))
            .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() })
        {
            unsafe {
                libc::kill(self.child.id() as i32, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(6);
        while !self.exited() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn spawn(request: TunHelperRequest) -> Result<Session, String> {
    if let Some(reason) = unavailable_reason() {
        return Err(reason);
    }
    validate_tun_request(&request)?;
    // Older installed helpers ignore new JSON fields. Check their protocol
    // without sending any credentials, before elevation or request serialization.
    let version = Command::new(HELPER)
        .arg("--helper-protocol-version")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| {
            "Atualize o pacote nativo: não foi possível conferir a versão do helper TUN."
        })?;
    if !version.status.success()
        || String::from_utf8_lossy(&version.stdout).trim()
            != crate::tun_protocol::LINUX_HELPER_PROTOCOL
    {
        return Err("Atualize o pacote nativo do Discord Tunnel: o helper TUN instalado pertence a uma versão anterior.".into());
    }
    let mut data = serde_json::to_vec(&Envelope {
        gui_pid: std::process::id(),
        token: crate::tunnel::random_hex_token(16)?,
        request,
    })
    .map_err(|_| "Requisição TUN inválida.")?;
    if data.len() > MAX_REQUEST {
        return Err("Requisição TUN excede o limite.".into());
    }
    let mut child = Command::new("/usr/bin/pkexec")
        .args([HELPER, "--tun-helper"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Não foi possível abrir a autenticação Polkit.")?;
    let output = child
        .stdout
        .take()
        .ok_or("Canal de diagnóstico indisponível.")?;
    let logs = Logs::default();
    let captured = logs.clone();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(output);
        loop {
            let mut line = String::new();
            match Read::take(&mut reader, 16385).read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) if line.len() > 16384 => break,
                Ok(_) => {
                    if let Ok(message) = serde_json::from_str::<String>(&line) {
                        if let Ok(mut buffer) = captured.0.lock() {
                            buffer.push_back(message);
                            while buffer.len() > 200 {
                                buffer.pop_front();
                            }
                        }
                    }
                }
            }
        }
    });
    data.push(b'\n');
    let mut pipe = child.stdin.take().ok_or("Canal TUN indisponível.")?;
    let flags = unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL) };
    if flags < 0
        || unsafe { libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        let _ = child.kill();
        let _ = child.wait();
        return Err("Canal TUN indisponível.".into());
    }
    let cancelled = Arc::new(AtomicBool::new(false));
    let cancel = cancelled.clone();
    let writer = std::thread::spawn(move || {
        let mut offset = 0;
        let deadline = Instant::now() + Duration::from_secs(120);
        while offset < data.len() && !cancel.load(Ordering::Relaxed) && Instant::now() < deadline {
            match pipe.write(&data[offset..]) {
                Ok(0) => return,
                Ok(n) => offset += n,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20))
                }
                Err(_) => return,
            }
        }
        if offset != data.len() {
            return;
        } // closes pipe; truncated input is rejected.
        drop(data);
        while !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = pipe.write_all(b"STOP\n"); // EOF also triggers shutdown.
    });
    Ok(Session {
        child,
        cancelled,
        writer: Some(writer),
        stopped: false,
        logs,
    })
}

extern "C" fn stop_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

struct Runtime {
    config: PathBuf,
    log: PathBuf,
    _lock: File,
}
impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.config);
        let _ = fs::remove_file(&self.log);
    }
}
fn runtime() -> Result<Runtime, String> {
    let root = Path::new("/run/discord-tunnel");
    if !root.exists() {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(root)
            .map_err(|_| "Falha ao criar runtime TUN.")?;
    }
    trusted(root)?;
    if fs::symlink_metadata(root)
        .map_err(|_| "Runtime inválido.")?
        .mode()
        & 0o777
        != 0o700
    {
        return Err("Runtime TUN deve ter permissão 0700.".into());
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(root.join("lock"))
        .map_err(|_| "Falha ao abrir trava TUN.")?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("Já existe uma sessão TUN ativa.".into());
    }
    Ok(Runtime {
        config: root.join(format!("config-tun-{}.json", std::process::id())),
        log: root.join("singbox-tun.log"),
        _lock: lock,
    })
}

struct Engine(Child);
impl Drop for Engine {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        while Instant::now() < deadline {
            if self.0.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

// sing-tun uses the inclusive rule-index..rule-index+10 range. Reserve it
// explicitly and refuse collisions before starting. On a sidecar crash the TUN
// fd closes in the kernel; this guard removes the remaining app policy rules.
struct RoutingGuard {
    ip: PathBuf,
    armed: bool,
}
impl RoutingGuard {
    fn rules(&self, family: &str) -> Result<Vec<serde_json::Value>, String> {
        let output = Command::new(&self.ip)
            .args(["-j", family, "rule", "show"])
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| "Falha ao consultar regras de rede.")?;
        if !output.status.success() || output.stdout.len() > 4 * 1024 * 1024 {
            return Err("Falha ao consultar regras de rede.".into());
        }
        serde_json::from_slice(&output.stdout).map_err(|_| "Resposta de rede inválida.".into())
    }
    fn reserve() -> Result<Self, String> {
        let ip = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
            .iter()
            .find_map(|p| trusted(Path::new(p)).ok())
            .ok_or("Instale iproute2 para usar TUN.")?;
        let guard = Self { ip, armed: false };
        for family in ["-4", "-6"] {
            if guard
                .rules(family)?
                .iter()
                .any(|r| reserved_rule(r) || r["table"].as_u64() == Some(20235))
            {
                return Err("As regras de rede reservadas ao Discord Tunnel estão ocupadas. Encerre a sessão anterior.".into());
            }
            let output = Command::new(&guard.ip)
                .args(["-j", family, "route", "show", "table", "20235"])
                .env_clear()
                .stderr(Stdio::null())
                .output()
                .map_err(|_| "Falha ao consultar rotas.")?;
            // iproute2 returns an error for a table that does not exist yet.
            if output.status.success()
                && !serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout)
                    .map_err(|_| "Rotas inválidas.")?
                    .is_empty()
            {
                return Err("A tabela de rotas do TUN já está ocupada.".into());
            }
        }
        Ok(guard)
    }
}
fn reserved_rule(rule: &serde_json::Value) -> bool {
    rule["priority"]
        .as_u64()
        .is_some_and(|p| (30235..=30245).contains(&p))
}

fn redact_line(line: String, in_pem: &mut bool, secrets: &[String]) -> String {
    let lower = line.to_ascii_lowercase();
    let begin = lower.contains("-----begin ");
    let end = lower.contains("-----end ");
    let hide = *in_pem || begin || end || secrets.iter().any(|s| !s.is_empty() && line.contains(s));
    if begin {
        *in_pem = true;
    }
    if end {
        *in_pem = false;
    }
    if hide {
        "[Conteúdo sensível omitido]".into()
    } else {
        crate::diagnostics::sanitize_logs(vec![line])
            .pop()
            .unwrap_or_default()
    }
}

fn forward_logs(output: impl Read, mut file: File, secrets: Vec<String>) {
    let mut reader = BufReader::new(output);
    let mut pem = false;
    let mut oversized = false;
    let mut total = 0;
    loop {
        let mut bytes = Vec::new();
        let Ok(n) = Read::take(&mut reader, 8193).read_until(b'\n', &mut bytes) else {
            break;
        };
        if n == 0 {
            break;
        }
        let complete = bytes.ends_with(b"\n");
        let line = redact_line(
            String::from_utf8_lossy(&bytes).trim_end().to_string(),
            &mut pem,
            &secrets,
        );
        if n > 8192 || oversized || total >= 1024 * 1024 {
            oversized = !complete;
            continue;
        }
        oversized = !complete;
        if !complete {
            continue;
        }
        total += line.len();
        let _ = writeln!(file, "{line}");
        if let Ok(json) = serde_json::to_string(&line) {
            let _ = writeln!(std::io::stdout().lock(), "{json}");
        }
    }
}
impl Drop for RoutingGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        for family in ["-4", "-6"] {
            if let Ok(rules) = self.rules(family) {
                for rule in rules.iter().filter(|r| reserved_rule(r)) {
                    if let Some(priority) = rule["priority"].as_u64() {
                        let _ = Command::new(&self.ip)
                            .args([family, "rule", "del", "priority", &priority.to_string()])
                            .env_clear()
                            .stdin(Stdio::null())
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                }
            }
        }
    }
}

pub fn run() -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0
        || std::env::args().skip(1).collect::<Vec<_>>() != ["--tun-helper"]
    {
        return Err("Invocação inválida.".into());
    }
    if trusted(Path::new(HELPER))?
        != std::env::current_exe()
            .map_err(|_| "Helper inválido.")?
            .canonicalize()
            .map_err(|_| "Helper inválido.")?
    {
        return Err("Helper fora do caminho instalado.".into());
    }
    let uid: u32 = std::env::var("PKEXEC_UID")
        .map_err(|_| "Polkit obrigatório.")?
        .parse()
        .map_err(|_| "UID inválido.")?;
    if uid == 0 {
        return Err("A interface deve executar sem root.".into());
    }
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::umask(0o077);
    }
    // All reads are bounded; EOF from the GUI is also STOP. The first request
    // cannot block the elevated process forever while waiting for input.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(std::io::stdin());
        let mut first = String::new();
        let result = Read::take(&mut reader, (MAX_REQUEST + 1) as u64).read_line(&mut first);
        if result.is_err() || first.len() > MAX_REQUEST || !first.ends_with('\n') {
            let _ = tx.send(None);
            return;
        }
        let _ = tx.send(Some(first));
        let mut stop = [0; 5];
        let _ = reader.read_exact(&mut stop);
        STOP.store(true, Ordering::Relaxed);
    });
    let raw = rx
        .recv_timeout(Duration::from_secs(30))
        .map_err(|_| "Requisição ausente.")?
        .ok_or("Requisição inválida.")?;
    let env: Envelope = serde_json::from_str(&raw).map_err(|_| "Requisição inválida.")?;
    if env.token.len() != 32 || !env.token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Canal inválido.".into());
    }
    validate_tun_request(&env.request)?;
    let gui = PathBuf::from(format!("/proc/{}", env.gui_pid));
    if fs::metadata(&gui)
        .map_err(|_| "Interface encerrada.")?
        .uid()
        != uid
    {
        return Err("UID da interface inválido.".into());
    }
    // A pidfd prevents PID reuse from extending the privileged session.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, env.gui_pid, 0) as i32 };
    if fd < 0 {
        return Err("Kernel sem suporte seguro a pidfd (Linux 5.3+ necessário).".into());
    }
    use std::os::fd::FromRawFd;
    let gui_fd = unsafe { File::from_raw_fd(fd) };
    if fs::metadata(&gui)
        .map_err(|_| "Interface encerrada.")?
        .uid()
        != uid
    {
        return Err("UID inválido.".into());
    }
    let sidecar = trusted(Path::new(SIDECAR))?;
    let digest = format!(
        "{:x}",
        Sha256::digest(fs::read(&sidecar).map_err(|_| "Sidecar indisponível.")?)
    );
    if digest != env!("DISCORD_TUNNEL_SIDECAR_SHA256") {
        return Err("SHA-256 do sidecar inválido.".into());
    }
    // Never overwrite an existing interface belonging to another VPN.
    if Path::new("/sys/class/net/discord-tun").exists() {
        return Err("A interface discord-tun já existe. Encerre a sessão anterior.".into());
    }
    let rt = runtime()?;
    let mut routing = RoutingGuard::reserve()?;
    let mut config = match &env.request.endpoint {
        TunEndpointPayload::OpenVpn { ovpn } => build_singbox_config(SingboxMode::OpenVpnTun {
            ovpn,
            resolved_peer_ip: &env.request.resolved_peer_ip,
            probe: Some(&env.request.probe),
        }),
        TunEndpointPayload::WireGuard { wg } => build_singbox_config(SingboxMode::WireGuardTun {
            wg,
            resolved_peer_ip: &env.request.resolved_peer_ip,
            probe: Some(&env.request.probe),
        }),
    };
    crate::singbox_config::apply_custom_discord_path(
        &mut config,
        env.request.custom_discord_path.as_deref(),
    );
    config["log"]["level"] = serde_json::json!("warn");
    // Split tunneling is scoped to the invoking desktop user, including its
    // Flatpak/Snap processes; another logged-in user's Discord is unaffected.
    config["inbounds"][0]["include_uid"] = serde_json::json!([uid]);
    let config_bytes = serde_json::to_vec(&config).map_err(|_| "Configuração inválida.")?;
    let config_input = if env.request.session_only {
        Path::new("stdin")
    } else {
        crate::private_fs::write_private(&rt.config, &config_bytes)
            .map_err(|_| "Falha ao gravar configuração privada.")?;
        &rt.config
    };
    let mut check = Command::new(&sidecar)
        .args(["check", "-c"])
        .arg(config_input)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(if env.request.session_only {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Falha na validação TUN.")?;
    if env.request.session_only {
        crate::engine_config::feed(&mut check, &config_bytes)?;
    }
    if !check
        .wait()
        .map_err(|_| "Falha na validação TUN.")?
        .success()
    {
        return Err("Configuração TUN rejeitada pelo sing-box.".into());
    }
    if STOP.load(Ordering::Relaxed) {
        return Ok(());
    }
    let log = crate::private_fs::private_file(&rt.log).map_err(|_| "Falha no log privado.")?;
    let mut secrets = vec![env.token.clone(), env.request.probe.password.clone()];
    match &env.request.endpoint {
        TunEndpointPayload::WireGuard { wg } => {
            secrets.push(wg.private_key.clone());
            secrets.extend(wg.preshared_key.iter().cloned());
        }
        TunEndpointPayload::OpenVpn { ovpn } => {
            secrets.extend(ovpn.client_key_pem.lines().map(str::to_owned))
        }
    }
    routing.armed = true;
    let mut child = Command::new(&sidecar)
        .args(["run", "-c"])
        .arg(config_input)
        .current_dir("/run/discord-tunnel")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .creation_flags(0)
        .stdin(if env.request.session_only {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "Falha ao iniciar TUN.")?;
    if env.request.session_only {
        crate::engine_config::feed(&mut child, &config_bytes)?;
    }
    let output = child
        .stderr
        .take()
        .ok_or("Canal de diagnóstico indisponível.")?;
    let logger = std::thread::spawn(move || forward_logs(output, log, secrets));
    let mut engine = Engine(child);
    while !STOP.load(Ordering::Relaxed) {
        let mut poll = libc::pollfd {
            fd: gui_fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        if unsafe { libc::poll(&mut poll, 1, 200) } != 0
            || engine
                .0
                .try_wait()
                .map_err(|_| "Falha no processo TUN.")?
                .is_some()
        {
            break;
        }
    }
    drop(engine); // graceful SIGTERM before removing the private config/log.
    let _ = logger.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn elevated_logs_redact_bare_secrets_and_multiline_pem() {
        let mut pem = false;
        let secrets = vec![
            "wireguard-secret-value".to_string(),
            "random-auth-token".to_string(),
        ];
        for line in [
            "wireguard-secret-value",
            "random-auth-token",
            "-----BEGIN PRIVATE KEY-----",
            "pem-body",
            "-----END PRIVATE KEY-----",
        ] {
            assert_eq!(
                redact_line(line.into(), &mut pem, &secrets),
                "[Conteúdo sensível omitido]"
            );
        }
        assert_eq!(
            redact_line("TUN started".into(), &mut pem, &secrets),
            "TUN started"
        );
    }
    #[test]
    fn helper_rejects_user_writable_files() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("helper");
        fs::write(&file, b"fake").unwrap();
        assert!(trusted(&file).is_err());
    }
    #[test]
    fn envelope_never_accepts_an_executable_or_config_path() {
        assert!(serde_json::from_str::<Envelope>(
            r#"{"guiPid":1,"token":"test","executable":"/tmp/root"}"#
        )
        .is_err());
    }

    #[test]
    #[ignore = "requires root in an isolated network namespace"]
    fn isolated_tun_cleanup_after_stop_and_sidecar_crash() {
        assert_eq!(unsafe { libc::geteuid() }, 0);
        assert_eq!(
            std::env::var("DISCORD_TUNNEL_ISOLATED_TEST").as_deref(),
            Ok("1")
        );
        assert_ne!(
            fs::read_link("/proc/self/ns/net").unwrap(),
            fs::read_link("/proc/1/ns/net").unwrap(),
            "Never run this test on the host network"
        );
        let ip = ["/usr/sbin/ip", "/usr/bin/ip", "/sbin/ip", "/bin/ip"]
            .iter()
            .find_map(|p| trusted(Path::new(p)).ok())
            .unwrap();
        for args in [
            vec!["link", "set", "lo", "up"],
            vec!["link", "add", "test-uplink", "type", "dummy"],
            vec!["addr", "add", "198.18.0.2/24", "dev", "test-uplink"],
            vec!["link", "set", "test-uplink", "up"],
            vec!["route", "add", "default", "via", "198.18.0.1"],
        ] {
            assert!(Command::new(&ip).args(args).status().unwrap().success());
        }
        let binary = crate::tunnel::find_singbox_binary(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries"),
        )
        .unwrap();
        let wg = crate::wireguard::WireGuardConfig {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
            public_key: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=".into(),
            addresses: vec!["10.77.0.2/32".into()],
            dns: vec![],
            mtu: Some(1280),
            preshared_key: None,
            endpoint_host: "1.1.1.1".into(),
            endpoint_port: 51820,
            allowed_ips: vec!["0.0.0.0/0".into()],
            persistent_keepalive: None,
        };
        let probe = crate::singbox_config::ProbeConfig {
            port: 29193,
            username: "probe".into(),
            password: "isolated-test-password".into(),
        };
        for crash in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let config = dir.path().join("config.json");
            let cfg = build_singbox_config(SingboxMode::WireGuardTun {
                wg: &wg,
                resolved_peer_ip: "1.1.1.1",
                probe: Some(&probe),
            });
            crate::private_fs::write_private(&config, serde_json::to_vec(&cfg).unwrap()).unwrap();
            let mut routes = RoutingGuard::reserve().unwrap();
            let before4 = routes.rules("-4").unwrap();
            let before6 = routes.rules("-6").unwrap();
            routes.armed = true;
            let child = Command::new(&binary)
                .args(["run", "-c"])
                .arg(&config)
                .creation_flags(0)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let mut engine = Engine(child);
            let mut ready = false;
            for _ in 0..100 {
                if engine.0.try_wait().unwrap().is_some() {
                    break;
                }
                if std::net::TcpStream::connect(("127.0.0.1", probe.port)).is_ok() {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(ready, "TUN did not start in the isolated namespace");
            let mut stream = std::net::TcpStream::connect(("127.0.0.1", probe.port)).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream.write_all(&[5, 1, 0]).unwrap();
            let mut reply = [0; 2];
            stream.read_exact(&mut reply).unwrap();
            assert_eq!(
                reply,
                [5, 255],
                "probe must reject unauthenticated SOCKS clients"
            );
            if crash {
                engine.0.kill().unwrap();
                engine.0.wait().unwrap();
            }
            drop(engine);
            drop(routes);
            let clean = RoutingGuard::reserve().unwrap();
            assert_eq!(clean.rules("-4").unwrap(), before4);
            assert_eq!(clean.rules("-6").unwrap(), before6);
            let links = Command::new(&ip)
                .args(["link", "show", "dev", "discord-tun"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap();
            assert!(!links.success(), "orphan TUN interface");
        }
        // Exercise the installed helper's stdin control channel and GUI pidfd.
        // Polkit authorization itself remains a desktop acceptance test.
        use std::os::unix::process::CommandExt;
        for (gui_crash, session_only) in
            [(false, false), (true, false), (false, true), (true, true)]
        {
            let mut gui = Command::new("/usr/bin/sleep")
                .arg("60")
                .uid(1001)
                .gid(1001)
                .spawn()
                .unwrap();
            let mut helper = Command::new(HELPER)
                .arg("--tun-helper")
                .env_clear()
                .env("PKEXEC_UID", "1001")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let config = PathBuf::from(format!(
                "/run/discord-tunnel/config-tun-{}.json",
                helper.id()
            ));
            let envelope = Envelope {
                gui_pid: gui.id(),
                token: "0123456789abcdef0123456789abcdef".into(),
                request: TunHelperRequest {
                    custom_discord_path: None,
                    session_only,
                    endpoint: TunEndpointPayload::WireGuard { wg: wg.clone() },
                    resolved_peer_ip: "1.1.1.1".into(),
                    probe: probe.clone(),
                },
            };
            let mut control = helper.stdin.take().unwrap();
            serde_json::to_writer(&mut control, &envelope).unwrap();
            control.write_all(b"\n").unwrap();
            let mut ready = false;
            for _ in 0..100 {
                if helper.try_wait().unwrap().is_some() {
                    break;
                }
                if std::net::TcpStream::connect(("127.0.0.1", probe.port)).is_ok() {
                    ready = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(ready, "Installed helper did not start");
            if session_only {
                assert!(
                    !config.exists(),
                    "Session-only config must never be written to disk"
                );
            } else {
                let stored = fs::read_to_string(&config).unwrap();
                let parsed: serde_json::Value = serde_json::from_str(&stored).unwrap();
                assert_eq!(
                    parsed["inbounds"][0]["include_uid"],
                    serde_json::json!([1001])
                );
                assert_eq!(fs::metadata(&config).unwrap().mode() & 0o777, 0o600);
            }
            let cmdline = fs::read(format!("/proc/{}/cmdline", helper.id())).unwrap();
            assert!(!String::from_utf8_lossy(&cmdline).contains(&envelope.token));
            assert!(!String::from_utf8_lossy(&cmdline).contains(&probe.password));
            if gui_crash {
                gui.kill().unwrap();
                gui.wait().unwrap();
            } else {
                control.write_all(b"STOP\n").unwrap();
            }
            drop(control);
            let deadline = Instant::now() + Duration::from_secs(8);
            while helper.try_wait().unwrap().is_none() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            assert!(helper.try_wait().unwrap().is_some(), "Helper did not stop");
            if !gui_crash {
                let _ = gui.kill();
                let _ = gui.wait();
            }
            assert!(!config.exists(), "Private config was not removed");
            assert!(!Path::new("/run/discord-tunnel/singbox-tun.log").exists());
            RoutingGuard::reserve().expect("orphan policy rules");
            assert!(!Command::new(&ip)
                .args(["link", "show", "dev", "discord-tun"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .unwrap()
                .success());
        }
    }
}
