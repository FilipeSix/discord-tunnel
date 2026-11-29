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
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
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
    control: Option<ChildStdin>,
}
impl Session {
    pub fn exited(&mut self) -> bool {
        self.child.try_wait().ok().flatten().is_some()
    }
    pub fn stop(&mut self) {
        if let Some(mut pipe) = self.control.take() {
            let _ = pipe.write_all(b"STOP\n");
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
    let data = serde_json::to_vec(&Envelope {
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
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Não foi possível abrir a autenticação Polkit.")?;
    let mut pipe = child.stdin.take().ok_or("Canal TUN indisponível.")?;
    if pipe
        .write_all(&data)
        .and_then(|_| pipe.write_all(b"\n"))
        .is_err()
    {
        drop(pipe);
        let _ = child.wait();
        return Err("A autenticação TUN foi cancelada.".into());
    }
    Ok(Session {
        child,
        control: Some(pipe),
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
    config["log"]["level"] = serde_json::json!("warn");
    crate::private_fs::write_private(
        &rt.config,
        serde_json::to_vec(&config).map_err(|_| "Configuração inválida.")?,
    )
    .map_err(|_| "Falha ao gravar configuração privada.")?;
    // Check errors are deliberately not forwarded: some versions quote config fields.
    let status = Command::new(&sidecar)
        .args(["check", "-c"])
        .arg(&rt.config)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| "Falha na validação TUN.")?;
    if !status.success() {
        return Err("Configuração TUN rejeitada pelo sing-box.".into());
    }
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = stop_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        libc::umask(0o077);
    }
    let log = crate::private_fs::private_file(&rt.log).map_err(|_| "Falha no log privado.")?;
    let child = Command::new(&sidecar)
        .args(["run", "-c"])
        .arg(&rt.config)
        .current_dir("/run/discord-tunnel")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .creation_flags(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(log))
        .spawn()
        .map_err(|_| "Falha ao iniciar TUN.")?;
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
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
