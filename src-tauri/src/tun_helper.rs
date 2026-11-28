use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject};

const PROCESS_SYNCHRONIZE: u32 = 0x0010_0000;

use crate::job_object::KillOnCloseJob;
use crate::singbox_config::{build_singbox_config, ProbeConfig, SingboxMode};
use crate::tunnel::find_singbox_binary;
use crate::vpngate::{is_public_unicast_ip, validate_openvpn_config, OpenVpnConfig};
use crate::wireguard::WireGuardConfig;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TunEndpointPayload {
    OpenVpn { ovpn: OpenVpnConfig },
    WireGuard { wg: WireGuardConfig },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunHelperRequest {
    pub endpoint: TunEndpointPayload,
    pub resolved_peer_ip: String,
    pub probe: ProbeConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunHelperArgs {
    pub gui_pid: u32,
    pub ctrl_port: u16,
    pub token: String,
}

pub fn parse_tun_helper_args(args: &[String]) -> Option<TunHelperArgs> {
    if !args.iter().any(|a| a == "--tun-helper") {
        return None;
    }
    let mut gui_pid: Option<u32> = None;
    let mut ctrl_port: Option<u16> = None;
    let mut token: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--gui-pid" if i + 1 < args.len() => {
                gui_pid = args[i + 1].parse().ok();
                i += 2;
            }
            "--ctrl-port" if i + 1 < args.len() => {
                ctrl_port = args[i + 1].parse().ok();
                i += 2;
            }
            "--token" if i + 1 < args.len() => {
                token = Some(args[i + 1].clone());
                i += 2;
            }
            _ => i += 1,
        }
    }

    Some(TunHelperArgs {
        gui_pid: gui_pid?,
        ctrl_port: ctrl_port?,
        token: token.filter(|t| t.len() >= 16)?,
    })
}

pub fn validate_tun_request(req: &TunHelperRequest) -> Result<(), String> {
    let peer_ip: IpAddr = req
        .resolved_peer_ip
        .parse()
        .map_err(|_| "IP do servidor TUN inválido.".to_string())?;
    if !is_public_unicast_ip(peer_ip) {
        return Err("IP do servidor TUN deve ser público.".to_string());
    }
    if req.probe.port < 1024 || req.probe.password.len() < 16 {
        return Err("Configuração de sonda TUN inválida.".to_string());
    }
    match &req.endpoint {
        TunEndpointPayload::OpenVpn { ovpn } => {
            validate_openvpn_config(ovpn).map_err(|e| e.to_string())
        }
        TunEndpointPayload::WireGuard { wg } => {
            if wg.private_key.is_empty()
                || wg.public_key.is_empty()
                || wg.addresses.is_empty()
                || wg.endpoint_port == 0
            {
                return Err("Configuração WireGuard TUN inválida.".to_string());
            }
            Ok(())
        }
    }
}

pub fn elevated_runtime_dir() -> PathBuf {
    let base = std::env::var("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"));
    base.join("DiscordTunnel").join("runtime")
}

fn resolve_helper_binaries_dir() -> Result<PathBuf, String> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if find_singbox_binary(parent).is_ok() {
                return Ok(parent.to_path_buf());
            }
        }
    }
    #[cfg(debug_assertions)]
    {
        let dev_bins = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries");
        if find_singbox_binary(&dev_bins).is_ok() {
            return Ok(dev_bins);
        }
    }
    Err("Binário sing-box não encontrado ao lado do executável.".to_string())
}

/// Entrypoint executed when `discord-tunnel.exe --tun-helper ...` runs elevated.
/// Never executes PowerShell or reads untrusted raw sing-box configs from %APPDATA%.
pub fn run_elevated_tun_helper(args: TunHelperArgs) -> Result<(), String> {
    let mut stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::from(([127, 0, 0, 1], args.ctrl_port)),
        Duration::from_secs(10),
    )
    .map_err(|e| format!("Falha ao conectar no controle da GUI: {e}"))?;

    stream
        .write_all(format!("{}\n", args.token).as_bytes())
        .map_err(|e| format!("Falha no handshake do helper TUN: {e}"))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("Falha ao clonar stream de controle: {e}"))?,
    );
    let mut req_line = String::new();
    reader
        .read_line(&mut req_line)
        .map_err(|e| format!("Falha ao ler configuração TUN: {e}"))?;

    let req: TunHelperRequest = serde_json::from_str(req_line.trim())
        .map_err(|e| format!("Requisição TUN malformada: {e}"))?;
    validate_tun_request(&req)?;

    let binaries_dir = resolve_helper_binaries_dir()?;
    let singbox = find_singbox_binary(&binaries_dir)?;

    let runtime_dir = elevated_runtime_dir();
    std::fs::create_dir_all(&runtime_dir)
        .map_err(|e| format!("Falha ao criar pasta elevada: {e}"))?;

    let pid = std::process::id();
    let cfg_path = runtime_dir.join(format!("config-tun-{pid}.json"));
    let log_path = runtime_dir.join("singbox-tun.log");

    let cfg_json = match &req.endpoint {
        TunEndpointPayload::OpenVpn { ovpn } => build_singbox_config(SingboxMode::OpenVpnTun {
            ovpn,
            resolved_peer_ip: &req.resolved_peer_ip,
            probe: Some(&req.probe),
        }),
        TunEndpointPayload::WireGuard { wg } => build_singbox_config(SingboxMode::WireGuardTun {
            wg,
            resolved_peer_ip: &req.resolved_peer_ip,
            probe: Some(&req.probe),
        }),
    };

    let cfg_text = serde_json::to_string_pretty(&cfg_json)
        .map_err(|e| format!("Falha ao serializar config TUN: {e}"))?;
    std::fs::write(&cfg_path, cfg_text)
        .map_err(|e| format!("Falha ao gravar config TUN: {e}"))?;

    struct FileGuard(PathBuf);
    impl Drop for FileGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _cfg_guard = FileGuard(cfg_path.clone());

    let job = KillOnCloseJob::new().map_err(|e| format!("Falha ao criar Job Object TUN: {e}"))?;
    let stderr_stdio = File::create(&log_path)
        .map(Stdio::from)
        .unwrap_or_else(|_| Stdio::null());

    let mut child = Command::new(&singbox)
        .args(["run", "-c"])
        .arg(&cfg_path)
        .current_dir(&binaries_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_stdio)
        .spawn()
        .map_err(|e| format!("Falha ao iniciar sing-box TUN: {e}"))?;

    if let Err(e) = job.assign(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("Falha ao vincular sing-box TUN ao Job Object: {e}"));
    }

    let gui_handle = unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, args.gui_pid) };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));

    let mut ctrl_buf = String::new();
    loop {
        if child.try_wait().ok().flatten().is_some() {
            break;
        }
        if !gui_handle.is_null() {
            let signaled = unsafe { WaitForSingleObject(gui_handle, 0) == WAIT_OBJECT_0 };
            if signaled {
                break;
            }
        }
        ctrl_buf.clear();
        match reader.read_line(&mut ctrl_buf) {
            Ok(0) => break, // Parent disconnected or crashed
            Ok(_) if ctrl_buf.trim().eq_ignore_ascii_case("STOP") => break,
            Ok(_) => {}
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut => {}
            Err(_) => break,
        }
    }

    if !gui_handle.is_null() {
        unsafe { CloseHandle(gui_handle) };
    }
    let _ = child.kill();
    let _ = child.wait();
    drop(job);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tun_helper_args_and_rejects_short_token() {
        let args: Vec<String> = vec![
            "discord-tunnel.exe",
            "--tun-helper",
            "--gui-pid",
            "1234",
            "--ctrl-port",
            "54321",
            "--token",
            "0123456789abcdef0123456789abcdef",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_tun_helper_args(&args).expect("valid args");
        assert_eq!(parsed.gui_pid, 1234);
        assert_eq!(parsed.ctrl_port, 54321);

        let short_tok: Vec<String> = vec![
            "discord-tunnel.exe",
            "--tun-helper",
            "--gui-pid",
            "1234",
            "--ctrl-port",
            "54321",
            "--token",
            "short",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        assert!(parse_tun_helper_args(&short_tok).is_none());
    }

    #[test]
    fn validates_tun_request_rejecting_private_peer_ip() {
        let req = TunHelperRequest {
            endpoint: TunEndpointPayload::WireGuard {
                wg: WireGuardConfig {
                    private_key: "k=".to_string(),
                    addresses: vec!["10.2.0.2/32".to_string()],
                    dns: vec![],
                    mtu: None,
                    public_key: "p=".to_string(),
                    preshared_key: None,
                    endpoint_host: "127.0.0.1".to_string(),
                    endpoint_port: 51820,
                    allowed_ips: vec!["0.0.0.0/0".to_string()],
                    persistent_keepalive: None,
                },
            },
            resolved_peer_ip: "127.0.0.1".to_string(),
            probe: ProbeConfig {
                port: 10809,
                username: "probe".to_string(),
                password: "0123456789abcdef0123456789abcdef".to_string(),
            },
        };
        assert!(validate_tun_request(&req).is_err());
    }
}
