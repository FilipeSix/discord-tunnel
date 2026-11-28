use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscordInstallation {
    pub channel: String,
    pub exe_name: String,
    pub exe_path: PathBuf,
    pub running: bool,
}

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn parse_app_version(dir_name: &str) -> Option<Vec<u32>> {
    let rest = dir_name.strip_prefix("app-")?;
    let parts: Option<Vec<u32>> = rest.split('.').map(|s| s.parse::<u32>().ok()).collect();
    parts.filter(|v| !v.is_empty())
}

pub fn find_latest_discord_exe(channel_root: &Path, exe_name: &str) -> Option<PathBuf> {
    let entries = std::fs::read_dir(channel_root).ok()?;
    let mut best: Option<(Vec<u32>, PathBuf)> = None;

    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let Some(ver) = parse_app_version(name) else {
            continue;
        };
        let exe = path.join(exe_name);
        if !exe.is_file() {
            continue;
        }
        let is_newer = best.as_ref().map(|(bver, _)| ver > *bver).unwrap_or(true);
        if is_newer {
            best = Some((ver, exe));
        }
    }

    best.map(|(_, exe)| exe)
}

pub fn build_proxy_launch_args(socks_port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=socks5://127.0.0.1:{socks_port}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string(),
    ]
}

fn is_process_running(exe_name: &str) -> bool {
    let filter = format!("IMAGENAME eq {exe_name}");
    let Ok(out) = Command::new("tasklist")
        .args(["/FI", &filter, "/NH", "/FO", "CSV"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return false;
    };
    let stdout = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    stdout.contains(&exe_name.to_ascii_lowercase())
}

pub fn detect_installations() -> Vec<DiscordInstallation> {
    let Ok(local_app_data) = std::env::var("LOCALAPPDATA") else {
        return Vec::new();
    };
    let base = PathBuf::from(local_app_data);
    let channels = [
        ("Discord", "Discord", "Discord.exe"),
        ("Discord PTB", "DiscordPTB", "DiscordPTB.exe"),
        ("Discord Canary", "DiscordCanary", "DiscordCanary.exe"),
    ];

    let mut found = Vec::new();
    for (label, folder, exe_name) in channels {
        let root = base.join(folder);
        if let Some(exe_path) = find_latest_discord_exe(&root, exe_name) {
            found.push(DiscordInstallation {
                channel: label.to_string(),
                exe_name: exe_name.to_string(),
                exe_path,
                running: is_process_running(exe_name),
            });
        }
    }
    found
}

pub fn wait_until_exited<F>(
    mut is_running: F,
    max_checks: usize,
    interval: std::time::Duration,
) -> Result<(), String>
where
    F: FnMut() -> bool,
{
    for _ in 0..max_checks {
        if !is_running() {
            return Ok(());
        }
        std::thread::sleep(interval);
    }
    if !is_running() {
        return Ok(());
    }
    Err(
        "Não foi possível fechar o Discord automaticamente (ele pode estar rodando como Administrador). Feche o Discord manualmente e clique em Reiniciar."
            .to_string(),
    )
}

pub fn restart_discord(exe_path: &Path, socks_port: Option<u16>) -> Result<(), String> {
    if !exe_path.is_file() {
        return Err(format!(
            "Executável do Discord não encontrado em {}.",
            exe_path.display()
        ));
    }
    let exe_name = exe_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Nome do executável do Discord inválido.".to_string())?;

    if is_process_running(exe_name) {
        let _ = Command::new("taskkill")
            .args(["/F", "/IM", exe_name])
            .creation_flags(CREATE_NO_WINDOW)
            .output();

        wait_until_exited(
            || is_process_running(exe_name),
            12,
            std::time::Duration::from_millis(200),
        )?;
    }

    let mut cmd = Command::new(exe_path);
    if let Some(port) = socks_port {
        cmd.args(build_proxy_launch_args(port));
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Falha ao iniciar o Discord: {e}"))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_highest_semver_app_directory_with_existing_exe() {
        let root = tempfile::tempdir().unwrap();
        let v1 = root.path().join("app-1.0.9269");
        let v2 = root.path().join("app-1.0.9270");
        let v10 = root.path().join("app-1.0.10000");
        let empty = root.path().join("app-1.0.99999");

        std::fs::create_dir_all(&v1).unwrap();
        std::fs::create_dir_all(&v2).unwrap();
        std::fs::create_dir_all(&v10).unwrap();
        std::fs::create_dir_all(&empty).unwrap();

        std::fs::write(v1.join("Discord.exe"), b"").unwrap();
        std::fs::write(v2.join("Discord.exe"), b"").unwrap();
        std::fs::write(v10.join("Discord.exe"), b"").unwrap();
        // empty has no Discord.exe and must be ignored; 10000 > 9270 numerically (not lexicographically!)

        let found = find_latest_discord_exe(root.path(), "Discord.exe").unwrap();
        assert_eq!(found, v10.join("Discord.exe"));
    }

    #[test]
    fn returns_none_when_discord_directory_missing() {
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("nonexistent");
        assert!(find_latest_discord_exe(&missing, "Discord.exe").is_none());
    }

    #[test]
    fn builds_exact_chromium_proxy_and_dns_resolver_args() {
        let args = build_proxy_launch_args(10808);
        assert_eq!(
            args,
            vec![
                "--proxy-server=socks5://127.0.0.1:10808",
                "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
            ]
        );
    }

    #[test]
    fn wait_for_process_exit_returns_error_when_elevated_discord_refuses_to_close() {
        let err = wait_until_exited(|| true, 3, std::time::Duration::from_millis(1)).unwrap_err();
        assert!(err.contains("Administrador"));

        let mut checks = 0;
        wait_until_exited(
            || {
                checks += 1;
                checks < 2
            },
            5,
            std::time::Duration::from_millis(1),
        )
        .expect("should succeed once process exits");
    }
}
