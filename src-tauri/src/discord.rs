use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_TERMINATE,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscordInstallation {
    pub channel: String,
    pub exe_name: String,
    pub exe_path: PathBuf,
    pub running: bool,
}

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

fn normalized_path_str(p: &Path) -> String {
    let canonical = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = canonical.to_string_lossy().to_ascii_lowercase();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

fn query_process_image_path(pid: u32) -> Option<PathBuf> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
    unsafe { CloseHandle(handle) };
    if ok == 0 || len == 0 {
        return None;
    }
    let os = OsString::from_wide(&buf[..len as usize]);
    Some(PathBuf::from(os))
}

/// Enumerates PIDs whose exact image path matches `exe_path` (never relies on CWD or filename-only taskkill).
fn find_pids_by_exact_path(exe_path: &Path) -> Vec<u32> {
    let Some(exe_name) = exe_path.file_name().and_then(|n| n.to_str()) else {
        return Vec::new();
    };
    let expected_name = exe_name.to_ascii_lowercase();
    let expected_full = normalized_path_str(exe_path);

    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return Vec::new();
    }

    let mut pids = Vec::new();
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let name_len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let proc_name = OsString::from_wide(&entry.szExeFile[..name_len])
                .to_string_lossy()
                .to_ascii_lowercase();

            if proc_name == expected_name {
                if let Some(full) = query_process_image_path(entry.th32ProcessID) {
                    if normalized_path_str(&full) == expected_full {
                        pids.push(entry.th32ProcessID);
                    }
                }
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }

    unsafe { CloseHandle(snap) };
    pids
}

fn is_exe_running(exe_path: &Path) -> bool {
    !find_pids_by_exact_path(exe_path).is_empty()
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
            let running = is_exe_running(&exe_path);
            found.push(DiscordInstallation {
                channel: label.to_string(),
                exe_name: exe_name.to_string(),
                exe_path,
                running,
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

pub fn manual_installation(path: &Path) -> Result<DiscordInstallation, String> {
    let path = crate::manual_discord::validate(path)?;
    Ok(DiscordInstallation {
        channel: "Discord manual".into(),
        exe_name: path.file_name().unwrap().to_string_lossy().into_owned(),
        running: is_exe_running(&path),
        exe_path: path,
    })
}

pub fn restart_discord(exe_path: &Path, socks_port: Option<u16>) -> Result<(), String> {
    if !exe_path.is_file() {
        return Err(format!(
            "Executável do Discord não encontrado em {}.",
            exe_path.display()
        ));
    }

    let pids = find_pids_by_exact_path(exe_path);
    if !pids.is_empty() {
        for pid in pids {
            let handle = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if !handle.is_null() {
                unsafe {
                    let _ = TerminateProcess(handle, 1);
                    CloseHandle(handle);
                }
            }
        }

        wait_until_exited(
            || is_exe_running(exe_path),
            12,
            std::time::Duration::from_millis(200),
        )?;
    }

    let mut cmd = Command::new(exe_path);
    if let Some(parent) = exe_path.parent() {
        cmd.current_dir(parent);
    }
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

    #[test]
    fn exact_path_lookup_ignores_nonexistent_path() {
        let bogus = Path::new(r"C:\NonExistentFolder\Discord.exe");
        assert!(find_pids_by_exact_path(bogus).is_empty());
    }
}
