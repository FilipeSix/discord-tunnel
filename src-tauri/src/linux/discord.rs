use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscordInstallation {
    pub channel: String,
    pub exe_name: String,
    pub exe_path: PathBuf,
    pub running: bool,
}

pub fn build_proxy_launch_args(port: u16) -> Vec<String> {
    vec![
        format!("--proxy-server=socks5://127.0.0.1:{port}"),
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".into(),
    ]
}

fn is_user_process(pid: u32, expected: &Path) -> bool {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let own = std::fs::metadata(&root)
        .map(|m| m.uid() == unsafe { libc::geteuid() })
        .unwrap_or(false);
    own && std::fs::read_link(root.join("exe"))
        .map(|p| p == expected)
        .unwrap_or(false)
}

fn exact_pids(exe: &Path) -> Vec<u32> {
    let Ok(expected) = exe.canonicalize() else {
        return vec![];
    };
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return vec![];
    };
    entries
        .flatten()
        .filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok())
        .filter(|pid| is_user_process(*pid, &expected))
        .collect()
}

fn executable(path: &Path) -> Option<PathBuf> {
    let path = path.canonicalize().ok()?;
    let meta = path.metadata().ok()?;
    (meta.is_file() && meta.permissions().mode() & 0o111 != 0).then_some(path)
}

pub fn detect_installations() -> Vec<DiscordInstallation> {
    let mut candidates: Vec<(&str, PathBuf)> = [
        ("Discord", "/usr/bin/discord"),
        ("Discord", "/opt/discord/Discord"),
        ("Discord PTB", "/usr/bin/discord-ptb"),
        ("Discord PTB", "/opt/discord-ptb/DiscordPTB"),
        ("Discord Canary", "/usr/bin/discord-canary"),
        ("Discord Canary", "/opt/discord-canary/DiscordCanary"),
        ("Discord", "/usr/share/discord/Discord"),
    ]
    .into_iter()
    .map(|(label, path)| (label, PathBuf::from(path)))
    .collect();
    if let Some(home) = std::env::var_os("HOME") {
        candidates.push((
            "Discord",
            PathBuf::from(home).join(".local/share/discord/Discord"),
        ));
    }
    // Prefer real binaries over distro wrapper scripts, and de-duplicate symlinks.
    let mut seen = HashSet::new();
    let mut found = vec![];
    for (channel, candidate) in candidates {
        let Some(path) = executable(&candidate) else {
            continue;
        };
        let mut magic = [0; 4];
        use std::io::Read;
        let elf = std::fs::File::open(&path)
            .and_then(|mut f| f.read_exact(&mut magic))
            .is_ok()
            && magic == *b"\x7fELF";
        if !elf || !seen.insert(path.clone()) {
            continue;
        }
        found.push(DiscordInstallation {
            channel: channel.into(),
            exe_name: path.file_name().unwrap().to_string_lossy().into(),
            running: !exact_pids(&path).is_empty(),
            exe_path: path,
        });
    }
    found
}

pub fn restart_discord(exe: &Path, socks_port: Option<u16>) -> Result<(), String> {
    let expected = executable(exe).ok_or("Executável do Discord não encontrado.")?;
    for pid in exact_pids(&expected) {
        // Re-check identity immediately before signaling; never kill by process name.
        if is_user_process(pid, &expected)
            && unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } != 0
        {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("Feche o Discord manualmente: {err}"));
            }
        }
    }
    for _ in 0..20 {
        if exact_pids(&expected).is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    if !exact_pids(&expected).is_empty() {
        return Err("O Discord não encerrou. Feche-o manualmente e tente novamente.".into());
    }
    let mut cmd = Command::new(&expected);
    if let Some(port) = socks_port {
        cmd.args(build_proxy_launch_args(port));
    }
    let mut child = cmd
        .current_dir(expected.parent().unwrap())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("Falha ao iniciar o Discord: {e}"))?;
    // Reap Discord after it exits; dropping std::process::Child alone leaves a zombie on Unix.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proxy_arguments_keep_dns_inside_the_proxy() {
        let args = build_proxy_launch_args(10808);
        assert_eq!(args[0], "--proxy-server=socks5://127.0.0.1:10808");
        assert_eq!(
            args[1],
            "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
        );
    }
    #[test]
    fn process_detection_does_not_match_a_filename_only() {
        assert!(exact_pids(Path::new("/nonexistent/discord")).is_empty());
        let own = std::fs::read_link("/proc/self/exe").unwrap();
        assert!(is_user_process(std::process::id(), &own));
        assert!(!is_user_process(
            std::process::id(),
            Path::new("/tmp/discord")
        ));
    }
}
