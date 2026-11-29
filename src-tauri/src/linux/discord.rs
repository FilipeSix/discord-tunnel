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
    #[serde(default)]
    pub kind: InstallationKind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum InstallationKind {
    #[default]
    Native,
    Wrapper,
    Flatpak,
    Snap,
}

const FLATPAK_IDS: &[&str] = &[
    "com.discordapp.Discord",
    "com.discordapp.DiscordCanary",
    "dev.vencord.Vesktop",
];

fn flatpak_command() -> Option<PathBuf> {
    [
        "/usr/bin/flatpak",
        "/bin/flatpak",
        "/run/current-system/sw/bin/flatpak",
    ]
    .iter()
    .find_map(|p| executable(Path::new(p)))
}

fn flatpak_pids(tool: &Path, app_id: &str) -> Vec<u32> {
    if !FLATPAK_IDS.contains(&app_id) {
        return vec![];
    }
    let Ok(output) = Command::new(tool)
        .args(["ps", "--columns=application,pid"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return vec![];
    };
    parse_flatpak_pids(&String::from_utf8_lossy(&output.stdout), app_id, |pid| {
        std::fs::metadata(format!("/proc/{pid}"))
            .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() })
    })
}

fn parse_flatpak_pids(output: &str, app_id: &str, owned: impl Fn(u32) -> bool) -> Vec<u32> {
    if !FLATPAK_IDS.contains(&app_id) {
        return vec![];
    }
    output
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            if fields.next()? != app_id {
                return None;
            }
            let pid = fields.next()?.parse::<u32>().ok()?;
            owned(pid).then_some(pid)
        })
        .collect()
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

fn cached_binaries(root: &Path) -> Vec<PathBuf> {
    let Ok(root) = root.canonicalize() else {
        return vec![];
    };
    let mut pending = vec![(root.clone(), 0)];
    let mut found = vec![];
    let mut visited = 0;
    while let Some((dir, depth)) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > 1024 {
                return found;
            }
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            if kind.is_dir() && depth < 4 {
                pending.push((entry.path(), depth + 1));
            }
            if !kind.is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if ![
                "discord",
                "discordptb",
                "discordcanary",
                ".discord-wrapped",
                ".discordptb-wrapped",
                ".discordcanary-wrapped",
                "vesktop",
                ".vesktop-wrapped",
            ]
            .contains(&name.as_str())
            {
                continue;
            }
            if let Some(exe) = executable(&entry.path()).filter(|p| p.starts_with(&root)) {
                found.push(exe);
            }
        }
    }
    found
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
        ("Discord", "/usr/share/discord/discord"),
        ("Discord", "/usr/lib/discord/Discord"),
        ("Discord", "/usr/lib64/discord/Discord"),
        ("Discord", "/opt/Discord/Discord"),
        ("Discord PTB", "/usr/lib/discord-ptb/DiscordPTB"),
        ("Discord PTB", "/usr/lib64/discord-ptb/DiscordPTB"),
        ("Discord Canary", "/usr/lib/discord-canary/DiscordCanary"),
        ("Discord Canary", "/usr/lib64/discord-canary/DiscordCanary"),
        ("Vesktop", "/usr/lib/vesktop/vesktop"),
        ("Vesktop", "/opt/Vesktop/vesktop"),
        ("Vesktop", "/usr/bin/vesktop"),
        ("Discord", "/run/current-system/sw/bin/discord"),
        ("Discord PTB", "/run/current-system/sw/bin/discord-ptb"),
        (
            "Discord Canary",
            "/run/current-system/sw/bin/discord-canary",
        ),
        ("Discord Snap", "/snap/bin/discord"),
    ]
    .into_iter()
    .map(|(label, path)| (label, PathBuf::from(path)))
    .collect();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        candidates.push(("Discord", home.join(".local/share/discord/Discord")));
        candidates.push(("Discord", home.join(".local/opt/Discord/Discord")));
        candidates.push(("Discord", home.join(".nix-profile/bin/discord")));
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        let data = std::env::var_os("XDG_DATA_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .unwrap_or_else(|| home.join(".local/share"));
        for (label, folder) in [
            ("Discord", "discord"),
            ("Discord PTB", "discordptb"),
            ("Discord Canary", "discordcanary"),
        ] {
            for root in [config.join(folder), data.join(folder)] {
                candidates.extend(cached_binaries(&root).into_iter().map(|p| (label, p)));
            }
        }
    }
    // Nix wrappers and the real Electron runtime often live in the same
    // immutable store output. Search only that output, with the same limits.
    let nix_runtimes: Vec<_> = candidates
        .iter()
        .flat_map(|(label, p)| {
            let path = p.canonicalize().ok();
            let root = path.as_ref().and_then(|p| {
                p.ancestors()
                    .find(|a| a.parent() == Some(Path::new("/nix/store")))
            });
            root.map(cached_binaries)
                .unwrap_or_default()
                .into_iter()
                .map(|p| (*label, p))
                .collect::<Vec<_>>()
        })
        .collect();
    candidates.extend(nix_runtimes);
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
        let snap = candidate == Path::new("/snap/bin/discord")
            && Path::new("/snap/discord/current/usr/share/discord/Discord").is_file();
        let script = magic.starts_with(b"#!");
        if (!elf && !script) || !seen.insert(path.clone()) {
            continue;
        }
        found.push(DiscordInstallation {
            channel: channel.into(),
            exe_name: path.file_name().unwrap().to_string_lossy().into(),
            running: !exact_pids(if snap {
                Path::new("/snap/discord/current/usr/share/discord/Discord")
            } else {
                &path
            })
            .is_empty(),
            kind: if snap {
                InstallationKind::Snap
            } else if script {
                InstallationKind::Wrapper
            } else {
                InstallationKind::Native
            },
            exe_path: if snap { candidate } else { path },
        });
    }
    // Prefer the real runtime over a wrapper of the same channel. Cached Arch
    // runtimes remain discoverable and can be stopped by their exact /proc path.
    let native_channels: HashSet<String> = found
        .iter()
        .filter(|i| i.kind == InstallationKind::Native)
        .map(|i| i.channel.clone())
        .collect();
    found.retain(|i| i.kind != InstallationKind::Wrapper || !native_channels.contains(&i.channel));
    if let Some(tool) = flatpak_command() {
        let mut roots = vec![PathBuf::from("/var/lib/flatpak/exports/bin")];
        if let Some(home) = std::env::var_os("HOME") {
            roots.push(PathBuf::from(home).join(".local/share/flatpak/exports/bin"));
        }
        for app_id in FLATPAK_IDS {
            if let Some(path) = roots.iter().map(|p| p.join(app_id)).find(|p| p.is_file()) {
                found.push(DiscordInstallation {
                    channel: format!(
                        "{} (Flatpak)",
                        if *app_id == "dev.vencord.Vesktop" {
                            "Vesktop"
                        } else if app_id.ends_with("Canary") {
                            "Discord Canary"
                        } else {
                            "Discord"
                        }
                    ),
                    exe_name: (*app_id).into(),
                    exe_path: path,
                    running: !flatpak_pids(&tool, app_id).is_empty(),
                    kind: InstallationKind::Flatpak,
                });
            }
        }
    }
    found
}

pub fn manual_installation(path: &Path) -> Result<DiscordInstallation, String> {
    let path = crate::manual_discord::validate(path)?;
    Ok(DiscordInstallation {
        channel: "Discord manual".into(),
        exe_name: path.file_name().unwrap().to_string_lossy().into_owned(),
        running: !exact_pids(&path).is_empty(),
        exe_path: path,
        kind: InstallationKind::Native,
    })
}

pub fn restart_discord(exe: &Path, socks_port: Option<u16>) -> Result<(), String> {
    let installation = detect_installations()
        .into_iter()
        .find(|i| i.exe_path == exe)
        .or_else(|| manual_installation(exe).ok())
        .ok_or("A instalação do Discord não está mais disponível.")?;
    if installation.kind == InstallationKind::Flatpak {
        let app_id = installation.exe_name.as_str();
        if !FLATPAK_IDS.contains(&app_id) {
            return Err("Flatpak não autorizado.".into());
        }
        let tool = flatpak_command().ok_or("Flatpak não encontrado.")?;
        if !flatpak_pids(&tool, app_id).is_empty() {
            let status = Command::new(&tool)
                .args(["kill", app_id])
                .status()
                .map_err(|_| "Falha ao encerrar o Flatpak.")?;
            if !status.success() {
                return Err("Feche o Discord Flatpak e tente novamente.".into());
            }
        }
        return launch(Command::new(tool), &["run", app_id], socks_port);
    }
    if installation.kind == InstallationKind::Snap {
        let runtime = Path::new("/snap/discord/current/usr/share/discord/Discord");
        stop_native(runtime)?;
        return launch(Command::new("/snap/bin/discord"), &[], socks_port);
    }
    if installation.kind == InstallationKind::Wrapper {
        // A shell wrapper is not the Electron runtime. Never kill by a guessed
        // basename or launch a second copy with silently ignored proxy flags.
        if !exact_pids(exe).is_empty() {
            return Err("Feche o Discord antes de reiniciar este launcher.".into());
        }
    }
    stop_native(exe)?;
    launch(Command::new(exe), &[], socks_port)
}

fn stop_native(exe: &Path) -> Result<(), String> {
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
    Ok(())
}

fn launch(mut cmd: Command, prefix: &[&str], socks_port: Option<u16>) -> Result<(), String> {
    cmd.args(prefix);
    if let Some(port) = socks_port {
        cmd.args(build_proxy_launch_args(port));
    }
    let mut child = cmd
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
    fn flatpak_matches_only_exact_allowed_ids_and_owned_pids() {
        let table = "com.discordapp.Discord 123\ncom.discordapp.DiscordCanary 124\ncom.discordapp.Discord 999\ncom.discordapp.Discord.evil 125\n";
        assert_eq!(
            parse_flatpak_pids(table, "com.discordapp.Discord", |pid| pid == 123),
            vec![123]
        );
        assert!(parse_flatpak_pids(table, "com.discordapp.Discord.evil", |_| true).is_empty());
        assert!(parse_flatpak_pids(table, "--help", |_| true).is_empty());
        assert!(parse_flatpak_pids(
            "com.discordapp.Discord nope",
            "com.discordapp.Discord",
            |_| true
        )
        .is_empty());
    }
    #[test]
    fn cached_runtime_detection_ignores_nonexecutables_and_symlink_escapes() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let version = root.path().join("1.0.0/modules/desktop");
        std::fs::create_dir_all(&version).unwrap();
        let binary = version.join("Discord");
        std::fs::write(&binary, b"\x7fELFtest").unwrap();
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_binary = outside.path().join("Discord");
        std::fs::write(&outside_binary, b"\x7fELFoutside").unwrap();
        std::fs::set_permissions(&outside_binary, std::fs::Permissions::from_mode(0o755)).unwrap();
        symlink(outside.path(), root.path().join("outside")).unwrap();
        assert_eq!(cached_binaries(root.path()), vec![binary.clone()]);
        std::fs::set_permissions(&binary, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(cached_binaries(root.path()).is_empty());
    }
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
