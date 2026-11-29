use std::{
    io::Read,
    path::{Path, PathBuf},
};

/// This is a user-selected native Discord binary, never a command or script.
pub fn validate(path: &Path) -> Result<PathBuf, String> {
    let invalid = || {
        "Escolha o binário nativo Discord, DiscordPTB, DiscordCanary ou Vesktop; scripts e atalhos não são aceitos.".to_string()
    };
    let text = path.to_str().ok_or_else(invalid)?;
    if !path.is_absolute() || text.len() > 512 || text.chars().any(char::is_control) {
        return Err(invalid());
    }
    let resolved = path.canonicalize().map_err(|_| invalid())?;
    #[cfg(windows)]
    let resolved = PathBuf::from(
        resolved
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .unwrap_or(&resolved.to_string_lossy())
            .to_string(),
    );
    let name = resolved
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?
        .to_ascii_lowercase();
    #[cfg(windows)]
    let valid_name = [
        "discord.exe",
        "discordptb.exe",
        "discordcanary.exe",
        "vesktop.exe",
    ]
    .contains(&name.as_str());
    #[cfg(target_os = "linux")]
    let valid_name = [
        "discord",
        "discordptb",
        "discordcanary",
        "discord-ptb",
        "discord-canary",
        "vesktop",
        ".discord-wrapped",
        ".discordptb-wrapped",
        ".discordcanary-wrapped",
        ".vesktop-wrapped",
    ]
    .contains(&name.as_str());
    if !valid_name || !resolved.is_file() {
        return Err(invalid());
    }
    if resolved
        .to_str()
        .is_none_or(|s| s.len() > 512 || s.chars().any(char::is_control))
    {
        return Err(invalid());
    }
    let mut magic = [0u8; 4];
    std::fs::File::open(&resolved)
        .and_then(|mut f| f.read_exact(&mut magic))
        .map_err(|_| invalid())?;
    #[cfg(windows)]
    if &magic[..2] != b"MZ" {
        return Err(invalid());
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        if magic != *b"\x7fELF"
            || resolved
                .metadata()
                .map_err(|_| invalid())?
                .permissions()
                .mode()
                & 0o111
                == 0
        {
            return Err(invalid());
        }
    }
    Ok(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_shell_commands_scripts_and_wrong_binary_names() {
        assert!(validate(Path::new("discord --flag")).is_err());
        let root = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "Discord.exe"
        } else {
            "Discord"
        };
        let file = root.path().join(name);
        std::fs::write(&file, b"#!/bin/sh\necho unsafe").unwrap();
        assert!(validate(&file).is_err());
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        std::fs::write(&file, if cfg!(windows) { b"MZ00" } else { b"\x7fELF" }).unwrap();
        assert!(validate(&file).is_ok());
        let wrong = root.path().join("other-tool");
        std::fs::rename(&file, &wrong).unwrap();
        assert!(validate(&wrong).is_err());
    }
}
