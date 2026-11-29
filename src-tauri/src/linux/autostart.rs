use std::{
    io,
    path::{Path, PathBuf},
};

fn autostart_path() -> Result<PathBuf, String> {
    let base = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".config")))
        .ok_or("Não foi possível localizar a pasta de configuração da sessão.")?;
    Ok(base.join("autostart/discord-tunnel.desktop"))
}

pub fn desktop_entry(exe: &Path) -> Result<String, String> {
    let path = exe.to_str().ok_or("Caminho do aplicativo inválido.")?;
    if !exe.is_absolute() || path.contains(['\n', '\r', '\0', '=']) {
        return Err("Caminho do aplicativo inválido.".into());
    }
    // Desktop Entry Exec quoting has two escaping layers. Field codes must be escaped too.
    let quoted = path
        .replace('\\', "\\\\\\\\")
        .replace('"', "\\\\\\\"")
        .replace('`', "\\\\`")
        .replace('$', "\\\\$")
        .replace('%', "%%");
    Ok(format!("[Desktop Entry]\nType=Application\nName=Discord Tunnel\nExec=\"{quoted}\" --minimized\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"))
}

// Keep the persisted setting/API names compatible with previous Windows versions.
pub fn set_windows_autostart(enabled: bool, exe_path: &Path) -> Result<(), String> {
    let path = autostart_path()?;
    if enabled {
        let appimage = std::env::var_os("APPIMAGE")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && p.is_file());
        let entry = desktop_entry(appimage.as_deref().unwrap_or(exe_path))?;
        std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::write(&path, entry)
            .map_err(|e| format!("Falha ao ativar início com a sessão: {e}"))?;
    } else if let Err(e) = std::fs::remove_file(&path) {
        if e.kind() != io::ErrorKind::NotFound {
            return Err(e.to_string());
        }
    }
    Ok(())
}

pub fn is_windows_autostart_enabled() -> bool {
    autostart_path().map(|p| p.is_file()).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quotes_desktop_exec_without_expanding_shell_or_field_codes() {
        let entry = desktop_entry(Path::new("/home/test/App Images/100%/tunnel")).unwrap();
        assert!(entry.contains("Exec=\"/home/test/App Images/100%%/tunnel\" --minimized"));
        assert!(desktop_entry(Path::new("/tmp/app\nExec=bad")).is_err());
        assert!(desktop_entry(Path::new("relative/app")).is_err());
    }
}
