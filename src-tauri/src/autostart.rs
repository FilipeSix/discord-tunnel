use std::io::ErrorKind;
use std::path::Path;
use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
use winreg::RegKey;

pub const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
pub const RUN_VALUE_NAME: &str = "DiscordTunnel";

pub fn format_autostart_command(exe_path: &Path) -> String {
    format!("\"{}\" --minimized", exe_path.display())
}

pub fn set_windows_autostart(enabled: bool, exe_path: &Path) -> Result<(), String> {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let key = hkcu
        .open_subkey_with_flags(RUN_SUBKEY, KEY_WRITE)
        .map_err(|e| {
            format!("Não foi possível abrir o registro de inicialização do Windows: {e}")
        })?;

    if enabled {
        let cmd = format_autostart_command(exe_path);
        key.set_value(RUN_VALUE_NAME, &cmd)
            .map_err(|e| format!("Não foi possível ativar inicialização com o Windows: {e}"))?;
    } else if let Err(e) = key.delete_value(RUN_VALUE_NAME) {
        if e.kind() != ErrorKind::NotFound {
            return Err(format!(
                "Não foi possível desativar inicialização com o Windows: {e}"
            ));
        }
    }
    Ok(())
}

pub fn is_windows_autostart_enabled() -> bool {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let Ok(key) = hkcu.open_subkey_with_flags(RUN_SUBKEY, KEY_READ) else {
        return false;
    };
    key.get_value::<String, _>(RUN_VALUE_NAME)
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_quoted_exe_path_with_minimized_flag() {
        let cmd = format_autostart_command(Path::new(
            r"C:\Users\João Silva\AppData\Local\Discord Tunnel\discord-tunnel.exe",
        ));
        assert_eq!(
            cmd,
            r#""C:\Users\João Silva\AppData\Local\Discord Tunnel\discord-tunnel.exe" --minimized"#
        );
    }
}
