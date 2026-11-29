use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TunnelMode {
    Quick,
    WireGuard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum TransportMode {
    Proxy,
    Tun,
}

pub fn validate_transport(transport: TransportMode) -> Result<(), String> {
    if transport == TransportMode::Tun {
        if let Some(reason) = tun_unavailable_reason() {
            return Err(reason);
        }
    }
    Ok(())
}

pub fn tun_unavailable_reason() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        crate::tun_helper::unavailable_reason()
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireGuardProfile {
    pub id: String,
    pub label: String,
    pub encrypted_conf: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppSettings {
    #[serde(default)]
    pub custom_discord_path: Option<String>,
    pub mode: TunnelMode,
    pub transport: TransportMode,
    pub country: String,
    pub auto_restart_discord: bool,
    pub wireguard_conf_raw: Option<String>,
    pub wireguard_label: Option<String>,
    #[serde(default = "default_true")]
    pub auto_reconnect: bool,
    #[serde(default)]
    pub start_with_windows: bool,
    #[serde(default)]
    pub auto_connect_on_start: bool,
    #[serde(default)]
    pub wireguard_profiles: Vec<WireGuardProfile>,
    #[serde(default)]
    pub selected_wireguard_profile_id: Option<String>,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            custom_discord_path: None,
            mode: TunnelMode::Quick,
            transport: TransportMode::Proxy,
            country: "AUTO".to_string(),
            auto_restart_discord: true,
            wireguard_conf_raw: None,
            wireguard_label: None,
            auto_reconnect: true,
            start_with_windows: false,
            auto_connect_on_start: false,
            wireguard_profiles: Vec::new(),
            selected_wireguard_profile_id: None,
        }
    }
}

pub fn load_settings(path: &Path) -> AppSettings {
    match std::fs::read_to_string(path) {
        Ok(raw) => serde_json::from_str::<AppSettings>(&raw).unwrap_or_default(),
        Err(_) => AppSettings::default(),
    }
}

pub fn save_settings(path: &Path, settings: &AppSettings) -> std::io::Result<()> {
    let mut disk = settings.clone();
    disk.wireguard_profiles
        .retain(|p| !crate::session_secrets::is_session(&p.encrypted_conf));
    if disk
        .wireguard_conf_raw
        .as_deref()
        .is_some_and(crate::session_secrets::is_session)
    {
        disk.wireguard_conf_raw = disk
            .wireguard_profiles
            .first()
            .map(|p| p.encrypted_conf.clone());
        disk.wireguard_label = disk.wireguard_profiles.first().map(|p| p.label.clone());
        disk.selected_wireguard_profile_id = disk.wireguard_profiles.first().map(|p| p.id.clone());
        disk.auto_connect_on_start = false;
    }
    let settings = &disk;
    let opaque =
        |s: &str| s.is_empty() || s.starts_with("dpapi:") || s.starts_with("secret-service:");
    if settings
        .wireguard_conf_raw
        .as_deref()
        .is_some_and(|s| !opaque(s))
        || settings
            .wireguard_profiles
            .iter()
            .any(|p| !opaque(&p.encrypted_conf))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Um perfil deve ser protegido pelo chaveiro antes de salvar.",
        ));
    }
    if let Some(parent) = path.parent() {
        crate::private_fs::create_private_dir(parent)?;
    }
    let tmp = path.with_extension("json.tmp");
    let serialized = serde_json::to_string_pretty(settings)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    crate::private_fs::write_private(&tmp, serialized)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_profiles_never_reach_settings_or_replace_the_persisted_selection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let reference = crate::session_secrets::protect("PrivateKey=memory-secret").unwrap();
        let settings = AppSettings {
            wireguard_conf_raw: Some(reference.clone()),
            wireguard_label: Some("temporary".into()),
            selected_wireguard_profile_id: Some("temporary".into()),
            auto_connect_on_start: true,
            wireguard_profiles: vec![
                WireGuardProfile {
                    id: "saved".into(),
                    label: "saved".into(),
                    encrypted_conf: "dpapi:protected".into(),
                },
                WireGuardProfile {
                    id: "temporary".into(),
                    label: "temporary".into(),
                    encrypted_conf: reference.clone(),
                },
            ],
            ..AppSettings::default()
        };
        save_settings(&path, &settings).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            !text.contains("memory-secret")
                && !text.contains("ram:")
                && !text.contains("temporary")
        );
        let loaded = load_settings(&path);
        assert_eq!(
            loaded.selected_wireguard_profile_id.as_deref(),
            Some("saved")
        );
        assert!(!loaded.auto_connect_on_start);
        assert_eq!(settings.wireguard_profiles.len(), 2);
        assert_eq!(
            crate::session_secrets::unprotect(&reference).unwrap(),
            "PrivateKey=memory-secret"
        );
        crate::session_secrets::remove(&reference);
    }
    #[test]
    fn refuses_to_persist_an_unprotected_profile() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let mut settings = AppSettings {
            wireguard_conf_raw: Some("[Interface]\nPrivateKey=plaintext".into()),
            ..AppSettings::default()
        };
        assert!(save_settings(&path, &settings).is_err());
        assert!(!path.exists());
        settings.wireguard_conf_raw = None;
        settings.wireguard_profiles.push(WireGuardProfile {
            id: "test".into(),
            label: "test".into(),
            encrypted_conf: "plaintext".into(),
        });
        assert!(save_settings(&path, &settings).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn transport_capabilities_are_enforced_in_the_backend() {
        assert!(validate_transport(TransportMode::Proxy).is_ok());
        assert_eq!(
            validate_transport(TransportMode::Tun).is_ok(),
            tun_unavailable_reason().is_none()
        );
    }

    #[test]
    fn returns_defaults_when_file_missing_or_corrupt_and_roundtrips_saved_settings() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("settings.json");

        let def = load_settings(&path);
        assert_eq!(def.mode, TunnelMode::Quick);
        assert_eq!(def.transport, TransportMode::Proxy);
        assert_eq!(def.country, "AUTO");
        assert!(def.auto_restart_discord);
        assert!(def.auto_reconnect);
        assert!(!def.start_with_windows);
        assert!(!def.auto_connect_on_start);

        let updated = AppSettings {
            custom_discord_path: None,
            mode: TunnelMode::WireGuard,
            transport: TransportMode::Tun,
            country: "US".to_string(),
            auto_restart_discord: false,
            wireguard_conf_raw: Some("dpapi:encrypted-test-fixture".to_string()),
            wireguard_label: Some("us-free-01.conf".to_string()),
            auto_reconnect: false,
            start_with_windows: true,
            auto_connect_on_start: true,
            wireguard_profiles: Vec::new(),
            selected_wireguard_profile_id: None,
        };
        save_settings(&path, &updated).expect("save should succeed");
        let loaded = load_settings(&path);
        assert_eq!(loaded, updated);

        std::fs::write(&path, "{broken json").unwrap();
        assert_eq!(load_settings(&path), AppSettings::default());
    }

    #[test]
    fn loads_legacy_settings_json_filling_new_fields_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        let legacy = r#"{
            "mode": "quick",
            "transport": "tun",
            "country": "AR",
            "autoRestartDiscord": true,
            "wireguardConfRaw": null,
            "wireguardLabel": null
        }"#;
        std::fs::write(&path, legacy).unwrap();
        let loaded = load_settings(&path);
        assert_eq!(loaded.transport, TransportMode::Tun);
        assert_eq!(loaded.country, "AR");
        assert!(loaded.auto_reconnect);
        assert!(!loaded.start_with_windows);
        assert!(!loaded.auto_connect_on_start);
    }
}
