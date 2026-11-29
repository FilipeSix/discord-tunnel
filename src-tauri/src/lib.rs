#[cfg_attr(target_os = "linux", path = "linux/autostart.rs")]
pub mod autostart;
pub mod diagnostics;
#[cfg_attr(target_os = "linux", path = "linux/discord.rs")]
pub mod discord;
#[cfg_attr(target_os = "linux", path = "linux/secrets.rs")]
pub mod dpapi;
pub mod engine_config;
#[cfg_attr(target_os = "linux", path = "linux/process.rs")]
pub mod job_object;
#[cfg(target_os = "linux")]
#[path = "linux/bootstrap.rs"]
pub mod linux_bootstrap;
pub mod manual_discord;
pub mod network_quality;
pub mod private_fs;
pub mod quality;
pub mod session_secrets;
pub mod settings;
pub mod singbox_config;
#[cfg_attr(target_os = "linux", path = "linux/tun_helper.rs")]
pub mod tun_helper;
pub mod tun_protocol;
pub mod tunnel;
pub mod vpngate;
pub mod wireguard;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_dialog::{DialogExt, FilePath};

use autostart::{is_windows_autostart_enabled, set_windows_autostart};
use discord::{detect_installations, restart_discord, DiscordInstallation};
use dpapi::protect_secret;
use settings::{
    load_settings, save_settings as persist_settings, AppSettings, TransportMode, TunnelMode,
    WireGuardProfile,
};
use tunnel::{
    cleanup_stale_runtime_files, find_singbox_binary, QuickServerSummary, TunnelManager,
    TunnelState,
};
use wireguard::parse_wireguard_conf;

const STATE_EVENT: &str = "tunnel-state-changed";
const MAX_WIREGUARD_FILE_BYTES: u64 = 256 * 1024;

/// CI startup probe: only an explicit CLI invocation may exit after React boot.
#[tauri::command]
fn frontend_ready(app: AppHandle) {
    if cfg!(target_os = "linux") && std::env::args().any(|a| a == "--smoke-test") {
        app.exit(0);
    }
}

/// Redacted settings DTO exposed to the WebView — never sends raw WireGuard PrivateKey into JS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicAppSettings {
    pub platform: String,
    pub custom_discord_path: Option<String>,
    pub tun_available: bool,
    pub tun_unavailable_reason: Option<String>,
    pub mode: TunnelMode,
    pub transport: TransportMode,
    pub country: String,
    pub auto_restart_discord: bool,
    pub has_wireguard_conf: bool,
    pub wireguard_label: Option<String>,
    pub auto_reconnect: bool,
    pub start_with_windows: bool,
    pub auto_connect_on_start: bool,
    pub wireguard_profiles: Vec<PublicWireGuardProfile>,
    pub selected_wireguard_profile_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicWireGuardProfile {
    pub id: String,
    pub label: String,
    pub session_only: bool,
}

impl From<&AppSettings> for PublicAppSettings {
    fn from(s: &AppSettings) -> Self {
        Self {
            platform: std::env::consts::OS.into(),
            custom_discord_path: s.custom_discord_path.clone(),
            tun_available: settings::tun_unavailable_reason().is_none(),
            tun_unavailable_reason: settings::tun_unavailable_reason(),
            mode: s.mode,
            transport: s.transport,
            country: s.country.clone(),
            auto_restart_discord: s.auto_restart_discord,
            has_wireguard_conf: s
                .wireguard_conf_raw
                .as_deref()
                .map(|r| !r.trim().is_empty())
                .unwrap_or(false),
            wireguard_label: s.wireguard_label.clone(),
            auto_reconnect: s.auto_reconnect,
            start_with_windows: s.start_with_windows,
            auto_connect_on_start: s.auto_connect_on_start,
            wireguard_profiles: s
                .wireguard_profiles
                .iter()
                .map(|p| PublicWireGuardProfile {
                    id: p.id.clone(),
                    label: p.label.clone(),
                    session_only: session_secrets::is_session(&p.encrypted_conf),
                })
                .collect(),
            selected_wireguard_profile_id: s.selected_wireguard_profile_id.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SaveSettingsInput {
    pub mode: TunnelMode,
    pub transport: TransportMode,
    pub country: String,
    pub auto_restart_discord: bool,
    pub auto_reconnect: bool,
    pub start_with_windows: bool,
    pub auto_connect_on_start: bool,
}

pub struct AppState {
    pub tunnel: TunnelManager,
    pub settings: Mutex<AppSettings>,
    pub settings_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub binaries_dir: PathBuf,
    pub profile_probe: TunnelManager,
    pub discord_proxy_applied: AtomicBool,
    pub discord_restart_lock: tokio::sync::Mutex<()>,
}

struct TrayAvailable(bool);

pub fn normalize_country_code(raw: &str) -> Result<String, String> {
    let up = raw.trim().to_ascii_uppercase();
    if up == "AUTO" || (up.len() == 2 && up.bytes().all(|b| b.is_ascii_uppercase())) {
        Ok(up)
    } else {
        Err(format!("Código de país inválido: {raw}"))
    }
}

pub fn validate_and_apply_wireguard_import(
    current: &AppSettings,
    raw: &str,
    label: &str,
) -> Result<AppSettings, String> {
    apply_wireguard_import(current, raw, label, false)
}

fn apply_wireguard_import(
    current: &AppSettings,
    raw: &str,
    label: &str,
    session_only: bool,
) -> Result<AppSettings, String> {
    if raw.len() > MAX_WIREGUARD_FILE_BYTES as usize {
        return Err("Configuração WireGuard muito grande (máximo 256 KB).".into());
    }
    if label.chars().count() > 120 {
        return Err("O nome do perfil deve ter até 120 caracteres.".into());
    }
    parse_wireguard_conf(raw).map_err(|e| e.to_string())?;
    let normalized_label = if label.trim().is_empty() {
        "wireguard.conf"
    } else {
        label.trim()
    };
    if current.wireguard_profiles.len() >= 20
        && !current.wireguard_profiles.iter().any(|p| {
            p.label == normalized_label
                && session_secrets::is_session(&p.encrypted_conf) == session_only
        })
    {
        return Err(
            "Limite de 20 perfis atingido. Remova um perfil antes de importar outro.".into(),
        );
    }
    let protected = if session_only {
        session_secrets::protect(raw)?
    } else {
        protect_secret(raw)?
    };
    let mut updated = current.clone();
    updated.mode = TunnelMode::WireGuard;
    updated.wireguard_conf_raw = Some(protected.clone());
    let trimmed_label = label.trim();
    updated.wireguard_label = Some(if trimmed_label.is_empty() {
        "wireguard.conf".to_string()
    } else {
        trimmed_label.to_string()
    });
    let label = updated.wireguard_label.clone().unwrap();
    if let Some(profile) = updated.wireguard_profiles.iter_mut().find(|p| {
        p.label == label && session_secrets::is_session(&p.encrypted_conf) == session_only
    }) {
        profile.encrypted_conf = protected;
        updated.selected_wireguard_profile_id = Some(profile.id.clone());
    } else {
        if updated.wireguard_profiles.len() >= 20 {
            return Err(
                "Limite de 20 perfis atingido. Remova um perfil antes de importar outro.".into(),
            );
        }
        let id = tunnel::random_hex_token(8)?;
        updated.wireguard_profiles.push(WireGuardProfile {
            id: id.clone(),
            label,
            encrypted_conf: protected,
        });
        updated.selected_wireguard_profile_id = Some(id);
    }
    Ok(updated)
}

pub fn pick_primary_discord(installations: &[DiscordInstallation]) -> Option<&DiscordInstallation> {
    installations
        .iter()
        .find(|i| i.running)
        .or_else(|| installations.first())
}

pub fn pick_targets_for_restart(
    installations: &[DiscordInstallation],
) -> Vec<&DiscordInstallation> {
    let running: Vec<&DiscordInstallation> = installations.iter().filter(|i| i.running).collect();
    if !running.is_empty() {
        running
    } else {
        installations.first().into_iter().collect()
    }
}

pub fn should_restore_discord_on_disconnect(prev: &TunnelState, auto_restart: bool) -> bool {
    auto_restart
        && matches!(
            prev,
            TunnelState::Connected {
                transport: TransportMode::Proxy,
                ..
            }
        )
}

pub fn read_wireguard_file_bounded(path: &std::path::Path) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("Não foi possível acessar o arquivo selecionado: {e}"))?;
    if meta.len() > MAX_WIREGUARD_FILE_BYTES {
        return Err(
            "Arquivo muito grande para ser uma configuração WireGuard válida (máx. 256 KB)."
                .to_string(),
        );
    }
    std::fs::read_to_string(path)
        .map_err(|e| format!("Não foi possível ler o arquivo selecionado: {e}"))
}

fn resolve_binaries_dir(app: &AppHandle) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if find_singbox_binary(parent).is_ok() {
                return parent.to_path_buf();
            }
        }
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        if find_singbox_binary(&res_dir).is_ok() {
            return res_dir;
        }
    }
    #[cfg(debug_assertions)]
    {
        let dev_bins = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries");
        if find_singbox_binary(&dev_bins).is_ok() {
            return dev_bins;
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
}

fn resolve_app_data_dir(app: &AppHandle) -> PathBuf {
    if let Ok(dir) = app.path().app_data_dir() {
        return dir;
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return PathBuf::from(local).join("DiscordTunnel");
    }
    #[cfg(windows)]
    {
        return PathBuf::from(r"C:\ProgramData\DiscordTunnel");
    }
    #[cfg(not(windows))]
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(".local/share/com.discordtunnel.desktop")
}

fn emit_state(app: &AppHandle, state: &TunnelState) {
    let _ = app.emit(STATE_EVENT, state.clone());
}

fn configured_discords(custom: Option<&str>) -> Vec<DiscordInstallation> {
    if let Some(path) = custom {
        return discord::manual_installation(std::path::Path::new(path))
            .into_iter()
            .collect();
    }
    detect_installations()
}

fn restart_active_discords(
    socks_port: Option<u16>,
    error_if_missing: bool,
    custom: Option<String>,
) -> Result<(), String> {
    let installs = configured_discords(custom.as_deref());
    let targets = pick_targets_for_restart(&installs);
    if targets.is_empty() {
        if error_if_missing {
            return Err(if cfg!(target_os = "linux") {
                "Nenhuma instalação do Discord encontrada. Abra o Discord uma vez e tente novamente (nativo, Flatpak ou Snap)."
            } else {
                "Nenhuma instalação do Discord encontrada em %LocalAppData%."
            }.to_string());
        }
        return Ok(());
    }
    let mut errors = Vec::new();
    for target in targets {
        if let Err(err) = restart_discord(&target.exe_path, socks_port) {
            errors.push(format!("{}: {err}", target.channel));
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join(" | "))
    }
}

#[tauri::command]
async fn get_state(state: State<'_, AppState>) -> Result<TunnelState, String> {
    Ok(state.tunnel.state().await)
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<PublicAppSettings, String> {
    state
        .settings
        .lock()
        .map(|s| PublicAppSettings::from(&*s))
        .map_err(|_| "Erro interno ao ler configurações.".to_string())
}

#[tauri::command]
fn save_settings(
    state: State<'_, AppState>,
    settings: SaveSettingsInput,
) -> Result<PublicAppSettings, String> {
    let country = normalize_country_code(&settings.country)?;
    settings::validate_transport(settings.transport)?;

    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao ler configurações.".to_string())?;
    let mut next = guard.clone();

    let prev_autostart = next.start_with_windows;
    next.mode = settings.mode;
    next.transport = settings.transport;
    next.country = country;
    next.auto_restart_discord = settings.auto_restart_discord;
    next.auto_reconnect = settings.auto_reconnect;
    next.start_with_windows = settings.start_with_windows;
    next.auto_connect_on_start = settings.auto_connect_on_start;

    if next.start_with_windows != prev_autostart {
        let exe = std::env::current_exe()
            .map_err(|e| format!("Não foi possível localizar o executável do app: {e}"))?;
        set_windows_autostart(next.start_with_windows, &exe)?;
    }

    if let Err(err) = persist_settings(&state.settings_path, &next) {
        if next.start_with_windows != prev_autostart {
            if let Ok(exe) = std::env::current_exe() {
                let _ = set_windows_autostart(prev_autostart, &exe);
            }
        }
        return Err(format!("Falha ao salvar configurações: {err}"));
    }
    state.tunnel.set_auto_reconnect(next.auto_reconnect);
    *guard = next.clone();
    Ok(PublicAppSettings::from(&next))
}

#[tauri::command]
async fn import_wireguard_conf(
    state: State<'_, AppState>,
    raw: String,
    label: String,
    session_only: Option<bool>,
) -> Result<PublicAppSettings, String> {
    if matches!(
        state.tunnel.state().await,
        TunnelState::Connected { .. } | TunnelState::Connecting { .. }
    ) {
        return Err("Desconecte antes de importar um perfil WireGuard.".into());
    }
    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao ler configurações.".to_string())?;
    let updated = apply_wireguard_import(&guard, &raw, &label, session_only.unwrap_or(false))?;
    if let Err(e) = persist_settings(&state.settings_path, &updated) {
        cleanup_removed_keyring_profiles(&updated, &guard);
        return Err(format!("Falha ao salvar configuração WireGuard: {e}"));
    }
    cleanup_removed_keyring_profiles(&guard, &updated);
    *guard = updated.clone();
    Ok(PublicAppSettings::from(&updated))
}

/// Opens the native OS file picker directly from Rust so WebView JS never supplies raw filesystem paths.
#[tauri::command]
async fn pick_and_import_wireguard_file(
    app: AppHandle,
    state: State<'_, AppState>,
    session_only: Option<bool>,
) -> Result<Option<PublicAppSettings>, String> {
    let (tx, rx) = tokio::sync::oneshot::channel::<Option<FilePath>>();
    app.dialog()
        .file()
        .add_filter("WireGuard Config", &["conf"])
        .pick_file(move |selected| {
            let _ = tx.send(selected);
        });

    let Some(file_path) = rx.await.ok().flatten() else {
        return Ok(None);
    };
    let path = file_path
        .into_path()
        .map_err(|_| "Caminho selecionado inválido.".to_string())?;

    let raw = read_wireguard_file_bounded(&path)?;
    let label = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wireguard.conf")
        .to_string();
    let saved = import_wireguard_conf(state, raw, label, session_only).await?;
    Ok(Some(saved))
}

async fn perform_connect(
    app: &AppHandle,
    state: &AppState,
    rotate_server: bool,
    preferred_hostname: Option<String>,
) -> Result<TunnelState, String> {
    let settings = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao ler configurações.".to_string())?
        .clone();

    let app_clone = app.clone();
    let connected = state
        .tunnel
        .connect(
            &settings,
            &state.binaries_dir,
            &state.runtime_dir,
            rotate_server,
            preferred_hostname,
            move |st| emit_state(&app_clone, &st),
        )
        .await?;

    if settings.auto_restart_discord {
        let _restart = state.discord_restart_lock.lock().await;
        let current = state.tunnel.state().await;
        if current != connected {
            return Ok(current);
        }
        if let TunnelState::Connected { proxy_port, .. } = &connected {
            let port = *proxy_port;
            state
                .discord_proxy_applied
                .store(port.is_some(), Ordering::SeqCst);
            let restart_res = tokio::task::spawn_blocking(move || {
                restart_active_discords(port, false, settings.custom_discord_path.clone())
            })
            .await;
            let warning = match restart_res {
                Ok(Ok(())) => None,
                Ok(Err(err)) => Some(err),
                Err(err) => Some(format!("Falha ao reiniciar Discord: {err}")),
            };
            if let Some(warning) = warning {
                let _ = app.emit("app-warning", format!("O túnel está conectado. {warning}"));
            }
        }
    }

    Ok(connected)
}

async fn perform_disconnect(app: &AppHandle, state: &AppState) -> TunnelState {
    let prev = state.tunnel.state().await;
    let auto_restart = state
        .settings
        .lock()
        .map(|s| s.auto_restart_discord)
        .unwrap_or(true);

    let next = state.tunnel.disconnect().await;
    emit_state(app, &next);

    let _restart = state.discord_restart_lock.lock().await;
    if state.discord_proxy_applied.swap(false, Ordering::SeqCst)
        || should_restore_discord_on_disconnect(&prev, auto_restart)
    {
        let custom = state
            .settings
            .lock()
            .ok()
            .and_then(|s| s.custom_discord_path.clone());
        let _ =
            tokio::task::spawn_blocking(move || restart_active_discords(None, false, custom)).await;
    }

    next
}

#[tauri::command]
async fn connect(
    app: AppHandle,
    state: State<'_, AppState>,
    rotate_server: Option<bool>,
    preferred_hostname: Option<String>,
) -> Result<TunnelState, String> {
    perform_connect(
        &app,
        &state,
        rotate_server.unwrap_or(false),
        preferred_hostname,
    )
    .await
}

#[tauri::command]
async fn disconnect(app: AppHandle, state: State<'_, AppState>) -> Result<TunnelState, String> {
    Ok(perform_disconnect(&app, &state).await)
}

#[tauri::command]
async fn switch_country(
    app: AppHandle,
    state: State<'_, AppState>,
    country: String,
) -> Result<TunnelState, String> {
    let normalized = normalize_country_code(&country)?;
    let updated = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "Erro interno ao atualizar país.".to_string())?;
        guard.country = normalized;
        persist_settings(&state.settings_path, &guard)
            .map_err(|e| format!("Falha ao salvar país: {e}"))?;
        guard.clone()
    };

    let current = state.tunnel.state().await;
    if matches!(current, TunnelState::Connected { .. }) && updated.mode == TunnelMode::Quick {
        perform_connect(&app, &state, true, None).await
    } else {
        Ok(current)
    }
}

#[tauri::command]
async fn list_quick_servers(
    state: State<'_, AppState>,
    country: Option<String>,
) -> Result<Vec<QuickServerSummary>, String> {
    let target_country = match country {
        Some(c) => normalize_country_code(&c)?,
        None => state
            .settings
            .lock()
            .map(|s| s.country.clone())
            .unwrap_or_else(|_| "AUTO".to_string()),
    };
    state.tunnel.list_quick_servers(&target_country).await
}

#[tauri::command]
async fn get_logs(state: State<'_, AppState>) -> Result<Vec<String>, String> {
    Ok(state.tunnel.diagnostic_lines().await)
}

#[tauri::command]
async fn get_health(state: State<'_, AppState>) -> Result<diagnostics::HealthSnapshot, String> {
    Ok(state.tunnel.health().await)
}

pub fn select_profile(settings: &mut AppSettings, id: &str) -> Result<(), String> {
    let profile = settings
        .wireguard_profiles
        .iter()
        .find(|p| p.id == id)
        .ok_or("Perfil WireGuard não encontrado.")?;
    settings.wireguard_conf_raw = Some(profile.encrypted_conf.clone());
    settings.wireguard_label = Some(profile.label.clone());
    settings.selected_wireguard_profile_id = Some(profile.id.clone());
    settings.mode = TunnelMode::WireGuard;
    Ok(())
}

#[tauri::command]
async fn select_wireguard_profile(
    state: State<'_, AppState>,
    id: String,
    remove: Option<bool>,
) -> Result<PublicAppSettings, String> {
    if matches!(
        state.tunnel.state().await,
        TunnelState::Connected { .. } | TunnelState::Connecting { .. }
    ) {
        return Err("Desconecte o túnel antes de alterar os perfis WireGuard.".into());
    }
    let mut guard = state.settings.lock().map_err(|_| "Erro ao ler perfis.")?;
    let mut next = guard.clone();
    if remove.unwrap_or(false) {
        if !next.wireguard_profiles.iter().any(|p| p.id == id) {
            return Err("Perfil não encontrado.".into());
        }
        next.wireguard_profiles.retain(|p| p.id != id);
        if next.selected_wireguard_profile_id.as_deref() == Some(&id) {
            if let Some(first) = next.wireguard_profiles.first() {
                let first_id = first.id.clone();
                select_profile(&mut next, &first_id)?;
            } else {
                next.selected_wireguard_profile_id = None;
                next.wireguard_conf_raw = None;
                next.wireguard_label = None;
            }
        }
    } else {
        select_profile(&mut next, &id)?;
    }
    persist_settings(&state.settings_path, &next)
        .map_err(|e| format!("Falha ao salvar perfis: {e}"))?;
    cleanup_removed_keyring_profiles(&guard, &next);
    *guard = next.clone();
    Ok(PublicAppSettings::from(&next))
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ProfileTestResult {
    pub profile_id: String,
    pub latency_ms: Option<u64>,
    pub country: Option<String>,
    pub error: Option<String>,
    pub quality: Option<quality::ProbeStats>,
}

fn cleanup_removed_keyring_profiles(previous: &AppSettings, next: &AppSettings) {
    for old in &previous.wireguard_profiles {
        if !next
            .wireguard_profiles
            .iter()
            .any(|p| p.encrypted_conf == old.encrypted_conf)
        {
            if session_secrets::is_session(&old.encrypted_conf) {
                session_secrets::remove(&old.encrypted_conf);
            }
            #[cfg(target_os = "linux")]
            if old.encrypted_conf.starts_with("secret-service:") {
                let _ = dpapi::delete_secret(&old.encrypted_conf);
            }
        }
    }
}

#[tauri::command]
async fn test_wireguard_profile(
    state: State<'_, AppState>,
    id: String,
) -> Result<ProfileTestResult, String> {
    let mut settings = state
        .settings
        .lock()
        .map_err(|_| "Erro ao ler perfis.")?
        .clone();
    select_profile(&mut settings, &id)?;
    settings.transport = TransportMode::Proxy;
    settings.auto_reconnect = false;
    settings.auto_restart_discord = false;
    let rt = state.runtime_dir.join("profile-probe");
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(40),
        state
            .profile_probe
            .connect(&settings, &state.binaries_dir, &rt, false, None, |_| {}),
    )
    .await;
    let quality = state.profile_probe.route_quality().await;
    state.profile_probe.disconnect().await;
    Ok(match result {
        Ok(Ok(TunnelState::Connected {
            latency_ms,
            country,
            ..
        })) => ProfileTestResult {
            profile_id: id,
            latency_ms: Some(latency_ms),
            country: Some(country),
            error: None,
            quality: Some(quality),
        },
        Ok(Err(error)) => ProfileTestResult {
            profile_id: id,
            latency_ms: None,
            country: None,
            error: Some(diagnostics::sanitize_logs(vec![error]).join("\n")),
            quality: None,
        },
        _ => ProfileTestResult {
            profile_id: id,
            latency_ms: None,
            country: None,
            error: Some("Tempo esgotado ao testar perfil (40 s).".into()),
            quality: None,
        },
    })
}

#[tauri::command]
async fn cancel_profile_test(state: State<'_, AppState>) -> Result<(), String> {
    state.profile_probe.disconnect().await;
    Ok(())
}

#[tauri::command]
fn detect_discord(state: State<'_, AppState>) -> Vec<DiscordInstallation> {
    let custom = state
        .settings
        .lock()
        .ok()
        .and_then(|s| s.custom_discord_path.clone());
    configured_discords(custom.as_deref())
}

#[tauri::command]
async fn pick_discord_executable(
    app: AppHandle,
    state: State<'_, AppState>,
    reset: Option<bool>,
) -> Result<Option<PublicAppSettings>, String> {
    if matches!(
        state.tunnel.state().await,
        TunnelState::Connected { .. } | TunnelState::Connecting { .. }
    ) {
        return Err("Desconecte antes de alterar o executável do Discord.".into());
    }
    let custom = if reset.unwrap_or(false) {
        None
    } else {
        let (tx, rx) = tokio::sync::oneshot::channel::<Option<FilePath>>();
        app.dialog().file().pick_file(move |selected| {
            let _ = tx.send(selected);
        });
        let Some(selected) = rx.await.ok().flatten() else {
            return Ok(None);
        };
        let path = selected
            .into_path()
            .map_err(|_| "Caminho selecionado inválido.")?;
        Some(
            manual_discord::validate(&path)?
                .to_str()
                .ok_or("Caminho inválido.")?
                .to_string(),
        )
    };
    if matches!(
        state.tunnel.state().await,
        TunnelState::Connected { .. } | TunnelState::Connecting { .. }
    ) {
        return Err("Desconecte antes de alterar o executável do Discord.".into());
    }
    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "Falha ao ler preferências.")?;
    let mut next = guard.clone();
    next.custom_discord_path = custom;
    persist_settings(&state.settings_path, &next)
        .map_err(|_| "Falha ao salvar o executável selecionado.")?;
    *guard = next.clone();
    Ok(Some(PublicAppSettings::from(&next)))
}

#[tauri::command]
async fn restart_discord_now(state: State<'_, AppState>) -> Result<(), String> {
    let _restart = state.discord_restart_lock.lock().await;
    let current = state.tunnel.state().await;
    let proxy_port = match current {
        TunnelState::Connected { proxy_port, .. } => proxy_port,
        _ => None,
    };
    state
        .discord_proxy_applied
        .store(proxy_port.is_some(), Ordering::SeqCst);
    let custom = state
        .settings
        .lock()
        .ok()
        .and_then(|s| s.custom_discord_path.clone());
    tokio::task::spawn_blocking(move || restart_active_discords(proxy_port, true, custom))
        .await
        .map_err(|e| format!("Falha interna ao reiniciar Discord: {e}"))?
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let start_minimized = std::env::args().any(|a| a == "--minimized");

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main_window(app);
        }))
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let app_data = resolve_app_data_dir(app.handle());
            private_fs::create_private_dir(&app_data)?;
            let settings_path = app_data.join("settings.json");
            let runtime_dir = app_data.join("runtime");
            cleanup_stale_runtime_files(&runtime_dir);
            cleanup_stale_runtime_files(&runtime_dir.join("profile-probe"));
            let binaries_dir = resolve_binaries_dir(app.handle());
            let mut initial_settings = load_settings(&settings_path);
            if settings::validate_transport(initial_settings.transport).is_err() {
                initial_settings.transport = TransportMode::Proxy;
            }
            initial_settings.start_with_windows = is_windows_autostart_enabled();

            // Migrate legacy plaintext WireGuard secret on disk to Windows DPAPI automatically
            if let Some(raw) = initial_settings.wireguard_conf_raw.as_deref() {
                if !raw.starts_with("dpapi:")
                    && !raw.starts_with("secret-service:")
                    && !raw.trim().is_empty()
                {
                    if let Ok(encrypted) = protect_secret(raw) {
                        initial_settings.wireguard_conf_raw = Some(encrypted);
                        let _ = persist_settings(&settings_path, &initial_settings);
                    } else {
                        initial_settings.wireguard_conf_raw = None;
                        initial_settings.wireguard_label = None;
                        // Remove a legacy plaintext copy even when no keyring is
                        // available. Re-import from the user's original .conf.
                        initial_settings.wireguard_profiles.retain(|p| {
                            p.encrypted_conf.starts_with("dpapi:")
                                || p.encrypted_conf.starts_with("secret-service:")
                        });
                        persist_settings(&settings_path, &initial_settings)?;
                    }
                }
            }

            let should_auto_connect = initial_settings.auto_connect_on_start
                && initial_settings.transport == TransportMode::Proxy;

            if initial_settings.wireguard_profiles.is_empty() {
                if let Some(raw) = initial_settings.wireguard_conf_raw.clone() {
                    let id = tunnel::random_hex_token(8)?;
                    initial_settings.wireguard_profiles.push(WireGuardProfile {
                        id: id.clone(),
                        label: initial_settings
                            .wireguard_label
                            .clone()
                            .unwrap_or("wireguard.conf".into()),
                        encrypted_conf: raw,
                    });
                    initial_settings.selected_wireguard_profile_id = Some(id);
                    persist_settings(&settings_path, &initial_settings)?;
                }
            }

            app.manage(AppState {
                tunnel: TunnelManager::with_history_path(app_data.join("server-history.json")),
                profile_probe: TunnelManager::new(),
                discord_proxy_applied: AtomicBool::new(false),
                discord_restart_lock: tokio::sync::Mutex::new(()),
                settings: Mutex::new(initial_settings),
                settings_path,
                runtime_dir,
                binaries_dir,
            });

            if should_auto_connect {
                let app_handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    let state = app_handle.state::<AppState>();
                    let _ = perform_connect(&app_handle, &state, false, None).await;
                });
            }

            let open_item =
                MenuItem::with_id(app, "open", "Abrir Discord Tunnel", true, None::<&str>)?;
            let toggle_item =
                MenuItem::with_id(app, "toggle", "Conectar / Desconectar", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "Sair", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open_item, &toggle_item, &quit_item])?;

            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Discord Tunnel")
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "open" => show_main_window(app),
                    "toggle" => {
                        let app_handle = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let state = app_handle.state::<AppState>();
                            let cur = state.tunnel.state().await;
                            if matches!(cur, TunnelState::Connected { .. }) {
                                perform_disconnect(&app_handle, &state).await;
                            } else if !matches!(cur, TunnelState::Connecting { .. }) {
                                let _ = perform_connect(&app_handle, &state, false, None).await;
                            }
                        });
                    }
                    "quit" => {
                        let state = app.state::<AppState>();
                        let prev = tauri::async_runtime::block_on(state.tunnel.state());
                        let auto_restart = state
                            .settings
                            .lock()
                            .map(|s| s.auto_restart_discord)
                            .unwrap_or(true);
                        state.tunnel.disconnect_blocking();
                        if state.discord_proxy_applied.swap(false, Ordering::SeqCst)
                            || should_restore_discord_on_disconnect(&prev, auto_restart)
                        {
                            let custom = state
                                .settings
                                .lock()
                                .ok()
                                .and_then(|s| s.custom_discord_path.clone());
                            let _ = restart_active_discords(None, false, custom);
                        }
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });

            if let Some(icon) = app.default_window_icon() {
                tray_builder = tray_builder.icon(icon.clone());
            }
            #[cfg(target_os = "linux")]
            let tray_library_available = linux_bootstrap::tray_library_available();
            #[cfg(not(target_os = "linux"))]
            let tray_library_available = true;
            let tray_available = tray_library_available && tray_builder.build(app).is_ok();
            app.manage(TrayAvailable(tray_available));
            if start_minimized && tray_available {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.hide();
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.app_handle().state::<TrayAvailable>().0 {
                    api.prevent_close();
                    let _ = window.hide();
                } else {
                    window.app_handle().exit(0);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            frontend_ready,
            get_state,
            get_settings,
            save_settings,
            import_wireguard_conf,
            pick_and_import_wireguard_file,
            pick_discord_executable,
            connect,
            disconnect,
            switch_country,
            list_quick_servers,
            get_logs,
            get_health,
            select_wireguard_profile,
            test_wireguard_profile,
            cancel_profile_test,
            detect_discord,
            restart_discord_now,
        ])
        .build(tauri::generate_context!())
        .expect("erro ao construir o Discord Tunnel")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app_handle.state::<AppState>();
                state.tunnel.disconnect_blocking();
                if state.discord_proxy_applied.swap(false, Ordering::SeqCst) {
                    let custom = state
                        .settings
                        .lock()
                        .ok()
                        .and_then(|s| s.custom_discord_path.clone());
                    let _ = restart_active_discords(None, false, custom);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn session_import_and_removal_work_without_touching_the_os_keyring() {
        let raw = "[Interface]\nPrivateKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress=10.2.0.2/32\n[Peer]\nPublicKey=AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nEndpoint=1.1.1.1:51820\n";
        let previous = AppSettings::default();
        let updated = apply_wireguard_import(&previous, raw, "temporary", true).unwrap();
        let reference = updated.wireguard_conf_raw.as_deref().unwrap();
        assert_eq!(session_secrets::unprotect(reference).unwrap(), raw);
        let public = PublicAppSettings::from(&updated);
        assert!(public.wireguard_profiles[0].session_only);
        let json = serde_json::to_string(&public).unwrap();
        assert!(!json.contains("ram:") && !json.contains("AAAAAAAA"));
        cleanup_removed_keyring_profiles(&updated, &previous);
        assert!(session_secrets::unprotect(reference).is_err());

        // A one-session import must not erase a saved profile with the same name.
        let saved = AppSettings {
            wireguard_profiles: vec![WireGuardProfile {
                id: "saved".into(),
                label: "temporary".into(),
                encrypted_conf: "dpapi:protected-fixture".into(),
            }],
            ..AppSettings::default()
        };
        let temporary = apply_wireguard_import(&saved, raw, "temporary", true).unwrap();
        assert_eq!(temporary.wireguard_profiles.len(), 2);
        assert_eq!(temporary.wireguard_profiles[0], saved.wireguard_profiles[0]);
        cleanup_removed_keyring_profiles(&temporary, &saved);
    }

    #[test]
    fn multiple_profiles_can_be_selected_without_exposing_their_secrets() {
        let conf = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nEndpoint = 198.51.100.10:51820\n";
        let first =
            validate_and_apply_wireguard_import(&AppSettings::default(), conf, "US A").unwrap();
        let mut second = validate_and_apply_wireguard_import(&first, conf, "US B").unwrap();
        assert_eq!(second.wireguard_profiles.len(), 2);
        let first_id = second.wireguard_profiles[0].id.clone();
        select_profile(&mut second, &first_id).unwrap();
        assert_eq!(second.wireguard_label.as_deref(), Some("US A"));
        assert!(select_profile(&mut second, "missing").is_err());
        let json = serde_json::to_string(&PublicAppSettings::from(&second)).unwrap();
        assert!(!json.contains("TEST_PRIVATE_KEY"));
        assert!(!json.contains("dpapi:"));
        assert!(json.contains("US A"));
        let same_label = validate_and_apply_wireguard_import(&second, conf, "US A").unwrap();
        assert_eq!(same_label.wireguard_profiles.len(), 2);
        assert_eq!(
            same_label.selected_wireguard_profile_id.as_deref(),
            Some(first_id.as_str())
        );
    }

    #[test]
    fn wireguard_import_validates_encrypts_with_dpapi_and_redacts_public_dto() {
        let base = AppSettings::default();
        let valid = "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=\nEndpoint = 198.51.100.10:51820\n";
        let updated = validate_and_apply_wireguard_import(&base, valid, "us-free.conf")
            .expect("valid import");
        assert_eq!(updated.mode, TunnelMode::WireGuard);
        assert_eq!(updated.wireguard_label.as_deref(), Some("us-free.conf"));
        let stored = updated.wireguard_conf_raw.as_deref().unwrap();
        assert!(stored.starts_with(if cfg!(windows) {
            "dpapi:"
        } else {
            "secret-service:"
        }));
        assert!(!stored.contains("TEST_WG_PRIVATE_KEY"));

        let public = PublicAppSettings::from(&updated);
        assert!(public.has_wireguard_conf);
        let serialized = serde_json::to_string(&public).unwrap();
        assert!(!serialized.contains("TEST_WG_PRIVATE_KEY"));
        assert!(!serialized.contains("dpapi:"));

        assert!(validate_and_apply_wireguard_import(&base, "invalid", "bad.conf").is_err());
    }

    #[test]
    fn validates_country_codes() {
        assert_eq!(normalize_country_code("auto").unwrap(), "AUTO");
        assert_eq!(normalize_country_code("us").unwrap(), "US");
        assert!(normalize_country_code("INVALID").is_err());
        assert!(normalize_country_code("1A").is_err());
    }

    #[test]
    fn picks_running_discord_installation_before_stopped_one() {
        let installs = vec![
            DiscordInstallation {
                channel: "Discord".to_string(),
                exe_name: "Discord.exe".to_string(),
                exe_path: PathBuf::from("C:\\Discord\\Discord.exe"),
                running: false,
                #[cfg(target_os = "linux")]
                kind: discord::InstallationKind::Native,
            },
            DiscordInstallation {
                channel: "Discord PTB".to_string(),
                exe_name: "DiscordPTB.exe".to_string(),
                exe_path: PathBuf::from("C:\\DiscordPTB\\DiscordPTB.exe"),
                running: true,
                #[cfg(target_os = "linux")]
                kind: discord::InstallationKind::Native,
            },
        ];
        assert_eq!(
            pick_primary_discord(&installs).unwrap().channel,
            "Discord PTB"
        );
        assert!(pick_primary_discord(&[]).is_none());
    }

    #[test]
    fn picks_all_running_discord_installations_for_restart() {
        let installs = vec![
            DiscordInstallation {
                channel: "Discord".to_string(),
                exe_name: "Discord.exe".to_string(),
                exe_path: PathBuf::from("C:\\Discord\\Discord.exe"),
                running: true,
                #[cfg(target_os = "linux")]
                kind: discord::InstallationKind::Native,
            },
            DiscordInstallation {
                channel: "Discord PTB".to_string(),
                exe_name: "DiscordPTB.exe".to_string(),
                exe_path: PathBuf::from("C:\\DiscordPTB\\DiscordPTB.exe"),
                running: true,
                #[cfg(target_os = "linux")]
                kind: discord::InstallationKind::Native,
            },
            DiscordInstallation {
                channel: "Discord Canary".to_string(),
                exe_name: "DiscordCanary.exe".to_string(),
                exe_path: PathBuf::from("C:\\DiscordCanary\\DiscordCanary.exe"),
                running: false,
                #[cfg(target_os = "linux")]
                kind: discord::InstallationKind::Native,
            },
        ];
        let targets = pick_targets_for_restart(&installs);
        let names: Vec<&str> = targets.iter().map(|i| i.channel.as_str()).collect();
        assert_eq!(names, vec!["Discord", "Discord PTB"]);

        let stopped = vec![DiscordInstallation {
            channel: "Discord".to_string(),
            exe_name: "Discord.exe".to_string(),
            exe_path: PathBuf::from("C:\\Discord\\Discord.exe"),
            running: false,
            #[cfg(target_os = "linux")]
            kind: discord::InstallationKind::Native,
        }];
        assert_eq!(pick_targets_for_restart(&stopped).len(), 1);
        assert!(pick_targets_for_restart(&[]).is_empty());
    }

    #[test]
    fn restores_discord_only_when_disconnecting_from_proxy_mode_with_auto_restart() {
        let connected_proxy = TunnelState::Connected {
            exit_ip: "198.51.100.4".to_string(),
            country: "US".to_string(),
            server_name: "s".to_string(),
            latency_ms: 50,
            mode: TunnelMode::Quick,
            transport: TransportMode::Proxy,
            proxy_port: Some(10808),
        };
        let connected_tun = TunnelState::Connected {
            exit_ip: "198.51.100.4".to_string(),
            country: "US".to_string(),
            server_name: "s".to_string(),
            latency_ms: 50,
            mode: TunnelMode::Quick,
            transport: TransportMode::Tun,
            proxy_port: None,
        };
        assert!(should_restore_discord_on_disconnect(&connected_proxy, true));
        assert!(!should_restore_discord_on_disconnect(
            &connected_proxy,
            false
        ));
        assert!(!should_restore_discord_on_disconnect(&connected_tun, true));
        assert!(!should_restore_discord_on_disconnect(
            &TunnelState::Disconnected,
            true
        ));
    }

    #[test]
    fn rejects_oversized_wireguard_file() {
        let dir = tempfile::tempdir().unwrap();
        let big = dir.path().join("huge.conf");
        std::fs::write(&big, vec![b'a'; 300_000]).unwrap();
        let err = read_wireguard_file_bounded(&big).unwrap_err();
        assert!(err.contains("grande"));
    }
}
