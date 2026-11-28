pub mod discord;
pub mod job_object;
pub mod settings;
pub mod singbox_config;
pub mod tunnel;
pub mod vpngate;
pub mod wireguard;

use std::path::PathBuf;
use std::sync::Mutex;

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

use discord::{detect_installations, restart_discord, DiscordInstallation};
use settings::{load_settings, save_settings as persist_settings, AppSettings, TransportMode, TunnelMode};
use tunnel::{find_singbox_binary, TunnelManager, TunnelState};
use wireguard::parse_wireguard_conf;

const STATE_EVENT: &str = "tunnel-state-changed";

pub struct AppState {
    pub tunnel: TunnelManager,
    pub settings: Mutex<AppSettings>,
    pub settings_path: PathBuf,
    pub runtime_dir: PathBuf,
    pub binaries_dir: PathBuf,
}

pub fn validate_and_apply_wireguard_import(
    current: &AppSettings,
    raw: &str,
    label: &str,
) -> Result<AppSettings, String> {
    parse_wireguard_conf(raw).map_err(|e| e.to_string())?;
    let mut updated = current.clone();
    updated.mode = TunnelMode::WireGuard;
    updated.wireguard_conf_raw = Some(raw.to_string());
    let trimmed_label = label.trim();
    updated.wireguard_label = Some(if trimmed_label.is_empty() {
        "wireguard.conf".to_string()
    } else {
        trimmed_label.to_string()
    });
    Ok(updated)
}

pub fn pick_primary_discord(
    installations: &[DiscordInstallation],
) -> Option<&DiscordInstallation> {
    installations
        .iter()
        .find(|i| i.running)
        .or_else(|| installations.first())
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

fn resolve_binaries_dir(app: &AppHandle) -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if find_singbox_binary(parent).is_ok() {
                return parent.to_path_buf();
            }
        }
    }
    let dev_bins = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries");
    if find_singbox_binary(&dev_bins).is_ok() {
        return dev_bins;
    }
    if let Ok(res_dir) = app.path().resource_dir() {
        if find_singbox_binary(&res_dir).is_ok() {
            return res_dir;
        }
    }
    dev_bins
}

fn emit_state(app: &AppHandle, state: &TunnelState) {
    let _ = app.emit(STATE_EVENT, state.clone());
}

fn restart_primary_discord_if_found(socks_port: Option<u16>) -> Result<(), String> {
    let installs = detect_installations();
    if let Some(primary) = pick_primary_discord(&installs) {
        restart_discord(&primary.exe_path, socks_port)
    } else {
        Err("Nenhuma instalação do Discord encontrada em %LocalAppData%.".to_string())
    }
}

#[tauri::command]
async fn get_state(state: State<'_, AppState>) -> Result<TunnelState, String> {
    Ok(state.tunnel.state().await)
}

#[tauri::command]
fn get_settings(state: State<'_, AppState>) -> Result<AppSettings, String> {
    state
        .settings
        .lock()
        .map(|s| s.clone())
        .map_err(|_| "Erro interno ao ler configurações.".to_string())
}

#[tauri::command]
fn save_settings(state: State<'_, AppState>, settings: AppSettings) -> Result<AppSettings, String> {
    persist_settings(&state.settings_path, &settings)
        .map_err(|e| format!("Falha ao salvar configurações: {e}"))?;
    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao atualizar configurações.".to_string())?;
    *guard = settings.clone();
    Ok(settings)
}

#[tauri::command]
fn import_wireguard_conf(
    state: State<'_, AppState>,
    raw: String,
    label: String,
) -> Result<AppSettings, String> {
    let current = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao ler configurações.".to_string())?
        .clone();
    let updated = validate_and_apply_wireguard_import(&current, &raw, &label)?;
    persist_settings(&state.settings_path, &updated)
        .map_err(|e| format!("Falha ao salvar configuração WireGuard: {e}"))?;
    let mut guard = state
        .settings
        .lock()
        .map_err(|_| "Erro interno ao atualizar configurações.".to_string())?;
    *guard = updated.clone();
    Ok(updated)
}

const MAX_WIREGUARD_FILE_BYTES: u64 = 256 * 1024;

pub fn read_wireguard_file_bounded(path: &std::path::Path) -> Result<String, String> {
    let meta = std::fs::metadata(path)
        .map_err(|e| format!("Não foi possível acessar o arquivo selecionado: {e}"))?;
    if meta.len() > MAX_WIREGUARD_FILE_BYTES {
        return Err("Arquivo muito grande para ser uma configuração WireGuard válida (máx. 256 KB).".to_string());
    }
    std::fs::read_to_string(path)
        .map_err(|e| format!("Não foi possível ler o arquivo selecionado: {e}"))
}

#[tauri::command]
fn import_wireguard_file(state: State<'_, AppState>, path: String) -> Result<AppSettings, String> {
    let file_path = PathBuf::from(&path);
    let raw = read_wireguard_file_bounded(&file_path)?;
    let label = file_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("wireguard.conf")
        .to_string();
    import_wireguard_conf(state, raw, label)
}

async fn perform_connect(
    app: &AppHandle,
    state: &AppState,
    rotate_server: bool,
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
            move |st| emit_state(&app_clone, &st),
        )
        .await?;

    if settings.auto_restart_discord {
        if let TunnelState::Connected { proxy_port, .. } = &connected {
            let port = *proxy_port;
            let restart_res = tokio::task::spawn_blocking(move || {
                let installs = detect_installations();
                if let Some(primary) = pick_primary_discord(&installs) {
                    restart_discord(&primary.exe_path, port)
                } else {
                    Ok(())
                }
            })
            .await
            .map_err(|e| format!("Falha interna ao reiniciar Discord: {e}"))?;

            if let Err(err) = restart_res {
                emit_state(app, &TunnelState::Error { message: err.clone() });
                return Err(err);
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

    if should_restore_discord_on_disconnect(&prev, auto_restart) {
        let _ = tokio::task::spawn_blocking(|| restart_primary_discord_if_found(None)).await;
    }

    next
}

#[tauri::command]
async fn connect(
    app: AppHandle,
    state: State<'_, AppState>,
    rotate_server: Option<bool>,
) -> Result<TunnelState, String> {
    perform_connect(&app, &state, rotate_server.unwrap_or(false)).await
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
    let updated = {
        let mut guard = state
            .settings
            .lock()
            .map_err(|_| "Erro interno ao atualizar país.".to_string())?;
        guard.country = country.trim().to_ascii_uppercase();
        persist_settings(&state.settings_path, &guard)
            .map_err(|e| format!("Falha ao salvar país: {e}"))?;
        guard.clone()
    };

    let current = state.tunnel.state().await;
    if matches!(current, TunnelState::Connected { .. }) && updated.mode == TunnelMode::Quick {
        perform_connect(&app, &state, true).await
    } else {
        Ok(current)
    }
}

#[tauri::command]
fn detect_discord() -> Vec<DiscordInstallation> {
    detect_installations()
}

#[tauri::command]
async fn restart_discord_now(state: State<'_, AppState>) -> Result<(), String> {
    let current = state.tunnel.state().await;
    let proxy_port = match current {
        TunnelState::Connected { proxy_port, .. } => proxy_port,
        _ => None,
    };
    tokio::task::spawn_blocking(move || restart_primary_discord_if_found(proxy_port))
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
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let app_data = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir().join("discord-tunnel"));
            let settings_path = app_data.join("settings.json");
            let runtime_dir = app_data.join("runtime");
            let binaries_dir = resolve_binaries_dir(app.handle());
            let initial_settings = load_settings(&settings_path);

            app.manage(AppState {
                tunnel: TunnelManager::new(),
                settings: Mutex::new(initial_settings),
                settings_path,
                runtime_dir,
                binaries_dir,
            });

            let open_item = MenuItem::with_id(app, "open", "Abrir Discord Tunnel", true, None::<&str>)?;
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
                                let _ = perform_connect(&app_handle, &state, false).await;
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
                        if should_restore_discord_on_disconnect(&prev, auto_restart) {
                            let _ = restart_primary_discord_if_found(None);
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
            tray_builder.build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_state,
            get_settings,
            save_settings,
            import_wireguard_conf,
            import_wireguard_file,
            connect,
            disconnect,
            switch_country,
            detect_discord,
            restart_discord_now,
        ])
        .build(tauri::generate_context!())
        .expect("erro ao construir o Discord Tunnel")
        .run(|app_handle, event| {
            if let tauri::RunEvent::Exit = event {
                let state = app_handle.state::<AppState>();
                state.tunnel.disconnect_blocking();
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn wireguard_import_validates_and_switches_mode() {
        let base = AppSettings::default();
        let valid = "[Interface]\nPrivateKey = k=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = p=\nEndpoint = 149.40.50.10:51820\n";
        let updated = validate_and_apply_wireguard_import(&base, valid, "us-free.conf")
            .expect("valid import");
        assert_eq!(updated.mode, TunnelMode::WireGuard);
        assert_eq!(updated.wireguard_label.as_deref(), Some("us-free.conf"));
        assert_eq!(updated.wireguard_conf_raw.as_deref(), Some(valid));

        assert!(validate_and_apply_wireguard_import(&base, "invalid", "bad.conf").is_err());
    }

    #[test]
    fn picks_running_discord_installation_before_stopped_one() {
        let installs = vec![
            DiscordInstallation {
                channel: "Discord".to_string(),
                exe_name: "Discord.exe".to_string(),
                exe_path: PathBuf::from("C:\\Discord\\Discord.exe"),
                running: false,
            },
            DiscordInstallation {
                channel: "Discord PTB".to_string(),
                exe_name: "DiscordPTB.exe".to_string(),
                exe_path: PathBuf::from("C:\\DiscordPTB\\DiscordPTB.exe"),
                running: true,
            },
        ];
        assert_eq!(
            pick_primary_discord(&installs).unwrap().channel,
            "Discord PTB"
        );
        assert!(pick_primary_discord(&[]).is_none());
    }

    #[test]
    fn restores_discord_only_when_disconnecting_from_proxy_mode_with_auto_restart() {
        let connected_proxy = TunnelState::Connected {
            exit_ip: "1.2.3.4".to_string(),
            country: "US".to_string(),
            server_name: "s".to_string(),
            latency_ms: 50,
            mode: TunnelMode::Quick,
            transport: TransportMode::Proxy,
            proxy_port: Some(10808),
        };
        let connected_tun = TunnelState::Connected {
            exit_ip: "1.2.3.4".to_string(),
            country: "US".to_string(),
            server_name: "s".to_string(),
            latency_ms: 50,
            mode: TunnelMode::Quick,
            transport: TransportMode::Tun,
            proxy_port: None,
        };
        assert!(should_restore_discord_on_disconnect(&connected_proxy, true));
        assert!(!should_restore_discord_on_disconnect(&connected_proxy, false));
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
