pub mod discord;
pub mod job_object;
pub mod settings;
pub mod singbox_config;
pub mod tunnel;
pub mod vpngate;
pub mod wireguard;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .run(tauri::generate_context!())
        .expect("erro ao iniciar o Discord Tunnel");
}
