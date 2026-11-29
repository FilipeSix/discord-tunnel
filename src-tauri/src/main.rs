#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    #[cfg(target_os = "linux")]
    discord_tunnel_lib::linux_bootstrap::initialize();
    #[cfg(windows)]
    let args: Vec<String> = std::env::args().collect();
    #[cfg(windows)]
    if let Some(helper_args) = discord_tunnel_lib::tun_helper::parse_tun_helper_args(&args) {
        if let Err(err) = discord_tunnel_lib::tun_helper::run_elevated_tun_helper(helper_args) {
            eprintln!("tun-helper error: {err}");
            std::process::exit(1);
        }
        return;
    }
    discord_tunnel_lib::run()
}
