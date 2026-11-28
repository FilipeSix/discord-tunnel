#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(helper_args) = discord_tunnel_lib::tun_helper::parse_tun_helper_args(&args) {
        if let Err(err) = discord_tunnel_lib::tun_helper::run_elevated_tun_helper(helper_args) {
            eprintln!("tun-helper error: {err}");
            std::process::exit(1);
        }
        return;
    }
    discord_tunnel_lib::run()
}
