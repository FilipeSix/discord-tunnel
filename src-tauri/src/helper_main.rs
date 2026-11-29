fn main() {
    #[cfg(target_os = "linux")]
    if discord_tunnel_lib::tun_helper::run().is_err() {
        // Never format a payload, private key or low-level D-Bus error here.
        eprintln!("Não foi possível iniciar o TUN com segurança.");
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}
