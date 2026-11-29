fn main() {
    #[cfg(target_os = "linux")]
    if std::env::args().any(|arg| arg == "--helper-protocol-version") {
        println!(
            "{}",
            discord_tunnel_lib::tun_protocol::LINUX_HELPER_PROTOCOL
        );
        return;
    }
    #[cfg(target_os = "linux")]
    if discord_tunnel_lib::tun_helper::run().is_err() {
        // Never format a payload, private key or low-level D-Bus error here.
        eprintln!("Não foi possível iniciar o TUN com segurança.");
        println!("{}", serde_json::json!("Não foi possível iniciar o TUN. Confira Polkit, instalação, permissões e disponibilidade das regras de rede."));
        std::process::exit(1);
    }
    #[cfg(not(target_os = "linux"))]
    std::process::exit(1);
}
