fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux") {
        use sha2::{Digest, Sha256};
        let target = std::env::var("TARGET").unwrap();
        let path = format!("binaries/discord-tunnel-sing-box-{target}");
        println!("cargo:rerun-if-changed={path}");
        let bytes =
            std::fs::read(&path).expect("Download the pinned Linux sidecar before compiling");
        println!(
            "cargo:rustc-env=DISCORD_TUNNEL_SIDECAR_SHA256={:x}",
            Sha256::digest(bytes)
        );
    }
    tauri_build::build()
}
