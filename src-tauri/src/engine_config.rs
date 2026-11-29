//! Keep generated configurations off disk when a profile is session-only.
use std::{
    io::Write,
    path::Path,
    process::{Child, Command, Stdio},
};

pub fn feed(child: &mut Child, config: &[u8]) -> Result<(), String> {
    let result = child
        .stdin
        .take()
        .ok_or("Canal de configuração indisponível.")
        .and_then(|mut pipe| {
            pipe.write_all(config)
                .map_err(|_| "Falha ao enviar configuração ao motor.")
        });
    if let Err(error) = result {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error.into());
    }
    Ok(()) // Closing stdin is required so sing-box sees EOF.
}

pub fn check(binary: &Path, config: &[u8]) -> Result<(), String> {
    let mut command = Command::new(binary);
    command
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    let mut child = command
        .spawn()
        .map_err(|_| "Falha ao validar configuração no motor.")?;
    feed(&mut child, config)?;
    if !child
        .wait()
        .map_err(|_| "Falha na validação do motor.")?
        .success()
    {
        return Err(
            "Configuração rejeitada pelo sing-box. Confira o perfil e os diagnósticos.".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn real_engine_reads_stdin_and_rejects_invalid_config_without_echoing_secrets() {
        let binaries = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries");
        let binary = crate::tunnel::find_singbox_binary(&binaries).unwrap();
        assert!(super::check(
            &binary,
            br#"{"outbounds":[{"type":"direct","tag":"direct"}]}"#
        )
        .is_ok());
        let error = super::check(&binary, b"private-secret-invalid-json").unwrap_err();
        assert!(!error.contains("private-secret"));
    }
}
