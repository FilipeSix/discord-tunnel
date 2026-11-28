//! Store profile contents in the session Secret Service; settings contain only
//! opaque item IDs. A missing/locked keyring is an error, never a plaintext fallback.
use crate::job_object::PlatformCommandExt;
use base64::Engine;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const PREFIX: &str = "secret-service:";
const TOOL: &str = "/usr/bin/secret-tool";
const MAX_OUTPUT: usize = 512 * 1024;

fn secret_tool(args: &[&str], input: Option<Vec<u8>>) -> Result<Vec<u8>, String> {
    let mut child = Command::new(TOOL).args(args).creation_flags(0).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
        .spawn().map_err(|_| "Instale libsecret e ative um chaveiro compatível com Secret Service (GNOME Keyring ou KeePassXC).".to_string())?;
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || {
        if let Some(data) = input {
            stdin.write_all(&data)?;
        }
        Ok::<_, std::io::Error>(())
    });
    let stdout = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut bytes = vec![];
        stdout
            .take((MAX_OUTPUT + 1) as u64)
            .read_to_end(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(25);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let written = writer.join().ok().and_then(Result::ok).is_some();
    let bytes = reader
        .join()
        .map_err(|_| "Falha ao consultar o chaveiro.")?
        .map_err(|_| "Falha ao ler o chaveiro.")?;
    if !written || !status.map(|s| s.success()).unwrap_or(false) || bytes.len() > MAX_OUTPUT {
        return Err("Não foi possível acessar o perfil no chaveiro. Desbloqueie o chaveiro da sessão ou importe o .conf novamente.".into());
    }
    Ok(bytes)
}

fn item_id(stored: &str) -> Result<&str, String> {
    let id = stored.strip_prefix(PREFIX).ok_or(
        "O perfil pertence ao Windows ou a outra instalação. Importe o .conf novamente no Linux.",
    )?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Referência de perfil inválida.".into());
    }
    Ok(id)
}

pub fn protect_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let id = crate::tunnel::random_hex_token(16)?;
    let encoded = base64::engine::general_purpose::STANDARD.encode(plaintext.as_bytes());
    secret_tool(
        &[
            "store",
            "--label=Discord Tunnel — perfil WireGuard",
            "application",
            "com.discordtunnel.desktop",
            "profile",
            &id,
        ],
        Some(encoded.into_bytes()),
    )?;
    Ok(format!("{PREFIX}{id}"))
}

pub fn unprotect_secret(stored: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let id = item_id(stored)?;
    let bytes = secret_tool(
        &[
            "lookup",
            "application",
            "com.discordtunnel.desktop",
            "profile",
            id,
        ],
        None,
    )?;
    let encoded = std::str::from_utf8(&bytes)
        .map_err(|_| "Perfil corrompido no chaveiro.")?
        .trim();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| "Perfil corrompido no chaveiro.")?;
    String::from_utf8(raw).map_err(|_| "Perfil corrompido no chaveiro.".into())
}

pub fn delete_secret(stored: &str) -> Result<(), String> {
    let id = item_id(stored)?;
    secret_tool(
        &[
            "clear",
            "application",
            "com.discordtunnel.desktop",
            "profile",
            id,
        ],
        None,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_foreign_profiles_and_untrusted_keyring_attributes() {
        assert!(item_id("dpapi:foreign").is_err());
        assert!(item_id("[Interface]\nPrivateKey=secret").is_err());
        assert!(item_id("secret-service:--help").is_err());
        assert!(item_id("secret-service:0123456789abcdef0123456789abcdef").is_ok());
    }
    #[test]
    fn session_keyring_roundtrips_multiline_profiles() {
        let raw = "[Interface]\nPrivateKey = KEYRING_TEST_ONLY\n";
        let reference = protect_secret(raw).unwrap();
        assert!(!reference.contains("KEYRING_TEST_ONLY"));
        assert_eq!(unprotect_secret(&reference).unwrap(), raw);
        delete_secret(&reference).unwrap();
        assert!(unprotect_secret(&reference).is_err());
    }
}
