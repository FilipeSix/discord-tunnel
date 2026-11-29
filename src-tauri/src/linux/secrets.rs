//! Only opaque references are persisted. Never fall back to a file-based secret.
use base64::Engine;
use secret_service::{EncryptionType, SecretService};
use std::{collections::HashMap, future::Future, time::Duration};

const PREFIX: &str = "secret-service:";
const KEYRING_ERROR: &str = "Não foi possível acessar o chaveiro da sessão. Ative e desbloqueie GNOME Keyring, KWallet com Secret Service ou KeePassXC com integração Secret Service. A chave privada não será salva em texto plano.";

fn item_id(stored: &str) -> Result<&str, String> {
    let id = stored
        .strip_prefix(PREFIX)
        .ok_or("O perfil pertence a outra instalação. Importe o .conf novamente no Linux.")?;
    if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Referência de perfil inválida.".into());
    }
    Ok(id)
}

// Commands may already be inside Tokio. A separate runtime avoids nested block_on.
fn keyring<T, F>(operation: F) -> Result<T, String>
where
    T: Send + 'static,
    F: Future<Output = Result<T, String>> + Send + 'static,
{
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| KEYRING_ERROR.to_string())?;
        rt.block_on(async {
            tokio::time::timeout(Duration::from_secs(25), operation)
                .await
                .map_err(|_| KEYRING_ERROR.to_string())?
        })
    })
    .join()
    .map_err(|_| KEYRING_ERROR.to_string())?
}

fn attributes(id: &str) -> HashMap<&str, &str> {
    HashMap::from([
        ("application", "com.discordtunnel.desktop"),
        ("profile", id),
    ])
}

pub fn protect_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let id = crate::tunnel::random_hex_token(16)?;
    // Preserve the preview's secret-tool encoding for existing keyring items.
    let encoded = base64::engine::general_purpose::STANDARD.encode(plaintext.as_bytes());
    keyring(async move {
        let ss = SecretService::connect(EncryptionType::Dh)
            .await
            .map_err(|_| KEYRING_ERROR)?;
        let collection = ss
            .get_default_collection()
            .await
            .map_err(|_| KEYRING_ERROR)?;
        if collection.is_locked().await.map_err(|_| KEYRING_ERROR)? {
            collection.unlock().await.map_err(|_| KEYRING_ERROR)?;
        }
        collection
            .create_item(
                "Discord Tunnel - perfil WireGuard",
                attributes(&id),
                encoded.as_bytes(),
                false,
                "text/plain",
            )
            .await
            .map_err(|_| KEYRING_ERROR)?;
        Ok(format!("{PREFIX}{id}"))
    })
}

pub fn unprotect_secret(stored: &str) -> Result<String, String> {
    if stored.is_empty() {
        return Ok(String::new());
    }
    let id = item_id(stored)?.to_owned();
    let bytes = keyring(async move {
        let ss = SecretService::connect(EncryptionType::Dh)
            .await
            .map_err(|_| KEYRING_ERROR)?;
        let items = ss
            .search_items(attributes(&id))
            .await
            .map_err(|_| KEYRING_ERROR)?;
        let item = items
            .unlocked
            .first()
            .or(items.locked.first())
            .ok_or(KEYRING_ERROR)?;
        if item.is_locked().await.map_err(|_| KEYRING_ERROR)? {
            item.unlock().await.map_err(|_| KEYRING_ERROR)?;
        }
        let bytes = item.get_secret().await.map_err(|_| KEYRING_ERROR)?;
        if bytes.len() > 512 * 1024 {
            return Err(KEYRING_ERROR.into());
        }
        Ok(bytes)
    })?;
    let encoded = std::str::from_utf8(&bytes)
        .map_err(|_| KEYRING_ERROR)?
        .trim();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|_| KEYRING_ERROR)?;
    String::from_utf8(raw).map_err(|_| KEYRING_ERROR.into())
}

pub fn delete_secret(stored: &str) -> Result<(), String> {
    let id = item_id(stored)?.to_owned();
    keyring(async move {
        let ss = SecretService::connect(EncryptionType::Dh)
            .await
            .map_err(|_| KEYRING_ERROR)?;
        let items = ss
            .search_items(attributes(&id))
            .await
            .map_err(|_| KEYRING_ERROR)?;
        for item in items.unlocked.iter().chain(items.locked.iter()) {
            item.delete().await.map_err(|_| KEYRING_ERROR)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refuses_foreign_profiles_and_untrusted_keyring_attributes() {
        for bad in [
            "dpapi:foreign",
            "[Interface]\nPrivateKey=secret",
            "secret-service:--help",
        ] {
            assert!(item_id(bad).is_err());
        }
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
