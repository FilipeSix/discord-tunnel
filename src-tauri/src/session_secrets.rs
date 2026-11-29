//! Explicit session-only references. Nothing in this store is serialized.
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
};

struct Secret(Vec<u8>);
impl Drop for Secret {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // Do not allow the compiler to optimize away the cleanup.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
    }
}

fn store() -> &'static Mutex<HashMap<String, Secret>> {
    static STORE: OnceLock<Mutex<HashMap<String, Secret>>> = OnceLock::new();
    STORE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn is_session(reference: &str) -> bool {
    reference.starts_with("ram:")
}

pub fn protect(raw: &str) -> Result<String, String> {
    let reference = format!("ram:{}", crate::tunnel::random_hex_token(16)?);
    let mut entries = store()
        .lock()
        .map_err(|_| "Falha ao guardar perfil na sessão.")?;
    if entries.len() >= 40 {
        return Err("Limite de perfis temporários atingido.".into());
    }
    entries.insert(reference.clone(), Secret(raw.as_bytes().to_vec()));
    Ok(reference)
}

pub fn unprotect(reference: &str) -> Result<String, String> {
    if !is_session(reference) {
        return crate::dpapi::unprotect_secret(reference);
    }
    let entries = store()
        .lock()
        .map_err(|_| "Falha ao ler perfil da sessão.")?;
    let secret = entries
        .get(reference)
        .ok_or("O perfil temporário expirou. Importe-o novamente.")?;
    String::from_utf8(secret.0.clone()).map_err(|_| "Perfil temporário inválido.".into())
}

pub fn remove(reference: &str) {
    if let Ok(mut entries) = store().lock() {
        entries.remove(reference);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn session_references_expire_and_do_not_contain_the_secret() {
        let reference = super::protect("private material").unwrap();
        assert!(!reference.contains("private material"));
        assert_eq!(super::unprotect(&reference).unwrap(), "private material");
        super::remove(&reference);
        assert!(super::unprotect(&reference).is_err());
    }
}
