use base64::Engine;
use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};
use windows_sys::Win32::Foundation::LocalFree;

const DPAPI_PREFIX: &str = "dpapi:";

pub fn protect_secret(plaintext: &str) -> Result<String, String> {
    if plaintext.is_empty() {
        return Ok(String::new());
    }
    let mut input_bytes = plaintext.as_bytes().to_vec();
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input_bytes.len() as u32,
        pbData: input_bytes.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("Falha ao criptografar configuração WireGuard com Windows DPAPI.".to_string());
    }

    let encrypted = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        LocalFree(out_blob.pbData.cast());
        vec
    };

    let b64 = base64::engine::general_purpose::STANDARD.encode(encrypted);
    Ok(format!("{DPAPI_PREFIX}{b64}"))
}

pub fn unprotect_secret(stored: &str) -> Result<String, String> {
    let Some(b64) = stored.strip_prefix(DPAPI_PREFIX) else {
        // Transparent backwards-compatibility for pre-v0.3.0 plaintext settings.json
        return Ok(stored.to_string());
    };
    let mut encrypted = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|_| "Configuração WireGuard criptografada inválida.".to_string())?;

    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_mut_ptr(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };

    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(
            "Não foi possível descriptografar a configuração WireGuard. Importe o .conf novamente."
                .to_string(),
        );
    }

    let plain = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let result = String::from_utf8(slice.to_vec())
            .map_err(|_| "Conteúdo WireGuard corrompido.".to_string());
        LocalFree(out_blob.pbData.cast());
        result
    }?;
    Ok(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_encrypts_and_decrypts_wireguard_secret() {
        let secret = "[Interface]\nPrivateKey = SUPER_SECRET_TEST_KEY=\n";
        let encrypted = protect_secret(secret).expect("dpapi protect");
        assert!(encrypted.starts_with("dpapi:"));
        assert!(!encrypted.contains("SUPER_SECRET_TEST_KEY"));
        let decrypted = unprotect_secret(&encrypted).expect("dpapi unprotect");
        assert_eq!(decrypted, secret);
    }

    #[test]
    fn passes_through_legacy_plaintext_values() {
        let legacy = "[Interface]\nPrivateKey = legacy=\n";
        assert_eq!(unprotect_secret(legacy).unwrap(), legacy);
    }
}
