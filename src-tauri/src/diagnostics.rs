use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HealthSnapshot {
    pub status: String,
    pub message: String,
    pub checked_at: Option<u64>,
    pub consecutive_failures: u32,
}

impl Default for HealthSnapshot {
    fn default() -> Self {
        Self {
            status: "idle".into(),
            message: "Túnel desconectado.".into(),
            checked_at: None,
            consecutive_failures: 0,
        }
    }
}

pub fn sanitize_logs(lines: Vec<String>) -> Vec<String> {
    let mut in_pem = false;
    lines
        .into_iter()
        .map(|line| {
            let lower = line.to_ascii_lowercase();
            let begin = lower.contains("-----begin ");
            let end = lower.contains("-----end ");
            let secret = [
                "privatekey",
                "private_key",
                "private key",
                "presharedkey",
                "pre_shared_key",
                "preshared key",
                "pre-shared key",
                "client_key",
                "password",
                "authorization",
                "--token",
                "dpapi:",
                "secret-service:",
                "ram:",
                "socks5h://",
                "socks5://",
            ]
            .iter()
            .any(|s| lower.contains(s));
            let hide = in_pem || begin || end || secret;
            if begin {
                in_pem = true;
            }
            if end {
                in_pem = false;
            }
            if hide {
                "[Conteúdo sensível omitido]".into()
            } else {
                line
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn diagnostics_never_copy_keys_or_proxy_credentials() {
        let lines = vec![
            "INFO connected",
            "private_key: secret",
            "-----BEGIN PRIVATE KEY-----",
            "key-body",
            "-----END PRIVATE KEY-----",
            "proxy socks5h://user:secret@localhost",
            "INFO stopped",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let clean = sanitize_logs(lines).join("\n");
        assert!(!clean.contains("secret"));
        assert!(!clean.contains("key-body"));
        assert!(clean.contains("INFO connected"));
        assert!(clean.contains("INFO stopped"));
    }
}
