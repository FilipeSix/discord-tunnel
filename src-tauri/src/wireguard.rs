use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireGuardConfig {
    pub private_key: String,
    pub addresses: Vec<String>,
    pub dns: Vec<String>,
    pub mtu: Option<u16>,
    pub public_key: String,
    pub preshared_key: Option<String>,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub allowed_ips: Vec<String>,
    pub persistent_keepalive: Option<u16>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum WireGuardParseError {
    #[error("O arquivo WireGuard está vazio.")]
    EmptyConfig,
    #[error("Campo obrigatório ausente no arquivo WireGuard: {0}.")]
    MissingField(&'static str),
    #[error("Endpoint inválido no arquivo WireGuard: {0}. Esperado host:porta.")]
    InvalidEndpoint(String),
    #[error("Porta inválida no Endpoint do WireGuard: {0}.")]
    InvalidPort(String),
    #[error("Endereço IP/CIDR inválido no campo {0}: {1}.")]
    InvalidAddress(&'static str, String),
    #[error("Valor numérico inválido no campo {0}: {1}.")]
    InvalidNumber(&'static str, String),
    #[error("Chave WireGuard inválida no campo {0} (esperado base64 de 32 bytes).")]
    InvalidKey(&'static str),
}

fn validate_wg_key(field: &'static str, raw: &str) -> Result<String, WireGuardParseError> {
    let trimmed = raw.trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .map_err(|_| WireGuardParseError::InvalidKey(field))?;
    if decoded.len() != 32 {
        return Err(WireGuardParseError::InvalidKey(field));
    }
    Ok(trimmed.to_string())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    None,
    Interface,
    Peer,
    IgnoredPeer,
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut end = raw.len();
    for (idx, ch) in raw.char_indices() {
        if ch == '#' || ch == ';' {
            end = idx;
            break;
        }
    }
    raw[..end].trim()
}

fn split_csv(val: &str) -> Vec<String> {
    val.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

fn normalize_and_validate_cidr(
    field: &'static str,
    raw: &str,
) -> Result<String, WireGuardParseError> {
    let trimmed = raw.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let ip: IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| WireGuardParseError::InvalidAddress(field, trimmed.to_string()))?;
        let prefix: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| WireGuardParseError::InvalidAddress(field, trimmed.to_string()))?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(WireGuardParseError::InvalidAddress(
                field,
                trimmed.to_string(),
            ));
        }
        Ok(format!("{ip}/{prefix}"))
    } else {
        let ip: IpAddr = trimmed
            .parse()
            .map_err(|_| WireGuardParseError::InvalidAddress(field, trimmed.to_string()))?;
        let default_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        Ok(format!("{ip}/{default_prefix}"))
    }
}

fn parse_endpoint(raw: &str) -> Result<(String, u16), WireGuardParseError> {
    let trimmed = raw.trim();
    let (host, port_str) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((h, p)) = rest.split_once("]:") else {
            return Err(WireGuardParseError::InvalidEndpoint(trimmed.to_string()));
        };
        (h.trim(), p.trim())
    } else {
        let Some((h, p)) = trimmed.rsplit_once(':') else {
            return Err(WireGuardParseError::InvalidEndpoint(trimmed.to_string()));
        };
        if h.contains(':') {
            return Err(WireGuardParseError::InvalidEndpoint(trimmed.to_string()));
        }
        (h.trim(), p.trim())
    };

    if host.is_empty() {
        return Err(WireGuardParseError::InvalidEndpoint(trimmed.to_string()));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|_| WireGuardParseError::InvalidPort(port_str.to_string()))?;
    if port == 0 {
        return Err(WireGuardParseError::InvalidPort(port_str.to_string()));
    }
    Ok((host.to_string(), port))
}

pub fn parse_wireguard_conf(content: &str) -> Result<WireGuardConfig, WireGuardParseError> {
    let cleaned = content.trim_start_matches('\u{feff}');
    let mut section = Section::None;
    let mut saw_any_entry = false;
    let mut saw_first_peer = false;

    let mut private_key: Option<String> = None;
    let mut addresses: Vec<String> = Vec::new();
    let mut dns: Vec<String> = Vec::new();
    let mut mtu: Option<u16> = None;

    let mut public_key: Option<String> = None;
    let mut preshared_key: Option<String> = None;
    let mut endpoint: Option<(String, u16)> = None;
    let mut allowed_ips: Vec<String> = Vec::new();
    let mut persistent_keepalive: Option<u16> = None;

    for raw_line in cleaned.lines() {
        let line = strip_inline_comment(raw_line.trim());
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].trim().to_ascii_lowercase();
            section = match name.as_str() {
                "interface" => Section::Interface,
                "peer" => {
                    if !saw_first_peer {
                        saw_first_peer = true;
                        Section::Peer
                    } else {
                        Section::IgnoredPeer
                    }
                }
                _ => Section::None,
            };
            saw_any_entry = true;
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        saw_any_entry = true;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();

        match section {
            Section::Interface => match key.as_str() {
                "privatekey" if !val.is_empty() => {
                    private_key = Some(validate_wg_key("PrivateKey", val)?)
                }
                "address" => {
                    for item in split_csv(val) {
                        addresses.push(normalize_and_validate_cidr("Address", &item)?);
                    }
                }
                "dns" => dns.extend(split_csv(val)),
                "mtu" if !val.is_empty() => {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| WireGuardParseError::InvalidNumber("MTU", val.to_string()))?;
                    if parsed < 576 {
                        return Err(WireGuardParseError::InvalidNumber("MTU", val.to_string()));
                    }
                    mtu = Some(parsed);
                }
                _ => {}
            },
            Section::Peer => match key.as_str() {
                "publickey" if !val.is_empty() => {
                    public_key = Some(validate_wg_key("PublicKey", val)?)
                }
                "presharedkey" if !val.is_empty() => {
                    preshared_key = Some(validate_wg_key("PresharedKey", val)?)
                }
                "endpoint" => endpoint = Some(parse_endpoint(val)?),
                "allowedips" => {
                    for item in split_csv(val) {
                        allowed_ips.push(normalize_and_validate_cidr("AllowedIPs", &item)?);
                    }
                }
                "persistentkeepalive" if !val.is_empty() => {
                    if val.eq_ignore_ascii_case("off") || val == "0" {
                        persistent_keepalive = None;
                    } else {
                        let parsed = val.parse::<u16>().map_err(|_| {
                            WireGuardParseError::InvalidNumber(
                                "PersistentKeepalive",
                                val.to_string(),
                            )
                        })?;
                        persistent_keepalive = Some(parsed);
                    }
                }
                _ => {}
            },
            Section::None | Section::IgnoredPeer => {}
        }
    }

    if !saw_any_entry {
        return Err(WireGuardParseError::EmptyConfig);
    }

    let private_key = private_key.ok_or(WireGuardParseError::MissingField("PrivateKey"))?;
    if addresses.is_empty() {
        return Err(WireGuardParseError::MissingField("Address"));
    }
    let public_key = public_key.ok_or(WireGuardParseError::MissingField("PublicKey"))?;
    let (endpoint_host, endpoint_port) =
        endpoint.ok_or(WireGuardParseError::MissingField("Endpoint"))?;

    if allowed_ips.is_empty() {
        allowed_ips = vec!["0.0.0.0/0".to_string(), "::/0".to_string()];
    }

    Ok(WireGuardConfig {
        private_key,
        addresses,
        dns,
        mtu,
        public_key,
        preshared_key,
        endpoint_host,
        endpoint_port,
        allowed_ips,
        persistent_keepalive,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const K1: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const K2: &str = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=";
    const K3: &str = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8=";
    const K4: &str = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8=";

    #[test]
    fn parses_proton_free_wireguard_config_with_crlf_and_comments() {
        let raw = format!("# Proton VPN Free\r\n[Interface]\r\nPrivateKey = {K1}\r\nAddress = 10.2.0.2/32, fc00::2/128\r\nDNS = 10.2.0.1\r\nMTU = 1380\r\n\r\n[Peer]\r\n# US-FREE#42\r\nPublicKey = {K2}\r\nPresharedKey = {K3}\r\nAllowedIPs = 0.0.0.0/0, ::/0\r\nEndpoint = 198.51.100.10:51820\r\nPersistentKeepalive = 25\r\n");
        let cfg = parse_wireguard_conf(&raw).expect("valid config");
        assert_eq!(cfg.private_key, K1);
        assert_eq!(cfg.addresses, vec!["10.2.0.2/32", "fc00::2/128"]);
        assert_eq!(cfg.dns, vec!["10.2.0.1"]);
        assert_eq!(cfg.mtu, Some(1380));
        assert_eq!(cfg.public_key, K2);
        assert_eq!(cfg.preshared_key.as_deref(), Some(K3));
        assert_eq!(cfg.endpoint_host, "198.51.100.10");
        assert_eq!(cfg.endpoint_port, 51820);
        assert_eq!(cfg.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(cfg.persistent_keepalive, Some(25));
    }

    #[test]
    fn parses_ipv6_bracketed_endpoint_and_hostname_endpoint_with_defaults() {
        let v6 = format!("[Interface]\nPrivateKey = {K1}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = [2001:db8::1]:51820\n");
        let cfg6 = parse_wireguard_conf(&v6).expect("valid ipv6 endpoint");
        assert_eq!(cfg6.endpoint_host, "2001:db8::1");
        assert_eq!(cfg6.endpoint_port, 51820);
        assert_eq!(cfg6.allowed_ips, vec!["0.0.0.0/0", "::/0"]);
        assert_eq!(cfg6.persistent_keepalive, None);

        let host = format!("[Interface]\nPrivateKey = {K1}\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = us-free.example.com:51820\n");
        let cfgh = parse_wireguard_conf(&host).expect("valid hostname endpoint");
        assert_eq!(cfgh.endpoint_host, "us-free.example.com");
        assert_eq!(cfgh.endpoint_port, 51820);
    }

    #[test]
    fn rejects_empty_and_missing_required_fields_with_portuguese_message() {
        assert_eq!(
            parse_wireguard_conf("   \r\n# only comments"),
            Err(WireGuardParseError::EmptyConfig)
        );

        let missing_pk =
            format!("[Interface]\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4:51820\n");
        let err = parse_wireguard_conf(&missing_pk).unwrap_err();
        assert_eq!(err, WireGuardParseError::MissingField("PrivateKey"));
        assert!(err.to_string().contains("PrivateKey"));

        let bad_ep = format!("[Interface]\nPrivateKey = {K1}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4\n");
        assert!(matches!(
            parse_wireguard_conf(&bad_ep),
            Err(WireGuardParseError::InvalidEndpoint(_))
        ));

        let bad_port = format!("[Interface]\nPrivateKey = {K1}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4:abc\n");
        assert!(matches!(
            parse_wireguard_conf(&bad_port),
            Err(WireGuardParseError::InvalidPort(_))
        ));

        let bad_key = format!("[Interface]\nPrivateKey = not-valid-base64\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4:51820\n");
        assert_eq!(
            parse_wireguard_conf(&bad_key),
            Err(WireGuardParseError::InvalidKey("PrivateKey"))
        );
    }

    #[test]
    fn handles_multiple_peers_inline_comments_bare_address_and_keepalive_off() {
        let raw = format!("[Interface] # my interface\nPrivateKey = {K1}\nAddress = 10.2.0.2 # bare ipv4\nMTU = 1380 # proton\n[Peer] # primary\nPublicKey = {K2}\nPresharedKey = {K3}\nAllowedIPs = 0.0.0.0/0 # all\nEndpoint = 198.51.100.10:51820 # us\nPersistentKeepalive = off\n[Peer] # second peer must not overwrite or merge\nPublicKey = {K4}\nAllowedIPs = 10.9.0.0/24\nEndpoint = 203.0.113.2:51820\n");
        let cfg = parse_wireguard_conf(&raw).expect("valid config with inline comments & 2 peers");
        assert_eq!(cfg.addresses, vec!["10.2.0.2/32"]);
        assert_eq!(cfg.public_key, K2);
        assert_eq!(cfg.preshared_key.as_deref(), Some(K3));
        assert_eq!(cfg.endpoint_host, "198.51.100.10");
        assert_eq!(cfg.allowed_ips, vec!["0.0.0.0/0"]);
        assert_eq!(cfg.persistent_keepalive, None);
    }

    #[test]
    fn rejects_invalid_address_and_zero_mtu() {
        let bad_addr = format!("[Interface]\nPrivateKey = {K1}\nAddress = not-an-ip/32\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4:51820\n");
        assert!(parse_wireguard_conf(&bad_addr).is_err());

        let zero_mtu = format!("[Interface]\nPrivateKey = {K1}\nAddress = 10.2.0.2/32\nMTU = 0\n[Peer]\nPublicKey = {K2}\nEndpoint = 1.2.3.4:51820\n");
        assert!(parse_wireguard_conf(&zero_mtu).is_err());
    }
}
