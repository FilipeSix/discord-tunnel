use base64::Engine;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;

const ALLOWED_DATA_CIPHERS: &[&str] = &[
    "AES-128-GCM",
    "AES-256-GCM",
    "CHACHA20-POLY1305",
    "AES-128-CBC",
    "AES-256-CBC",
];

const ALLOWED_AUTH_DIGESTS: &[&str] = &["SHA1", "SHA256", "SHA384", "SHA512"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenVpnConfig {
    pub server: String,
    pub server_port: u16,
    pub network: String,
    pub data_ciphers: Vec<String>,
    pub auth: String,
    pub ca_pem: String,
    pub client_cert_pem: String,
    pub client_key_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnGateServer {
    pub hostname: String,
    pub ip: String,
    pub ping_ms: u32,
    pub speed_bps: u64,
    pub country_long: String,
    pub country_short: String,
    pub openvpn: OpenVpnConfig,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum VpnGateError {
    #[error("Configuração OpenVPN inválida: {0}")]
    InvalidOvpn(&'static str),
}

pub fn is_public_unicast_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, _, _] = v4.octets();
            if v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
            {
                return false;
            }
            // Reject 0.0.0.0/8, CGNAT 100.64.0.0/10, and reserved 240.0.0.0/4
            if a == 0 || (a == 100 && (b & 0xC0) == 64) || a >= 240 {
                return false;
            }
            true
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_unicast_ip(IpAddr::V4(v4));
            }
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Reject ULA fc00::/7 and link-local fe80::/10
            if (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80 {
                return false;
            }
            true
        }
    }
}

pub fn validate_openvpn_config(cfg: &OpenVpnConfig) -> Result<(), VpnGateError> {
    if cfg.server.is_empty()
        || cfg.server.eq_ignore_ascii_case("localhost")
        || cfg
            .server
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(VpnGateError::InvalidOvpn("endereço remote inválido"));
    }
    if let Ok(ip) = cfg.server.parse::<IpAddr>() {
        if !is_public_unicast_ip(ip) {
            return Err(VpnGateError::InvalidOvpn(
                "endereço remote não é IP público",
            ));
        }
    }
    if cfg.server_port == 0 {
        return Err(VpnGateError::InvalidOvpn("porta remote inválida"));
    }
    if cfg.network != "tcp" && cfg.network != "udp" {
        return Err(VpnGateError::InvalidOvpn("protocolo deve ser tcp ou udp"));
    }
    if cfg.data_ciphers.is_empty()
        || !cfg
            .data_ciphers
            .iter()
            .all(|c| ALLOWED_DATA_CIPHERS.contains(&c.as_str()))
    {
        return Err(VpnGateError::InvalidOvpn("cifra não permitida"));
    }
    if !ALLOWED_AUTH_DIGESTS.contains(&cfg.auth.as_str()) {
        return Err(VpnGateError::InvalidOvpn("algoritmo auth não permitido"));
    }
    if !cfg.ca_pem.contains("-----BEGIN CERTIFICATE-----")
        || !cfg.ca_pem.contains("-----END CERTIFICATE-----")
    {
        return Err(VpnGateError::InvalidOvpn("certificado <ca> PEM inválido"));
    }
    if !cfg.client_cert_pem.contains("-----BEGIN CERTIFICATE-----")
        || !cfg.client_cert_pem.contains("-----END CERTIFICATE-----")
    {
        return Err(VpnGateError::InvalidOvpn("certificado <cert> PEM inválido"));
    }
    if !cfg.client_key_pem.contains("-----BEGIN ")
        || !cfg.client_key_pem.contains("PRIVATE KEY-----")
    {
        return Err(VpnGateError::InvalidOvpn("chave <key> PEM inválida"));
    }
    Ok(())
}

fn extract_xml_block(text: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = text.find(&open)? + open.len();
    let rest = &text[start..];
    let end = rest.find(&close)?;
    let body = rest[..end].trim();
    if body.is_empty() {
        None
    } else {
        Some(body.replace("\r\n", "\n"))
    }
}

pub fn parse_ovpn_config(
    ovpn_text: &str,
    fallback_ip: &str,
) -> Result<OpenVpnConfig, VpnGateError> {
    let ca_pem = extract_xml_block(ovpn_text, "ca")
        .ok_or(VpnGateError::InvalidOvpn("bloco <ca> ausente"))?;
    let client_cert_pem = extract_xml_block(ovpn_text, "cert")
        .ok_or(VpnGateError::InvalidOvpn("bloco <cert> ausente"))?;
    let client_key_pem = extract_xml_block(ovpn_text, "key")
        .ok_or(VpnGateError::InvalidOvpn("bloco <key> ausente"))?;

    let mut server = fallback_ip.trim().to_string();
    let mut server_port: u16 = 443;
    let mut network = "tcp".to_string();
    let mut raw_ciphers: Vec<String> = Vec::new();
    let mut fallback_cipher: Option<String> = None;
    let mut auth = "SHA1".to_string();

    for raw_line in ovpn_text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with('<')
        {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(cmd) = parts.next() else { continue };
        match cmd.to_ascii_lowercase().as_str() {
            "proto" => {
                if let Some(p) = parts.next() {
                    let lower = p.to_ascii_lowercase();
                    network = if lower.starts_with("udp") {
                        "udp".to_string()
                    } else {
                        "tcp".to_string()
                    };
                }
            }
            "remote" => {
                if let Some(h) = parts.next() {
                    server = h.to_string();
                }
                if let Some(port_s) = parts.next() {
                    if let Ok(p) = port_s.parse::<u16>() {
                        if p > 0 {
                            server_port = p;
                        }
                    }
                }
            }
            "port" => {
                if let Some(port_s) = parts.next() {
                    if let Ok(p) = port_s.parse::<u16>() {
                        if p > 0 {
                            server_port = p;
                        }
                    }
                }
            }
            "data-ciphers" => {
                if let Some(list) = parts.next() {
                    raw_ciphers = list
                        .split(':')
                        .map(|s| s.trim().to_ascii_uppercase())
                        .filter(|s| !s.is_empty())
                        .collect();
                }
            }
            "cipher" => {
                if let Some(c) = parts.next() {
                    fallback_cipher = Some(c.trim().to_ascii_uppercase());
                }
            }
            "auth" => {
                if let Some(a) = parts.next() {
                    auth = a.trim().to_ascii_uppercase();
                }
            }
            _ => {}
        }
    }

    if raw_ciphers.is_empty() {
        if let Some(c) = fallback_cipher {
            raw_ciphers.push(c);
        } else {
            raw_ciphers.push("AES-128-CBC".to_string());
        }
    }

    let data_ciphers: Vec<String> = raw_ciphers
        .into_iter()
        .filter(|c| ALLOWED_DATA_CIPHERS.contains(&c.as_str()))
        .collect();

    let cfg = OpenVpnConfig {
        server,
        server_port,
        network,
        data_ciphers,
        auth,
        ca_pem,
        client_cert_pem,
        client_key_pem,
    };
    validate_openvpn_config(&cfg)?;
    Ok(cfg)
}

fn split_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    chars.next();
                    current.push('"');
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut current));
            }
            _ => current.push(ch),
        }
    }
    fields.push(current);
    fields
}

pub fn parse_vpngate_csv(csv: &str) -> Vec<VpnGateServer> {
    let mut servers = Vec::new();
    for raw_line in csv.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with('#') {
            continue;
        }
        let cols = split_csv_line(line);
        if cols.len() < 15 {
            continue;
        }
        let country_short = cols[6].trim().to_ascii_uppercase();
        if country_short.len() != 2
            || !country_short.bytes().all(|b| b.is_ascii_uppercase())
            || country_short == "BR"
        {
            continue;
        }
        let ip = cols[1].trim().to_string();
        let Ok(parsed_ip) = ip.parse::<IpAddr>() else {
            continue;
        };
        if !is_public_unicast_ip(parsed_ip) {
            continue;
        }

        let b64 = cols[14].trim();
        let Ok(decoded) = base64::engine::general_purpose::STANDARD.decode(b64) else {
            continue;
        };
        let Ok(ovpn_text) = String::from_utf8(decoded) else {
            continue;
        };
        let Ok(openvpn) = parse_ovpn_config(&ovpn_text, &ip) else {
            continue;
        };

        let ping_ms = cols[3].trim().parse::<u32>().unwrap_or(999);
        let speed_bps = cols[4].trim().parse::<u64>().unwrap_or(0);

        servers.push(VpnGateServer {
            hostname: cols[0].trim().to_string(),
            ip,
            ping_ms,
            speed_bps,
            country_long: cols[5].trim().to_string(),
            country_short,
            openvpn,
        });
    }
    servers
}

fn country_tier(country: &str, preferred: &str) -> u8 {
    let pref = preferred.trim().to_ascii_uppercase();
    if !pref.is_empty() && pref != "AUTO" && country.eq_ignore_ascii_case(&pref) {
        return 0;
    }
    match country {
        "AR" | "CL" | "UY" | "PY" | "PE" | "CO" | "EC" | "BO" => 1,
        "US" | "CA" | "MX" => 2,
        "PT" | "ES" | "NL" | "DE" | "GB" | "FR" | "CH" | "SE" | "RO" | "IT" | "PL" | "FI"
        | "NO" => 3,
        _ => 4,
    }
}

pub fn rank_servers(servers: &[VpnGateServer], preferred_country: &str) -> Vec<VpnGateServer> {
    let mut ranked = servers.to_vec();
    ranked.sort_by(|a, b| {
        let ta = country_tier(&a.country_short, preferred_country);
        let tb = country_tier(&b.country_short, preferred_country);
        ta.cmp(&tb)
            .then_with(|| b.speed_bps.cmp(&a.speed_bps))
            .then_with(|| a.ping_ms.cmp(&b.ping_ms))
    });
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ovpn(proto: &str, ip: &str, port: u16) -> String {
        format!(
            "dev tun\r\nproto {proto}\r\nremote {ip} {port}\r\ncipher AES-128-CBC\r\ndata-ciphers AES-128-CBC\r\nauth SHA1\r\n<ca>\r\n-----BEGIN CERTIFICATE-----\r\nCA_DATA\r\n-----END CERTIFICATE-----\r\n</ca>\r\n<cert>\r\n-----BEGIN CERTIFICATE-----\r\nCERT_DATA\r\n-----END CERTIFICATE-----\r\n</cert>\r\n<key>\r\n-----BEGIN RSA PRIVATE KEY-----\r\nKEY_DATA\r\n-----END RSA PRIVATE KEY-----\r\n</key>\r\n"
        )
    }

    #[test]
    fn parses_vpngate_ovpn_directives_and_pem_blocks() {
        let ovpn = sample_ovpn("udp", "198.51.100.10", 4086);
        let parsed = parse_ovpn_config(&ovpn, "198.51.100.10").expect("valid ovpn");
        assert_eq!(parsed.server, "198.51.100.10");
        assert_eq!(parsed.server_port, 4086);
        assert_eq!(parsed.network, "udp");
        assert_eq!(parsed.data_ciphers, vec!["AES-128-CBC"]);
        assert_eq!(parsed.auth, "SHA1");
        assert!(parsed.ca_pem.contains("CA_DATA"));
        assert!(parsed.client_cert_pem.contains("CERT_DATA"));
        assert!(parsed.client_key_pem.contains("KEY_DATA"));
    }

    #[test]
    fn parses_csv_filtering_out_brazil_and_ranks_preferred_country_and_speed() {
        let b64_br =
            base64::engine::general_purpose::STANDARD.encode(sample_ovpn("tcp", "192.0.2.1", 443));
        let b64_ar = base64::engine::general_purpose::STANDARD.encode(sample_ovpn(
            "udp",
            "198.51.100.10",
            4086,
        ));
        let b64_jp = base64::engine::general_purpose::STANDARD.encode(sample_ovpn(
            "tcp",
            "203.0.113.20",
            443,
        ));
        let b64_us = base64::engine::general_purpose::STANDARD.encode(sample_ovpn(
            "tcp",
            "198.51.100.9",
            443,
        ));

        let csv = format!(
            "*vpn_servers\r\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\r\n\
             br-node,192.0.2.1,999999,5,900000000,Brazil,BR,10,1000,100,1000,2weeks,op,,{b64_br}\r\n\
             jp-fast,203.0.113.20,2900000,10,191000000,Japan,JP,50,1000,100,1000,2weeks,op,,{b64_jp}\r\n\
             ar-near,198.51.100.10,500000,35,111000000,Argentina,AR,12,1000,100,1000,2weeks,op,,{b64_ar}\r\n\
             us-node,198.51.100.9,800000,120,80000000,United States,US,20,1000,100,1000,2weeks,op,,{b64_us}\r\n\
             *\r\n"
        );

        let servers = parse_vpngate_csv(&csv);
        assert_eq!(servers.len(), 3);
        assert!(servers.iter().all(|s| s.country_short != "BR"));

        let ranked_us = rank_servers(&servers, "US");
        assert_eq!(ranked_us[0].country_short, "US");

        let ranked_auto = rank_servers(&servers, "AUTO");
        assert_eq!(ranked_auto[0].country_short, "AR");
        assert_eq!(ranked_auto[1].country_short, "US");
        assert_eq!(ranked_auto[2].country_short, "JP");
    }

    #[test]
    fn handles_quoted_commas_in_csv_and_standalone_port_directive() {
        let ovpn_standalone_port = "dev tun\nproto udp\nremote 198.51.100.42\nport 1194\ncipher AES-128-CBC\nauth SHA1\n<ca>\n-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n</ca>\n<cert>\n-----BEGIN CERTIFICATE-----\nCERT\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN RSA PRIVATE KEY-----\nKEY\n-----END RSA PRIVATE KEY-----\n</key>\n";
        let parsed = parse_ovpn_config(ovpn_standalone_port, "198.51.100.42").expect("valid");
        assert_eq!(parsed.server, "198.51.100.42");
        assert_eq!(parsed.server_port, 1194);

        let b64 = base64::engine::general_purpose::STANDARD.encode(ovpn_standalone_port);
        let csv = format!(
            "us-quoted,198.51.100.42,1000,40,90000000,United States,US,5,1000,50,1000,2weeks,\"University, Dept. CS\",\"Fast, free\",{b64}\n"
        );
        let servers = parse_vpngate_csv(&csv);
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].hostname, "us-quoted");
        assert_eq!(servers[0].openvpn.server_port, 1194);
    }

    #[test]
    fn rejects_private_loopback_ips_weak_ciphers_and_invalid_pem() {
        assert!(!is_public_unicast_ip("127.0.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("192.168.1.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("10.0.0.5".parse().unwrap()));
        assert!(!is_public_unicast_ip("169.254.169.254".parse().unwrap()));
        assert!(!is_public_unicast_ip("100.64.0.1".parse().unwrap()));
        assert!(!is_public_unicast_ip("::1".parse().unwrap()));
        assert!(is_public_unicast_ip("198.51.100.10".parse().unwrap()));

        let loopback_ovpn = sample_ovpn("udp", "127.0.0.1", 443);
        assert!(parse_ovpn_config(&loopback_ovpn, "198.51.100.10").is_err());

        let weak_cipher = sample_ovpn("udp", "198.51.100.10", 443).replace("AES-128-CBC", "BF-CBC");
        assert!(parse_ovpn_config(&weak_cipher, "198.51.100.10").is_err());

        let weak_auth = sample_ovpn("udp", "198.51.100.10", 443).replace("auth SHA1", "auth MD5");
        assert!(parse_ovpn_config(&weak_auth, "198.51.100.10").is_err());

        let bad_pem = "dev tun\nproto udp\nremote 198.51.100.10 443\ncipher AES-128-CBC\nauth SHA1\n<ca>\nNOT_A_PEM\n</ca>\n<cert>\n-----BEGIN CERTIFICATE-----\nC\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN RSA PRIVATE KEY-----\nK\n-----END RSA PRIVATE KEY-----\n</key>\n";
        assert!(parse_ovpn_config(bad_pem, "198.51.100.10").is_err());

        // Malicious CSV with private/CIDR cols[1] must be dropped
        let valid_b64 = base64::engine::general_purpose::STANDARD.encode(sample_ovpn(
            "udp",
            "198.51.100.10",
            443,
        ));
        let bad_csv = format!(
            "evil,127.0.0.1,9999999,1,999999999,United States,US,1,1,1,1,2weeks,op,,{valid_b64}\n\
             evil2,0.0.0.0/0,9999999,1,999999999,United States,US,1,1,1,1,2weeks,op,,{valid_b64}\n"
        );
        assert!(parse_vpngate_csv(&bad_csv).is_empty());
    }
}
