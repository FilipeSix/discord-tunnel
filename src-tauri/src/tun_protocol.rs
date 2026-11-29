use crate::{singbox_config::ProbeConfig, vpngate::OpenVpnConfig, wireguard::WireGuardConfig};
use serde::{Deserialize, Serialize};

pub const LINUX_HELPER_PROTOCOL: &str = "discord-tunnel-helper/2";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum TunEndpointPayload {
    OpenVpn { ovpn: OpenVpnConfig },
    WireGuard { wg: WireGuardConfig },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TunHelperRequest {
    pub endpoint: TunEndpointPayload,
    pub resolved_peer_ip: String,
    pub probe: ProbeConfig,
    #[serde(default)]
    pub custom_discord_path: Option<String>,
    #[serde(default)]
    pub session_only: bool,
}

/// Privileged processes must validate again; an IPC sender is not a trust boundary.
pub fn validate_tun_request(req: &TunHelperRequest) -> Result<(), String> {
    use base64::Engine;
    use std::net::IpAddr;
    let invalid = || "Requisição TUN inválida.".to_string();
    let peer: IpAddr = req.resolved_peer_ip.parse().map_err(|_| invalid())?;
    if !crate::vpngate::is_public_unicast_ip(peer)
        || req.probe.port < 1024
        || req.probe.username.is_empty()
        || req.probe.username.len() > 128
        || req.probe.password.len() < 16
        || req.probe.password.len() > 256
    {
        return Err(invalid());
    }
    if let Some(custom) = req.custom_discord_path.as_deref() {
        let p = std::path::Path::new(custom);
        if custom.is_empty()
            || custom.len() > 512
            || custom.chars().any(|c| c.is_control())
            || !p.is_absolute()
        {
            return Err(invalid());
        }
        // Treat GUI input as untrusted inside the privileged helper too.
        // A selected Discord path is a routing selector, never a generic path.
        if crate::manual_discord::validate(p).ok().as_deref() != Some(p) {
            return Err(invalid());
        }
    }
    match &req.endpoint {
        TunEndpointPayload::OpenVpn { ovpn } => {
            crate::vpngate::validate_openvpn_config(ovpn).map_err(|_| invalid())
        }
        TunEndpointPayload::WireGuard { wg } => {
            let key = |s: &str| {
                base64::engine::general_purpose::STANDARD
                    .decode(s)
                    .map(|k| k.len() == 32)
                    .unwrap_or(false)
            };
            let cidr = |s: &str| {
                s.split_once('/')
                    .and_then(|(ip, prefix)| {
                        let ip = ip.parse::<IpAddr>().ok()?;
                        let prefix = prefix.parse::<u8>().ok()?;
                        Some(prefix <= if ip.is_ipv4() { 32 } else { 128 })
                    })
                    .unwrap_or(false)
            };
            if !key(&wg.private_key)
                || !key(&wg.public_key)
                || wg.preshared_key.as_deref().is_some_and(|s| !key(s))
                || wg.endpoint_port == 0
                || wg.addresses.is_empty()
                || wg.allowed_ips.is_empty()
                || !wg.addresses.iter().all(|s| cidr(s))
                || !wg.allowed_ips.iter().all(|s| cidr(s))
                || wg.mtu.is_some_and(|m| m < 576)
            {
                return Err(invalid());
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request() -> TunHelperRequest {
        TunHelperRequest {
            resolved_peer_ip: "1.1.1.1".into(),
            probe: ProbeConfig {
                port: 10809,
                username: "probe".into(),
                password: "0123456789abcdef0123456789abcdef".into(),
            },
            custom_discord_path: None,
            session_only: false,
            endpoint: TunEndpointPayload::WireGuard {
                wg: WireGuardConfig {
                    private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
                    public_key: "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA=".into(),
                    addresses: vec!["10.2.0.2/32".into()],
                    dns: vec![],
                    mtu: Some(1280),
                    preshared_key: None,
                    endpoint_host: "vpn.example".into(),
                    endpoint_port: 51820,
                    allowed_ips: vec!["0.0.0.0/0".into()],
                    persistent_keepalive: None,
                },
            },
        }
    }
    #[test]
    fn privileged_validator_rejects_private_peers_weak_auth_and_malformed_keys() {
        let valid = request();
        assert!(validate_tun_request(&valid).is_ok());
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "169.254.169.254",
            "::1",
            "224.0.0.1",
            "invalid",
        ] {
            let mut req = valid.clone();
            req.resolved_peer_ip = ip.into();
            assert!(validate_tun_request(&req).is_err());
        }
        let mut req = valid.clone();
        req.custom_discord_path = Some(
            std::env::current_exe()
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
        assert!(
            validate_tun_request(&req).is_err(),
            "An arbitrary native executable is not a Discord selector"
        );
        let mut req = valid.clone();
        req.probe.password = "short".into();
        assert!(validate_tun_request(&req).is_err());
        let mut req = valid.clone();
        req.probe.port = 22;
        assert!(validate_tun_request(&req).is_err());
        let mut req = valid.clone();
        if let TunEndpointPayload::WireGuard { wg } = &mut req.endpoint {
            wg.private_key = "arbitrary-string".into();
        }
        assert!(validate_tun_request(&req).is_err());
        let mut req = valid;
        if let TunEndpointPayload::WireGuard { wg } = &mut req.endpoint {
            wg.addresses = vec!["10.2.0.2/999".into()];
        }
        assert!(validate_tun_request(&req).is_err());
    }
}
