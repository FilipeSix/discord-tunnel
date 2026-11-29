use crate::{singbox_config::ProbeConfig, vpngate::OpenVpnConfig, wireguard::WireGuardConfig};
use serde::{Deserialize, Serialize};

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
                || wg.addresses.len() > 64
                || wg.allowed_ips.len() > 256
                || !wg.addresses.iter().all(|s| cidr(s))
                || !wg.allowed_ips.iter().all(|s| cidr(s))
                || wg.mtu.is_some_and(|m| !(576..=9000).contains(&m))
            {
                return Err(invalid());
            }
            Ok(())
        }
    }
}
