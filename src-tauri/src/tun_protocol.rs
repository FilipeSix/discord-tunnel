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
