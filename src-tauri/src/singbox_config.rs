use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::vpngate::OpenVpnConfig;
use crate::wireguard::WireGuardConfig;

#[cfg(not(target_os = "linux"))]
pub const DISCORD_PROCESS_NAMES: &[&str] = &[
    "Discord.exe",
    "discord.exe",
    "DiscordPTB.exe",
    "discordptb.exe",
    "DiscordCanary.exe",
    "discordcanary.exe",
    "DiscordSystemHelper.exe",
    "discordsystemhelper.exe",
];

#[cfg(not(target_os = "linux"))]
pub const DISCORD_UPDATE_PATH_REGEX: &str = r"(?i)\\Discord(PTB|Canary)?\\Update\.exe$";
#[cfg(target_os = "linux")]
pub const DISCORD_PROCESS_NAMES: &[&str] = &[
    "Discord",
    "discord",
    "DiscordPTB",
    "discordptb",
    "discord-ptb",
    "DiscordCanary",
    "discordcanary",
    "discord-canary",
    "vesktop",
    "Vesktop",
];
#[cfg(target_os = "linux")]
pub const DISCORD_UPDATE_PATH_REGEX: &str = r"^(/opt|/usr/bin|/usr/lib|/usr/lib64|/usr/share)/[Dd]iscord(PTB|Canary|-ptb|-canary)?(/|$)|^/snap/discord/|^/var/lib/snapd/snap/discord/|^/app/discord(-canary)?/|^/var/lib/flatpak/app/(com\.discordapp\.Discord(Canary)?|dev\.vencord\.Vesktop)/|/\.local/share/flatpak/app/(com\.discordapp\.Discord(Canary)?|dev\.vencord\.Vesktop)/|/(\.config|\.local/share|\.local/opt)/[Dd]iscord(PTB|Canary|ptb|canary)?/|/[Vv]esktop/|^/nix/store/[^/]+-([Dd]iscord|[Vv]esktop)[^/]*/";

pub const DISCORD_DOMAIN_SUFFIXES: &[&str] = &[
    "discord.com",
    "discord.gg",
    "discord.media",
    "discordapp.com",
    "discordapp.net",
    "discordcdn.com",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfig {
    pub port: u16,
    pub username: String,
    pub password: String,
}

pub enum SingboxMode<'a> {
    OpenVpnProxy {
        listen_port: u16,
        ovpn: &'a OpenVpnConfig,
    },
    OpenVpnTun {
        ovpn: &'a OpenVpnConfig,
        resolved_peer_ip: &'a str,
        probe: Option<&'a ProbeConfig>,
    },
    WireGuardProxy {
        listen_port: u16,
        wg: &'a WireGuardConfig,
    },
    WireGuardTun {
        wg: &'a WireGuardConfig,
        resolved_peer_ip: &'a str,
        probe: Option<&'a ProbeConfig>,
    },
}

fn peer_cidr(ip: &str) -> String {
    let trimmed = ip.trim();
    if trimmed.contains('/') {
        trimmed.to_string()
    } else if trimmed.contains(':') {
        format!("{trimmed}/128")
    } else {
        format!("{trimmed}/32")
    }
}

fn wireguard_has_ipv6(wg: &WireGuardConfig) -> bool {
    wg.addresses.iter().any(|a| a.contains(':'))
}

fn wireguard_endpoint(wg: &WireGuardConfig, peer_address_override: Option<&str>) -> Value {
    let peer_addr = peer_address_override.unwrap_or(&wg.endpoint_host);
    let mut peer = json!({
        "address": peer_addr,
        "port": wg.endpoint_port,
        "public_key": wg.public_key,
        "allowed_ips": wg.allowed_ips,
        "persistent_keepalive_interval": wg.persistent_keepalive.unwrap_or(25),
    });
    if let Some(psk) = &wg.preshared_key {
        peer["pre_shared_key"] = json!(psk);
    }

    json!({
        "type": "wireguard",
        "tag": "tunnel-out",
        "system": false,
        "mtu": wg.mtu.unwrap_or(1280),
        "address": wg.addresses,
        "private_key": wg.private_key,
        "peers": [peer],
    })
}

fn openvpn_endpoint(ovpn: &OpenVpnConfig, peer_address_override: Option<&str>) -> Value {
    let fallback = ovpn
        .data_ciphers
        .first()
        .cloned()
        .unwrap_or_else(|| "AES-128-CBC".to_string());

    json!({
        "type": "openvpn-client",
        "tag": "tunnel-out",
        "server": peer_address_override.unwrap_or(&ovpn.server),
        "server_port": ovpn.server_port,
        "network": ovpn.network,
        "route_no_pull": true,
        "data_ciphers": ovpn.data_ciphers,
        "data_ciphers_fallback": fallback,
        "auth": ovpn.auth,
        "tls": {
            "certificate": [ovpn.ca_pem],
            "client_certificate": [ovpn.client_cert_pem],
            "client_key": [ovpn.client_key_pem],
        }
    })
}

fn build_proxy_config(listen_port: u16, endpoint: Value, supports_ipv6: bool) -> Value {
    let mut dns = json!({
        "servers": [
            { "tag": "local-dns", "type": "local" },
            { "tag": "remote-dns", "type": "udp", "server": "1.1.1.1", "detour": "tunnel-out" }
        ],
        "final": "remote-dns"
    });
    if !supports_ipv6 {
        dns["strategy"] = json!("ipv4_only");
    }

    json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": dns,
        "inbounds": [
            {
                "type": "socks",
                "tag": "socks-in",
                "listen": "127.0.0.1",
                "listen_port": listen_port
            }
        ],
        "endpoints": [endpoint],
        "outbounds": [
            { "type": "direct", "tag": "direct-out" }
        ],
        "route": {
            "auto_detect_interface": true,
            "default_domain_resolver": "local-dns",
            "rules": [
                { "ip_is_private": true, "action": "reject" }
            ],
            "final": "tunnel-out"
        }
    })
}

fn build_tun_config(
    endpoint: Value,
    resolved_peer_ip: &str,
    probe: Option<&ProbeConfig>,
    supports_ipv6: bool,
) -> Value {
    let mut inbounds = vec![json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "discord-tun",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "auto_route": true,
        "strict_route": true,
        "stack": "mixed",
        "route_exclude_address": [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            peer_cidr(resolved_peer_ip)
        ]
    })];
    #[cfg(target_os = "linux")]
    {
        // Dedicated indices avoid sing-tun removing another VPN's default
        // policy range during shutdown. The root helper checks for collisions.
        inbounds[0]["iproute2_table_index"] = json!(20235);
        inbounds[0]["iproute2_rule_index"] = json!(30235);
        // Keep the desktop's systemd-resolved configuration intact. DNS packets
        // that reach this TUN are still handled by the explicit hijack-dns rule.
        inbounds[0]["dns_mode"] = json!("disabled");
    }

    let mut dns_rules = vec![
        json!({
            "process_name": DISCORD_PROCESS_NAMES,
            "server": "remote-dns"
        }),
        json!({
            "process_path_regex": [DISCORD_UPDATE_PATH_REGEX],
            "server": "remote-dns"
        }),
        json!({
            "domain_suffix": DISCORD_DOMAIN_SUFFIXES,
            "server": "remote-dns"
        }),
    ];

    let mut rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
    ];

    if let Some(p) = probe {
        inbounds.push(json!({
            "type": "socks",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": p.port,
            "users": [
                {
                    "username": p.username,
                    "password": p.password
                }
            ]
        }));
        dns_rules.insert(
            0,
            json!({
                "inbound": ["probe-in"],
                "server": "remote-dns"
            }),
        );
        // Never allow probe-in to pivot to loopback/LAN even with valid credentials
        rules.push(json!({
            "inbound": ["probe-in"],
            "ip_is_private": true,
            "action": "reject"
        }));
        rules.push(json!({
            "inbound": ["probe-in"],
            "outbound": "tunnel-out"
        }));
    }

    rules.push(json!({ "ip_is_private": true, "outbound": "direct-out" }));

    if !supports_ipv6 {
        rules.push(json!({
            "process_name": DISCORD_PROCESS_NAMES,
            "ip_version": 6,
            "action": "reject"
        }));
        rules.push(json!({
            "process_path_regex": [DISCORD_UPDATE_PATH_REGEX],
            "ip_version": 6,
            "action": "reject"
        }));
    }

    rules.push(json!({
        "process_name": DISCORD_PROCESS_NAMES,
        "outbound": "tunnel-out"
    }));
    rules.push(json!({
        "process_path_regex": [DISCORD_UPDATE_PATH_REGEX],
        "outbound": "tunnel-out"
    }));

    let mut dns = json!({
        "servers": [
            { "tag": "local-dns", "type": "local" },
            { "tag": "remote-dns", "type": "udp", "server": "1.1.1.1", "detour": "tunnel-out" }
        ],
        "rules": dns_rules,
        "final": "local-dns"
    });
    if !supports_ipv6 {
        dns["strategy"] = json!("ipv4_only");
    }

    json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": dns,
        "inbounds": inbounds,
        "endpoints": [endpoint],
        "outbounds": [
            { "type": "direct", "tag": "direct-out" }
        ],
        "route": {
            "auto_detect_interface": true,
            "find_process": true,
            "default_domain_resolver": "local-dns",
            "rules": rules,
            "final": "direct-out"
        }
    })
}

/// An exact user-selected process path supplements the built-in process rules.
/// This only changes routing; the privileged helper never executes this path.
pub fn apply_custom_discord_path(config: &mut Value, path: Option<&str>) {
    let Some(path) = path else {
        return;
    };
    if let Some(rules) = config["dns"]["rules"].as_array_mut() {
        rules.insert(0, json!({"process_path": [path], "server": "remote-dns"}));
    }
    let ipv4_only = config["dns"]["strategy"] == "ipv4_only";
    if let Some(rules) = config["route"]["rules"].as_array_mut() {
        if ipv4_only {
            rules.push(json!({"process_path": [path], "ip_version": 6, "action": "reject"}));
        }
        rules.push(json!({"process_path": [path], "outbound": "tunnel-out"}));
    }
}

pub fn build_singbox_config(mode: SingboxMode<'_>) -> Value {
    match mode {
        SingboxMode::OpenVpnProxy { listen_port, ovpn } => {
            build_proxy_config(listen_port, openvpn_endpoint(ovpn, None), false)
        }
        SingboxMode::OpenVpnTun {
            ovpn,
            resolved_peer_ip,
            probe,
        } => build_tun_config(
            openvpn_endpoint(ovpn, Some(resolved_peer_ip)),
            resolved_peer_ip,
            probe,
            false,
        ),
        SingboxMode::WireGuardProxy { listen_port, wg } => build_proxy_config(
            listen_port,
            wireguard_endpoint(wg, None),
            wireguard_has_ipv6(wg),
        ),
        SingboxMode::WireGuardTun {
            wg,
            resolved_peer_ip,
            probe,
        } => build_tun_config(
            wireguard_endpoint(wg, Some(resolved_peer_ip)),
            resolved_peer_ip,
            probe,
            wireguard_has_ipv6(wg),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    fn sample_wg(host: &str, port: u16) -> WireGuardConfig {
        WireGuardConfig {
            private_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string(),
            addresses: vec!["10.2.0.2/32".to_string()],
            dns: vec!["10.2.0.1".to_string()],
            mtu: Some(1380),
            public_key: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=".to_string(),
            preshared_key: None,
            endpoint_host: host.to_string(),
            endpoint_port: port,
            allowed_ips: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
            persistent_keepalive: Some(25),
        }
    }

    fn sample_ovpn() -> OpenVpnConfig {
        OpenVpnConfig {
            server: "198.51.100.10".to_string(),
            server_port: 4086,
            network: "udp".to_string(),
            data_ciphers: vec!["AES-128-CBC".to_string()],
            auth: "SHA1".to_string(),
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            client_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                .to_string(),
            client_key_pem: "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----"
                .to_string(),
        }
    }

    fn sample_probe(port: u16) -> ProbeConfig {
        ProbeConfig {
            port,
            username: "probe".to_string(),
            password: "test-secret-password".to_string(),
        }
    }

    #[test]
    fn wireguard_proxy_uses_endpoints_userspace_and_socks_inbound_blocking_private_ips() {
        let wg = sample_wg("198.51.100.20", 51820);
        let cfg = build_singbox_config(SingboxMode::WireGuardProxy {
            listen_port: 10808,
            wg: &wg,
        });
        assert_eq!(cfg["inbounds"][0]["type"], "socks");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["endpoints"][0]["system"], false);
        assert_eq!(cfg["endpoints"][0]["tag"], "tunnel-out");
        assert_eq!(cfg["route"]["rules"][0]["ip_is_private"], true);
        assert_eq!(cfg["route"]["rules"][0]["action"], "reject");
        assert_eq!(cfg["route"]["final"], "tunnel-out");
        let outbounds = cfg["outbounds"].as_array().unwrap();
        assert!(!outbounds.iter().any(|o| o["type"] == "wireguard"));
    }

    #[test]
    fn openvpn_proxy_uses_openvpn_client_endpoint_without_legacy_cipher_field() {
        let ovpn = sample_ovpn();
        let cfg = build_singbox_config(SingboxMode::OpenVpnProxy {
            listen_port: 10808,
            ovpn: &ovpn,
        });
        assert_eq!(cfg["inbounds"][0]["type"], "socks");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["type"], "openvpn-client");
        assert_eq!(ep["tag"], "tunnel-out");
        assert!(ep.get("cipher").is_none());
        assert_eq!(ep["data_ciphers"][0], "AES-128-CBC");
        assert_eq!(ep["data_ciphers_fallback"], "AES-128-CBC");
        assert_eq!(ep["route_no_pull"], true);
        assert_eq!(cfg["route"]["final"], "tunnel-out");
    }

    #[test]
    fn tun_authenticates_probe_blocks_private_pivot_and_seals_ipv6_dns() {
        let wg_host = sample_wg("us-free.protonvpn.example", 51820);
        let probe = sample_probe(10809);
        let cfg = build_singbox_config(SingboxMode::WireGuardTun {
            wg: &wg_host,
            resolved_peer_ip: "198.51.100.20",
            probe: Some(&probe),
        });

        let probe_in = &cfg["inbounds"][1];
        assert_eq!(probe_in["type"], "socks");
        assert_eq!(probe_in["tag"], "probe-in");
        assert_eq!(probe_in["users"][0]["username"], "probe");
        assert_eq!(probe_in["users"][0]["password"], "test-secret-password");

        let route_rules = cfg["route"]["rules"].as_array().unwrap();
        let probe_reject_idx = route_rules
            .iter()
            .position(|r| r["inbound"] == json!(["probe-in"]) && r["action"] == "reject")
            .expect("probe-in private reject rule");
        let direct_private_idx = route_rules
            .iter()
            .position(|r| r["ip_is_private"] == true && r["outbound"] == "direct-out")
            .expect("direct private rule");
        assert!(
            probe_reject_idx < direct_private_idx,
            "probe-in private IP rejection must precede direct-out"
        );

        let tun_addrs: Vec<&str> = cfg["inbounds"][0]["address"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(tun_addrs.iter().any(|a| a.contains(':')));

        let excludes: Vec<&str> = cfg["inbounds"][0]["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(excludes.contains(&"198.51.100.20/32"));
        assert!(excludes.contains(&"169.254.0.0/16"));
        assert!(excludes.contains(&"100.64.0.0/10"));
        assert_eq!(cfg["endpoints"][0]["peers"][0]["address"], "198.51.100.20");
        assert_eq!(cfg["dns"]["strategy"], "ipv4_only");
        assert!(!DISCORD_PROCESS_NAMES.contains(&"Update.exe"));
    }

    #[test]
    fn generated_configs_pass_real_singbox_check_binary() {
        let singbox = crate::tunnel::find_singbox_binary(
            &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("binaries"),
        )
        .unwrap();
        assert!(
            singbox.exists(),
            "sing-box binary missing at {}",
            singbox.display()
        );

        let wg = sample_wg("198.51.100.20", 51820);
        let ovpn = sample_ovpn();
        let probe1 = sample_probe(10809);
        let probe2 = sample_probe(10810);
        let cases = [
            (
                "wg_proxy.json",
                build_singbox_config(SingboxMode::WireGuardProxy {
                    listen_port: 10808,
                    wg: &wg,
                }),
            ),
            (
                "wg_tun.json",
                build_singbox_config(SingboxMode::WireGuardTun {
                    wg: &wg,
                    resolved_peer_ip: "198.51.100.20",
                    probe: Some(&probe1),
                }),
            ),
            (
                "ovpn_proxy.json",
                build_singbox_config(SingboxMode::OpenVpnProxy {
                    listen_port: 10808,
                    ovpn: &ovpn,
                }),
            ),
            (
                "ovpn_tun.json",
                build_singbox_config(SingboxMode::OpenVpnTun {
                    ovpn: &ovpn,
                    resolved_peer_ip: "203.0.113.10",
                    probe: Some(&probe2),
                }),
            ),
        ];

        let dir = tempfile::tempdir().unwrap();
        for (name, mut cfg) in cases {
            if name.contains("tun") {
                let custom = if cfg!(windows) {
                    r"C:\Portable Discord\Discord.exe"
                } else {
                    "/home/test/Portable Discord/Discord"
                };
                apply_custom_discord_path(&mut cfg, Some(custom));
                let rules = cfg["route"]["rules"].as_array().unwrap();
                assert!(rules
                    .iter()
                    .any(|r| r["process_path"] == serde_json::json!([custom])
                        && r["outbound"] == "tunnel-out"));
                let reject = rules
                    .iter()
                    .position(|r| {
                        r["inbound"] == serde_json::json!(["probe-in"])
                            && r["ip_is_private"] == true
                    })
                    .unwrap();
                let forward = rules
                    .iter()
                    .position(|r| {
                        r["inbound"] == serde_json::json!(["probe-in"])
                            && r["outbound"] == "tunnel-out"
                    })
                    .unwrap();
                assert!(reject < forward);
            }
            let path = dir.path().join(name);
            std::fs::write(&path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();
            let output = Command::new(&singbox)
                .args(["check", "-c"])
                .arg(&path)
                .output()
                .expect("failed to execute sing-box check");
            assert!(
                output.status.success(),
                "sing-box check failed for {name}:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }
}
