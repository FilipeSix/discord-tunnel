use serde_json::Value;

use crate::vpngate::OpenVpnConfig;
use crate::wireguard::WireGuardConfig;

pub const DISCORD_PROCESS_NAMES: &[&str] = &[
    "Discord.exe",
    "discord.exe",
    "DiscordPTB.exe",
    "DiscordCanary.exe",
    "DiscordSystemHelper.exe",
    "Update.exe",
];

pub enum SingboxMode<'a> {
    OpenVpnProxy {
        listen_port: u16,
        ovpn: &'a OpenVpnConfig,
    },
    OpenVpnTun {
        ovpn: &'a OpenVpnConfig,
        resolved_peer_ip: &'a str,
        probe_port: Option<u16>,
    },
    WireGuardProxy {
        listen_port: u16,
        wg: &'a WireGuardConfig,
    },
    WireGuardTun {
        wg: &'a WireGuardConfig,
        resolved_peer_ip: &'a str,
        probe_port: Option<u16>,
    },
}

use serde_json::json;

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

fn wireguard_endpoint(wg: &WireGuardConfig) -> Value {
    let mut peer = json!({
        "address": wg.endpoint_host,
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

fn openvpn_endpoint(ovpn: &OpenVpnConfig) -> Value {
    let fallback = ovpn
        .data_ciphers
        .first()
        .cloned()
        .unwrap_or_else(|| "AES-128-CBC".to_string());

    json!({
        "type": "openvpn-client",
        "tag": "tunnel-out",
        "server": ovpn.server,
        "server_port": ovpn.server_port,
        "network": ovpn.network,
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

fn build_proxy_config(listen_port: u16, endpoint: Value) -> Value {
    json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": [
                { "tag": "local-dns", "type": "local" },
                { "tag": "remote-dns", "type": "udp", "server": "1.1.1.1", "detour": "tunnel-out" }
            ],
            "final": "remote-dns"
        },
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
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
            "final": "tunnel-out"
        }
    })
}

fn build_tun_config(endpoint: Value, resolved_peer_ip: &str, probe_port: Option<u16>) -> Value {
    let mut inbounds = vec![json!({
        "type": "tun",
        "tag": "tun-in",
        "interface_name": "discord-tun",
        "address": ["172.19.0.1/30"],
        "auto_route": true,
        "strict_route": true,
        "stack": "mixed",
        "route_exclude_address": [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            peer_cidr(resolved_peer_ip)
        ]
    })];

    let mut rules = vec![
        json!({ "action": "sniff" }),
        json!({ "protocol": "dns", "action": "hijack-dns" }),
        json!({ "ip_is_private": true, "outbound": "direct-out" }),
    ];

    if let Some(port) = probe_port {
        inbounds.push(json!({
            "type": "mixed",
            "tag": "probe-in",
            "listen": "127.0.0.1",
            "listen_port": port
        }));
        rules.push(json!({
            "inbound": ["probe-in"],
            "outbound": "tunnel-out"
        }));
    }

    rules.push(json!({
        "process_name": DISCORD_PROCESS_NAMES,
        "outbound": "tunnel-out"
    }));

    json!({
        "log": {
            "level": "info",
            "timestamp": true
        },
        "dns": {
            "servers": [
                { "tag": "local-dns", "type": "local" },
                { "tag": "remote-dns", "type": "udp", "server": "1.1.1.1", "detour": "tunnel-out" }
            ],
            "rules": [
                {
                    "process_name": DISCORD_PROCESS_NAMES,
                    "server": "remote-dns"
                }
            ],
            "final": "local-dns"
        },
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

pub fn build_singbox_config(mode: SingboxMode<'_>) -> Value {
    match mode {
        SingboxMode::OpenVpnProxy { listen_port, ovpn } => {
            build_proxy_config(listen_port, openvpn_endpoint(ovpn))
        }
        SingboxMode::OpenVpnTun {
            ovpn,
            resolved_peer_ip,
            probe_port,
        } => build_tun_config(openvpn_endpoint(ovpn), resolved_peer_ip, probe_port),
        SingboxMode::WireGuardProxy { listen_port, wg } => {
            build_proxy_config(listen_port, wireguard_endpoint(wg))
        }
        SingboxMode::WireGuardTun {
            wg,
            resolved_peer_ip,
            probe_port,
        } => build_tun_config(wireguard_endpoint(wg), resolved_peer_ip, probe_port),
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
            server: "186.22.54.113".to_string(),
            server_port: 4086,
            network: "udp".to_string(),
            data_ciphers: vec!["AES-128-CBC".to_string()],
            auth: "SHA1".to_string(),
            ca_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----".to_string(),
            client_cert_pem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
                .to_string(),
            client_key_pem:
                "-----BEGIN RSA PRIVATE KEY-----\nMIIB\n-----END RSA PRIVATE KEY-----".to_string(),
        }
    }

    #[test]
    fn wireguard_proxy_uses_endpoints_userspace_and_mixed_inbound() {
        let wg = sample_wg("149.40.50.10", 51820);
        let cfg = build_singbox_config(SingboxMode::WireGuardProxy {
            listen_port: 10808,
            wg: &wg,
        });
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["inbounds"][0]["listen"], "127.0.0.1");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
        assert_eq!(cfg["endpoints"][0]["type"], "wireguard");
        assert_eq!(cfg["endpoints"][0]["system"], false);
        assert_eq!(cfg["endpoints"][0]["tag"], "tunnel-out");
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
        assert_eq!(cfg["inbounds"][0]["type"], "mixed");
        assert_eq!(cfg["inbounds"][0]["listen_port"], 10808);
        let ep = &cfg["endpoints"][0];
        assert_eq!(ep["type"], "openvpn-client");
        assert_eq!(ep["tag"], "tunnel-out");
        assert!(ep.get("cipher").is_none());
        assert_eq!(ep["data_ciphers"][0], "AES-128-CBC");
        assert_eq!(ep["data_ciphers_fallback"], "AES-128-CBC");
        assert_eq!(cfg["route"]["final"], "tunnel-out");
    }

    #[test]
    fn tun_configs_include_case_variants_find_process_typed_dns_and_loop_exclusion() {
        let wg = sample_wg("149.40.50.10", 51820);
        let cfg = build_singbox_config(SingboxMode::WireGuardTun {
            wg: &wg,
            resolved_peer_ip: "149.40.50.10",
            probe_port: Some(10809),
        });
        let tun = &cfg["inbounds"][0];
        assert_eq!(tun["type"], "tun");
        assert_eq!(cfg["inbounds"][1]["tag"], "probe-in");
        assert_eq!(cfg["inbounds"][1]["listen_port"], 10809);
        let excludes: Vec<&str> = tun["route_exclude_address"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(excludes.contains(&"149.40.50.10/32"));
        assert!(excludes.contains(&"192.168.0.0/16"));
        assert!(excludes.contains(&"10.0.0.0/8"));
        assert_eq!(cfg["route"]["find_process"], true);
        assert_eq!(cfg["route"]["final"], "direct-out");
        assert_eq!(cfg["dns"]["servers"][0]["type"], "local");
        assert_eq!(cfg["dns"]["servers"][1]["type"], "udp");
        let rules = cfg["route"]["rules"].as_array().unwrap();
        assert_eq!(rules[0]["action"], "sniff");
        assert_eq!(rules[1]["action"], "hijack-dns");
        let proc_rule = rules
            .iter()
            .find(|r| r.get("process_name").is_some())
            .unwrap();
        let procs: Vec<&str> = proc_rule["process_name"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        assert!(procs.contains(&"Discord.exe"));
        assert!(procs.contains(&"discord.exe"));
        assert!(procs.contains(&"DiscordSystemHelper.exe"));
    }

    #[test]
    fn generated_configs_pass_real_singbox_check_binary() {
        let singbox = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("binaries")
            .join("sing-box-x86_64-pc-windows-msvc.exe");
        assert!(
            singbox.exists(),
            "sing-box binary missing at {}",
            singbox.display()
        );

        let wg = sample_wg("149.40.50.10", 51820);
        let ovpn = sample_ovpn();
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
                    resolved_peer_ip: "149.40.50.10",
                    probe_port: Some(10809),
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
                    resolved_peer_ip: "186.22.54.113",
                    probe_port: Some(10810),
                }),
            ),
        ];

        let dir = tempfile::tempdir().unwrap();
        for (name, cfg) in cases {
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
