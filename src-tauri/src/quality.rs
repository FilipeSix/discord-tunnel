use crate::vpngate::{rank_servers, VpnGateServer};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerRecord {
    pub successes: u32,
    pub failures: u32,
    pub consecutive_failures: u32,
    pub latency_ms: Option<u64>,
    pub updated_at: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerHistory {
    pub servers: HashMap<String, ServerRecord>,
}

const MAX_HISTORY_ENTRIES: usize = 256;
const MAX_HISTORY_BYTES: u64 = 512 * 1024;

/// TCP/HTTPS request timings, never UDP packet-loss or voice jitter measurements.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeStats {
    pub median_ms: Option<u64>,
    pub variation_ms: Option<u64>,
    pub successful_samples: u32,
    pub failed_samples: u32,
}

impl ProbeStats {
    pub fn from_samples(samples: &[Option<u64>]) -> Self {
        let mut times: Vec<u64> = samples.iter().flatten().copied().collect();
        times.sort_unstable();
        Self {
            median_ms: times.get(times.len() / 2).copied(),
            variation_ms: times.first().zip(times.last()).map(|(lo, hi)| hi - lo),
            successful_samples: times.len() as u32,
            failed_samples: (samples.len() - times.len()) as u32,
        }
    }

    pub fn score(&self) -> Option<u64> {
        self.median_ms.map(|ms| {
            ms.saturating_add(self.variation_ms.unwrap_or(0) / 2)
                .saturating_add(u64::from(self.failed_samples) * 250)
        })
    }

    pub fn materially_slower_than(&self, baseline: &Self) -> bool {
        if self.successful_samples < 2 || baseline.successful_samples < 2 {
            return false;
        }
        match (self.median_ms, baseline.median_ms) {
            (Some(now), Some(before)) => {
                now > before.saturating_mul(2) && now > before.saturating_add(150)
            }
            _ => false,
        }
    }
}

impl ServerHistory {
    pub fn load(path: &Path) -> Self {
        let Ok(meta) = std::fs::metadata(path) else {
            return Self::default();
        };
        if meta.len() > MAX_HISTORY_BYTES {
            return Self::default();
        }
        let mut history: Self = std::fs::read_to_string(path)
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok())
            .unwrap_or_default();
        history.trim_to_cap();
        history
    }

    fn trim_to_cap(&mut self) {
        while self.servers.len() > MAX_HISTORY_ENTRIES {
            if let Some(oldest) = self
                .servers
                .iter()
                .min_by_key(|(_, v)| v.updated_at)
                .map(|(k, _)| k.clone())
            {
                self.servers.remove(&oldest);
            } else {
                break;
            }
        }
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            crate::private_fs::create_private_dir(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        crate::private_fs::write_private(&tmp, serde_json::to_vec(self)?)?;
        std::fs::rename(tmp, path)
    }

    pub fn record(&mut self, host: &str, latency: Option<u64>, now: u64) {
        let entry = self.servers.entry(host.to_string()).or_default();
        entry.updated_at = now;
        if let Some(ms) = latency {
            entry.successes = entry.successes.saturating_add(1);
            entry.consecutive_failures = 0;
            entry.latency_ms = Some(ms);
        } else {
            entry.failures = entry.failures.saturating_add(1);
            entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        }
        self.trim_to_cap();
    }

    pub fn cooling_down(&self, host: &str, now: u64) -> bool {
        self.servers
            .get(host)
            .map(|r| {
                r.consecutive_failures > 0
                    && now.saturating_sub(r.updated_at)
                        < 60 * u64::from(r.consecutive_failures.min(5))
            })
            .unwrap_or(false)
    }

    pub fn rank(
        &self,
        servers: &[VpnGateServer],
        country: &str,
        measured: &HashMap<String, u64>,
        now: u64,
    ) -> Vec<VpnGateServer> {
        let mut ranked = rank_servers(servers, country);
        ranked.sort_by_key(|s| {
            let r = self.servers.get(&s.hostname);
            let fresh = r.filter(|r| now.saturating_sub(r.updated_at) < 86400);
            let latency = measured.get(&s.hostname).copied().unwrap_or(800);
            let penalty = fresh
                .map(|r| u64::from(r.consecutive_failures) * 250)
                .unwrap_or(0);
            let bonus = fresh
                .map(|r| u64::from(r.successes.min(10)) * 5)
                .unwrap_or(0);
            let preferred_mismatch =
                country != "AUTO" && !s.country_short.eq_ignore_ascii_case(country);
            (
                self.cooling_down(&s.hostname, now),
                preferred_mismatch,
                latency.saturating_add(penalty).saturating_sub(bonus),
            )
        });
        ranked
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn repeated_samples_penalize_variation_and_failures_without_claiming_udp_loss() {
        let stable = ProbeStats::from_samples(&[Some(80), Some(82), Some(81)]);
        let spiky = ProbeStats::from_samples(&[Some(20), Some(50), Some(500)]);
        let flaky = ProbeStats::from_samples(&[Some(20), None, None]);
        assert_eq!(stable.median_ms, Some(81));
        assert_eq!(stable.variation_ms, Some(2));
        assert!(stable.score() < spiky.score());
        assert!(stable.score() < flaky.score());
        let silent = ProbeStats::from_samples(&[None, None, None]);
        assert_eq!(silent.score(), None);
        assert_eq!(silent.failed_samples, 3);
    }

    #[test]
    fn degradation_requires_material_change_and_enough_observations() {
        let baseline = ProbeStats::from_samples(&[Some(80); 3]);
        assert!(!ProbeStats::from_samples(&[Some(120); 3]).materially_slower_than(&baseline));
        assert!(ProbeStats::from_samples(&[Some(400); 3]).materially_slower_than(&baseline));
        assert!(
            !ProbeStats::from_samples(&[Some(900), None, None]).materially_slower_than(&baseline)
        );
    }
    #[test]
    fn failed_nodes_cool_down_and_success_restores_them() {
        let mut h = ServerHistory::default();
        h.record("node", None, 100);
        assert!(h.cooling_down("node", 110));
        assert!(!h.cooling_down("node", 160));
        h.record("node", Some(65), 170);
        assert!(!h.cooling_down("node", 171));
        assert_eq!(h.servers["node"].latency_ms, Some(65));
    }
    #[test]
    fn history_roundtrips_and_recovers_from_corrupt_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("history.json");
        let mut h = ServerHistory::default();
        h.record("node", Some(42), 100);
        h.save(&p).unwrap();
        assert_eq!(ServerHistory::load(&p).servers["node"].successes, 1);
        std::fs::write(&p, "bad json").unwrap();
        assert!(ServerHistory::load(&p).servers.is_empty());
    }

    #[test]
    fn real_latency_beats_advertised_speed_and_failed_nodes_are_deprioritized() {
        use crate::vpngate::OpenVpnConfig;
        let node = |host: &str, speed| VpnGateServer {
            hostname: host.into(),
            ip: "198.51.100.10".into(),
            country_short: "US".into(),
            country_long: "United States".into(),
            speed_bps: speed,
            ping_ms: 5,
            openvpn: OpenVpnConfig {
                server: "198.51.100.10".into(),
                server_port: 443,
                network: "tcp".into(),
                data_ciphers: vec![],
                auth: "SHA256".into(),
                ca_pem: String::new(),
                client_cert_pem: String::new(),
                client_key_pem: String::new(),
            },
        };
        let servers = vec![
            node("fast-advertised", 1_000_000_000),
            node("low-latency", 50_000_000),
        ];
        let measured = HashMap::from([("fast-advertised".into(), 300), ("low-latency".into(), 70)]);
        let mut history = ServerHistory::default();
        assert_eq!(
            history.rank(&servers, "AUTO", &measured, 100)[0].hostname,
            "low-latency"
        );
        history.record("low-latency", None, 100);
        assert_eq!(
            history.rank(&servers, "AUTO", &measured, 110)[0].hostname,
            "fast-advertised"
        );
        assert_eq!(
            history.rank(&servers, "AUTO", &measured, 161)[0].hostname,
            "fast-advertised"
        );
        history.record("low-latency", Some(60), 170);
        assert_eq!(
            history.rank(&servers, "AUTO", &measured, 171)[0].hostname,
            "low-latency"
        );
    }
}
