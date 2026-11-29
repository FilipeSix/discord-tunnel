//! Bounded measurements shared by Windows and Linux. No system tuning or credentials.
use crate::quality::ProbeStats;
use std::net::{IpAddr, UdpSocket};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub const SAMPLES: usize = 3;

/// Observe local route selection without sending a datagram. Kept only in memory.
/// Address changes are a hint, not a complete Wi-Fi/ISP change detector.
pub fn network_hint() -> Option<IpAddr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("1.1.1.1:53").ok()?;
    Some(socket.local_addr().ok()?.ip())
}

pub async fn tcp_samples(ip: &str, port: u16) -> ProbeStats {
    let mut samples = Vec::with_capacity(SAMPLES);
    for index in 0..SAMPLES {
        if index > 0 {
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        let start = Instant::now();
        let connected =
            tokio::time::timeout(Duration::from_millis(900), TcpStream::connect((ip, port))).await;
        samples.push(match connected {
            Ok(Ok(_)) => Some(start.elapsed().as_millis().max(1) as u64),
            _ => None,
        });
    }
    ProbeStats::from_samples(&samples)
}

pub async fn discord_samples(port: u16, auth: Option<(&str, &str)>) -> ProbeStats {
    let Ok(client) = crate::tunnel::socks_client(port, auth, 3) else {
        return ProbeStats::default();
    };
    http_samples(&client, "https://discord.com/api/v10/gateway").await
}

async fn http_samples(client: &reqwest::Client, url: &str) -> ProbeStats {
    let mut samples = Vec::with_capacity(SAMPLES);
    for index in 0..SAMPLES {
        if index > 0 {
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let start = Instant::now();
        let result = async {
            // The same fresh-connection policy makes all three samples comparable.
            let mut response = client
                .get(url)
                .header("Connection", "close")
                .send()
                .await
                .ok()?;
            if !response.status().is_success() {
                return None;
            }
            let mut bytes = 0usize;
            while let Some(chunk) = response.chunk().await.ok()? {
                bytes += chunk.len();
                if bytes > 16 * 1024 {
                    return None;
                }
            }
            Some(start.elapsed().as_millis().max(1) as u64)
        };
        samples.push(
            tokio::time::timeout(Duration::from_secs(3), result)
                .await
                .ok()
                .flatten(),
        );
    }
    ProbeStats::from_samples(&samples)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn tcp_sampling_counts_refused_connections_without_inventing_latency() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accept = tokio::spawn(async move {
            for _ in 0..SAMPLES {
                let _ = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                    .await
                    .unwrap()
                    .unwrap();
            }
        });
        let measured = tcp_samples("127.0.0.1", port).await;
        accept.await.unwrap();
        assert_eq!(measured.successful_samples, 3);
        let refused = tcp_samples("127.0.0.1", port).await;
        assert_eq!(refused.failed_samples, 3);
        assert_eq!(refused.median_ms, None);
    }

    #[tokio::test]
    async fn http_measurement_counts_errors_and_caps_response_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (status, len) in [(200, 2), (503, 0), (200, 17000)] {
                let (mut stream, _) =
                    tokio::time::timeout(Duration::from_secs(5), listener.accept())
                        .await
                        .unwrap()
                        .unwrap();
                let mut request = [0; 2048];
                stream.read(&mut request).await.unwrap();
                let header = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(header.as_bytes()).await.unwrap();
                let _ = stream.write_all(&vec![b'x'; len]).await;
            }
        });
        let stats = http_samples(
            &reqwest::Client::builder().no_proxy().build().unwrap(),
            &url,
        )
        .await;
        server.await.unwrap();
        assert_eq!(stats.successful_samples, 1);
        assert_eq!(stats.failed_samples, 2);
        assert!(stats.median_ms.is_some());
    }
}
