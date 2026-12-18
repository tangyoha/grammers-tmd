//! Resolve and dial the proxy itself. No connection to the destination or
//! authentication takes place until an endpoint has been selected.
use super::tunnel;
use hickory_resolver::Resolver;
use std::{
    io,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::{
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};
use url::Host;

// The caller's overall timeout is 18s. Leave at least 6s for the tunnel.
const DIAL_BUDGET: Duration = Duration::from_secs(12);
const MAX_ATTEMPT: Duration = Duration::from_secs(6);

fn unreachable() -> io::Error {
    tunnel::fail("proxy_unreachable")
}

// The url crate represents dotted IPv4 as Domain for non-special schemes
// such as socks4 and socks5. Numeric addresses must not require system DNS.
fn literal(host: &Host<&str>) -> Option<IpAddr> {
    match host {
        Host::Domain(name) => name.parse().ok(),
        Host::Ipv4(ip) => Some((*ip).into()),
        Host::Ipv6(ip) => Some((*ip).into()),
    }
}

async fn resolve(host: Host<&str>, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Some(ip) = literal(&host) {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let Host::Domain(domain) = host else {
        return Err(unreachable());
    };
    let resolver = Resolver::builder_tokio()
        .map_err(|_| unreachable())?
        .build()
        .map_err(|_| unreachable())?;
    let response = resolver
        .lookup_ip(domain)
        .await
        .map_err(|_| unreachable())?;
    Ok(response
        .iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect())
}

async fn dial<T>(
    endpoints: Vec<SocketAddr>,
    deadline: Instant,
    mut connect: impl FnMut(SocketAddr) -> T,
) -> io::Result<TcpStream>
where
    T: Future<Output = io::Result<TcpStream>>,
{
    let mut pending = endpoints.into_iter();
    while let Some(endpoint) = pending.next() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        // Reclaim unused time after fast failures. Never spend the entire
        // remaining budget on one address when more records are available.
        let count = u32::try_from(pending.len() + 1).unwrap_or(u32::MAX);
        let slice = (remaining / count).min(MAX_ATTEMPT);
        if slice.is_zero() {
            break;
        }
        if let Ok(Ok(stream)) = timeout(slice, connect(endpoint)).await {
            return Ok(stream);
        }
    }
    Err(unreachable())
}

pub(super) async fn connect(host: Host<&str>, port: u16) -> io::Result<TcpStream> {
    let deadline = Instant::now() + DIAL_BUDGET;
    let endpoints = timeout_at(deadline, resolve(host, port))
        .await
        .map_err(|_| unreachable())??;
    dial(endpoints, deadline, TcpStream::connect).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::NetStream;

    #[test]
    fn numeric_proxies_skip_resolver() {
        for scheme in ["socks4", "socks5", "http"] {
            for address in ["127.0.0.1", "[::1]"] {
                let proxy = url::Url::parse(&format!("{scheme}://{address}:1080")).unwrap();
                let ip = literal(&proxy.host().unwrap()).unwrap();
                assert!(ip.is_loopback());
            }
        }
        assert_eq!(literal(&Host::Domain("example.org")), None);
    }

    #[tokio::test(start_paused = true)]
    async fn blackholed_records_still_leave_a_turn_for_the_last_address() {
        let start = Instant::now();
        let mut tried = Vec::new();
        let endpoints = (1..=4)
            .map(|i| SocketAddr::from(([127, 0, 0, i], 1080)))
            .collect();
        let result = dial(endpoints, start + DIAL_BUDGET, |endpoint| {
            tried.push((endpoint, start.elapsed()));
            std::future::pending()
        })
        .await;
        assert_eq!(tried.len(), 4);
        assert_eq!(tried[3].0, SocketAddr::from(([127, 0, 0, 4], 1080)));
        assert!(tried[3].1 < Duration::from_secs(10));
        assert!(start.elapsed() < Duration::from_secs(13));
        assert_eq!(
            NetStream::proxy_failure_stage(&result.unwrap_err()),
            "proxy_unreachable"
        );
    }

    #[tokio::test]
    async fn first_reachable_address_wins() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let mut attempts = 0;
        let client = dial(vec![addr; 4], Instant::now() + DIAL_BUDGET, |ep| {
            attempts += 1;
            let skip = attempts == 1;
            async move {
                if skip {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                TcpStream::connect(ep).await
            }
        })
        .await
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(client.peer_addr().unwrap(), addr);
    }
}
