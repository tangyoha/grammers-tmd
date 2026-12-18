// Copyright 2020 - developers of the `grammers` project.
//
// Licensed under the Apache License, Version 2.0 <LICENSE-APACHE or
// https://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or https://opensource.org/licenses/MIT>, at your
// option. This file may not be copied, modified, or distributed
// except according to those terms.

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
pub use tokio::net::tcp::{ReadHalf, WriteHalf};
use tracing::info;

use super::ServerAddr;

pub enum NetStream {
    Tcp(TcpStream),
    #[cfg(feature = "proxy")]
    ProxySocks5(tokio_socks::tcp::Socks5Stream<TcpStream>),
}

impl NetStream {
    pub(crate) fn split(&mut self) -> (ReadHalf<'_>, WriteHalf<'_>) {
        match self {
            Self::Tcp(stream) => stream.split(),
            #[cfg(feature = "proxy")]
            Self::ProxySocks5(stream) => stream.split(),
        }
    }

    pub(crate) async fn connect(addr: &ServerAddr) -> Result<Self, std::io::Error> {
        info!("connecting...");
        let stream = match addr {
            ServerAddr::Tcp { address } => NetStream::Tcp(TcpStream::connect(address).await?),
            #[cfg(feature = "proxy")]
            ServerAddr::Proxied { address, proxy } => {
                Self::connect_proxy_stream(address, proxy).await?
            }
        };
        // The initial GetFile, acknowledgements and window refills are small
        // writes. Do not hold them behind an unrelated outstanding packet.
        match &stream {
            Self::Tcp(socket) => socket.set_nodelay(true)?,
            #[cfg(feature = "proxy")]
            Self::ProxySocks5(socket) => socket.set_nodelay(true)?,
        }
        Ok(stream)
    }

    #[cfg(feature = "proxy")]
    pub(crate) fn proxy_failure_stage(error: &std::io::Error) -> &'static str {
        use tokio_socks::Error as Socks;
        // Inspect the type before a ReadError clone can erase it. Do not
        // stringify a nested error as it can include the complete proxy URL.
        let Some(cause) = error.get_ref().and_then(|e| e.downcast_ref::<Socks>()) else {
            return "proxy_setup";
        };
        match cause {
            Socks::Io(_) => "proxy_io",
            Socks::ProxyServerUnreachable => "proxy_unreachable",
            Socks::PasswordAuthFailure(_)
            | Socks::InvalidAuthValues(_)
            | Socks::NoAcceptableAuthMethods
            | Socks::AuthorizationRequired
            | Socks::UnknownAuthMethod => "proxy_auth",
            Socks::ConnectionNotAllowedByRuleset => "proxy_denied",
            Socks::ConnectionRefused
            | Socks::HostUnreachable
            | Socks::NetworkUnreachable
            | Socks::TtlExpired
            | Socks::GeneralSocksServerFailure => "proxy_target",
            _ => "proxy_protocol",
        }
    }

    #[cfg(feature = "proxy")]
    async fn connect_proxy_stream(
        addr: &std::net::SocketAddr,
        proxy_url: &str,
    ) -> Result<NetStream, std::io::Error> {
        use std::{
            io::{self, ErrorKind},
            net::{IpAddr, SocketAddr},
        };

        use hickory_resolver::Resolver;
        use url::Host;

        let proxy = url::Url::parse(proxy_url)
            .map_err(|err| io::Error::new(ErrorKind::InvalidData, err))?;
        let scheme = proxy.scheme();
        // The URL can contain a username and password. Never include it in errors.
        let host = proxy
            .host()
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing proxy host"))?;
        let port = proxy
            .port()
            .ok_or_else(|| io::Error::new(ErrorKind::NotFound, "missing proxy port"))?;
        let username = proxy.username();
        let password = proxy.password().unwrap_or("");
        let socks_addr = match host {
            Host::Domain(domain) => {
                let resolver = Resolver::builder_tokio().unwrap().build().unwrap();
                let response = resolver.lookup_ip(domain).await.map_err(io::Error::other)?;
                let socks_ip_addr = response.iter().next().ok_or(io::Error::new(
                    ErrorKind::NotFound,
                    format!("proxy host did not return any ip address: {}", domain),
                ))?;
                SocketAddr::new(socks_ip_addr, port)
            }
            Host::Ipv4(v4) => SocketAddr::new(IpAddr::from(v4), port),
            Host::Ipv6(v6) => SocketAddr::new(IpAddr::from(v6), port),
        };

        match scheme {
            "socks5" => {
                if username.is_empty() {
                    Ok(NetStream::ProxySocks5(
                        tokio_socks::tcp::Socks5Stream::connect(socks_addr, addr)
                            .await
                            .map_err(|err| io::Error::new(ErrorKind::ConnectionAborted, err))?,
                    ))
                } else {
                    Ok(NetStream::ProxySocks5(
                        tokio_socks::tcp::Socks5Stream::connect_with_password(
                            socks_addr, addr, username, password,
                        )
                        .await
                        .map_err(|err| io::Error::new(ErrorKind::ConnectionAborted, err))?,
                    ))
                }
            }
            scheme => Err(io::Error::new(
                ErrorKind::ConnectionAborted,
                format!("proxy scheme not supported: {}", scheme),
            )),
        }
    }

    pub(crate) async fn disconnect(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.shutdown().await,
            #[cfg(feature = "proxy")]
            Self::ProxySocks5(stream) => stream.shutdown().await,
        }
    }
}

#[cfg(all(test, feature = "proxy"))]
#[tokio::test]
async fn invalid_proxy_errors_never_include_credentials() {
    let addr = "127.0.0.1:443".parse().unwrap();
    for url in ["socks5://user:secret@127.0.0.1", "socks5:///user:secret"] {
        let Err(err) = NetStream::connect_proxy_stream(&addr, url).await else {
            panic!("unexpected connection");
        };
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
        assert!(!format!("{err:?}").contains("secret"));
        assert_eq!(NetStream::proxy_failure_stage(&err), "proxy_setup");
    }
}
