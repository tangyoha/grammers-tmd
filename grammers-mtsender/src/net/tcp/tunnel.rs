//! HTTP CONNECT for MTProto TCP sockets. No system proxy or redirect handling.
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{fmt, io, net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
pub(super) fn credential(s: &str) -> io::Result<String> {
    let raw = percent_encoding::percent_decode_str(s)
        .decode_utf8()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    if raw.len() > 255 || raw.chars().any(char::is_control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(raw.into_owned())
}
#[derive(Debug)]
pub(super) struct Status(pub &'static str);
impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Status {}
pub(super) fn fail(reason: &'static str) -> io::Error {
    io::Error::other(Status(reason))
}

pub(super) async fn connect(
    mut socket: TcpStream,
    dest: &SocketAddr,
    user: &str,
    pass: &str,
) -> io::Result<TcpStream> {
    let mut request = format!("CONNECT {dest} HTTP/1.1\r\nHost: {dest}\r\n");
    if !user.is_empty() {
        let token = STANDARD.encode(format!("{user}:{pass}"));
        request.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    tokio::time::timeout(Duration::from_secs(15), async {
        socket
            .write_all(request.as_bytes())
            .await
            .map_err(|_| fail("proxy_io"))?;
        // Peek before consuming so tunnel bytes arriving with the last header
        // remain available to the MTProto transport without a second buffer.
        let mut head = Vec::with_capacity(512);
        let mut part = [0u8; 1024];
        while head.len() < 16 * 1024 {
            let n = socket.peek(&mut part).await.map_err(|_| fail("proxy_io"))?;
            if n == 0 {
                return Err(fail("proxy_io"));
            }
            let mut count = 0;
            for &byte in &part[..n.min(16 * 1024 - head.len())] {
                head.push(byte);
                count += 1;
                if head.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            socket
                .read_exact(&mut part[..count])
                .await
                .map_err(|_| fail("proxy_io"))?;
            if head.ends_with(b"\r\n\r\n") {
                let end = head
                    .windows(2)
                    .position(|w| w == b"\r\n")
                    .ok_or_else(|| fail("proxy_protocol"))?;
                let line = &head[..end];
                if line.contains(&b'\r') || line.contains(&b'\n') {
                    return Err(fail("proxy_protocol"));
                }
                let mut fields = line.split(|b| *b == b' ');
                if !matches!(fields.next(), Some(b"HTTP/1.0" | b"HTTP/1.1")) {
                    return Err(fail("proxy_protocol"));
                }
                return match fields.next() {
                    Some(b"200") => Ok(socket),
                    Some(b"407") => Err(fail("proxy_auth")),
                    Some(b"403") => Err(fail("proxy_denied")),
                    Some([b'4' | b'5', b'0'..=b'9', b'0'..=b'9']) => Err(fail("proxy_target")),
                    _ => Err(fail("proxy_protocol")),
                };
            }
        }
        Err(fail("proxy_protocol"))
    })
    .await
    .map_err(|_| fail("proxy_io"))?
}

#[cfg(test)]
mod tests {
    use super::super::NetStream;
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn connect_limits_and_auth_never_consume_tunnel_bytes() {
        for (reply, stage) in [
            ("HTTP/1.1 200 Connection established", None),
            ("HTTP/1.0 407 Required", Some("proxy_auth")),
            ("HTTP/1.1 302 Redirect", Some("proxy_protocol")),
            ("oversize", Some("proxy_protocol")),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://a%40b:%252F%3A@{}", listener.local_addr().unwrap());
            let server = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut q = Vec::new();
                while !q.ends_with(b"\r\n\r\n") {
                    q.push(s.read_u8().await.unwrap());
                }
                let auth = STANDARD.encode("a@b:%2F:");
                assert_eq!(
                    String::from_utf8(q).unwrap(),
                    format!(
                        "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\nProxy-Authorization: Basic {auth}\r\n\r\n"
                    )
                );
                if reply == "oversize" {
                    s.write_all(&[b' '; 16384]).await.unwrap();
                } else {
                    s.write_all(format!("{reply}\r\n\r").as_bytes())
                        .await
                        .unwrap();
                    s.write_all(b"\nxyz").await.unwrap();
                }
            });
            match NetStream::connect_proxy_stream(&"127.0.0.1:443".parse().unwrap(), &url).await {
                Ok(NetStream::Tcp(mut sock)) => {
                    assert!(stage.is_none());
                    let mut tail = [0; 3];
                    sock.read_exact(&mut tail).await.unwrap();
                    assert_eq!(tail, *b"xyz");
                }
                Err(e) => assert_eq!(Some(NetStream::proxy_failure_stage(&e)), stage),
                _ => panic!("unexpected transport"),
            }
            server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn socks4_userid_and_socks5_encoded_credentials() {
        for scheme in ["socks4", "socks5"] {
            for auth in [false, true] {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let creds = match (scheme, auth) {
                    ("socks4", true) => "a%40b@",
                    (_, true) => "a%40b:%3A%25@",
                    _ => "",
                };
                let url = format!("{scheme}://{creds}{}", listener.local_addr().unwrap());
                let server = tokio::spawn(async move {
                    let (mut s, _) = listener.accept().await.unwrap();
                    if scheme == "socks4" {
                        let mut q = vec![0; if auth { 12 } else { 9 }];
                        s.read_exact(&mut q).await.unwrap();
                        assert_eq!(&q[..8], [4, 1, 1, 187, 127, 0, 0, 1]);
                        assert_eq!(&q[8..], if auth { &b"a@b\0"[..] } else { &b"\0"[..] });
                        s.write_all(&[0, 90, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    } else {
                        assert_eq!(s.read_u8().await.unwrap(), 5);
                        let mut methods = vec![0; s.read_u8().await.unwrap() as usize];
                        s.read_exact(&mut methods).await.unwrap();
                        s.write_all(&[5, if auth { 2 } else { 0 }]).await.unwrap();
                        if auth {
                            let mut q = [0; 8];
                            s.read_exact(&mut q).await.unwrap();
                            assert_eq!(&q, b"\x01\x03a@b\x02:%");
                            s.write_all(&[1, 0]).await.unwrap();
                        }
                        let mut q = [0; 10];
                        s.read_exact(&mut q).await.unwrap();
                        assert_eq!(q, [5, 1, 0, 1, 127, 0, 0, 1, 1, 187]);
                        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
                    }
                });
                NetStream::connect_proxy_stream(&"127.0.0.1:443".parse().unwrap(), &url)
                    .await
                    .unwrap();
                server.await.unwrap();
            }
        }
        assert!(credential("%0a").is_err());
    }
}
