//! The PROXY protocol (v1 and v2) a CDN or balancer in front sends before every connection, and
//! the one Argentum sends to an upstream that wants it.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::io::AsyncReadExt;

use crate::sock::Peek;

const V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// What the start of a connection said.
#[derive(Debug, PartialEq)]
pub enum Header {
    /// No header: the connection's first bytes are its own.
    Missing,
    /// A header that names no client: LOCAL (the balancer's own health check), UNKNOWN, or an
    /// address family other than TCP over IPv4 and IPv6. The connection's own address stands, as
    /// nginx has it.
    Local,
    /// The client it names.
    Client(SocketAddr),
}

/// Reads the PROXY header at the start of the stream, if one is there. Nothing is read past the
/// header, so the TLS handshake (or the request) that follows is untouched.
pub async fn read_header<S: Peek>(s: &mut S, wait: Duration) -> io::Result<Header> {
    tokio::time::timeout(wait, read_inner(s)).await.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no PROXY header in time"))?
}

async fn read_inner<S: Peek>(s: &mut S) -> io::Result<Header> {
    // Enough of the start to tell: "PROXY" (v1), the v2 signature, or a TLS record (no header).
    let mut head = [0u8; 12];
    let mut n = 0;
    loop {
        // A part of a header waits for the rest as a read does (sni::peek_more).
        n = crate::sni::peek_more(s, &mut head, n).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let v1 = b"PROXY ";
        let k = n.min(v1.len());
        let maybe_v1 = head[..k] == v1[..k];
        let k2 = n.min(12);
        let maybe_v2 = head[..k2] == V2_SIG[..k2];
        if !maybe_v1 && !maybe_v2 {
            return Ok(Header::Missing);
        }
        if maybe_v1 && n >= v1.len() {
            return read_v1(s).await;
        }
        if maybe_v2 && n >= 12 {
            return read_v2(s).await;
        }
    }
}

async fn read_v1<S: Peek>(s: &mut S) -> io::Result<Header> {
    let mut line = Vec::with_capacity(108);
    let mut b = [0u8; 1];
    loop {
        s.read_exact(&mut b).await?;
        line.push(b[0]);
        if line.ends_with(b"\r\n") {
            break;
        }
        if line.len() > 107 {
            return Err(bad("a PROXY v1 line too long"));
        }
    }
    let text = std::str::from_utf8(&line[..line.len() - 2]).map_err(|_| bad("a PROXY v1 line not text"))?;
    let f: Vec<&str> = text.split(' ').collect();
    match f.get(1) {
        Some(&"UNKNOWN") => Ok(Header::Local),
        Some(&"TCP4") | Some(&"TCP6") if f.len() == 6 => {
            let ip: IpAddr = f[2].parse().map_err(|_| bad("a PROXY v1 address"))?;
            let port: u16 = f[4].parse().map_err(|_| bad("a PROXY v1 port"))?;
            Ok(Header::Client(SocketAddr::new(ip, port)))
        }
        _ => Err(bad("a PROXY v1 line")),
    }
}

async fn read_v2<S: Peek>(s: &mut S) -> io::Result<Header> {
    let mut h = [0u8; 16];
    s.read_exact(&mut h).await?;
    if h[..12] != V2_SIG || h[12] >> 4 != 2 {
        return Err(bad("a PROXY v2 header"));
    }
    let len = u16::from_be_bytes([h[14], h[15]]) as usize;
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).await?;
    match h[12] & 0x0f {
        0 => return Ok(Header::Local), // LOCAL: the balancer's own (a health check)
        1 => {}
        _ => return Err(bad("a PROXY v2 command")),
    }
    match h[13] >> 4 {
        1 if len >= 12 => {
            let ip = IpAddr::from([body[0], body[1], body[2], body[3]]);
            Ok(Header::Client(SocketAddr::new(ip, u16::from_be_bytes([body[8], body[9]]))))
        }
        2 if len >= 36 => {
            let mut a = [0u8; 16];
            a.copy_from_slice(&body[..16]);
            Ok(Header::Client(SocketAddr::new(IpAddr::from(a), u16::from_be_bytes([body[32], body[33]]))))
        }
        1 | 2 => Err(bad("a PROXY v2 address too short")),
        _ => Ok(Header::Local),
    }
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg.to_string())
}

/// The header naming client → server, version 1 or 2.
pub fn header(version: u8, client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    let (c, s) = (canon(client), canon(server));
    if version == 1 {
        let fam = match (c.ip(), s.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => "TCP4",
            (IpAddr::V6(_), IpAddr::V6(_)) => "TCP6",
            _ => return b"PROXY UNKNOWN\r\n".to_vec(),
        };
        return format!("PROXY {fam} {} {} {} {}\r\n", c.ip(), s.ip(), c.port(), s.port()).into_bytes();
    }
    let mut out = V2_SIG.to_vec();
    out.push(0x21);
    match (c.ip(), s.ip()) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            out.push(0x11);
            out.extend_from_slice(&12u16.to_be_bytes());
            out.extend_from_slice(&a.octets());
            out.extend_from_slice(&b.octets());
        }
        _ => {
            let a = to6(c.ip());
            let b = to6(s.ip());
            out.push(0x21);
            out.extend_from_slice(&36u16.to_be_bytes());
            out.extend_from_slice(&a);
            out.extend_from_slice(&b);
        }
    }
    out.extend_from_slice(&c.port().to_be_bytes());
    out.extend_from_slice(&s.port().to_be_bytes());
    out
}

/// The header naming nobody, version 1 (UNKNOWN) or 2 (LOCAL): for a client without an address.
pub fn local(version: u8) -> Vec<u8> {
    if version == 1 {
        return b"PROXY UNKNOWN\r\n".to_vec();
    }
    let mut out = V2_SIG.to_vec();
    out.extend_from_slice(&[0x20, 0x00, 0x00, 0x00]);
    out
}

fn canon(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(crate::config::canon(a.ip()), a.port())
}

fn to6(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        IpAddr::V6(v6) => v6.octets(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    async fn through(prefix: &[u8]) -> (Header, Vec<u8>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let mut data = prefix.to_vec();
        data.extend_from_slice(b"\x16\x03\x01hello");
        let w = tokio::spawn(async move {
            let mut c = TcpStream::connect(addr).await.unwrap();
            // In two parts: a header split across reads is read whole.
            let (a, b) = data.split_at(data.len().min(7));
            c.write_all(a).await.unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            c.write_all(b).await.unwrap();
        });
        let (mut s, _) = l.accept().await.unwrap();
        let got = read_header(&mut s, Duration::from_secs(2)).await.unwrap();
        w.await.unwrap();
        let mut rest = vec![0u8; 8];
        s.read_exact(&mut rest).await.unwrap();
        (got, rest)
    }

    #[tokio::test]
    async fn reads_v1_v2_and_none() {
        let c: SocketAddr = "203.0.113.5:51234".parse().unwrap();
        let s: SocketAddr = "198.51.100.1:443".parse().unwrap();
        for v in [1, 2] {
            let (got, rest) = through(&header(v, c, s)).await;
            assert_eq!(got, Header::Client(c), "v{v}");
            assert_eq!(&rest, b"\x16\x03\x01hello", "v{v}: the TLS bytes stay");
        }
        let c6: SocketAddr = "[2001:db8::7]:4000".parse().unwrap();
        let s6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        assert_eq!(through(&header(2, c6, s6)).await.0, Header::Client(c6));
        assert_eq!(through(&header(1, c6, s6)).await.0, Header::Client(c6));
        let (got, rest) = through(b"").await;
        assert_eq!(got, Header::Missing);
        assert_eq!(&rest, b"\x16\x03\x01hello");
        // LOCAL and UNKNOWN: a header, that names nobody.
        assert_eq!(through(b"PROXY UNKNOWN\r\n").await.0, Header::Local);
        let mut v2 = V2_SIG.to_vec();
        v2.extend_from_slice(&[0x20, 0x00, 0, 0]);
        let (got, rest) = through(&v2).await;
        assert_eq!(got, Header::Local);
        assert_eq!(&rest, b"\x16\x03\x01hello");
        // The ones sent for a client without an address.
        assert_eq!(local(2), v2);
        assert_eq!(through(&local(1)).await.0, Header::Local);
        // A v2 header over a Unix socket (Xray's xver from a socket): the same.
        let mut unix = V2_SIG.to_vec();
        unix.extend_from_slice(&[0x21, 0x31, 0, 216]);
        unix.extend_from_slice(&[0u8; 216]);
        assert_eq!(through(&unix).await.0, Header::Local);
    }
}
