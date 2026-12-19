//! A look at the client's hello before the handshake: a name no site has (or none) is turned
//! away with the alert Go's TLS (Caddy) sends, internal_error, so a prober sees what it saw
//! before; and a scanner costs a peek, not a handshake.

use std::io;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// What the hello says.
pub enum Hello {
    /// The name asked for (lower case), or none; the key exchange groups.
    Name(Option<String>, Groups),
    /// Not a hello this can read whole (no TLS, split over records): left to rustls.
    Unknown,
}

/// The key exchange groups of a hello: those it can do (supported_groups), and those it sent a
/// key share of (none: no key_share at all, a client of TLS 1.2 alone); and whether it puts
/// AES-GCM first, as Go reads it (the order of cipher suites a Go server takes).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Groups {
    pub offered: Vec<u16>,
    pub shares: Option<Vec<u16>>,
    pub aes: bool,
}

/// Go's isAESGCMPreferred (crypto/tls): the first of the client's cipher suites that Go knows is
/// AES-GCM (hardware for it taken as there).
fn aes_first(suites: &[u16]) -> bool {
    // Go's cipherSuites and cipherSuitesTLS13.
    const KNOWN: [u16; 25] = [
        0xcca8, 0xcca9, 0xc02f, 0xc02b, 0xc030, 0xc02c, 0xc027, 0xc013, 0xc023, 0xc009, 0xc014, 0xc00a, 0x009c, 0x009d, 0x003c, 0x002f, 0x0035, 0xc012, 0x000a, 0x0005, 0xc011, 0xc007, 0x1301, 0x1302, 0x1303,
    ];
    // Its aesgcmCiphers.
    const AES_GCM: [u16; 6] = [0xc02f, 0xc030, 0xc02b, 0xc02c, 0x1301, 0x1302];
    suites.iter().find(|s| KNOWN.contains(s)).is_some_and(|s| AES_GCM.contains(s))
}

impl Groups {
    /// The group a connection gets: the first of the server's order the client sent a share of,
    /// else the first it can do (one more round trip, HelloRetryRequest); a client of TLS 1.2
    /// alone, the first that is not a hybrid. None: the hello named none of the server's.
    pub fn choose(&self, order: &[crate::tuning::Group]) -> Option<crate::tuning::Group> {
        let id = |g: &crate::tuning::Group| u16::from(g.kx().name());
        let offered = |g: &&crate::tuning::Group| self.offered.contains(&id(g));
        match &self.shares {
            Some(shares) => order.iter().filter(offered).find(|g| shares.contains(&id(g))).or_else(|| order.iter().find(offered)).copied(),
            None => order.iter().filter(offered).find(|g| !matches!(g, crate::tuning::Group::X25519Mlkem768)).copied(),
        }
    }
}

pub async fn peek(s: &TcpStream, wait: Duration) -> io::Result<Hello> {
    tokio::time::timeout(wait, peek_inner(s)).await.unwrap_or(Ok(Hello::Unknown))
}

async fn peek_inner(s: &TcpStream) -> io::Result<Hello> {
    let mut buf = vec![0u8; 5 + 16384];
    let mut n = 0;
    loop {
        n = peek_more(s, &mut buf, n).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if n >= 5 {
            if buf[0] != 22 {
                return Ok(Hello::Unknown);
            }
            let len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if n >= 5 + len {
                return Ok(parse(&buf[5..5 + len]));
            }
            // A record longer than TLS lets one be: rustls will say so.
            if 5 + len > buf.len() {
                return Ok(Hello::Unknown);
            }
        }
    }
}

/// The start of the stream, once it holds more than the `had` bytes already seen (fewer than
/// `buf` holds); 0 at its end. A part of a hello (or of a PROXY header) waits for the next
/// segment as a read does, woken by the socket: neither polled every few ms (CPU for a client
/// that sends half and waits) nor slept on (delay for one whose post-quantum hello spans
/// segments).
pub async fn peek_more(s: &TcpStream, buf: &mut [u8], had: usize) -> io::Result<usize> {
    if had == 0 {
        return s.peek(buf).await;
    }
    // Only the count is wanted here: what is peeked into this is never read.
    let mut scratch = vec![std::mem::MaybeUninit::<u8>::uninit(); buf.len()];
    loop {
        let ready = s.ready(tokio::io::Interest::READABLE).await?;
        // Nothing new: the readiness is cleared, and the next segment sets it again. A segment
        // that came after it was looked at keeps it (tokio clears only what it saw).
        let more = s.try_io(tokio::io::Interest::READABLE, || match socket2::SockRef::from(s).peek(&mut scratch)? {
            n if n > had => Ok(()),
            _ => Err(io::ErrorKind::WouldBlock.into()),
        });
        match more {
            Ok(()) => return s.peek(buf).await,
            // The peer has closed with the hello cut short: no more is coming.
            Err(e) if e.kind() == io::ErrorKind::WouldBlock && ready.is_read_closed() => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
}

/// The server name of a ClientHello handshake message (in one record).
pub fn parse(rec: &[u8]) -> Hello {
    let mut r = Reader(rec);
    let Some(1) = r.u8() else { return Hello::Unknown };
    let Some(len) = r.u24() else { return Hello::Unknown };
    if len > r.0.len() {
        return Hello::Unknown; // the hello goes on in another record
    }
    let mut h = Reader(&r.0[..len]);
    let suites = (|| {
        h.skip(2 + 32)?; // version, random
        let sid = h.u8()? as usize;
        h.skip(sid)?;
        let cs = h.u16()? as usize;
        let mut cs = Reader(h.take(cs)?);
        let suites: Vec<u16> = std::iter::from_fn(|| cs.u16()).collect();
        let comp = h.u8()? as usize;
        h.skip(comp)?;
        Some(suites)
    })();
    let Some(suites) = suites else { return Hello::Unknown };
    let mut groups = Groups { aes: aes_first(&suites), ..Groups::default() };
    let Some(ext_len) = h.u16() else { return Hello::Name(None, groups) };
    let Some(mut ext) = h.take(ext_len as usize).map(Reader) else { return Hello::Unknown };
    let mut found = None;
    while let (Some(t), Some(l)) = (ext.u16(), ext.u16()) {
        let Some(body) = ext.take(l as usize) else { return Hello::Unknown };
        let mut b = Reader(body);
        match t {
            // server_name
            0 => {
                let _list = b.u16();
                while let (Some(kind), Some(nl)) = (b.u8(), b.u16()) {
                    let Some(name) = b.take(nl as usize) else { break };
                    if kind == 0 {
                        found = std::str::from_utf8(name).ok().map(|n| n.to_ascii_lowercase());
                        break;
                    }
                }
            }
            // supported_groups
            10 => {
                let n = b.u16().unwrap_or(0) as usize / 2;
                groups.offered = (0..n).map_while(|_| b.u16()).collect();
            }
            // key_share: the groups, their keys skipped
            51 => {
                let mut shares = Vec::new();
                if let Some(list) = b.u16().and_then(|n| b.take(n as usize)) {
                    let mut l = Reader(list);
                    while let (Some(g), Some(kl)) = (l.u16(), l.u16()) {
                        if l.skip(kl as usize).is_none() {
                            break;
                        }
                        shares.push(g);
                    }
                }
                groups.shares = Some(shares);
            }
            _ => {}
        }
    }
    Hello::Name(found, groups)
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        self.take(n).map(|_| ())
    }
    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }
    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| (b[0] as usize) << 16 | (b[1] as usize) << 8 | b[2] as usize)
    }
}

/// The alert Go sends when it has no certificate for the name: fatal, internal_error.
pub async fn refuse(mut s: TcpStream) {
    let _ = s.write_all(&[21, 3, 3, 0, 2, 2, 80]).await;
    let _ = s.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A real ClientHello, as rustls writes it.
    fn hello(name: Option<&str>) -> Vec<u8> {
        use std::sync::Arc;
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider())).with_safe_default_protocol_versions().unwrap().with_root_certificates(rustls::RootCertStore::empty()).with_no_client_auth();
        let mut cfg = cfg;
        cfg.enable_sni = name.is_some();
        let sn = rustls_pki_types::ServerName::try_from(name.unwrap_or("x.example").to_string()).unwrap();
        let mut c = rustls::ClientConnection::new(Arc::new(cfg), sn).unwrap();
        let mut out = Vec::new();
        c.write_tls(&mut out).unwrap();
        out
    }

    #[test]
    fn reads_aes_first_as_go_does() {
        // OpenSSL's TLS 1.3 order: AES-256-GCM first.
        assert!(aes_first(&[0x1302, 0x1303, 0x1301]));
        assert!(!aes_first(&[0x1303, 0x1301, 0x1302]));
        // GREASE and suites Go does not know are passed over.
        assert!(aes_first(&[0x0a0a, 0x00ff, 0x1301, 0x1303]));
        // A suite Go knows that is not AES-GCM decides too (RSA key exchange's GCM).
        assert!(!aes_first(&[0x009c, 0x1301]));
        assert!(!aes_first(&[]));
    }

    #[test]
    fn chooses_a_group_with_a_share() {
        use crate::tuning::Group;
        let (pq, x, p256, p384) = (0x11ec, 0x001d, 0x0017, 0x0018);
        let g = |offered: &[u16], shares: Option<&[u16]>| Groups { offered: offered.to_vec(), shares: shares.map(|s| s.to_vec()), aes: false };
        let d = Group::DEFAULT;
        // openssl s_client -groups X25519:P-256:P-384: X25519, no HelloRetryRequest for P-384.
        assert_eq!(g(&[x, p256, p384], Some(&[x])).choose(&d), Some(Group::X25519));
        // A share of P-256 alone: P-256 at once, though X25519 comes first in the server's order.
        assert_eq!(g(&[x, p256, p384], Some(&[p256])).choose(&d), Some(Group::Secp256r1));
        // Chrome's: the hybrid.
        assert_eq!(g(&[pq, x, p256, p384], Some(&[pq, x])).choose(&d), Some(Group::X25519Mlkem768));
        // No share the server takes: the first it can do, one more round trip.
        assert_eq!(g(&[p384, p256], Some(&[])).choose(&d), Some(Group::Secp256r1));
        // The server's order where several have a share.
        assert_eq!(g(&[pq, x], Some(&[pq, x])).choose(&[Group::X25519, Group::X25519Mlkem768]), Some(Group::X25519));
        // TLS 1.2 alone: no hybrid.
        assert_eq!(g(&[pq, x, p256], None).choose(&d), Some(Group::X25519));
        assert_eq!(g(&[0x001e], Some(&[0x001e])).choose(&d), None);
    }

    #[test]
    fn reads_the_name() {
        let h = hello(Some("Www.Example.COM"));
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        let Hello::Name(Some(n), g) = parse(&h[5..5 + len]) else { panic!("no name") };
        assert_eq!(n, "www.example.com");
        // rustls's own: X25519MLKEM768, P-384, X25519, P-256 (its order), a share of the hybrid
        // and of the next.
        assert_eq!(g.offered, vec![0x11ec, 0x0018, 0x001d, 0x0017]);
        assert_eq!(g.shares, Some(vec![0x11ec, 0x0018]));
        let h = hello(None);
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert!(matches!(parse(&h[5..5 + len]), Hello::Name(None, _)));
        assert!(matches!(parse(&[1, 0, 0, 200, 3, 3]), Hello::Unknown));
    }
}
