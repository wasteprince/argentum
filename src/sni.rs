//! A look at the client's hello before the handshake: a name no site has (or none) is turned
//! away with the alert Go's TLS (Caddy) sends, internal_error, so a prober sees what it saw
//! before; and a scanner costs a peek, not a handshake.

use std::io;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

/// What the hello says.
pub enum Hello {
    /// The name asked for (lower case), or none.
    Name(Option<String>),
    /// Not a hello this can read whole (no TLS, split over records): left to rustls.
    Unknown,
}

pub async fn peek(s: &TcpStream, wait: Duration) -> io::Result<Hello> {
    tokio::time::timeout(wait, peek_inner(s)).await.unwrap_or(Ok(Hello::Unknown))
}

async fn peek_inner(s: &TcpStream) -> io::Result<Hello> {
    let mut buf = vec![0u8; 5 + 16384];
    let mut last = 0;
    loop {
        let n = s.peek(&mut buf).await?;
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
        }
        if n == last {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        last = n;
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
    let ok = (|| {
        h.skip(2 + 32)?; // version, random
        let sid = h.u8()? as usize;
        h.skip(sid)?;
        let cs = h.u16()? as usize;
        h.skip(cs)?;
        let comp = h.u8()? as usize;
        h.skip(comp)?;
        Some(())
    })();
    if ok.is_none() {
        return Hello::Unknown;
    }
    let Some(ext_len) = h.u16() else { return Hello::Name(None) };
    let Some(mut ext) = h.take(ext_len as usize).map(Reader) else { return Hello::Unknown };
    while let (Some(t), Some(l)) = (ext.u16(), ext.u16()) {
        let Some(body) = ext.take(l as usize) else { return Hello::Unknown };
        if t != 0 {
            continue;
        }
        let mut b = Reader(body);
        let _list = b.u16();
        while let (Some(kind), Some(nl)) = (b.u8(), b.u16()) {
            let Some(name) = b.take(nl as usize) else { break };
            if kind == 0 {
                return match std::str::from_utf8(name) {
                    Ok(n) => Hello::Name(Some(n.to_ascii_lowercase())),
                    Err(_) => Hello::Name(None),
                };
            }
        }
        return Hello::Name(None);
    }
    Hello::Name(None)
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
    fn reads_the_name() {
        let h = hello(Some("Www.Example.COM"));
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert!(matches!(parse(&h[5..5 + len]), Hello::Name(Some(n)) if n == "www.example.com"));
        let h = hello(None);
        let len = u16::from_be_bytes([h[3], h[4]]) as usize;
        assert!(matches!(parse(&h[5..5 + len]), Hello::Name(None)));
        assert!(matches!(parse(&[1, 0, 0, 200, 3, 3]), Hello::Unknown));
    }
}
