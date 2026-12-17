//! The sites' certificates: chosen by the name the client asks for (SNI), the exact name before a
//! wildcard, and read again when their files change (renewed in place, by Argentum's own ACME or by anyone).

use std::collections::HashMap;
use std::fs;
use std::sync::Arc;
use std::time::SystemTime;

use arc_swap::ArcSwap;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::config::Config;

/// The certificates by host name ("*.example.com" for a wildcard).
#[derive(Default)]
pub struct Certs {
    by_name: HashMap<String, Arc<CertifiedKey>>,
    /// The first site's: for names no site has, if settings.conf says first_site.
    first: Option<Arc<CertifiedKey>>,
    /// The files read and when they were changed, to read them again.
    files: Vec<(String, String, Option<SystemTime>, Option<SystemTime>)>,
}

#[derive(Debug)]
pub struct Resolver {
    pub certs: ArcSwap<CertsHolder>,
}

/// Certs, Debug for rustls.
pub struct CertsHolder(pub Certs);

impl std::fmt::Debug for CertsHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} certificates", self.0.by_name.len())
    }
}

fn mtime(p: &str) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}

pub fn load_pair(cert: &str, key: &str) -> Result<Arc<CertifiedKey>, String> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert)
        .map_err(|e| format!("{cert}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{cert}: {e}"))?;
    if chain.is_empty() {
        return Err(format!("{cert}: no certificate"));
    }
    let k = PrivateKeyDer::from_pem_file(key).map_err(|e| format!("{key}: {e}"))?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&k).map_err(|e| format!("{key}: {e}"))?;
    Ok(Arc::new(CertifiedKey::new(chain, signing)))
}

impl Certs {
    pub fn load(cfg: &Config) -> Result<Certs, String> {
        let mut c = Certs::default();
        let mut pairs: HashMap<(String, String), Arc<CertifiedKey>> = HashMap::new();
        for s in &cfg.sites {
            let Some((cert, key)) = &s.cert else {
                return Err(format!("{}: no tls", s.hosts.join(", ")));
            };
            let ck = match pairs.get(&(cert.clone(), key.clone())) {
                Some(ck) => ck.clone(),
                None => {
                    // Argentum's own, not issued yet (or broken): a self-signed one till it is.
                    let ck = match (load_pair(cert, key), &s.acme) {
                        (Ok(ck), _) => ck,
                        (Err(_), Some(a)) => crate::acme::placeholder(&a.names)?,
                        (Err(e), None) => return Err(e),
                    };
                    pairs.insert((cert.clone(), key.clone()), ck.clone());
                    c.files.push((cert.clone(), key.clone(), mtime(cert), mtime(key)));
                    ck
                }
            };
            if c.first.is_none() {
                c.first = Some(ck.clone());
            }
            for h in &s.hosts {
                c.by_name.insert(h.clone(), ck.clone());
            }
        }
        Ok(c)
    }

    /// Whether a file read changed since.
    pub fn changed(&self) -> bool {
        self.files.iter().any(|(c, k, mc, mk)| mtime(c) != *mc || mtime(k) != *mk)
    }

    /// The certificate for names no site has: the first site's, if settings.conf says so.
    pub fn first_site(&self) -> Option<Arc<CertifiedKey>> {
        (crate::tuning::get().tls_unknown_name == crate::tuning::UnknownName::FirstSite).then(|| self.first.clone()).flatten()
    }

    pub fn get(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        if let Some(c) = self.by_name.get(name) {
            return Some(c.clone());
        }
        if let Some((_, parent)) = name.split_once('.') {
            if let Some(c) = self.by_name.get(&format!("*.{parent}")) {
                return Some(c.clone());
            }
        }
        // A site for any name (":443").
        self.by_name.get("").cloned()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // No name, or one no site has: no certificate, the handshake fails, as with Caddy;
        // or, if settings.conf says first_site, the first site's (nginx's default server).
        let certs = self.certs.load();
        match hello.server_name().map(|n| n.to_ascii_lowercase()) {
            Some(name) => certs.0.get(&name).or_else(|| certs.0.first_site()),
            None => certs.0.first_site(),
        }
    }
}

static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
static TLS12_UP: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13, &rustls::version::TLS12];

/// A TLS config with every group of settings.conf's tls_groups, and one with each group alone.
/// rustls picks a group by a rank of its own (P-384 before X25519, whatever the order, and a
/// HelloRetryRequest for it when the client sent a share of X25519 alone); so the group is chosen
/// from the client's hello first (sni::Groups::choose) and the config of that group alone does
/// the handshake. Each comes with the cipher suites in three orders (Suites): the client's, as
/// OpenSSL takes them (nginx, HAProxy), or Go's (Caddy). They share their tickets and session
/// cache: a session resumes in any of them.
pub struct Configs<T = Arc<rustls::ServerConfig>> {
    pub all: T,
    pub order: Vec<crate::tuning::Group>,
    pub one: Vec<(crate::tuning::Group, Suites, T)>,
}

/// Whose order of cipher suites a handshake takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suites {
    /// The client's, as OpenSSL's servers take it by default.
    Client,
    /// Go's (crypto/tls, Caddy's): AES-128-GCM, AES-256-GCM, ChaCha20, where the client puts
    /// AES-GCM first of the suites Go knows.
    Aes,
    /// Go's otherwise: ChaCha20 first.
    Chacha,
}

impl Suites {
    const ALL: [Suites; 3] = [Suites::Client, Suites::Aes, Suites::Chacha];

    /// The order a hello gets: the client's where the proxy looks like nginx or HAProxy, Go's
    /// otherwise.
    pub fn of(hello: &crate::sni::Groups) -> Suites {
        use crate::proxy::Look;
        match crate::proxy::look() {
            Look::Nginx | Look::Haproxy => Suites::Client,
            _ if hello.aes => Suites::Aes,
            _ => Suites::Chacha,
        }
    }

    /// Go's preference lists (cipherSuitesPreferenceOrder and defaultCipherSuitesTLS13, and
    /// their NoAES), of the suites rustls has.
    fn order(self) -> &'static [u16] {
        match self {
            Suites::Client => &[],
            Suites::Aes => &[0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8],
            Suites::Chacha => &[0x1303, 0x1301, 0x1302, 0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030],
        }
    }
}

impl Configs {
    /// Makes them with `make(provider, versions)`, a config as it should be but for those.
    pub fn new(make: impl Fn(Arc<rustls::crypto::CryptoProvider>, &'static [&'static rustls::SupportedProtocolVersion]) -> rustls::ServerConfig) -> Configs {
        let order = crate::tuning::get().tls_groups.clone();
        let versions = if crate::tuning::get().tls_min_version >= 13 { TLS13_ONLY } else { TLS12_UP };
        let all = make(provider(order.iter().map(|g| g.kx()).collect(), Suites::Client), versions);
        let mut one = Vec::new();
        for g in &order {
            // The hybrid is TLS 1.3's alone.
            let v = if matches!(g, crate::tuning::Group::X25519Mlkem768) { TLS13_ONLY } else { versions };
            for s in Suites::ALL {
                let mut c = make(provider(vec![g.kx()], s), v);
                c.ignore_client_order = s != Suites::Client;
                c.ticketer = all.ticketer.clone();
                c.session_storage = all.session_storage.clone();
                one.push((*g, s, Arc::new(c)));
            }
        }
        Configs { all: Arc::new(all), order, one }
    }
}

impl<T: Clone> Configs<T> {
    /// The config for a hello's groups and suites (none read: every group, rustls's choice, the
    /// client's order).
    pub fn get(&self, hello: Option<&crate::sni::Groups>) -> T {
        let Some(h) = hello else { return self.all.clone() };
        let Some(g) = h.choose(&self.order) else { return self.all.clone() };
        let s = Suites::of(h);
        self.one.iter().find(|(x, y, _)| *x == g && *y == s).map(|(_, _, c)| c.clone()).unwrap_or_else(|| self.all.clone())
    }

    /// The same configs made into another kind (QUIC's).
    pub fn map<U>(&self, f: impl Fn(&T) -> Result<U, String>) -> Result<Configs<U>, String> {
        let mut one = Vec::new();
        for (g, s, c) in &self.one {
            one.push((*g, *s, f(c)?));
        }
        Ok(Configs { all: f(&self.all)?, order: self.order.clone(), one })
    }
}

/// A provider of these groups alone, its cipher suites in this order.
pub fn provider(groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>, suites: Suites) -> Arc<rustls::crypto::CryptoProvider> {
    let mut p = rustls::crypto::aws_lc_rs::default_provider();
    p.kx_groups = groups;
    let order = suites.order();
    if !order.is_empty() {
        p.cipher_suites.sort_by_key(|c| order.iter().position(|x| *x == u16::from(c.suite())).unwrap_or(usize::MAX));
    }
    Arc::new(p)
}

pub fn server_config(resolver: Arc<Resolver>, h1: bool, h2: bool) -> Arc<Configs> {
    server_config_with(resolver, h1, h2, None)
}

fn server_config_with(resolver: Arc<Resolver>, h1: bool, h2: bool, ask: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>) -> Arc<Configs> {
    let tn = crate::tuning::get();
    // Resumption, both ways: tickets (stateless) and a cache of sessions; the same in every config.
    let ticketer = if tn.tls_tickets { rustls::crypto::aws_lc_rs::Ticketer::new().ok() } else { None };
    let storage: Arc<dyn rustls::server::StoresServerSessions> = if tn.tls_session_cache > 0 { rustls::server::ServerSessionMemoryCache::new(tn.tls_session_cache) } else { Arc::new(rustls::server::NoServerSessionStorage {}) };
    Arc::new(Configs::new(|provider, versions| {
        let b = rustls::ServerConfig::builder_with_provider(provider).with_protocol_versions(versions).expect("TLS versions");
        let b = match ask.clone() {
            Some(v) => b.with_client_cert_verifier(v),
            None => b.with_no_client_auth(),
        };
        let mut c = b.with_cert_resolver(resolver.clone());
        let mut alpn = Vec::new();
        if h2 {
            alpn.push(b"h2".to_vec());
        }
        if h1 {
            alpn.push(b"http/1.1".to_vec());
        }
        c.alpn_protocols = alpn;
        if let Some(t) = &ticketer {
            c.ticketer = t.clone();
        }
        c.session_storage = storage.clone();
        c.max_early_data_size = 0;
        c
    }))
}

/// The client side, to an https upstream.
pub fn client_config(alpn: &[u8], insecure: bool) -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let b = rustls::ClientConfig::builder_with_provider(provider.clone()).with_safe_default_protocol_versions().expect("TLS versions");
    let mut c = if insecure {
        b.dangerous().with_custom_certificate_verifier(Arc::new(NoVerify(provider))).with_no_client_auth()
    } else {
        b.with_root_certificates(roots).with_no_client_auth()
    };
    c.alpn_protocols = vec![alpn.to_vec()];
    Arc::new(c)
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &rustls_pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}


// --- Client certificates (nginx's ssl_verify_client) ------------------------------------------

use crate::config::ClientMode;
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::DistinguishedName;

/// A site that asks for client certificates: its TLS config, the check of the chain.
pub struct SiteTls {
    pub config: Arc<Configs>,
    pub check: Option<Arc<dyn ClientCertVerifier>>,
    pub mode: ClientMode,
}

/// The sites that ask, by host name ("*.example.com", "" for any).
#[derive(Default)]
pub struct Mtls {
    by_name: HashMap<String, Arc<SiteTls>>,
}

impl Mtls {
    pub fn get(&self, name: Option<&str>) -> Option<Arc<SiteTls>> {
        if let Some(n) = name.map(|n| n.to_ascii_lowercase()) {
            if let Some(s) = self.by_name.get(&n) {
                return Some(s.clone());
            }
            if let Some((_, parent)) = n.split_once('.') {
                if let Some(s) = self.by_name.get(&format!("*.{parent}")) {
                    return Some(s.clone());
                }
            }
        }
        self.by_name.get("").cloned()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

pub static MTLS: std::sync::LazyLock<ArcSwap<Mtls>> = std::sync::LazyLock::new(|| ArcSwap::from_pointee(Mtls::default()));

/// The configs of the sites that ask for client certificates.
pub fn set_mtls(cfg: &Config, resolver: Arc<Resolver>) -> Result<(), String> {
    let mut m = Mtls::default();
    for site in &cfg.sites {
        let Some(ca) = &site.client_auth else { continue };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let check = match &ca.ca {
            Some(path) => {
                let mut roots = rustls::RootCertStore::empty();
                let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(path).map_err(|e| format!("{path}: {e}"))?.collect::<Result<_, _>>().map_err(|e| format!("{path}: {e}"))?;
                if certs.is_empty() {
                    return Err(format!("{path}: no certificates"));
                }
                for c in certs {
                    roots.add(c).map_err(|e| format!("{path}: {e}"))?;
                }
                let v = rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).allow_unauthenticated().build().map_err(|e| format!("{path}: {e}"))?;
                Some(v)
            }
            None => None,
        };
        let hints = check.as_ref().map(|c| c.root_hint_subjects().to_vec()).unwrap_or_default();
        let ask = Arc::new(Ask { provider, hints });
        let st = Arc::new(SiteTls { config: server_config_with(resolver.clone(), cfg.h1, cfg.h2, Some(ask)), check, mode: ca.mode });
        for h in &site.hosts {
            m.by_name.insert(h.to_ascii_lowercase(), st.clone());
        }
    }
    MTLS.store(Arc::new(m));
    Ok(())
}

/// Asks for a certificate and takes any (its signature checked); the chain is checked after the
/// handshake, so that one that fails is a status, as nginx has it, not a closed connection.
#[derive(Debug)]
struct Ask {
    provider: Arc<rustls::crypto::CryptoProvider>,
    hints: Vec<DistinguishedName>,
}

impl ClientCertVerifier for Ask {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        false
    }
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }
    fn verify_client_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: rustls_pki_types::UnixTime) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &rustls::DigitallySignedStruct) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

/// What the client's certificate says: nginx's $ssl_client_* variables.
#[derive(Debug, Clone, Default)]
pub struct ClientCert {
    pub mode: Option<ClientMode>,
    /// SUCCESS, FAILED:reason, NONE.
    pub verify: String,
    pub s_dn: String,
    pub i_dn: String,
    pub serial: String,
    pub fingerprint: String,
    pub pem: String,
}

/// The client's certificate of a connection to a site that asks for one.
pub fn client_cert(site: &SiteTls, certs: Option<&[CertificateDer<'static>]>) -> ClientCert {
    let mut c = ClientCert { mode: Some(site.mode), verify: "NONE".into(), ..Default::default() };
    let Some((end, rest)) = certs.and_then(|c| c.split_first()) else { return c };
    c.verify = match &site.check {
        Some(v) => match v.verify_client_cert(end, rest, rustls_pki_types::UnixTime::now()) {
            Ok(_) => "SUCCESS".into(),
            Err(e) => format!("FAILED:{e}"),
        },
        // optional_no_ca with no CA: nothing to check against.
        None => "FAILED:no CA to check against".into(),
    };
    {
        use sha1::Digest;
        c.fingerprint = sha1::Sha1::digest(end.as_ref()).iter().map(|b| format!("{b:02x}")).collect();
    }
    if let Some((serial, issuer, subject)) = der_names(end.as_ref()) {
        c.serial = serial;
        c.i_dn = issuer;
        c.s_dn = subject;
    }
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(end.as_ref());
    let mut pem = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(line).unwrap_or(""));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    c.pem = pem;
    c
}

/// One DER element: its tag, its content, what follows.
fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *b.first()?;
    let l0 = *b.get(1)? as usize;
    let (len, at) = if l0 < 0x80 {
        (l0, 2)
    } else {
        let n = l0 & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let mut len = 0usize;
        for i in 0..n {
            len = (len << 8) | *b.get(2 + i)? as usize;
        }
        (len, 2 + n)
    };
    let body = b.get(at..at + len)?;
    Some((tag, body, &b[at + len..]))
}

/// The serial (hex), the issuer and the subject (RFC 2253, as nginx writes them).
fn der_names(cert: &[u8]) -> Option<(String, String, String)> {
    let (_, c, _) = der(cert)?;
    let (_, tbs, _) = der(c)?;
    let mut rest = tbs;
    let (tag, _, r) = der(rest)?;
    if tag == 0xa0 {
        rest = r; // the version
    }
    let (_, serial, r) = der(rest)?;
    let (_, _, r) = der(r)?; // the signature's algorithm
    let (_, issuer, r) = der(r)?;
    let (_, _, r) = der(r)?; // validity
    let (_, subject, _) = der(r)?;
    let serial: String = serial.iter().skip_while(|b| **b == 0).map(|b| format!("{b:02X}")).collect();
    Some((if serial.is_empty() { "00".into() } else { serial }, dn(issuer), dn(subject)))
}

fn dn(mut name: &[u8]) -> String {
    let mut parts = Vec::new();
    while let Some((_, set, r)) = der(name) {
        name = r;
        let mut set = set;
        while let Some((_, atv, r2)) = der(set) {
            set = r2;
            let Some((_, oid, r3)) = der(atv) else { continue };
            let Some((_, val, _)) = der(r3) else { continue };
            let key = match oid {
                [0x55, 0x04, 0x03] => "CN".to_string(),
                [0x55, 0x04, 0x06] => "C".into(),
                [0x55, 0x04, 0x07] => "L".into(),
                [0x55, 0x04, 0x08] => "ST".into(),
                [0x55, 0x04, 0x0a] => "O".into(),
                [0x55, 0x04, 0x0b] => "OU".into(),
                [0x55, 0x04, 0x05] => "serialNumber".into(),
                [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => "emailAddress".into(),
                [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19] => "DC".into(),
                [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01] => "UID".into(),
                o => o.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("."),
            };
            let v = String::from_utf8_lossy(val).replace(',', "\\,");
            parts.push(format!("{key}={v}"));
        }
    }
    parts.reverse();
    parts.join(",")
}
