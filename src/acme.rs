//! Certificates Argentum issues and renews itself, from Let's Encrypt (or another ACME CA):
//!
//! - `tls letsencrypt`: HTTP-01. Let's Encrypt asks http://NAME/.well-known/acme-challenge/TOKEN
//!   on port 80, and Argentum's port 80 answers it before anything else (the redirect, the plain
//!   sites). The names must reach this server on port 80; no wildcards.
//! - `tls cloudflare [DOMAIN]`: DNS-01. A TXT record `_acme-challenge.NAME` is made through
//!   Cloudflare's API with the token from the .env file (CLOUDFLARE_API_TOKEN), and taken away
//!   after. Wildcards too: `tls cloudflare example.com` is `example.com` and `*.example.com`.
//!
//! The files go to acme_dir/certs/NAMES/ (fullchain.pem, privkey.pem, names). Until the first
//! is issued the site has a self-signed certificate of its own. Every 10 minutes the renewer
//! looks at each (and at once after a reload): missing, for other names, or within
//! acme_renew_days of its end, it is issued again; then the running process reloads it (SIGUSR1). A failure is tried again later, from
//! 10 minutes, twice as long each time, up to 12 hours.

use std::collections::HashMap;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

use arc_swap::ArcSwap;
use http_body_util::BodyExt;
use instant_acme::{Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder, OrderStatus, RetryPolicy};
use parking_lot::Mutex;

use crate::config::{Acme, AcmeHow};
use crate::log;

/// HTTP-01: the answers port 80 gives now, by token.
static HTTP_TOKENS: LazyLock<Mutex<HashMap<String, String>>> = LazyLock::new(Default::default);

/// Wakes the renewer before its 10 minutes are up: a reload (`argentum reload`, SIGHUP).
static WAKE: LazyLock<tokio::sync::Notify> = LazyLock::new(tokio::sync::Notify::new);

/// Look at the certificates now (after a reload: new sites, other names, or just to check).
pub fn wake() {
    WAKE.notify_one();
}

pub const CHALLENGE_PATH: &str = "/.well-known/acme-challenge/";

/// The answer to an HTTP-01 challenge, if this path is one Argentum waits for.
pub fn http_answer(path: &str) -> Option<String> {
    let token = path.strip_prefix(CHALLENGE_PATH)?;
    HTTP_TOKENS.lock().get(token).cloned()
}

fn ca_url(ca: &str) -> String {
    match ca {
        "letsencrypt" => LetsEncrypt::Production.url().to_string(),
        "staging" => LetsEncrypt::Staging.url().to_string(),
        url => url.to_string(),
    }
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3))
}

// --- The .env file -----------------------------------------------------------------------------

/// KEY=VALUE lines (`export`, quotes and comments allowed).
pub fn read_env(text: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((k, v)) = line.split_once('=') else { continue };
        let mut v = v.trim();
        if v.len() >= 2 && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\''))) {
            v = &v[1..v.len() - 1];
        } else if let Some(i) = v.find(" #") {
            v = v[..i].trim_end();
        }
        m.insert(k.trim().to_string(), v.to_string());
    }
    m
}

const TOKEN_KEYS: [&str; 3] = ["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CF_TOKEN"];

/// The Cloudflare token: the process's environment, else the .env file (env_file).
fn cloudflare_token() -> Result<String, String> {
    for k in TOKEN_KEYS {
        if let Ok(v) = std::env::var(k) {
            if !v.is_empty() {
                return Ok(v);
            }
        }
    }
    let path = crate::tuning::get().env_file.clone();
    // The token can change DNS of the whole zone: said once if others may read the file.
    {
        use std::os::unix::fs::PermissionsExt;
        static SAID: std::sync::Once = std::sync::Once::new();
        if std::fs::metadata(&path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
            SAID.call_once(|| crate::log::error("env_file", &format!("{path}: others may read the token (chmod 600)")));
        }
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e} (нужен CLOUDFLARE_API_TOKEN=…)"))?;
    let env = read_env(&text);
    TOKEN_KEYS.iter().find_map(|k| env.get(*k).filter(|v| !v.is_empty()).cloned()).ok_or_else(|| format!("{path}: нет CLOUDFLARE_API_TOKEN"))
}

// --- HTTPS requests (Cloudflare's API, DNS over HTTPS) ----------------------------------------

async fn fetch(method: &str, url: &str, headers: &[(&str, String)], body: Option<String>) -> Result<(u16, String), String> {
    let u: http::Uri = url.parse().map_err(|e| format!("{url}: {e}"))?;
    let host = u.host().ok_or_else(|| format!("{url}: no host"))?.to_string();
    let port = u.port_u16().unwrap_or(443);
    let tcp = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect((host.as_str(), port)))
        .await
        .map_err(|_| format!("{host}: connect timed out"))?
        .map_err(|e| format!("{host}: {e}"))?;
    let name = rustls_pki_types::ServerName::try_from(host.clone()).map_err(|e| format!("{host}: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(crate::tls::client_config(b"http/1.1", false)).connect(name, tcp).await.map_err(|e| format!("{host}: TLS: {e}"))?;
    let (mut send, conn) = hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(tls)).await.map_err(|e| format!("{host}: {e}"))?;
    tokio::spawn(conn);
    let mut req = http::Request::builder()
        .method(method)
        .uri(u.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
        .header(http::header::HOST, host.as_str())
        .header(http::header::USER_AGENT, concat!("Argentum/", env!("CARGO_PKG_VERSION")));
    for (k, v) in headers {
        req = req.header(*k, v.as_str());
    }
    let req = req.body(http_body_util::Full::new(bytes::Bytes::from(body.unwrap_or_default()))).map_err(|e| e.to_string())?;
    let resp = tokio::time::timeout(Duration::from_secs(30), send.send_request(req)).await.map_err(|_| format!("{host}: timed out"))?.map_err(|e| format!("{host}: {e}"))?;
    let status = resp.status().as_u16();
    let body = tokio::time::timeout(Duration::from_secs(30), resp.into_body().collect()).await.map_err(|_| format!("{host}: timed out"))?.map_err(|e| format!("{host}: {e}"))?.to_bytes();
    Ok((status, String::from_utf8_lossy(&body).into_owned()))
}

// --- Cloudflare --------------------------------------------------------------------------------

async fn cf(method: &str, path: &str, body: Option<serde_json::Value>) -> Result<serde_json::Value, String> {
    let token = cloudflare_token()?;
    let headers = [("authorization", format!("Bearer {token}")), ("content-type", "application/json".to_string())];
    let (status, text) = fetch(method, &format!("https://api.cloudflare.com/client/v4{path}"), &headers, body.map(|b| b.to_string())).await?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|_| format!("Cloudflare: HTTP {status}"))?;
    if v["success"].as_bool() != Some(true) {
        let errs: Vec<String> = v["errors"].as_array().map(|a| a.iter().map(|e| format!("{} {}", e["code"], e["message"].as_str().unwrap_or(""))).collect()).unwrap_or_default();
        return Err(format!("Cloudflare: HTTP {status}: {}", if errs.is_empty() { "error".into() } else { errs.join("; ") }));
    }
    Ok(v)
}

/// The zone a name is in: the name itself, else its parents.
async fn zone_of(name: &str) -> Result<String, String> {
    let mut n = name;
    loop {
        let v = cf("GET", &format!("/zones?name={n}"), None).await?;
        if let Some(id) = v["result"][0]["id"].as_str() {
            return Ok(id.to_string());
        }
        match n.split_once('.') {
            Some((_, rest)) if rest.contains('.') => n = rest,
            _ => return Err(format!("{name}: такой зоны нет в Cloudflare (или у токена нет права Zone → Zone → Read)")),
        }
    }
}

/// The TXT values the world sees for a name (Cloudflare's DNS over HTTPS).
async fn txt_seen(name: &str) -> Vec<String> {
    let url = format!("https://cloudflare-dns.com/dns-query?name={name}&type=TXT");
    let Ok((200, text)) = fetch("GET", &url, &[("accept", "application/dns-json".into())], None).await else { return Vec::new() };
    let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    v["Answer"].as_array().map(|a| a.iter().filter_map(|r| r["data"].as_str()).map(|d| d.replace('"', "")).collect()).unwrap_or_default()
}

// --- Issuing -----------------------------------------------------------------------------------

fn builder() -> Result<instant_acme::AccountBuilder, String> {
    match &crate::tuning::get().acme_ca_root {
        Some(root) => Account::builder_with_root(root).map_err(|e| format!("{root}: {e}")),
        None => Account::builder().map_err(|e| e.to_string()),
    }
}

async fn account() -> Result<Account, String> {
    let t = crate::tuning::get();
    let url = ca_url(&t.acme_ca);
    let path = format!("{}/account-{:016x}.json", t.acme_dir, fnv(&url));
    if let Ok(text) = std::fs::read_to_string(&path) {
        let creds: AccountCredentials = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
        return builder()?.from_credentials(creds).await.map_err(|e| format!("ACME: {e}"));
    }
    let contact = t.acme_email.as_ref().map(|e| format!("mailto:{e}"));
    let contacts: Vec<&str> = contact.iter().map(|s| s.as_str()).collect();
    let (acc, creds) = builder()?
        .create(&NewAccount { contact: &contacts, terms_of_service_agreed: true, only_return_existing: false }, url.clone(), None)
        .await
        .map_err(|e| format!("ACME: account at {url}: {e}"))?;
    std::fs::create_dir_all(&t.acme_dir).map_err(|e| format!("{}: {e}", t.acme_dir))?;
    write_private(&path, serde_json::to_string_pretty(&creds).map_err(|e| e.to_string())?.as_bytes())?;
    log::info(&format!("ACME: account made at {url}"));
    Ok(acc)
}

fn write_private(path: &str, data: &[u8]) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    // A file left there (by a run that stopped halfway) keeps its own mode when opened: it goes
    // first, so the key is only ever written into a file made 600 now.
    let _ = std::fs::remove_file(path);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("{path}: {e}"))?;
    f.write_all(data).map_err(|e| format!("{path}: {e}"))
}

/// What a challenge left behind, taken away whatever happens.
#[derive(Default)]
struct Leftovers {
    tokens: Vec<String>,
    records: Vec<(String, String)>,
}

impl Leftovers {
    async fn clean(self) {
        {
            let mut m = HTTP_TOKENS.lock();
            for t in &self.tokens {
                m.remove(t);
            }
        }
        for (zone, id) in self.records {
            if let Err(e) = cf("DELETE", &format!("/zones/{zone}/dns_records/{id}"), None).await {
                log::info(&format!("ACME: TXT record {id} not taken away: {e}"));
            }
        }
    }
}

/// Issues a certificate for these names and writes its files.
pub async fn issue(a: &Acme) -> Result<(), String> {
    let ids: Vec<Identifier> = a.names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let acc = account().await?;
    let mut order = match acc.new_order(&NewOrder::new(&ids)).await {
        Ok(o) => o,
        // The CA no longer knows the account kept (another CA's, or one it dropped): a new one.
        Err(e) if e.to_string().contains("accountDoesNotExist") => {
            let t = crate::tuning::get();
            std::fs::remove_file(format!("{}/account-{:016x}.json", t.acme_dir, fnv(&ca_url(&t.acme_ca)))).ok();
            account().await?.new_order(&NewOrder::new(&ids)).await.map_err(|e| format!("ACME: order: {e}"))?
        }
        Err(e) => return Err(format!("ACME: order: {e}")),
    };
    let mut left = Leftovers::default();
    let r = prove(&mut order, a, &mut left).await;
    left.clean().await;
    r?;
    // A key of our own (P-256: the fastest handshakes) and the request for it.
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params = rcgen::CertificateParams::new(a.names.clone()).map_err(|e| e.to_string())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let csr = params.serialize_request(&key).map_err(|e| e.to_string())?;
    order.finalize_csr(csr.der()).await.map_err(|e| format!("ACME: finalize: {e}"))?;
    let chain = order.poll_certificate(&RetryPolicy::new().timeout(Duration::from_secs(120))).await.map_err(|e| format!("ACME: certificate: {e}"))?;
    std::fs::create_dir_all(&a.dir).map_err(|e| format!("{}: {e}", a.dir))?;
    let (k, c, n) = (format!("{}/privkey.pem", a.dir), format!("{}/fullchain.pem", a.dir), format!("{}/names", a.dir));
    write_private(&format!("{k}.new"), key.serialize_pem().as_bytes())?;
    std::fs::write(format!("{c}.new"), chain.as_bytes()).map_err(|e| format!("{c}: {e}"))?;
    std::fs::write(format!("{n}.new"), a.names.join("\n") + "\n").map_err(|e| format!("{n}: {e}"))?;
    for p in [&k, &c, &n] {
        std::fs::rename(format!("{p}.new"), p).map_err(|e| format!("{p}: {e}"))?;
    }
    Ok(())
}

async fn prove(order: &mut instant_acme::Order, a: &Acme, left: &mut Leftovers) -> Result<(), String> {
    let ty = match a.how {
        AcmeHow::Http => ChallengeType::Http01,
        AcmeHow::Cloudflare => ChallengeType::Dns01,
    };
    // First what each name needs: the answers, the TXT records.
    let mut txt: Vec<(String, String)> = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(r) = auths.next().await {
            let mut az = r.map_err(|e| format!("ACME: {e}"))?;
            match az.status {
                AuthorizationStatus::Pending => {}
                AuthorizationStatus::Valid => continue,
                s => return Err(format!("ACME: {}: {s:?}", az.identifier())),
            }
            let ch = az.challenge(ty.clone()).ok_or_else(|| format!("ACME: no {ty:?} challenge"))?;
            let ka = ch.key_authorization();
            match a.how {
                AcmeHow::Http => {
                    HTTP_TOKENS.lock().insert(ch.token.clone(), ka.as_str().to_string());
                    left.tokens.push(ch.token.clone());
                }
                AcmeHow::Cloudflare => {
                    let base = ch.identifier().to_string().trim_start_matches("*.").to_string();
                    txt.push((format!("_acme-challenge.{base}"), ka.dns_value()));
                }
            }
        }
    }
    if !txt.is_empty() {
        let mut zones: HashMap<String, String> = HashMap::new();
        for (name, value) in &txt {
            let base = name.trim_start_matches("_acme-challenge.").to_string();
            let zone = match zones.get(&base) {
                Some(z) => z.clone(),
                None => {
                    let z = zone_of(&base).await?;
                    zones.insert(base, z.clone());
                    z
                }
            };
            let body = serde_json::json!({"type": "TXT", "name": name, "content": value, "ttl": 60, "comment": "Argentum ACME"});
            let v = cf("POST", &format!("/zones/{zone}/dns_records"), Some(body)).await?;
            if let Some(id) = v["result"]["id"].as_str() {
                left.records.push((zone, id.to_string()));
            }
        }
        // Till the world sees them (two minutes at most).
        let till = Instant::now() + Duration::from_secs(120);
        loop {
            let mut all = true;
            for (name, value) in &txt {
                if !txt_seen(name).await.contains(value) {
                    all = false;
                    break;
                }
            }
            if all || Instant::now() > till {
                break;
            }
            tokio::time::sleep(Duration::from_secs(4)).await;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    // Then: ready, check.
    {
        let mut auths = order.authorizations();
        while let Some(r) = auths.next().await {
            let mut az = r.map_err(|e| format!("ACME: {e}"))?;
            if az.status != AuthorizationStatus::Pending {
                continue;
            }
            let mut ch = az.challenge(ty.clone()).ok_or_else(|| format!("ACME: no {ty:?} challenge"))?;
            ch.set_ready().await.map_err(|e| format!("ACME: {e}"))?;
        }
    }
    let status = order.poll_ready(&RetryPolicy::new().timeout(Duration::from_secs(180))).await.map_err(|e| format!("ACME: {e}"))?;
    if status == OrderStatus::Ready {
        return Ok(());
    }
    // Why not: the challenges' errors.
    let mut why = Vec::new();
    let mut auths = order.authorizations();
    while let Some(Ok(az)) = auths.next().await {
        for c in &az.challenges {
            if let Some(e) = &c.error {
                why.push(format!("{}: {}", az.identifier(), e.detail.clone().unwrap_or_default()));
            }
        }
    }
    Err(format!("ACME: order {status:?}{}", if why.is_empty() { String::new() } else { format!(": {}", why.join("; ")) }))
}

// --- What is there -----------------------------------------------------------------------------

/// The start and the end of a certificate file's first certificate.
pub fn validity(path: &str) -> Option<(SystemTime, SystemTime)> {
    let pem = std::fs::read(path).ok()?;
    let (_, p) = x509_parser::pem::parse_x509_pem(&pem).ok()?;
    let c = p.parse_x509().ok()?;
    let at = |t: i64| SystemTime::UNIX_EPOCH + Duration::from_secs(t.max(0) as u64);
    Some((at(c.validity().not_before.timestamp()), at(c.validity().not_after.timestamp())))
}

/// How many days before its end a certificate living this many days is renewed: acme_renew_days,
/// but a third of its life at most (a CA's short certificates are not renewed over and over).
pub fn renew_before(life_days: i64, renew_days: i64) -> i64 {
    renew_days.min(life_days / 3)
}

/// Days left of a certificate Argentum issued for these names, and the days before its end it is
/// renewed (none: missing, or for other names).
pub fn days_left(a: &Acme) -> Option<(i64, i64)> {
    let names = std::fs::read_to_string(format!("{}/names", a.dir)).ok()?;
    let mut have: Vec<&str> = names.lines().filter(|l| !l.is_empty()).collect();
    let mut want: Vec<&str> = a.names.iter().map(|s| s.as_str()).collect();
    have.sort();
    want.sort();
    if have != want {
        return None;
    }
    let (start, end) = validity(&format!("{}/fullchain.pem", a.dir))?;
    std::fs::metadata(format!("{}/privkey.pem", a.dir)).ok()?;
    let left = match end.duration_since(SystemTime::now()) {
        Ok(d) => (d.as_secs() / 86400) as i64,
        Err(e) => -((e.duration().as_secs() / 86400) as i64) - 1,
    };
    let life = end.duration_since(start).map(|d| (d.as_secs() / 86400) as i64).unwrap_or(0);
    Some((left, renew_before(life, crate::tuning::get().acme_renew_days as i64)))
}

/// A self-signed certificate for the names, till the real one is there.
pub fn placeholder(names: &[String]) -> Result<Arc<rustls::sign::CertifiedKey>, String> {
    let c = rcgen::generate_simple_self_signed(names.to_vec()).map_err(|e| e.to_string())?;
    let key = rustls_pki_types::PrivateKeyDer::Pkcs8(c.key_pair.serialize_der().into());
    let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    Ok(Arc::new(rustls::sign::CertifiedKey::new(vec![c.cert.der().clone()], signing)))
}

/// The certificates the config wants issued, each once.
pub fn wanted(cfg: &crate::config::Config) -> Vec<Acme> {
    let mut out: Vec<Acme> = Vec::new();
    for s in &cfg.sites {
        if let Some(a) = &s.acme {
            if !out.iter().any(|x| x.dir == a.dir) {
                out.push(a.clone());
            }
        }
    }
    out
}

/// `argentum certs`: each certificate Argentum issues, and how long it has.
pub fn report(cfg: &crate::config::Config) -> String {
    let mut out = String::new();
    let all = wanted(cfg);
    if all.is_empty() {
        return "No certificates Argentum issues itself (tls letsencrypt / tls cloudflare)\n".into();
    }
    for a in all {
        let how = match a.how {
            AcmeHow::Http => "letsencrypt (HTTP-01)",
            AcmeHow::Cloudflare => "cloudflare (DNS-01)",
        };
        let state = match days_left(&a) {
            Some((d, _)) if d < 0 => "expired".to_string(),
            Some((d, at)) if d <= at => format!("{d} days left, renewing"),
            Some((d, at)) => format!("{d} days left, renewed in {} days", d - at),
            None => "not issued yet".into(),
        };
        out += &format!("{}\n    {how}, {state}\n    {}\n", a.names.join(" "), a.dir);
    }
    out
}

// --- The renewer -------------------------------------------------------------------------------

/// Issues and renews the config's certificates, for as long as the process runs.
pub fn start(rt: &tokio::runtime::Handle, routes: Arc<ArcSwap<crate::proxy::Compiled>>) {
    rt.spawn(async move {
        let mut retry: HashMap<String, (Instant, Duration)> = HashMap::new();
        tokio::time::sleep(Duration::from_secs(2)).await;
        loop {
            let all = wanted(&routes.load().cfg);
            let mut issued = false;
            for a in &all {
                let left = days_left(a);
                if matches!(left, Some((d, at)) if d > at) {
                    retry.remove(&a.dir);
                    continue;
                }
                if let Some((at, _)) = retry.get(&a.dir) {
                    if Instant::now() < *at {
                        continue;
                    }
                }
                log::info(&format!(
                    "ACME: {} {}",
                    match left {
                        Some((d, _)) => format!("renewing ({d} days left):"),
                        None => "issuing:".into(),
                    },
                    a.names.join(" ")
                ));
                match issue(a).await {
                    Ok(()) => {
                        retry.remove(&a.dir);
                        issued = true;
                        log::info(&format!("ACME: issued {}", a.names.join(" ")));
                    }
                    Err(e) => {
                        let wait = retry.get(&a.dir).map(|(_, w)| (*w * 2).min(Duration::from_secs(12 * 3600))).unwrap_or(Duration::from_secs(600));
                        retry.insert(a.dir.clone(), (Instant::now() + wait, wait));
                        log::info(&format!("ACME: {}: {e} (again in {} min)", a.names.join(" "), wait.as_secs() / 60));
                    }
                }
            }
            if issued {
                // The running process reads them now, not at its next look at the files. That
                // reload wakes this loop too: it finds them fresh and sleeps.
                unsafe { libc::kill(libc::getpid(), libc::SIGUSR1) };
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                _ = WAKE.notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn when_a_certificate_is_renewed() {
        assert_eq!(renew_before(90, 30), 30); // Let's Encrypt's 90 days: 30 before
        assert_eq!(renew_before(90, 10), 10);
        assert_eq!(renew_before(45, 30), 15); // 45-day certificates: a third
        assert_eq!(renew_before(20, 30), 6); // a fresh one (19 days left) is not renewed at once
        assert_eq!(renew_before(6, 30), 2); // short-lived: 2 days before
    }

    #[test]
    fn the_env_file() {
        let e = read_env("# token\nexport CLOUDFLARE_API_TOKEN=\"abc def\"\nCF_TOKEN=xyz # note\n\nBAD\nX='1'\n");
        assert_eq!(e["CLOUDFLARE_API_TOKEN"], "abc def");
        assert_eq!(e["CF_TOKEN"], "xyz");
        assert_eq!(e["X"], "1");
        assert!(!e.contains_key("BAD"));
    }

    #[test]
    fn a_placeholder_and_its_end() {
        assert!(placeholder(&["a.example.com".into(), "*.example.com".into()]).is_ok());
        let dir = std::env::temp_dir().join(format!("argentum-acme-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let c = rcgen::generate_simple_self_signed(vec!["x.example.com".into()]).unwrap();
        std::fs::write(dir.join("fullchain.pem"), c.cert.pem()).unwrap();
        std::fs::write(dir.join("privkey.pem"), c.key_pair.serialize_pem()).unwrap();
        let a = Acme { how: AcmeHow::Http, names: vec!["x.example.com".into()], dir: dir.to_str().unwrap().into() };
        assert_eq!(days_left(&a), None); // no names file: not ours
        std::fs::write(dir.join("names"), "x.example.com\n").unwrap();
        let (d, at) = days_left(&a).unwrap();
        assert!(d > 1000 && at == 30, "{d} {at}"); // rcgen's default: till 4096
        let b = Acme { names: vec!["y.example.com".into()], ..a.clone() };
        assert_eq!(days_left(&b), None); // other names: issued again
        std::fs::remove_dir_all(&dir).ok();
    }
}
