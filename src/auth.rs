//! HTTP Basic auth: nginx's `auth_basic` with an htpasswd file, Caddy's `basic_auth`.
//! The hashes htpasswd and Caddy write: bcrypt ($2y$, $2b$, $2a$), Apache's MD5 ($apr1$), MD5
//! crypt ($1$), SHA-256/512 crypt ($5$, $6$), {SHA}, {PLAIN}; Caddy's bcrypt may be in base64.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;

/// A realm and its users.
#[derive(Debug, Default)]
pub struct Basic {
    pub realm: String,
    pub users: HashMap<String, String>,
    /// Logins already checked (a bcrypt check costs milliseconds): user, password → good.
    ok: Mutex<HashMap<(String, String), bool>>,
}

impl Basic {
    pub fn new(realm: String, users: HashMap<String, String>) -> Basic {
        Basic { realm, users, ok: Mutex::new(HashMap::new()) }
    }

    /// An htpasswd file's users: `name:hash` lines, # comments.
    pub fn file(realm: String, path: &str) -> Result<Basic, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let mut users = HashMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((u, h)) = line.split_once(':') else { return Err(format!("{path}: {line}: not name:hash")) };
            // Apache's files may have a comment after a second colon.
            let h = h.split(':').next().unwrap_or(h);
            users.insert(u.to_string(), h.to_string());
        }
        Ok(Basic::new(realm, users))
    }

    /// Whether an Authorization header's login is one of the users.
    pub fn check(&self, header: Option<&str>) -> bool {
        let Some(v) = header.and_then(|h| h.strip_prefix("Basic ").or_else(|| h.strip_prefix("basic "))) else { return false };
        let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(v.trim()) else { return false };
        let Ok(raw) = String::from_utf8(raw) else { return false };
        let Some((user, pass)) = raw.split_once(':') else { return false };
        let Some(hash) = self.users.get(user) else { return false };
        let key = (user.to_string(), pass.to_string());
        if let Some(ok) = self.ok.lock().ok().and_then(|m| m.get(&key).copied()) {
            return ok;
        }
        let ok = verify(pass, hash);
        if let Ok(mut m) = self.ok.lock() {
            if m.len() > 10_000 {
                m.clear();
            }
            m.insert(key, ok);
        }
        ok
    }
}

/// A password against a stored hash.
pub fn verify(pass: &str, hash: &str) -> bool {
    if let Some(p) = hash.strip_prefix("{PLAIN}") {
        return eq(p.as_bytes(), pass.as_bytes());
    }
    if let Some(h) = hash.strip_prefix("{SHA}") {
        use sha1::Digest;
        let d = sha1::Sha1::digest(pass.as_bytes());
        return eq(base64::engine::general_purpose::STANDARD.encode(d).as_bytes(), h.as_bytes());
    }
    if hash.starts_with("$2") {
        return bcrypt::verify(pass, hash).unwrap_or(false);
    }
    if hash.starts_with("$apr1$") || hash.starts_with("$1$") {
        let magic = if hash.starts_with("$apr1$") { "$apr1$" } else { "$1$" };
        let salt = hash[magic.len()..].split('$').next().unwrap_or("");
        return eq(md5_crypt(pass.as_bytes(), salt.as_bytes(), magic).as_bytes(), hash.as_bytes());
    }
    if hash.starts_with("$5$") || hash.starts_with("$6$") {
        return sha_crypt::sha512_check(pass, hash).is_ok() || sha_crypt::sha256_check(pass, hash).is_ok();
    }
    // Caddy writes bcrypt in base64.
    if let Ok(d) = base64::engine::general_purpose::STANDARD.decode(hash) {
        if let Ok(h) = String::from_utf8(d) {
            if h.starts_with("$2") {
                return bcrypt::verify(pass, &h).unwrap_or(false);
            }
        }
    }
    false
}

/// Equal in constant time.
fn eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// MD5 crypt (FreeBSD's `$1$`, Apache's `$apr1$`).
pub fn md5_crypt(pw: &[u8], salt: &[u8], magic: &str) -> String {
    use md5::{Digest, Md5};
    let salt = &salt[..salt.len().min(8)];
    let mut alt = Md5::new();
    alt.update(pw);
    alt.update(salt);
    alt.update(pw);
    let alt = alt.finalize();
    let mut ctx = Md5::new();
    ctx.update(pw);
    ctx.update(magic.as_bytes());
    ctx.update(salt);
    let mut n = pw.len();
    while n > 0 {
        ctx.update(&alt[..n.min(16)]);
        n = n.saturating_sub(16);
    }
    let mut i = pw.len();
    while i > 0 {
        if i & 1 == 1 {
            ctx.update([0u8]);
        } else {
            ctx.update(&pw[..1]);
        }
        i >>= 1;
    }
    let mut fin = ctx.finalize();
    for r in 0..1000 {
        let mut c = Md5::new();
        if r & 1 == 1 {
            c.update(pw);
        } else {
            c.update(fin);
        }
        if r % 3 != 0 {
            c.update(salt);
        }
        if r % 7 != 0 {
            c.update(pw);
        }
        if r & 1 == 1 {
            c.update(fin);
        } else {
            c.update(pw);
        }
        fin = c.finalize();
    }
    const ITOA: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let mut out = String::from(magic);
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    let mut put = |v: u32, n: usize| {
        let mut v = v;
        for _ in 0..n {
            out.push(ITOA[(v & 0x3f) as usize] as char);
            v >>= 6;
        }
    };
    let f = |i: usize| fin[i] as u32;
    put((f(0) << 16) | (f(6) << 8) | f(12), 4);
    put((f(1) << 16) | (f(7) << 8) | f(13), 4);
    put((f(2) << 16) | (f(8) << 8) | f(14), 4);
    put((f(3) << 16) | (f(9) << 8) | f(15), 4);
    put((f(4) << 16) | (f(10) << 8) | f(5), 4);
    put(f(11), 2);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn htpasswd_hashes() {
        // `htpasswd -nbm u secret`, `openssl passwd -1 -salt abcdefgh secret`, `htpasswd -nbs u secret`.
        assert!(verify("secret", "$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/"));
        assert_eq!(md5_crypt(b"password", b"saltsalt", "$1$"), "$1$saltsalt$qjXMvbEw8oaL.CzflDtaK/");
        assert!(verify("secret", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
        assert!(!verify("nope", "{SHA}5en6G6MezRroT3XKqkdPOmY/BfQ="));
        assert!(verify("secret", "{PLAIN}secret"));
        let b = bcrypt::hash("secret", 4).unwrap();
        assert!(verify("secret", &b) && !verify("x", &b));
        assert!(verify("secret", &base64::engine::general_purpose::STANDARD.encode(&b)));
        let a = Basic::new("r".into(), [("u".to_string(), b)].into_iter().collect());
        let h = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("u:secret"));
        assert!(a.check(Some(&h)) && !a.check(Some("Basic dTp4")) && !a.check(None));
    }
}
