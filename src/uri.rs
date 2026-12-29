//! The request's path as nginx sees it before it picks a location: %XX decoded, `//` merged,
//! `.` and `..` resolved. Routes, `$uri`, `files` and access rules all see this path, so a rule on
//! `/private` or `/\.` cannot be stepped around with `/%70rivate`, `//private`, `/./private`,
//! `/x/../private` or `/%2egit`. A path that cannot be read this way is a 400, as in nginx.
//!
//! nginx's path is bytes; here the routes see text, where bytes that are not UTF-8 (`/%ff`) are
//! U+FFFD, matched by no rule but one that names it. The bytes themselves go on to the backend.

/// The bytes of a normalized path as text: those that are not UTF-8 as U+FFFD.
pub fn text(path: &[u8]) -> String {
    String::from_utf8_lossy(path).into_owned()
}

/// The normalized path's bytes, or None for a bad one: a broken `%`, a NUL, or `..` above the
/// root. A path that does not start with `/` (`*`) is left as it is.
pub fn normalized(raw: &str) -> Option<Vec<u8>> {
    if !raw.starts_with('/') {
        return Some(raw.as_bytes().to_vec());
    }
    let decoded = decode(raw)?;
    let mut out: Vec<&[u8]> = Vec::new();
    let mut trailing = false;
    for seg in decoded.split(|&b| b == b'/') {
        trailing = false;
        match seg {
            b"" => trailing = true,
            b"." => trailing = true,
            b".." => {
                out.pop()?;
                trailing = true;
            }
            s => out.push(s),
        }
    }
    let mut p = Vec::with_capacity(decoded.len());
    for s in &out {
        p.push(b'/');
        p.extend_from_slice(s);
    }
    if trailing || out.is_empty() {
        p.push(b'/');
    }
    Some(p)
}

/// %XX decoded once (two hex digits, nothing else); None for a broken escape or a NUL.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let hex = |c: u8| (c as char).to_digit(16);
            let (Some(hi), Some(lo)) = (b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) else { return None };
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    (!out.contains(&0)).then_some(out)
}

/// A decoded path made fit for a request line again: what a path may not hold is %XX.
pub fn encode(path: &[u8]) -> String {
    let mut out = String::with_capacity(path.len());
    for &c in path {
        let keep = c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&c);
        if keep {
            out.push(c as char);
        } else {
            out.push_str(&format!("%{c:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The normalized path as the routes see it.
    fn normalize(raw: &str) -> Option<String> {
        normalized(raw).map(|b| text(&b))
    }

    #[test]
    fn paths_as_nginx_reads_them() {
        assert_eq!(normalize("/a/b").as_deref(), Some("/a/b"));
        assert_eq!(normalize("/").as_deref(), Some("/"));
        assert_eq!(normalize("/a/").as_deref(), Some("/a/"));
        assert_eq!(normalize("/%70rivate/x").as_deref(), Some("/private/x"));
        assert_eq!(normalize("//private/x").as_deref(), Some("/private/x"));
        assert_eq!(normalize("/./private/x").as_deref(), Some("/private/x"));
        assert_eq!(normalize("/pub/../private/x").as_deref(), Some("/private/x"));
        assert_eq!(normalize("/%2egit/config").as_deref(), Some("/.git/config"));
        assert_eq!(normalize("/a/%2e%2e/b").as_deref(), Some("/b"));
        assert_eq!(normalize("/a/.").as_deref(), Some("/a/"));
        assert_eq!(normalize("/a/b/..").as_deref(), Some("/a/"));
        assert_eq!(normalize("/a%2Fb").as_deref(), Some("/a/b"));
        // Once only: %25 is a percent sign, not the start of another escape.
        assert_eq!(normalize("/%252e%252e/x").as_deref(), Some("/%2e%2e/x"));
        assert_eq!(normalize("/a b").as_deref(), Some("/a b"));
        assert_eq!(normalize("/caf%C3%A9").as_deref(), Some("/café"));
        assert_eq!(normalize("*").as_deref(), Some("*"));
        // Bytes that are not UTF-8: a path like any other (nginx's 404 from files, the backend's
        // answer behind a proxy), its bytes kept for the backend.
        assert_eq!(normalize("/%ff").as_deref(), Some("/\u{fffd}"));
        assert_eq!(normalized("/api/%ff/../%FE").as_deref(), Some(&b"/api/\xfe"[..]));
        assert_eq!(normalize("/%c0%af/x").as_deref(), Some("/\u{fffd}\u{fffd}/x"), "an overlong slash is no slash");
        // Bad ones.
        assert_eq!(normalize("/.."), None);
        assert_eq!(normalize("/a/../../etc/passwd"), None);
        assert_eq!(normalize("/%2e%2e/etc"), None);
        assert_eq!(normalize("/a%00b"), None);
        assert_eq!(normalize("/a%zz"), None);
        assert_eq!(normalize("/a%2"), None);
        assert_eq!(normalize("/a%+2"), None, "a sign is no hex digit");
        assert_eq!(normalize("/a%-2"), None);
        assert_eq!(normalize("/a%2+"), None);
    }

    #[test]
    fn encoded_back() {
        assert_eq!(encode(b"/a b/%x?#"), "/a%20b/%25x%3F%23");
        assert_eq!(encode(b"/ok/-._~"), "/ok/-._~");
        assert_eq!(encode(b"/api/\xff"), "/api/%FF");
        assert_eq!(normalize(&encode(b"/a b/%2e")).as_deref(), Some("/a b/%2e"));
        assert_eq!(normalized(&encode(b"/x/\xfe\xff")).as_deref(), Some(&b"/x/\xfe\xff"[..]));
    }
}
