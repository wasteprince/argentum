//! The request's path as nginx sees it before it picks a location: %XX decoded, `//` merged,
//! `.` and `..` resolved. Routes, `$uri`, `files` and access rules all see this path, so a rule on
//! `/private` or `/\.` cannot be stepped around with `/%70rivate`, `//private`, `/./private`,
//! `/x/../private` or `/%2egit`. A path that cannot be read this way is a 400, as in nginx.

/// The normalized path, or None for a bad one: a broken `%`, an encoded NUL, bytes that are not
/// UTF-8, or `..` above the root. A path that does not start with `/` (`*`) is left as it is.
pub fn normalize(raw: &str) -> Option<String> {
    if !raw.starts_with('/') {
        return Some(raw.to_string());
    }
    let decoded = decode(raw)?;
    let mut out: Vec<&str> = Vec::new();
    let mut trailing = false;
    for seg in decoded.split('/') {
        trailing = false;
        match seg {
            "" => trailing = true,
            "." => trailing = true,
            ".." => {
                out.pop()?;
                trailing = true;
            }
            s => out.push(s),
        }
    }
    let mut p = String::with_capacity(decoded.len());
    for s in &out {
        p.push('/');
        p.push_str(s);
    }
    if trailing || out.is_empty() {
        p.push('/');
    }
    Some(p)
}

/// %XX decoded once; None for a broken escape, an encoded NUL or bytes that are not UTF-8.
pub fn decode(s: &str) -> Option<String> {
    if !s.contains('%') {
        return (!s.contains('\0')).then(|| s.to_string());
    }
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = b.get(i + 1..i + 3)?;
            let v = u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok()?;
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    if out.contains(&0) {
        return None;
    }
    String::from_utf8(out).ok()
}

/// A decoded path made fit for a request line again: what a path may not hold is %XX.
pub fn encode(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for &c in path.as_bytes() {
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
        assert_eq!(normalize("*").as_deref(), Some("*"));
        // Bad ones.
        assert_eq!(normalize("/.."), None);
        assert_eq!(normalize("/a/../../etc/passwd"), None);
        assert_eq!(normalize("/%2e%2e/etc"), None);
        assert_eq!(normalize("/a%00b"), None);
        assert_eq!(normalize("/a%zz"), None);
        assert_eq!(normalize("/a%2"), None);
        assert_eq!(normalize("/%ff"), None);
    }

    #[test]
    fn encoded_back() {
        assert_eq!(encode("/a b/%x?#"), "/a%20b/%25x%3F%23");
        assert_eq!(encode("/ok/-._~"), "/ok/-._~");
        assert_eq!(normalize(&encode("/a b/%2e")).as_deref(), Some("/a b/%2e"));
    }
}
