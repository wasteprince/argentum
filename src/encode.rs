//! `encode zstd gzip`, as Caddy does it to a site's pages: a response of a type worth
//! compressing, at least 512 bytes, to a client that takes the encoding. Unlike Caddy it never
//! touches a stream (no length, event streams, gRPC): VPN traffic is not compressible, and
//! compressing it only burns CPU.

use bytes::Bytes;
use http::header::{HeaderValue, ACCEPT_ENCODING, ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, ETAG, VARY};
use http::{HeaderMap, Response};
use http_body_util::BodyExt;

use crate::body::{full, Body};
use crate::config::Encoding;


const TYPES: &[&str] = &[
    "application/atom+xml",
    "application/eot",
    "application/font",
    "application/geo+json",
    "application/graphql+json",
    "application/javascript",
    "application/json",
    "application/ld+json",
    "application/manifest+json",
    "application/opentype",
    "application/otf",
    "application/rss+xml",
    "application/truetype",
    "application/ttf",
    "application/vnd.api+json",
    "application/vnd.ms-fontobject",
    "application/wasm",
    "application/x-httpd-cgi",
    "application/x-javascript",
    "application/x-opentype",
    "application/x-otf",
    "application/x-perl",
    "application/x-protobuf",
    "application/x-ttf",
    "application/xhtml+xml",
    "application/xml",
    "image/svg+xml",
    "image/vnd.microsoft.icon",
    "image/x-icon",
    "multipart/bag",
    "multipart/mixed",
];

fn compressible(ct: &str) -> bool {
    let ct = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if ct == "text/event-stream" {
        return false;
    }
    ct.starts_with("text/") || ct.starts_with("font/") || TYPES.contains(&ct.as_str())
}

/// The encoding to use: the client's most wanted that the site has, the site's order breaking ties.
pub fn pick(req: &HeaderMap, have: &[Encoding]) -> Option<Encoding> {
    let mut best: Option<(f32, usize, Encoding)> = None;
    for v in req.get_all(ACCEPT_ENCODING) {
        let Ok(v) = v.to_str() else { continue };
        for part in v.split(',') {
            let mut it = part.split(';');
            let name = it.next().unwrap_or("").trim().to_ascii_lowercase();
            let mut q = 1.0f32;
            for p in it {
                if let Some(x) = p.trim().strip_prefix("q=") {
                    q = x.parse().unwrap_or(0.0);
                }
            }
            if q <= 0.0 {
                continue;
            }
            for (rank, e) in have.iter().enumerate() {
                let hit = matches!((e, name.as_str()), (Encoding::Zstd, "zstd") | (Encoding::Gzip, "gzip") | (_, "*"));
                if hit && best.as_ref().map(|b| q > b.0 || (q == b.0 && rank < b.1)).unwrap_or(true) {
                    best = Some((q, rank, e.clone()));
                }
            }
        }
    }
    best.map(|b| b.2)
}

/// Whether the response may be compressed, before its body is read.
pub fn wanted(resp: &Response<Body>) -> bool {
    let h = resp.headers();
    if !resp.status().is_success() || resp.status() == http::StatusCode::NO_CONTENT || resp.status() == http::StatusCode::PARTIAL_CONTENT {
        return false;
    }
    if h.contains_key(CONTENT_ENCODING) {
        return false;
    }
    if !h.get(CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(compressible) {
        return false;
    }
    let len = h.get(CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok());
    let t = crate::tuning::get();
    t.compress && matches!(len, Some(n) if (t.compress_min..=t.compress_max).contains(&n))
}

/// Reads the body and compresses it.
pub async fn apply(resp: Response<Body>, enc: Encoding) -> Response<Body> {
    let (mut parts, body) = resp.into_parts();
    let bytes: Bytes = match body.collect().await {
        Ok(c) => c.to_bytes(),
        Err(_) => return Response::from_parts(parts, crate::body::empty()),
    };
    let (out, name) = match enc {
        Encoding::Zstd => (zstd::bulk::compress(&bytes, crate::tuning::get().zstd_level).ok(), "zstd"),
        Encoding::Gzip => {
            use std::io::Write;
            let mut e = flate2::write::GzEncoder::new(Vec::with_capacity(bytes.len() / 3), flate2::Compression::new(crate::tuning::get().gzip_level));
            (e.write_all(&bytes).ok().and_then(|_| e.finish().ok()), "gzip")
        }
    };
    let Some(out) = out else {
        return Response::from_parts(parts, full(bytes));
    };
    let h = &mut parts.headers;
    h.insert(CONTENT_ENCODING, HeaderValue::from_static(name));
    h.insert(CONTENT_LENGTH, HeaderValue::from(out.len()));
    h.remove(ACCEPT_RANGES);
    add_vary(h);
    // The entity changed: so does its tag, as Caddy marks it ("abc-zstd").
    if let Some(tag) = h.get(ETAG).and_then(|v| v.to_str().ok()).map(str::to_string) {
        // nginx makes it weak instead: W/"abc".
        if crate::proxy::look() != crate::proxy::Look::Caddy {
            if !tag.starts_with("W/") {
                if let Ok(v) = HeaderValue::from_str(&format!("W/{tag}")) {
                    h.insert(ETAG, v);
                }
            }
        } else if let Some(t) = tag.strip_suffix('"') {
            if let Ok(v) = HeaderValue::from_str(&format!("{t}-{name}\"")) {
                h.insert(ETAG, v);
            }
        }
    }
    Response::from_parts(parts, full(out))
}

fn add_vary(h: &mut HeaderMap) {
    let has = h.get_all(VARY).iter().any(|v| v.to_str().is_ok_and(|v| v.split(',').any(|x| x.trim().eq_ignore_ascii_case("accept-encoding"))));
    if !has {
        h.append(VARY, HeaderValue::from_static("Accept-Encoding"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hm(v: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(ACCEPT_ENCODING, HeaderValue::from_str(v).unwrap());
        h
    }

    #[test]
    fn picks() {
        let both = [Encoding::Zstd, Encoding::Gzip];
        assert_eq!(pick(&hm("gzip, deflate, br, zstd"), &both), Some(Encoding::Zstd));
        assert_eq!(pick(&hm("gzip"), &both), Some(Encoding::Gzip));
        assert_eq!(pick(&hm("zstd;q=0, gzip"), &both), Some(Encoding::Gzip));
        assert_eq!(pick(&hm("gzip;q=1, zstd;q=0.5"), &both), Some(Encoding::Gzip));
        assert_eq!(pick(&hm("br"), &both), None);
        assert_eq!(pick(&HeaderMap::new(), &both), None);
    }

    #[test]
    fn types() {
        assert!(compressible("text/html; charset=utf-8"));
        assert!(compressible("application/json"));
        assert!(!compressible("text/event-stream"));
        assert!(!compressible("application/grpc"));
        assert!(!compressible("image/png"));
    }
}
