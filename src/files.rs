//! Files from disk, as nginx serves them: `root` or `alias`, `index`, `try_files`, `autoindex`,
//! the types of files, Last-Modified and ETag with 304, one range with 206, HEAD.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{header, HeaderMap, HeaderValue, Method, Response, StatusCode};
use http_body_util::BodyExt;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

use crate::body::{empty, full, Body, BoxError};

/// Where a location's files are.
#[derive(Debug, Clone, Default)]
pub struct Files {
    /// `root`: the URI is added to it.
    pub root: Option<String>,
    /// `alias`: the location's prefix in the URI is swapped for it.
    pub alias: Option<String>,
    pub index: Vec<String>,
    /// `try_files`: the last is a URI, `=code` or `@name`.
    pub try_files: Vec<String>,
    pub autoindex: bool,
    /// `default_type`.
    pub default_type: String,
    /// The location's prefix (for alias).
    pub prefix: String,
    /// `expires`: Cache-Control max-age and Expires; negative: no-cache.
    pub expires: Option<i64>,
    /// `etag off`.
    pub no_etag: bool,
}

/// What looking for a file came to.
pub enum Found {
    File(PathBuf),
    /// A directory without its index: a listing (autoindex) or 403.
    Dir(PathBuf),
    /// A directory asked for without its slash: a 301 to it.
    Slash,
    Missing,
}

/// The URI's file under a base, nothing above it. The URI is already decoded and normalized
/// (uri::normalized): it is not decoded again, so `%252e` stays a name with a percent sign. Its
/// bytes are the name's, UTF-8 or not, as nginx opens them.
pub fn path_of(base: &str, rel: impl AsRef<[u8]>) -> Option<PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    let rel = rel.as_ref();
    if rel.contains(&0) {
        return None;
    }
    let mut p = PathBuf::from(base);
    for c in Path::new(std::ffi::OsStr::from_bytes(rel)).components() {
        match c {
            Component::Normal(s) => p.push(s),
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(p)
}

impl Files {
    /// The file a URI (its bytes) names.
    pub fn locate(&self, uri: impl AsRef<[u8]>) -> Option<PathBuf> {
        let uri = uri.as_ref();
        match (&self.alias, &self.root) {
            (Some(a), _) => {
                let rest = uri.strip_prefix(self.prefix.as_bytes()).unwrap_or(uri);
                path_of(a, rest)
            }
            (None, Some(r)) => path_of(r, uri),
            (None, None) => path_of("/usr/share/nginx/html", uri),
        }
    }

    /// Look for a URI's file: a directory's index, or the directory itself.
    pub fn find(&self, uri: impl AsRef<[u8]>) -> Found {
        let uri = uri.as_ref();
        let Some(p) = self.locate(uri) else { return Found::Missing };
        match std::fs::metadata(&p) {
            Ok(m) if m.is_file() => Found::File(p),
            Ok(m) if m.is_dir() => {
                if !uri.ends_with(b"/") {
                    return Found::Slash;
                }
                for i in &self.index {
                    let f = p.join(i);
                    if f.is_file() {
                        return Found::File(f);
                    }
                }
                Found::Dir(p)
            }
            _ => Found::Missing,
        }
    }
}

/// A file's answer.
pub async fn serve(path: &Path, method: &Method, req: &HeaderMap, f: &Files) -> Response<Body> {
    let Ok(mut file) = tokio::fs::File::open(path).await else { return status(StatusCode::FORBIDDEN) };
    let Ok(meta) = file.metadata().await else { return status(StatusCode::FORBIDDEN) };
    let len = meta.len();
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let secs = mtime.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let etag = format!("\"{secs:x}-{len:x}\"");
    let last = http_date(mtime);
    let ctype = type_of(path, &f.default_type);

    let mut r = Response::new(empty());
    let h = r.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&ctype) {
        h.insert(header::CONTENT_TYPE, v);
    }
    if let Ok(v) = HeaderValue::from_str(&last) {
        h.insert(header::LAST_MODIFIED, v);
    }
    if !f.no_etag {
        if let Ok(v) = HeaderValue::from_str(&etag) {
            h.insert(header::ETAG, v);
        }
    }
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    expires(h, f.expires);

    // 304: the client has it.
    let not_modified = match req.get(header::IF_NONE_MATCH).and_then(|v| v.to_str().ok()) {
        Some(inm) => !f.no_etag && inm.split(',').any(|t| t.trim() == "*" || t.trim().trim_start_matches("W/") == etag),
        None => req.get(header::IF_MODIFIED_SINCE).and_then(|v| v.to_str().ok()).is_some_and(|ims| ims == last),
    };
    if not_modified {
        *r.status_mut() = StatusCode::NOT_MODIFIED;
        r.headers_mut().remove(header::CONTENT_TYPE);
        return r;
    }

    // One range (several: the whole file).
    let mut start = 0u64;
    let mut end = len.saturating_sub(1);
    let mut partial = false;
    let if_range_ok = req.get(header::IF_RANGE).and_then(|v| v.to_str().ok()).is_none_or(|v| v == etag || v == last);
    if let (Some(range), true) = (req.get(header::RANGE).and_then(|v| v.to_str().ok()), if_range_ok) {
        if let Some(spec) = range.strip_prefix("bytes=").filter(|s| !s.contains(',')) {
            let (a, b) = spec.split_once('-').unwrap_or((spec, ""));
            let parsed = match (a.trim(), b.trim()) {
                ("", n) => n.parse::<u64>().ok().filter(|n| *n > 0).map(|n| (len.saturating_sub(n), len.saturating_sub(1))),
                (a, "") => a.parse::<u64>().ok().map(|a| (a, len.saturating_sub(1))),
                (a, b) => a.parse::<u64>().ok().zip(b.parse::<u64>().ok()).map(|(a, b)| (a, b.min(len.saturating_sub(1)))),
            };
            match parsed {
                Some((a, b)) if a <= b && a < len => {
                    start = a;
                    end = b;
                    partial = true;
                }
                _ => {
                    let mut r = status(StatusCode::RANGE_NOT_SATISFIABLE);
                    if let Ok(v) = HeaderValue::from_str(&format!("bytes */{len}")) {
                        r.headers_mut().insert(header::CONTENT_RANGE, v);
                    }
                    return r;
                }
            }
        }
    }
    let count = if len == 0 { 0 } else { end - start + 1 };
    if partial {
        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
        if let Ok(v) = HeaderValue::from_str(&format!("bytes {start}-{end}/{len}")) {
            r.headers_mut().insert(header::CONTENT_RANGE, v);
        }
    }
    r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(count));
    if method == Method::HEAD || count == 0 {
        return r;
    }
    if start > 0 && file.seek(std::io::SeekFrom::Start(start)).await.is_err() {
        return status(StatusCode::INTERNAL_SERVER_ERROR);
    }
    // Small files at once; larger ones read on as the client takes them.
    if count <= 256 << 10 {
        let mut buf = vec![0u8; count as usize];
        if file.read_exact(&mut buf).await.is_err() {
            return status(StatusCode::INTERNAL_SERVER_ERROR);
        }
        return r.map(|_| full(Bytes::from(buf)));
    }
    r.map(|_| stream(file, count))
}

fn stream(mut file: tokio::fs::File, count: u64) -> Body {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<http_body::Frame<Bytes>, BoxError>>(4);
    tokio::spawn(async move {
        let mut left = count;
        while left > 0 {
            let mut buf = vec![0u8; left.min(256 << 10) as usize];
            match file.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.truncate(n);
                    left -= n as u64;
                    if tx.send(Ok(http_body::Frame::data(Bytes::from(buf)))).await.is_err() {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(Box::new(e))).await;
                    return;
                }
            }
        }
    });
    ChanBody(rx).boxed()
}

struct ChanBody(tokio::sync::mpsc::Receiver<Result<http_body::Frame<Bytes>, BoxError>>);

impl http_body::Body for ChanBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.0.poll_recv(cx)
    }
}

/// `expires`: Cache-Control and Expires.
pub fn expires(h: &mut HeaderMap, e: Option<i64>) {
    let Some(e) = e else { return };
    if e < 0 {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        if let Ok(v) = HeaderValue::from_str(&http_date(UNIX_EPOCH + Duration::from_secs(1))) {
            h.insert(header::EXPIRES, v);
        }
        return;
    }
    if let Ok(v) = HeaderValue::from_str(&format!("max-age={e}")) {
        h.insert(header::CACHE_CONTROL, v);
    }
    if let Ok(v) = HeaderValue::from_str(&http_date(SystemTime::now() + Duration::from_secs(e as u64))) {
        h.insert(header::EXPIRES, v);
    }
}

fn status(s: StatusCode) -> Response<Body> {
    crate::proxy::own(s)
}

/// A directory's listing (autoindex), nginx's page.
pub async fn listing(dir: &Path, uri: &str, method: &Method) -> Response<Body> {
    let Ok(mut rd) = tokio::fs::read_dir(dir).await else { return status(StatusCode::FORBIDDEN) };
    let mut items = Vec::new();
    while let Ok(Some(e)) = rd.next_entry().await {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let m = e.metadata().await.ok();
        let is_dir = m.as_ref().is_some_and(|m| m.is_dir());
        let size = m.as_ref().map(|m| m.len()).unwrap_or(0);
        let t = m.and_then(|m| m.modified().ok()).unwrap_or(UNIX_EPOCH);
        items.push((is_dir, name, size, t));
    }
    items.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let mut html = format!("<html>\r\n<head><title>Index of {0}</title></head>\r\n<body>\r\n<h1>Index of {0}</h1><hr><pre><a href=\"../\">../</a>\r\n", esc(uri));
    for (d, n, s, t) in items {
        let shown = if d { format!("{n}/") } else { n.clone() };
        let size = if d { "-".to_string() } else { s.to_string() };
        html.push_str(&format!("<a href=\"{0}\">{0}</a>{1:pad$} {2}  {3:>19}\r\n", esc(&shown), "", http_date(t), size, pad = 50usize.saturating_sub(shown.len())));
    }
    html.push_str("</pre><hr></body>\r\n</html>\r\n");
    let n = html.len();
    let mut r = Response::new(if method == Method::HEAD { empty() } else { full(html) });
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(n));
    r
}

/// The type of a file by its extension: the config's `types`, else the usual ones.
pub fn type_of(path: &Path, default: &str) -> String {
    let ext = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    if let Some(t) = TYPES.read().ok().and_then(|m| m.get(&ext).cloned()) {
        return t;
    }
    builtin_type(&ext).map(str::to_string).unwrap_or_else(|| if default.is_empty() { "application/octet-stream".into() } else { default.to_string() })
}

/// The config's `types { ... }`: extension to type.
static TYPES: std::sync::LazyLock<std::sync::RwLock<HashMap<String, String>>> = std::sync::LazyLock::new(Default::default);

pub fn set_types(t: &HashMap<String, String>) {
    if let Ok(mut m) = TYPES.write() {
        m.clone_from(t);
    }
}

fn builtin_type(ext: &str) -> Option<&'static str> {
    Some(match ext {
        "html" | "htm" | "shtml" => "text/html",
        "css" => "text/css",
        "xml" => "text/xml",
        "txt" => "text/plain",
        "md" => "text/markdown",
        "csv" => "text/csv",
        "js" | "mjs" => "application/javascript",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        "pdf" => "application/pdf",
        "zip" => "application/zip",
        "gz" | "tgz" => "application/gzip",
        "tar" => "application/x-tar",
        "rss" => "application/rss+xml",
        "atom" => "application/atom+xml",
        "gif" => "image/gif",
        "jpeg" | "jpg" => "image/jpeg",
        "png" => "image/png",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "svg" | "svgz" => "image/svg+xml",
        "ico" => "image/x-icon",
        "bmp" => "image/x-ms-bmp",
        "tif" | "tiff" => "image/tiff",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "eot" => "application/vnd.ms-fontobject",
        "mp4" | "m4v" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mpeg" | "mpg" => "video/mpeg",
        "ts" => "video/mp2t",
        "m3u8" => "application/vnd.apple.mpegurl",
        "mpd" => "application/dash+xml",
        "mp3" => "audio/mpeg",
        "ogg" | "oga" => "audio/ogg",
        "m4a" => "audio/x-m4a",
        "wav" => "audio/wav",
        "flac" => "audio/flac",
        "apk" => "application/vnd.android.package-archive",
        "bin" | "exe" | "dll" | "deb" | "dmg" | "iso" | "img" | "msi" => "application/octet-stream",
        _ => return None,
    })
}

/// A time as HTTP writes it: `Sun, 06 Nov 1994 08:49:37 GMT`.
pub fn http_date(t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    let (h, m, sec) = (rem / 3600, rem % 3600 / 60, rem % 60);
    let wd = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"][days.rem_euclid(7) as usize];
    // Days to a civil date (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if mo <= 2 { y + 1 } else { y };
    let mn = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][(mo - 1) as usize];
    format!("{wd}, {d:02} {mn} {y} {h:02}:{m:02}:{sec:02} GMT")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_paths_and_types() {
        assert_eq!(http_date(UNIX_EPOCH + Duration::from_secs(784111777)), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(path_of("/srv", "/a/b.html").unwrap(), PathBuf::from("/srv/a/b.html"));
        assert!(path_of("/srv", "/a/../../etc/passwd").is_none());
        // Decoded once, before: a second escape is a name, not a step up.
        assert_eq!(path_of("/srv", "/a/%2e%2e/x").unwrap(), PathBuf::from("/srv/a/%2e%2e/x"));
        assert_eq!(path_of("/srv", "/a b").unwrap(), PathBuf::from("/srv/a b"));
        // Bytes that are not UTF-8: the name's own, not U+FFFD.
        use std::os::unix::ffi::OsStrExt;
        assert_eq!(path_of("/srv", b"/x\xff").unwrap().as_os_str().as_bytes(), b"/srv/x\xff");
        assert!(path_of("/srv", b"/x\0").is_none());
        assert_eq!(type_of(Path::new("x.CSS"), ""), "text/css");
        let f = Files { alias: Some("/data/".into()), prefix: "/static/".into(), ..Default::default() };
        assert_eq!(f.locate("/static/x.js").unwrap(), PathBuf::from("/data/x.js"));
    }
}
