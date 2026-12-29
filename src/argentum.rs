//! argentum.conf — собственный формат конфига Argentum.
//!
//! Блоки в фигурных скобках, директива заканчивается переводом строки или `;`, `#` —
//! комментарий, кавычки `"..."` (с экранированием) и `'...'` (как есть), `%{ENV}` и
//! `%{ENV:-по умолчанию}` — переменные окружения, `\` в конце строки — перенос, `include` с
//! масками. Имена директив пишутся через `-` (можно и через `_`).
//!
//! Верхний уровень: протоколы и порты (`listen`, `http2`, `http3`, `http`), то, что впереди
//! (`proxy-protocol`, `trust`, `client-ip-header`), `group` (балансировка, проверки, sticky,
//! повторы, очередь), `site` с маршрутами `route`, `map`/`geo`/`split`, `mime`, `cache-zone`,
//! `stream` (TCP/UDP и разбор по SNI), а также любые настройки маршрутов — они становятся
//! значениями по умолчанию для всех сайтов. Всё собирается прямо во внутренний конфиг прокси:
//! неизвестная директива — ошибка, конфиг не запускается наполовину.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use regex::Regex;

use crate::config::{unix_socket, Access, AcmeHow, ClientAuth, ClientMode, Config, Encoding, Error, Flavor, Handle, Health, Lb, LimitConn, LimitReq, MatchSet, Matcher, Method, Net, Proxy, Respond, Routes, Site, Sticky, UnixListen, Upstream, UpstreamKind};
use crate::script::{Cond, Flag, Op};
use crate::sockets::{Addr, SniRoute, Socket};

// ---------------------------------------------------------------------------------------------
// Чтение: лексер, дерево, include.

#[derive(Debug, Clone)]
struct Dir {
    name: String,
    args: Vec<String>,
    block: Option<Vec<Dir>>,
    line: usize,
    file: String,
}

impl Dir {
    /// Имя директивы: в нижнем регистре, `_` как `-`.
    fn key(&self) -> String {
        self.name.to_ascii_lowercase().replace('_', "-")
    }
    fn arg(&self, i: usize) -> Option<&str> {
        self.args.get(i).map(String::as_str)
    }
    fn items(&self) -> &[Dir] {
        self.block.as_deref().unwrap_or(&[])
    }
}

fn fail<T>(d: &Dir, msg: impl Into<String>) -> Result<T, Error> {
    Err(Error { line: d.line, msg: format!("{}: {}: {}", d.file, d.name, msg.into()) })
}

fn at<T>(file: &str, line: usize, msg: impl Into<String>) -> Result<T, Error> {
    Err(Error { line, msg: format!("{file}: {}", msg.into()) })
}

#[derive(Debug, PartialEq)]
enum Tok {
    Word(String),
    Open,
    Close,
    End,
}

/// `%{NAME}` и `%{NAME:-по умолчанию}`.
fn env_value(spec: &str) -> String {
    let (name, def) = match spec.split_once(":-") {
        Some((n, d)) => (n, d),
        None => (spec, ""),
    };
    std::env::var(name.trim()).unwrap_or_else(|_| def.to_string())
}

#[allow(unused_assignments)]
fn lex(text: &str, file: &str) -> Result<Vec<(usize, Tok)>, Error> {
    let cs: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    let mut word = String::new();
    let mut in_word = false;
    // Скобки внутри слова (`${host}`, `a{2}` в регулярке) — часть слова.
    let mut depth = 0usize;
    macro_rules! flush {
        () => {
            if in_word {
                out.push((line, Tok::Word(std::mem::take(&mut word))));
                in_word = false;
                depth = 0;
            }
        };
    }
    while i < cs.len() {
        let c = cs[i];
        let next = cs.get(i + 1).copied();
        match c {
            '\n' => {
                flush!();
                out.push((line, Tok::End));
                line += 1;
                i += 1;
            }
            c if c.is_whitespace() => {
                flush!();
                i += 1;
            }
            ';' => {
                flush!();
                out.push((line, Tok::End));
                i += 1;
            }
            '#' if !in_word => {
                while i < cs.len() && cs[i] != '\n' {
                    i += 1;
                }
            }
            '{' if !in_word => {
                out.push((line, Tok::Open));
                i += 1;
            }
            '}' if !in_word || depth == 0 => {
                flush!();
                out.push((line, Tok::Close));
                i += 1;
            }
            '{' => {
                depth += 1;
                word.push(c);
                i += 1;
            }
            '}' => {
                depth -= 1;
                word.push(c);
                i += 1;
            }
            '%' if next == Some('{') => {
                let Some(end) = cs[i + 2..].iter().position(|&x| x == '}') else { return at(file, line, "%{ не закрыта") };
                let spec: String = cs[i + 2..i + 2 + end].iter().collect();
                word.push_str(&env_value(&spec));
                in_word = true;
                i += end + 3;
            }
            '"' => {
                in_word = true;
                i += 1;
                loop {
                    let Some(&q) = cs.get(i) else { return at(file, line, "кавычка \" не закрыта") };
                    match q {
                        '"' => {
                            i += 1;
                            break;
                        }
                        '\\' => {
                            match cs.get(i + 1) {
                                Some('n') => word.push('\n'),
                                Some('t') => word.push('\t'),
                                Some('r') => word.push('\r'),
                                Some(&e @ ('"' | '\\')) => word.push(e),
                                Some('\n') => line += 1,
                                Some(&e) => {
                                    word.push('\\');
                                    word.push(e);
                                }
                                None => {}
                            }
                            i += 2;
                        }
                        '%' if cs.get(i + 1) == Some(&'{') => {
                            let Some(end) = cs[i + 2..].iter().position(|&x| x == '}') else { return at(file, line, "%{ не закрыта") };
                            let spec: String = cs[i + 2..i + 2 + end].iter().collect();
                            word.push_str(&env_value(&spec));
                            i += end + 3;
                        }
                        q => {
                            if q == '\n' {
                                line += 1;
                            }
                            word.push(q);
                            i += 1;
                        }
                    }
                }
            }
            '\'' => {
                in_word = true;
                i += 1;
                loop {
                    let Some(&q) = cs.get(i) else { return at(file, line, "кавычка ' не закрыта") };
                    i += 1;
                    if q == '\'' {
                        break;
                    }
                    if q == '\n' {
                        line += 1;
                    }
                    word.push(q);
                }
            }
            '\\' => match next {
                // Перенос строки.
                Some('\n') => {
                    flush!();
                    line += 1;
                    i += 2;
                }
                Some(e @ (';' | '{' | '}' | '#' | '"' | '\'' | ' ')) => {
                    word.push(e);
                    in_word = true;
                    i += 2;
                }
                _ => {
                    word.push('\\');
                    in_word = true;
                    i += 1;
                }
            },
            c => {
                word.push(c);
                in_word = true;
                i += 1;
            }
        }
    }
    flush!();
    Ok(out)
}

fn tree(toks: &[(usize, Tok)], pos: &mut usize, file: &str, depth: usize) -> Result<Vec<Dir>, Error> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut start = 0;
    let make = |words: &mut Vec<String>, start: usize, block: Option<Vec<Dir>>| {
        let mut w = std::mem::take(words);
        let name = w.remove(0);
        Dir { name, args: w, block, line: start, file: file.to_string() }
    };
    while *pos < toks.len() {
        let (ln, t) = &toks[*pos];
        *pos += 1;
        match t {
            Tok::Word(w) => {
                if words.is_empty() {
                    start = *ln;
                }
                words.push(w.clone());
            }
            Tok::End => {
                if !words.is_empty() {
                    out.push(make(&mut words, start, None));
                }
            }
            Tok::Open => {
                if words.is_empty() {
                    return at(file, *ln, "`{` без директивы перед ней (ставьте `{` в конце строки директивы)");
                }
                let b = tree(toks, pos, file, depth + 1)?;
                out.push(make(&mut words, start, Some(b)));
            }
            Tok::Close => {
                if depth == 0 {
                    return at(file, *ln, "лишняя `}`");
                }
                if !words.is_empty() {
                    out.push(make(&mut words, start, None));
                }
                return Ok(out);
            }
        }
    }
    if depth > 0 {
        return at(file, toks.last().map(|t| t.0).unwrap_or(0), "`{` не закрыта");
    }
    if !words.is_empty() {
        out.push(make(&mut words, start, None));
    }
    Ok(out)
}

struct Reader {
    base: PathBuf,
    depth: usize,
}

impl Reader {
    fn text(&mut self, text: &str, file: &str) -> Result<Vec<Dir>, Error> {
        let toks = lex(text, file)?;
        let mut pos = 0;
        let t = tree(&toks, &mut pos, file, 0)?;
        self.expand(t)
    }

    fn expand(&mut self, dirs: Vec<Dir>) -> Result<Vec<Dir>, Error> {
        let mut out = Vec::new();
        for mut d in dirs {
            if d.key() == "include" {
                if d.args.is_empty() {
                    return fail(&d, "нужен файл или маска");
                }
                if self.depth > 16 {
                    return fail(&d, "слишком глубокая вложенность include");
                }
                for pat in d.args.clone() {
                    for f in self.files(&d, &pat)? {
                        let text = std::fs::read_to_string(&f).map_err(|e| Error { line: d.line, msg: format!("{}: include {}: {e}", d.file, f.display()) })?;
                        self.depth += 1;
                        let inner = self.text(&text, &f.display().to_string());
                        self.depth -= 1;
                        out.extend(inner?);
                    }
                }
                continue;
            }
            if let Some(b) = d.block.take() {
                d.block = Some(self.expand(b)?);
            }
            out.push(d);
        }
        Ok(out)
    }

    fn files(&self, d: &Dir, pat: &str) -> Result<Vec<PathBuf>, Error> {
        let p = if Path::new(pat).is_absolute() { PathBuf::from(pat) } else { self.base.join(pat) };
        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if !name.contains('*') {
            if !p.exists() {
                return fail(d, format!("{}: нет такого файла", p.display()));
            }
            return Ok(vec![p]);
        }
        let dir = p.parent().unwrap_or(Path::new("."));
        let mut out = Vec::new();
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                if crate::config::glob(&name, &n) && e.path().is_file() {
                    out.push(e.path());
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

// ---------------------------------------------------------------------------------------------
// Значения.

fn time_of(d: &Dir, v: &str) -> Result<Duration, Error> {
    crate::tuning::time(v, false).ok_or_else(|| Error { line: d.line, msg: format!("{}: {}: {v}: не время (5s, 500ms, 1m, 2h)", d.file, d.name) })
}

fn num_of<T: std::str::FromStr>(d: &Dir, v: &str) -> Result<T, Error> {
    v.parse().map_err(|_| Error { line: d.line, msg: format!("{}: {}: {v}: не число", d.file, d.name) })
}

fn size_of(d: &Dir, v: &str) -> Result<u64, Error> {
    if v == "0" || v == "off" || v == "unlimited" {
        return Ok(0);
    }
    crate::cache::size(v).ok_or_else(|| Error { line: d.line, msg: format!("{}: {}: {v}: не размер (512k, 10m, 1g)", d.file, d.name) })
}

/// Секунды: `30`, `30s`, `5m`, `12h`, `7d`, `2w`, `1M`, `1y` и суммы (`1h30m`).
fn secs_of(d: &Dir, v: &str) -> Result<u64, Error> {
    let bad = || Error { line: d.line, msg: format!("{}: {}: {v}: не время", d.file, d.name) };
    let mut total = 0u64;
    let mut n = String::new();
    let cs: Vec<char> = v.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let c = cs[i];
        if c.is_ascii_digit() {
            n.push(c);
            i += 1;
            continue;
        }
        let k: u64 = n.parse().map_err(|_| bad())?;
        n.clear();
        if c == 'm' && cs.get(i + 1) == Some(&'s') {
            total += k / 1000;
            i += 2;
            continue;
        }
        total += k * match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86400,
            'w' => 604_800,
            'M' => 2_592_000,
            'y' => 31_536_000,
            _ => return Err(bad()),
        };
        i += 1;
    }
    if !n.is_empty() {
        total += n.parse::<u64>().map_err(|_| bad())?;
    }
    Ok(total)
}

fn on_off(d: &Dir) -> Result<bool, Error> {
    match d.arg(0) {
        Some("on" | "yes" | "true") => Ok(true),
        Some("off" | "no" | "false") => Ok(false),
        _ => fail(d, "on или off"),
    }
}

fn status_of(d: &Dir, v: &str) -> Result<u16, Error> {
    match v.parse::<u16>() {
        Ok(c) if (100..=999).contains(&c) => Ok(c),
        _ => fail(d, format!("{v}: не код ответа")),
    }
}

/// Коды: `200`, `200-299`, `2xx`, через запятую.
fn statuses(d: &Dir, v: &str) -> Result<Vec<(u16, u16)>, Error> {
    let mut out = Vec::new();
    for part in v.split(',').filter(|p| !p.is_empty()) {
        if let Some(c) = part.strip_suffix("xx") {
            let c: u16 = num_of(d, c)?;
            out.push((c * 100, c * 100 + 99));
        } else {
            let (a, b) = part.split_once('-').unwrap_or((part, part));
            out.push((num_of(d, a)?, num_of(d, b)?));
        }
    }
    Ok(out)
}

fn nets(d: &Dir, args: &[String]) -> Result<Vec<Net>, Error> {
    let mut out = Vec::new();
    for a in args {
        match a.as_str() {
            "private" | "private-ranges" | "private_ranges" => {
                for n in ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"] {
                    out.push(Net::parse(n).expect("сеть"));
                }
            }
            n => out.push(Net::parse(n).ok_or_else(|| Error { line: d.line, msg: format!("{}: {}: {n}: не адрес и не сеть", d.file, d.name) })?),
        }
    }
    Ok(out)
}

/// Параметры директивы: `ключ значение`, `ключ=значение` и флаги без значения.
struct Opts<'a> {
    d: &'a Dir,
    a: &'a [String],
    i: usize,
    pending: Option<String>,
}

impl<'a> Opts<'a> {
    fn new(d: &'a Dir, a: &'a [String]) -> Opts<'a> {
        Opts { d, a, i: 0, pending: None }
    }

    fn next(&mut self) -> Option<String> {
        let t = self.a.get(self.i)?;
        self.i += 1;
        self.pending = None;
        if let Some((k, v)) = t.split_once('=') {
            if !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                self.pending = Some(v.to_string());
                return Some(k.to_ascii_lowercase().replace('_', "-"));
            }
        }
        Some(t.to_ascii_lowercase().replace('_', "-"))
    }

    fn val(&mut self, k: &str) -> Result<String, Error> {
        if let Some(v) = self.pending.take() {
            return Ok(v);
        }
        match self.a.get(self.i) {
            Some(v) => {
                self.i += 1;
                Ok(v.clone())
            }
            None => fail(self.d, format!("после `{k}` нужно значение")),
        }
    }

    /// Следующее слово, если оно не из списка ключей.
    fn peek_plain(&self, keys: &[&str]) -> Option<&'a String> {
        let t = self.a.get(self.i)?;
        let k = t.split('=').next().unwrap_or("").to_ascii_lowercase().replace('_', "-");
        if keys.contains(&k.as_str()) {
            None
        } else {
            Some(t)
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Переменные: известные проверяются при чтении.

const VARS: &[&str] = &[
    "remote_addr", "remote_port", "host", "http_host", "server_name", "scheme", "https", "request_uri", "uri", "document_uri", "args", "query_string", "is_args", "server_port", "server_addr",
    "proxy_host", "proxy_port", "proxy_add_x_forwarded_for", "connection_upgrade", "ssl_server_name", "proxy_protocol_addr", "proxy_protocol_port", "realip_remote_addr", "request_method",
    "server_protocol", "binary_remote_addr", "hostname", "msec", "request_id", "ssl_protocol", "ssl_cipher",
    "request_filename", "document_root", "realpath_root", "content_type", "content_length", "request_length", "time_iso8601", "time_local", "request_time", "pid", "nginx_version",
    "connection", "connection_requests", "status", "body_bytes_sent", "bytes_sent", "request", "remote_user", "limit_rate", "ssl_client_verify", "ssl_session_reused", "ssl_early_data",
    "upstream_addr", "upstream_status", "upstream_response_time", "upstream_connect_time", "upstream_header_time", "request_completion", "http2", "http3", "server_software", "fastcgi_script_name", "fastcgi_path_info", "php_path_info", "upstream_cache_status", "ssl_client_s_dn", "ssl_client_i_dn", "ssl_client_serial", "ssl_client_fingerprint", "ssl_client_cert", "ssl_client_raw_cert", "ssl_client_escaped_cert",
];

/// Имена `$переменных` в значении.
pub fn var_names(v: &str) -> Vec<String> {
    let b = v.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'$' {
            let (s, e) = if b.get(i + 1) == Some(&b'{') {
                let e = v[i + 2..].find('}').map(|x| i + 2 + x).unwrap_or(b.len());
                (i + 2, e)
            } else {
                let mut e = i + 1;
                while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') {
                    e += 1;
                }
                (i + 1, e)
            };
            if e > s {
                out.push(v[s..e].to_string());
            }
            i = e.max(i + 1);
        } else {
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Настройки, которые наследуются: верхний уровень → сайт → маршрут → вложенный маршрут.

#[derive(Debug, Clone, Default)]
struct Scope {
    cert: Option<(String, String)>,
    /// `tls letsencrypt` / `tls cloudflare [DOMAIN]`: Argentum's own certificate.
    acme: Option<(AcmeHow, Option<String>)>,
    tls_off: bool,
    client_auth: Option<ClientAuth>,
    client_from: Option<String>,
    compress: Option<Vec<Encoding>>,
    set_headers: Vec<(String, String)>,
    add_headers: Vec<(String, String)>,
    hide_headers: Vec<String>,
    access: Access,
    access_fresh: bool,
    auth: Option<Arc<crate::auth::Basic>>,
    auth_request: Option<String>,
    auth_set: Vec<(String, String)>,
    limit_req: Vec<LimitReq>,
    limit_conn: Vec<LimitConn>,
    max_body: Option<u64>,
    error_pages: Vec<(Vec<u16>, Option<u16>, String)>,
    errors_fresh: bool,
    mirrors: Vec<String>,
    mirrors_fresh: bool,
    subs: Vec<(String, String)>,
    subs_fresh: bool,
    sub_once: Option<bool>,
    sub_types: Vec<String>,
    cache: Option<Arc<crate::cache::Rule>>,
    root: Option<String>,
    index: Option<Vec<String>>,
    try_files: Vec<String>,
    browse: bool,
    expires: Option<i64>,
    no_etag: bool,
    default_type: String,
    params: Vec<(String, String, bool)>,
    no_default_params: bool,
    cgi_index: Option<String>,
    cgi_split: Option<Regex>,
    cgi_no_headers: bool,
    cgi_timeout: Option<Duration>,
    tls_insecure: Option<bool>,
    tls_name: Option<String>,
    retry_tries: Option<u32>,
    retry_status: Option<Vec<u16>>,
    retry_within: Option<Duration>,
}

impl Scope {
    /// Новый уровень: allow/deny, error-page, mirror, replace, заданные здесь, заменяют пришедшие сверху.
    fn level(&self) -> Scope {
        let mut s = self.clone();
        s.access_fresh = true;
        s.errors_fresh = true;
        s.mirrors_fresh = true;
        s.subs_fresh = true;
        s
    }

    fn files(&self, alias: Option<String>, prefix: &str) -> crate::files::Files {
        crate::files::Files {
            root: self.root.clone(),
            alias,
            index: self.index.clone().unwrap_or_else(|| vec!["index.html".into()]),
            try_files: self.try_files.clone(),
            autoindex: self.browse,
            default_type: if self.default_type.is_empty() { "application/octet-stream".into() } else { self.default_type.clone() },
            prefix: prefix.to_string(),
            expires: self.expires,
            no_etag: self.no_etag,
        }
    }
}

/// Группа серверов: `group NAME { ... }` или блок `proxy ... { ... }`.
#[derive(Debug, Clone, Default)]
struct Group {
    servers: Vec<Upstream>,
    /// Имя TLS задано у самого сервера.
    own_sni: Vec<bool>,
    max_fails_set: Vec<bool>,
    lb: Lb,
    tls_name: Option<String>,
    insecure: Option<bool>,
    send_proxy: u8,
    max_fails: Option<u32>,
    fail_timeout: Option<Duration>,
    max_conns: Option<u32>,
}

/// Порты, которые называют `listen`.
#[derive(Debug, Default)]
struct Ports {
    tls: Vec<(u16, bool)>,
    quic: Vec<(u16, bool)>,
    pp: Vec<u16>,
    /// Ports of `pp` where the header may be missing (`proxy-protocol optional`).
    pp_optional: Vec<u16>,
    plain: Vec<(u16, bool)>,
    h3_all: bool,
}

struct Listen {
    /// Where it is written, for messages.
    line: usize,
    file: String,
    unix: Option<UnixListen>,
    port: u16,
    plain: bool,
    quic: bool,
    /// `quic-only`: UDP alone, no TCP socket on the port.
    quic_only: bool,
    pp: bool,
    /// `proxy-protocol optional`: upstream's way, the header taken if it is there.
    pp_optional: bool,
    local: bool,
}

impl Listen {
    /// The port's PROXY protocol mark, for plain and TLS ports alike.
    fn mark_pp(&self, ports: &mut Ports) {
        if self.pp && !ports.pp.contains(&self.port) {
            ports.pp.push(self.port);
        }
        if self.pp && self.pp_optional && !ports.pp_optional.contains(&self.port) {
            ports.pp_optional.push(self.port);
        }
    }
}

/// Маршрут после чтения.
struct Loc {
    rank: u8,
    len: usize,
    extra: bool,
    index: usize,
    order: usize,
    matcher: Option<MatchSet>,
    named: Option<String>,
    proxy: Proxy,
    compress: Option<Vec<Encoding>>,
}

/// Что сказано в теле сайта или маршрута.
#[derive(Default)]
struct Body<'a> {
    scope: Scope,
    script: Vec<Op>,
    routes: Vec<&'a Dir>,
    pass: Option<(&'a Dir, bool)>,
    gateway: Option<(&'a Dir, crate::cgi::Kind, bool)>,
    respond: Option<Respond>,
    alias: Option<String>,
    files: bool,
    internal: bool,
    methods: Option<(Vec<String>, Access)>,
    health: Option<Health>,
    matchers: Vec<Matcher>,
    listens: Vec<Listen>,
    http: Option<Vec<u16>>,
}

#[derive(Default)]
struct P {
    used: Vec<(String, usize, String)>,
    made: HashSet<String>,
    groups: HashMap<String, Group>,
    caches: Vec<crate::cache::ZoneConf>,
    caches_used: Vec<(String, usize, String)>,
    counts: Vec<crate::counts::Limits>,
}

/// Директивы маршрута, которые не наследуются (обработчики).
const HANDLERS: &[&str] = &["proxy", "grpc", "fastcgi", "php", "scgi", "uwsgi", "respond", "redirect", "files", "alias", "internal", "methods", "check", "route", "match"];

impl P {
    fn vars(&mut self, d: &Dir, v: &str) {
        for n in var_names(v) {
            self.used.push((n, d.line, d.file.clone()));
        }
    }

    fn made(&mut self, n: &str) {
        self.made.insert(n.trim_start_matches('$').to_string());
    }

    fn made_by(&mut self, re: &Regex) {
        for n in re.capture_names().flatten() {
            self.made.insert(n.to_string());
        }
    }

    fn vars_checked(&self) -> Result<(), Error> {
        for (n, line, file) in &self.used {
            let known = VARS.contains(&n.as_str())
                || n.bytes().all(|b| b.is_ascii_digit())
                || ["http_", "arg_", "cookie_", "sent_http_", "upstream_http_", "sent_trailer_", "upstream_trailer_"].iter().any(|p| n.starts_with(p))
                || self.made.contains(n);
            if !known {
                return Err(Error { line: *line, msg: format!("{file}: неизвестная переменная ${n}") });
            }
        }
        Ok(())
    }

    fn regex(&mut self, d: &Dir, pat: &str, ci: bool) -> Result<Regex, Error> {
        let re = crate::script::regex(pat, ci).map_err(|e| Error { line: d.line, msg: format!("{}: {}: {e}", d.file, d.name) })?;
        self.made_by(&re);
        Ok(re)
    }

    // -----------------------------------------------------------------------------------------
    // Наследуемые настройки.

    fn scope(&mut self, d: &Dir, s: &mut Scope) -> Result<bool, Error> {
        let a = &d.args;
        match d.key().as_str() {
            "tls" => match a.as_slice() {
                [x] if x == "off" => {
                    s.tls_off = true;
                    s.cert = None;
                    s.acme = None;
                }
                // Свой сертификат Argentum: Let's Encrypt по HTTP-01 (порт 80).
                [x] if x == "letsencrypt" || x == "acme" => {
                    s.acme = Some((AcmeHow::Http, None));
                    s.cert = None;
                    s.tls_off = false;
                }
                // Через Cloudflare (DNS-01): и wildcard. С доменом — `ДОМЕН` и `*.ДОМЕН`.
                [x] | [x, _] if x == "cloudflare" => {
                    let dom = a.get(1).map(|v| v.trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase());
                    if let Some(v) = &dom {
                        if !acme_name(v) {
                            return fail(d, format!("{v}: домен для сертификата (example.com)"));
                        }
                    }
                    s.acme = Some((AcmeHow::Cloudflare, dom));
                    s.cert = None;
                    s.tls_off = false;
                }
                [c] => {
                    // Один PEM, где и сертификат, и ключ.
                    s.cert = Some((c.clone(), c.clone()));
                    s.acme = None;
                    s.tls_off = false;
                }
                [c, k] => {
                    s.cert = Some((c.clone(), k.clone()));
                    s.acme = None;
                    s.tls_off = false;
                }
                _ => return fail(d, "файл сертификата и файл ключа (или один PEM), letsencrypt, cloudflare [ДОМЕН] либо off"),
            },
            "client-ca" | "client-cert" => {
                let mut ca = None;
                let mut mode = ClientMode::Required;
                for x in a {
                    match x.as_str() {
                        "off" => {
                            s.client_auth = None;
                            return Ok(true);
                        }
                        "required" | "on" => mode = ClientMode::Required,
                        "optional" => mode = ClientMode::Optional,
                        "optional-no-ca" | "optional_no_ca" | "any" => mode = ClientMode::OptionalNoCa,
                        f => ca = Some(f.to_string()),
                    }
                }
                if ca.is_none() && mode != ClientMode::OptionalNoCa {
                    return fail(d, "нужен файл CA (или optional-no-ca)");
                }
                s.client_auth = Some(ClientAuth { ca, mode });
            }
            "client-ip-from" => {
                let Some(h) = d.arg(0) else { return fail(d, "заголовок или off") };
                s.client_from = if h == "off" { None } else { Some(h.to_ascii_lowercase()) };
            }
            "compress" | "gzip" | "encode" => {
                let mut encs = Vec::new();
                for x in a {
                    match x.as_str() {
                        "on" | "all" => encs = vec![Encoding::Zstd, Encoding::Gzip],
                        "off" => {
                            s.compress = Some(Vec::new());
                            return Ok(true);
                        }
                        "zstd" => encs.push(Encoding::Zstd),
                        "gzip" | "deflate" => encs.push(Encoding::Gzip),
                        o => return fail(d, format!("{o}: zstd, gzip, on или off")),
                    }
                }
                if encs.is_empty() {
                    encs = if d.key() == "gzip" { vec![Encoding::Gzip] } else { vec![Encoding::Zstd, Encoding::Gzip] };
                }
                s.compress = Some(encs);
            }
            "header" => match a.as_slice() {
                [n] if n.starts_with('-') => s.hide_headers.push(n[1..].to_ascii_lowercase()),
                [n, v] | [n, v, _] => {
                    if let Some(x) = a.get(2) {
                        if x != "always" {
                            return fail(d, "имя, значение и, если нужно, always");
                        }
                    }
                    self.vars(d, v);
                    s.add_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(n));
                    s.add_headers.push((n.clone(), v.clone()));
                }
                _ => return fail(d, "`header Имя значение` или `header -Имя`"),
            },
            "request-header" | "header-up" => match a.as_slice() {
                [n] if n.starts_with('-') => {
                    s.set_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(&n[1..]));
                    s.set_headers.push((n[1..].to_string(), String::new()));
                }
                [n, v] => {
                    self.vars(d, v);
                    s.set_headers.retain(|(k, _)| !k.eq_ignore_ascii_case(n));
                    s.set_headers.push((n.clone(), v.clone()));
                }
                _ => return fail(d, "`request-header Имя значение` или `request-header -Имя`"),
            },
            "allow" | "deny" => {
                if a.is_empty() {
                    return fail(d, "адрес, сеть или all");
                }
                if s.access_fresh {
                    s.access.clear();
                    s.access_fresh = false;
                }
                for x in a {
                    let net = match x.as_str() {
                        "all" => None,
                        "unix:" | "unix" => Some(Net { addr: std::net::IpAddr::from([0u8; 16]), bits: 255 }),
                        n => Some(Net::parse(n).ok_or_else(|| Error { line: d.line, msg: format!("{}: {}: {n}: не сеть", d.file, d.name) })?),
                    };
                    s.access.push((d.key() == "allow", net));
                }
            }
            "basic-auth" => {
                match a.as_slice() {
                    [x] if x == "off" => s.auth = None,
                    [realm, file] if d.block.is_none() => {
                        let b = crate::auth::Basic::file(realm.clone(), file).map_err(|e| Error { line: d.line, msg: format!("{}: basic-auth: {e}", d.file) })?;
                        s.auth = Some(Arc::new(b));
                    }
                    [realm] if d.block.is_some() => {
                        let mut users = HashMap::new();
                        for u in d.items() {
                            let Some(h) = u.arg(0) else { return fail(u, "пользователь и хеш пароля") };
                            users.insert(u.name.clone(), h.to_string());
                        }
                        s.auth = Some(Arc::new(crate::auth::Basic::new(realm.clone(), users)));
                    }
                    _ => return fail(d, "`basic-auth \"Realm\" /файл/htpasswd`, `basic-auth \"Realm\" { user хеш }` или off"),
                }
            }
            "auth-request" => {
                let Some(u) = d.arg(0) else { return fail(d, "URI или off") };
                s.auth_request = if u == "off" { None } else { Some(u.to_string()) };
            }
            "auth-set" => {
                let (Some(v), Some(t)) = (d.arg(0), d.arg(1)) else { return fail(d, "$переменная и значение") };
                let Some(v) = v.strip_prefix('$') else { return fail(d, format!("{v}: не $переменная")) };
                self.made(v);
                self.vars(d, t);
                s.auth_set.push((v.to_string(), t.to_string()));
            }
            "rate-limit" => {
                if d.arg(0) == Some("off") {
                    s.limit_req.clear();
                    return Ok(true);
                }
                let Some(r) = d.arg(0) else { return fail(d, "скорость: 10/s, 600/m") };
                let r = r.replace("r/", "/");
                let (n, per) = r.split_once('/').ok_or_else(|| Error { line: d.line, msg: format!("{}: rate-limit: {r}: N/s или N/m", d.file) })?;
                let n: f64 = num_of(d, n)?;
                let rate = match per {
                    "s" | "sec" => n,
                    "m" | "min" => n / 60.0,
                    "h" => n / 3600.0,
                    _ => return fail(d, format!("{r}: N/s, N/m или N/h")),
                };
                let mut l = LimitReq { zone: format!("argentum:{}:{}", d.file, d.line), key: "$binary_remote_addr".into(), rate, burst: 0, delay: Some(0), status: 429, dry_run: false };
                let mut o = Opts::new(d, &a[1..]);
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "burst" => l.burst = num_of(d, &o.val(&k)?)?,
                        "delay" => l.delay = Some(num_of(d, &o.val(&k)?)?),
                        "nodelay" => l.delay = None,
                        "key" | "by" => l.key = o.val(&k)?,
                        "zone" => l.zone = o.val(&k)?,
                        "status" => l.status = status_of(d, &o.val(&k)?)?,
                        "dry-run" => l.dry_run = true,
                        other => return fail(d, format!("{other}: burst, delay, nodelay, key, zone, status, dry-run")),
                    }
                }
                self.vars(d, &l.key.clone());
                s.limit_req.retain(|x| x.zone != l.zone);
                s.limit_req.push(l);
            }
            "conn-limit" => {
                if d.arg(0) == Some("off") {
                    s.limit_conn.clear();
                    return Ok(true);
                }
                let Some(n) = d.arg(0) else { return fail(d, "число запросов сразу") };
                let mut l = LimitConn { zone: format!("argentum:{}:{}", d.file, d.line), key: "$binary_remote_addr".into(), max: num_of(d, n)?, status: 503, dry_run: false };
                let mut o = Opts::new(d, &a[1..]);
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "key" | "by" => l.key = o.val(&k)?,
                        "zone" => l.zone = o.val(&k)?,
                        "status" => l.status = status_of(d, &o.val(&k)?)?,
                        "dry-run" => l.dry_run = true,
                        other => return fail(d, format!("{other}: key, zone, status, dry-run")),
                    }
                }
                self.vars(d, &l.key.clone());
                s.limit_conn.retain(|x| x.zone != l.zone);
                s.limit_conn.push(l);
            }
            "max-body" => s.max_body = Some(size_of(d, d.arg(0).unwrap_or(""))?),
            "error-page" => {
                if d.arg(0) == Some("off") {
                    s.error_pages.clear();
                    return Ok(true);
                }
                if a.len() < 2 {
                    return fail(d, "коды и куда: `error-page 404 500 /err.html`, `error-page 404 =200 @fallback`");
                }
                let mut codes = Vec::new();
                let mut i = 0;
                while i < a.len() - 1 && a[i].bytes().all(|b| b.is_ascii_digit()) {
                    codes.push(status_of(d, &a[i])?);
                    i += 1;
                }
                let mut to_code = None;
                if i < a.len() - 1 && a[i].starts_with('=') {
                    to_code = if a[i].len() > 1 { Some(status_of(d, &a[i][1..])?) } else { Some(0) };
                    i += 1;
                }
                if i != a.len() - 1 || codes.is_empty() {
                    return fail(d, "коды, необязательный =код и URI");
                }
                self.vars(d, &a[i]);
                if s.errors_fresh {
                    s.error_pages.clear();
                    s.errors_fresh = false;
                }
                s.error_pages.push((codes, to_code, a[i].clone()));
            }
            "mirror" => {
                let Some(u) = d.arg(0) else { return fail(d, "URI или off") };
                if s.mirrors_fresh {
                    s.mirrors.clear();
                    s.mirrors_fresh = false;
                }
                if u != "off" {
                    s.mirrors.push(u.to_string());
                }
            }
            "replace" => {
                if d.arg(0) == Some("off") {
                    s.subs.clear();
                    return Ok(true);
                }
                let (Some(f), Some(t)) = (d.arg(0), d.arg(1)) else { return fail(d, "что заменить и на что") };
                self.vars(d, t);
                if s.subs_fresh {
                    s.subs.clear();
                    s.subs_fresh = false;
                }
                s.subs.push((f.to_string(), t.to_string()));
                for x in &a[2..] {
                    match x.as_str() {
                        "once" => s.sub_once = Some(true),
                        "all" => s.sub_once = Some(false),
                        _ => return fail(d, format!("{x}: once или all")),
                    }
                }
            }
            "replace-once" => s.sub_once = Some(on_off(d)?),
            "replace-types" => s.sub_types = a.clone(),
            "cache" => self.cache(d, s)?,
            "root" => {
                let Some(r) = d.arg(0) else { return fail(d, "папка") };
                self.vars(d, r);
                s.root = Some(r.trim_end_matches('/').to_string());
            }
            "index" => {
                for x in a {
                    self.vars(d, x);
                }
                s.index = Some(a.clone());
            }
            "try" | "try-files" => {
                if a.is_empty() {
                    return fail(d, "файлы и запасной URI (`try $uri $uri/ /index.html`)");
                }
                for x in a {
                    self.vars(d, x);
                }
                s.try_files = if a.len() == 1 && a[0] == "off" { Vec::new() } else { a.clone() };
            }
            "browse" | "autoindex" => s.browse = if a.is_empty() { true } else { on_off(d)? },
            "etag" => s.no_etag = !on_off(d)?,
            "default-type" => s.default_type = d.arg(0).unwrap_or("").to_string(),
            "expires" => {
                s.expires = match d.arg(0) {
                    Some("off") => None,
                    Some("epoch" | "no-cache") => Some(-1),
                    Some("max") => Some(315_360_000),
                    Some(v) => match v.strip_prefix('-') {
                        Some(_) => Some(-1),
                        None => Some(secs_of(d, v.strip_prefix('+').unwrap_or(v))? as i64),
                    },
                    None => return fail(d, "время, max, epoch или off"),
                };
            }
            "param" => {
                let (Some(k), Some(v)) = (d.arg(0), d.arg(1)) else { return fail(d, "имя и значение") };
                self.vars(d, v);
                let ne = match d.arg(2) {
                    None => false,
                    Some("if-not-empty" | "if_not_empty") => true,
                    Some(x) => return fail(d, format!("{x}: только if-not-empty")),
                };
                s.params.retain(|p| p.0 != k);
                s.params.push((k.to_string(), v.to_string(), ne));
            }
            "params" => match d.arg(0) {
                Some("off" | "none") => s.no_default_params = true,
                Some("default" | "on") => s.no_default_params = false,
                _ => return fail(d, "default или off"),
            },
            "cgi-index" => s.cgi_index = d.arg(0).map(str::to_string),
            "split-path" => {
                let Some(r) = d.arg(0) else { return fail(d, "регулярка с двумя группами: скрипт и PATH_INFO") };
                let re = Regex::new(r).map_err(|e| Error { line: d.line, msg: format!("{}: split-path: {e}", d.file) })?;
                if re.captures_len() < 3 {
                    return fail(d, "нужны две группы: скрипт и PATH_INFO");
                }
                s.cgi_split = Some(re);
            }
            "cgi-headers" => s.cgi_no_headers = !on_off(d)?,
            "cgi-timeout" => s.cgi_timeout = Some(time_of(d, d.arg(0).unwrap_or(""))?),
            "tls-verify" => s.tls_insecure = Some(!on_off(d)?),
            "tls-name" => {
                let Some(n) = d.arg(0) else { return fail(d, "имя") };
                s.tls_name = Some(n.to_string());
            }
            "retry" => {
                let (tries, status, within) = retry_of(d)?;
                if tries.is_some() {
                    s.retry_tries = tries;
                }
                if status.is_some() {
                    s.retry_status = status;
                }
                if within.is_some() {
                    s.retry_within = within;
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// `cache ZONE [key K] [valid КОДЫ ВРЕМЯ]... [methods ...] [bypass ...] [no-store ...]
    /// [stale ...] [ignore ...] [max-body S]`, то же блоком; `cache off`.
    fn cache(&mut self, d: &Dir, s: &mut Scope) -> Result<(), Error> {
        let Some(zone) = d.arg(0) else { return fail(d, "зона (cache-zone) или off") };
        if zone == "off" {
            s.cache = None;
            return Ok(());
        }
        self.caches_used.push((zone.to_string(), d.line, d.file.clone()));
        let mut r = crate::cache::Rule { zone: zone.to_string(), key: "$scheme$proxy_host$request_uri".into(), valid: Vec::new(), methods: vec!["GET".into(), "HEAD".into()], bypass: Vec::new(), no_cache: Vec::new(), use_stale: Vec::new(), ignore: Vec::new(), max_body: 64 << 20 };
        // Строка и строки блока — одним списком «ключ значения...».
        let mut lines: Vec<(Dir, Vec<String>)> = Vec::new();
        {
            let mut cur: Option<Vec<String>> = None;
            for x in &a_rest(d) {
                if ["key", "valid", "methods", "bypass", "no-store", "no-cache", "stale", "use-stale", "ignore", "max-body"].contains(&x.as_str()) {
                    if let Some(c) = cur.take() {
                        lines.push((d.clone(), c));
                    }
                    cur = Some(vec![x.clone()]);
                } else {
                    match &mut cur {
                        Some(c) => c.push(x.clone()),
                        None => return fail(d, format!("{x}: key, valid, methods, bypass, no-store, stale, ignore, max-body")),
                    }
                }
            }
            if let Some(c) = cur {
                lines.push((d.clone(), c));
            }
            for x in d.items() {
                let mut w = vec![x.key()];
                w.extend(x.args.iter().cloned());
                lines.push((x.clone(), w));
            }
        }
        for (x, w) in lines {
            let v = &w[1..];
            match w[0].as_str() {
                "key" => {
                    let Some(k) = v.first() else { return fail(&x, "key: значение") };
                    self.vars(&x, k);
                    r.key = k.clone();
                }
                "valid" => {
                    let Some((t, codes)) = v.split_last() else { return fail(&x, "valid: коды и время") };
                    let secs = secs_of(&x, t)?;
                    let mut cs = Vec::new();
                    for c in codes {
                        cs.push(if c == "any" { 0 } else { status_of(&x, c)? });
                    }
                    r.valid.push((cs, secs));
                }
                "methods" => r.methods = v.iter().map(|m| m.to_ascii_uppercase()).collect(),
                "bypass" => {
                    for y in v {
                        self.vars(&x, y);
                    }
                    r.bypass = v.to_vec();
                }
                "no-store" | "no-cache" => {
                    for y in v {
                        self.vars(&x, y);
                    }
                    r.no_cache = v.to_vec();
                }
                "stale" | "use-stale" => r.use_stale = v.iter().map(|y| y.replace('-', "_")).filter(|y| y != "off").collect(),
                "ignore" => r.ignore = v.to_vec(),
                "max-body" => r.max_body = size_of(&x, v.first().map(String::as_str).unwrap_or(""))?,
                k => return fail(&x, format!("{k}: key, valid, methods, bypass, no-store, stale, ignore, max-body")),
            }
        }
        s.cache = Some(Arc::new(r));
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // Скрипт: set, count, if, rewrite, return, break — по порядку.

    fn script_op(&mut self, d: &Dir) -> Result<Option<Op>, Error> {
        Ok(Some(match d.key().as_str() {
            "set" => {
                let (Some(n), Some(v)) = (d.arg(0), d.arg(1)) else { return fail(d, "$имя и значение") };
                let Some(n) = n.strip_prefix('$') else { return fail(d, format!("{n}: не $переменная")) };
                self.vars(d, v);
                self.made(n);
                Op::Set(n.to_string(), v.to_string())
            }
            "break" => Op::Break,
            "count" => {
                let Some(v) = d.arg(0) else { return fail(d, "значение, по которому считать: $переменная") };
                self.vars(d, v);
                let mut l = crate::counts::Limits { table: crate::counts::table(v), max: crate::counts::DEFAULT_MAX, idle: None };
                let mut o = Opts::new(d, &d.args[1..]);
                while let Some(k) = o.next() {
                    let x = o.val(&k)?;
                    match k.as_str() {
                        "max" => l.max = num_of(d, &x)?,
                        "idle" => l.idle = Some(time_of(d, &x)?),
                        other => return fail(d, format!("{other}: max или idle")),
                    }
                }
                if !(1..=crate::counts::MAX_MAX).contains(&l.max) {
                    return fail(d, format!("max: от 1 до {}", crate::counts::MAX_MAX));
                }
                if l.idle.is_some_and(|t| t.as_millis() == 0) {
                    return fail(d, "idle: от 1ms");
                }
                let table = l.table.clone();
                match self.counts.iter().find(|x| Arc::ptr_eq(&x.table, &table)) {
                    Some(x) if (x.max, x.idle) != (l.max, l.idle) => return fail(d, format!("{v}: уже считается с другими max или idle")),
                    Some(_) => {}
                    None => self.counts.push(l),
                }
                Op::Count(v.to_string(), table)
            }
            "return" => Op::Return(self.respond_of(d, false)?),
            "rewrite" => {
                let (Some(re), Some(to)) = (d.arg(0), d.arg(1)) else { return fail(d, "регулярка и замена") };
                let re = self.regex(d, re, false)?;
                self.vars(d, to);
                let flag = match d.arg(2) {
                    None => Flag::None,
                    Some("last") => Flag::Last,
                    Some("break") => Flag::Break,
                    Some("redirect") => Flag::Redirect(302),
                    Some("permanent") => Flag::Redirect(301),
                    Some(f) => return fail(d, format!("{f}: last, break, redirect или permanent")),
                };
                Op::Rewrite { re, to: to.to_string(), flag }
            }
            "if" => {
                let mut a: Vec<String> = d.args.clone();
                if let Some(f) = a.first_mut() {
                    *f = f.strip_prefix('(').unwrap_or(f).to_string();
                }
                if let Some(l) = a.last_mut() {
                    *l = l.strip_suffix(')').unwrap_or(l).to_string();
                }
                a.retain(|x| !x.is_empty());
                let cond = match a.as_slice() {
                    [v] if v.starts_with('!') && v.len() > 1 && !v.starts_with("!-") => {
                        self.vars(d, &v[1..]);
                        Cond::Eq(v[1..].to_string(), String::new(), true)
                    }
                    [v] => {
                        self.vars(d, v);
                        Cond::True(v.clone())
                    }
                    [op, path] if op.trim_start_matches('!').starts_with('-') => {
                        let want = !op.starts_with('!');
                        let k = op.trim_start_matches('!').trim_start_matches('-');
                        if !matches!(k, "f" | "d" | "e" | "x") {
                            return fail(d, format!("{op}: -f, -d, -e или -x"));
                        }
                        self.vars(d, path);
                        Cond::File(path.clone(), k.chars().next().unwrap_or('e'), want)
                    }
                    [v, op, val] => {
                        self.vars(d, v);
                        match op.as_str() {
                            "=" | "==" | "!=" => {
                                self.vars(d, val);
                                Cond::Eq(v.clone(), val.clone(), op != "!=")
                            }
                            "~" | "~*" | "!~" | "!~*" => {
                                let re = self.regex(d, val, op.ends_with('*'))?;
                                Cond::Re(v.clone(), re, !op.starts_with('!'))
                            }
                            o => return fail(d, format!("{o}: =, !=, ~, ~*, !~ или !~*")),
                        }
                    }
                    _ => return fail(d, "условие: `$v`, `!$v`, `$v = x`, `$v != x`, `$v ~ рег`, `-f $путь`"),
                };
                let mut body = Vec::new();
                for x in d.items() {
                    match self.script_op(x)? {
                        Some(op) => body.push(op),
                        None => return fail(x, "внутри if: set, count, rewrite, return, break и if"),
                    }
                }
                Op::If(cond, body)
            }
            _ => return Ok(None),
        }))
    }

    /// `respond КОД [ТЕКСТ]`, `respond ТЕКСТ`, `return URL`; `redirect [КОД|permanent] URL`.
    fn respond_of(&mut self, d: &Dir, redirect: bool) -> Result<Respond, Error> {
        let a = &d.args;
        let r = if redirect {
            match a.as_slice() {
                [u] => Respond { code: 302, text: u.clone() },
                [c, u] if c == "permanent" => Respond { code: 301, text: u.clone() },
                [c, u] if c == "temporary" => Respond { code: 302, text: u.clone() },
                [c, u] => Respond { code: status_of(d, c)?, text: u.clone() },
                _ => return fail(d, "[код] URL"),
            }
        } else {
            match a.as_slice() {
                [] => Respond { code: 200, text: String::new() },
                [x] if x.contains("://") || x.starts_with('$') => Respond { code: 302, text: x.clone() },
                [x] if x.bytes().all(|b| b.is_ascii_digit()) => Respond { code: status_of(d, x)?, text: String::new() },
                [x] => Respond { code: 200, text: x.clone() },
                [c, t] => Respond { code: status_of(d, c)?, text: t.clone() },
                _ => return fail(d, "код и текст (или URL для 3xx)"),
            }
        };
        self.vars(d, &r.text);
        Ok(r)
    }

    // -----------------------------------------------------------------------------------------
    // Группы и адреса.

    /// Адрес сервера: `[схема://]хост[:порт][/uri]`, `unix:/путь`, `/путь`, `@имя`.
    fn target(&mut self, d: &Dir, t: &str, grpc: bool) -> Result<(Upstream, Option<String>), Error> {
        if t.contains('$') {
            return fail(d, format!("{t}: переменные в адресе не поддерживаются"));
        }
        let (scheme, rest) = match t.split_once("://") {
            Some((s, r)) => (s.to_ascii_lowercase(), r),
            None => (String::new(), t),
        };
        let kind = match (scheme.as_str(), grpc) {
            ("", false) | ("http", _) => UpstreamKind::H1,
            ("", true) | ("h2c", _) | ("grpc", _) => UpstreamKind::H2c,
            ("https", _) => UpstreamKind::H1Tls,
            ("h2", _) | ("grpcs", _) | ("h2s", _) => UpstreamKind::H2Tls,
            (s, _) => return fail(d, format!("{s}://: схемы http, https, h2c, h2, grpc, grpcs")),
        };
        let tls = matches!(kind, UpstreamKind::H1Tls | UpstreamKind::H2Tls);
        // Unix: unix:/путь[:/uri], /путь (и /путь,0666 Xray), @имя.
        if rest.starts_with("unix:") || rest.starts_with("unix/") || rest.starts_with('/') || rest.starts_with('@') {
            let body = rest.strip_prefix("unix:").or_else(|| rest.strip_prefix("unix/")).unwrap_or(rest);
            let (path, uri) = match body.find(":/") {
                Some(i) => (&body[..i], Some(body[i + 1..].to_string())),
                None => (body.trim_end_matches(':'), None),
            };
            let Some(addr) = unix_socket(path) else { return fail(d, format!("{path}: не путь к сокету")) };
            return Ok((Upstream { kind, sni: tls.then(|| "localhost".to_string()), addr, ..Default::default() }, uri));
        }
        let (hostport, uri) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(rest[i..].to_string())),
            None => (rest, None),
        };
        if hostport.is_empty() {
            return fail(d, format!("{t}: нет адреса"));
        }
        let has_port = hostport.rsplit_once(':').is_some_and(|(h, p)| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && (!h.contains(':') || h.ends_with(']')));
        let addr = if has_port {
            hostport.to_string()
        } else if hostport.bytes().all(|b| b.is_ascii_digit()) {
            format!("127.0.0.1:{hostport}")
        } else {
            format!("{hostport}:{}", if tls { 443 } else { 80 })
        };
        let host = addr.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']']).to_string()).unwrap_or_default();
        Ok((Upstream { kind, sni: tls.then_some(host), addr, ..Default::default() }, uri))
    }

    /// Строка группы (в `group` и в блоке `proxy`). true: понята.
    fn group_line(&mut self, x: &Dir, g: &mut Group, grpc: bool) -> Result<bool, Error> {
        let a = &x.args;
        match x.key().as_str() {
            "server" | "to" => {
                let Some(addr) = x.arg(0) else { return fail(x, "адрес") };
                let (mut u, _) = self.target(x, addr, grpc)?;
                u.opts.max_fails = u32::MAX;
                let mut own_sni = false;
                let mut o = Opts::new(x, &a[1..]);
                // `to A B C` — несколько адресов, без параметров.
                if x.key() == "to" {
                    let mut list = vec![u];
                    for t in &a[1..] {
                        let (mut v, _) = self.target(x, t, grpc)?;
                        v.opts.max_fails = u32::MAX;
                        list.push(v);
                    }
                    for v in list {
                        g.servers.push(v);
                        g.own_sni.push(false);
                        g.max_fails_set.push(false);
                    }
                    return Ok(true);
                }
                let mut mf_set = false;
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "weight" => u.opts.weight = num_of::<u32>(x, &o.val(&k)?)?.max(1),
                        "max-fails" => {
                            u.opts.max_fails = num_of(x, &o.val(&k)?)?;
                            mf_set = true;
                        }
                        "fail-timeout" => u.opts.fail_timeout = time_of(x, &o.val(&k)?)?,
                        "max-conns" | "maxconn" => u.opts.max_conns = num_of(x, &o.val(&k)?)?,
                        "slow-start" | "slowstart" => u.opts.slow_start = time_of(x, &o.val(&k)?)?,
                        "backup" => u.opts.backup = true,
                        "down" | "disabled" => u.opts.down = true,
                        "route" | "cookie" => u.opts.route = Some(o.val(&k)?),
                        "send-proxy" => {
                            u.proxy_protocol = match o.peek_plain(&[]).map(String::as_str) {
                                Some("v1" | "1") => {
                                    o.val(&k)?;
                                    1
                                }
                                Some("v2" | "2") => {
                                    o.val(&k)?;
                                    2
                                }
                                _ => 1,
                            }
                        }
                        "send-proxy-v2" => u.proxy_protocol = 2,
                        "tls-name" | "sni" => {
                            u.sni = Some(o.val(&k)?);
                            own_sni = true;
                        }
                        "insecure" => u.insecure = true,
                        "tls" => {
                            u.kind = match u.kind {
                                UpstreamKind::H1 => UpstreamKind::H1Tls,
                                UpstreamKind::H2c => UpstreamKind::H2Tls,
                                k => k,
                            };
                            if u.sni.is_none() {
                                u.sni = Some(u.addr.rsplit_once(':').map(|(h, _)| h.trim_matches(['[', ']']).to_string()).unwrap_or_else(|| "localhost".into()));
                            }
                        }
                        "h2" => {
                            u.kind = match u.kind {
                                UpstreamKind::H1 => UpstreamKind::H2c,
                                UpstreamKind::H1Tls => UpstreamKind::H2Tls,
                                k => k,
                            }
                        }
                        other => return fail(x, format!("{other}: weight, max-fails, fail-timeout, max-conns, slow-start, backup, down, route, send-proxy, tls, h2, tls-name, insecure")),
                    }
                }
                g.servers.push(u);
                g.own_sni.push(own_sni);
                g.max_fails_set.push(mf_set);
            }
            "balance" | "lb" => {
                let m = x.arg(0).unwrap_or("").to_ascii_lowercase().replace('_', "-");
                g.lb.method = match m.as_str() {
                    "round-robin" | "roundrobin" | "rr" => Method::RoundRobin,
                    "least-conn" | "leastconn" => Method::LeastConn,
                    "least-time" => Method::LeastTime,
                    "ip-hash" | "source" | "client-ip" => Method::IpHash,
                    "hash" => {
                        let Some(k) = x.arg(1) else { return fail(x, "hash: ключ ($request_uri, $cookie_x, ...)") };
                        self.vars(x, k);
                        Method::Hash { key: k.to_string(), consistent: x.arg(2) == Some("consistent") }
                    }
                    "uri" => Method::Hash { key: "$request_uri".into(), consistent: x.arg(1) == Some("consistent") },
                    "header" => {
                        let Some(h) = x.arg(1) else { return fail(x, "header: имя заголовка") };
                        Method::Hash { key: format!("$http_{}", h.to_ascii_lowercase().replace('-', "_")), consistent: true }
                    }
                    "query" => {
                        let Some(q) = x.arg(1) else { return fail(x, "query: имя параметра") };
                        Method::Hash { key: format!("$arg_{q}"), consistent: true }
                    }
                    "random" => Method::Random,
                    "random-two" | "random2" => Method::RandomTwo,
                    "first" => Method::First,
                    other => return fail(x, format!("{other}: round-robin, least-conn, least-time, ip-hash, hash, uri, header, query, random, random-two, first")),
                };
            }
            "sticky" => {
                let Some(cookie) = x.arg(0) else { return fail(x, "имя cookie") };
                let mut st = Sticky { cookie: cookie.to_string(), expires: None, path: "/".into(), domain: None, httponly: false, secure: false, samesite: None };
                let mut o = Opts::new(x, &a[1..]);
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "expires" | "max-age" => {
                            let v = o.val(&k)?;
                            st.expires = Some(if v == "max" { Duration::from_secs(315_360_000) } else { time_of(x, &v)? });
                        }
                        "path" => st.path = o.val(&k)?,
                        "domain" => st.domain = Some(o.val(&k)?),
                        "samesite" => st.samesite = Some(o.val(&k)?),
                        "httponly" => st.httponly = true,
                        "secure" => st.secure = true,
                        other => return fail(x, format!("{other}: expires, path, domain, samesite, httponly, secure")),
                    }
                }
                g.lb.sticky = Some(st);
            }
            "check" | "health" => g.lb.health = Some(self.check(x)?),
            "retry" => {
                let (t, s, w) = retry_of(x)?;
                if let Some(t) = t {
                    g.lb.tries = t;
                }
                if let Some(s) = s {
                    g.lb.retry_status = s;
                }
                if let Some(w) = w {
                    g.lb.try_timeout = w;
                }
            }
            "queue" => {
                let Some(n) = x.arg(0) else { return fail(x, "размер очереди") };
                let mut t = Duration::from_secs(60);
                let mut o = Opts::new(x, &a[1..]);
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "timeout" => t = time_of(x, &o.val(&k)?)?,
                        other => return fail(x, format!("{other}: только timeout")),
                    }
                }
                let n = if n == "unlimited" { usize::MAX } else { num_of(x, n)? };
                g.lb.queue = Some((n, t));
            }
            "tls-name" => g.tls_name = x.arg(0).map(str::to_string),
            "tls-verify" => g.insecure = Some(!on_off(x)?),
            "send-proxy" => {
                g.send_proxy = match x.arg(0) {
                    None | Some("v1" | "1") => 1,
                    Some("v2" | "2") => 2,
                    Some("off") => 0,
                    Some(v) => return fail(x, format!("{v}: v1, v2 или off")),
                }
            }
            "max-fails" => g.max_fails = Some(num_of(x, x.arg(0).unwrap_or(""))?),
            "fail-timeout" => g.fail_timeout = Some(time_of(x, x.arg(0).unwrap_or(""))?),
            "max-conns" => g.max_conns = Some(num_of(x, x.arg(0).unwrap_or(""))?),
            // Ничего не буферизуется и так; пул соединений свой.
            "flush" | "keepalive" => {}
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Группа готова: значения по умолчанию.
    fn finish_group(&self, g: &mut Group) {
        let many = g.servers.len() > 1;
        for (i, u) in g.servers.iter_mut().enumerate() {
            if !g.max_fails_set.get(i).copied().unwrap_or(false) {
                u.opts.max_fails = g.max_fails.unwrap_or(if many { 1 } else { 0 });
            }
            if let Some(t) = g.fail_timeout {
                u.opts.fail_timeout = t;
            }
            if let Some(m) = g.max_conns {
                if u.opts.max_conns == 0 {
                    u.opts.max_conns = m;
                }
            }
            if u.proxy_protocol == 0 {
                u.proxy_protocol = g.send_proxy;
            }
            if matches!(u.kind, UpstreamKind::H1Tls | UpstreamKind::H2Tls) {
                if let Some(i2) = g.insecure {
                    u.insecure = i2 || u.insecure;
                }
                if !g.own_sni.get(i).copied().unwrap_or(false) {
                    if let Some(n) = &g.tls_name {
                        u.sni = Some(n.clone());
                    }
                }
            }
        }
    }

    fn group(&mut self, d: &Dir) -> Result<(String, Group), Error> {
        let Some(name) = d.arg(0) else { return fail(d, "имя группы") };
        let mut g = Group { lb: Lb { name: name.to_string(), proxy_host: Some(name.to_string()), tries: 0, ..Default::default() }, ..Default::default() };
        let grpc = d.args[1..].iter().any(|x| x == "grpc" || x == "h2c");
        for x in d.items() {
            if !self.group_line(x, &mut g, grpc)? {
                return fail(x, "неизвестная директива в группе (server, balance, sticky, check, retry, queue, tls-name, tls-verify, send-proxy, max-fails, fail-timeout, max-conns)");
            }
        }
        if g.servers.is_empty() {
            return fail(d, "в группе нет серверов");
        }
        self.finish_group(&mut g);
        Ok((name.to_string(), g))
    }

    /// `check [URI] [every T] [timeout T] [fails N] [passes N] [status КОДЫ] [body ТЕКСТ]
    /// [header "Имя: значение"] [host H] [port P] [mandatory] [tcp]`, то же блоком.
    fn check(&mut self, d: &Dir) -> Result<Health, Error> {
        let mut h = Health::default();
        let mut timeout_set = false;
        let mut words: Vec<(Dir, Vec<String>)> = vec![(d.clone(), d.args.clone())];
        for x in d.items() {
            let mut w = vec![x.name.clone()];
            w.extend(x.args.iter().cloned());
            words.push((x.clone(), w));
        }
        for (x, w) in &words {
            let mut o = Opts::new(x, w);
            while let Some(k) = o.next() {
                match k.as_str() {
                    u if u.starts_with('/') => h.uri = w[o.i - 1].clone(),
                    "uri" | "path" => h.uri = o.val(&k)?,
                    "every" | "interval" => h.interval = time_of(x, &o.val(&k)?)?,
                    "timeout" => {
                        h.timeout = time_of(x, &o.val(&k)?)?;
                        timeout_set = true;
                    }
                    "fails" | "fall" => h.fails = num_of(x, &o.val(&k)?)?,
                    "passes" | "rise" => h.passes = num_of(x, &o.val(&k)?)?,
                    "status" => h.status.extend(statuses(x, &o.val(&k)?)?),
                    "body" => h.body = Some(o.val(&k)?),
                    "header" => {
                        let v = o.val(&k)?;
                        let (n, val) = v.split_once(':').map(|(a, b)| (a.trim().to_string(), b.trim().to_string())).unwrap_or((v.trim().to_string(), String::new()));
                        h.headers.push((n, val));
                    }
                    "host" => h.host = Some(o.val(&k)?),
                    "port" => h.port = Some(num_of(x, &o.val(&k)?)?),
                    "mandatory" => h.mandatory = true,
                    "tcp" => h.tcp_only = true,
                    other => return fail(x, format!("{other}: URI, every, timeout, fails, passes, status, body, header, host, port, mandatory, tcp")),
                }
            }
        }
        if !timeout_set {
            h.timeout = h.interval.max(Duration::from_secs(1));
        }
        Ok(h)
    }

    /// `proxy` / `grpc`: серверы (или группа), их параметры, замена префикса.
    fn pass(&mut self, d: &Dir, grpc: bool, prefix: Option<&str>) -> Result<Passed, Error> {
        let mut uri = None;
        let mut g = None;
        // Группа по имени: `proxy app`, `proxy http://app/uri`.
        if d.args.len() == 1 {
            let t = &d.args[0];
            let (_, rest) = t.split_once("://").unwrap_or(("", t));
            let (name, u) = match rest.find('/') {
                Some(i) => (&rest[..i], Some(rest[i..].to_string())),
                None => (rest, None),
            };
            if let Some(found) = self.groups.get(name) {
                let mut found = found.clone();
                if t.contains("://") {
                    // Схема перед именем группы — для всех её серверов.
                    let (probe, _) = self.target(d, &format!("{}://x:1", t.split("://").next().unwrap_or("http")), grpc)?;
                    for s in &mut found.servers {
                        if s.kind == UpstreamKind::H1 {
                            s.kind = probe.kind.clone();
                            if matches!(s.kind, UpstreamKind::H1Tls | UpstreamKind::H2Tls) && s.sni.is_none() {
                                s.sni = Some(name.to_string());
                            }
                        }
                    }
                }
                if grpc && !t.contains("://") {
                    // `grpc ГРУППА`: её простые серверы — по h2c.
                    for s in &mut found.servers {
                        if s.kind == UpstreamKind::H1 {
                            s.kind = UpstreamKind::H2c;
                        }
                    }
                }
                uri = u;
                g = Some(found);
            }
        }
        let mut g = match g {
            Some(mut g) => {
                for x in d.items() {
                    if x.key() == "server" || x.key() == "to" {
                        return fail(x, "у именованной группы серверы задаются в `group`");
                    }
                    if !self.group_line(x, &mut g, grpc)? {
                        return fail(x, "неизвестный параметр proxy");
                    }
                }
                self.finish_group(&mut g);
                g
            }
            None => {
                let mut g = Group { lb: Lb { tries: 0, ..Default::default() }, ..Default::default() };
                for t in &d.args {
                    let (mut u, u_uri) = self.target(d, t, grpc)?;
                    u.opts.max_fails = u32::MAX;
                    if uri.is_none() {
                        uri = u_uri;
                    }
                    g.servers.push(u);
                    g.own_sni.push(false);
                    g.max_fails_set.push(false);
                }
                for x in d.items() {
                    if !self.group_line(x, &mut g, grpc)? {
                        return fail(x, "неизвестный параметр proxy (server, balance, sticky, check, retry, queue, tls-name, tls-verify, send-proxy, max-fails, fail-timeout, max-conns)");
                    }
                }
                if g.servers.is_empty() {
                    return fail(d, "куда проксировать: адрес, несколько адресов или имя группы");
                }
                self.finish_group(&mut g);
                g
            }
        };
        let rewrite = match (uri, prefix) {
            (None, _) => None,
            (Some(u), Some(p)) if u == p => None,
            (Some(u), Some(p)) => Some((p.to_string(), u)),
            (Some(u), None) => Some((String::new(), u)),
        };
        Ok((std::mem::take(&mut g.servers), g.lb, rewrite))
    }

    // -----------------------------------------------------------------------------------------
    // Сайты и маршруты.

    /// Тело сайта или маршрута.
    fn body<'a>(&mut self, items: &'a [Dir], parent: &Scope, site: bool) -> Result<Body<'a>, Error> {
        let mut b = Body { scope: parent.level(), ..Default::default() };
        for x in items {
            let k = x.key();
            match k.as_str() {
                "proxy" | "grpc" => {
                    if b.pass.is_some() || b.gateway.is_some() {
                        return fail(x, "второй обработчик в одном маршруте");
                    }
                    if x.args.is_empty() {
                        return fail(x, "куда проксировать");
                    }
                    b.pass = Some((x, k == "grpc"));
                }
                "fastcgi" | "php" | "scgi" | "uwsgi" => {
                    if b.pass.is_some() || b.gateway.is_some() {
                        return fail(x, "второй обработчик в одном маршруте");
                    }
                    if x.args.is_empty() {
                        return fail(x, "адрес: host:port, unix:/путь или группа");
                    }
                    let kind = match k.as_str() {
                        "scgi" => crate::cgi::Kind::Scgi,
                        "uwsgi" => crate::cgi::Kind::Uwsgi,
                        _ => crate::cgi::Kind::FastCgi,
                    };
                    b.gateway = Some((x, kind, k == "php"));
                }
                "respond" => b.respond = Some(self.respond_of(x, false)?),
                "redirect" => b.respond = Some(self.respond_of(x, true)?),
                "files" => {
                    b.files = true;
                    if let Some(r) = x.arg(0) {
                        self.vars(x, r);
                        b.scope.root = Some(r.trim_end_matches('/').to_string());
                    }
                    if x.args.len() > 1 {
                        return fail(x, "одна папка");
                    }
                }
                "alias" => {
                    let Some(a) = x.arg(0) else { return fail(x, "путь") };
                    self.vars(x, a);
                    b.alias = Some(a.to_string());
                    b.files = true;
                }
                "internal" => b.internal = true,
                "methods" => {
                    let mut methods = Vec::new();
                    let mut rules: Access = Vec::new();
                    let mut o = x.args.iter();
                    while let Some(m) = o.next() {
                        match m.as_str() {
                            "allow" | "deny" => {
                                for n in o.by_ref() {
                                    let net = if n == "all" { None } else { Some(Net::parse(n).ok_or_else(|| Error { line: x.line, msg: format!("{}: methods: {n}: не сеть", x.file) })?) };
                                    rules.push((m == "allow", net));
                                }
                            }
                            m => methods.push(m.to_ascii_uppercase()),
                        }
                    }
                    for r in x.items() {
                        match r.key().as_str() {
                            "allow" | "deny" => {
                                for n in &r.args {
                                    let net = if n == "all" { None } else { Some(Net::parse(n).ok_or_else(|| Error { line: r.line, msg: format!("{}: {n}: не сеть", r.file) })?) };
                                    rules.push((r.key() == "allow", net));
                                }
                            }
                            _ => return fail(r, "внутри methods: allow и deny"),
                        }
                    }
                    if methods.is_empty() {
                        return fail(x, "методы, которые разрешены всем");
                    }
                    if methods.iter().any(|m| m == "GET") && !methods.iter().any(|m| m == "HEAD") {
                        methods.push("HEAD".into());
                    }
                    if rules.is_empty() {
                        rules.push((false, None));
                    }
                    b.methods = Some((methods, rules));
                }
                "check" | "health" => b.health = Some(self.check(x)?),
                "route" | "location" => b.routes.push(x),
                "match" => {
                    let Some(what) = x.arg(0) else { return fail(x, "method, header, host, path или regex") };
                    let rest = &x.args[1..];
                    b.matchers.push(match what {
                        "method" if !rest.is_empty() => Matcher::Method(rest.iter().map(|m| m.to_ascii_uppercase()).collect()),
                        "header" if !rest.is_empty() => Matcher::Header(rest[0].to_ascii_lowercase(), rest[1..].to_vec()),
                        "host" if !rest.is_empty() => Matcher::Header("host".into(), rest.iter().map(|h| h.to_ascii_lowercase()).collect()),
                        "path" if !rest.is_empty() => Matcher::Path(rest.to_vec()),
                        "regex" | "path-regex" if rest.len() == 1 => Matcher::Regex(self.regex(x, &rest[0], false)?),
                        _ => return fail(x, "match method M..., match header Имя [шаблоны...], match host шаблоны..., match path шаблоны..., match regex рег"),
                    });
                }
                "listen" if site => b.listens.push(listen_of(x)?),
                "http" if site => {
                    b.http = Some(match x.args.as_slice() {
                        [] => vec![80],
                        [o] if o == "on" => vec![80],
                        [o] if o == "off" => Vec::new(),
                        ports => ports.iter().map(|p| num_of(x, p)).collect::<Result<_, _>>()?,
                    });
                }
                "set" | "count" | "if" | "rewrite" | "return" | "break" => {
                    if let Some(op) = self.script_op(x)? {
                        b.script.push(op);
                    }
                }
                _ => {
                    let mut s = std::mem::take(&mut b.scope);
                    let ok = self.scope(x, &mut s)?;
                    b.scope = s;
                    if !ok {
                        return fail(x, if site { "неизвестная директива в site" } else { "неизвестная директива в route" });
                    }
                }
            }
        }
        Ok(b)
    }

    /// Обработчик тела: Proxy, как его увидит движок.
    fn make_proxy(&mut self, d: &Dir, b: &Body, prefix: Option<&str>, re: Option<Regex>) -> Result<Proxy, Error> {
        let s = &b.scope;
        let mut p = Proxy {
            add_headers: s.add_headers.clone(),
            access: s.access.clone(),
            error_pages: s.error_pages.clone(),
            auth: s.auth.clone(),
            hide_headers: s.hide_headers.clone(),
            max_body: s.max_body,
            auth_request: s.auth_request.clone(),
            auth_request_set: s.auth_set.clone(),
            mirrors: s.mirrors.clone(),
            sub_filters: s.subs.clone(),
            sub_filter_once: s.sub_once.unwrap_or(true),
            sub_filter_types: if s.sub_types.is_empty() { vec!["text/html".into()] } else { s.sub_types.clone() },
            internal: b.internal,
            limit_except: b.methods.clone(),
            loc_re: re,
            ..Default::default()
        };
        // Один return без обработчика — ответ маршрута; иначе — скрипт по порядку.
        match (b.script.as_slice(), &b.respond, b.pass.is_some() || b.gateway.is_some()) {
            ([Op::Return(r)], None, false) => p.respond = Some(r.clone()),
            _ => {
                p.script = b.script.clone();
                p.respond = b.respond.clone();
            }
        }
        if let Some((x, grpc)) = b.pass {
            let (ups, lb, rewrite) = self.pass(x, grpc, prefix)?;
            p.upstreams = ups;
            p.rewrite = rewrite;
            p.lb = lb;
        }
        if let Some((x, kind, php)) = &b.gateway {
            let mut g = crate::cgi::Gateway::new(*kind);
            for a in &x.args {
                match self.groups.get(a.as_str()) {
                    Some(gr) => g.to.extend(gr.servers.iter().filter(|u| !u.opts.down).map(|u| u.addr.clone())),
                    None if a.starts_with("unix:") || a.starts_with('/') || a.starts_with('@') => g.to.push(unix_socket(a).ok_or_else(|| Error { line: x.line, msg: format!("{}: {a}: не путь к сокету", x.file) })?),
                    None if a.contains(':') => g.to.push(a.clone()),
                    None if a.bytes().all(|c| c.is_ascii_digit()) => g.to.push(format!("127.0.0.1:{a}")),
                    None => return fail(x, format!("{a}: нет такой группы, и это не host:port и не unix:/путь")),
                }
            }
            let mut params: Vec<(String, String, bool)> = Vec::new();
            if !s.no_default_params {
                let builtin = match kind {
                    crate::cgi::Kind::FastCgi => "fastcgi.conf",
                    crate::cgi::Kind::Scgi => "scgi_params",
                    crate::cgi::Kind::Uwsgi => "uwsgi_params",
                };
                for st in crate::cgi::builtin_params(builtin).unwrap_or("").split(';') {
                    let w: Vec<&str> = st.split_whitespace().collect();
                    if w.len() >= 3 {
                        params.push((w[1].to_string(), w[2].to_string(), w.get(3) == Some(&"if_not_empty")));
                    }
                }
                if *php {
                    // PATH_INFO — как он был до `try $fastcgi_script_name`, что обрезает URI.
                    params.push(("PATH_INFO".into(), "$php_path_info".into(), false));
                }
            }
            for q in &s.params {
                params.retain(|x| x.0 != q.0);
                params.push(q.clone());
            }
            g.params = params;
            g.index = s.cgi_index.clone().or_else(|| php.then(|| "index.php".to_string()));
            g.split = s.cgi_split.clone().or_else(|| if *php { Regex::new(r"^(.+?\.php)(/.*)$").ok() } else { None });
            g.pass_headers = !s.cgi_no_headers;
            if let Some(t) = s.cgi_timeout {
                g.read_timeout = t.max(Duration::from_secs(1));
            }
            p.gateway = Some(Arc::new(g));
        }
        if let Some(c) = s.cache.clone().filter(|_| !p.upstreams.is_empty()) {
            p.cache = Some(c);
        }
        for u in &mut p.upstreams {
            if matches!(u.kind, UpstreamKind::H1Tls | UpstreamKind::H2Tls) {
                if let Some(i) = s.tls_insecure {
                    u.insecure = i;
                }
                if let Some(n) = &s.tls_name {
                    u.sni = Some(n.clone());
                }
            }
        }
        if (p.upstreams.is_empty() && p.respond.is_none()) || b.files || !s.try_files.is_empty() {
            p.files = Some(s.files(b.alias.clone(), prefix.unwrap_or("/")));
        }
        // php: несуществующий скрипт — 404, а не поход в PHP-FPM (как snippets/fastcgi-php.conf).
        if let (Some((_, _, true)), Some(f)) = (&b.gateway, &mut p.files) {
            if f.try_files.is_empty() {
                f.try_files = vec!["$fastcgi_script_name".into(), "=404".into()];
            }
            p.script.insert(0, Op::Set("php_path_info".into(), "$fastcgi_path_info".into()));
        }
        if let Some(t) = s.retry_tries {
            p.lb.tries = t;
        }
        if let Some(st) = &s.retry_status {
            p.lb.retry_status = st.clone();
        }
        if let Some(w) = s.retry_within {
            p.lb.try_timeout = w;
        }
        if let Some(h) = &b.health {
            if p.upstreams.is_empty() {
                return fail(d, "check без proxy");
            }
            p.lb.health = Some(h.clone());
        }
        p.limit_req = s.limit_req.clone();
        p.limit_conn = s.limit_conn.clone();
        if !p.upstreams.is_empty() {
            p.set_headers = s.set_headers.clone();
        }
        Ok(p)
    }

    /// Маршрут и вложенные в него.
    fn route(&mut self, d: &Dir, parent: &Scope, index: usize) -> Result<Vec<Loc>, Error> {
        let a = &d.args;
        // Селектор: @имя, = путь, ~ рег, ~* рег, ^ префикс, префиксы и маски.
        let (rank, len, mut m, prefix, re, named): (u8, usize, Vec<Matcher>, Option<String>, Option<Regex>, Option<String>) = match a.first().map(String::as_str) {
            None => return fail(d, "путь: /префикс, = /точный, ~ регулярка, @имя"),
            Some(n) if n.starts_with('@') => (9, 0, Vec::new(), None, None, Some(n.to_string())),
            Some("=") => {
                let Some(p) = a.get(1) else { return fail(d, "= и путь") };
                (0, p.len(), vec![Matcher::Path(a[1..].to_vec())], None, None, None)
            }
            Some("~" | "~*") => {
                let Some(p) = a.get(1) else { return fail(d, "~ и регулярка") };
                let re = self.regex(d, p, a[0] == "~*")?;
                (2, 0, vec![Matcher::Regex(re.clone())], None, Some(re), None)
            }
            Some("^" | "^~") => {
                let Some(p) = a.get(1) else { return fail(d, "^ и префикс") };
                (1, p.len(), vec![Matcher::Path(a[1..].iter().map(|p| format!("{p}*")).collect())], (a.len() == 2).then(|| p.clone()), None, None)
            }
            Some(_) => {
                for p in a {
                    if !p.starts_with('/') && p != "*" {
                        return fail(d, format!("{p}: путь начинается с `/` (или = ~ ~* ^ @)"));
                    }
                }
                let pats: Vec<String> = a.iter().map(|p| if p.contains('*') { p.clone() } else { format!("{p}*") }).collect();
                let len = a.iter().map(|p| p.find('*').unwrap_or(p.len())).max().unwrap_or(0);
                let prefix = (a.len() == 1 && !a[0].contains('*')).then(|| a[0].clone());
                (3, len, vec![Matcher::Path(pats)], prefix, None, None)
            }
        };
        let b = self.body(d.items(), parent, false)?;
        let extra = !b.matchers.is_empty();
        m.extend(b.matchers.iter().cloned());
        let p = self.make_proxy(d, &b, prefix.as_deref(), re)?;
        let compress = b.scope.compress.clone();
        let mut out = Vec::new();
        let scope = b.scope.clone();
        for n in &b.routes {
            out.extend(self.route(n, &scope, index)?);
        }
        let order = out.len();
        out.push(Loc { rank, len: if rank == 2 { 0 } else { len }, extra, index, order, matcher: if m.is_empty() { None } else { Some(MatchSet { all: m }) }, named, proxy: p, compress });
        Ok(out)
    }

    fn site(&mut self, d: &Dir, top: &Scope, cfg: &mut Config, ports: &mut Ports) -> Result<(), Error> {
        let mut hosts = Vec::new();
        let mut re_hosts = Vec::new();
        for n in &d.args {
            for n in n.split(',').filter(|x| !x.is_empty()) {
                let n = n.strip_prefix("https://").or_else(|| n.strip_prefix("http://")).unwrap_or(n);
                match n {
                    "_" | "*" | "" | "default" => hosts.push(String::new()),
                    n if n.starts_with('~') => re_hosts.push(self.regex(d, &n[1..], true)?),
                    n if n.starts_with('.') => {
                        hosts.push(n[1..].to_ascii_lowercase());
                        hosts.push(format!("*{}", n.to_ascii_lowercase()));
                    }
                    n if n.starts_with("*.") && !n[2..].contains('*') => hosts.push(n.to_ascii_lowercase()),
                    n if n.contains('*') => {
                        let p = format!("^{}$", regex::escape(&n.to_ascii_lowercase()).replace("\\*", ".*"));
                        re_hosts.push(self.regex(d, &p, true)?);
                    }
                    n => hosts.push(n.to_ascii_lowercase()),
                }
            }
        }
        if hosts.is_empty() && re_hosts.is_empty() {
            hosts.push(String::new());
        }
        let b = self.body(d.items(), top, true)?;
        // Маршруты в порядке выбора: точные, ^, регулярки по порядку, самый длинный префикс; с
        // условиями match — раньше таких же без них.
        let mut locs = Vec::new();
        for (i, r) in b.routes.iter().enumerate() {
            locs.extend(self.route(r, &b.scope, i)?);
        }
        let mut named = Vec::new();
        let mut ranked = Vec::new();
        for l in locs {
            match l.named {
                Some(n) => named.push((n, l.proxy)),
                None => ranked.push(l),
            }
        }
        ranked.sort_by_key(|l| (l.rank, std::cmp::Reverse(l.len), !l.extra, l.index, l.order));
        let mut routes = Routes { encode: b.scope.compress.clone().filter(|c| !c.is_empty()), ..Default::default() };
        for l in ranked {
            let r = Routes { encode: l.compress.clone(), proxies: vec![l.proxy], ..Default::default() };
            routes.handles.push(Handle { matcher: l.matcher, routes: r });
        }
        // Обработчик самого сайта — для всего, что не попало в маршруты.
        let own = b.pass.is_some() || b.gateway.is_some() || b.respond.is_some() || b.files || b.scope.root.is_some() || b.script.iter().any(|o| !matches!(o, Op::Count(..)));
        if own {
            let mut fb = self.make_proxy(d, &b, Some("/"), None)?;
            fb.script = Vec::new();
            if fb.respond.is_none() {
                if let [Op::Return(r)] = b.script.as_slice() {
                    if b.pass.is_none() && b.gateway.is_none() {
                        fb.respond = Some(r.clone());
                    }
                }
            }
            routes.proxies.push(fb);
        }
        let site_script = match b.script.as_slice() {
            [Op::Return(_)] if b.pass.is_none() && b.gateway.is_none() && b.routes.is_empty() => Vec::new(),
            s => s.to_vec(),
        };
        let mut site = Site { hosts, routes, script: site_script, named, re_hosts, client_from: b.scope.client_from.clone(), ..Default::default() };
        // Порты сайта.
        let mut http_ports: Vec<u16> = b.http.clone().unwrap_or_default();
        for l in &b.listens {
            if l.plain {
                if !http_ports.contains(&l.port) {
                    http_ports.push(l.port);
                }
                if !ports.plain.iter().any(|x| x.0 == l.port) {
                    ports.plain.push((l.port, l.local));
                }
                l.mark_pp(ports);
            } else {
                if b.scope.tls_off && l.unix.is_some() {
                    return Err(Error { line: l.line, msg: format!("{}: listen: a Unix socket serves TLS, and this site has `tls off`", l.file) });
                }
                add_tls_listen(l, cfg, ports)?;
            }
        }
        // A site whose `listen` lines are all plain HTTP (hysteria2's masquerade on 127.0.0.1:4000)
        // lives on them alone, as an nginx server does: no TLS ports, no certificate.
        let plain_only = !b.listens.is_empty() && b.listens.iter().all(|l| l.plain);
        if b.scope.tls_off && http_ports.is_empty() {
            http_ports.push(80);
        }
        if !http_ports.is_empty() {
            let mut hs = site.clone();
            hs.http_ports = http_ports;
            cfg.http_sites.push(hs);
        }
        if b.scope.tls_off || plain_only {
            return Ok(());
        }
        if let Some((how, dom)) = b.scope.acme.clone() {
            let acme = acme_order(d, how, dom, &site.hosts, !site.re_hosts.is_empty())?;
            site.cert = Some((format!("{}/fullchain.pem", acme.dir), format!("{}/privkey.pem", acme.dir)));
            site.acme = Some(acme);
        } else {
            let Some(cert) = b.scope.cert.clone() else {
                return fail(d, "нет `tls` (в site или на верхнем уровне): `tls СЕРТИФИКАТ КЛЮЧ`, `tls letsencrypt` или `tls cloudflare`; сайт без TLS — `tls off`");
            };
            site.cert = Some(cert);
        }
        site.client_auth = b.scope.client_auth.clone();
        cfg.sites.push(site);
        Ok(())
    }

    // -----------------------------------------------------------------------------------------
    // map, geo, split, stream.

    fn map_block(&mut self, d: &Dir) -> Result<(String, crate::script::Map), Error> {
        let (Some(src), Some(dst)) = (d.arg(0), d.arg(1)) else { return fail(d, "источник и $переменная") };
        let Some(dst) = dst.strip_prefix('$') else { return fail(d, format!("{dst}: не $переменная")) };
        self.vars(d, src);
        self.made(dst);
        let mut m = crate::script::Map { source: src.to_string(), default: String::new(), hostnames: d.args[2..].iter().any(|x| x == "hostnames"), exact: HashMap::new(), wild: Vec::new(), res: Vec::new() };
        if d.items().iter().any(|e| e.name == "hostnames" && e.args.is_empty()) {
            m.hostnames = true;
        }
        for e in d.items() {
            let val = e.arg(0).unwrap_or("").to_string();
            match (e.name.as_str(), e.args.len()) {
                ("hostnames", 0) => {}
                ("default", 1) => m.default = val,
                (k, 1) => {
                    self.vars(e, &val);
                    if let Some(p) = k.strip_prefix('~') {
                        let (ci, p) = match p.strip_prefix('*') {
                            Some(p) => (true, p),
                            None => (false, p),
                        };
                        let re = self.regex(e, p, ci)?;
                        m.res.push((re, val));
                    } else if m.hostnames && (k.starts_with("*.") || k.starts_with('.') || k.ends_with(".*")) {
                        m.wild.push((k.to_ascii_lowercase(), val));
                    } else {
                        let k = k.strip_prefix('\\').unwrap_or(k);
                        m.exact.insert(if m.hostnames { k.to_ascii_lowercase() } else { k.to_string() }, val);
                    }
                }
                _ => return fail(e, "ключ и значение"),
            }
        }
        Ok((dst.to_string(), m))
    }

    fn geo_block(&mut self, d: &Dir) -> Result<(String, crate::script::Geo), Error> {
        let (src, dst) = match d.args.as_slice() {
            [dst] => (String::new(), dst),
            [src, dst] => (src.clone(), dst),
            _ => return fail(d, "[источник] $переменная"),
        };
        let Some(dst) = dst.strip_prefix('$') else { return fail(d, format!("{dst}: не $переменная")) };
        self.vars(d, &src);
        self.made(dst);
        let mut g = crate::script::Geo::new(src);
        let ranges = d.items().iter().any(|e| e.name == "ranges" && e.args.is_empty());
        for e in d.items() {
            let val = e.arg(0).unwrap_or("").to_string();
            match (e.name.as_str(), e.args.len()) {
                ("ranges", 0) => {}
                ("default", 1) => g.default = val,
                ("delete", 1) => g.deleted.push(Net::parse(&val).ok_or_else(|| Error { line: e.line, msg: format!("{}: geo: delete {val}: not a network", e.file) })?),
                // A file of networks read again by itself when it changes.
                ("list", 2) => {
                    let path = std::path::Path::new(&val);
                    let path = if path.is_absolute() { path.to_path_buf() } else { std::path::Path::new(&e.file).parent().unwrap_or(std::path::Path::new(".")).join(path) };
                    g.lists.push((path, e.args[1].clone()));
                }
                (k, 1) if ranges && k.contains('-') => {
                    let (a, b) = k.split_once('-').unwrap_or((k, k));
                    let (Ok(a), Ok(b)) = (a.parse(), b.parse()) else { return fail(e, format!("{k}: не диапазон")) };
                    g.ranges.push((a, b, val));
                }
                (k, 1) => {
                    let n = Net::parse(k).ok_or_else(|| Error { line: e.line, msg: format!("{}: geo: {k}: не сеть", e.file) })?;
                    g.nets.push((n, val));
                }
                _ => return fail(e, "сеть и значение"),
            }
        }
        g.finish();
        Ok((dst.to_string(), g))
    }

    fn split_block(&mut self, d: &Dir) -> Result<(String, crate::script::Map), Error> {
        let (Some(src), Some(dst)) = (d.arg(0), d.arg(1)) else { return fail(d, "источник и $переменная") };
        self.vars(d, src);
        let dst = dst.trim_start_matches('$').to_string();
        self.made(&dst);
        let mut m = crate::script::Map { source: format!("\u{1}split:{src}"), default: String::new(), hostnames: false, exact: HashMap::new(), wild: Vec::new(), res: Vec::new() };
        let mut acc = 0f64;
        for e in d.items() {
            let v = e.arg(0).unwrap_or("").to_string();
            let pct = if e.name == "*" { 100.0 } else { e.name.trim_end_matches('%').parse::<f64>().map_err(|_| Error { line: e.line, msg: format!("{}: split: {}: не процент", e.file, e.name) })? };
            acc = (acc + pct).min(100.0);
            m.exact.insert(format!("{acc}"), v);
        }
        Ok((dst, m))
    }

    /// Цели проброса: адреса, порты, `self`, группы (по весу; ip-hash — по источнику).
    fn stream_targets(&self, d: &Dir, list: &[String]) -> Result<(Vec<Addr>, bool, u8), Error> {
        let mut to = Vec::new();
        let mut by_source = false;
        let mut pp = 0u8;
        for t in list {
            if let Some(g) = self.groups.get(t.as_str()) {
                let mut servers = g.servers.clone();
                servers.sort_by_key(|s| s.opts.backup);
                for s in servers.iter().filter(|s| !s.opts.down) {
                    for _ in 0..s.opts.weight.clamp(1, 100) {
                        to.push(if let Some(p) = s.addr.strip_prefix("unix:") { Addr::Unix(p.to_string()) } else { Addr::Tcp(s.addr.clone()) });
                    }
                    pp = pp.max(s.proxy_protocol);
                }
                by_source |= g.lb.method == Method::IpHash;
                continue;
            }
            to.push(stream_addr(d, t, true)?);
        }
        if to.is_empty() {
            return fail(d, "куда пробрасывать");
        }
        Ok((to, by_source, pp))
    }

    /// `stream LISTEN... [udp] [accept-proxy] [mode 0666] [to ЦЕЛИ...] [send-proxy v1|v2]
    /// [by-source] [{ to ...; sni ИМЕНА... to ЦЕЛИ... [send-proxy]; ... }]`.
    fn stream(&mut self, d: &Dir) -> Result<Vec<Socket>, Error> {
        const KEYS: &[&str] = &["udp", "accept-proxy", "mode", "to", "send-proxy", "by-source", "send-proxy-v2"];
        let norm = |s: &str| s.to_ascii_lowercase().replace('_', "-");
        let mut listens = Vec::new();
        let mut i = 0;
        while i < d.args.len() && !KEYS.contains(&norm(&d.args[i]).as_str()) {
            listens.push(d.args[i].clone());
            i += 1;
        }
        if listens.is_empty() {
            return fail(d, "адрес: порт, host:port, unix:/путь или @имя");
        }
        let (mut udp, mut accept, mut mode, mut pp, mut by_source) = (false, false, None, None::<u8>, false);
        let mut to_words: Vec<String> = Vec::new();
        let parse_flags = |w: &[String], i: &mut usize, udp: &mut bool, accept: &mut bool, mode: &mut Option<u32>, pp: &mut Option<u8>, by_source: &mut bool, to: &mut Vec<String>| -> Result<(), Error> {
            while *i < w.len() {
                let k = norm(&w[*i]);
                *i += 1;
                match k.as_str() {
                    "udp" => *udp = true,
                    "accept-proxy" => *accept = true,
                    "by-source" => *by_source = true,
                    "mode" => {
                        let v = w.get(*i).ok_or_else(|| Error { line: d.line, msg: format!("{}: stream: mode: права, 0666", d.file) })?;
                        *i += 1;
                        *mode = Some(u32::from_str_radix(v, 8).map_err(|_| Error { line: d.line, msg: format!("{}: stream: mode {v}: не права", d.file) })?);
                    }
                    "send-proxy-v2" => *pp = Some(2),
                    "send-proxy" => {
                        *pp = Some(match w.get(*i).map(String::as_str) {
                            Some("v1" | "1") => {
                                *i += 1;
                                1
                            }
                            Some("v2" | "2") => {
                                *i += 1;
                                2
                            }
                            Some("off") => {
                                *i += 1;
                                0
                            }
                            _ => 1,
                        })
                    }
                    "to" => {
                        while *i < w.len() && !KEYS.contains(&norm(&w[*i]).as_str()) {
                            to.push(w[*i].clone());
                            *i += 1;
                        }
                    }
                    other => return Err(Error { line: d.line, msg: format!("{}: stream: {other}: udp, accept-proxy, mode, to, send-proxy, by-source", d.file) }),
                }
            }
            Ok(())
        };
        parse_flags(&d.args, &mut i, &mut udp, &mut accept, &mut mode, &mut pp, &mut by_source, &mut to_words)?;
        let mut sni = Vec::new();
        for x in d.items() {
            match x.key().as_str() {
                "sni" => {
                    let names: Vec<String> = x.args.iter().take_while(|w| norm(w) != "to").map(|n| n.trim_start_matches('.').to_ascii_lowercase()).collect();
                    let mut j = names.len();
                    let (mut u, mut a, mut m, mut p, mut b, mut t) = (false, false, None, None, false, Vec::new());
                    parse_flags(&x.args, &mut j, &mut u, &mut a, &mut m, &mut p, &mut b, &mut t)?;
                    if names.is_empty() || t.is_empty() {
                        return fail(x, "sni ИМЕНА... to ЦЕЛИ...");
                    }
                    let (to, _, gpp) = self.stream_targets(x, &t)?;
                    // `.example.com` — имя и его поддомены.
                    let mut all = Vec::new();
                    for (n, orig) in names.iter().zip(&x.args) {
                        all.push(n.clone());
                        if orig.starts_with('.') {
                            all.push(format!("*.{n}"));
                        }
                    }
                    sni.push(SniRoute { names: all, to, proxy_protocol: p.unwrap_or(gpp) });
                }
                "to" | "default" => {
                    let mut j = 0;
                    let mut w = vec!["to".to_string()];
                    w.extend(x.args.iter().cloned());
                    parse_flags(&w, &mut j, &mut udp, &mut accept, &mut mode, &mut pp, &mut by_source, &mut to_words)?;
                }
                "udp" => udp = true,
                "accept-proxy" => accept = true,
                "by-source" => by_source = true,
                "send-proxy" => {
                    let mut j = 0;
                    let mut w = vec!["send-proxy".to_string()];
                    w.extend(x.args.iter().cloned());
                    parse_flags(&w, &mut j, &mut udp, &mut accept, &mut mode, &mut pp, &mut by_source, &mut to_words)?;
                }
                _ => return fail(x, "в stream: to, sni, udp, accept-proxy, send-proxy, by-source"),
            }
        }
        let (to, gsrc, gpp) = if to_words.is_empty() { (Vec::new(), false, 0) } else { self.stream_targets(d, &to_words)? };
        if to.is_empty() && sni.is_empty() {
            return fail(d, "нет `to` и нет `sni`");
        }
        if udp && !sni.is_empty() {
            return fail(d, "sni — только для TCP");
        }
        let pp = pp.unwrap_or(gpp);
        for r in &mut sni {
            if r.proxy_protocol == 0 {
                r.proxy_protocol = pp;
            }
        }
        let mut out = Vec::new();
        for l in listens {
            let (listen, m) = stream_listen(d, &l)?;
            out.push(Socket { listen, mode: mode.or(m), to: to.clone(), proxy_protocol: pp, accept_proxy: accept, sni: sni.clone(), by_source: by_source || gsrc, udp });
        }
        Ok(out)
    }
}

fn a_rest(d: &Dir) -> Vec<String> {
    d.args[1..].iter().map(|x| x.to_ascii_lowercase().replace('_', "-")).zip(d.args[1..].iter()).map(|(k, orig)| if ["key", "valid", "methods", "bypass", "no-store", "no-cache", "stale", "use-stale", "ignore", "max-body"].contains(&k.as_str()) { k } else { orig.clone() }).collect()
}

/// `retry N|off|all [on КОДЫ...] [within T]`.
/// Попыток всего, коды для повтора, предел времени.
type Retry = (Option<u32>, Option<Vec<u16>>, Option<Duration>);

/// Серверы, балансировка, замена префикса.
type Passed = (Vec<Upstream>, Lb, Option<(String, String)>);

fn retry_of(d: &Dir) -> Result<Retry, Error> {
    let mut tries = None;
    let mut status = None;
    let mut within = None;
    let mut i = 0;
    let a = &d.args;
    while i < a.len() {
        match a[i].as_str() {
            "off" => tries = Some(1),
            "all" => tries = Some(0),
            "on" => {
                let mut st = Vec::new();
                i += 1;
                while i < a.len() && a[i] != "within" {
                    match a[i].as_str() {
                        "error" | "timeout" | "invalid-header" | "non-idempotent" => {}
                        c => st.push(status_of(d, c.trim_start_matches("http_"))?),
                    }
                    i += 1;
                }
                status = Some(st);
                continue;
            }
            "within" => {
                within = Some(time_of(d, a.get(i + 1).map(String::as_str).unwrap_or(""))?);
                i += 1;
            }
            n => tries = Some(num_of::<u32>(d, n)? + 1),
        }
        i += 1;
    }
    Ok((tries, status, within))
}

/// `listen ADDR [http|tls] [quic|quic-only] [proxy-protocol [optional]] [local]`,
/// `listen unix:/PATH[,0666] [tls] [proxy-protocol [optional]] [mode 0666]`.
fn listen_of(d: &Dir) -> Result<Listen, Error> {
    let Some(addr) = d.arg(0) else { return fail(d, "порт, host:port или unix:/путь") };
    let mut l = Listen { line: d.line, file: d.file.clone(), unix: None, port: 0, plain: false, quic: false, quic_only: false, pp: false, pp_optional: false, local: false };
    let mut explicit = None;
    let mut mode = None;
    let mut o = Opts::new(d, &d.args[1..]);
    while let Some(k) = o.next() {
        match k.as_str() {
            "http" | "plain" => explicit = Some(true),
            "tls" | "ssl" | "https" => explicit = Some(false),
            "quic" | "http3" | "h3" => l.quic = true,
            "quic-only" => {
                l.quic = true;
                l.quic_only = true;
            }
            "proxy-protocol" | "accept-proxy" => l.pp = true,
            "optional" => l.pp_optional = true,
            "local" => l.local = true,
            "mode" => mode = Some(u32::from_str_radix(&o.val(&k)?, 8).ok().filter(|m| *m <= 0o777).ok_or_else(|| Error { line: d.line, msg: format!("{}: listen: mode: не права (0660)", d.file) })?),
            other => return fail(d, format!("{other}: http, tls, quic, quic-only, proxy-protocol [optional], local, mode")),
        }
    }
    if l.pp_optional && !l.pp {
        return fail(d, "optional: after proxy-protocol");
    }
    if l.quic_only && (l.pp || explicit == Some(true)) {
        return fail(d, "quic-only: UDP alone, neither http nor proxy-protocol");
    }
    if addr.starts_with("unix:") || addr.starts_with('/') || addr.starts_with('@') {
        let raw = addr.strip_prefix("unix:").unwrap_or(addr);
        let (path, m) = match raw.rsplit_once(',') {
            Some((p, m)) if (3..=4).contains(&m.len()) && m.bytes().all(|b| (b'0'..=b'7').contains(&b)) => (p, u32::from_str_radix(m, 8).ok()),
            _ => (raw, None),
        };
        let Some(u) = unix_socket(path) else { return fail(d, format!("{addr}: не путь к сокету")) };
        if explicit == Some(true) {
            return fail(d, "unix-сокет — только для TLS (простой HTTP на сокете не поддерживается)");
        }
        if l.quic {
            return fail(d, "quic: on a UDP port, not a Unix socket");
        }
        if l.local {
            return fail(d, "local: a port's; a Unix socket is always this machine's");
        }
        let path = u.trim_start_matches("unix:").to_string();
        let mode = match (mode, m) {
            (Some(a), Some(b)) if a != b => return fail(d, "two modes: `unix:/path,0660` or `mode 0660`"),
            (a, b) => a.or(b),
        };
        if m.is_some_and(|m| m > 0o777) {
            return fail(d, "mode: не права (0660)");
        }
        let named = path.starts_with('@');
        if named && mode.is_some() {
            return fail(d, "mode: an abstract socket has no file");
        }
        if path.trim_start_matches('@').is_empty() || path.ends_with('/') {
            return fail(d, format!("{addr}: не путь к сокету"));
        }
        if path.trim_start_matches('@').len() > crate::unix::PATH_MAX {
            return fail(d, format!("{addr}: longer than {} bytes, the most a socket's path may have", crate::unix::PATH_MAX));
        }
        l.unix = Some(UnixListen { path, mode: if named { None } else { mode.or(Some(0o666)) }, proxy_required: l.pp && !l.pp_optional });
        return Ok(l);
    }
    if mode.is_some() {
        return fail(d, "mode: a Unix socket's file has one, a port has not");
    }
    let (host, port) = if addr.bytes().all(|b| b.is_ascii_digit()) {
        ("", addr)
    } else if let Some(rest) = addr.strip_prefix('[') {
        match rest.split_once("]:") {
            Some((h, p)) => (h, p),
            None => return fail(d, format!("{addr}: нет порта")),
        }
    } else {
        addr.rsplit_once(':').ok_or_else(|| Error { line: d.line, msg: format!("{}: listen: {addr}: нет порта", d.file) })?
    };
    l.port = num_of(d, port)?;
    if host.starts_with("127.") || host == "localhost" || host == "::1" {
        l.local = true;
    }
    // Порт 80 без пометки — простой HTTP, остальные — TLS.
    l.plain = explicit.unwrap_or(l.port == 80);
    if l.plain && l.quic {
        return fail(d, "quic — для TLS-порта");
    }
    Ok(l)
}

/// A name Let's Encrypt can certify: letters, digits, hyphens, two labels at least; `*.` before.
fn acme_name(n: &str) -> bool {
    let n = n.strip_prefix("*.").unwrap_or(n);
    n.contains('.') && n.len() <= 253 && !n.rsplit('.').next().unwrap_or("").bytes().all(|b| b.is_ascii_digit()) && n.split('.').all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

/// The certificate a site's `tls letsencrypt` / `tls cloudflare` asks for: its names and where
/// its files go (acme_dir in settings.conf, a directory a certificate).
fn acme_order(d: &Dir, how: AcmeHow, dom: Option<String>, hosts: &[String], regexes: bool) -> Result<crate::config::Acme, Error> {
    let mut names: Vec<String> = Vec::new();
    match (&how, dom) {
        (AcmeHow::Cloudflare, Some(dom)) => names = vec![dom.clone(), format!("*.{dom}")],
        _ => {
            if regexes || hosts.iter().any(|h| h.is_empty()) {
                return fail(d, "сертификату нужны имена сайта: у сайта для любого имени или с регулярным выражением дайте `tls cloudflare ДОМЕН` или файлы");
            }
            for h in hosts {
                if !acme_name(h) {
                    return fail(d, format!("{h}: такое имя сертификат Let's Encrypt не получит"));
                }
                if h.starts_with("*.") && how == AcmeHow::Http {
                    return fail(d, format!("{h}: wildcard через HTTP-01 не выпустить — `tls cloudflare`"));
                }
                if !names.contains(h) {
                    names.push(h.clone());
                }
            }
        }
    }
    if names.len() > 100 {
        return fail(d, "больше 100 имён в одном сертификате");
    }
    // Каталог: имена по порядку, `*` как `_`.
    let mut sorted = names.clone();
    sorted.sort_by(|a, b| (a.trim_start_matches("*."), a.starts_with("*.")).cmp(&(b.trim_start_matches("*."), b.starts_with("*."))));
    let mut key = sorted.join("+").replace('*', "_");
    if key.len() > 200 {
        let h = sorted.iter().fold(0xcbf29ce484222325u64, |h, n| n.bytes().fold(h, |h, b| (h ^ b as u64).wrapping_mul(0x100000001b3)));
        key = format!("{}+{h:016x}", sorted[0].replace('*', "_"));
    }
    let base = crate::tuning::get().acme_dir.trim_end_matches('/').to_string();
    Ok(crate::config::Acme { how, names: sorted, dir: format!("{base}/certs/{key}") })
}

fn add_tls_listen(l: &Listen, cfg: &mut Config, ports: &mut Ports) -> Result<(), Error> {
    match &l.unix {
        // The same one in several sites is one socket, as a port is.
        Some(u) => match cfg.unix_listens.iter().find(|x| x.path == u.path) {
            Some(x) if x != u => return Err(Error { line: l.line, msg: format!("{}: listen: unix:{}: already there with another mode or proxy-protocol", l.file, u.path) }),
            Some(_) => {}
            None => cfg.unix_listens.push(u.clone()),
        },
        None => {
            if l.quic && !ports.quic.iter().any(|q| q.0 == l.port) {
                ports.quic.push((l.port, l.local));
            }
            if l.quic_only {
                return Ok(());
            }
            ports.tls.push((l.port, l.local));
            l.mark_pp(ports);
        }
    }
    Ok(())
}

/// Адрес проброса: порт (`[::]:порт` для прослушивания, `127.0.0.1:порт` для цели), host:port,
/// `unix:/путь[,0666]`, `@имя`, `self` — свой TLS-порт.
fn stream_addr(d: &Dir, a: &str, target: bool) -> Result<Addr, Error> {
    if target && (a == "self" || a == "argentum") {
        return Ok(Addr::Own);
    }
    if let Some(p) = a.strip_prefix("unix:") {
        let p = p.rsplit_once(',').filter(|(_, m)| m.bytes().all(|b| b.is_ascii_digit())).map(|(p, _)| p).unwrap_or(p);
        return Ok(Addr::Unix(p.to_string()));
    }
    if a.starts_with('/') || a.starts_with('@') {
        let p = a.rsplit_once(',').filter(|(_, m)| m.bytes().all(|b| b.is_ascii_digit())).map(|(p, _)| p).unwrap_or(a);
        return Ok(Addr::Unix(p.to_string()));
    }
    if a.parse::<u16>().is_ok() {
        return Ok(Addr::Tcp(if target { format!("127.0.0.1:{a}") } else { format!("[::]:{a}") }));
    }
    if !a.contains(':') {
        return fail(d, format!("{a}: нет порта"));
    }
    Ok(Addr::Tcp(a.replace("*:", "[::]:")))
}

fn stream_listen(d: &Dir, a: &str) -> Result<(Addr, Option<u32>), Error> {
    let m = a.rsplit_once(',').and_then(|(_, m)| if (3..=4).contains(&m.len()) && m.bytes().all(|b| (b'0'..=b'7').contains(&b)) { u32::from_str_radix(m, 8).ok() } else { None });
    Ok((stream_addr(d, a, false)?, m))
}

// ---------------------------------------------------------------------------------------------
// Весь файл.

/// Прочитать argentum.conf (`path` — для include и сообщений).
pub fn parse(text: &str, path: &Path) -> Result<Config, Error> {
    let base = path.parent().unwrap_or(Path::new(".")).to_path_buf();
    let mut r = Reader { base, depth: 0 };
    let top = r.text(text, &path.display().to_string())?;
    build(&top)
}

fn build(top: &[Dir]) -> Result<Config, Error> {
    let mut p = P::default();
    let mut cfg = Config { h1: true, h2: true, flavor: Flavor::Argentum, forwarded: true, ..Default::default() };
    cfg.front.proxy_timeout_ms = 5000;
    let mut ports = Ports::default();
    let mut defs = crate::script::Defs::default();
    let mut scope = Scope::default();
    let mut sites = Vec::new();
    let mut http_off = false;
    let mut pp_global;
    // Группы — до сайтов, где бы они ни стояли.
    for d in top {
        if d.key() == "group" || d.key() == "upstream" {
            let (n, g) = p.group(d)?;
            if p.groups.insert(n.clone(), g).is_some() {
                return fail(d, format!("группа {n} уже есть"));
            }
        }
    }
    for d in top {
        let k = d.key();
        match k.as_str() {
            "group" | "upstream" => {}
            "site" | "server" => sites.push(d),
            "http2" | "h2" => cfg.h2 = on_off(d)?,
            "http1" | "h1" => cfg.h1 = on_off(d)?,
            "http3" | "h3" | "quic" => ports.h3_all = on_off(d)?,
            "listen" => {
                let l = listen_of(d)?;
                if l.plain {
                    if !ports.plain.iter().any(|x| x.0 == l.port) {
                        ports.plain.push((l.port, l.local));
                    }
                    l.mark_pp(&mut ports);
                } else {
                    add_tls_listen(&l, &mut cfg, &mut ports)?;
                }
            }
            "http" => match d.args.as_slice() {
                [x] if x == "off" => http_off = true,
                [x] if x == "on" => http_off = false,
                _ => return fail(d, "on или off (порты — через `listen 80 http`)"),
            },
            "http-redirect" => {
                cfg.redirect = Some(match d.args.as_slice() {
                    [] => Respond { code: 308, text: "https://$host$request_uri".into() },
                    [x] if x == "off" => Respond { code: 404, text: String::new() },
                    [c] if c.bytes().all(|b| b.is_ascii_digit()) => Respond { code: status_of(d, c)?, text: "https://$host$request_uri".into() },
                    [u] => Respond { code: 308, text: u.clone() },
                    [c, u] => Respond { code: status_of(d, c)?, text: u.clone() },
                    _ => return fail(d, "[код] [URL] или off"),
                });
                if let Some(r) = &cfg.redirect {
                    p.vars(d, &r.text.clone());
                }
            }
            "http-respond" => {
                let r = p.respond_of(d, false)?;
                cfg.redirect = Some(r);
            }
            "proxy-protocol" => {
                pp_global = true;
                let mut allow = Vec::new();
                let mut i = 0;
                while i < d.args.len() {
                    match d.args[i].as_str() {
                        "from" | "allow" => {}
                        "timeout" => {
                            cfg.front.proxy_timeout_ms = time_of(d, d.arg(i + 1).unwrap_or(""))?.as_millis() as u64;
                            i += 1;
                        }
                        "off" => pp_global = false,
                        "on" | "any" => {}
                        n => allow.extend(nets(d, std::slice::from_ref(&n.to_string()))?),
                    }
                    i += 1;
                }
                cfg.front.proxy_protocol = if pp_global { Some(allow) } else { None };
            }
            "trust" | "trusted-proxies" => cfg.front.trusted.extend(nets(d, &d.args)?),
            "client-ip-header" | "real-ip-header" => cfg.front.client_ip_headers = d.args.iter().map(|h| h.to_ascii_lowercase()).collect(),
            "forwarded" => cfg.forwarded = on_off(d)?,
            "look" => {
                cfg.flavor = match d.arg(0) {
                    Some("argentum") => Flavor::Argentum,
                    Some("caddy") => Flavor::Caddy,
                    Some("nginx") => Flavor::Nginx,
                    Some("haproxy") => Flavor::Haproxy,
                    Some("none") => Flavor::None,
                    _ => return fail(d, "argentum, caddy, nginx, haproxy или none"),
                }
            }
            "cache-zone" => {
                let (Some(name), Some(path)) = (d.arg(0), d.arg(1)) else { return fail(d, "имя и папка") };
                let mut z = crate::cache::ZoneConf { name: name.to_string(), path: path.to_string(), max_size: 0, inactive: 600 };
                let mut o = Opts::new(d, &d.args[2..]);
                while let Some(k) = o.next() {
                    match k.as_str() {
                        "max-size" | "size" => z.max_size = size_of(d, &o.val(&k)?)?,
                        "inactive" => z.inactive = secs_of(d, &o.val(&k)?)?,
                        other => return fail(d, format!("{other}: max-size или inactive")),
                    }
                }
                if p.caches.iter().any(|x| x.name == z.name) {
                    return fail(d, format!("зона {name} уже есть"));
                }
                p.caches.push(z);
            }
            "map" => {
                let (n, m) = p.map_block(d)?;
                defs.maps.insert(n, m);
            }
            "geo" => {
                let (n, g) = p.geo_block(d)?;
                defs.geos.insert(n, g);
            }
            "split" | "split-clients" => {
                let (n, m) = p.split_block(d)?;
                defs.maps.insert(n, m);
            }
            "mime" | "types" => {
                for t in d.items() {
                    for ext in &t.args {
                        cfg.types.insert(ext.trim_start_matches('.').to_ascii_lowercase(), t.name.clone());
                    }
                }
            }
            "stream" => {
                for st in p.stream(d)? {
                    if cfg.streams.iter().any(|x| x.listen == st.listen && x.udp == st.udp) {
                        return fail(d, format!("{}: слушается дважды", st.listen));
                    }
                    cfg.streams.push(st);
                }
            }
            _ if HANDLERS.contains(&k.as_str()) => return fail(d, "это директива маршрута: она внутри site или route"),
            _ => {
                if !p.scope(d, &mut scope)? {
                    return fail(d, "неизвестная директива");
                }
            }
        }
    }
    for d in sites {
        p.site(d, &scope, &mut cfg, &mut ports)?;
    }
    p.vars_checked()?;
    cfg.defs = Arc::new(defs);
    for (zone, line, file) in &p.caches_used {
        if !p.caches.iter().any(|z| &z.name == zone) {
            return Err(Error { line: *line, msg: format!("{file}: cache {zone}: нет `cache-zone {zone} ПАПКА`") });
        }
    }
    cfg.caches = p.caches;
    cfg.counts = p.counts;

    // TLS-порты: 443 (иначе первый) — главный, остальные отдают те же сайты.
    let mut tls: Vec<u16> = ports.tls.iter().map(|x| x.0).collect();
    tls.sort();
    tls.dedup();
    cfg.https_local_ports = tls.iter().copied().filter(|p| ports.tls.iter().filter(|(q, _)| q == p).all(|(_, l)| *l)).collect();
    match tls.as_slice() {
        // Sites on Unix sockets alone or on `quic-only` ports alone: neither 443 nor the HTTP/3
        // port is taken on TCP.
        [] if !cfg.unix_listens.is_empty() || !ports.quic.is_empty() => cfg.https_local = true,
        [] => {}
        [one] => cfg.https_port = Some(*one),
        many => {
            let main = if many.contains(&443) { 443 } else { many[0] };
            cfg.https_port = Some(main);
            cfg.https_more = many.iter().copied().filter(|p| *p != main).collect();
        }
    }
    // HTTP/3.
    cfg.quic_ports = ports.quic.clone();
    if ports.h3_all {
        let all: Vec<(u16, bool)> = if tls.is_empty() { if cfg.https_local { Vec::new() } else { vec![(443, false)] } } else { tls.iter().map(|p| (*p, cfg.https_local_ports.contains(p))).collect() };
        for q in all {
            if !cfg.quic_ports.iter().any(|x| x.0 == q.0) {
                cfg.quic_ports.push(q);
            }
        }
    }
    // PROXY protocol: на отмеченных портах; без отметок — на всех, если он включён глобально.
    if !ports.pp.is_empty() {
        if cfg.front.proxy_protocol.is_none() {
            cfg.front.proxy_protocol = Some(Vec::new());
        }
        ports.pp.sort();
        cfg.pp_ports = ports.pp.clone();
        ports.pp_optional.sort();
        cfg.pp_optional = ports.pp_optional.clone();
    }
    // Простой HTTP: 80 (иначе первый) — главный.
    let mut plain = ports.plain.clone();
    for s in &cfg.http_sites {
        for p in &s.http_ports {
            if !plain.iter().any(|(x, _)| x == p) {
                plain.push((*p, false));
            }
        }
    }
    if !plain.is_empty() {
        let main = plain.iter().position(|(p, _)| *p == 80).unwrap_or(0);
        let (mp, ml) = plain.remove(main);
        cfg.http_port = Some(mp);
        cfg.http_local = ml;
        cfg.http_listens = plain;
    } else if http_off || cfg.https_local {
        cfg.http_port = Some(0);
    }
    if cfg.sites.is_empty() && cfg.http_sites.is_empty() && cfg.streams.is_empty() {
        return Err(Error { line: 0, msg: "нет ни одного site и ни одного stream".into() });
    }
    let mut seen = HashSet::new();
    for s in &cfg.sites {
        for h in &s.hosts {
            if !seen.insert(h.clone()) {
                return Err(Error { line: 0, msg: format!("{} — в двух site", if h.is_empty() { "сайт по умолчанию (_)" } else { h }) });
            }
        }
    }
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_str(t: &str) -> Result<Config, Error> {
        parse(t, Path::new("/nonexistent/argentum.conf"))
    }

    #[test]
    fn certificates_argentum_issues() {
        let dir = crate::tuning::get().acme_dir.clone();
        // Let's Encrypt over HTTP-01: the site's names.
        let c = parse_str("site a.example.com, www.example.com {\n tls letsencrypt\n proxy 127.0.0.1:8080\n}\n").unwrap();
        let acme = c.sites[0].acme.clone().unwrap();
        assert_eq!(acme.how, AcmeHow::Http);
        assert_eq!(acme.names, vec!["a.example.com", "www.example.com"]);
        assert_eq!(acme.dir, format!("{dir}/certs/a.example.com+www.example.com"));
        assert_eq!(c.sites[0].cert.clone().unwrap(), (format!("{}/fullchain.pem", acme.dir), format!("{}/privkey.pem", acme.dir)));
        // Wildcard through Cloudflare, at the top level: every site has it.
        let c = parse_str("tls cloudflare example.com\nsite *.example.com {\n proxy 127.0.0.1:8080\n}\nsite example.com {\n respond 200\n}\n").unwrap();
        for s in &c.sites {
            let a = s.acme.clone().unwrap();
            assert_eq!((a.how, a.names), (AcmeHow::Cloudflare, vec!["example.com".to_string(), "*.example.com".to_string()]));
            assert_eq!(a.dir, format!("{dir}/certs/example.com+_.example.com"));
        }
        // Cloudflare from the site's names: a wildcard among them is fine.
        let c = parse_str("site *.example.org {\n tls cloudflare\n proxy 127.0.0.1:8080\n}\n").unwrap();
        assert_eq!(c.sites[0].acme.clone().unwrap().names, vec!["*.example.org"]);
        // A site's own files win over the top level's issuing.
        let c = parse_str("tls letsencrypt\nsite a.example.com {\n tls /c.pem /k.pem\n proxy 127.0.0.1:8080\n}\n").unwrap();
        assert!(c.sites[0].acme.is_none() && c.sites[0].cert.clone().unwrap().0 == "/c.pem");
        // What cannot be issued.
        for (conf, want) in [
            ("site *.example.com {\n tls letsencrypt\n proxy 1.2.3.4:80\n}\n", "wildcard"),
            ("site _ {\n tls letsencrypt\n proxy 1.2.3.4:80\n}\n", "имена"),
            ("site ~^a {\n tls cloudflare\n proxy 1.2.3.4:80\n}\n", "имена"),
            ("site 10.0.0.1 {\n tls letsencrypt\n proxy 1.2.3.4:80\n}\n", ""),
            ("site a.example.com {\n tls cloudflare bad_name\n proxy 1.2.3.4:80\n}\n", "домен"),
        ] {
            let e = parse_str(conf).map(|_| ()).unwrap_err();
            assert!(e.msg.contains(want), "{conf}: {}", e.msg);
        }
        // Any name with a domain: fine.
        assert!(parse_str("site _ {\n tls cloudflare example.com\n proxy 1.2.3.4:80\n}\n").is_ok());
    }

    /// VPN-нода: сайт-приманка и пути Xray.
    const NODE: &str = r#"
# сертификат на все сайты
tls /data/certs/example.com/fullchain.pem /data/certs/example.com/privkey.pem
compress zstd gzip
look caddy

site *.example.com {
    proxy 127.0.0.1:8088
}

site es.example.com {
    route /api/video/ {
        grpc host.docker.internal:7443
    }
    route = /api/v1/sync /api/v1/sync/* { proxy h2c://host.docker.internal:10443 }
    route = /assets/v3/connect { proxy host.docker.internal:1443 }
    proxy 127.0.0.1:8088
}
"#;

    #[test]
    fn a_node() {
        let c = parse_str(NODE).unwrap();
        assert!(c.h1 && c.h2);
        assert_eq!(c.flavor, Flavor::Caddy);
        assert!(c.forwarded);
        assert_eq!(c.sites.len(), 2);
        let es = &c.sites[1];
        assert_eq!(es.hosts, vec!["es.example.com"]);
        assert_eq!(es.cert.as_ref().unwrap().0, "/data/certs/example.com/fullchain.pem");
        assert_eq!(es.routes.encode, Some(vec![Encoding::Zstd, Encoding::Gzip]));
        // Точные — первыми, потом префикс; свой proxy сайта — последним.
        assert_eq!(es.routes.handles.len(), 3);
        let m = |i: usize, p: &str| es.routes.handles[i].matcher.as_ref().unwrap().matches(&http::Method::GET, p, &http::HeaderMap::new());
        // Точные: длиннее — раньше.
        assert!(m(0, "/assets/v3/connect") && !m(0, "/assets/v3/connect/x"));
        assert!(m(1, "/api/v1/sync") && m(1, "/api/v1/sync/x") && !m(1, "/api/v1/syncx"));
        assert!(m(2, "/api/video/Tun"));
        let grpc = &es.routes.handles[2].routes.proxies[0];
        assert_eq!(grpc.upstreams[0].kind, UpstreamKind::H2c);
        assert_eq!(grpc.upstreams[0].addr, "host.docker.internal:7443");
        assert_eq!(es.routes.handles[1].routes.proxies[0].upstreams[0].kind, UpstreamKind::H2c);
        assert_eq!(es.routes.proxies[0].upstreams[0].addr, "127.0.0.1:8088");
        assert_eq!(c.http_port, None);
        assert_eq!(c.https_port, None);
    }

    #[test]
    fn everything() {
        let c = parse_str(
            r#"
http3 on
listen 443 proxy-protocol
listen 8443
listen 127.0.0.1:5000
listen 80
listen 8080 http local
listen unix:/dev/shm/a.sock,0660
proxy-protocol from 10.0.0.0/8 timeout 3s
trust 173.245.48.0/20 private
client-ip-header CF-Connecting-IP
forwarded off
http-redirect 301
cache-zone main /var/cache/ag max-size 1g inactive 1h

map $http_upgrade $conn { default upgrade; '' close }
map $host $back hostnames { *.a.test a; default b }
geo $remote_addr $office { default 0; 10.0.0.0/8 1; list /nonexistent/cn.lst cn; list lists/a.lst a }
split $remote_addr $bucket { 30% a; * b }
mime { text/x-foo foo .bar }

group app {
    server 10.0.0.1:8080 weight 3 max-fails 2 fail-timeout 5s max-conns 10 slow-start 30s
    server https://10.0.0.2 backup tls-name b.internal
    server 10.0.0.3:80 down route c
    balance hash $request_uri consistent
    sticky srv expires 1h domain .a.test path /x httponly secure samesite strict
    check /health every 2s fails 3 passes 2 status 200-299 body ok header "Content-Type: json" mandatory
    retry 2 on 502 503 within 15s
    queue 50 timeout 10s
}

tls /c.pem /k.pem
header X-Frame-Options DENY
rate-limit 10/s burst 20 nodelay zone perip
conn-limit 5 key $binary_remote_addr status 429

site a.test .b.test ~^(?<sub>.+)\.c\.test$ {
    client-ca /ca.pem optional
    client-ip-from X-Real-IP
    http on
    allow 10.0.0.0/8
    deny all
    basic-auth "Admin" { alice $apr1$x$y }
    error-page 404 500 =200 /err.html
    max-body 10m
    set $x 1
    if $http_x_test = yes { return 403 }
    rewrite ^/old/(.*)$ /new/$1 last

    route /api/ {
        proxy app {
            retry off
        }
        request-header X-Real-IP $remote_addr
        request-header -Accept-Encoding
        header -Server
        cache main { key $request_uri; valid 200 302 10m; valid 404 1m; stale error timeout updating; ignore Set-Cookie }
        mirror /m
        auth-request /auth
        auth-set $user $upstream_http_x_user
        route /api/admin/ {
            methods GET allow 10.0.0.0/8
            proxy https://admin.internal/ { tls-verify off }
        }
    }
    route /api/ {
        match method POST
        respond 405 "no"
    }
    route ~* \.php$ {
        php unix:/run/php/fpm.sock
        root /var/www
        param APP_ENV prod
    }
    route ^ /static/ {
        files /var/www/static
        expires 30d
        browse
        etag off
    }
    route /old/ { alias /srv/old/ }
    route @fallback { proxy 127.0.0.1:9000 }
    route /legacy/ { scgi 127.0.0.1:4000 }
    route /py/ { uwsgi 127.0.0.1:4001 }
    route /fcgi/ { fastcgi 127.0.0.1:9001; cgi-index index.php; split-path "^(.+\.cgi)(/.*)$"; cgi-timeout 30s }
    route = /health { respond 200 ok }
    route /go { redirect permanent https://example.com/ }
    route /sub/ { proxy 127.0.0.1:7000; replace "a" "b" all; replace-types text/html text/css; internal }
    route /ws/ { proxy 127.0.0.1:7001; compress off }
    files /var/www
    try $uri $uri/ @fallback
}

site plain.test {
    tls off
    listen 8081 http
    respond "hi"
}

stream 2222 to 10.0.0.5:22 send-proxy v2
stream 53 udp to 10.0.0.6:53
stream unix:/dev/shm/x.sock,0666 to self
stream 9443 accept-proxy {
    sni a.test .b.test to 10.0.0.1:443 send-proxy v1
    to app
}
"#,
        )
        .unwrap();
        assert_eq!(c.https_port, Some(443));
        assert_eq!(c.https_more, vec![5000, 8443]);
        assert_eq!(c.https_local_ports, vec![5000]);
        assert!(c.quic_ports.iter().any(|q| q.0 == 443) && c.quic_ports.iter().any(|q| q.0 == 8443));
        assert_eq!(c.pp_ports, vec![443]);
        assert_eq!(c.front.proxy_timeout_ms, 3000);
        assert_eq!(c.front.proxy_protocol.as_ref().unwrap().len(), 1);
        assert!(c.front.trusted.len() > 1);
        assert_eq!(c.front.client_ip_headers, vec!["cf-connecting-ip"]);
        assert!(!c.forwarded);
        assert_eq!(c.redirect.as_ref().unwrap().code, 301);
        assert_eq!(c.http_port, Some(80));
        assert!(c.http_listens.contains(&(8080, true)) && c.http_listens.iter().any(|x| x.0 == 8081));
        assert_eq!(c.unix_listens, vec![UnixListen { path: "/dev/shm/a.sock".into(), mode: Some(0o660), proxy_required: false }]);
        assert_eq!(c.caches[0].name, "main");
        assert_eq!(c.types.get("bar").map(String::as_str), Some("text/x-foo"));
        assert!(c.defs.maps.contains_key("conn") && c.defs.maps.contains_key("bucket") && c.defs.geos.contains_key("office"));
        assert!(c.defs.maps["back"].hostnames);
        let office = &c.defs.geos["office"];
        assert_eq!(office.lists[0], ("/nonexistent/cn.lst".into(), "cn".to_string()));
        assert!(office.lists[1].0.ends_with("lists/a.lst"));
        assert_eq!(crate::script::geo(office, "10.1.1.1"), "1");

        let s = &c.sites[0];
        assert_eq!(s.hosts, vec!["a.test", "b.test", "*.b.test"]);
        assert_eq!(s.re_hosts.len(), 1);
        assert_eq!(s.client_auth.as_ref().unwrap().mode, ClientMode::Optional);
        assert_eq!(s.client_from.as_deref(), Some("x-real-ip"));
        assert_eq!(s.script.len(), 3);
        assert_eq!(s.named.len(), 1);
        // Сайт идёт и по простому HTTP.
        assert!(c.http_sites.iter().any(|h| h.hosts == s.hosts && h.http_ports == vec![80]));
        let px = |i: usize| &s.routes.handles[i].routes.proxies[0];
        // Порядок: = /health, ^ /static/, ~* php, /api/admin/, /api/ (POST раньше), ...
        let first = s.routes.handles[0].matcher.as_ref().unwrap();
        assert!(first.matches(&http::Method::GET, "/health", &http::HeaderMap::new()));
        assert!(px(1).files.as_ref().unwrap().autoindex);
        assert_eq!(px(1).files.as_ref().unwrap().expires, Some(30 * 86400));
        assert!(px(2).gateway.is_some() && px(2).loc_re.is_some());
        let gw = px(2).gateway.as_ref().unwrap();
        assert!(gw.params.iter().any(|p| p.0 == "SCRIPT_FILENAME") && gw.params.iter().any(|p| p.0 == "APP_ENV"));
        assert_eq!(gw.index.as_deref(), Some("index.php"));
        let admin = s.routes.handles.iter().find(|h| h.matcher.as_ref().unwrap().matches(&http::Method::GET, "/api/admin/x", &http::HeaderMap::new())).unwrap();
        let admin = &admin.routes.proxies[0];
        assert!(admin.upstreams[0].insecure);
        assert_eq!(admin.limit_except.as_ref().unwrap().0, vec!["GET", "HEAD"]);
        // Вложенный маршрут взял настройки родителя.
        assert!(admin.mirrors.contains(&"/m".to_string()));
        assert_eq!(admin.rewrite, Some(("/api/admin/".into(), "/".into())));
        let posts: Vec<_> = s.routes.handles.iter().filter(|h| h.matcher.as_ref().unwrap().all.len() == 2).collect();
        assert_eq!(posts.len(), 1);
        let api = s.routes.handles.iter().map(|h| &h.routes.proxies[0]).find(|p| p.lb.name == "app").unwrap();
        assert_eq!(api.upstreams.len(), 3);
        assert_eq!(api.upstreams[0].opts.weight, 3);
        assert_eq!(api.upstreams[0].opts.max_fails, 2);
        assert_eq!(api.upstreams[2].opts.max_fails, 1);
        assert!(api.upstreams[1].opts.backup && api.upstreams[2].opts.down);
        assert_eq!(api.upstreams[1].sni.as_deref(), Some("b.internal"));
        assert_eq!(api.lb.method, Method::Hash { key: "$request_uri".into(), consistent: true });
        assert_eq!(api.lb.sticky.as_ref().unwrap().cookie, "srv");
        let h = api.lb.health.as_ref().unwrap();
        assert_eq!((h.uri.as_str(), h.fails, h.passes, h.mandatory), ("/health", 3, 2, true));
        assert_eq!(h.headers, vec![("Content-Type".into(), "json".into())]);
        assert_eq!(api.lb.tries, 1); // retry off в proxy
        assert_eq!(api.lb.retry_status, vec![502, 503]);
        assert_eq!(api.lb.queue, Some((50, Duration::from_secs(10))));
        assert!(api.cache.is_some() && api.auth_request.is_some() && !api.auth_request_set.is_empty());
        assert!(api.set_headers.iter().any(|(k, v)| k == "Accept-Encoding" && v.is_empty()));
        assert!(api.hide_headers.contains(&"server".to_string()));
        assert_eq!(api.limit_req[0].zone, "perip");
        assert!(api.limit_req[0].delay.is_none());
        assert_eq!(api.limit_conn[0].status, 429);
        assert_eq!(api.access.len(), 2);
        assert!(api.auth.is_some());
        assert_eq!(api.max_body, Some(10 << 20));
        assert!(api.add_headers.iter().any(|(k, _)| k == "X-Frame-Options"));
        let sub = s.routes.handles.iter().map(|h| &h.routes.proxies[0]).find(|p| !p.sub_filters.is_empty()).unwrap();
        assert!(!sub.sub_filter_once && sub.internal && sub.sub_filter_types.len() == 2);
        let ws = s.routes.handles.iter().find(|h| h.routes.proxies[0].upstreams.first().is_some_and(|u| u.addr == "127.0.0.1:7001")).unwrap();
        assert_eq!(ws.routes.encode, Some(Vec::new()));
        // Свой обработчик сайта: файлы с try.
        let fb = &s.routes.proxies[0];
        assert_eq!(fb.files.as_ref().unwrap().try_files, vec!["$uri", "$uri/", "@fallback"]);

        let plain = c.http_sites.iter().find(|h| h.hosts == vec!["plain.test"]).unwrap();
        assert_eq!(plain.http_ports, vec![8081]);
        assert!(!c.sites.iter().any(|x| x.hosts == vec!["plain.test"]));

        assert_eq!(c.streams.len(), 4);
        assert_eq!(c.streams[0].proxy_protocol, 2);
        assert!(c.streams[1].udp);
        assert_eq!(c.streams[2].to, vec![Addr::Own]);
        assert_eq!(c.streams[2].mode, Some(0o666));
        let sni = &c.streams[3];
        assert!(sni.accept_proxy);
        assert_eq!(sni.sni[0].names, vec!["a.test", "b.test", "*.b.test"]);
        assert_eq!(sni.sni[0].proxy_protocol, 1);
        // Группа app: 10.0.0.1 трижды по весу, backup последним, down — нет.
        assert_eq!(sni.to.len(), 4);
    }

    #[test]
    fn errors_name_the_line() {
        let e = parse_str("tls a b\nsite x {\n  proxi 1.2.3.4:80\n}\n").unwrap_err();
        assert_eq!(e.line, 3);
        assert!(e.msg.contains("proxi"), "{}", e.msg);
        let e = parse_str("site x {\n tls a b\n header X $nope\n proxy 1.2.3.4:80\n}\n").unwrap_err();
        assert!(e.msg.contains("$nope"), "{}", e.msg);
        assert!(parse_str("site x {\n proxy 1.2.3.4:80\n}\n").unwrap_err().msg.contains("tls"));
        assert!(parse_str("site x { tls a b\n route / { cache z }\n}\n").unwrap_err().msg.contains("cache-zone"));
        assert!(parse_str("site x {").is_err());
        assert!(parse_str("}").is_err());
    }

    #[test]
    fn counts_and_their_limits() {
        let c = parse_str("tls a b\nmap $host $hit { default \"\" }\nsite x {\n count $hit\n if $hit { count other }\n route / { count \"r $uri\"; respond 200 }\n}\n").unwrap();
        assert!(matches!(&c.sites[0].script[..], [Op::Count(v, _), Op::If(_, b)] if v == "$hit" && matches!(&b[..], [Op::Count(o, _)] if o == "other")), "{:?}", c.sites[0].script);
        // It answers nothing by itself: what no route takes is answered as without it.
        assert!(parse_str("tls a b\nsite x {\n count $host\n route /a { respond 200 }\n}\n").unwrap().sites[0].routes.proxies.is_empty());
        let c = parse_str("tls a b\nsite x {\n count $host max 65536 idle 1h\n count $uri\n route / { count $host idle=60m max=65536; respond 200 }\n}\n").unwrap();
        assert_eq!(c.counts.iter().map(|l| (l.max, l.idle.map(|t| t.as_secs()))).collect::<Vec<_>>(), [(65536, Some(3600)), (1024, None)], "one table a value");
        for bad in ["count", "count a b", "count $nope", "count $host max", "count $host max 0", "count $host max 2000000", "count $host idle soon", "count $host idle 0"] {
            assert_eq!(parse_str(&format!("tls a b\nsite x {{\n {bad}\n respond 200\n}}\n")).unwrap_err().line, 3, "{bad}");
        }
        assert_eq!(parse_str("tls a b\nsite x {\n count $host max 5\n route / { count $host; respond 200 }\n}\n").unwrap_err().line, 4, "one table, two sizes");
    }

    #[test]
    fn lexing() {
        std::env::set_var("ARGENTUM_TEST_PORT", "9999");
        let c = parse_str("tls a b; site x { proxy 127.0.0.1:%{ARGENTUM_TEST_PORT}; header X-A \"a b\\\"c\"; header X-B 'p q' }\nsite y { tls a b; respond 200 \"%{ARGENTUM_NOPE:-def}\" }").unwrap();
        let p = &c.sites[0].routes.proxies[0];
        assert_eq!(p.upstreams[0].addr, "127.0.0.1:9999");
        assert_eq!(p.add_headers[0].1, "a b\"c");
        assert_eq!(c.sites[1].routes.proxies[0].respond.as_ref().unwrap().text, "def");
        // Регулярка со скобками без кавычек; перенос строки.
        let c = parse_str("tls a b\nsite x {\n route ~ ^/a{2}$ \\\n { respond 200 }\n}\n").unwrap();
        assert!(c.sites[0].routes.handles[0].routes.proxies[0].loc_re.as_ref().unwrap().is_match("/aa"));
    }

    #[test]
    fn unix_only_is_local() {
        let c = parse_str("tls a b\nlisten unix:/dev/shm/n.sock\nsite x { proxy 127.0.0.1:1 }\n").unwrap();
        assert!(c.https_local);
        assert_eq!(c.http_port, Some(0));
    }

    #[test]
    fn unix_listens() {
        let one = |l: &str| parse_str(&format!("tls a b\n{l}\nsite x {{ respond 200 }}\n")).map(|c| c.unix_listens);
        let u = |path: &str, mode, proxy_required| UnixListen { path: path.into(), mode, proxy_required };
        assert_eq!(one("listen unix:/run/s.sock").unwrap(), [u("/run/s.sock", Some(0o666), false)]);
        assert_eq!(one("listen /run/s.sock,0660 tls proxy-protocol").unwrap(), [u("/run/s.sock", Some(0o660), true)]);
        assert_eq!(one("listen unix:/run/s.sock mode 0600 proxy-protocol optional").unwrap(), [u("/run/s.sock", Some(0o600), false)]);
        assert_eq!(one("listen @@s proxy-protocol").unwrap(), [u("@@s", None, true)]);
        // The PROXY mark is the socket's own: the ports beside it take no header.
        let c = parse_str("tls a b\nlisten 443\nlisten unix:/run/s.sock proxy-protocol\nsite x { respond 200 }\n").unwrap();
        assert!(c.pp_ports.is_empty() && c.front.proxy_protocol.is_none());
        // One socket for several sites; two different ones on a path are a mistake.
        let two = |a: &str, b: &str| parse_str(&format!("tls a b\nsite x {{\n listen unix:/run/s.sock {a}\n respond 200\n}}\nsite y {{\n listen unix:/run/s.sock {b}\n respond 200\n}}\n"));
        assert_eq!(two("proxy-protocol", "proxy-protocol").unwrap().unix_listens.len(), 1);
        assert_eq!(two("proxy-protocol", "").unwrap_err().line, 7);
        assert_eq!(two("mode 0660", "").unwrap_err().line, 7);
        for bad in ["http", "quic", "quic-only", "local", "mode 9", "mode 1777", "optional", "mode 0660 mode"] {
            assert_eq!(one(&format!("listen unix:/run/s.sock {bad}")).unwrap_err().line, 2, "{bad}");
        }
        for bad in ["unix:run/s.sock", "unix:/run/", "@", "/run/s.sock,0660 mode 0600", "@s mode 0660", "@s,0660", "443 mode 0660", &format!("/{}", "s".repeat(107))] {
            assert_eq!(one(&format!("listen {bad}")).unwrap_err().line, 2, "{bad}");
        }
        assert!(one(&format!("listen /{}", "s".repeat(106))).is_ok());
        assert!(parse_str("site x {\n tls off\n listen unix:/run/s.sock\n respond 200\n}\n").unwrap_err().msg.contains("tls off"));
    }
}
