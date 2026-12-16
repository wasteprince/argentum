//! Errors to stderr, and nothing else: no access log, no files. The same kind of error is
//! written at most once a second (with how many were left out), so a flood of bad clients never
//! fills a disk; Docker's own log rotation keeps the rest small.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

static SEEN: Mutex<Option<HashMap<&'static str, (Instant, u64)>>> = Mutex::new(None);

pub fn stamp() -> String {
    let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
    let s = d.as_secs();
    let (h, m, sec) = ((s / 3600) % 24, (s / 60) % 60, s % 60);
    let days = s / 86400;
    // The civil date from days since 1970 (Howard Hinnant's algorithm).
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    format!("{year:04}-{month:02}-{day:02} {h:02}:{m:02}:{sec:02}")
}

/// Writes a line of the start, a reload, a fatal error (log_level error and info).
pub fn info(msg: &str) {
    if crate::tuning::get().log_level != crate::tuning::LogLevel::Off {
        eprintln!("{} {msg}", stamp());
    }
}

/// Writes a line only at log_level info: reloads, certificates, sockets.
pub fn detail(msg: &str) {
    if crate::tuning::get().log_level == crate::tuning::LogLevel::Info {
        eprintln!("{} {msg}", stamp());
    }
}

/// Writes an error of a kind, at most once a second for the kind.
pub fn error(kind: &'static str, msg: &str) {
    let t = crate::tuning::get();
    if t.log_level == crate::tuning::LogLevel::Off {
        return;
    }
    let every = t.log_same_error_every;
    let mut g = SEEN.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    let now = Instant::now();
    let e = m.entry(kind).or_insert((now.checked_sub(every + std::time::Duration::from_secs(1)).unwrap_or(now), 0));
    if !every.is_zero() && now.duration_since(e.0) < every {
        e.1 += 1;
        return;
    }
    let skipped = std::mem::replace(&mut e.1, 0);
    e.0 = now;
    drop(g);
    if skipped > 0 {
        eprintln!("{} {kind}: {msg} (and {skipped} more since)", stamp());
    } else {
        eprintln!("{} {kind}: {msg}", stamp());
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_date() {
        let s = super::stamp();
        assert_eq!(s.len(), 19);
        assert!(s.starts_with("20"));
    }
}
