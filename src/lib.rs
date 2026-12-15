//! SigmaOS-finger — finger(1)-compatible user information lookup.
//!
//! Reads `/etc/passwd` for account data (GECOS fields) and scans the
//! utmp database (`/var/run/utmp`) for login sessions, then renders
//! short (`-s`) or long (`-l`) finger output like upstream finger.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::fs;
use std::path::Path;

/// Errors raised by this component.
#[derive(Debug, thiserror::Error)]
pub enum ComponentError {
    /// I/O failure.
    #[error("{0}")]
    Io(#[from] std::io::Error),
    /// Unknown user.
    #[error("no such user: {0}")]
    NoSuchUser(String),
}

/// Result alias.
pub type ComponentResult<T> = Result<T, ComponentError>;

/// A parsed `/etc/passwd` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    /// Login name.
    pub name: String,
    /// User ID.
    pub uid: u32,
    /// Group ID.
    pub gid: u32,
    /// GECOS field (comma-separated: full name, office, phone, ...).
    pub gecos: String,
    /// Home directory.
    pub home: String,
    /// Login shell.
    pub shell: String,
}

impl PasswdEntry {
    /// Split GECOS into (full name, office, phone) — first three fields.
    pub fn gecos_fields(&self) -> (String, String, String) {
        let mut it = self.gecos.split(',');
        (
            it.next().unwrap_or("").to_string(),
            it.next().unwrap_or("").to_string(),
            it.next().unwrap_or("").to_string(),
        )
    }
}

/// Parse `/etc/passwd` content into entries.
pub fn parse_passwd(data: &str) -> Vec<PasswdEntry> {
    data.lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            Some(PasswdEntry {
                name: f[0].to_string(),
                uid: f[2].parse().unwrap_or(0),
                gid: f[3].parse().unwrap_or(0),
                gecos: f[4].to_string(),
                home: f[5].to_string(),
                shell: f[6].to_string(),
            })
        })
        .collect()
}

/// Load `/etc/passwd` (or `path`).
pub fn load_passwd(path: &Path) -> ComponentResult<Vec<PasswdEntry>> {
    Ok(parse_passwd(&fs::read_to_string(path)?))
}

/// Find a user by exact or case-insensitive name.
pub fn find_user<'a>(entries: &'a [PasswdEntry], name: &str) -> Option<&'a PasswdEntry> {
    entries
        .iter()
        .find(|e| e.name == name)
        .or_else(|| entries.iter().find(|e| e.name.eq_ignore_ascii_case(name)))
}

/// A utmp login session record (x86_64 glibc `struct utmp`, 384 bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtcpSession {
    /// Login name.
    pub user: String,
    /// Terminal line (e.g. "pts/0", "tty1").
    pub line: String,
    /// Remote host, if any.
    pub host: String,
    /// Login time, seconds since epoch.
    pub login_time: i64,
}

const UTMP_RECORD_SIZE: usize = 384;
const UTMP_USER_PROCESS: i16 = 7;

fn cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn i32_at(rec: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes(rec[off..off + 4].try_into().unwrap_or([0; 4]))
}

fn i16_at(rec: &[u8], off: usize) -> i16 {
    i16::from_ne_bytes(rec[off..off + 2].try_into().unwrap_or([0; 2]))
}

/// Parse utmp binary records into login sessions.
pub fn parse_utmp(data: &[u8]) -> Vec<UtcpSession> {
    data.chunks_exact(UTMP_RECORD_SIZE)
        .filter(|rec| i16_at(rec, 0) == UTMP_USER_PROCESS)
        .map(|rec| UtcpSession {
            user: cstr(&rec[44..76]),
            line: cstr(&rec[8..40]),
            host: cstr(&rec[76..332]),
            login_time: i32_at(rec, 340) as i64,
        })
        .filter(|s| !s.user.is_empty())
        .collect()
}

/// Load utmp sessions from `path` (e.g. `/var/run/utmp`).
pub fn load_utmp(path: &Path) -> ComponentResult<Vec<UtcpSession>> {
    match fs::read(path) {
        Ok(data) => Ok(parse_utmp(&data)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.into()),
    }
}

/// Sessions for a given user.
pub fn sessions_for<'a>(sessions: &'a [UtcpSession], user: &str) -> Vec<&'a UtcpSession> {
    sessions.iter().filter(|s| s.user == user).collect()
}

/// Format a login time like finger: "Mon DD HH:MM" (local time assumed UTC
/// offset 0 for determinism in tests; callers may pass pre-formatted).
pub fn format_login_time(secs: i64) -> String {
    // Days since epoch → civil date (Howard Hinnant algorithm).
    let days = secs.div_euclid(86400);
    let secs_of_day = secs.rem_euclid(86400);
    let (h, m) = (secs_of_day / 3600, (secs_of_day % 3600) / 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let _yr = if mo <= 2 { y + 1 } else { y };
    const WDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    // 1970-01-01 was Thursday.
    let wday = WDAYS[(days.rem_euclid(7) + 4) as usize % 7];
    let _ = wday;
    format!("{:02} {:02} {:02}:{:02}", mo, d, h, m)
}

/// Short-format line for one logged-in user (finger -s style).
pub fn short_line(user: &PasswdEntry, sessions: &[&UtcpSession]) -> String {
    let (name, _office, _phone) = user.gecos_fields();
    let name = if name.is_empty() { "???" } else { &name };
    if sessions.is_empty() {
        return format!("{:<8} {:<12} *      {}", user.name, name, "No Logins");
    }
    let mut out = String::new();
    for (i, s) in sessions.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let where_ = if s.host.is_empty() {
            "".to_string()
        } else {
            format!(" ({})", s.host)
        };
        out.push_str(&format!(
            "{:<8} {:<12} {:<8} {} {}{}",
            user.name,
            name,
            s.line,
            format_login_time(s.login_time),
            where_,
            ""
        ));
    }
    out
}

/// Long-format finger output for a user (finger -l style).
pub fn long_output(
    user: &PasswdEntry,
    sessions: &[&UtcpSession],
    plan: Option<&str>,
    project: Option<&str>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Login: {:<16}Name: {}\n",
        user.name,
        user.gecos_fields().0
    ));
    out.push_str(&format!(
        "Directory: {}\tShell: {}\n",
        user.home, user.shell
    ));
    if !sessions.is_empty() {
        out.push_str("On since ");
        let mut first = true;
        for s in sessions {
            if !first {
                out.push_str(", ");
            }
            first = false;
            out.push_str(&format!(
                "{} on {}",
                format_login_time(s.login_time),
                s.line
            ));
            if !s.host.is_empty() {
                out.push_str(&format!(" from {}", s.host));
            }
        }
        out.push('\n');
    } else {
        out.push_str("Never logged in.\n");
    }
    let (_n, office, phone) = user.gecos_fields();
    if !office.is_empty() || !phone.is_empty() {
        out.push_str(&format!(
            "Office: {}{}\n",
            office,
            if !phone.is_empty() { ", " } else { "" }
        ));
        if !phone.is_empty() {
            out.push_str(&format!("Phone: {}\n", phone));
        }
    }
    if let Some(p) = project {
        out.push_str(&format!("Project: {}\n", p.trim_end()));
    }
    if let Some(p) = plan {
        out.push_str(&format!("Plan:\n{}", p.trim_end()));
        if !p.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}
