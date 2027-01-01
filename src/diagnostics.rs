//! Best-effort, bounded diagnostics containing only allowlisted metadata.
use std::{
    cell::Cell,
    io,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Instant,
};

#[cfg(unix)]
const LIMIT: u64 = 256 * 1024;
static DIRECTORY: Mutex<Option<PathBuf>> = Mutex::new(None);
static IO: Mutex<()> = Mutex::new(());
static NEXT: AtomicU64 = AtomicU64::new(1);
thread_local! { static CORRELATION: Cell<u64> = const { Cell::new(0) }; }

/// Set an app-private absolute directory; invalid or inaccessible directories disable writes.
pub fn configure(directory: &Path) {
    if let Ok(mut dir) = DIRECTORY.lock() {
        *dir = directory.is_absolute().then(|| directory.to_path_buf());
    }
}

#[cfg(windows)]
fn directory() -> Option<PathBuf> {
    // The Windows backend uses the current user's registry, independent of the vault path.
    Some(PathBuf::new())
}

#[cfg(unix)]
fn directory() -> Option<PathBuf> {
    if let Ok(dir) = DIRECTORY.lock() {
        if dir.is_some() {
            return dir.clone();
        }
    }
    #[cfg(target_os = "macos")]
    let base =
        std::env::var_os("HOME").map(|p| PathBuf::from(p).join("Library/Application Support"));
    #[cfg(all(
        unix,
        not(any(target_os = "macos", target_os = "ios", target_os = "android"))
    ))]
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local/state")));
    #[cfg(any(target_os = "ios", target_os = "android"))]
    let base: Option<PathBuf> = None;
    base.filter(|p| p.is_absolute())
        .map(|p| p.join("cryptofile/diagnostics"))
}

const FLUTTER: &str = include_str!("../bridge/src/flutter_events.txt");
fn allowed(s: &str) -> &'static str {
    include_str!("diagnostic_labels.txt")
        .lines()
        .chain(FLUTTER.lines())
        .find(|name| *name == s)
        .unwrap_or("unknown")
}

pub(crate) fn operation(op: &str) {
    let label = FLUTTER
        .lines()
        .find(|name| name.strip_prefix("op.") == Some(op))
        .unwrap_or("unknown");
    event("operation", label, None);
}

fn write(stage: &str, outcome: &str, code: Option<i64>, duration: u128, kind: &str) {
    let id = CORRELATION.with(Cell::get);
    let timestamp_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let line = format!("{{\"timestamp_ms\":{timestamp_ms},\"id\":{id},\"stage\":\"{}\",\"outcome\":\"{}\",\"kind\":\"{}\",\"code\":{},\"duration_ms\":{duration}}}\n", allowed(stage), allowed(outcome), allowed(kind), code.map_or("null".to_owned(), |v| v.to_string()));
    if let (Ok(_guard), Some(path)) = (IO.lock(), directory()) {
        let _ = storage::append(&path, line.as_bytes());
    }
}
/// Record an allowlisted event. Unrecognized values become `unknown`.
pub fn event(stage: &'static str, outcome: &'static str, code: Option<i64>) {
    write(stage, outcome, code, 0, "unknown");
}
/// A top-level request, correlated with events on the current thread.
pub struct Request {
    start: Instant,
    previous: u64,
    operation: &'static str,
}
impl Request {
    pub fn new(operation: &str) -> Self {
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let previous = CORRELATION.with(|c| c.replace(id));
        let operation = allowed(operation);
        write(operation, "start", None, 0, "unknown");
        Self {
            start: Instant::now(),
            previous,
            operation,
        }
    }
    pub fn finish(&self, result: &io::Result<impl Sized>) {
        let (outcome, code, kind) = match result {
            Ok(_) => ("success", None, "unknown"),
            Err(e) => (
                "failure",
                e.raw_os_error().map(i64::from),
                match e.kind() {
                    io::ErrorKind::Interrupted => "cancelled",
                    io::ErrorKind::PermissionDenied => "permission_denied",
                    io::ErrorKind::ConnectionRefused => "connection_refused",
                    io::ErrorKind::InvalidInput => "invalid_input",
                    io::ErrorKind::InvalidData => "invalid_data",
                    io::ErrorKind::NotFound => "not_found",
                    io::ErrorKind::AlreadyExists => "already_exists",
                    io::ErrorKind::Unsupported => "unsupported",
                    io::ErrorKind::TimedOut => "timed_out",
                    io::ErrorKind::UnexpectedEof => "unexpected_eof",
                    io::ErrorKind::WouldBlock => "would_block",
                    _ => "other",
                },
            ),
        };
        write(
            self.operation,
            outcome,
            code,
            self.start.elapsed().as_millis(),
            kind,
        );
    }
}
impl Drop for Request {
    fn drop(&mut self) {
        CORRELATION.with(|c| c.set(self.previous));
    }
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<'a> {
    #[serde(rename = "timestamp_ms")]
    _timestamp: u64,
    #[serde(rename = "id")]
    _id: u64,
    stage: &'a str,
    outcome: &'a str,
    kind: &'a str,
    #[serde(rename = "code")]
    _code: Option<i64>,
    #[serde(rename = "duration_ms")]
    _duration: u64,
}

/// Read bounded, sanitized diagnostic records.
pub fn read() -> String {
    match (IO.lock(), directory()) {
        (Ok(_guard), Some(path)) => {
            let raw = storage::read(&path).unwrap_or_default();
            let mut report = String::new();
            for line in raw.lines().filter(|line| line.len() <= 512) {
                // Another process may have edited the log. Never copy arbitrary text from disk.
                if let Ok(row) = serde_json::from_str::<Record>(line) {
                    if [row.stage, row.outcome, row.kind]
                        .iter()
                        .all(|s| allowed(s) == *s)
                    {
                        report.push_str(line);
                        report.push('\n');
                    }
                }
            }
            report
        }
        _ => String::new(),
    }
}
/// Remove diagnostic records, without affecting operation results.
pub fn clear() {
    if let (Ok(_guard), Some(path)) = (IO.lock(), directory()) {
        let _ = storage::clear(&path);
    }
}

#[cfg(unix)]
mod storage {
    use super::*;
    use rustix::fs::{mkdirat, openat, renameat, unlinkat, AtFlags, Mode, OFlags, CWD};
    use std::{
        fs::File,
        io::{Read, Write},
        os::unix::fs::MetadataExt,
        path::Component,
    };
    fn dir(path: &Path) -> io::Result<File> {
        if !path.is_absolute() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut fd = File::from(openat(
            CWD,
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        for component in path.components() {
            let Component::Normal(name) = component else {
                if component == Component::RootDir {
                    continue;
                }
                return Err(io::ErrorKind::InvalidInput.into());
            };
            match mkdirat(&fd, name, Mode::from_raw_mode(0o700)) {
                Ok(()) => (),
                Err(e) if e == rustix::io::Errno::EXIST => (),
                Err(e) => return Err(e.into()),
            }
            fd = File::from(openat(
                &fd,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
        }
        if fd.metadata()?.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(fd)
    }
    fn file(dir: &File, name: &str, flags: OFlags) -> io::Result<File> {
        let fd = File::from(openat(
            dir,
            name,
            flags | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::from_raw_mode(0o600),
        )?);
        let meta = fd.metadata()?;
        if !meta.is_file() || meta.mode() & 0o077 != 0 || meta.nlink() != 1 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(fd)
    }
    pub fn append(path: &Path, line: &[u8]) -> io::Result<()> {
        let dir = dir(path)?;
        let mut f = file(
            &dir,
            "events.jsonl",
            OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE,
        )?;
        if f.metadata()?.len().saturating_add(line.len() as u64) > LIMIT {
            drop(f);
            renameat(&dir, "events.jsonl", &dir, "events.1.jsonl")?;
            f = file(
                &dir,
                "events.jsonl",
                OFlags::WRONLY | OFlags::APPEND | OFlags::CREATE | OFlags::EXCL,
            )?;
        }
        f.write_all(line)
    }
    pub fn read(path: &Path) -> io::Result<String> {
        let dir = dir(path)?;
        let mut out = String::new();
        for name in ["events.1.jsonl", "events.jsonl"] {
            if let Ok(f) = file(&dir, name, OFlags::RDONLY) {
                let _ = f.take(LIMIT).read_to_string(&mut out);
            }
        }
        Ok(out)
    }
    pub fn clear(path: &Path) -> io::Result<()> {
        let dir = dir(path)?;
        for name in ["events.1.jsonl", "events.jsonl"] {
            let _ = unlinkat(&dir, name, AtFlags::empty());
        }
        Ok(())
    }
}
#[cfg(windows)]
mod storage {
    use super::*;
    use std::collections::VecDeque;
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};

    // One bounded record per value avoids rewriting the history on each event.
    const KEY: &str = r"Software\Cryptofile\Diagnostics";
    const COUNT: u32 = 256;
    static RECENT: Mutex<VecDeque<String>> = Mutex::new(VecDeque::new());

    fn append_to(key: &RegKey, line: &str) -> io::Result<()> {
        let slot = key.get_value::<u32, _>("next").unwrap_or(0) % COUNT;
        key.set_value(format!("event{slot}"), &line)?;
        key.set_value("next", &((slot + 1) % COUNT))
    }

    pub fn append(_: &Path, line: &[u8]) -> io::Result<()> {
        let line = std::str::from_utf8(line).map_err(|_| io::ErrorKind::InvalidData)?;
        if RegKey::predef(HKEY_CURRENT_USER)
            .create_subkey(KEY)
            .and_then(|(key, _)| append_to(&key, line))
            .is_err()
        {
            let mut recent = RECENT.lock().map_err(|_| io::ErrorKind::Other)?;
            if recent.len() >= COUNT as usize {
                recent.pop_front();
            }
            recent.push_back(line.to_owned());
        }
        Ok(())
    }

    fn read_from(key: &RegKey) -> String {
        let next = key.get_value::<u32, _>("next").unwrap_or(0) % COUNT;
        let mut out = String::new();
        for i in 0..COUNT {
            if let Ok(line) = key.get_value::<String, _>(format!("event{}", (next + i) % COUNT)) {
                if line.len() <= 512 {
                    out.push_str(&line);
                }
            }
        }
        out
    }

    pub fn read(_: &Path) -> io::Result<String> {
        let mut out = RegKey::predef(HKEY_CURRENT_USER)
            .open_subkey(KEY)
            .map(|key| read_from(&key))
            .unwrap_or_default();
        for line in RECENT.lock().map_err(|_| io::ErrorKind::Other)?.iter() {
            out.push_str(line);
        }
        Ok(out)
    }

    pub fn clear(_: &Path) -> io::Result<()> {
        RECENT.lock().map_err(|_| io::ErrorKind::Other)?.clear();
        let root = RegKey::predef(HKEY_CURRENT_USER);
        match root.delete_subkey(KEY) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    #[test]
    fn windows_registry_rotates_across_reopens() {
        let root = RegKey::predef(HKEY_CURRENT_USER);
        let path = format!(r"Software\Cryptofile\DiagnosticsTest{}", std::process::id());
        let (key, _) = root.create_subkey(&path).unwrap();
        for n in 0..=COUNT {
            append_to(&key, &format!("event{n}\n")).unwrap();
        }
        drop(key);
        let report = read_from(&root.open_subkey(&path).unwrap());
        root.delete_subkey(&path).unwrap();
        assert_eq!(report.lines().count(), COUNT as usize);
        assert!(report.starts_with("event1\n") && report.ends_with("event256\n"));
    }
}
#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn preserves_failure_details_but_rejects_untrusted_labels() {
        for label in [
            "webauthn.windows.registration",
            "requested_hmac_secret",
            "hresult",
            "prf_disabled",
            "drive.authorization",
            "invalid_client",
            "invalid_grant",
            "invalid_request",
            "invalid_scope",
            "unauthorized_client",
            "op.init",
            "invalid_signature",
        ] {
            assert_eq!(allowed(label), label);
        }
        assert_eq!(allowed("op.init\nsecret"), "unknown");
    }
    #[test]
    fn refuses_symlink_directory() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        let link = temp.path().join("link");
        symlink(&target, &link).unwrap();
        assert!(storage::append(&link, b"secret").is_err());
        assert!(!target.join("events.jsonl").exists());
    }
    #[test]
    fn sanitizes_and_rotates() {
        let temp = tempfile::tempdir().unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        configure(&temp.path().canonicalize().unwrap());
        clear();
        event("secret path", "token", None);
        assert!(
            !read().is_empty(),
            "mode {:?}",
            std::fs::metadata(temp.path()).unwrap()
        );
        assert!(!read().contains("secret path"));
        assert!(!read().contains("token"));
        storage::append(
            &temp.path().canonicalize().unwrap(),
            b"private path and token\n",
        )
        .unwrap();
        assert!(!read().contains("private path"));
        // Parallel tests can log between clear() and read(). Track our own records.
        let marker = format!(r#""code":{}"#, i64::MAX);
        for _ in 0..6000 {
            event("start", "success", Some(i64::MAX));
        }
        let report = read();
        assert!(report.len() <= 2 * LIMIT as usize);
        assert!(report.contains(&marker));
        assert!(temp.path().join("events.1.jsonl").exists());
        clear();
        assert!(!read().contains(&marker));
    }
}
