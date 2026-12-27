//! Shared, bounded request handler for Flutter and the recovery executable.
mod peer;
mod settings;
use crate::{
    repository::{hex, parse_id, Repository},
    ObjectId, MAX_FILE,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
pub use settings::{configured, valid_rp};
use std::{
    fs::File,
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroizing;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid request")
}
pub fn import_file(repo: &Repository, path: &Path) -> io::Result<ObjectId> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(invalid());
    }
    repo.import_reader(
        path.file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(invalid)?,
        file,
        meta.len(),
    )
}
pub fn export_file(
    repo: &Repository,
    root: &Path,
    id: ObjectId,
    name: &str,
    dest: &Path,
) -> io::Result<()> {
    export_guarded(root, dest, |f| repo.restore_to(id, name, f), || Ok(()))
}
pub fn export(root: &Path, dest: &Path, bytes: Zeroizing<Vec<u8>>) -> io::Result<()> {
    export_guarded(root, dest, |f| f.write_all(&bytes), || Ok(()))
}
pub(crate) fn export_guarded(
    root: &Path,
    dest: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = parent.canonicalize()?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(invalid)?;
    if !crate::repository::safe_name(name) || parent.starts_with(root.canonicalize()?) {
        return Err(invalid());
    }
    // Keep the resolved directory stable through staging and the no-clobber rename.
    #[cfg(windows)]
    let _parents = {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        let mut handles = Vec::new();
        for ancestor in parent
            .ancestors()
            .filter(|p| p.is_absolute())
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
        {
            let dir = File::options()
                .read(true)
                .share_mode(3)
                .custom_flags(0x02000000 | 0x00200000)
                .open(ancestor)?;
            if dir.metadata()?.file_attributes() & 0x400 != 0 {
                return Err(invalid());
            }
            handles.push(dir);
        }
        handles
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let directory = File::open(&parent)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let parent = {
        use std::os::fd::AsRawFd;
        let fd = std::path::PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        if fd.canonicalize()? != parent {
            return Err(invalid());
        }
        fd
    };
    crate::publish_guarded(&parent.join(name), write, check)
}
pub fn key(text: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(parse_id(text)?.0))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    op: &'a str,
    hardware: Option<&'a str>,
    #[serde(default)]
    offline_restore: bool,
    #[serde(default)]
    defer_backup: bool,
    #[serde(default)]
    auto_upload: bool,
    #[serde(default)]
    auto_scrub: bool,
    secret: Option<&'a str>,
    session: Option<&'a str>,
    path: Option<String>,
    name: Option<String>,
    snapshot: Option<&'a str>,
    percent: Option<u8>,
    header: Option<&'a str>,
    heads: Option<Vec<&'a str>>,
    data: Option<&'a str>,
    proof: Option<&'a str>,
}
struct Session {
    handle: Zeroizing<[u8; 32]>,
    secret: Zeroizing<[u8; 32]>,
    root: std::path::PathBuf,
    read_only: bool,
    last: std::time::Instant,
}
static SESSION: std::sync::Mutex<Option<Session>> = std::sync::Mutex::new(None);
struct ReplicaSession {
    reviewed: Option<ObjectId>,
    root: std::path::PathBuf,
    handle: Zeroizing<[u8; 32]>,
    repo: std::sync::Arc<Repository>,
    last: std::time::Instant,
}
static REPLICA: std::sync::Mutex<Option<ReplicaSession>> = std::sync::Mutex::new(None);
pub fn lock_session() {
    crate::oauth::mobile::clear();
    *REPLICA.lock().unwrap_or_else(|e| e.into_inner()) = None;
    *SESSION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}
fn resume(root: &Path, handle: &str, read_only: bool) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut state = SESSION.lock().map_err(|_| invalid())?;
    let current = state.as_mut().ok_or(io::ErrorKind::PermissionDenied)?;
    if current.last.elapsed() >= std::time::Duration::from_secs(300) {
        *state = None;
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if current.root != root || current.read_only != read_only || current.handle != key(handle)? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    current.last = std::time::Instant::now();
    Ok(current.secret.clone())
}
pub const MAX_REQUEST: usize = MAX_FILE.div_ceil(3) * 4 + 8192;
pub fn client(root: &Path, input: &[u8]) -> io::Result<Value> {
    dispatch(root, input, None, None)
}
pub fn hardware_client(
    root: &Path,
    input: &[u8],
    rp: &str,
    adapter: &mut dyn crate::repository::Authenticator,
) -> io::Result<Value> {
    dispatch(root, input, Some((rp, adapter)), None)
}
pub fn dispatch(
    root: &Path,
    input: &[u8],
    hardware: Option<(&str, &mut dyn crate::repository::Authenticator)>,
    trusted: Option<&Path>,
) -> io::Result<Value> {
    dispatch_guarded(root, input, hardware, trusted, || Ok(()))
}
pub fn dispatch_guarded(
    root: &Path,
    input: &[u8],
    hardware: Option<(&str, &mut dyn crate::repository::Authenticator)>,
    trusted: Option<&Path>,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    dispatch_host(root, input, hardware, trusted, None, check)
}

/// Platform key storage. Neither the credential nor the device secret enters Dart.
pub trait Custody {
    fn drive_available(&self) -> bool {
        true
    }
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>>;
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()>;
    fn remove(&self, name: &str) -> io::Result<()>;
}
pub fn dispatch_host(
    root: &Path,
    input: &[u8],
    hardware: Option<(&str, &mut dyn crate::repository::Authenticator)>,
    trusted: Option<&Path>,
    custody: Option<&dyn Custody>,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    dispatch_host_with_power(root, input, hardware, trusted, custody, check, false)
}

pub fn dispatch_host_with_power(
    root: &Path,
    input: &[u8],
    hardware: Option<(&str, &mut dyn crate::repository::Authenticator)>,
    trusted: Option<&Path>,
    custody: Option<&dyn Custody>,
    check: impl Fn() -> io::Result<()>,
    on_ac: bool,
) -> io::Result<Value> {
    let request = parse_request(root, input)?;
    let mobile = crate::oauth::mobile::client();
    if request.0.op == "get-config" && cfg!(any(target_os = "ios", target_os = "android")) {
        let ready = mobile.is_some();
        return Ok(
            json!({"ok":true,"hardware_available":false,"enrollment_available":false,"drive_available":ready,"google_configured":ready,"mobile_oauth":ready,"play_services":cfg!(target_os="android")}),
        );
    }
    dispatch_configured(
        root, request, hardware, trusted, custody, custody, check, on_ac, mobile,
    )
}

fn parse_request<'a>(root: &Path, input: &'a [u8]) -> io::Result<(Request<'a>, usize)> {
    if input.len() > MAX_REQUEST || !root.is_absolute() {
        return Err(invalid());
    }
    Ok((
        serde_json::from_slice(input).map_err(|_| invalid())?,
        input.len(),
    ))
}
pub struct HardwareHost<'a> {
    pub direct: Option<&'a mut dyn crate::repository::Authenticator>,
    pub webauthn: Option<&'a mut dyn crate::repository::Authenticator>,
    pub custody: Option<&'a dyn Custody>,
    pub drive_custody: Option<&'a dyn Custody>,
}
fn valid_passkey_rp(rp: &str) -> bool {
    rp == "localhost" || valid_rp(rp)
}

pub fn dispatch_with_settings(
    root: &Path,
    input: &[u8],
    host: HardwareHost<'_>,
    base: &Path,
    check: impl Fn() -> io::Result<()>,
    on_ac: bool,
) -> io::Result<Value> {
    dispatch_with_passkeys(root, input, host, base, check, on_ac, None)
}

#[allow(clippy::too_many_arguments)]
pub fn dispatch_with_passkeys<'a>(
    root: &Path,
    input: &[u8],
    host: HardwareHost<'a>,
    base: &Path,
    check: impl Fn() -> io::Result<()>,
    on_ac: bool,
    passkeys: Option<(&'a str, &'a mut dyn crate::repository::Authenticator)>,
) -> io::Result<Value> {
    use crate::keys::{PrfMode, CTAP2_RP_ID};
    let (req, size) = parse_request(root, input)?;
    let drive_custody = host.drive_custody.or(
        if cfg!(any(windows, target_os = "android", target_os = "ios")) {
            host.custody
        } else {
            None
        },
    );
    let drive = drive_custody
        .and_then(|store| {
            let id = crate::oauth::desktop_client()?;
            // Other operations check the store on access. Keep keyring I/O off local file requests.
            if matches!(
                req.op,
                "get-config" | "unlock" | "list" | "restore-drive" | "start-replica"
            ) && !store.drive_available()
            {
                return None;
            }
            Some(id)
        })
        .or_else(crate::oauth::mobile::client);
    let legacy = || {
        host.custody
            .map(settings::legacy_rp)
            .transpose()
            .map(Option::flatten)
    };
    let direct = host.direct.filter(|a| a.mode() == PrfMode::Ctap2HmacSecret);
    let passkeys = passkeys.filter(|(rp, a)| valid_passkey_rp(rp) && a.mode() == PrfMode::Passkey);
    if req.op == "get-config" {
        let enrollment = direct.is_some();
        let unlock = enrollment || (host.webauthn.is_some() && legacy()?.is_some());
        let mut result = json!({"ok":true,"hardware_available":unlock,"drive_available":drive.is_some(),"google_configured":drive.is_some(),"enrollment_available":enrollment});
        if passkeys.is_some() {
            result["passkey_available"] = json!(true);
        }
        if cfg!(any(target_os = "android", target_os = "ios")) {
            result["mobile_oauth"] = json!(drive.is_some());
            result["play_services"] = json!(cfg!(target_os = "android"));
        }
        return Ok(result);
    }
    let rp;
    let hardware = if req.hardware.is_none() {
        None
    } else {
        let mode = if req.op == "init" {
            if matches!(req.hardware, Some("passkey-only" | "passkey-with-recovery")) {
                PrfMode::Passkey
            } else {
                PrfMode::Ctap2HmacSecret
            }
        } else {
            Repository::hardware_mode(root)?
        };
        Some(match mode {
            PrfMode::Passkey => passkeys.ok_or(io::ErrorKind::Unsupported)?,
            PrfMode::Ctap2HmacSecret => (CTAP2_RP_ID, direct.ok_or(io::ErrorKind::Unsupported)?),
            PrfMode::WebAuthn => {
                rp = legacy()?.ok_or(io::ErrorKind::Unsupported)?;
                (
                    rp.as_str(),
                    host.webauthn
                        .filter(|a| a.mode() == PrfMode::WebAuthn)
                        .ok_or(io::ErrorKind::Unsupported)?,
                )
            }
        })
    };
    dispatch_configured(
        root,
        (req, size),
        hardware,
        Some(base),
        host.custody,
        drive_custody,
        check,
        on_ac,
        drive,
    )
}

#[allow(clippy::too_many_arguments)]
fn dispatch_configured(
    root: &Path,
    (req, size): (Request<'_>, usize),
    hardware: Option<(&str, &mut dyn crate::repository::Authenticator)>,
    trusted: Option<&Path>,
    custody: Option<&dyn Custody>,
    drive_custody: Option<&dyn Custody>,
    check: impl Fn() -> io::Result<()>,
    on_ac: bool,
    drive_config: Option<&str>,
) -> io::Result<Value> {
    crate::diagnostics::operation(req.op);
    if req.defer_backup && (req.op != "init" || req.hardware.is_none() || trusted.is_none()) {
        return Err(invalid());
    }
    if req.offline_restore
        && !matches!(
            req.op,
            "unlock" | "list" | "verify" | "export" | "document" | "scrub"
        )
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if [
        req.hardware,
        if req.op == "confirm-recovery-key" {
            None
        } else {
            req.secret
        },
        req.session,
    ]
    .iter()
    .flatten()
    .count()
        > 1
        || (req.op == "unlock" && req.secret.is_none())
    {
        return Err(invalid());
    }
    if req.op == "init" && (req.session.is_some() || req.secret.is_some()) {
        return Err(invalid());
    }
    let path = || {
        req.path
            .as_deref()
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .ok_or_else(invalid)
    };
    // Refresh tokens are issued to one OAuth client. Never replay a token from
    // the user-configured preview or another platform under a new client ID.
    let drive_slot = |repo: &Repository, client_id: &str| {
        let mut hash = blake3::Hasher::new();
        hash.update(repo.drive_slot().as_bytes());
        hash.update(client_id.as_bytes());
        format!("google-{}", hash.finalize().to_hex())
    };
    let drive_access = |repo: &Repository| {
        let client_id = drive_config.ok_or(io::ErrorKind::Unsupported)?;
        let Some(store) = drive_custody else {
            return crate::oauth::mobile::access(&drive_slot(repo, client_id));
        };
        let refresh = store.load(&drive_slot(repo, client_id)).inspect_err(|_| {
            crate::diagnostics::event("drive.token_store.load", "failure", None);
        })?;
        check()?;
        crate::oauth::refresh(
            client_id,
            std::str::from_utf8(&refresh).map_err(|_| invalid())?,
        )
    };
    if req.op == "replica-tick" {
        let handle = key(req.session.ok_or_else(invalid)?)?;
        let (repo, reviewed) = {
            let mut slot = REPLICA.lock().map_err(|_| invalid())?;
            let current = slot.as_mut().ok_or_else(invalid)?;
            if current.last.elapsed() >= std::time::Duration::from_secs(300) {
                *slot = None;
                return Err(invalid());
            }
            if current.root != root
                || current.handle != handle
                || trusted.is_none()
                || custody.is_none()
            {
                return Err(invalid());
            }
            current.last = std::time::Instant::now();
            (current.repo.clone(), current.reviewed)
        };
        if !on_ac {
            return Ok(json!({"ok":true,"status":"battery","pending":0}));
        }
        let (status, pending) = repo.replicate(&drive_access(&repo)?, reviewed, &check)?;
        check()?;
        return Ok(json!({"ok":true,"status":status,"pending":pending}));
    }
    if req.op == "restore-drive" {
        if drive_custody.is_none()
            || root.try_exists()?
            || req.secret.is_some()
            || req.session.is_some()
            || req.hardware.is_some()
        {
            return Err(invalid());
        }
        let id = drive_config.ok_or(io::ErrorKind::Unsupported)?;
        let inventory = crate::repository::inventory::read_inventory(
            path()?,
            parse_id(req.header.ok_or_else(invalid)?)?,
        )?;
        let snapshot = inventory.snapshot;
        let access = crate::oauth::authorize_once(id, &check)?;
        crate::repository::restore_drive::restore_drive(
            root,
            inventory,
            &crate::sync::Drive::new(&access),
            check,
        )?;
        return Ok(json!({"ok":true,"snapshot":hex(snapshot)}));
    }
    if !req.offline_restore && root.join("pinned-snapshot").try_exists()? {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if matches!(req.op, "peer-request" | "peer-list" | "peer-export") {
        if size > 32768 || req.hardware.is_some() || req.secret.is_some() || req.session.is_some() {
            return Err(invalid());
        }
        return peer::operate(
            root,
            &req,
            custody.ok_or(io::ErrorKind::Unsupported)?,
            check,
        );
    }
    if req.op == "enroll-copy" {
        if req.hardware != Some("primary") {
            return Err(invalid());
        }
        let (rp, adapter) = hardware.ok_or(io::ErrorKind::Unsupported)?;
        Repository::enroll_copy(
            root,
            trusted.ok_or_else(invalid)?,
            rp,
            adapter,
            parse_id(req.header.ok_or_else(invalid)?)?,
            parse_id(req.snapshot.ok_or_else(invalid)?)?,
            check,
        )?;
        return Ok(json!({"ok":true}));
    }
    if let Some(base) = trusted {
        if req.op != "init" && !req.offline_restore {
            Repository::check_identity(root, base)?;
        }
    }
    let mut hardware = hardware;
    let mut platform = || {
        hardware
            .take()
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))
    };
    if matches!(req.op, "add-recovery-key" | "confirm-recovery-key") {
        if req.hardware != Some("primary") || req.session.is_some() {
            return Err(invalid());
        }
        let base = trusted.ok_or_else(invalid)?;
        let (rp, adapter) = platform()?;
        if req.op == "add-recovery-key" {
            if req.secret.is_some() || req.header.is_some() || req.proof.is_some() {
                return Err(invalid());
            }
            let (secret, header, proof) =
                Repository::prepare_recovery(root, base, rp, adapter, check)?;
            return Ok(
                json!({"secret":hex(ObjectId(*secret)),"header":hex(header),"proof":STANDARD.encode(proof)}),
            );
        }
        let secret = key(req.secret.ok_or_else(invalid)?)?;
        let header = parse_id(req.header.ok_or_else(invalid)?)?;
        let proof = STANDARD
            .decode(req.proof.ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        Repository::confirm_recovery(root, base, rp, adapter, &secret, (header, &proof), check)?;
        return Ok(json!({"ok":true}));
    }
    if req.op == "add-backup-key" {
        if req.hardware != Some("primary") {
            return Err(invalid());
        }
        let (rp, adapter) = platform()?;
        Repository::add_backup_key(root, trusted.ok_or_else(invalid)?, rp, adapter, check)?;
        return Ok(json!({"ok":true}));
    }
    if req.op == "drill" {
        if req.hardware != Some("backup") {
            return Err(invalid());
        }
        let (rp, adapter) = platform()?;
        Repository::drill(root, path()?, rp, adapter)?;
        return Ok(json!({"ok":true}));
    }
    if req.op == "init" {
        if let Some(policy) = req.hardware {
            let (rp, adapter) = platform()?;
            let (offline, passkey) = match policy {
                "with-recovery" => (true, false),
                "hardware-only" => (false, false),
                "passkey-with-recovery" => (true, true),
                "passkey-only" => (false, true),
                _ => return Err(invalid()),
            };
            if (adapter.mode() == crate::keys::PrfMode::Passkey) != passkey
                || (passkey && !valid_passkey_rp(rp))
            {
                return Err(invalid());
            }
            let secret = Repository::setup_hardware(root, rp, adapter, offline, req.defer_backup)?;
            if let Some(base) = trusted {
                Repository::initialize_checkpoint(root, base)?;
            }
            return Ok(json!({"ok":true,"secret":secret.map(|s|hex(ObjectId(*s)))}));
        }
        return Ok(json!({"secret":hex(ObjectId(*Repository::create(root)?))}));
    }
    if req.op == "rotate" {
        if !matches!(req.hardware, Some("primary" | "backup")) {
            return Err(invalid());
        }
        let base = trusted.ok_or_else(invalid)?;
        let (rp, adapter) = platform()?;
        let backup = req.hardware == Some("backup");
        let owner = Repository::open_hardware(root, rp, adapter, backup)?.checked(base)?;
        if owner.peer_header() != req.header.ok_or_else(invalid)? {
            return Err(invalid());
        }
        let id = owner.rotate_copy(
            path()?,
            base,
            parse_id(req.snapshot.ok_or_else(invalid)?)?,
            (rp, adapter, backup),
            check,
        )?;
        return Ok(json!({"ok":true,"snapshot":hex(id)}));
    }
    if req.op == "approve" {
        if size > 32768 || !matches!(req.hardware, Some("primary" | "backup")) {
            return Err(invalid());
        }
        let request: crate::keys::Request = peer::decode(req.data.ok_or_else(invalid)?)?;
        let confirmed = parse_id(req.name.as_deref().ok_or_else(invalid)?)?.0;
        if request.code()? != confirmed {
            return Err(invalid());
        }
        let (rp, adapter) = platform()?;
        let backup = req.hardware == Some("backup");
        let owner = Repository::open_hardware(root, rp, adapter, backup)?
            .checked(trusted.ok_or_else(invalid)?)?;
        if owner.needs_drill()? || owner.peer_header() != req.header.ok_or_else(invalid)? {
            return Err(invalid());
        }
        check()?;
        let grant = owner.approve_peer_hardware(rp, adapter, backup, request, confirmed)?;
        check()?;
        return Ok(json!({"ok":true,"grant":STANDARD.encode(serde_json::to_vec(&grant)?)}));
    }
    let repo = match req.hardware {
        Some(role @ ("primary" | "backup")) => {
            let (rp, adapter) = platform()?;
            Repository::open_hardware(root, rp, adapter, role == "backup")?
        }
        Some(_) => return Err(invalid()),
        None => {
            let secret = match req.session {
                Some(handle) => resume(root, handle, req.offline_restore)?,
                None => key(req.secret.ok_or_else(invalid)?)?,
            };
            Repository::open(root, &secret)?
        }
    };
    let repo = match trusted {
        Some(base) if repo.is_hardware() && !req.offline_restore => repo.checked(base)?,
        _ => repo,
    };
    check()?;
    if req.op == "start-replica" {
        if req.hardware.is_none()
            || trusted.is_none()
            || repo.recovery_only()
            || repo.needs_drill()?
            || req.header != Some(repo.peer_header().as_str())
            || drive_config.is_none()
        {
            return Err(invalid());
        }
        let reviewed = req.snapshot.map(parse_id).transpose()?;
        if let Some(id) = reviewed {
            let history = repo.history(&[id])?;
            if history
                .iter()
                .filter(|r| r.head)
                .map(|r| &r.snapshot)
                .ne([&hex(id)])
            {
                return Err(invalid());
            }
        }
        repo.bind_replica(&drive_access(&repo)?)?;
        let handle = Zeroizing::new(crate::keys::random()?);
        let response = json!({"ok":true,"replica":hex(ObjectId(*handle))});
        let mut slot = REPLICA.lock().map_err(|_| invalid())?;
        check()?;
        *slot = Some(ReplicaSession {
            reviewed,
            root: root.to_owned(),
            handle,
            repo: std::sync::Arc::new(repo),
            last: std::time::Instant::now(),
        });
        return Ok(response);
    }
    let name = || req.name.as_deref().ok_or_else(invalid);
    let snapshot = || parse_id(req.snapshot.ok_or_else(invalid)?);
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|t| t.as_secs())
            .map_err(|_| invalid())
    };
    if matches!(
        req.op,
        "connect-drive"
            | "disconnect-drive"
            | "sync-drive"
            | "check-drive"
            | "begin-drive"
            | "finish-drive"
    ) {
        if repo.recovery_only() || repo.needs_drill()? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let client_id = drive_config.ok_or(io::ErrorKind::Unsupported)?;
        let slot = drive_slot(&repo, client_id);
        match req.op {
            "begin-drive" if drive_custody.is_none() => {
                return Ok(
                    json!({"url":crate::oauth::mobile::begin(slot,client_id,&check)?,"ok":true}),
                )
            }
            "finish-drive" if drive_custody.is_none() => crate::oauth::mobile::finish(
                &slot,
                client_id,
                req.path.as_deref().ok_or_else(invalid)?,
                &check,
            )?,
            "begin-drive" | "finish-drive" => return Err(invalid()),
            "connect-drive" => {
                let store = drive_custody.ok_or(io::ErrorKind::Unsupported)?;
                match store.load(&slot) {
                    Ok(_) => return Err(io::ErrorKind::AlreadyExists.into()),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    Err(e) => {
                        crate::diagnostics::event("drive.token_store.load", "failure", None);
                        return Err(e);
                    }
                }
                let refresh = crate::oauth::connect(client_id, &check)?;
                check()?;
                store.save(&slot, refresh.as_bytes()).inspect_err(|_| {
                    crate::diagnostics::event("drive.token_store.save", "failure", None);
                })?;
            }
            "disconnect-drive" => {
                if let Some(store) = drive_custody {
                    store.remove(&slot).inspect_err(|_| {
                        crate::diagnostics::event("drive.token_store.remove", "failure", None);
                    })?
                } else {
                    crate::oauth::mobile::clear()
                }
            }
            _ => {
                let id = snapshot()?;
                let access = drive_access(&repo)?;
                check()?;
                if req.op == "check-drive" {
                    let (verified, total) = repo.check_drive(id, &access, check)?;
                    return Ok(json!({"ok":true,"verified":verified,"total":total}));
                }
                let pending = repo.sync_drive(id, &access, check)?;
                return Ok(json!({"ok":true,"pending":pending}));
            }
        }
        return Ok(json!({"ok":true}));
    }
    match req.op {
        "delete" => {
            repo.delete_entry(snapshot()?, name()?)?;
        }
        "restore-version" => {
            let [head] = req.heads.as_deref().ok_or_else(invalid)? else {
                return Err(invalid());
            };
            repo.restore_version(parse_id(head)?, snapshot()?)?;
        }
        "move" => {
            repo.move_entry(snapshot()?, name()?, req.data.ok_or_else(invalid)?)?;
        }
        "resolve" => {
            let heads = req
                .heads
                .ok_or_else(invalid)?
                .into_iter()
                .map(parse_id)
                .collect::<io::Result<Vec<_>>>()?;
            repo.resolve(snapshot()?, &heads)?;
        }
        "review" => return Ok(json!({"ok":true,"review":repo.maintenance_review(now()?,on_ac)?})),
        "stage-repair" if !repo.recovery_only() => {
            return Ok(json!({"ok":true,"layouts":repo.stage_repair(path()?)?}))
        }
        "list" | "unlock" => {
            let history = repo.history(&[])?;
            let needs_drill =
                !req.offline_restore && !repo.recovery_only() && repo.needs_drill()?;
            let mut response = json!({"versions":history,"needsDrill":needs_drill,"recoveryOnly":repo.recovery_only()});
            response["can_add_recovery"] = json!(
                req.hardware == Some("primary")
                    && trusted.is_some()
                    && !req.offline_restore
                    && repo.can_add_recovery()?
            );
            if needs_drill && repo.needs_backup_key()? {
                response["needsBackupKey"] = json!(true);
                response["needsDrill"] = json!(false);
            }
            if req.auto_scrub || req.auto_upload {
                let maintain = || -> io::Result<(&str, Option<usize>)> {
                    let mut heads = history.iter().filter(|r| r.head);
                    let Some(head) = heads.next() else {
                        return Ok(("blocked", None));
                    };
                    if req.op != "list"
                        || req.offline_restore
                        || req.hardware.is_none()
                        || trusted.is_none()
                        || needs_drill
                        || req.header != Some(repo.peer_header().as_str())
                        || heads.next().is_some()
                    {
                        return Ok(("blocked", None));
                    }
                    if !on_ac {
                        return Ok(("battery", None));
                    }
                    let time = now()?;
                    let due = req.auto_scrub && repo.weekly_check_due(time);
                    if due {
                        check()?;
                        repo.run_scrub(time)?;
                    }
                    if req.auto_upload {
                        let id = parse_id(&head.snapshot)?;
                        let pending = repo.sync_current(id, &drive_access(&repo)?, &check)?;
                        return Ok((
                            if pending == 0 { "uploaded" } else { "pending" },
                            Some(pending),
                        ));
                    }
                    Ok((if due { "scrubbed" } else { "current" }, None))
                };
                // A failed replica update must not turn a completed local save into a failed one.
                let (status, pending) = maintain().unwrap_or(("failed", None));
                check()?;
                response["maintenance"] = json!(status);
                if let Some(count) = pending {
                    response["pending"] = json!(count);
                }
            }
            if req.hardware.is_some() && !req.offline_restore && custody.is_some() {
                response["header"] = json!(repo.peer_header());
            }
            if !req.offline_restore && !repo.recovery_only() {
                response["scrubDue"] = json!(repo.weekly_check_due(now()?));
            }
            response["driveConfigured"] = json!(drive_config.is_some());
            if req.op == "unlock" {
                let handle = Zeroizing::new(crate::keys::random()?);
                let mut state = SESSION.lock().map_err(|_| invalid())?;
                check()?;
                response["session"] = json!(hex(ObjectId(*handle)));
                *state = Some(Session {
                    handle,
                    secret: key(req.secret.ok_or_else(invalid)?)?,
                    root: root.to_owned(),
                    read_only: req.offline_restore,
                    last: std::time::Instant::now(),
                });
            }
            return Ok(response);
        }
        "inventory" => {
            if repo.recovery_only() || repo.needs_drill()? {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let pin = repo.write_inventory_guarded(snapshot()?, path()?, check)?;
            return Ok(json!({"ok":true,"pin":pin}));
        }
        "backup" => repo.backup(path()?)?,
        "verify" => {
            let (objects, bytes) = repo.coverage(snapshot()?)?;
            return Ok(json!({"ok":true,"objects":objects,"verifiedBytes":bytes}));
        }
        "scrub" => {
            let (snapshots, layouts) = if req.offline_restore || repo.recovery_only() {
                repo.scrub()?
            } else {
                repo.run_scrub(now()?)?
            };
            return Ok(json!({"ok":true,"snapshots":snapshots,"layouts":layouts}));
        }
        "protect" => {
            let layouts = repo.protect(snapshot()?, req.percent.ok_or_else(invalid)?)?;
            return Ok(json!({"ok":true,"layouts":layouts.len()}));
        }
        "export" => export_guarded(
            root,
            path()?,
            |f| repo.restore_to(snapshot()?, name()?, f),
            check,
        )?,
        "import" => {
            import_file(&repo, path()?)?;
        }
        "document" => {
            let bytes = Zeroizing::new(repo.restore(snapshot()?, name()?)?);
            if bytes.len() > crate::MAX_CHUNK {
                return Err(invalid());
            }
            check()?;
            return Ok(json!({"ok":true,"data":STANDARD.encode(&*bytes)}));
        }
        "capture" => {
            let bytes = Zeroizing::new(
                STANDARD
                    .decode(req.data.ok_or_else(invalid)?)
                    .map_err(|_| invalid())?,
            );
            repo.import(name()?, &bytes)?;
        }
        _ => return Err(invalid()),
    }
    Ok(json!({"ok":true}))
}

#[cfg(test)]
#[test]
fn lock_revokes_replica_handle_even_on_battery() -> io::Result<()> {
    struct NoSecrets;
    impl Custody for NoSecrets {
        fn load(&self, _: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            panic!("unexpected credential access")
        }
        fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            unreachable!()
        }
    }
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let secret = Repository::create(&root)?;
    let repo = std::sync::Arc::new(Repository::open(&root, &secret)?);
    let weak = std::sync::Arc::downgrade(&repo);
    *REPLICA.lock().unwrap() = Some(ReplicaSession {
        reviewed: None,
        root: root.clone(),
        handle: Zeroizing::new([7; 32]),
        repo,
        last: std::time::Instant::now(),
    });
    let input = serde_json::to_vec(&json!({"op":"replica-tick","session":"07".repeat(32)}))?;
    let tick = || {
        dispatch_host_with_power(
            &root,
            &input,
            None,
            Some(tmp.path()),
            Some(&NoSecrets),
            || Ok(()),
            false,
        )
    };
    assert_eq!(tick()?["status"], "battery");
    lock_session();
    assert!(weak.upgrade().is_none());
    assert!(tick().is_err());
    Ok(())
}

#[cfg(test)]
#[test]
fn drive_custody_is_separate_from_peer_custody() -> io::Result<()> {
    use std::cell::RefCell;
    #[derive(Default)]
    struct Tokens(RefCell<Vec<String>>, bool);
    impl Custody for Tokens {
        fn drive_available(&self) -> bool {
            !self.1
        }
        fn load(&self, _: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            Err(io::ErrorKind::NotFound.into())
        }
        fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.0.borrow_mut().push(name.to_owned());
            Ok(())
        }
    }
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let secret = Repository::create(&root)?;
    let tokens = Tokens::default();
    let locked = Tokens(RefCell::default(), true);
    let host = |is_locked| HardwareHost {
        direct: None,
        webauthn: None,
        custody: None,
        drive_custody: Some(if is_locked { &locked } else { &tokens }),
    };
    let config = dispatch_with_settings(
        &root,
        br#"{"op":"get-config"}"#,
        host(false),
        tmp.path(),
        || Ok(()),
        false,
    )?;
    assert_eq!(
        config["drive_available"],
        crate::oauth::desktop_client().is_some()
    );
    let unavailable = dispatch_with_settings(
        &root,
        br#"{"op":"get-config"}"#,
        host(true),
        tmp.path(),
        || Ok(()),
        false,
    )?;
    assert_eq!(unavailable["drive_available"], false);
    assert_eq!(config["hardware_available"], false);
    assert_eq!(config["enrollment_available"], false);
    let input =
        serde_json::to_vec(&json!({"op":"disconnect-drive", "secret":hex(ObjectId(*secret))}))?;
    let request = parse_request(&root, &input)?;
    dispatch_configured(
        &root,
        request,
        None,
        None,
        None,
        Some(&tokens),
        || Ok(()),
        false,
        Some("app.apps.googleusercontent.com"),
    )?;
    let repo = Repository::open(&root, &secret)?;
    let mut hash = blake3::Hasher::new();
    hash.update(repo.drive_slot().as_bytes());
    hash.update(b"app.apps.googleusercontent.com");
    assert_eq!(
        &*tokens.0.borrow(),
        &[format!("google-{}", hash.finalize().to_hex())]
    );
    let input = br#"{"op":"peer-list"}"#;
    let error = dispatch_configured(
        &root,
        parse_request(&root, input)?,
        None,
        None,
        None,
        Some(&tokens),
        || Ok(()),
        false,
        Some("app.apps.googleusercontent.com"),
    )
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    Ok(())
}
