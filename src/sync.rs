//! Blocking Drive replication for authenticated lists of encrypted Store objects.
mod discovery;
mod pairing;
use super::{ObjectId, Store, HEADER, MAX_CHUNK, PREFIX, TAG};
use base64::{engine::general_purpose::STANDARD, Engine};
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::{self, Read, Write},
    sync::OnceLock,
    time::Duration,
};
use tempfile::NamedTempFile;
use ureq::{http::Response, Body};
use url::Url;
use zeroize::Zeroizing;

const LIMIT: usize = HEADER + TAG + MAX_CHUNK;
const BASE: &str = "https://www.googleapis.com";
const MAX_STATE: u64 = 32 * 1024 * 1024;
const STATE: &str = "replication-v2";

#[derive(Debug)]
pub enum Error {
    Local(io::Error),
    Unauthorized,
    AccountMismatch,
    Quota,
    Http(u16),
    Transient,
    RetryAfter(String),
    InvalidResponse,
    Corrupt,
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Local(e)
    }
}
impl From<ureq::Error> for Error {
    fn from(_: ureq::Error) -> Self {
        crate::diagnostics::event("sync.transport", "failure", None);
        Self::Transient
    }
}
type Result<T> = std::result::Result<T, Error>;

fn verify(id: ObjectId, bytes: &[u8]) -> Result<()> {
    if !(HEADER + TAG..=LIMIT).contains(&bytes.len())
        || !bytes.starts_with(PREFIX)
        || blake3::hash(bytes).as_bytes() != &id.0
    {
        return Err(Error::Corrupt);
    }
    Ok(())
}
pub(crate) fn read(store: &Store, id: ObjectId) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(store.path(id))?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    verify(id, &bytes)?;
    Ok(bytes)
}
pub(crate) fn drive_header_prefix(vault: &[u8; 16]) -> String {
    let id: String = vault.iter().map(|b| format!("{b:02x}")).collect();
    format!("cf-header-v1-{id}-")
}

fn name(id: ObjectId) -> String {
    blake3::Hash::from_bytes(id.0).to_hex().to_string()
}

#[derive(Debug)]
pub struct Coverage {
    pub snapshot: ObjectId,
    pub verified_bytes: u64,
    pub pending: Vec<(ObjectId, io::ErrorKind)>,
}
/// Recheck every distinct object including the snapshot. Supply the actual Store key per ID.
pub fn coverage(
    store: &Store,
    snapshot: ObjectId,
    objects: &[ObjectId],
    mut key: impl FnMut(ObjectId) -> Option<[u8; 32]>,
) -> Coverage {
    let mut report = Coverage {
        snapshot,
        verified_bytes: 0,
        pending: vec![],
    };
    for id in objects
        .iter()
        .copied()
        .chain([snapshot])
        .collect::<BTreeSet<_>>()
    {
        match key(id)
            .ok_or(io::ErrorKind::PermissionDenied)
            .and_then(|k| store.get(&k, id).map_err(|e| e.kind()))
        {
            Ok(plain) => report.verified_bytes += (plain.len() + HEADER + TAG) as u64,
            Err(kind) => report.pending.push((id, kind)),
        }
    }
    report
}

#[derive(Serialize, Deserialize)]
enum Job {
    Upload {
        id: ObjectId,
        remote: Option<String>,
        session: Option<String>,
    },
    Download {
        id: ObjectId,
        remote: String,
    },
}
#[derive(Default, Serialize, Deserialize)]
struct State {
    account: Option<String>,
    // Only the front download can have an interrupted ciphertext prefix.
    #[serde(default)]
    partial: String,
    jobs: VecDeque<Job>,
    completed: BTreeMap<String, String>,
}

pub struct Queue<'a> {
    store: &'a Store,
    _lock: File,
    state: State,
    key: Zeroizing<[u8; 32]>,
}
impl<'a> Queue<'a> {
    pub fn open(store: &'a Store, vault_key: &[u8; 32]) -> io::Result<Self> {
        let lock = store.lock("replication.lock")?;
        // Legacy queues contain plaintext bearer URLs. Never import unauthenticated jobs.
        if store.0.join("replication-v1.json").try_exists()? {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let key = Zeroizing::new(blake3::derive_key(
            "cryptofile replication state v2",
            vault_key,
        ));
        let state = match File::open(store.0.join(STATE)) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_STATE + 41).read_to_end(&mut bytes)?;
                if !(40..=MAX_STATE as usize + 40).contains(&bytes.len()) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let (nonce, ciphertext) = bytes.split_at(24);
                let plain = Zeroizing::new(
                    XChaCha20Poly1305::new((&*key).into())
                        .decrypt(
                            nonce.try_into().map_err(|_| io::ErrorKind::InvalidData)?,
                            ciphertext,
                        )
                        .map_err(|_| io::ErrorKind::InvalidData)?,
                );
                serde_json::from_slice(&plain)?
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            store,
            _lock: lock,
            state,
            key,
        })
    }
    fn save(&self) -> io::Result<()> {
        let mut tmp = NamedTempFile::new_in(&self.store.0)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&self.state)?);
        if bytes.len() as u64 > MAX_STATE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let nonce = crate::keys::random::<24>()?;
        let sealed = XChaCha20Poly1305::new((&*self.key).into())
            .encrypt((&nonce).into(), bytes.as_slice())
            .map_err(|_| io::ErrorKind::InvalidData)?;
        tmp.write_all(&nonce)?;
        tmp.write_all(&sealed)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.store.0.join(STATE)).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(&self.store.0)?.sync_all()?;
        Ok(())
    }
    /// Pin the permission ID confirmed by the user during account selection.
    pub fn bind_account(&mut self, permission_id: &str) -> Result<()> {
        validate_id(permission_id)?;
        match self.state.account.as_deref() {
            Some(id) if id == permission_id => return Ok(()),
            Some(_) => return Err(Error::AccountMismatch),
            // Never adopt sessions or mappings written before account binding existed.
            None if !self.state.completed.is_empty()
                || self.state.jobs.iter().any(|job| {
                    !matches!(
                        job,
                        Job::Upload {
                            remote: None,
                            session: None,
                            ..
                        }
                    )
                }) =>
            {
                return Err(Error::AccountMismatch)
            }
            None => {}
        }
        self.state.account = Some(permission_id.into());
        self.save()?;
        Ok(())
    }
    pub(crate) fn check_account(&self, drive: &Drive) -> Result<()> {
        let expected = self
            .state
            .account
            .as_deref()
            .ok_or(Error::AccountMismatch)?;
        if drive.permission_id()? != expected {
            return Err(Error::AccountMismatch);
        }
        Ok(())
    }
    pub(crate) fn contains_only_uploads(&self, objects: &[ObjectId]) -> bool {
        let allowed: BTreeSet<_> = objects.iter().copied().collect();
        self.state
            .jobs
            .iter()
            .all(|job| matches!(job, Job::Upload { id, .. } if allowed.contains(id)))
    }
    pub(crate) fn uploads_ordered(&self, objects: &[ObjectId]) -> bool {
        let mut order = BTreeMap::new();
        for (index, id) in objects.iter().enumerate() {
            order.entry(*id).or_insert(index);
        }
        let mut previous = None;
        self.state.jobs.iter().all(|job| {
            let Job::Upload { id, .. } = job else {
                return false;
            };
            let Some(&index) = order.get(id) else {
                return false;
            };
            let valid = previous.is_none_or(|last| last < index);
            previous = Some(index);
            valid
        })
    }
    pub fn pending(&self) -> usize {
        self.state.jobs.len()
    }
    pub fn remote_id(&self, id: ObjectId) -> Option<&str> {
        self.state.completed.get(&name(id)).map(String::as_str)
    }
    /// A second owner can reuse existing ciphertext only after downloading and hashing it.
    pub(crate) fn adopt(&mut self, drive: &Drive, id: ObjectId, remote: &str) -> Result<()> {
        drive.retrieve(id, remote)?;
        self.state.completed.insert(name(id), remote.to_owned());
        self.save()?;
        Ok(())
    }
    /// Seed a new queue with objects already retrieved and verified from this Drive account.
    pub(crate) fn seed_verified_downloads(
        &mut self,
        drive: &Drive,
        objects: BTreeMap<ObjectId, String>,
    ) -> Result<()> {
        if self.state.account.is_some()
            || !self.state.jobs.is_empty()
            || !self.state.completed.is_empty()
        {
            return Err(Error::AccountMismatch);
        }
        let account = drive.permission_id()?;
        validate_id(account)?;
        self.state.completed = objects
            .into_iter()
            .map(|(id, remote)| (name(id), remote))
            .collect();
        self.state.account = Some(account.into());
        self.save()?;
        Ok(())
    }
    /// Check actual remote bytes. Forget stale mappings only on confirmed loss or corruption.
    pub fn reconcile(&mut self, drive: &Drive, id: ObjectId) -> Result<bool> {
        let Some(remote) = self.remote_id(id) else {
            return Ok(false);
        };
        self.check_account(drive)?;
        match drive.download(remote, id, &mut Vec::new()) {
            Ok(()) => Ok(true),
            Err(Error::Http(404 | 410) | Error::Corrupt) => {
                self.state.completed.remove(&name(id));
                self.save()?;
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }
    /// Append one authenticated batch, with its encrypted snapshot last.
    pub fn publish(&mut self, objects: &[ObjectId], snapshot: ObjectId) -> io::Result<()> {
        // Reconciliation may have invalidated dependencies of an already queued snapshot.
        let position = self
            .state
            .jobs
            .iter()
            .position(|j| matches!(j, Job::Upload { id, .. } if *id == snapshot))
            .unwrap_or(self.state.jobs.len());
        let mut tail = self.state.jobs.split_off(position);
        if !tail.is_empty() {
            let required: BTreeSet<_> = objects.iter().copied().collect();
            let (dependencies, rest) = tail.into_iter().partition::<VecDeque<_>, _>(
                |j| matches!(j, Job::Upload { id, .. } if *id != snapshot && required.contains(id)),
            );
            self.state.jobs.extend(dependencies);
            tail = rest;
        }
        let mut seen: BTreeSet<_> = self
            .state
            .jobs
            .iter()
            .chain(&tail)
            .filter_map(|j| match j {
                Job::Upload { id, .. } => Some(*id),
                _ => None,
            })
            .collect();
        for id in objects
            .iter()
            .copied()
            .filter(|i| *i != snapshot)
            .chain([snapshot])
        {
            if seen.insert(id) && self.remote_id(id).is_none() {
                self.state.jobs.push_back(Job::Upload {
                    id,
                    remote: None,
                    session: None,
                });
            }
        }
        self.state.jobs.append(&mut tail);
        self.save()
    }
    pub fn fetch(&mut self, objects: &[(ObjectId, String)]) -> io::Result<()> {
        if self.state.account.is_none() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        for (_, remote) in objects {
            validate_id(remote).map_err(|_| io::ErrorKind::InvalidInput)?;
        }
        let mut seen: BTreeSet<_> = self
            .state
            .jobs
            .iter()
            .filter_map(|job| match job {
                Job::Download { id, remote } => Some((*id, remote.clone())),
                _ => None,
            })
            .collect();
        for (id, remote) in objects {
            if seen.insert((*id, remote.clone())) {
                self.state.jobs.push_back(Job::Download {
                    id: *id,
                    remote: remote.clone(),
                });
            }
        }
        self.save()
    }
    /// Process one object, retrying transient errors twice. Reopen after local I/O errors.
    pub fn step(
        &mut self,
        drive: &Drive,
        key: impl Fn(ObjectId) -> Option<[u8; 32]>,
    ) -> Result<Option<ObjectId>> {
        for attempt in 0..=2 {
            match self.transfer(drive, &key) {
                Err(Error::Transient) if attempt < 2 => {
                    std::thread::sleep(Duration::from_millis(250 << attempt))
                }
                other => return other,
            }
        }
        unreachable!()
    }
    fn transfer(
        &mut self,
        drive: &Drive,
        key: &impl Fn(ObjectId) -> Option<[u8; 32]>,
    ) -> Result<Option<ObjectId>> {
        let Some(job) = self.state.jobs.front() else {
            return Ok(None);
        };
        self.check_account(drive)?;
        let (id, remote) = match job {
            Job::Download { id, remote } => {
                let local = self.store.path(*id).try_exists()?;
                if !local {
                    let mut partial = STANDARD
                        .decode(&self.state.partial)
                        .map_err(|_| Error::Corrupt)?;
                    if let Err(e) = drive.download(remote, *id, &mut partial) {
                        match e {
                            Error::Transient => self.state.partial = STANDARD.encode(partial),
                            Error::Http(416) | Error::Corrupt | Error::InvalidResponse => {
                                self.state.partial.clear()
                            }
                            _ => return Err(e),
                        }
                        self.save()?;
                        return Err(e);
                    }
                    crate::publish(&self.store.path(*id), &partial)?;
                } else {
                    read(self.store, *id)?;
                }
                if let Some(k) = key(*id) {
                    self.store.get(&k, *id)?;
                }
                (*id, (!local).then(|| remote.clone()))
            }
            Job::Upload {
                id,
                remote,
                session,
            } => {
                let id = *id;
                let data = read(self.store, id)?;
                let mut session = session.clone();
                let remote = match remote {
                    Some(r) => r.clone(),
                    None => {
                        let r = drive.generate_id()?;
                        self.checkpoint(id, &r, None)?;
                        r
                    }
                };
                let resume = session.is_some();
                if session.is_none() {
                    match drive.start(&remote, id, data.len()) {
                        Ok(url) => {
                            self.checkpoint(id, &remote, Some(url.clone()))?;
                            session = Some(url);
                        }
                        // A lost completion response can leave an already-created file.
                        Err(Error::Http(409)) => drive.download(&remote, id, &mut Vec::new())?,
                        Err(e) => return Err(e),
                    }
                }
                if let Some(url) = session {
                    match drive.upload(&url, &remote, &data, resume) {
                        Err(Error::Http(404 | 410)) => {
                            self.checkpoint(id, &remote, None)?;
                            return Err(Error::Transient);
                        }
                        result => result?,
                    }
                }
                (id, Some(remote))
            }
        };
        if let Some(remote) = remote {
            self.state.completed.insert(name(id), remote);
        }
        self.state.partial.clear();
        self.state.jobs.pop_front();
        self.save()?;
        Ok(Some(id))
    }
    fn checkpoint(
        &mut self,
        id: ObjectId,
        remote: &str,
        session: Option<String>,
    ) -> io::Result<()> {
        self.state.jobs[0] = Job::Upload {
            id,
            remote: Some(remote.into()),
            session,
        };
        self.save()
    }
}

fn validate_id(id: &str) -> Result<()> {
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
fn json(response: &mut Response<Body>) -> Result<serde_json::Value> {
    let data = response
        .body_mut()
        .with_config()
        .limit(65536)
        .read_to_vec()?;
    serde_json::from_slice(&data).map_err(|_| Error::InvalidResponse)
}
fn check(mut response: Response<Body>) -> Result<Response<Body>> {
    let status = response.status().as_u16();
    if !matches!(status, 200 | 201 | 206 | 308) {
        crate::diagnostics::event("sync.http", "failure", Some(i64::from(status)));
    }
    if matches!(status, 429 | 503) {
        if let Some(value) = response
            .headers()
            .get("retry-after")
            .and_then(|h| h.to_str().ok())
        {
            return Err(Error::RetryAfter(value.into()));
        }
    }
    Err(match status {
        200 | 201 | 206 | 308 => return Ok(response),
        401 => Error::Unauthorized,
        403 => match json(&mut response)
            .unwrap_or_default()
            .pointer("/error/errors/0/reason")
            .and_then(|v| v.as_str())
        {
            Some("storageQuotaExceeded" | "dailyLimitExceeded" | "downloadQuotaExceeded") => {
                Error::Quota
            }
            Some("rateLimitExceeded" | "userRateLimitExceeded") => Error::Transient,
            _ => Error::Http(403),
        },
        408 | 429 | 500..=599 => Error::Transient,
        status => Error::Http(status),
    })
}

#[cfg(test)]
#[derive(Default)]
pub(crate) struct Fixture {
    pub(crate) files: BTreeMap<String, (String, Vec<u8>)>,
    pub interrupt_upload: bool,
    pub interrupt_download: bool,
    pub resumed: bool,
    pub locked: bool,
    pub lock_on_download: bool,
}

pub struct Drive {
    #[cfg(test)]
    pub(crate) fixture: Option<std::sync::Mutex<Fixture>>,
    agent: ureq::Agent,
    auth: Zeroizing<String>,
    permission: OnceLock<String>,
    vault: OnceLock<String>,
    folder: OnceLock<String>,
    folder_lock: std::sync::Mutex<()>,
    pairing_owned: std::sync::Mutex<BTreeSet<String>>,
    base: String,
}
impl Drive {
    #[cfg(test)]
    pub(crate) fn offline() -> Self {
        let mut drive = Self::new("fixture");
        drive.permission.set("fixture".into()).unwrap();
        drive.fixture = Some(Default::default());
        drive
    }
    /// Synthetic credential for repository journeys against a local HTTP fixture.
    #[cfg(feature = "integration-fixtures")]
    pub fn fixture_token(port: u16) -> String {
        format!("fixture:loopback:{port}")
    }
    pub fn new(access_token: &str) -> Self {
        let config = ureq::Agent::config_builder();
        let base = BASE.to_owned();
        #[cfg(feature = "integration-fixtures")]
        let (config, base, access_token) = match access_token
            .strip_prefix("fixture:loopback:")
            .and_then(|port| port.parse::<u16>().ok())
        {
            Some(port) => (
                config.proxy(None),
                format!("http://127.0.0.1:{port}"),
                "fixture",
            ),
            None => (config, base, access_token),
        };
        let agent = config
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        Self {
            agent,
            auth: Zeroizing::new(format!("Bearer {access_token}")),
            permission: OnceLock::new(),
            vault: OnceLock::new(),
            folder: OnceLock::new(),
            folder_lock: std::sync::Mutex::new(()),
            pairing_owned: std::sync::Mutex::new(BTreeSet::new()),
            base,
            #[cfg(test)]
            fixture: None,
        }
    }
    pub fn for_vault(self, vault: &[u8; 16]) -> Self {
        self.set_vault(vault)
            .expect("new Drive client has no vault");
        self
    }
    fn set_vault(&self, vault: &[u8; 16]) -> Result<()> {
        let id: String = vault.iter().map(|b| format!("{b:02x}")).collect();
        if self.vault.get_or_init(|| id.clone()) != &id {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }

    fn vault_folder(&self, create: bool) -> Result<Option<&str>> {
        if let Some(folder) = self.folder.get() {
            return Ok(Some(folder));
        }
        let _guard = self
            .folder_lock
            .lock()
            .map_err(|_| Error::InvalidResponse)?;
        if let Some(folder) = self.folder.get() {
            return Ok(Some(folder));
        }
        #[cfg(test)]
        if self.fixture.is_some() {
            return Ok(Some(self.folder.get_or_init(|| "fixture-folder".into())));
        }
        let vault = self.vault.get().ok_or(Error::InvalidResponse)?;
        let folders = self.vault_folders()?;
        let id = match folders.first() {
            Some(id) => id.clone(),
            None if !create => return Ok(None),
            None => {
                let mut response = check(self.agent.post(format!("{}/drive/v3/files?fields=id", self.base))
                    .header("Authorization", self.auth.as_str())
                    .send_json(serde_json::json!({"name":"Cryptofile", "mimeType":"application/vnd.google-apps.folder", "appProperties":{"cryptofileVault":vault}}))?)?;
                if response.status() != 200 && response.status() != 201 {
                    return Err(Error::InvalidResponse);
                }
                json(&mut response)?
                    .get("id")
                    .and_then(|v| v.as_str())
                    .ok_or(Error::InvalidResponse)?
                    .to_owned()
            }
        };
        validate_id(&id)?;
        Ok(Some(self.folder.get_or_init(|| id)))
    }
    /// List candidate vault IDs visible to this drive.file token. Folder metadata
    /// is unauthenticated; verify the selected vault before trusting its contents.
    pub fn vaults(&self) -> Result<Vec<String>> {
        let mut vaults = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut token = None;
        for _ in 0..100 {
            let data = self.folder_page(None, token)?;
            for file in data["files"].as_array().ok_or(Error::InvalidResponse)? {
                if let Some(id) = file["appProperties"]["cryptofileVault"].as_str() {
                    if id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    {
                        vaults.insert(id.to_owned());
                    }
                }
            }
            let Some(next) = data.get("nextPageToken") else {
                return Ok(vaults.into_iter().collect());
            };
            let next = next.as_str().ok_or(Error::InvalidResponse)?;
            if next.is_empty()
                || next.len() > 4096
                || next.chars().any(char::is_control)
                || !seen.insert(next.to_owned())
            {
                return Err(Error::InvalidResponse);
            }
            token = Some(next.to_owned());
        }
        Err(Error::InvalidResponse)
    }

    fn folder_page(&self, vault: Option<&str>, token: Option<String>) -> Result<serde_json::Value> {
        let mut query =
            String::from("trashed = false and mimeType = 'application/vnd.google-apps.folder'");
        let fields = if let Some(vault) = vault {
            query.push_str(&format!(
                " and appProperties has {{ key='cryptofileVault' and value='{vault}' }}"
            ));
            "nextPageToken,incompleteSearch,files(id)"
        } else {
            "nextPageToken,incompleteSearch,files(id,appProperties)"
        };
        let mut url = Url::parse(&format!("{}/drive/v3/files", self.base))
            .map_err(|_| Error::InvalidResponse)?;
        url.query_pairs_mut()
            .append_pair("q", &query)
            .append_pair("spaces", "drive")
            .append_pair("pageSize", "100")
            .append_pair("fields", fields);
        if let Some(token) = token {
            url.query_pairs_mut().append_pair("pageToken", &token);
        }
        let mut response = check(
            self.agent
                .get(url.as_str())
                .header("Authorization", self.auth.as_str())
                .call()?,
        )?;
        if response.status() != 200 {
            return Err(Error::InvalidResponse);
        }
        let data = json(&mut response)?;
        if data.get("error").is_some()
            || (vault.is_some() && data.get("nextPageToken").is_some())
            || data.get("incompleteSearch").is_some_and(|v| v != false)
        {
            return Err(Error::InvalidResponse);
        }
        let files = data
            .get("files")
            .and_then(|v| v.as_array())
            .ok_or(Error::InvalidResponse)?;
        if files.len() > 100 {
            return Err(Error::InvalidResponse);
        }
        for file in files {
            validate_id(file["id"].as_str().ok_or(Error::InvalidResponse)?)?;
        }
        Ok(data)
    }

    fn vault_folders(&self) -> Result<Vec<String>> {
        let vault = self.vault.get().ok_or(Error::InvalidResponse)?;
        let data = self.folder_page(Some(vault), None)?;
        let mut folders = BTreeSet::new();
        for file in data["files"].as_array().ok_or(Error::InvalidResponse)? {
            let id = file["id"].as_str().ok_or(Error::InvalidResponse)?;
            if !folders.insert(id.to_owned()) {
                return Err(Error::InvalidResponse);
            }
        }
        Ok(folders.into_iter().collect())
    }
    /// The token is immutable for this client. Verify every replacement token afresh.
    pub fn permission_id(&self) -> Result<&str> {
        if let Some(id) = self.permission.get() {
            return Ok(id);
        }
        let mut response = check(
            self.agent
                .get(format!(
                    "{}/drive/v3/about?fields=user(permissionId)",
                    self.base
                ))
                .header("Authorization", self.auth.as_str())
                .call()?,
        )?;
        if response.status() != 200 {
            return Err(Error::InvalidResponse);
        }
        let about = json(&mut response)?;
        let id = about["user"]["permissionId"]
            .as_str()
            .ok_or(Error::InvalidResponse)?;
        validate_id(id)?;
        Ok(self.permission.get_or_init(|| id.into()))
    }
    fn generate_id(&self) -> Result<String> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            return Ok(format!("file{}", fixture.lock().unwrap().files.len()));
        }

        let mut res = check(
            self.agent
                .get(format!("{}/drive/v3/files/generateIds?count=1", self.base))
                .header("Authorization", self.auth.as_str())
                .call()?,
        )?;
        let v = json(&mut res)?;
        let id = v["ids"][0].as_str().ok_or(Error::InvalidResponse)?;
        validate_id(id)?;
        Ok(id.into())
    }
    fn session_url(&self, s: &str) -> Result<Url> {
        let url = Url::parse(s).map_err(|_| Error::InvalidResponse)?;
        if url.origin() != Url::parse(&self.base).unwrap().origin()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.path() != "/upload/drive/v3/files"
        {
            return Err(Error::InvalidResponse);
        }
        Ok(url)
    }
    pub(crate) fn retrieve_header(&self, id: ObjectId, remote: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.download_bytes(remote, &mut bytes, 24 * 1024)?;
        if bytes.is_empty() || bytes.len() > 24 * 1024 || blake3::hash(&bytes).as_bytes() != &id.0 {
            return Err(Error::Corrupt);
        }
        Ok(bytes)
    }

    pub(crate) fn announce_bytes(
        &self,
        prefix: &str,
        bytes: &[u8],
        check: &impl Fn() -> io::Result<()>,
    ) -> Result<()> {
        if bytes.is_empty() || bytes.len() > 24 * 1024 {
            return Err(Error::Corrupt);
        }
        let id = ObjectId(*blake3::hash(bytes).as_bytes());
        let remote = self.upload_named(prefix, id, bytes, check)?;
        check()?;
        self.retrieve_header(id, &remote).map(|_| ())
    }

    pub(crate) fn announce(
        &self,
        prefix: &str,
        store: &Store,
        id: ObjectId,
        check: &impl Fn() -> io::Result<()>,
    ) -> Result<()> {
        let bytes = read(store, id)?;
        let remote = self.upload_named(prefix, id, &bytes, check)?;
        self.download(&remote, id, &mut Vec::new())
    }
    fn upload_named(
        &self,
        prefix: &str,
        id: ObjectId,
        bytes: &[u8],
        check: &impl Fn() -> io::Result<()>,
    ) -> Result<String> {
        check()?;
        let remote = self.generate_id()?;
        check()?;
        let url = self.start_named(&remote, &format!("{prefix}{}", name(id)), bytes.len())?;
        check()?;
        self.upload(&url, &remote, bytes, false)?;
        Ok(remote)
    }
    fn start(&self, remote: &str, id: ObjectId, len: usize) -> Result<String> {
        self.start_named(remote, &name(id), len)
    }
    fn start_named(&self, remote: &str, filename: &str, len: usize) -> Result<String> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            fixture
                .lock()
                .unwrap()
                .files
                .insert(remote.into(), (filename.into(), Vec::new()));
            return Ok(format!(
                "{}/upload/drive/v3/files?upload_id={remote}",
                self.base
            ));
        }

        let mut metadata = serde_json::json!({"id":remote,"name":filename});
        if self.vault.get().is_some() {
            let folder = self.vault_folder(true)?.ok_or(Error::InvalidResponse)?;
            metadata["parents"] = serde_json::json!([folder]);
        }
        let res = check(
            self.agent
                .post(format!(
                    "{}/upload/drive/v3/files?uploadType=resumable",
                    self.base
                ))
                .header("Authorization", self.auth.as_str())
                .header("X-Upload-Content-Type", "application/octet-stream")
                .header("X-Upload-Content-Length", len.to_string())
                .send_json(metadata)?,
        )?;
        if res.status() != 200 {
            return Err(Error::InvalidResponse);
        }
        let location = res
            .headers()
            .get("location")
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::InvalidResponse)?;
        Ok(self.session_url(location)?.into())
    }
    fn upload(&self, url: &str, remote: &str, data: &[u8], mut probe: bool) -> Result<()> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            let mut f = fixture.lock().unwrap();
            assert_eq!(
                self.session_url(url)?.query(),
                Some(format!("upload_id={remote}").as_str())
            );
            if std::mem::take(&mut f.interrupt_upload) {
                return Err(Error::Http(403));
            }
            f.resumed |= probe;
            f.files.get_mut(remote).unwrap().1 = data.to_vec();
            return Ok(());
        }

        let url = self.session_url(url)?;
        let len = data.len();
        let mut offset = 0;
        for _ in 0..8 {
            let (range, body) = if probe {
                (format!("bytes */{len}"), &data[..0])
            } else {
                (format!("bytes {offset}-{}/{len}", len - 1), &data[offset..])
            };
            let mut res = check(
                self.agent
                    .put(url.as_str())
                    .header("Authorization", self.auth.as_str())
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Range", range)
                    .send(body)?,
            )?;
            match res.status().as_u16() {
                200 | 201 if json(&mut res)?["id"] == remote => return Ok(()),
                308 => {
                    let next = match res.headers().get("range") {
                        None => 0,
                        Some(v) => v
                            .to_str()
                            .ok()
                            .and_then(|s| s.strip_prefix("bytes=0-"))
                            .and_then(|s| s.parse::<usize>().ok())
                            .and_then(|n| n.checked_add(1))
                            .ok_or(Error::InvalidResponse)?,
                    };
                    if next >= len || (!probe && next <= offset) {
                        return Err(Error::InvalidResponse);
                    }
                    offset = next;
                    probe = false;
                }
                _ => return Err(Error::InvalidResponse),
            }
        }
        Err(Error::Transient)
    }
    fn download(&self, remote: &str, id: ObjectId, partial: &mut Vec<u8>) -> Result<()> {
        self.download_bytes(remote, partial, LIMIT)?;
        verify(id, partial)
    }
    fn download_bytes(&self, remote: &str, partial: &mut Vec<u8>, limit: usize) -> Result<()> {
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            let mut f = fixture.lock().unwrap();
            let bytes = &f.files[remote].1;
            partial.extend_from_slice(&bytes[partial.len()..]);
            if std::mem::take(&mut f.interrupt_download) {
                partial.truncate(partial.len() / 2);
                return Err(Error::Http(403));
            }
            if std::mem::take(&mut f.lock_on_download) {
                f.locked = true;
            }
            return Ok(());
        }

        validate_id(remote)?;
        let mut req = self
            .agent
            .get(format!("{}/drive/v3/files/{remote}?alt=media", self.base))
            .header("Authorization", self.auth.as_str())
            .header("Accept-Encoding", "identity");
        if partial.len() > limit {
            return Err(Error::Corrupt);
        }
        if !partial.is_empty() {
            req = req.header("Range", format!("bytes={}-", partial.len()));
        }
        let mut res = check(req.call()?)?;
        let expected = match res.status().as_u16() {
            200 => {
                partial.clear();
                None
            }
            206 if !partial.is_empty() => {
                let range = res
                    .headers()
                    .get("content-range")
                    .and_then(|v| v.to_str().ok())
                    .ok_or(Error::InvalidResponse)?;
                let total = range
                    .split_once('/')
                    .and_then(|(_, n)| n.parse::<usize>().ok())
                    .ok_or(Error::InvalidResponse)?;
                if total <= partial.len()
                    || total > limit
                    || range != format!("bytes {}-{}/{total}", partial.len(), total - 1)
                {
                    return Err(Error::InvalidResponse);
                }
                Some(total)
            }
            _ => return Err(Error::InvalidResponse),
        };
        res.body_mut()
            .as_reader()
            .take((limit + 1 - partial.len()) as u64)
            .read_to_end(partial)
            .map_err(|_| Error::Transient)?;
        if expected.is_some_and(|n| partial.len() != n) {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
        thread,
    };
    type Reply = (u16, &'static str, Vec<u8>);
    type Requests = Vec<(String, Vec<u8>)>;
    #[test]
    fn reviewed_batch_rejects_unrelated_or_out_of_order_jobs() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let mut queue = Queue::open(&store, &[8; 32]).unwrap();
        let a = ObjectId([1; 32]);
        let b = ObjectId([2; 32]);
        queue.publish(&[a, b], b).unwrap();
        assert!(queue.contains_only_uploads(&[a, b]));
        assert!(queue.uploads_ordered(&[a, b]));
        assert!(!queue.contains_only_uploads(&[b]));
        assert!(!queue.uploads_ordered(&[b, a]));
    }

    fn bound(store: &Store) -> Queue<'_> {
        let mut queue = Queue::open(store, &[8; 32]).unwrap();
        queue.bind_account("123").unwrap();
        queue
    }
    fn mock(mut replies: Vec<Reply>) -> (Drive, thread::JoinHandle<Requests>) {
        replies.insert(0, (200, "", br#"{"user":{"permissionId":"123"}}"#.to_vec()));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut drive = Drive::new("mock-token");
        drive.agent = ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_global(Some(Duration::from_secs(3)))
            .build()
            .into();
        drive.base = format!("http://{}", listener.local_addr().unwrap());
        drive.folder.set("mock-folder".into()).unwrap();
        let base = drive.base.clone();
        listener.set_nonblocking(true).unwrap();
        let handle = thread::spawn(move || {
            let mut requests = vec![];
            for (status, extra, body) in replies {
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                let (mut socket, _) = loop {
                    match listener.accept() {
                        Ok(socket) => break socket,
                        Err(e)
                            if e.kind() == io::ErrorKind::WouldBlock
                                && std::time::Instant::now() < deadline =>
                        {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(e) => panic!("mock accept: {e}"),
                    }
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut header = String::new();
                while !header.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut header).unwrap(), 0);
                }
                let header = header.to_ascii_lowercase();
                assert!(header.contains("authorization: bearer mock-token"));
                let len = header
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                let mut data = vec![0; len];
                reader.read_exact(&mut data).unwrap();
                requests.push((header, data));
                let extra = extra.replace("$base", &base);
                let len = if extra.contains("X-Truncate") {
                    body.len() + 5
                } else {
                    body.len()
                };
                write!(socket,"HTTP/1.1 {status} Mock\r\nConnection: close\r\nContent-Length: {len}\r\n{extra}\r\n").unwrap();
                socket.write_all(&body).unwrap();
            }
            assert!(requests
                .remove(0)
                .0
                .starts_with("get /drive/v3/about?fields=user(permissionid) "));
            requests
        });
        (drive, handle)
    }
    #[test]
    fn unscoped_queue_upload_omits_parents() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = store.put(&[1; 32], b"payload").unwrap();
        let (mut drive, server) = mock(vec![
            (200, "", br#"{"ids":["remote"]}"#.to_vec()),
            (200, LOCATION, vec![]),
            (200, "", br#"{"id":"remote"}"#.to_vec()),
        ]);
        drive.folder.take();
        let mut queue = bound(&store);
        queue.publish(&[id], id).unwrap();
        assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(id));
        let requests = server.join().unwrap();
        let metadata: serde_json::Value = serde_json::from_slice(&requests[1].1).unwrap();
        assert_eq!(metadata["id"], "remote");
        assert!(metadata.get("parents").is_none());
    }

    #[test]
    fn folder_creation_sets_parent_and_reuses_folder() {
        let (mut drive, server) = mock(vec![
            (200, "", br#"{"files":[]}"#.to_vec()),
            (200, "", br#"{"id":"folder123"}"#.to_vec()),
            (200, LOCATION, vec![]),
            (200, LOCATION, vec![]),
        ]);
        drive.folder.take();
        drive.set_vault(&[7; 16]).unwrap();
        drive.permission_id().unwrap();
        drive.start_named("remote1", "first", 1).unwrap();
        drive.start_named("remote2", "second", 1).unwrap();
        let requests = server.join().unwrap();
        let url = Url::parse(&format!(
            "http://localhost{}",
            requests[0].0.split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        let q = url.query_pairs().find(|(key, _)| key == "q").unwrap().1;
        assert!(q.contains("cryptofilevault"));
        assert!(q.contains("07070707070707070707070707070707"));
        let folder: serde_json::Value = serde_json::from_slice(&requests[1].1).unwrap();
        assert_eq!(
            folder["appProperties"]["cryptofileVault"],
            "07070707070707070707070707070707"
        );
        for request in &requests[2..] {
            let body: serde_json::Value = serde_json::from_slice(&request.1).unwrap();
            assert_eq!(body["parents"], serde_json::json!(["folder123"]));
        }
    }

    #[test]
    fn multiple_folders_choose_lowest_id_for_upload() {
        let (mut drive, server) = mock(vec![
            (
                200,
                "",
                br#"{"files":[{"id":"zfolder"},{"id":"afolder"}]}"#.to_vec(),
            ),
            (200, LOCATION, vec![]),
        ]);
        drive.folder.take();
        drive.set_vault(&[1; 16]).unwrap();
        drive.permission_id().unwrap();
        drive.start_named("remote", "file", 1).unwrap();
        let requests = server.join().unwrap();
        let body: serde_json::Value = serde_json::from_slice(&requests[1].1).unwrap();
        assert_eq!(body["parents"], serde_json::json!(["afolder"]));
    }

    #[test]
    fn vaults_list_only_valid_distinct_folder_markers() {
        let a = "01abcdef0123456789abcdef01234567";
        let b = "b".repeat(32);
        let folder = |id: &str, vault: &str| {
            serde_json::json!({
                "id": id, "appProperties": {"cryptofileVault": vault}
            })
        };
        let (drive, server) = mock(vec![
            (200, "", serde_json::json!({"files": [folder("one", &b), {"id":"other"},
                folder("short", "abc"), folder("upper", &a.to_uppercase()), folder("bad", &"g".repeat(32))],
                "nextPageToken":"next+/="}).to_string().into_bytes()),
            (200, "", serde_json::json!({"files": [folder("two", a), folder("three", &b)]}).to_string().into_bytes()),
        ]);
        drive.permission_id().unwrap();
        assert_eq!(drive.vaults().unwrap(), [a, b.as_str()]);
        let requests = server.join().unwrap();
        let url = Url::parse(&format!(
            "http://mock{}",
            requests[0].0.split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        let query: BTreeMap<_, _> = url.query_pairs().collect();
        assert_eq!(
            query["q"],
            "trashed = false and mimetype = 'application/vnd.google-apps.folder'"
        );
        assert_eq!(
            query["fields"],
            "nextpagetoken,incompletesearch,files(id,appproperties)"
        );
        assert!(requests[1].0.contains("pagetoken=next%2b%2f%3d"));
    }

    #[test]
    fn vaults_reject_partial_or_repeated_pages() {
        let page = br#"{"files":[],"nextPageToken":"more"}"#;
        for last in [
            page.as_slice(),
            br#"{"files":[],"incompleteSearch":true}"#,
            br#"{"files":[{}]}"#,
            br#"{"files":[],"nextPageToken":""}"#,
        ] {
            let (drive, server) = mock(vec![(200, "", page.to_vec()), (200, "", last.to_vec())]);
            drive.permission_id().unwrap();
            assert!(matches!(drive.vaults(), Err(Error::InvalidResponse)));
            server.join().unwrap();
        }
    }

    #[test]
    fn folder_lookup_rejects_incomplete_results() {
        let (mut drive, server) = mock(vec![(
            200,
            "",
            br#"{"files":[],"nextPageToken":"more"}"#.to_vec(),
        )]);
        drive.folder.take();
        drive.set_vault(&[1; 16]).unwrap();
        drive.permission_id().unwrap();
        assert!(drive.start_named("remote", "file", 1).is_err());
        server.join().unwrap();
    }

    #[test]
    fn recovery_searches_all_folders_then_unscoped_only_for_missing() {
        let a = ObjectId([3; 32]);
        let b = ObjectId([4; 32]);
        let (mut drive, server) = mock(vec![
            (200, "", br#"{"files":[{"id":"zfolder"},{"id":"afolder"}]}"#.to_vec()),
            (200, "", serde_json::json!({"files":[{"id":"first","name":name(a)}]}).to_string().into_bytes()),
            (200, "", serde_json::json!({"files":[{"id":"duplicate","name":name(a)},{"id":"legacy","name":name(b)}]}).to_string().into_bytes()),
        ]);
        drive.folder.take();
        drive.permission_id().unwrap();
        let found = drive
            .discover_in_vault(&[2; 16], &BTreeSet::from([a, b]), || Ok(()))
            .unwrap();
        assert_eq!(found.get(&a).unwrap(), "first");
        assert_eq!(found.get(&b).unwrap(), "legacy");
        let requests = server.join().unwrap();
        let query = |request: &(String, Vec<u8>)| {
            let url = Url::parse(&format!(
                "http://localhost{}",
                request.0.split_whitespace().nth(1).unwrap()
            ))
            .unwrap();
            url.query_pairs()
                .find(|(key, _)| key == "q")
                .unwrap()
                .1
                .into_owned()
        };
        let scoped = query(&requests[1]);
        assert!(scoped.contains("'afolder' in parents"));
        assert!(scoped.contains("'zfolder' in parents"));
        assert!(scoped.contains("'root' in parents"));
        assert_eq!(query(&requests[2]), "trashed = false");
    }

    #[test]
    fn discovery_scopes_vault_but_preserves_unscoped_queries() {
        let (mut drive, server) = mock(vec![
            (200, "", br#"{"files":[{"id":"folder123"}]}"#.to_vec()),
            (200, "", br#"{"files":[]}"#.to_vec()),
            (200, "", br#"{"files":[]}"#.to_vec()),
        ]);
        drive.folder.take();
        drive.permission_id().unwrap();
        drive
            .discover_in_vault(&[2; 16], &BTreeSet::from([ObjectId([3; 32])]), || Ok(()))
            .unwrap();
        let requests = server.join().unwrap();
        let url = Url::parse(&format!(
            "http://localhost{}",
            requests[1].0.split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        let q = url.query_pairs().find(|(key, _)| key == "q").unwrap().1;
        assert!(q.contains("'folder123' in parents"));
        assert!(q.contains("'root' in parents"));

        let (mut drive, server) = mock(vec![(200, "", br#"{"files":[]}"#.to_vec())]);
        drive.folder.take();
        drive.permission_id().unwrap();
        drive
            .discover(&BTreeSet::from([ObjectId([3; 32])]), || Ok(()))
            .unwrap();
        let requests = server.join().unwrap();
        let url = Url::parse(&format!(
            "http://localhost{}",
            requests[0].0.split_whitespace().nth(1).unwrap()
        ))
        .unwrap();
        assert_eq!(
            url.query_pairs().find(|(key, _)| key == "q").unwrap().1,
            "trashed = false"
        );
    }

    const LOCATION: &str = "Location: $base/upload/drive/v3/files?upload_id=abc\r\n";
    #[test]
    fn protected_queue_rejects_changes_and_rechecks_remote() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"test").unwrap();
        let mut q = bound(&store);
        q.state.completed.insert(name(id), "remote".into());
        q.save().unwrap();
        drop(q);
        assert!(Queue::open(&store, &[9; 32]).is_err());
        let (drive, server) = mock(vec![(401, "", vec![]), (404, "", vec![])]);
        let mut q = bound(&store);
        assert!(matches!(q.reconcile(&drive, id), Err(Error::Unauthorized)));
        assert!(q.remote_id(id).is_some());
        assert!(!q.reconcile(&drive, id).unwrap());
        assert!(q.remote_id(id).is_none());
        server.join().unwrap();
        drop(q);
        let path = dir.path().join(STATE);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[30] ^= 1;
        std::fs::write(path, bytes).unwrap();
        assert!(Queue::open(&store, &[8; 32]).is_err());
    }
    #[test]
    fn restart_probe_and_snapshot_last() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"payload").unwrap();
        let head = store.put(&key, b"snapshot").unwrap();
        let data = read(&store, id).unwrap();
        let (drive, server) = mock(vec![
            (429, "", vec![]),
            (200, "", br#"{"ids":["a"]}"#.to_vec()),
            (200, LOCATION, vec![]),
            (401, "", vec![]),
            (308, "Range: bytes=0-9\r\n", vec![]),
            (200, "", br#"{"id":"a"}"#.to_vec()),
            (200, "", br#"{"ids":["b"]}"#.to_vec()),
            (200, LOCATION, vec![]),
            (201, "", br#"{"id":"b"}"#.to_vec()),
        ]);
        let mut queue = bound(&store);
        assert!(Queue::open(&store, &[8; 32]).is_err());
        queue.publish(&[head, id, id], head).unwrap();
        assert!(matches!(
            queue.step(&drive, |_| None),
            Err(Error::Unauthorized)
        ));
        drop(queue);
        let mut queue = bound(&store);
        queue.publish(&[id], head).unwrap();
        assert_eq!(queue.pending(), 2);
        assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(id));
        assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(head));
        let requests = server.join().unwrap();
        assert!(requests[4]
            .0
            .contains(&format!("content-range: bytes */{}", data.len())));
        assert_eq!(requests[5].1, data[10..]);
        assert_eq!(requests[8].1, read(&store, head).unwrap());
        drop(queue);
        let mut queue = bound(&store);
        queue.publish(&[id], head).unwrap();
        assert_eq!(queue.pending(), 0);
        assert_eq!(queue.remote_id(head), Some("b"));
    }
    #[test]
    fn download_and_reopen_offline() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let store = Store::open(src.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"hello").unwrap();
        let head = store.put(&key, b"head").unwrap();
        let bytes = read(&store, id).unwrap();
        let replica = Store::open(dst.path()).unwrap();
        let mut q = bound(&replica);
        assert!(q.fetch(&[(id, "a".into()), (head, "../x".into())]).is_err());
        assert_eq!(q.pending(), 0);
        q.fetch(&[(id, "a".into()), (head, "b".into())]).unwrap();
        let (drive, server) = mock(vec![
            (
                200,
                "X-Truncate: yes\r\n",
                bytes[..bytes.len() - 5].to_vec(),
            ),
            (401, "", vec![]),
            (
                206,
                "Content-Range: bytes 54-58/59\r\n",
                bytes[bytes.len() - 5..].to_vec(),
            ),
            (200, "", read(&store, head).unwrap()),
        ]);
        assert!(matches!(
            q.step(&drive, |_| Some(key)),
            Err(Error::Unauthorized)
        ));
        assert!(!replica.path(id).exists());
        drop(q);
        let mut q = Queue::open(&replica, &[8; 32]).unwrap();
        q.step(&drive, |_| Some(key)).unwrap();
        q.step(&drive, |_| None).unwrap();
        let requests = server.join().unwrap();
        assert!(requests[2].0.contains("range: bytes=54-"));
        drop(q);
        drop(replica);
        let replica = Store::open(dst.path()).unwrap();
        assert_eq!(replica.get(&key, id).unwrap(), b"hello");
        let c = coverage(&replica, head, &[id, id], |_| Some(key));
        assert_eq!(c.verified_bytes, 117);
        assert!(c.pending.is_empty());
        assert_eq!(coverage(&replica, head, &[id], |_| None).pending.len(), 2);
        std::fs::remove_file(replica.path(id)).unwrap();
        let mut wrong_key = key;
        wrong_key[0] ^= 1;
        assert_eq!(
            coverage(&replica, head, &[id], |_| Some(wrong_key))
                .pending
                .len(),
            2
        );
    }
    #[test]
    fn errors_preserve_work_and_reject_corruption() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = ObjectId([3; 32]);
        let mut queue = bound(&store);
        queue.fetch(&[(id, "a".into())]).unwrap();
        let (drive, server) = mock(vec![
            (
                403,
                "",
                br#"{"error":{"errors":[{"reason":"storageQuotaExceeded"}]}}"#.to_vec(),
            ),
            (404, "", vec![]),
            (200, "", vec![0; 64]),
            (503, "", vec![]),
            (503, "", vec![]),
            (503, "", vec![]),
        ]);
        assert!(drive
            .session_url("https://example.org/upload/drive/v3/files")
            .is_err());
        assert!(matches!(queue.step(&drive, |_| None), Err(Error::Quota)));
        assert!(matches!(
            queue.step(&drive, |_| None),
            Err(Error::Http(404))
        ));
        assert!(matches!(queue.step(&drive, |_| None), Err(Error::Corrupt)));
        assert!(matches!(
            queue.step(&drive, |_| None),
            Err(Error::Transient)
        ));
        assert!(!store.path(id).exists());
        assert_eq!(queue.pending(), 1);
        server.join().unwrap();
    }
    #[test]
    fn expired_session_verifies_existing_file_before_acknowledging() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"snapshot").unwrap();
        let mut queue = bound(&store);
        queue.publish(&[], id).unwrap();
        let (drive, server) = mock(vec![
            (200, "", br#"{"ids":["a"]}"#.to_vec()),
            (200, LOCATION, vec![]),
            (503, "Retry-After: 10\r\n", vec![]),
            (404, "", vec![]),
            (409, "", vec![]),
            (200, "", vec![0; 60]),
            (409, "", vec![]),
            (200, "", read(&store, id).unwrap()),
        ]);
        assert!(matches!(queue.step(&drive,|_|None),Err(Error::RetryAfter(delay)) if delay=="10"));
        assert!(matches!(queue.step(&drive, |_| None), Err(Error::Corrupt)));
        assert_eq!(queue.pending(), 1);
        assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(id));
        assert_eq!(queue.remote_id(id), Some("a"));
        let req = server.join().unwrap();
        assert_eq!(req[4].1, req[1].1);
        assert!(req[5].0.starts_with("get /drive/v3/files/a?alt=media "));
    }

    #[test]
    fn wrong_account_cannot_resume_or_invalidate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"payload").unwrap();
        let mut q = Queue::open(&store, &[8; 32]).unwrap();
        q.publish(&[], id).unwrap();
        let (drive, server) = mock(vec![]);
        assert!(matches!(
            q.step(&drive, |_| None),
            Err(Error::AccountMismatch)
        ));
        q.bind_account("456").unwrap();
        q.state.completed.insert(name(id), "remote".into());
        q.save().unwrap();
        drop(q);
        let mut q = Queue::open(&store, &[8; 32]).unwrap();
        assert!(matches!(q.bind_account("123"), Err(Error::AccountMismatch)));
        assert!(matches!(
            q.step(&drive, |_| None),
            Err(Error::AccountMismatch)
        ));
        assert!(matches!(
            q.reconcile(&drive, id),
            Err(Error::AccountMismatch)
        ));
        assert_eq!(q.remote_id(id), Some("remote"));
        assert_eq!(q.pending(), 1);
        assert!(server.join().unwrap().is_empty());
    }

    #[test]
    fn restore_signed_snapshot_after_account_and_source_loss() {
        use crate::repository::{hex, Repository};
        use std::fs;
        let src = tempfile::tempdir().unwrap();
        let root = src.path().join("vault");
        let secret = Repository::create(&root).unwrap();
        let repo = Repository::open(&root, &secret).unwrap();
        let head = repo.import("one", b"first").unwrap();
        let ids = repo.verify(head).unwrap();
        let expected = repo.coverage(head).unwrap();
        let dst = tempfile::tempdir().unwrap();
        // Recovery header and approved publication marker travel independently of Drive.
        fs::create_dir(dst.path().join("refs")).unwrap();
        for file in ["header-v1".into(), format!("refs/{}.ref", hex(head))] {
            fs::copy(root.join(&file), dst.path().join(file)).unwrap();
        }
        let replica = Store::open(dst.path()).unwrap();
        let mut q = bound(&replica);
        let inventory: Vec<_> = ids
            .iter()
            .rev()
            .enumerate()
            .map(|(i, id)| (*id, i.to_string()))
            .collect();
        q.fetch(&inventory).unwrap();
        let mut replies: Vec<_> = inventory
            .iter()
            .map(|(id, _)| (200, "", read(repo.store(), *id).unwrap()))
            .collect();
        replies.push((401, "", vec![]));
        let (drive, server) = mock(replies);
        for (id, _) in inventory {
            assert_eq!(q.step(&drive, |_| None).unwrap(), Some(id));
        }
        assert_eq!(q.pending(), 0);
        assert!(matches!(
            q.reconcile(&drive, head),
            Err(Error::Unauthorized)
        ));
        server.join().unwrap();
        drop((q, drive, repo));
        drop(replica);
        src.close().unwrap();
        let offline = Repository::open(dst.path(), &secret).unwrap();
        assert_eq!(offline.history(&[head]).unwrap().len(), 1);
        assert_eq!(offline.coverage(head).unwrap(), expected);
        assert_eq!(offline.restore(head, "one").unwrap(), b"first");
        fs::remove_file(offline.store().path(ids[0])).unwrap();
        assert_eq!(bound(offline.store()).pending(), 0);
        assert!(offline.coverage(head).is_err());
        assert!(offline.restore(head, "one").is_err());
    }

    #[test]
    fn reconcile_repairs_missing_dependency_before_pending_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let key = crate::keys::random().unwrap();
        let id = store.put(&key, b"payload").unwrap();
        let head = store.put(&key, b"snapshot").unwrap();
        let mut q = bound(&store);
        q.state.completed.insert(name(id), "old".into());
        q.publish(&[id], head).unwrap();
        let (drive, server) = mock(vec![
            (200, "", read(&store, id).unwrap()),
            (200, "", vec![0; 64]),
            (200, "", br#"{"ids":["fresh"]}"#.to_vec()),
            (200, LOCATION, vec![]),
            (200, "", br#"{"id":"fresh"}"#.to_vec()),
        ]);
        assert!(q.reconcile(&drive, id).unwrap());
        assert!(!q.reconcile(&drive, id).unwrap());
        drop(q);
        let mut q = bound(&store);
        assert_eq!(q.remote_id(id), None);
        // A newer batch may already have queued this repair after the older snapshot.
        let next = store.put(&key, b"next").unwrap();
        q.publish(&[id], next).unwrap();
        q.publish(&[id], head).unwrap();
        assert_eq!(q.step(&drive, |_| None).unwrap(), Some(id));
        assert_eq!(q.remote_id(id), Some("fresh"));
        assert_eq!(q.pending(), 2);
        assert!(matches!(q.state.jobs.front(), Some(Job::Upload {id,..}) if *id == head));
        assert_eq!(server.join().unwrap()[4].1, read(&store, id).unwrap());
    }
}
