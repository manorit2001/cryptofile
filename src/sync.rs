//! Blocking Drive replication for authenticated lists of encrypted Store objects.
use super::{ObjectId, Store, HEADER, MAX_CHUNK, PREFIX, TAG};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::File,
    io::{self, Read, Write},
    time::Duration,
};
use tempfile::NamedTempFile;
use ureq::{http::Response, Body};
use url::Url;

const LIMIT: usize = HEADER + TAG + MAX_CHUNK;
const BASE: &str = "https://www.googleapis.com";
const MAX_STATE: u64 = 32 * 1024 * 1024;
const STATE: &str = "replication-v1.json";

#[derive(Debug)]
pub enum Error {
    Local(io::Error),
    Unauthorized,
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
fn read(store: &Store, id: ObjectId) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(store.path(id))?
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    verify(id, &bytes)?;
    Ok(bytes)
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
    jobs: VecDeque<Job>,
    completed: BTreeMap<String, String>,
}

pub struct Queue<'a> {
    store: &'a Store,
    _lock: File,
    state: State,
}
impl<'a> Queue<'a> {
    pub fn open(store: &'a Store) -> io::Result<Self> {
        let lock = store.lock("replication.lock")?;
        let state = match File::open(store.0.join(STATE)) {
            Ok(f) if f.metadata()?.len() <= MAX_STATE => {
                serde_json::from_reader(io::BufReader::new(f.take(MAX_STATE)))?
            }
            Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => State::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            store,
            _lock: lock,
            state,
        })
    }
    fn save(&self) -> io::Result<()> {
        let mut tmp = NamedTempFile::new_in(&self.store.0)?;
        let bytes = serde_json::to_vec(&self.state)?;
        if bytes.len() as u64 > MAX_STATE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        tmp.write_all(&bytes)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.store.0.join(STATE)).map_err(|e| e.error)?;
        #[cfg(unix)]
        File::open(&self.store.0)?.sync_all()?;
        Ok(())
    }
    pub fn pending(&self) -> usize {
        self.state.jobs.len()
    }
    pub fn remote_id(&self, id: ObjectId) -> Option<&str> {
        self.state.completed.get(&name(id)).map(String::as_str)
    }
    /// Append one authenticated batch, with its encrypted snapshot last.
    pub fn publish(&mut self, objects: &[ObjectId], snapshot: ObjectId) -> io::Result<()> {
        let mut seen: BTreeSet<_> = self
            .state
            .jobs
            .iter()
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
        self.save()
    }
    pub fn fetch(&mut self, objects: &[(ObjectId, String)]) -> io::Result<()> {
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
        let mut partial = Vec::new();
        for attempt in 0..=2 {
            match self.transfer(drive, &mut partial, &key) {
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
        partial: &mut Vec<u8>,
        key: &impl Fn(ObjectId) -> Option<[u8; 32]>,
    ) -> Result<Option<ObjectId>> {
        let Some(job) = self.state.jobs.front() else {
            return Ok(None);
        };
        let (id, remote) = match job {
            Job::Download { id, remote } => {
                if !self.store.path(*id).try_exists()? {
                    drive.download(remote, *id, partial)?;
                    crate::publish(&self.store.path(*id), partial)?;
                } else {
                    read(self.store, *id)?;
                }
                if let Some(k) = key(*id) {
                    self.store.get(&k, *id)?;
                }
                (*id, remote.clone())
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
                        Err(Error::Http(409)) => drive.download(&remote, id, partial)?,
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
                (id, remote)
            }
        };
        self.state.completed.insert(name(id), remote);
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

pub struct Drive {
    agent: ureq::Agent,
    auth: String,
    base: String,
}
impl Drive {
    pub fn new(access_token: &str) -> Self {
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .timeout_global(Some(Duration::from_secs(60)))
            .build()
            .into();
        Self {
            agent,
            auth: format!("Bearer {access_token}"),
            base: BASE.into(),
        }
    }
    fn generate_id(&self) -> Result<String> {
        let mut res = check(
            self.agent
                .get(format!("{}/drive/v3/files/generateIds?count=1", self.base))
                .header("Authorization", &self.auth)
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
    fn start(&self, remote: &str, id: ObjectId, len: usize) -> Result<String> {
        let res = check(
            self.agent
                .post(format!(
                    "{}/upload/drive/v3/files?uploadType=resumable",
                    self.base
                ))
                .header("Authorization", &self.auth)
                .header("X-Upload-Content-Type", "application/octet-stream")
                .header("X-Upload-Content-Length", len.to_string())
                .send_json(serde_json::json!({"id":remote,"name":name(id)}))?,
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
                    .header("Authorization", &self.auth)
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
        validate_id(remote)?;
        let mut req = self
            .agent
            .get(format!("{}/drive/v3/files/{remote}?alt=media", self.base))
            .header("Authorization", &self.auth)
            .header("Accept-Encoding", "identity");
        if !partial.is_empty() {
            req = req.header("Range", format!("bytes={}-", partial.len()));
        }
        let mut res = check(req.call()?)?;
        match res.status().as_u16() {
            200 => partial.clear(),
            206 if res
                .headers()
                .get("content-range")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|s| s.starts_with(&format!("bytes {}-", partial.len()))) => {}
            _ => return Err(Error::InvalidResponse),
        }
        res.body_mut()
            .as_reader()
            .take((LIMIT + 1 - partial.len()) as u64)
            .read_to_end(partial)
            .map_err(|_| Error::Transient)?;
        verify(id, partial)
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
    fn mock(replies: Vec<Reply>) -> (Drive, thread::JoinHandle<Requests>) {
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
        let base = drive.base.clone();
        let handle = thread::spawn(move || {
            let mut requests = vec![];
            for (status, extra, body) in replies {
                let (mut socket, _) = listener.accept().unwrap();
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
            requests
        });
        (drive, handle)
    }
    const LOCATION: &str = "Location: $base/upload/drive/v3/files?upload_id=abc\r\n";
    #[test]
    fn restart_probe_and_snapshot_last() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let id = store.put(&[1; 32], b"payload").unwrap();
        let head = store.put(&[1; 32], b"snapshot").unwrap();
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
        let mut queue = Queue::open(&store).unwrap();
        assert!(Queue::open(&store).is_err());
        queue.publish(&[head, id, id], head).unwrap();
        assert!(matches!(
            queue.step(&drive, |_| None),
            Err(Error::Unauthorized)
        ));
        drop(queue);
        let mut queue = Queue::open(&store).unwrap();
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
        let mut queue = Queue::open(&store).unwrap();
        queue.publish(&[id], head).unwrap();
        assert_eq!(queue.pending(), 0);
        assert_eq!(queue.remote_id(head), Some("b"));
    }
    #[test]
    fn download_and_reopen_offline() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        let store = Store::open(src.path()).unwrap();
        let key = [7; 32];
        let id = store.put(&key, b"hello").unwrap();
        let head = store.put(&key, b"head").unwrap();
        let bytes = read(&store, id).unwrap();
        let replica = Store::open(dst.path()).unwrap();
        let mut q = Queue::open(&replica).unwrap();
        assert!(q.fetch(&[(id, "a".into()), (head, "../x".into())]).is_err());
        assert_eq!(q.pending(), 0);
        q.fetch(&[(id, "a".into()), (head, "b".into())]).unwrap();
        let (drive, server) = mock(vec![
            (
                200,
                "X-Truncate: yes\r\n",
                bytes[..bytes.len() - 5].to_vec(),
            ),
            (
                206,
                "Content-Range: bytes 54-58/59\r\n",
                bytes[bytes.len() - 5..].to_vec(),
            ),
            (200, "", read(&store, head).unwrap()),
        ]);
        q.step(&drive, |_| Some(key)).unwrap();
        q.step(&drive, |_| None).unwrap();
        let requests = server.join().unwrap();
        assert!(requests[1].0.contains("range: bytes=54-"));
        drop(q);
        drop(replica);
        let replica = Store::open(dst.path()).unwrap();
        assert_eq!(replica.get(&key, id).unwrap(), b"hello");
        let c = coverage(&replica, head, &[id, id], |_| Some(key));
        assert_eq!(c.verified_bytes, 117);
        assert!(c.pending.is_empty());
        assert_eq!(coverage(&replica, head, &[id], |_| None).pending.len(), 2);
        std::fs::remove_file(replica.path(id)).unwrap();
        assert_eq!(
            coverage(&replica, head, &[id], |_| Some([9; 32]))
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
        let mut queue = Queue::open(&store).unwrap();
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
        let id = store.put(&[1; 32], b"snapshot").unwrap();
        let mut queue = Queue::open(&store).unwrap();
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
}
