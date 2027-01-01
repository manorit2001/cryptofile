//! Real vault storage and HTTP transport; only Google's endpoints are simulated.
#![cfg(all(feature = "integration-fixtures", not(target_arch = "wasm32")))]

use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::Duration,
};
use vault_core::{
    client::{self, Custody},
    oauth::{self, fixtures},
    repository::{hex, Repository},
    sync::{coverage, Drive, Error, Queue},
    ObjectId, Store,
};

fn random_key() -> [u8; 32] {
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).unwrap();
    key
}

struct Reply(u16, String, Vec<u8>);
fn status(code: u16) -> Reply {
    Reply(code, String::new(), vec![])
}
fn data(body: impl Into<Vec<u8>>) -> Reply {
    Reply(200, String::new(), body.into())
}
fn ok(value: Value) -> Reply {
    data(value.to_string())
}
fn account() -> Reply {
    ok(json!({"user":{"permissionId":"owner"}}))
}
fn start() -> Reply {
    Reply(
        200,
        "Location: $base/upload/drive/v3/files?upload_id=session\r\n".into(),
        vec![],
    )
}

struct Request {
    headers: String,
    body: Vec<u8>,
}
impl Request {
    fn metadata(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap()
    }
}

// Closing the client early must fail the script instead of hanging the test.
struct Server {
    port: u16,
    worker: Option<thread::JoinHandle<Vec<Request>>>,
}
impl Server {
    fn new(replies: impl IntoIterator<Item = Reply>) -> Self {
        Self::with_downloads(replies, [])
    }
    fn with_downloads(
        replies: impl IntoIterator<Item = Reply>,
        downloads: impl IntoIterator<Item = (String, Reply)>,
    ) -> Self {
        let mut downloads: BTreeMap<_, _> = downloads.into_iter().collect();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let replies: Vec<_> = replies.into_iter().collect();
        let worker = thread::spawn(move || {
            let mut requests = vec![];
            let mut replies = replies.into_iter();
            while replies.len() > 0 || !downloads.is_empty() {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut headers = String::new();
                // A failed restore can stop before all advertised objects are read.
                if replies.len() == 0 && reader.fill_buf().unwrap().is_empty() {
                    break;
                }
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(
                        reader.read_line(&mut headers).unwrap(),
                        0,
                        "missing request {}",
                        requests.len()
                    );
                }
                let Reply(status, extra, body) = replies.next().unwrap_or_else(|| {
                    headers
                        .lines()
                        .next()
                        .unwrap()
                        .strip_prefix("GET /drive/v3/files/")
                        .and_then(|path| path.strip_suffix("?alt=media HTTP/1.1"))
                        .and_then(|id| downloads.remove(id))
                        .unwrap_or_else(|| status(404))
                });
                let headers = headers.to_ascii_lowercase();
                assert!(headers.contains("authorization: bearer fixture\r\n"));
                let len = headers
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                let mut bytes = vec![0; len];
                reader.read_exact(&mut bytes).unwrap();
                requests.push(Request {
                    headers,
                    body: bytes,
                });
                if status == 0 {
                    // Drop the connection before sending any response headers.
                    continue;
                }
                let extra = extra.replace("$base", &format!("http://127.0.0.1:{port}"));
                let len = body.len() + usize::from(extra.contains("X-Truncate"));
                write!(socket, "HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {len}\r\n{extra}\r\n").unwrap();
                socket.write_all(&body).unwrap();
            }
            requests
        });
        Self {
            port,
            worker: Some(worker),
        }
    }
    fn token(&self) -> String {
        Drive::fixture_token(self.port)
    }
    fn drive(&self) -> Drive {
        Drive::new(&self.token())
    }
    fn finish(mut self) -> Vec<Request> {
        let _ = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port));
        self.worker.take().unwrap().join().unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        if self.worker.is_some() {
            let _ = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port));
        }
    }
}

#[test]
fn sync_check_repair_and_restore_on_a_second_device() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("source");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let bytes = b"offline after sync";
    let snapshot = repo.import("journal", bytes)?;
    let ids = repo.verify(snapshot)?;
    let objects: Vec<_> = ids
        .iter()
        .map(|id| fs::read(root.join(hex(*id))))
        .collect::<io::Result<_>>()?;
    let mut replies = vec![account()];
    for i in 0..ids.len() {
        replies.push(ok(json!({"ids":[format!("object{i}")]})));
        if i == 0 {
            replies.extend([ok(json!({"files":[]})), ok(json!({"id":"folder"}))]);
        }
        replies.extend([start(), ok(json!({"id":format!("object{i}")}))]);
    }
    let server = Server::new(replies);
    assert_eq!(repo.sync_drive(snapshot, &server.token(), || Ok(()))?, 0);
    let requests = server.finish();
    let vault = requests[3].metadata()["appProperties"]["cryptofileVault"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(vault.len(), 32);
    for (i, id) in ids.iter().enumerate() {
        let metadata = requests[4 + 3 * i].metadata();
        assert_eq!(metadata["name"], hex(*id));
        assert_eq!(metadata["parents"], json!(["folder"]));
        assert_eq!(requests[5 + 3 * i].body, objects[i]);
    }
    assert_eq!(
        requests[requests.len() - 2].metadata()["name"],
        hex(snapshot)
    );
    drop(repo);
    let repo = Repository::open(&root, &secret)?;
    let mut downloads: BTreeMap<_, _> = objects
        .iter()
        .enumerate()
        .map(|(i, body)| (format!("object{i}"), data(body.clone())))
        .collect();
    downloads.insert("object0".into(), status(404));
    let server = Server::with_downloads([account()], downloads);
    assert_eq!(
        repo.check_drive(snapshot, &server.token(), || Ok(()))?,
        (ids.len() - 1, ids.len())
    );
    assert!(server
        .finish()
        .iter()
        .any(|r| r.headers.contains("/files/object0?alt=media")));
    let server = Server::new([
        account(),
        ok(json!({"ids":["replacement"]})),
        ok(json!({"files":[{"id":"folder"}]})),
        start(),
        ok(json!({"id":"replacement"})),
    ]);
    assert_eq!(repo.sync_drive(snapshot, &server.token(), || Ok(()))?, 0);
    assert_eq!(server.finish()[4].body, objects[0]);
    let server = Server::with_downloads(
        [account()],
        objects.iter().enumerate().map(|(i, body)| {
            let id = if i == 0 {
                "replacement".to_owned()
            } else {
                format!("object{i}")
            };
            (id, data(body.clone()))
        }),
    );
    assert_eq!(
        repo.check_drive(snapshot, &server.token(), || Ok(()))?,
        (ids.len(), ids.len())
    );
    assert!(server
        .finish()
        .iter()
        .any(|r| r.headers.contains("/files/replacement?alt=media")));

    let folder = json!({"id":"folder","appProperties":{"cryptofileVault":vault}});
    let files: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(i, id)| json!({"id":format!("copy{i}"),"name":hex(*id)}))
        .collect();
    let server = Server::with_downloads(
        [
            ok(json!({"files":[folder],"nextPageToken":"next"})),
            ok(
                json!({"files":[folder,{"id":"other","appProperties":{"cryptofileVault":"invalid"}}]}),
            ),
            ok(json!({"files":[{"id":"folder"},{"id":"legacy"}]})),
            ok(json!({"files":[files[0]],"nextPageToken":"more"})),
            ok(json!({"files":&files[1..]})),
            account(),
        ],
        objects
            .iter()
            .enumerate()
            .map(|(i, body)| (format!("copy{i}"), data(body.clone()))),
    );
    let drive = server.drive();
    assert_eq!(drive.vaults().unwrap(), [vault.as_str()]);
    let mut vault_id = [0; 16];
    for (i, b) in vault_id.iter_mut().enumerate() {
        *b = u8::from_str_radix(&vault[i * 2..i * 2 + 2], 16).unwrap();
    }
    let drive = drive.for_vault(&vault_id);
    let found = drive
        .discover(&ids.iter().copied().collect(), || Ok(()))
        .unwrap();
    assert_eq!(found.len(), ids.len());
    let dest = temp.path().join("restored");
    let store = Store::open(&dest)?;
    fs::copy(root.join("header-v1"), dest.join("header-v1"))?;
    let mut queue = Queue::open(&store, &random_key())?;
    queue.bind_account(drive.permission_id().unwrap()).unwrap();
    let jobs: Vec<_> = ids.iter().map(|id| (*id, found[id].clone())).collect();
    queue.fetch(&jobs)?;
    for id in &ids {
        assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(*id));
    }
    drop(queue);
    let requests = server.finish();
    assert!(requests[1].headers.contains("pagetoken=next"));
    assert!(requests[3].headers.contains("legacy") && requests[3].headers.contains("folder"));
    assert!(requests[4].headers.contains("pagetoken=more"));
    fs::remove_dir_all(root)?;
    assert_eq!(
        Repository::open(&dest, &secret)?.restore(snapshot, "journal")?,
        bytes
    );
    Ok(())
}

#[test]
fn restart_after_interrupted_upload_and_expired_session() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let key = random_key();
    let id = store.put(&key, b"resume me")?;
    let snapshot = store.put(&key, b"snapshot")?;
    let body = fs::read(temp.path().join(hex(id)))?;
    let server = Server::new([
        account(),
        ok(json!({"ids":["part"]})),
        start(),
        status(403),
        account(),
        Reply(308, "Range: bytes=0-6\r\n".into(), vec![]),
        ok(json!({"id":"part"})),
        ok(json!({"ids":["snapshot"]})),
        start(),
        status(410),
        status(409),
        data(fs::read(temp.path().join(hex(snapshot)))?),
    ]);
    let mut queue = Queue::open(&store, &key)?;
    queue.publish(&[id, snapshot], snapshot)?;
    queue.bind_account("owner").unwrap();
    assert!(matches!(
        queue.step(&server.drive(), |_| None),
        Err(Error::Http(403))
    ));
    drop(queue);
    assert!(Queue::open(&store, &random_key()).is_err());
    let mut queue = Queue::open(&store, &key)?;
    queue.publish(&[id, snapshot], snapshot)?;
    assert_eq!(queue.pending(), 2);
    let drive = server.drive();
    assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(id));
    assert_eq!(queue.step(&drive, |_| None).unwrap(), Some(snapshot));
    assert_eq!(queue.pending(), 0);
    assert_eq!(queue.remote_id(snapshot), Some("snapshot"));
    let requests = server.finish();
    assert!(requests[5].headers.contains("content-range: bytes */"));
    assert_eq!(requests[6].body, body[7..]);
    assert_eq!(requests[8].metadata(), requests[10].metadata());
    assert!(requests[11].headers.contains("/files/snapshot?alt=media"));
    Ok(())
}

#[test]
fn interrupted_download_resumes_and_corrupt_data_never_replaces_local_bytes() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let key = random_key();
    let (id, body) = vault_core::encrypt_chunk(&key, b"retry download")?;
    let len = body.len();
    let server = Server::new([
        account(),
        data(b"corrupt"),
        Reply(200, "X-Truncate: yes\r\n".into(), body[..11].to_vec()),
        Reply(
            206,
            format!("Content-Range: bytes 11-{}/{len}\r\n", len - 1),
            body[11..].to_vec(),
        ),
        status(401),
        data(b"corrupt"),
    ]);
    let drive = server.drive();
    let mut queue = Queue::open(&store, &key)?;
    let jobs = [(id, "remote".to_owned())];
    assert!(queue.fetch(&jobs).is_err());
    queue.bind_account("owner").unwrap();
    assert!(queue.fetch(&[(id, "../bad".to_owned())]).is_err());
    queue.fetch(&jobs)?;
    queue.fetch(&jobs)?;
    assert!(matches!(
        queue.step(&drive, |_| Some(key)),
        Err(Error::Corrupt)
    ));
    assert_eq!(queue.pending(), 1);
    assert!(!temp.path().join(hex(id)).exists());
    assert_eq!(queue.step(&drive, |_| Some(key)).unwrap(), Some(id));
    assert!(matches!(
        queue.reconcile(&drive, id),
        Err(Error::Unauthorized)
    ));
    assert_eq!(queue.remote_id(id), Some("remote"));
    assert!(!queue.reconcile(&drive, id).unwrap());
    assert_eq!(queue.remote_id(id), None);
    queue.fetch(&jobs)?;
    assert_eq!(queue.step(&drive, |_| Some(key)).unwrap(), Some(id));
    assert_eq!(store.get(&key, id)?, b"retry download");
    let report = coverage(&store, id, &[id, ObjectId([0; 32])], |obj| {
        (obj == id).then_some(key)
    });
    assert_eq!(report.verified_bytes, len as u64);
    assert_eq!(
        report.pending,
        [(ObjectId([0; 32]), io::ErrorKind::PermissionDenied)]
    );
    assert!(server.finish()[3].headers.contains("range: bytes=11-"));
    Ok(())
}

#[test]
fn only_the_original_account_can_resume_a_throttled_download_after_restart() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let key = random_key();
    let (id, body) = vault_core::encrypt_chunk(&key, b"owner only")?;
    let mut queue = Queue::open(&store, &key)?;
    queue.bind_account("owner").unwrap();
    queue.fetch(&[(id, "private".into())])?;
    let server = Server::new([
        account(),
        status(0),
        Reply(200, "X-Truncate: yes\r\n".into(), body[..13].to_vec()),
        Reply(429, "Retry-After: 30\r\n".into(), vec![]),
    ]);
    assert!(matches!(
        queue.step(&server.drive(), |_| Some(key)),
        Err(Error::RetryAfter(delay)) if delay == "30"
    ));
    let requests = server.finish();
    assert!(requests[1..].iter().all(|r| r
        .headers
        .starts_with("get /drive/v3/files/private?alt=media ")));
    assert!(requests[3].headers.contains("range: bytes=13-"));
    drop(queue);

    let mut queue = Queue::open(&store, &key)?;
    let len = body.len();
    let server = Server::with_downloads(
        [
            account(),
            status(401),
            ok(json!({"user":{"permissionId":"other"}})),
            account(),
        ],
        [(
            "private".into(),
            Reply(
                206,
                format!("Content-Range: bytes 13-{}/{len}\r\n", len - 1),
                body[13..].to_vec(),
            ),
        )],
    );
    assert!(matches!(
        queue.step(&server.drive(), |_| Some(key)),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        queue.step(&server.drive(), |_| Some(key)),
        Err(Error::AccountMismatch)
    ));
    assert_eq!(queue.pending(), 1);
    assert_eq!(queue.remote_id(id), None);
    assert!(!temp.path().join(hex(id)).exists());
    drop(queue);

    let mut queue = Queue::open(&store, &key)?;
    assert_eq!(
        queue.step(&server.drive(), |_| Some(key)).unwrap(),
        Some(id)
    );
    let requests = server.finish();
    assert!(requests[1].headers.contains("range: bytes=13-"));
    assert!(requests[2].headers.starts_with("get /drive/v3/about?"));
    assert!(requests[3].headers.starts_with("get /drive/v3/about?"));
    assert!(requests[4].headers.contains("range: bytes=13-"));
    assert_eq!(queue.pending(), 0);
    assert_eq!(queue.remote_id(id), Some("private"));
    assert_eq!(store.get(&key, id)?, b"owner only");
    Ok(())
}

#[test]
fn failed_discovery_never_returns_a_partial_inventory() {
    let id = ObjectId([1; 32]);
    let wanted = BTreeSet::from([id]);
    let file = json!({"name":hex(id),"id":"a"});
    let more = json!({"files":[],"nextPageToken":"loop"});
    let server = Server::new([
        ok(json!({"files":[file,file]})),
        ok(more.clone()),
        ok(more.clone()),
        ok(json!({"files":[],"incompleteSearch":true})),
        ok(json!({"files":[],"nextPageToken":""})),
        ok(more.clone()),
        ok(more),
        ok(json!({"files":[{"id":"../folder"}]})),
        ok(json!({"files":[],"incompleteSearch":true})),
    ]);
    let drive = server.drive();
    assert!(drive
        .discover(&BTreeSet::new(), || Ok(()))
        .unwrap()
        .is_empty());
    assert!(
        matches!(drive.discover(&wanted,||Err(io::ErrorKind::Interrupted.into())),Err(Error::Local(e)) if e.kind()==io::ErrorKind::Interrupted)
    );
    for _ in 0..4 {
        assert!(matches!(
            drive.discover(&wanted, || Ok(())),
            Err(Error::InvalidResponse)
        ));
    }
    for _ in 0..3 {
        assert!(matches!(drive.vaults(), Err(Error::InvalidResponse)));
    }
    server.finish();
}

#[test]
fn service_errors_preserve_retry_guidance_and_account_binding() -> io::Result<()> {
    let reason = |reason: &str| {
        Reply(
            403,
            String::new(),
            json!({"error":{"errors":[{"reason":reason}]}})
                .to_string()
                .into_bytes(),
        )
    };
    let server = Server::new([
        reason("storageQuotaExceeded"),
        reason("rateLimitExceeded"),
        Reply(429, "Retry-After: 15\r\n".into(), vec![]),
        status(503),
        account(),
    ]);
    let drive = server.drive();
    assert!(matches!(drive.permission_id(), Err(Error::Quota)));
    assert!(matches!(drive.permission_id(), Err(Error::Transient)));
    assert!(matches!(drive.permission_id(),Err(Error::RetryAfter(v)) if v=="15"));
    assert!(matches!(drive.permission_id(), Err(Error::Transient)));
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let mut queue = Queue::open(&store, &random_key())?;
    queue.bind_account("different").unwrap();
    queue.fetch(&[(ObjectId([1; 32]), "file".into())])?;
    assert!(matches!(
        queue.bind_account("owner"),
        Err(Error::AccountMismatch)
    ));
    assert!(matches!(
        queue.step(&drive, |_| None),
        Err(Error::AccountMismatch)
    ));
    assert_eq!(queue.pending(), 1);
    server.finish();
    Ok(())
}

#[test]
fn untrusted_session_location_and_account_switch_leave_upload_recoverable() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let head = repo.import("file", b"original")?;
    let pending = repo.enqueue(head)?;
    let server = Server::new([
        account(),
        ok(json!({"ids":["file"]})),
        ok(json!({"files":[{"id":"folder"}]})),
        Reply(200, "Location: $base/not-an-upload\r\n".into(), vec![]),
        ok(json!({"user":{"permissionId":"other"}})),
        status(503),
    ]);
    for kind in [
        io::ErrorKind::InvalidData,
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::Other,
    ] {
        assert_eq!(
            repo.sync_drive(head, &server.token(), || Ok(()))
                .unwrap_err()
                .kind(),
            kind
        );
        assert_eq!(repo.enqueue(head)?, pending);
    }
    assert_eq!(
        repo.sync_drive(head, &server.token(), || Err(
            io::ErrorKind::Interrupted.into()
        ))
        .unwrap_err()
        .kind(),
        io::ErrorKind::Interrupted
    );
    server.finish();
    assert_eq!(
        Repository::open(&root, &secret)?.restore(head, "file")?,
        b"original"
    );
    Ok(())
}

// One-shot restore must never touch the normal account's stored refresh token.
struct Consent {
    port: u16,
    callback: std::cell::Cell<Option<TcpStream>>,
}
impl Custody for Consent {
    fn load(&self, _: &str) -> io::Result<zeroize::Zeroizing<Vec<u8>>> {
        panic!("unexpected load")
    }
    fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
        panic!("unexpected save")
    }
    fn remove(&self, _: &str) -> io::Result<()> {
        panic!("unexpected remove")
    }
}
impl fixtures::Provider for Consent {
    fn mobile_client(&self) -> Option<&'static str> {
        Some("123-drive.apps.googleusercontent.com")
    }
    fn open(&self, url: &str) -> Result<(), oauth::Error> {
        let url = url::Url::parse(url).unwrap();
        let fields: std::collections::HashMap<_, _> = url.query_pairs().collect();
        let callback = url::Url::parse(&fields["redirect_uri"]).unwrap();
        assert_eq!(callback.host_str(), Some("127.0.0.1"));
        let port = callback.port().unwrap();
        let mut socket = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)).unwrap();
        let request = format!(
            "GET /?state={}&code=consent HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n",
            fields["state"]
        );
        socket.write_all(request.as_bytes()).unwrap();
        // The OAuth listener accepts only after open returns. Keep the browser connected.
        self.callback.set(Some(socket));
        Ok(())
    }
    fn post(
        &self,
        endpoint: &str,
        _: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, oauth::Error> {
        assert_eq!(endpoint, "https://oauth2.googleapis.com/token");
        let mut socket = self.callback.take().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reply = String::new();
        socket.read_to_string(&mut reply).unwrap();
        assert!(reply.starts_with("HTTP/1.1 200 OK\r\n"));
        let tokens = json!({"access_token":Drive::fixture_token(self.port),"refresh_token":"unused","expires_in":3600,"token_type":"Bearer","scope":"https://www.googleapis.com/auth/drive.file"});
        Ok(ureq::http::Response::builder()
            .body(ureq::Body::builder().data(tokens.to_string()))
            .unwrap())
    }
}

#[test]
fn pinned_inventory_recovers_missing_legacy_objects_without_the_source() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("source");
    let dest = temp.path().join("recovered");
    let kit = temp.path().join("kit");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    repo.import("file", b"previous")?;
    let head = repo.import("file", b"pinned version")?;
    let pin = repo.write_inventory(head, &kit)?;
    let ids: BTreeSet<_> = repo.verify(head)?.into_iter().collect();
    let files: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(n, id)| json!({"name":hex(*id),"id":format!("id{n}")}))
        .collect();
    let objects = ids
        .iter()
        .map(|id| fs::read(root.join(hex(*id))))
        .collect::<io::Result<Vec<_>>>()?;
    drop(repo);
    fs::remove_dir_all(&root)?;
    for wrong_mapping in [true, false] {
        let target = if wrong_mapping {
            temp.path().join("wrong")
        } else {
            dest.clone()
        };
        let mut downloads: Vec<_> = objects.iter().map(|body| data(body.clone())).collect();
        if wrong_mapping {
            downloads.rotate_left(1);
        }
        let server = Server::with_downloads(
            [
                ok(json!({"files":[{"id":"vault"}]})),
                ok(json!({"files":[files[0]]})),
                ok(json!({"files":files})),
            ],
            downloads
                .into_iter()
                .enumerate()
                .map(|(n, reply)| (format!("id{n}"), reply)),
        );
        let consent = std::rc::Rc::new(Consent {
            port: server.port,
            callback: Default::default(),
        });
        fixtures::with_provider(consent.clone(), || {
            let request = json!({"op":"restore-drive","path":kit,"header":pin});
            let deadline = std::time::Instant::now() + Duration::from_secs(120);
            let result = client::dispatch_host(
                &target,
                request.to_string().as_bytes(),
                None,
                None,
                Some(&*consent),
                || {
                    if std::time::Instant::now() > deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!(
                                "Drive restore exceeded 120s for {} objects (wrong_mapping={wrong_mapping})",
                                ids.len()
                            ),
                        ));
                    }
                    Ok(())
                },
            );
            if wrong_mapping {
                assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
            } else {
                assert_eq!(result.unwrap()["snapshot"], hex(head));
            }
        });
        let requests = server.finish();
        assert!(requests[1].headers.contains("parents"));
        assert!(!requests[2].headers.contains("parents"));
        if wrong_mapping {
            assert_eq!(requests.len(), 4);
            assert!(!target.join("header-v1").exists());
            assert!(!target.join("pinned-snapshot").exists());
            assert!(ids.iter().all(|id| !target.join(hex(*id)).exists()));
        } else {
            assert_eq!(requests.len(), 3 + ids.len());
        }
    }
    let restored = Repository::open(&dest, &secret)?;
    assert_eq!(restored.history(&[])?.len(), 1);
    assert_eq!(restored.restore(head, "file")?, b"pinned version");
    assert!(restored.import("file", b"replace").is_err());
    Ok(())
}
