//! Two native clients, one loopback Drive. Only the provider and hardware are simulated.
#![cfg(all(feature = "integration-fixtures", not(target_arch = "wasm32")))]

use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    rc::Rc,
    sync::{mpsc, Arc, Mutex},
    thread,
    time::{Duration, Instant},
};
use url::Url;
use vault_core::{
    client::{self, Custody, HardwareHost},
    keys::{PrfMode, Secret, VerifiedPrf, CTAP2_RP_ID as RP},
    oauth::{
        self,
        fixtures::{with_provider, Provider},
    },
    repository::{hex, Authenticator, Repository},
    sync::Drive,
    ObjectId,
};
use zeroize::Zeroizing;

// The client owns a process-wide pairing slot and a process-wide session.
static CLIENT: Mutex<()> = Mutex::new(());
const OFFER: &str = "cf-pair-v1-offer";
const HEAD: &str = "cf-head-v1-";
const HEADER: &str = "cf-header-v1-";

struct Google(u16);
impl Provider for Google {
    fn mobile_client(&self) -> Option<&'static str> {
        Some("123-test.apps.googleusercontent.com")
    }
    fn open(&self, _: &str) -> Result<(), oauth::Error> {
        panic!("should never launch a browser")
    }
    fn post(
        &self,
        endpoint: &str,
        _: &[u8],
    ) -> Result<ureq::http::Response<ureq::Body>, oauth::Error> {
        assert_eq!(endpoint, "https://oauth2.googleapis.com/token");
        let response = json!({
            "access_token":Drive::fixture_token(self.0), "expires_in":3600,
            "token_type":"Bearer", "scope":"https://www.googleapis.com/auth/drive.file"
        });
        Ok(ureq::http::Response::builder()
            .body(ureq::Body::builder().data(response.to_string()))
            .unwrap())
    }
}

struct Keyring;
impl Custody for Keyring {
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        assert!(name.starts_with("google-"));
        Ok(Zeroizing::new(b"fixture".to_vec()))
    }
    fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
        panic!("unexpected token write")
    }
    fn remove(&self, _: &str) -> io::Result<()> {
        panic!("unexpected token removal")
    }
}

#[derive(Default)]
struct Key {
    selected: Vec<u8>,
    different: bool,
}
impl Authenticator for Key {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        assert_eq!(rp, RP);
        assert!(exclude.is_empty());
        Ok((vec![1], vec![1]))
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        self.selected = public.to_vec();
        Ok(())
    }
}
impl VerifiedPrf for Key {
    fn mode(&self) -> PrfMode {
        PrfMode::Ctap2HmacSecret
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        assert_eq!(rp, RP);
        assert_eq!(id, self.selected);
        let mut result = Secret::new(*salt);
        result[0] ^= id[0];
        result[1] ^= u8::from(self.different);
        Ok(result)
    }
}

#[derive(Clone)]
struct Remote {
    parent: String,
    name: String,
    bytes: Vec<u8>,
}
#[derive(Default)]
struct Files {
    next: usize,
    folders: Vec<Value>,
    items: BTreeMap<String, Remote>,
    incomplete: bool,
    downloads: Vec<String>,
}
impl Files {
    fn matching(&self, prefix: &str) -> Vec<String> {
        self.items
            .iter()
            .filter(|(_, f)| f.name.starts_with(prefix))
            .map(|(id, _)| id.clone())
            .collect()
    }
    fn listing(&self, query: &str) -> Value {
        if query.contains("mimeType") {
            let vault = query
                .split_once("key='cryptofileVault' and value='")
                .map(|(_, value)| value.split_once('\'').unwrap().0);
            let folders: Vec<_> = self
                .folders
                .iter()
                .filter(|folder| {
                    vault.is_none_or(|id| folder["appProperties"]["cryptofileVault"] == id)
                })
                .collect();
            return json!({"files":folders});
        }
        let name = query
            .strip_prefix("name = '")
            .map(|s| s.split_once('\'').unwrap().0);
        let mut files = vec![];
        for (id, file) in self.items.iter().rev() {
            if query.contains(" in parents")
                && !query.contains(&format!("'{}' in parents", file.parent))
            {
                continue;
            }
            if name.is_some_and(|n| n != file.name) {
                continue;
            }
            files.push(json!({"name":file.name,"id":id}));
            if name.is_some() {
                break;
            }
        }
        json!({"files":files,"incompleteSearch":self.incomplete})
    }
    fn upload(&mut self, body: &[u8], multipart: bool) -> String {
        let (metadata, bytes) = if multipart {
            let end = b"\r\n\r\n";
            let split = |s: &[u8]| s.windows(end.len()).position(|w| w == end).unwrap() + end.len();
            let part = &body[split(body)..];
            let meta = &part[..part.iter().position(|&b| b == b'\r').unwrap()];
            let boundary = &body[..body.iter().position(|&b| b == b'\r').unwrap()];
            let suffix = [b"\r\n", boundary, b"--\r\n"].concat();
            (
                meta,
                part[split(part)..]
                    .strip_suffix(suffix.as_slice())
                    .unwrap()
                    .to_vec(),
            )
        } else {
            (body, vec![])
        };
        let meta: Value = serde_json::from_slice(metadata).unwrap();
        let id = meta["id"].as_str().unwrap().to_owned();
        let name = meta["name"].as_str().unwrap().to_owned();
        let parent = match meta.get("parents") {
            Some(parents) => {
                assert_eq!(parents.as_array().unwrap().len(), 1);
                parents[0].as_str().unwrap()
            }
            None => "root",
        }
        .to_owned();
        assert_eq!(multipart, name.starts_with("cf-pair-v1-"));
        assert!(self
            .items
            .insert(
                id.clone(),
                Remote {
                    parent,
                    name,
                    bytes
                }
            )
            .is_none());
        id
    }
    fn respond(
        &mut self,
        stream: &mut TcpStream,
        method: &str,
        url: &Url,
        body: Vec<u8>,
    ) -> io::Result<()> {
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        let mut headers = String::new();
        let response = match (method, url.path()) {
            ("GET", "/drive/v3/about") => json!({"user":{"permissionId":"account"}}),
            ("GET", "/drive/v3/files/generateIds") => {
                self.next += 1;
                json!({"ids":[format!("item{:04}",self.next)]})
            }
            ("GET", "/drive/v3/files") => self.listing(&query["q"]),
            ("POST", "/drive/v3/files") => {
                let mut meta: Value = serde_json::from_slice(&body)?;
                meta["id"] = json!("vaultFolder");
                assert!(self.folders.is_empty());
                self.folders.push(meta);
                json!({"id":"vaultFolder"})
            }
            ("POST", "/upload/drive/v3/files") => {
                let multipart = query["uploadType"] == "multipart";
                let id = self.upload(&body, multipart);
                if !multipart {
                    headers = format!(
                        "Location: http://{}/upload/drive/v3/files?upload_id={id}\r\n",
                        stream.local_addr()?
                    );
                }
                json!({"id":id})
            }
            ("PUT", "/upload/drive/v3/files") => {
                let id = &query["upload_id"];
                self.items.get_mut(id).unwrap().bytes = body;
                json!({"id":id})
            }
            (method, path) => {
                let id = path.strip_prefix("/drive/v3/files/").unwrap();
                match method {
                    "GET" => {
                        assert_eq!(query["alt"], "media");
                        self.downloads.push(self.items[id].parent.clone());
                        return reply(stream, 200, "", &self.items[id].bytes);
                    }
                    "DELETE" => {
                        assert!(self
                            .items
                            .remove(id)
                            .unwrap()
                            .name
                            .starts_with("cf-pair-v1-"));
                        return reply(stream, 204, "", &[]);
                    }
                    _ => panic!("unexpected {method} {url}"),
                }
            }
        };
        reply(stream, 200, &headers, &serde_json::to_vec(&response)?)
    }
}
fn reply(stream: &mut TcpStream, status: u16, headers: &str, body: &[u8]) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )?;
    stream.write_all(body)
}
struct Server {
    port: u16,
    files: Arc<Mutex<Files>>,
    worker: Option<thread::JoinHandle<io::Result<()>>>,
}
impl Server {
    fn new() -> io::Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        let files = Arc::new(Mutex::new(Files::default()));
        let shared = files.clone();
        let worker = thread::spawn(move || {
            for stream in listener.incoming() {
                let mut stream = stream?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut input = BufReader::new(&stream);
                let mut headers = String::new();
                while !headers.ends_with("\r\n\r\n") {
                    if input.read_line(&mut headers)? == 0 {
                        return Ok(());
                    }
                }
                let mut words = headers.split_whitespace();
                let method = words.next().unwrap();
                let url =
                    Url::parse(&format!("http://localhost{}", words.next().unwrap())).unwrap();
                let headers = headers.to_ascii_lowercase();
                assert!(headers.contains("authorization: bearer fixture\r\n"));
                let len = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                let mut body = vec![0; len];
                input.read_exact(&mut body)?;
                shared
                    .lock()
                    .unwrap()
                    .respond(&mut stream, method, &url, body)?;
            }
            Ok(())
        });
        Ok(Self {
            port,
            files,
            worker: Some(worker),
        })
    }
    fn edit<T>(&self, f: impl FnOnce(&mut Files) -> T) -> T {
        f(&mut self.files.lock().unwrap())
    }
    fn flip(&self, id: &str) {
        self.edit(|files| files.items.get_mut(id).unwrap().bytes[0] ^= 1);
    }
    fn ids(&self, prefix: &str) -> Vec<String> {
        self.edit(|f| f.matching(prefix))
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        let _ = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, self.port));
        let result = self.worker.take().unwrap().join();
        if !thread::panicking() {
            result.unwrap().unwrap();
        }
    }
}

#[derive(Clone)]
struct Device {
    root: PathBuf,
    pins: PathBuf,
}
impl Device {
    fn new(dir: &Path, name: &str) -> Self {
        Self {
            root: dir.join(name),
            pins: dir.join(format!("{name}-pins")),
        }
    }
    fn guarded(
        &self,
        req: Value,
        key: &mut Key,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<Value> {
        client::dispatch_with_settings(
            &self.root,
            &serde_json::to_vec(&req)?,
            HardwareHost {
                direct: Some(key),
                webauthn: None,
                custody: None,
                drive_custody: Some(&Keyring),
            },
            &self.pins,
            check,
            true,
        )
    }
    fn call(&self, req: Value) -> io::Result<Value> {
        self.guarded(req, &mut Key::default(), || Ok(()))
    }
    fn open(&self) -> io::Result<Repository> {
        Repository::open_hardware(&self.root, RP, &mut Key::default(), false)?.checked(&self.pins)
    }
    fn sync(&self) -> io::Result<()> {
        let unlocked = self.call(json!({"op":"unlock","hardware":"primary"}))?;
        let started = self
            .call(json!({"op":"start-replica","hardware":"primary","header":unlocked["header"]}))?;
        let result = self.call(json!({"op":"replica-tick","session":started["replica"]}))?;
        assert_eq!(result["status"], "current");
        Ok(())
    }
    fn begin(&self) -> io::Result<String> {
        let result = self.call(json!({"op":"pair-begin"}))?;
        let url = Url::parse(result["url"].as_str().unwrap()).unwrap();
        let query: BTreeMap<_, _> = url.query_pairs().into_owned().collect();
        Ok(format!(
            "{}?code=fixture&state={}",
            query["redirect_uri"], query["state"]
        ))
    }
    fn authorize(&self, op: &str) -> io::Result<Value> {
        let data = self.begin()?;
        self.call(json!({"op":op,"data":data}))
    }
    fn list(&self) -> io::Result<Value> {
        let result = self.authorize("pair-list")?;
        let vaults = result["vaults"].as_array().unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].as_str().unwrap().len(), 32);
        Ok(vaults[0].clone())
    }
    fn select(&self) -> io::Result<()> {
        let id = self.list()?;
        assert_eq!(
            self.call(json!({"op":"pair-select","data":id}))?["ready"],
            true
        );
        Ok(())
    }
    fn finish(&self) -> io::Result<Value> {
        self.call(finish_request())
    }
    fn unpublished(&self) -> io::Result<()> {
        assert!(!self.root.try_exists()?);
        if self.pins.try_exists()? {
            assert!(fs::read_dir(&self.pins)?.next().is_none());
        }
        Ok(())
    }
}
fn finish_request() -> Value {
    json!({"op":"pair-finish","hardware":"primary"})
}

struct Journey {
    server: Server,
    owner: Device,
    receiver: Device,
    first: ObjectId,
    second: ObjectId,
}
impl Journey {
    fn run(test: impl FnOnce(Self) -> io::Result<()>) {
        let _guard = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
        client::lock_session();
        let dir = tempfile::tempdir().unwrap();
        let owner = Device::new(dir.path(), "owner");
        let receiver = Device::new(dir.path(), "receiver");
        let server = Server::new().unwrap();
        with_provider(Rc::new(Google(server.port)), || {
            owner
                .call(json!({"op":"init","hardware":"hardware-only","defer_backup":true}))
                .unwrap();
            let first = owner.open().unwrap().import("first", b"one").unwrap();
            owner.sync().unwrap();
            let second = owner.open().unwrap().import("second", b"two").unwrap();
            owner.sync().unwrap();
            client::lock_session();
            assert_eq!(server.ids(HEAD).len(), 2);
            assert_eq!(server.ids(HEADER).len(), 1);
            test(Self {
                server,
                owner,
                receiver,
                first,
                second,
            })
            .unwrap();
        });
        client::lock_session();
    }
    fn verify(&self, result: Value) -> io::Result<()> {
        assert_eq!(result["versions"].as_array().unwrap().len(), 2);
        assert_eq!(result["versions"][0]["snapshot"], hex(self.second));
        assert_eq!(result["versions"][0]["head"], true);
        assert_eq!(result["versions"][1]["head"], false);
        let session = &result["session"];
        assert_eq!(session.as_str().unwrap().len(), 64);
        let listed = self.receiver.call(json!({"op":"list","session":session}))?;
        assert_eq!(listed["versions"], result["versions"]);
        client::lock_session();
        assert!(self
            .receiver
            .call(json!({"op":"list","session":session}))
            .is_err());
        let repo = self.receiver.open()?;
        assert_eq!(repo.restore(self.first, "first")?, b"one");
        assert_eq!(repo.restore(self.second, "second")?, b"two");
        assert_eq!(repo.history(&[self.first, self.second])?.len(), 2);
        Ok(())
    }
}

#[test]
fn first_use_restores_only_the_selected_vault() {
    Journey::run(|j| {
        let other = "ab".repeat(16);
        let selected = j.server.edit(|files| {
            files.downloads.clear();
            let selected = files.folders[0]["appProperties"]["cryptofileVault"].clone();
            files
                .folders
                .push(json!({"id":"otherFolder", "appProperties":{"cryptofileVault":other}}));
            // List corrupt namesakes first if the client drops its folder scope.
            for (id, mut file) in files.items.clone() {
                assert_eq!(file.parent, "vaultFolder");
                file.parent = "otherFolder".into();
                file.bytes.clear();
                files.items.insert(format!("other{id}"), file);
            }
            selected
        });
        let catalog = j.receiver.authorize("pair-list")?;
        let vaults = catalog["vaults"].as_array().unwrap();
        assert_eq!(vaults.len(), 2);
        assert!(vaults.contains(&selected) && vaults.contains(&json!(other)));
        let result = j
            .receiver
            .call(json!({"op":"pair-select","data":selected}))?;
        assert_eq!(result["ready"], true);
        j.verify(j.receiver.finish()?)?;
        j.server.edit(|files| {
            assert!(!files.downloads.is_empty());
            assert!(files.downloads.iter().all(|parent| parent == "vaultFolder"));
        });
        Ok(())
    });
}

#[test]
fn first_use_requires_the_selected_account_and_destination() {
    Journey::run(|j| {
        let d = &j.receiver;
        let other = Device::new(d.root.parent().unwrap(), "other");
        let callback = d.begin()?;
        assert!(other
            .call(json!({"op":"pair-list","data":callback}))
            .is_err());
        d.call(json!({"op":"pair-cancel"}))?;
        assert!(d.call(json!({"op":"pair-list","data":callback})).is_err());
        assert!(j.owner.begin().is_err());
        let id = d.list()?;
        assert!(other.call(json!({"op":"pair-cancel"})).is_err());
        assert!(other.call(json!({"op":"pair-select","data":id})).is_err());
        assert!(d
            .call(json!({"op":"pair-select","data":"00".repeat(16)}))
            .is_err());
        assert!(d.call(json!({"op":"pair-select","data":id})).is_err());
        d.select()?;
        assert!(other.finish().is_err());
        assert!(d
            .call(json!({"op":"pair-finish","hardware":"backup"}))
            .is_err());
        assert!(d
            .call(json!({"op":"pair-finish","hardware":"primary","auto_upload":true}))
            .is_err());
        client::lock_session();
        assert!(d.finish().is_err());
        d.unpublished()?;
        d.select()?;
        j.verify(d.finish()?)
    });
}

#[test]
fn incomplete_or_corrupt_inventory_never_becomes_a_checkpoint() {
    Journey::run(|j| {
        let d = &j.receiver;
        let s = &j.server;
        let header = &s.ids(HEADER)[0];
        s.flip(header);
        assert_eq!(d.select().unwrap_err().kind(), io::ErrorKind::InvalidData);
        s.flip(header);
        d.unpublished()?;

        let object = s.ids(&hex(j.first)).pop().unwrap();
        let removed = s.edit(|files| files.items.remove(&object).unwrap());
        d.select()?;
        assert!(d.finish().is_err());
        d.unpublished()?;
        s.edit(|files| files.items.insert(object.clone(), removed));
        assert!(d.finish().is_err());

        // Both an older announcement and a non-head object must still verify.
        for id in [&s.ids(HEAD)[0], &object] {
            d.select()?;
            s.flip(id);
            assert_eq!(d.finish().unwrap_err().kind(), io::ErrorKind::InvalidData);
            d.unpublished()?;
            s.flip(id);
        }
        d.select()?;
        s.edit(|files| files.incomplete = true);
        assert_eq!(d.finish().unwrap_err().kind(), io::ErrorKind::InvalidData);
        s.edit(|files| files.incomplete = false);
        d.unpublished()?;
        d.select()?;
        j.verify(d.finish()?)
    });
}

#[test]
fn first_use_rechecks_the_key_and_never_replaces_existing_data_or_trust() {
    Journey::run(|j| {
        let d = &j.receiver;
        d.select()?;
        let mut other_key = Key {
            different: true,
            ..Default::default()
        };
        assert!(d
            .guarded(finish_request(), &mut other_key, || Ok(()))
            .is_err());
        assert!(!other_key.selected.is_empty());
        d.unpublished()?;
        d.select()?;
        fs::create_dir(&d.root)?;
        let local = d.root.join("local");
        fs::write(&local, b"preserve this")?;
        assert_eq!(d.finish().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&local)?, b"preserve this");
        fs::remove_dir_all(&d.root)?;
        d.select()?;
        j.verify(d.finish()?)?;
        let pin = fs::read_dir(&d.pins)?.next().unwrap()?.path();
        let trusted = fs::read(&pin)?;
        fs::remove_dir_all(&d.root)?;
        // Even if the server now hides the latest revision, the pin survives.
        let latest = j.server.ids(HEAD).pop().unwrap();
        j.server.edit(|files| files.items.remove(&latest));
        d.select()?;
        assert_eq!(d.finish().unwrap_err().kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(pin)?, trusted);
        assert!(!d.root.exists());
        Ok(())
    });
}

#[test]
fn publication_preserves_a_file_created_after_destination_setup() {
    Journey::run(|j| {
        let d = &j.receiver;
        d.select()?;
        let marker = d.root.join("header-v2");
        let check = || {
            if d.root.join("refs").exists() && !marker.exists() {
                fs::File::create_new(&marker)?.write_all(b"existing header")?;
            }
            Ok(())
        };
        assert_eq!(
            d.guarded(finish_request(), &mut Key::default(), check)
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&marker)?, b"existing header");
        assert_eq!(fs::read_dir(&d.root)?.count(), 1);
        fs::remove_file(marker)?;
        fs::remove_dir(&d.root)?;
        d.unpublished()?;
        d.select()?;
        j.verify(d.finish()?)
    });
}

#[test]
fn interrupted_publication_rolls_back_files_and_trusted_pin() {
    Journey::run(|j| {
        let d = &j.receiver;
        for after_pin in [false, true] {
            d.select()?;
            let check = || {
                let links = d.root.join("refs");
                let published = if after_pin {
                    d.pins.exists()
                        && fs::read_dir(&d.pins)?.any(|e| e.unwrap().file_name().len() == 64)
                } else {
                    links.exists() && fs::read_dir(links)?.next().is_some()
                };
                if published {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            };
            assert_eq!(
                d.guarded(finish_request(), &mut Key::default(), check)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::Interrupted
            );
            d.unpublished()?;
            assert!(d.finish().is_err());
        }
        d.select()?;
        j.verify(d.finish()?)
    });
}

// Run the real sender in another process, with its own pairing and lock state.
// Pipes synchronize each screen action without sleeps or a second control server.
const SENDER_PORT: &str = "CRYPTOFILE_PAIR_TEST_PORT";
struct Sender {
    child: Child,
    replies: mpsc::Receiver<io::Result<String>>,
    last: &'static str,
    timeout: Duration,
}
impl Sender {
    fn start(j: &Journey) -> io::Result<Self> {
        let child = Command::new(std::env::current_exe()?)
            .args(["--exact", "sender_and_receiver", "--nocapture"])
            .current_dir(j.owner.root.parent().unwrap())
            .env(SENDER_PORT, j.server.port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        Ok(Self::from_child(child))
    }
    fn from_child(mut child: Child) -> Self {
        let stdout = child.stdout.take().unwrap();
        let (tx, replies) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                if matches!(&line, Ok(text) if !text.starts_with("reply:")) {
                    continue;
                }
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            replies,
            last: "spawn",
            timeout: Duration::from_secs(60),
        }
    }
    fn run(port: u16) {
        let owner = Device::new(&std::env::current_dir().unwrap(), "owner");
        with_provider(Rc::new(Google(port)), || {
            let header = owner
                .call(json!({"op":"unlock","hardware":"primary"}))
                .unwrap()["header"]
                .clone();
            for line in io::stdin().lock().lines() {
                let op = line.unwrap();
                let req = match op.as_str() {
                    "pair-offer" => json!({"op":op,"hardware":"primary","header":header}),
                    "pair-check" | "pair-send" | "pair-cancel" => json!({"op":op}),
                    _ => panic!("unexpected action"),
                };
                let response = owner
                    .call(req)
                    .unwrap_or_else(|e| json!({"error":format!("{:?}",e.kind())}));
                println!("\nreply:{response}");
            }
        });
    }
    fn timeout(&mut self, step: &str) -> io::Error {
        self.child.stdin.take();
        let _ = self.child.kill();
        let status = self.child.wait();
        io::Error::new(
            io::ErrorKind::TimedOut,
            format!(
                "sender stalled at {step}; last completed: {}; exit: {status:?}",
                self.last
            ),
        )
    }
    fn call(&mut self, op: &'static str) -> io::Result<Value> {
        writeln!(self.child.stdin.as_mut().unwrap(), "{op}")?;
        let line = match self.replies.recv_timeout(self.timeout) {
            Ok(line) => line?,
            Err(mpsc::RecvTimeoutError::Timeout) => return Err(self.timeout(op)),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other(format!(
                    "sender exited during {op}; last completed: {}",
                    self.last
                )))
            }
        };
        let result = serde_json::from_str(line.strip_prefix("reply:").unwrap())?;
        self.last = op;
        Ok(result)
    }
    fn shutdown(&mut self) -> io::Result<()> {
        self.child.stdin.take();
        let deadline = Instant::now() + self.timeout;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait()? {
                return if status.success() {
                    Ok(())
                } else {
                    Err(io::Error::other(format!(
                        "sender exited with {status}; last completed: {}",
                        self.last
                    )))
                };
            }
            thread::sleep(Duration::from_millis(10));
        }
        Err(self.timeout("shutdown"))
    }
    fn offer(&mut self) -> io::Result<()> {
        assert_eq!(self.call("pair-offer")?, json!({"ok":true}));
        assert_eq!(self.call("pair-check")?["waiting"], true);
        Ok(())
    }
    fn compare(&mut self, d: &Device, from_catalog: bool) -> io::Result<()> {
        self.offer()?;
        let joined = if from_catalog {
            d.list()?;
            d.call(json!({"op":"pair-invite"}))?
        } else {
            d.authorize("pair-join")?
        };
        let code = joined["code"].as_str().unwrap();
        assert_eq!(code.split_whitespace().count(), 6);
        assert_eq!(self.call("pair-check")?["code"], code);
        assert_eq!(d.call(json!({"op":"pair-receive"}))?["waiting"], true);
        Ok(())
    }
    fn send(&mut self) -> io::Result<()> {
        assert_eq!(self.call("pair-send")?, json!({"ok":true}));
        assert!(self.call("pair-send")?["error"].is_string());
        Ok(())
    }
}
impl Drop for Sender {
    fn drop(&mut self) {
        if self.child.stdin.is_some() {
            let result = self.shutdown();
            if !thread::panicking() {
                result.unwrap();
            }
        }
    }
}

#[test]
fn stalled_sender_is_reaped() {
    const STALL: &str = "CRYPTOFILE_TEST_STALL";
    if std::env::var_os(STALL).is_some() {
        thread::sleep(Duration::from_secs(120));
        return;
    }
    for step in ["pair-offer", "shutdown"] {
        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "stalled_sender_is_reaped"])
            .env(STALL, "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut sender = Sender::from_child(child);
        sender.timeout = Duration::from_millis(100);
        let err = if step == "shutdown" {
            sender.shutdown().unwrap_err()
        } else {
            sender.call(step).unwrap_err()
        };
        assert!(err.to_string().contains(step));
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(err.to_string().contains("last completed: spawn"));
        assert!(sender.child.try_wait().unwrap().is_some());
    }
}

#[test]
fn sender_and_receiver() {
    if let Ok(port) = std::env::var(SENDER_PORT) {
        return Sender::run(port.parse().unwrap());
    }
    Journey::run(|j| {
        let mut sender = Sender::start(&j)?;
        let d = &j.receiver;
        let s = &j.server;
        let receive = || d.call(json!({"op":"pair-receive"}));
        assert!(d.authorize("pair-join").is_err());
        sender.offer()?;
        assert_eq!(s.ids(OFFER).len(), 1);
        d.authorize("pair-join")?;
        assert_eq!(s.ids("cf-pair-v1-").len(), 2);
        d.call(json!({"op":"pair-cancel"}))?;
        assert!(receive().is_err());
        assert_eq!(s.ids("cf-pair-v1-"), s.ids(OFFER));
        assert_eq!(sender.call("pair-check")?["waiting"], true);
        assert_eq!(sender.call("pair-cancel")?["ok"], true);
        assert!(s.ids(OFFER).is_empty());

        // A cached local announcement cannot conceal damage on the server.
        sender.compare(d, false)?;
        let latest = s.ids(HEAD).pop().unwrap();
        s.flip(&latest);
        assert_eq!(sender.call("pair-send")?["error"], "InvalidData");
        s.flip(&latest);
        assert_eq!(receive()?["waiting"], true);
        d.call(json!({"op":"pair-cancel"}))?;

        sender.compare(d, true)?;
        sender.send()?;
        let invitation = s.ids("cf-pair-v1-").pop().unwrap();
        s.flip(&invitation);
        assert!(receive().is_err());
        s.flip(&invitation);
        assert!(receive().is_err());
        assert!(d.finish().is_err());
        d.unpublished()?;

        sender.compare(d, false)?;
        sender.send()?;
        assert_eq!(receive()?["ready"], true);
        let pinned = s.edit(|files| files.items.remove(&latest).unwrap());
        assert!(d.finish().is_err());
        d.unpublished()?;
        s.edit(|files| files.items.insert(latest, pinned));
        assert!(d.finish().is_err());

        // Invitations pin one authenticated announcement; unrelated damage
        // must not divert the receiver to an older snapshot.
        sender.compare(d, true)?;
        sender.send()?;
        assert_eq!(receive()?["ready"], true);
        s.flip(&s.ids(HEAD)[0]);
        j.verify(d.finish()?)?;
        assert!(d.finish().is_err());
        Ok(())
    });
}
