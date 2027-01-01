//! Kill a real writer while its source or a loopback Drive endpoint is stalled.
#![cfg(all(feature = "integration-fixtures", not(target_arch = "wasm32")))]

use std::{
    env, fs,
    io::{self, BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use vault_core::{
    repository::{hex, Repository},
    sync::{Drive, Queue},
    Store,
};

const CONTENT: &[u8] = b"replacement content";
const ACCOUNT: &[u8] = br#"{"user":{"permissionId":"owner"}}"#;

// A sibling's fork can keep a repository or queue lock alive until exec.
static CRASH_TEST: Mutex<()> = Mutex::new(());

struct Worker {
    child: Child,
    deadline: Instant,
}

impl Worker {
    fn start(dir: &Path, listener: &TcpListener, key: &[u8; 32]) -> io::Result<Self> {
        listener.set_nonblocking(true)?;
        let child = Command::new(env::current_exe()?)
            .args(["--exact", "writer", "--ignored", "--nocapture"])
            .current_dir(dir)
            .env("CF_CRASH_PORT", listener.local_addr()?.port().to_string())
            .stdin(Stdio::piped())
            .spawn()?;
        let mut worker = Self {
            child,
            deadline: Instant::now() + Duration::from_secs(60),
        };
        worker.child.stdin.take().unwrap().write_all(key)?;
        Ok(worker)
    }

    fn remaining(&self) -> Duration {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        assert!(!remaining.is_zero(), "writer timed out");
        remaining
    }

    fn accept(&mut self, listener: &TcpListener) -> io::Result<TcpStream> {
        loop {
            let timeout = self.remaining();
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(false)?;
                    socket.set_read_timeout(Some(timeout))?;
                    socket.set_write_timeout(Some(timeout))?;
                    return Ok(socket);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    assert_eq!(self.child.try_wait()?, None, "writer exited early");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn kill(mut self) -> io::Result<()> {
        self.child.kill()?;
        let status = self.child.wait()?;
        assert!(!status.success());
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&status),
            Some(9)
        );
        Ok(())
    }

    fn finish(mut self) -> io::Result<()> {
        while self.child.try_wait()?.is_none() {
            self.remaining();
            thread::sleep(Duration::from_millis(10));
        }
        assert!(self.child.wait()?.success());
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

// The EOF check runs after the encrypted chunk is stored, before the manifest.
struct StallAtEof(u16);
impl Read for StallAtEof {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        TcpStream::connect(("127.0.0.1", self.0))?.read(buf)
    }
}

#[test]
#[ignore = "subprocess entry point"]
fn writer() -> io::Result<()> {
    let Ok(port) = env::var("CF_CRASH_PORT") else {
        return Ok(());
    };
    let port = port.parse().unwrap();
    let dir = env::current_dir()?;
    let mut key = [0; 32];
    io::stdin().read_exact(&mut key)?;
    if dir.join("vault").try_exists()? {
        let repo = Repository::open(&dir.join("vault"), &key)?.checked(&dir.join("trusted"))?;
        repo.import_reader(
            "file",
            CONTENT.chain(StallAtEof(port)),
            CONTENT.len() as u64,
        )?;
        panic!("import unexpectedly completed");
    }
    let store = Store::open(".")?;
    let mut queue = Queue::open(&store, &key)?;
    let drive = Drive::new(&Drive::fixture_token(port));
    assert!(queue.step(&drive, |_| Some(key)).unwrap().is_some());
    Ok(())
}

#[test]
fn killed_import_preserves_the_committed_revision() -> io::Result<()> {
    let _guard = CRASH_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let trusted = temp.path().join("trusted");
    let key = Repository::create(&root)?;
    Repository::initialize_checkpoint(&root, &trusted)?;
    let open = || Repository::open(&root, &key)?.checked(&trusted);
    let first = open()?.import("file", b"original")?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = Worker::start(temp.path(), &listener, &key)?;
    let _blocked = worker.accept(&listener)?;
    worker.kill()?;

    let repo = open()?;
    let history = repo.history(&[])?;
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].snapshot, hex(first));
    assert_eq!(repo.restore(first, "file")?, b"original");
    let second = repo.import("file", CONTENT)?;
    assert_eq!(open()?.restore(second, "file")?, CONTENT);
    Ok(())
}

struct Request {
    socket: TcpStream,
    headers: String,
    body: Vec<u8>,
}

impl Request {
    fn receive(worker: &mut Worker, listener: &TcpListener) -> io::Result<Self> {
        Self::receive_prefix(worker, listener, usize::MAX)
    }

    fn receive_prefix(
        worker: &mut Worker,
        listener: &TcpListener,
        limit: usize,
    ) -> io::Result<Self> {
        let socket = worker.accept(listener)?;
        let mut reader = BufReader::new(&socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut headers)?, 0);
        }
        let headers = headers.to_ascii_lowercase();
        let len: usize = headers
            .lines()
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap_or("0")
            .parse()
            .unwrap();
        let mut body = vec![0; len.min(limit)];
        reader.read_exact(&mut body)?;
        Ok(Self {
            socket,
            headers,
            body,
        })
    }

    fn reply(mut self, status: u16, extra: &str, body: &[u8]) -> io::Result<()> {
        self.send(status, extra, body.len(), body)
    }

    fn send(&mut self, status: u16, extra: &str, len: usize, body: &[u8]) -> io::Result<()> {
        write!(self.socket, "HTTP/1.1 {status} Fixture\r\nConnection: close\r\nContent-Length: {len}\r\n{extra}\r\n")?;
        self.socket.write_all(body)
    }
}

fn transfer(dir: &Path, listener: &TcpListener, key: &[u8; 32]) -> io::Result<Worker> {
    let mut worker = Worker::start(dir, listener, key)?;
    Request::receive(&mut worker, listener)?.reply(200, "", ACCOUNT)?;
    Ok(worker)
}

#[test]
fn killed_upload_resumes_the_same_session() -> io::Result<()> {
    let _guard = CRASH_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).unwrap();
    let id = store.put(&key, CONTENT)?;
    let data = fs::read(temp.path().join(hex(id)))?;
    let mut queue = Queue::open(&store, &key)?;
    queue.bind_account("owner").unwrap();
    queue.publish(&[id], id)?;
    drop(queue);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = transfer(temp.path(), &listener, &key)?;
    Request::receive(&mut worker, &listener)?.reply(200, "", br#"{"ids":["remote"]}"#)?;
    let location = format!(
        "Location: http://{}/upload/drive/v3/files?upload_id=session\r\n",
        listener.local_addr()?
    );
    Request::receive(&mut worker, &listener)?.reply(200, &location, b"")?;
    let upload = Request::receive_prefix(&mut worker, &listener, 7)?;
    assert!(upload.headers.contains("upload_id=session"));
    assert_eq!(upload.body, data[..7]);
    worker.kill()?;
    assert_eq!(store.get(&key, id)?, CONTENT);
    assert_eq!(Queue::open(&store, &key)?.pending(), 1);

    let mut retry = transfer(temp.path(), &listener, &key)?;
    let probe = Request::receive(&mut retry, &listener)?;
    assert!(probe.headers.contains("upload_id=session"));
    assert!(probe.headers.contains("content-range: bytes */"));
    probe.reply(308, "Range: bytes=0-6\r\n", b"")?;
    let rest = Request::receive(&mut retry, &listener)?;
    assert!(rest.headers.contains("content-range: bytes 7-"));
    assert_eq!(rest.body, data[7..]);
    rest.reply(200, "", br#"{"id":"remote"}"#)?;
    retry.finish()?;
    let queue = Queue::open(&store, &key)?;
    assert_eq!(queue.pending(), 0);
    assert_eq!(queue.remote_id(id), Some("remote"));
    Ok(())
}

#[test]
fn killed_download_retries_from_the_saved_prefix() -> io::Result<()> {
    let _guard = CRASH_TEST.lock().unwrap_or_else(|e| e.into_inner());
    let temp = tempfile::tempdir()?;
    let store = Store::open(temp.path())?;
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).unwrap();
    let committed = store.put(&key, b"original")?;
    let (id, data) = vault_core::encrypt_chunk(&key, CONTENT)?;
    let len = data.len();
    let mut queue = Queue::open(&store, &key)?;
    queue.bind_account("owner").unwrap();
    queue.fetch(&[(id, "remote".to_owned())])?;
    drop(queue);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut worker = transfer(temp.path(), &listener, &key)?;
    // Truncate once to persist a prefix, then kill during the next response.
    Request::receive(&mut worker, &listener)?.send(200, "", len, &data[..7])?;
    let range = format!("Content-Range: bytes 7-{}/{len}\r\n", len - 1);
    let mut partial = Request::receive(&mut worker, &listener)?;
    assert!(partial.headers.contains("range: bytes=7-"));
    partial.send(206, &range, len - 7, &data[7..12])?;
    worker.kill()?;
    assert!(!temp.path().join(hex(id)).try_exists()?);
    assert_eq!(store.get(&key, committed)?, b"original");
    assert_eq!(Queue::open(&store, &key)?.pending(), 1);

    let mut retry = transfer(temp.path(), &listener, &key)?;
    let rest = Request::receive(&mut retry, &listener)?;
    assert!(rest.headers.contains("range: bytes=7-"));
    rest.reply(206, &range, &data[7..])?;
    retry.finish()?;
    assert_eq!(Queue::open(&store, &key)?.pending(), 0);
    assert_eq!(store.get(&key, id)?, CONTENT);
    Ok(())
}
