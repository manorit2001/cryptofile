//! Keep the frozen v1 bytes: regenerating this fixture would erase compatibility coverage.
use base64::{engine::general_purpose::STANDARD, Engine};
use std::{
    fs, io,
    io::Write,
    process::{Command, Stdio},
};
use vault_core::{
    client::key,
    repository::{hex, parse_id, Repository},
    ObjectId,
};

#[test]
fn frozen_v1_backup_reopens_and_retains_history_after_current_write() -> io::Result<()> {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/legacy.json"))?;
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("legacy");
    fs::create_dir_all(root.join("refs"))?;
    for (name, bytes) in fixture["files"].as_object().unwrap() {
        fs::write(
            root.join(name),
            STANDARD.decode(bytes.as_str().unwrap()).unwrap(),
        )?;
    }
    let secret = key(fixture["test_only"].as_str().unwrap())?;
    let old = parse_id(fixture["snapshot"].as_str().unwrap())?;
    let repo = Repository::open(&root, &secret)?;
    let copy = temp.path().join("copy");
    repo.backup(&copy)?;
    let copied = Repository::open(&copy, &secret)?;
    copied.verify(old)?;
    assert_eq!(copied.restore(old, "sample.txt")?, b"Portable test data\n");
    #[cfg(feature = "integration-fixtures")]
    {
        // Sync a separate upgrade so the original overwrite journey stays intact.
        let path = temp.path().join("upgrade");
        copied.backup(&path)?;
        let upgraded = Repository::open(&path, &secret)?;
        let mut drive = drive::Fixture::default();
        drive.sync(&upgraded, old)?;
        let added = upgraded.import("added.txt", b"current writer")?;
        drop(upgraded);
        let reopened = Repository::open(&path, &secret)?;
        drive.sync(&reopened, added)?;
        assert_eq!(
            reopened.restore(added, "sample.txt")?,
            b"Portable test data\n"
        );
        assert_eq!(reopened.restore(added, "added.txt")?, b"current writer");
    }
    let new = copied.import("sample.txt", b"current writer")?;
    drop(copied);
    let reopened = Repository::open(&copy, &secret)?;
    assert_eq!(reopened.history(&[])?.len(), 2);
    assert_eq!(
        reopened.restore(old, "sample.txt")?,
        b"Portable test data\n"
    );
    assert_eq!(reopened.restore(new, "sample.txt")?, b"current writer");
    assert_eq!(repo.history(&[])?.len(), 1);
    // The CLI and library must both read the unmodified legacy encoding.
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
        .arg("verify")
        .arg(&copy)
        .arg(hex(old))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(hex(ObjectId(*secret)).as_bytes())?;
    assert!(child.wait()?.success());
    Ok(())
}

#[test]
fn cancelled_public_sync_preserves_snapshot_across_restart() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let id = repo.import("queued.txt", b"synthetic offline content")?;
    let error = repo
        .sync_drive(id, "unused-synthetic-token", || {
            Err(io::ErrorKind::Interrupted.into())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::Interrupted);
    drop(repo);
    let reopened = Repository::open(&root, &secret)?;
    assert_eq!(reopened.history(&[])?.len(), 1);
    reopened.verify(id)?;
    assert_eq!(
        reopened.restore(id, "queued.txt")?,
        b"synthetic offline content"
    );
    let copy = temp.path().join("offline-copy");
    reopened.backup(&copy)?;
    assert_eq!(
        Repository::open(&copy, &secret)?.restore(id, "queued.txt")?,
        b"synthetic offline content"
    );
    Ok(())
}

#[cfg(feature = "integration-fixtures")]
mod drive {
    use super::*;
    use std::{
        collections::BTreeSet,
        io::{BufRead, BufReader, Read},
        net::{TcpListener, TcpStream},
        thread,
        time::Duration,
    };
    use vault_core::sync::Drive;

    #[derive(Default)]
    pub struct Fixture {
        objects: BTreeSet<ObjectId>,
    }

    impl Fixture {
        pub fn sync(&mut self, repo: &Repository, head: ObjectId) -> io::Result<usize> {
            let ids = repo.verify(head)?;
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let address = listener.local_addr()?;
            let token = Drive::fixture_token(address.port());
            let count = thread::scope(|scope| {
                let server = scope.spawn(|| self.serve(listener));
                // The public API drains at most 64 objects per call.
                let result = (|| {
                    let mut remaining = ids.len();
                    loop {
                        let pending = repo.sync_drive(head, &token, || Ok(()))?;
                        if pending >= remaining {
                            return Err(io::Error::other("sync made no progress"));
                        }
                        if pending == 0 {
                            return Ok::<_, io::Error>(());
                        }
                        remaining = pending;
                    }
                })();
                drop(TcpStream::connect(address));
                result?;
                server.join().unwrap()
            })?;
            assert!(ids.iter().all(|id| self.objects.contains(id)));
            Ok(count)
        }

        fn serve(&mut self, listener: TcpListener) -> io::Result<usize> {
            let address = listener.local_addr()?;
            let mut requests = 0;
            let mut name = None;
            loop {
                let (mut socket, _) = listener.accept()?;
                socket.set_read_timeout(Some(Duration::from_secs(5)))?;
                let mut reader = BufReader::new(&socket);
                let mut headers = String::new();
                if reader.read_line(&mut headers)? == 0 {
                    return Ok(requests);
                }
                while !headers.ends_with("\r\n\r\n") {
                    assert_ne!(reader.read_line(&mut headers)?, 0);
                }
                requests += 1;
                let len = headers
                    .to_ascii_lowercase()
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length: "))
                    .unwrap_or("0")
                    .parse()
                    .unwrap();
                assert!(len <= vault_core::MAX_OBJECT);
                let mut bytes = vec![0; len];
                reader.read_exact(&mut bytes)?;
                let mut extra = String::new();
                let remote = format!("object{}", self.objects.len());
                let body = if headers.starts_with("GET /drive/v3/about?") {
                    serde_json::json!({"user":{"permissionId":"owner"}})
                } else if headers.starts_with("GET /drive/v3/files?") {
                    serde_json::json!({"files":[{"id":"folder"}]})
                } else if headers.starts_with("GET /drive/v3/files/generateIds?") {
                    serde_json::json!({"ids":[remote]})
                } else if headers.starts_with("POST /upload/drive/v3/files?") {
                    let meta: serde_json::Value = serde_json::from_slice(&bytes)?;
                    assert_eq!(meta["id"], remote);
                    name = Some(parse_id(meta["name"].as_str().unwrap())?);
                    extra = format!(
                        "Location: http://{address}/upload/drive/v3/files?upload_id={remote}\r\n"
                    );
                    serde_json::json!({})
                } else {
                    assert!(headers
                        .starts_with(&format!("PUT /upload/drive/v3/files?upload_id={remote} ")));
                    let id = ObjectId(*blake3::hash(&bytes).as_bytes());
                    assert_eq!(name.take(), Some(id));
                    assert!(self.objects.insert(id));
                    serde_json::json!({"id":remote})
                }
                .to_string();
                write!(socket, "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n{extra}\r\n{body}",body.len())?;
            }
        }
    }
}

#[cfg(all(feature = "integration-fixtures", target_os = "linux"))]
mod sustained {
    use super::*;
    use std::time::Instant;
    use vault_core::{
        keys::{Secret, VerifiedPrf},
        repository::Authenticator,
    };

    struct Key(u8);
    impl Authenticator for Key {
        fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
            let id = if exclude.is_empty() { 1 } else { 2 };
            Ok((vec![id], vec![id]))
        }
        fn select(&mut self, public: &[u8]) -> io::Result<()> {
            self.0 = public[0];
            Ok(())
        }
    }
    impl VerifiedPrf for Key {
        fn evaluate(
            &mut self,
            _: &str,
            id: &[u8],
            salt: &[u8; 32],
            _: &[u8; 32],
        ) -> io::Result<Secret> {
            assert_eq!(id, [self.0]);
            let mut value = Secret::new(*salt);
            value[0] ^= self.0;
            Ok(value)
        }
    }

    #[test]
    #[ignore = "weekly release workload with simulated hardware and loopback Drive"]
    fn long_lived_vault() -> io::Result<()> {
        const FILES: usize = 2000;
        const RP: &str = "vault.example";
        let temp = tempfile::tempdir()?;
        let pins = temp.path().join("pins");
        let mut root = temp.path().join("initial");
        let mut key = Key(0);
        Repository::create_hardware(&root, RP, &mut key, false)?;
        Repository::initialize_checkpoint(&root, &pins)?;
        let start = Instant::now();
        let mut files = 0;
        let mut epochs = 0;
        let (repo, head) = loop {
            let repo = Repository::open_hardware(&root, RP, &mut key, false)?.checked(&pins)?;
            let copy = temp.path().join("backup");
            repo.backup(&copy)?;
            Repository::drill(&root, &copy, RP, &mut key)?;
            fs::remove_dir_all(copy)?;
            // Each revision stores the entire directory. Rotate before the 32 MiB history cap.
            let batch = 40_000 / (files + 200);
            let end = FILES.min(files + batch);
            let import = |i: usize| repo.import(&format!("file-{i}"), &i.to_le_bytes());
            let mut head = import(files)?;
            for i in files + 1..end {
                head = import(i)?;
            }
            let history = repo.history(&[head])?;
            assert_eq!(history.len(), end - files + usize::from(files != 0));
            assert_eq!(history[0].files.len(), end);
            files = end;
            epochs += 1;
            if files == FILES {
                break (repo, head);
            }
            let next = temp.path().join(format!("epoch-{epochs}"));
            repo.rotate_copy(&next, &pins, head, (RP, &mut key, false), || Ok(()))?;
            drop(repo);
            fs::remove_dir_all(root)?;
            root = next;
        };
        let build_ms = start.elapsed().as_millis();
        let mut drive = drive::Fixture::default();
        let mut syncs = vec![];
        let mut sync = |phase: &str, repo: &Repository, head| -> io::Result<()> {
            let start = Instant::now();
            let requests = drive.sync(repo, head)?;
            syncs.push(serde_json::json!({
                "phase": phase, "ms": start.elapsed().as_millis(), "requests": requests
            }));
            Ok(())
        };
        sync("initial", &repo, head)?;
        drop(repo);
        let repo = Repository::open_hardware(&root, RP, &mut key, false)?.checked(&pins)?;
        sync("unchanged", &repo, head)?;
        let updated = repo.import("file-0", b"updated")?;
        sync("updated", &repo, updated)?;
        drop(repo);
        let start = Instant::now();
        let repo = Repository::open_hardware(&root, RP, &mut key, false)?.checked(&pins)?;
        assert_eq!(repo.restore(head, "file-0")?, 0usize.to_le_bytes());
        assert_eq!(repo.restore(updated, "file-0")?, b"updated");
        for i in 1..FILES {
            assert_eq!(
                repo.restore(updated, &format!("file-{i}"))?,
                i.to_le_bytes()
            );
        }
        let restore_ms = start.elapsed().as_millis();
        let peak_kib: u64 = fs::read_to_string("/proc/self/status")?
            .lines()
            .find_map(|l| l.strip_prefix("VmHWM:"))
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let metrics = serde_json::json!({
            "files": files, "epochs": epochs, "imports": files + 1,
            "build_ms": build_ms, "restore_ms": restore_ms,
            "peak_rss_kib": peak_kib, "syncs": syncs
        });
        println!("{metrics}");
        if let Some(path) = std::env::var_os("VAULT_PERFORMANCE_JSON") {
            fs::write(path, serde_json::to_vec_pretty(&metrics)?)?;
        }
        Ok(())
    }
}
