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
