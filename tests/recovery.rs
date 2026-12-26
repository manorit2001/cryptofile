use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::Path,
    process::{Command, Stdio},
};
use vault_core::{
    repository::{hex, Repository},
    FileVersion, ObjectId, Store,
};
fn cli(root: &Path, op: &str, args: &[&str], input: &str) -> Option<Value> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
        .arg(op)
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    if !input.is_empty() {
        assert!(!String::from_utf8_lossy(&output.stderr).contains(input));
    }
    output
        .status
        .success()
        .then(|| serde_json::from_slice(&output.stdout).unwrap())
}
#[test]
fn offline_cli_and_client() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("repo");
    let backup = temp.path().join("backup");
    let dest = temp.path().join("out");
    let init = cli(&root, "client", &[], r#"{"op":"init"}"#).unwrap();
    let secret = init["secret"].as_str().unwrap();
    assert!(cli(&root, "init", &[], "").is_none());
    assert!(cli(&root, "list", &[], &"00".repeat(32)).is_none());
    let capture = json!({"op":"capture","name":"a","data":"YWJj","secret":secret});
    cli(&root, "client", &[], &capture.to_string()).unwrap();
    let list = cli(&root, "list", &[], secret).unwrap();
    let id = list["versions"][0]["snapshot"].as_str().unwrap();
    cli(&root, "backup", &[backup.to_str().unwrap()], secret).unwrap();
    fs::remove_dir_all(&root).unwrap();
    cli(&backup, "verify", &[id], secret).unwrap();
    let args = [id, "a", dest.to_str().unwrap()];
    cli(&backup, "restore", &args, secret).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"abc");
    fs::write(&dest, b"original").unwrap();
    assert!(cli(&backup, "restore", &args, secret).is_none());
    assert_eq!(fs::read(&dest).unwrap(), b"original");
}
#[test]
fn conflict_rollback_and_repair() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    for name in ["../x", "a/b", "a\\b", "NUL.txt", "a:stream", ".", "..", ""] {
        assert!(repo.import(name, b"data").is_err())
    }
    let first = repo.import("sample", b"old")?;
    let second = repo.import("sample", b"new")?;
    assert_eq!(repo.enqueue(first)?, 3);
    assert_eq!(repo.enqueue(first)?, 3);
    assert_eq!(
        repo.enqueue(second).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let marker = root.join("refs").join(format!("{}.ref", hex(second)));
    fs::remove_file(&marker)?;
    assert!(repo.history(&[second]).is_err());
    let deleted = repo.tombstone("sample")?;
    assert!(repo.restore(deleted, "sample").is_err());
    fs::write(&marker, [])?;
    assert_eq!(
        repo.history(&[first, second])?
            .iter()
            .filter(|r| r.head)
            .count(),
        2
    );
    assert!(repo.import("other", b"x").is_err());
    assert_eq!(repo.restore(first, "sample")?, b"old");
    assert!(repo.enqueue(second).is_err());
    assert!(repo.resolve(second, &[second, second]).is_err());
    let merged = repo.resolve(second, &[deleted, second])?;
    assert_eq!(repo.history(&[])?.iter().filter(|r| r.head).count(), 1);
    assert!(repo.move_entry(merged, "sample", "../bad").is_err());
    let moved = repo.move_entry(merged, "sample", "folder/sample")?;
    assert_eq!(repo.restore(moved, "folder/sample")?, b"new");
    assert_eq!(repo.restore(merged, "sample")?, b"new");
    assert!(repo.move_entry(merged, "sample", "stale").is_err());
    let layout = repo.protect(second, 20)?[0];
    let chunk = repo.verify(second)?[0];
    fs::write(root.join(hex(chunk)), b"damaged")?;
    assert!(repo.verify(second).is_err());
    let dest = tmp.path().join("repair");
    repo.repair(&Store::open(&dest)?, layout)?;
    fs::copy(root.join("header-v1"), dest.join("header-v1"))?;
    assert_eq!(
        Repository::open(&dest, &secret)?.restore(second, "sample")?,
        b"new"
    );
    assert_eq!(fs::read(root.join(hex(chunk)))?, b"damaged");
    Ok(())
}
#[test]
fn raw_manifest_cli() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("store");
    let store = Store::open(&root)?;
    let key = [42; 32];
    let version = FileVersion {
        vault_id: [1; 16],
        file_id: [2; 16],
        generation: 1,
    };
    let id = store.put_file(&key, version, b"test")?;
    let dest = tmp.path().join("result");
    let secret = hex(ObjectId(key));
    let mut args = [
        &"01".repeat(16)[..],
        &"02".repeat(16),
        "2",
        &hex(id),
        dest.to_str().unwrap(),
    ];
    assert!(cli(&root, "restore-file", &args, &secret).is_none());
    assert!(!dest.exists());
    args[2] = "1";
    cli(&root, "restore-file", &args, &secret).unwrap();
    assert_eq!(fs::read(dest)?, b"test");
    Ok(())
}

#[test]
fn paired_device_restores_without_admin_secret() -> io::Result<()> {
    use vault_core::keys::{Device, Header, Slot};
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let id = repo.import("note", b"offline")?;
    let (slot, header): (Slot, Header) =
        serde_json::from_slice(&fs::read(root.join("header-v1"))?)?;
    let state = header.state;
    let device = Device::generate()?;
    let request = device.request(state)?;
    let grant =
        slot.recover(state.admin, &secret)?
            .approve(&header, state, request, request.code()?)?;
    drop(secret);
    drop(repo);
    let store = Store::open(&root)?;
    let mut session = device.unlock(state, request, &grant)?;
    assert_eq!(session.restore_snapshot(&store, id, "note")?, b"offline");
    session.lock();
    assert!(session.restore_snapshot(&store, id, "note").is_err());
    Ok(())
}
