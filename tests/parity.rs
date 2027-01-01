use std::{
    fs,
    io::{self, Write},
    process::{Command, Stdio},
    sync::Mutex,
};
use vault_core::{
    repository::{hex, Repository},
    ObjectId, Store,
};

// Between fork and exec, the repair child can keep the reserve test's write lock alive.
static CLI_SPAWN: Mutex<()> = Mutex::new(());

#[test]
fn reserve_is_checked_before_any_stripe_is_written() -> io::Result<()> {
    let _guard = CLI_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    for i in 0..5 {
        repo.import(&format!("file{i}"), b"data")?;
    }
    let id = repo.import("last", b"data")?;
    let needed = repo.protection_bytes(id, 20)?;
    assert_eq!(repo.protection_bytes(id, 0)?, 0);
    assert!(repo.protection_bytes(id, 101).is_err());
    assert!(repo
        .protect_with_capacity(id, 0, |_| unreachable!())?
        .is_empty());
    let before = fs::read_dir(&root)?.count();
    let err = repo
        .protect_with_capacity(id, 20, |path| {
            assert_eq!(path, root.canonicalize()?);
            Ok((10 * needed, 2 * needed - 1))
        })
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    assert!(repo
        .protect_with_capacity(id, 20, |_| Err(io::ErrorKind::PermissionDenied.into()))
        .is_err());
    assert_eq!(before, fs::read_dir(&root)?.count());
    assert!(repo.layouts()?.is_empty());
    let layouts = repo.protect_with_capacity(id, 20, |_| Ok((10 * needed, 2 * needed)))?;
    assert_eq!(layouts.len(), 2);
    assert_eq!(repo.layouts()?.len(), 2);
    Ok(())
}

#[test]
fn cli_repairs_from_backup_layout_after_primary_layout_and_chunk_loss() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("repo");
    let saved = tmp.path().join("offline backup");
    let stage = tmp.path().join("stage");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let id = repo.import("sample", b"contents")?;
    let layout = repo.protect(id, 20)?[0];
    let chunk = repo.verify(id)?[0];
    repo.backup(&saved)?;
    fs::remove_file(root.join(hex(layout)))?;
    fs::remove_file(root.join(hex(chunk)))?;
    assert!(repo.repair(&Store::open(&stage)?, layout).is_err());
    let guard = CLI_SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    let mut child = Command::new(env!("CARGO_BIN_EXE_vault"))
        .arg("repair-from")
        .arg(&root)
        .arg(&saved)
        .arg(&stage)
        .arg(hex(layout))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    drop(guard);
    child
        .stdin
        .take()
        .unwrap()
        .write_all(hex(ObjectId(*secret)).as_bytes())?;
    assert!(child.wait()?.success());
    assert!(!root.join(hex(chunk)).exists());
    assert!(!root.join(hex(layout)).exists());
    fs::copy(saved.join("header-v1"), stage.join("header-v1"))?;
    assert_eq!(
        Repository::open(&stage, &secret)?.restore(id, "sample")?,
        b"contents"
    );
    Ok(())
}
