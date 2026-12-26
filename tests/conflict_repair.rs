// Isolate repeated lock acquisition from concurrent CLI process creation on macOS.
use std::{fs, io};
use vault_core::{
    repository::{hex, Repository},
    Store,
};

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
