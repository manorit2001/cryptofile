use std::{fs, io};
use vault_core::repository::{hex, Repository};

#[test]
fn streaming_import_checks_length_and_records_only_completed_scrubs() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("repo");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    assert!(repo.import_reader("short", &b"a"[..], 2).is_err());
    assert!(repo.import_reader("growing", &b"ab"[..], 1).is_err());
    assert!(repo.history(&[])?.is_empty());
    let id = repo.import_reader("sample", &b"abc"[..], 3)?;
    let mut out = Vec::new();
    repo.restore_to(id, "sample", &mut out)?;
    assert_eq!(out, b"abc");
    assert!(repo.maintenance_review(100, true)?.due);
    repo.run_scrub(100)?;
    assert!(!repo.maintenance_review(101, true)?.due);
    let chunk = repo.verify(id)?[0];
    fs::remove_file(root.join(hex(chunk)))?;
    assert!(repo.run_scrub(102).is_err());
    assert_eq!(repo.maintenance_review(103, true)?.last_scrub, Some(100));
    Ok(())
}
