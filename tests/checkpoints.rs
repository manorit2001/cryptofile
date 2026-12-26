use serde_json::{json, Value};
use std::{fs, io};
use vault_core::repository::{hex, Repository};

#[test]
fn interrupted_publication_finishes_only_the_intended_snapshot() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let key = Repository::create(&root)?;
    Repository::initialize_checkpoint(&root, &base)?;
    let open = || Repository::open(&root, &key)?.checked(&base);
    let repo = open()?;
    let first = repo.import("file", b"one")?;
    let second = repo.import("file", b"two")?;
    let pin = fs::read_dir(&base)?.next().unwrap()?.path();
    let marker = |id| root.join("refs").join(format!("{}.ref", hex(id)));
    let complete: Value = serde_json::from_slice(&fs::read(&pin)?)?;
    assert_eq!(complete["generation"], 2);
    assert_eq!(complete["heads"], json!([second]));
    let mut pending = complete.clone();
    pending["pending"] = json!(true);
    // Simulate a crash on either side of publishing the marker.
    fs::write(&pin, serde_json::to_vec(&pending)?)?;
    assert!(repo.history(&[]).is_err());
    open()?;
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&pin)?)?, complete);
    fs::write(&pin, serde_json::to_vec(&pending)?)?;
    fs::remove_file(marker(second))?;
    fs::remove_file(marker(first))?;
    assert!(open().is_err());
    assert!(!marker(second).exists());
    fs::write(marker(first), [])?;
    assert_eq!(open()?.history(&[])?.len(), 2);
    assert_eq!(serde_json::from_slice::<Value>(&fs::read(&pin)?)?, complete);
    fs::remove_file(marker(second))?;
    assert!(open().is_err());
    Ok(())
}

#[test]
fn legacy_pin_upgrades_on_write_and_rejects_unpinned_successors() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let key = Repository::create(&root)?;
    Repository::check_identity(&root, &base)?;
    Repository::initialize_checkpoint(&root, &base)?;
    let open = || Repository::open(&root, &key)?.checked(&base);
    let live = open()?;
    let first = live.import("file", b"one")?;
    let pin = fs::read_dir(&base)?.next().unwrap()?.path();
    let mut state: Value = serde_json::from_slice(&fs::read(&pin)?)?;
    state["generation"] = json!(2);
    fs::write(&pin, serde_json::to_vec(&state)?)?;
    assert!(open().is_err());
    assert!(live.history(&[]).is_err());
    let legacy = json!({"header": state["header"], "heads": [first]});
    fs::write(&pin, serde_json::to_vec(&legacy)?)?;
    let repo = open()?;
    repo.import("file", b"two")?;
    let state: Value = serde_json::from_slice(&fs::read(&pin)?)?;
    assert_eq!(state["generation"], 2);
    assert_eq!(live.history(&[first])?.len(), 2);
    Repository::open(&root, &key)?.import("file", b"unreviewed")?;
    assert!(repo.history(&[]).is_err());
    assert!(repo.backup(&tmp.path().join("backup")).is_err());
    assert!(open().is_err());
    assert!(repo.import("file", b"three").is_err());
    Ok(())
}

#[test]
fn header_substitution_invalidates_an_open_repository() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let key = Repository::create(&root)?;
    Repository::initialize_checkpoint(&root, &base)?;
    let repo = Repository::open(&root, &key)?.checked(&base)?;
    let other = tmp.path().join("other");
    let _other_key = Repository::create(&other)?;
    fs::copy(other.join("header-v1"), root.join("header-v1"))?;
    assert!(Repository::check_identity(&root, &base).is_err());
    assert!(repo.history(&[]).is_err());
    assert!(repo.import("file", b"wrong vault").is_err());
    assert!(fs::read_dir(root.join("refs"))?.next().is_none());
    Ok(())
}
