use base64::{engine::general_purpose::STANDARD, Engine};
use std::{fs, io};
use vault_core::{
    client::{dispatch_guarded, key},
    repository::{parse_id, Repository},
};

#[test]
fn portable_legacy_restore_and_cancelled_export() -> io::Result<()> {
    let fixture: serde_json::Value = serde_json::from_str(include_str!("fixtures/legacy.json"))?;
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    fs::create_dir_all(root.join("refs"))?;
    for (name, bytes) in fixture["files"].as_object().unwrap() {
        fs::write(
            root.join(name),
            STANDARD.decode(bytes.as_str().unwrap()).unwrap(),
        )?;
    }
    let secret = key(fixture["test_only"].as_str().unwrap())?;
    let id = parse_id(fixture["snapshot"].as_str().unwrap())?;
    let repo = Repository::open(&root, &secret)?;
    repo.history(&[id])?;
    assert_eq!(repo.restore(id, "sample.txt")?, b"Portable test data\n");
    let dest = temp.path().join("out");
    let req = serde_json::to_vec(
        &serde_json::json!({"op":"export","secret":fixture["test_only"],"snapshot":fixture["snapshot"],"path":dest,"name":"sample.txt"}),
    )?;
    let checks = std::cell::Cell::new(0);
    let result = dispatch_guarded(&root, &req, None, None, || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            Err(io::ErrorKind::Interrupted.into())
        } else {
            Ok(())
        }
    });
    assert_eq!(checks.get(), 2);
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
    assert_eq!(fs::read_dir(temp.path())?.count(), 1);
    let header = root.join("header-v1");
    let bytes = fs::read(&header)?;
    for end in (0..bytes.len()).step_by(11) {
        fs::write(&header, &bytes[..end])?;
        assert!(Repository::open(&root, &secret).is_err());
    }
    fs::write(&header, bytes)?;
    Repository::open(&root, &secret)?.verify(id)?;
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
fn replaced_parent_cannot_redirect_export_into_vault() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    use vault_core::repository::hex;
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let output = temp.path().join("dest");
    let moved = temp.path().join("moved");
    fs::create_dir(&output)?;
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let id = repo.import("sample", b"test")?;
    let req = serde_json::to_vec(
        &serde_json::json!({"op":"export","secret":hex(vault_core::ObjectId(*secret)),"snapshot":hex(id),"path":output.join("sample"),"name":"sample"}),
    )?;
    let checks = std::cell::Cell::new(0);
    dispatch_guarded(&root, &req, None, None, || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            fs::rename(&output, &moved)?;
            symlink(&root, &output)?;
        }
        Ok(())
    })?;
    assert_eq!(checks.get(), 2);
    assert!(!root.join("sample").exists());
    assert_eq!(fs::read(moved.join("sample"))?, b"test");
    Ok(())
}
