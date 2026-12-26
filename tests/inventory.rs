use std::{collections::BTreeSet, fs, io};
use vault_core::repository::{hex, Repository};

#[test]
fn export_is_verified_private_and_no_clobber() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    let snapshot = repo.import("secret-filename", b"private content")?;
    let expected: BTreeSet<_> = repo.verify(snapshot)?.into_iter().collect();
    let path = tmp.path().join("inventory");
    let pin = repo.write_inventory(snapshot, &path)?;
    let bytes = fs::read(&path)?;
    assert_eq!(pin, blake3::hash(&bytes).to_hex().to_string());
    assert!(!bytes
        .windows(b"secret-filename".len())
        .any(|w| w == b"secret-filename"));
    assert!(!bytes
        .windows(b"private content".len())
        .any(|w| w == b"private content"));
    let header = fs::read(root.join("header-v1"))?;
    assert!(bytes.windows(header.len()).any(|w| w == header));
    let start = 49 + header.len();
    let ids: BTreeSet<_> = bytes[start..]
        .as_chunks::<32>()
        .0
        .iter()
        .copied()
        .map(vault_core::ObjectId)
        .collect();
    assert_eq!(ids, expected);
    assert!(repo.write_inventory(snapshot, &path).is_err());
    assert_eq!(fs::read(&path)?, bytes);
    assert!(repo
        .write_inventory(snapshot, &root.join("inventory"))
        .is_err());
    let object = expected.iter().find(|id| **id != snapshot).unwrap();
    fs::write(root.join(hex(*object)), b"damaged")?;
    let failed = tmp.path().join("failed");
    assert!(repo.write_inventory(snapshot, &failed).is_err());
    assert!(!failed.exists());
    Ok(())
}
