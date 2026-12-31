use super::*;
use crate::keys::CTAP2_RP_ID as RP;

struct Hardware;
impl Authenticator for Hardware {
    fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let id = if exclude.is_empty() { 1 } else { 2 };
        Ok((vec![id], vec![id]))
    }
    fn select(&mut self, _: &[u8]) -> io::Result<()> {
        Ok(())
    }
}
impl VerifiedPrf for Hardware {
    fn mode(&self) -> crate::keys::PrfMode {
        crate::keys::PrfMode::Ctap2HmacSecret
    }
    fn evaluate(
        &mut self,
        _: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        let mut secret = Secret::new(*salt);
        secret[0] ^= id[0];
        Ok(secret)
    }
}

#[test]
fn retry_rediscovers_objects_and_only_reuses_valid_ciphertext() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let owner = tmp.path().join("owner");
    let pins = tmp.path().join("pins");
    let root = tmp.path().join("receiver");
    let check = || Ok(());
    Repository::setup_hardware(&owner, RP, &mut Hardware, false, true)?;
    Repository::initialize_checkpoint(&owner, &pins)?;
    let repo = Repository::open_hardware(&owner, RP, &mut Hardware, false)?.checked(&pins)?;
    let drive = Drive::offline().for_vault(&repo.vault);
    let head = repo.import("file", b"private")?;
    let objects: BTreeSet<_> = repo.verify(head)?.into_iter().collect();
    for &id in &objects {
        drive
            .announce("", &repo.store, id, &check)
            .map_err(sync_error)?;
    }
    let fixture = drive.fixture.as_ref().unwrap().lock().unwrap();
    let remotes: Vec<_> = objects
        .iter()
        .map(|id| {
            fixture
                .files
                .iter()
                .find(|(_, (_, bytes))| blake3::hash(bytes).as_bytes() == &id.0)
                .unwrap()
                .0
                .clone()
        })
        .collect();
    drop(fixture);
    let digest = repo.store.put(
        &crate::history::announcement::key(&repo.key),
        &repo.announcement(head, &objects)?,
    )?;
    drive
        .announce(&repo.announcement_prefix(), &repo.store, digest, &check)
        .map_err(sync_error)?;
    let path = Resume::open(&owner, &root, &repo.vault, "fixture")?.path;
    fs::remove_dir(&path)?;
    let retry = |omit: bool, corrupt: Option<usize>| {
        let copy = Drive::offline();
        let mut files = drive
            .fixture
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .files
            .clone();
        if omit {
            files.remove(&remotes[0]);
        } else if let Some(corrupt) = corrupt {
            files.get_mut(&remotes[corrupt]).unwrap().1[0] ^= 1;
        }
        copy.fixture.as_ref().unwrap().lock().unwrap().files = files;
        Repository::accept_drive(&root, &pins, &repo.header, copy, RP, &mut Hardware, &|| {
            if !omit && corrupt.is_none() && path.exists() && fs::read_dir(&path)?.count() == 2 {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        })
    };
    assert!(matches!(retry(false, None), Err(e) if e.kind() == io::ErrorKind::Interrupted));
    assert!(!root.exists());
    let cache = Resume::open(&owner, &root, &repo.vault, "fixture")?;
    let mut ids = objects.iter().copied();
    let first = ids.next().unwrap();
    let second = ids.next().unwrap();
    assert_eq!(cache.read(first)?, fs::read(repo.store.path(first))?);
    assert!(cache.read(ids.next().unwrap()).is_err());
    assert!(Resume::open(&owner, &root, &repo.vault, "other")?
        .read(first)
        .is_err());
    assert!(retry(true, None).is_err());
    assert!(!root.exists());
    fs::write(cache.path.join(cache.name(second)), b"bad")?;
    let path = cache.path.clone();
    drop(cache);
    // First remote now has bad bytes: success requires a hit and a second-object refetch.
    let enrolled = retry(false, Some(0))?.checked(&pins)?;
    assert_eq!(enrolled.restore(head, "file")?, b"private");
    assert!(!path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn resume_rejects_links_and_only_replaces_the_cache_entry() -> io::Result<()> {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("receiver");
    let stage = tempfile::tempdir_in(tmp.path())?;
    let open = || Resume::open(stage.path(), &root, &[1; 16], "account");
    let cache = open()?;
    let (id, bytes) = crate::encrypt_chunk(&[2; 32], b"private")?;
    let target = tmp.path().join("target");
    publish(&target, &bytes)?;
    let entry = cache.path.join(cache.name(id));
    symlink(&target, &entry)?;
    assert!(cache.read(id).is_err());
    cache.save(id, &bytes)?;
    assert_eq!(cache.read(id)?, bytes);
    fs::remove_file(&entry)?;
    fs::hard_link(&target, &entry)?;
    assert!(cache.read(id).is_err());
    cache.prune(&BTreeSet::new(), &|| Ok(()))?;
    assert_eq!(fs::read(target)?, bytes);
    fs::remove_dir(&cache.path)?;
    symlink(tmp.path(), &cache.path)?;
    assert!(open().is_err());
    Ok(())
}

#[test]
fn full_stage_reclaims_cache_and_retries_once_without_clobbering() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let stage = tempfile::tempdir_in(tmp.path())?;
    let root = tmp.path().join("receiver");
    let mut cache = Some(Resume::open(stage.path(), &root, &[1; 16], "account")?);
    let path = cache.as_ref().unwrap().path.clone();
    let (id, bytes) = crate::encrypt_chunk(&[2; 32], b"private")?;
    cache.as_ref().unwrap().save(id, &bytes)?;
    let destination = stage.path().join(hex(id));
    publish(&destination, b"existing")?;
    let attempts = std::cell::Cell::new(0);
    let error = Resume::stage(&mut cache, &|| Ok(()), || {
        attempts.set(attempts.get() + 1);
        if attempts.get() == 1 {
            return Err(io::ErrorKind::StorageFull.into());
        }
        assert!(!path.exists());
        publish(&destination, &bytes)
    })
    .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(attempts.get(), 2);
    assert!(cache.is_none());
    assert_eq!(fs::read(destination)?, b"existing");
    Ok(())
}
