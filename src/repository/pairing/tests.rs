use super::*;
use crate::{keys::CTAP2_RP_ID as RP, sync::drive_header_prefix};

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
fn drive_header_requires_a_unique_signed_successor() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let owner = tmp.path().join("owner");
    let pins = tmp.path().join("pins");
    let check = || Ok(());
    Repository::setup_hardware(&owner, RP, &mut Hardware, false, true)?;
    Repository::initialize_checkpoint(&owner, &pins)?;
    let repo = Repository::open_hardware(&owner, RP, &mut Hardware, false)?;
    let drive = Drive::offline().for_vault(&repo.vault);
    let prefix = drive_header_prefix(&repo.vault);
    let upload = |bytes: &[u8]| {
        drive
            .announce_bytes(&prefix, bytes, &check)
            .map_err(sync_error)
    };
    let select = || Repository::drive_header(&drive, &repo.vault, &check);
    upload(&repo.header)?;
    assert_eq!(select()?, repo.header);
    Repository::add_backup_key(&owner, &pins, RP, &mut Hardware, check)?;
    let (_, updated) = read_header(&owner)?;
    upload(&updated)?;
    assert_eq!(select()?, updated);
    let mut fork = HardwareHeader::decode(&updated)?;
    fork.backup.as_mut().unwrap().public.push(1);
    upload(&fork.encode(&repo.signing)?)?;
    assert!(select().is_err());
    fork.header.state.epoch += 1;
    let next = fork.encode(&repo.signing)?;
    upload(&next)?;
    assert_eq!(select()?, next);
    fork.header.state.id[0] ^= 1;
    upload(&fork.encode(&repo.signing)?)?;
    assert!(select().is_err());
    Ok(())
}

#[test]
fn drive_enrollment_requires_every_announced_head_in_signed_ancestry() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let owner = tmp.path().join("owner");
    let pins = tmp.path().join("pins");
    let root = tmp.path().join("receiver");
    let check = || Ok(());
    Repository::setup_hardware(&owner, RP, &mut Hardware, false, true)?;
    Repository::initialize_checkpoint(&owner, &pins)?;
    let repo = Repository::open_hardware(&owner, RP, &mut Hardware, false)?.checked(&pins)?;
    let drive = Drive::offline().for_vault(&repo.vault);
    let mut objects = BTreeSet::new();
    let announce = |head, ids: &BTreeSet<_>| {
        let digest = repo.store.put(
            &crate::history::announcement::key(&repo.key),
            &repo.announcement(head, ids)?,
        )?;
        drive
            .announce(&repo.announcement_prefix(), &repo.store, digest, &check)
            .map_err(sync_error)
    };
    let mut head = None;
    for name in ["first", "second"] {
        let id = repo.import(name, name.as_bytes())?;
        for object in repo.verify(id)? {
            if objects.insert(object) {
                drive
                    .announce("", &repo.store, object, &check)
                    .map_err(sync_error)?;
            }
        }
        announce(id, &objects)?;
        head = Some(id);
    }
    let accept = |root: &Path, check: &dyn Fn() -> io::Result<()>| {
        let copy = Drive::offline();
        copy.fixture.as_ref().unwrap().lock().unwrap().files = drive
            .fixture
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .files
            .clone();
        Repository::accept_drive(root, &pins, &repo.header, copy, RP, &mut Hardware, &check)
    };
    assert!(accept(&root, &|| if root.exists() {
        Err(io::ErrorKind::Interrupted.into())
    } else {
        Ok(())
    })
    .is_err());
    assert!(!root.exists());
    let paired = accept(&root, &check)?.checked(&pins)?;
    assert_eq!(paired.restore(head.unwrap(), "second")?, b"second");
    fs::remove_dir_all(&root)?;
    assert!(matches!(accept(&root, &check), Err(e) if e.kind() == io::ErrorKind::AlreadyExists));
    assert!(!root.exists());
    // A signed reference to a file chunk in the inventory is not a parent.
    let chunk = repo.verify(head.unwrap())?[0];
    announce(chunk, &BTreeSet::from([chunk]))?;
    let conflict = tmp.path().join("conflict");
    assert!(accept(&conflict, &check).is_err());
    assert!(!conflict.exists());
    Ok(())
}
