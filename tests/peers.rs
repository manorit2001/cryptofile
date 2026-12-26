use std::{fs, io};
use vault_core::{keys::Device, repository::Repository};

#[test]
fn enrollment_requires_checked_owner_and_original_request() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let pins = temp.path().join("pins");
    let secret = Repository::create(&root)?;
    Repository::initialize_checkpoint(&root, &pins)?;
    let owner = Repository::open(&root, &secret)?.checked(&pins)?;
    let snapshot = owner.import("hello.txt", b"hello")?;
    let hash = *blake3::hash(&fs::read(root.join("header-v1"))?).as_bytes();
    let device = Device::generate()?;
    let request = Repository::peer_request(&root, hash, &device)?;
    let wrong = [0; 32];
    assert!(owner.approve_peer_legacy(&secret, request, wrong).is_err());
    assert!(Repository::open(&root, &secret)?
        .approve_peer_legacy(&secret, request, request.code()?)
        .is_err());
    let grant = owner.approve_peer_legacy(&secret, request, request.code()?)?;
    assert_eq!(
        Repository::peer_list(&root, hash, snapshot, &device, request, &grant)?[0].name,
        "hello.txt"
    );
    assert_eq!(
        Repository::peer_restore(&root, hash, snapshot, "hello.txt", &device, request, &grant)?,
        b"hello"
    );
    let retry = Repository::peer_request(&root, hash, &device)?;
    assert!(Repository::peer_list(&root, hash, snapshot, &device, retry, &grant).is_err());
    assert!(Repository::peer_request(&root, wrong, &device).is_err());
    assert!(Repository::peer_restore(
        &root,
        hash,
        snapshot,
        "hello.txt",
        &Device::generate()?,
        request,
        &grant
    )
    .is_err());
    let public = serde_json::to_string(&(request, grant))?;
    assert!(!public.contains("secret"));
    Ok(())
}

#[derive(Default)]
struct Hardware {
    selected: u8,
    calls: usize,
    fail: bool,
}
impl vault_core::repository::Authenticator for Hardware {
    fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let id = if exclude.is_empty() { 1 } else { 2 };
        Ok((vec![id], vec![id]))
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        self.selected = public[0];
        Ok(())
    }
}
impl vault_core::keys::VerifiedPrf for Hardware {
    fn evaluate(
        &mut self,
        _: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<vault_core::keys::Secret> {
        self.calls += 1;
        if self.fail || id != [self.selected] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut value = vault_core::keys::Secret::new(*salt);
        value[0] ^= self.selected;
        Ok(value)
    }
}

#[test]
fn hardware_approval_is_fresh_and_recovery_cannot_approve() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let pins = temp.path().join("pins");
    let mut hardware = Hardware::default();
    let secret = Repository::create_hardware(&root, "vault.example", &mut hardware, true)?.unwrap();
    Repository::initialize_checkpoint(&root, &pins)?;
    let owner =
        Repository::open_hardware(&root, "vault.example", &mut hardware, false)?.checked(&pins)?;
    let recovery = Repository::open(&root, &secret)?.checked(&pins)?;
    let hash = *blake3::hash(&fs::read(root.join("header-v2"))?).as_bytes();
    let request = Repository::peer_request(&root, hash, &Device::generate()?)?;
    let code = request.code()?;
    assert!(recovery
        .approve_peer_legacy(&secret, request, code)
        .is_err());
    assert!(recovery
        .approve_peer_hardware("vault.example", &mut hardware, false, request, code)
        .is_err());
    let before = hardware.calls;
    hardware.fail = true;
    assert!(owner
        .approve_peer_hardware("vault.example", &mut hardware, false, request, code)
        .is_err());
    hardware.fail = false;
    owner.approve_peer_hardware("vault.example", &mut hardware, false, request, code)?;
    assert_eq!(hardware.calls, before + 2);
    Ok(())
}

#[test]
fn rotation_preserves_old_history_but_excludes_old_grants() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let pins = temp.path().join("pins");
    let copy = temp.path().join("backup");
    let dest = temp.path().join("rotated");
    let mut hw = Hardware::default();
    let rp = "vault.example";
    let secret = Repository::create_hardware(&root, rp, &mut hw, true)?.unwrap();
    Repository::initialize_checkpoint(&root, &pins)?;
    let owner = Repository::open_hardware(&root, rp, &mut hw, false)?.checked(&pins)?;
    owner.backup(&copy)?;
    Repository::drill(&root, &copy, rp, &mut hw)?;
    let old = owner.import("note", b"before")?;
    let current = owner.import("note", b"after")?;
    let device = Device::generate()?;
    let hash = |root: &std::path::Path| {
        *blake3::hash(&fs::read(root.join("header-v2")).unwrap()).as_bytes()
    };
    let request = Repository::peer_request(&root, hash(&root), &device)?;
    let grant = owner.approve_peer_hardware(rp, &mut hw, false, request, request.code()?)?;
    assert!(owner
        .rotate_copy(&dest, &pins, old, (rp, &mut hw, false), || Ok(()))
        .is_err());
    assert!(!dest.exists());
    let id = owner.rotate_copy(&dest, &pins, current, (rp, &mut hw, false), || Ok(()))?;
    assert!(Repository::peer_list(&dest, hash(&dest), id, &device, request, &grant).is_err());
    assert_eq!(
        Repository::peer_restore(&root, hash(&root), old, "note", &device, request, &grant)?,
        b"before"
    );
    let new = Repository::open_hardware(&dest, rp, &mut hw, true)?.checked(&pins)?;
    assert!(new.needs_drill()?);
    assert!(new.import("no", b"no").is_err());
    assert_eq!(new.history(&[])?.len(), 1);
    assert_eq!(new.restore(id, "note")?, b"after");
    assert_eq!(
        Repository::open(&dest, &secret)?.restore(id, "note")?,
        b"after"
    );
    Ok(())
}
