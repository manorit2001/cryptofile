use super::*;
use crate::keys::{Secret, VerifiedPrf, CTAP2_RP_ID};

struct Key(u8);

impl Authenticator for Key {
    fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        assert!(exclude.is_empty());
        Ok((vec![self.0], vec![self.0]))
    }

    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        if public != [self.0] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

impl VerifiedPrf for Key {
    fn mode(&self) -> PrfMode {
        PrfMode::Ctap2HmacSecret
    }

    fn evaluate(
        &mut self,
        _: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        self.select(id)?;
        let mut result = Secret::new(*salt);
        result[0] ^= self.0;
        Ok(result)
    }
}

fn request(device: &Path, key: &mut Key, value: Value) -> io::Result<Value> {
    let root = device.join("vault");
    let bytes = serde_json::to_vec(&value)?;
    dispatch_configured(
        &root,
        parse_request(&root, &bytes)?,
        Some((CTAP2_RP_ID, key)),
        Some(&device.join("pins")),
        None,
        None,
        || Ok(()),
        true,
        Some("123-app.apps.googleusercontent.com"),
    )
}

fn open(device: &Path) -> io::Result<Repository> {
    Repository::open_hardware(&device.join("vault"), CTAP2_RP_ID, &mut Key(1), false)?
        .checked(&device.join("pins"))
}

fn enroll(device: &Path, drive: &Drive, key: &mut Key) -> io::Result<Value> {
    lock_session();
    let copy = Drive::offline();
    copy.fixture.as_ref().unwrap().lock().unwrap().files = drive
        .fixture
        .as_ref()
        .unwrap()
        .lock()
        .unwrap()
        .files
        .clone();
    let list = catalog(
        &device.join("vault"),
        copy,
        drive.discover_fixture(),
        EPOCH.load(Ordering::SeqCst),
        &|| Ok(()),
    )?;
    assert_eq!(list["vaults"].as_array().unwrap().len(), 1);
    let selected = request(
        device,
        key,
        json!({"op":"pair-select","data":list["vaults"][0]}),
    )?;
    assert_eq!(selected["ready"], true);
    request(
        device,
        key,
        json!({"op":"pair-finish","hardware":"primary"}),
    )
}

fn binary_file() -> Vec<u8> {
    let mut bytes = vec![0xab; crate::MAX_CHUNK];
    bytes.extend_from_slice(b"\x00unchanged\xff");
    bytes
}

fn verify(device: &Path, state: &Value, memo: &[u8]) -> io::Result<()> {
    assert_eq!(state["needsBackupKey"], true);
    assert_eq!(state["hasRecoveryKey"], false);
    let head = &state["versions"][0];
    assert_eq!(head["head"], true);
    let result = request(
        device,
        &mut Key(1),
        json!({"op":"document","session":state["session"],"snapshot":head["snapshot"],"name":"memo"}),
    )?;
    assert_eq!(result["data"], STANDARD.encode(memo));
    let exports = tempfile::tempdir_in(device)?;
    let path = exports.path().join("other.bin");
    request(
        device,
        &mut Key(1),
        json!({"op":"export","session":state["session"],"snapshot":head["snapshot"],"name":"other.bin","path":path}),
    )?;
    assert!(std::fs::read(path)? == binary_file());
    Ok(())
}

#[test]
fn primary_only_drive_round_trip_after_device_loss() -> io::Result<()> {
    let _serial = CLIENT_STATE_TEST.lock().unwrap();
    lock_session();
    let first = tempfile::tempdir()?;
    let second = tempfile::tempdir()?;
    let a = first.path();
    let b = second.path();
    let mut key = Key(1);
    request(
        a,
        &mut key,
        json!({"op":"init","hardware":"hardware-only","defer_backup":true}),
    )?;
    request(
        a,
        &mut key,
        json!({"op":"capture","hardware":"primary","name":"memo","data":STANDARD.encode(b"original")}),
    )?;
    let source = a.join("other.bin");
    std::fs::write(&source, binary_file())?;
    request(
        a,
        &mut key,
        json!({"op":"import","hardware":"primary","path":source}),
    )?;
    std::fs::remove_file(source)?;
    let drive = open(a)?.bind_offline_drive()?;
    assert_eq!(open(a)?.sync_fixture(&drive, None)?, ("current", 0));
    assert_eq!(
        enroll(b, &drive, &mut Key(2)).unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    assert!(!b.join("vault").exists());
    assert!(SESSION.lock().unwrap().is_none());
    let state = enroll(b, &drive, &mut key)?;
    verify(b, &state, b"original")?;
    request(
        b,
        &mut key,
        json!({"op":"replace","session":state["session"],"snapshot":state["versions"][0]["snapshot"],"name":"memo","data":STANDARD.encode(b"edited")}),
    )?;
    lock_session();
    assert_eq!(open(b)?.sync_fixture(&drive, None)?, ("review", 0));
    let edited = request(b, &mut key, json!({"op":"list","hardware":"primary"}))?;
    let reviewed = parse_id(edited["versions"][0]["snapshot"].as_str().unwrap())?;
    assert_eq!(
        open(b)?.sync_fixture(&drive, Some(reviewed))?,
        ("current", 0)
    );
    assert_eq!(open(a)?.sync_fixture(&drive, None)?, ("changed", 0));
    verify(
        a,
        &request(a, &mut key, json!({"op":"unlock","hardware":"primary"}))?,
        b"edited",
    )?;
    lock_session();
    first.close()?;
    second.close()?;
    let third = tempfile::tempdir()?;
    let restored = enroll(third.path(), &drive, &mut key)?;
    verify(third.path(), &restored, b"edited")?;
    lock_session();
    drop(drive);
    let reopened = request(
        third.path(),
        &mut key,
        json!({"op":"unlock","hardware":"primary"}),
    )?;
    verify(third.path(), &reopened, b"edited")?;
    lock_session();
    Ok(())
}
