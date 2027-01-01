//! Offline devices exchange immutable ciphertext through removable storage.
use serde_json::{json, Value};
use std::{fs, io, path::Path};
use vault_core::{
    keys::{Header, Slot},
    repository::{hex, Repository},
    ObjectId,
};

fn marker(root: &Path, id: ObjectId) -> std::path::PathBuf {
    root.join("refs").join(format!("{}.ref", hex(id)))
}

#[test]
fn restart_recovers_a_shorter_branch_and_preserves_both_edits() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let laptop = tmp.path().join("laptop");
    let phone = tmp.path().join("phone");
    let trusted = tmp.path().join("trusted");
    let secret = Repository::create(&laptop)?;
    Repository::initialize_checkpoint(&laptop, &trusted)?;
    let restart = || Repository::open(&laptop, &secret)?.checked(&trusted);
    let local = restart()?;
    let first = local.import("journal", b"original")?;
    local.backup(&phone)?;
    let remote = Repository::open(&phone, &secret)?;
    let incoming = remote.import("journal", b"phone edit")?;
    let edited = local.import("journal", b"laptop edit")?;
    let moved = local.move_entry(edited, "journal", "archive/journal")?;
    for id in remote.verify(incoming)? {
        let dest = laptop.join(hex(id));
        if !dest.try_exists()? {
            fs::copy(phone.join(hex(id)), dest)?;
        }
    }
    assert_eq!(local.history(&[])?.len(), 3);
    assert!(local.history(&[incoming]).is_err());
    drop(local);

    // Reproduce a durable replica intent at the crash boundary before the ref write.
    let pin = fs::read_dir(&trusted)?.next().unwrap()?.path();
    let mut intent: Value = serde_json::from_slice(&fs::read(&pin)?)?;
    intent["replica"] = json!({"id":incoming,"heads":intent["heads"],
        "generation":intent["generation"],"latest":3});
    let mut heads = [incoming, moved];
    heads.sort();
    intent["heads"] = json!(heads);
    intent["pending"] = json!(true);
    let save = |state: &Value| fs::write(&pin, serde_json::to_vec(state)?);
    for (field, value) in [
        ("pending", json!(false)),
        ("heads", json!([incoming])),
        ("generation", json!(2)),
    ] {
        let mut invalid = intent.clone();
        invalid[field] = value;
        save(&invalid)?;
        assert!(restart().is_err());
        assert!(!marker(&laptop, incoming).exists());
    }
    for (field, value) in [
        ("latest", json!(2)),
        ("heads", json!([moved, moved])),
        ("heads", json!([incoming, moved])),
        ("generation", json!(2)),
    ] {
        let mut invalid = intent.clone();
        invalid["replica"][field] = value;
        save(&invalid)?;
        assert!(restart().is_err());
        assert!(!marker(&laptop, incoming).exists());
    }
    save(&intent)?;
    fs::remove_file(marker(&laptop, moved))?;
    assert!(restart().is_err());
    assert!(!marker(&laptop, incoming).exists());
    fs::write(marker(&laptop, moved), [])?;
    let recovered = restart()?;
    let history = recovered.history(&heads)?;
    assert_eq!(history.len(), 4);
    assert_eq!(history.iter().filter(|r| r.head).count(), 2);
    assert_eq!(history[0].snapshot, hex(moved));
    assert_eq!(recovered.restore(incoming, "journal")?, b"phone edit");
    assert_eq!(recovered.restore(moved, "archive/journal")?, b"laptop edit");
    assert!(recovered.tombstone("journal").is_err());
    assert!(recovered.resolve(first, &heads).is_err());
    assert!(recovered.resolve(incoming, &[incoming, edited]).is_err());
    drop(recovered);

    // A crash just after writing the ref must complete the same operation once.
    save(&intent)?;
    let merged = restart()?.resolve(incoming, &heads)?;
    let local = restart()?;
    let history = local.history(&[merged])?;
    assert_eq!(history.len(), 5);
    assert_eq!(history[0].generation, 4);
    assert_eq!(history[0].parents.len(), 2);
    for id in heads {
        assert!(history[0].parents.contains(&hex(id)));
    }
    assert_eq!(local.restore(merged, "journal")?, b"phone edit");
    assert!(local.restore(merged, "archive/journal").is_err());
    assert_eq!(local.restore(moved, "archive/journal")?, b"laptop edit");
    assert_eq!(remote.history(&[])?.len(), 2);
    assert!(remote.history(&[merged]).is_err());
    fs::remove_file(marker(&laptop, incoming))?;
    assert!(restart().is_err());
    assert!(local.backup(&tmp.path().join("incomplete")).is_err());
    assert_eq!(remote.restore(incoming, "journal")?, b"phone edit");
    Ok(())
}

#[test]
fn independently_pinned_history_proves_the_offline_copy_after_source_loss() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("source");
    let copy = tmp.path().join("backup");
    let secret = Repository::create(&root)?;
    let (slot, header): (Slot, Header) =
        serde_json::from_slice(&fs::read(root.join("header-v1"))?)?;
    let source = Repository::open(&root, &secret)?;
    let original = source.import("report", b"old bytes")?;
    let updated = source.import("report", b"current bytes")?;
    let deleted = source.tombstone("report")?;
    let chunk = source.verify(original)?[0];
    let kit = tmp.path().join("original.inventory");
    let pin = source.write_inventory(original, &kit)?;
    source.backup(&copy)?;
    drop(source);
    fs::remove_dir_all(&root)?;

    let backup = Repository::open(&copy, &secret)?;
    let mut reader = slot
        .recover(header.state.admin, &secret)?
        .open(&header, header.state)?;
    let ids = [updated, deleted, original];
    let store = backup.store();
    let verified = reader.verify_history(store, &ids, &[deleted], 3)?;
    assert_eq!(verified[0].deleted, ["report"]);
    assert_eq!(verified[1].parents, [hex(original)]);
    assert_eq!(
        reader.restore_snapshot(store, original, "report")?,
        b"old bytes"
    );
    assert_eq!(
        reader.restore_snapshot(store, updated, "report")?,
        b"current bytes"
    );
    assert!(reader.restore_snapshot(store, deleted, "report").is_err());
    assert!(reader
        .verify_history(store, &[deleted, original], &[deleted], 3)
        .is_err());
    assert!(reader
        .verify_history(store, &[original, updated, updated], &[updated], 2)
        .is_err());
    assert!(reader.verify_history(store, &ids, &[updated], 3).is_err());
    assert!(reader
        .verify_history(store, &ids, &[deleted, deleted], 3)
        .is_err());
    assert!(reader.verify_history(store, &ids, &[deleted], 4).is_err());
    let reexport = tmp.path().join("recovered.inventory");
    assert_eq!(backup.write_inventory(original, &reexport)?, pin);
    assert_eq!(fs::read(kit)?, fs::read(reexport)?);
    assert_eq!(backup.scrub()?, (3, 0));

    // The signed directory history can survive damage to an old file chunk.
    fs::write(copy.join(hex(chunk)), b"damaged")?;
    assert_eq!(reader.verify_history(store, &ids, &[deleted], 3)?.len(), 3);
    assert!(reader.restore_snapshot(store, original, "report").is_err());
    assert_eq!(
        reader.restore_snapshot(store, updated, "report")?,
        b"current bytes"
    );
    assert!(backup.scrub().is_err());
    let failed = tmp.path().join("damaged-copy");
    assert!(backup.backup(&failed).is_err());
    assert!(!failed.join("header-v1").exists());
    assert!(Repository::open(&failed, &secret).is_err());
    Ok(())
}

#[cfg(feature = "integration-fixtures")]
mod inventory {
    use super::*;
    use std::rc::Rc;
    use vault_core::{
        client::{dispatch_host, Custody},
        oauth::{fixtures, Error},
    };
    use zeroize::Zeroizing;

    // Supply the client ID only. A valid kit reaches cancellation before OAuth.
    struct Offline;
    impl fixtures::Provider for Offline {
        fn mobile_client(&self) -> Option<&'static str> {
            Some("123-offline.apps.googleusercontent.com")
        }
        fn open(&self, _: &str) -> Result<(), Error> {
            panic!("unexpected browser launch")
        }
        fn post(&self, _: &str, _: &[u8]) -> Result<ureq::http::Response<ureq::Body>, Error> {
            panic!("unexpected OAuth request")
        }
    }
    impl Custody for Offline {
        fn load(&self, _: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            panic!("unexpected credential read")
        }
        fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
            panic!("unexpected credential write")
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            panic!("unexpected credential deletion")
        }
    }

    #[test]
    fn restore_validates_inventory_before_requesting_authorization() -> io::Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("original");
        let kit = tmp.path().join("kit");
        let target = tmp.path().join("restored");
        let secret = Repository::create(&root)?;
        let source = Repository::open(&root, &secret)?;
        let id = source.import("notes", b"offline")?;
        let pin = source.write_inventory(id, &kit)?;
        let bytes = fs::read(&kit)?;
        let attempt = |pin: &str| {
            let request = json!({"op":"restore-drive", "path":kit, "header":pin});
            let error = dispatch_host(
                &target,
                &serde_json::to_vec(&request).unwrap(),
                None,
                None,
                Some(&Offline),
                || Err(io::ErrorKind::Interrupted.into()),
            )
            .unwrap_err();
            assert!(!target.exists());
            error.kind()
        };
        fixtures::with_provider(Rc::new(Offline), || {
            assert_eq!(attempt(&pin), io::ErrorKind::Interrupted);
            assert_eq!(attempt(&"00".repeat(32)), io::ErrorKind::InvalidData);
            let last = bytes.len() - 32;
            let mut duplicate = bytes.clone();
            duplicate.copy_within(last - 32..last, last);
            let mut wrong_snapshot = bytes.clone();
            wrong_snapshot[17..49].fill(0);
            let mut zero_count = bytes.clone();
            zero_count[13..17].fill(0);
            let mut unknown_header = bytes.clone();
            unknown_header[8] = 0xff;
            for malformed in [
                duplicate,
                wrong_snapshot,
                zero_count,
                unknown_header,
                bytes[..last].to_vec(),
                bytes[..48].to_vec(),
            ] {
                fs::write(&kit, &malformed).unwrap();
                let digest = blake3::hash(&malformed).to_hex();
                assert_eq!(attempt(&digest), io::ErrorKind::InvalidData);
            }
            fs::write(&kit, &bytes).unwrap();
            assert_eq!(attempt(&pin), io::ErrorKind::Interrupted);
        });
        assert_eq!(source.restore(id, "notes")?, b"offline");
        Ok(())
    }
}
