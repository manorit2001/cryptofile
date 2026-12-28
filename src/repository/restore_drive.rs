use super::{hex, invalid, inventory::Inventory, private_root, sync::sync_error};
use crate::{sync::Drive, ObjectId};
use std::{
    collections::BTreeMap,
    io::{self, Write},
    path::Path,
};

pub(crate) fn restore_drive(
    root: &Path,
    inventory: Inventory,
    drive: &Drive,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    check()?;
    let vault = if inventory.header_name == super::HARDWARE {
        super::HardwareHeader::decode(&inventory.header)?
            .header
            .state
            .id
    } else {
        let (_, header): (super::Slot, super::Header) = serde_json::from_slice(&inventory.header)?;
        header.state.id
    };
    let found = drive
        .discover_in_vault(&vault, &inventory.objects, &check)
        .map_err(sync_error)?;
    restore(
        root,
        inventory,
        found,
        |id, remote| drive.retrieve(id, remote).map_err(sync_error),
        check,
    )
}

fn restore(
    root: &Path,
    inventory: Inventory,
    found: BTreeMap<ObjectId, String>,
    retrieve: impl Fn(ObjectId, &str) -> io::Result<Vec<u8>>,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    if !inventory.objects.contains(&inventory.snapshot)
        || found.len() != inventory.objects.len()
        || !inventory.objects.iter().all(|id| found.contains_key(id))
    {
        return Err(invalid());
    }
    check()?;
    private_root(root)?;
    for (id, remote) in found {
        check()?;
        let bytes = retrieve(id, &remote)?;
        if blake3::hash(&bytes).as_bytes() != &id.0 {
            return Err(invalid());
        }
        crate::publish_guarded(&root.join(hex(id)), |f| f.write_all(&bytes), &check)?;
    }
    crate::publish_guarded(
        &root.join("pinned-snapshot"),
        |f| f.write_all(&inventory.snapshot.0),
        &check,
    )?;
    crate::publish_guarded(
        &root.join(inventory.header_name),
        |f| f.write_all(&inventory.header),
        &check,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, collections::BTreeSet, fs};

    #[test]
    fn recover_only_the_pinned_version_without_its_parents() -> io::Result<()> {
        use super::super::{inventory::read_inventory, parse_id, Repository};
        let temp = tempfile::tempdir()?;
        let source = temp.path().join("source");
        let dest = temp.path().join("restore");
        let kit = temp.path().join("kit");
        let secret = Repository::create(&source)?;
        let owner = Repository::open(&source, &secret)?;
        owner.import("note", b"old")?;
        let head = owner.import("note", b"current")?;
        let pin = parse_id(&owner.write_inventory(head, &kit)?)?;
        let inv = read_inventory(&kit, pin)?;
        let found = inv.objects.iter().map(|&id| (id, hex(id))).collect();
        restore(
            &dest,
            inv,
            found,
            |_, name| fs::read(source.join(name)),
            || Ok(()),
        )?;
        let copy = Repository::open(&dest, &secret)?;
        assert_eq!(copy.history(&[])?.len(), 1);
        assert_eq!(copy.restore(head, "note")?, b"current");
        assert!(copy.import("note", b"change").is_err());
        assert_eq!(copy.scrub()?, (1, 0));
        Ok(())
    }
    fn inventory(bytes: &[u8]) -> Inventory {
        let snapshot = ObjectId(*blake3::hash(bytes).as_bytes());
        Inventory {
            snapshot,
            objects: BTreeSet::from([snapshot]),
            header: b"header".to_vec(),
            header_name: "header-v1",
        }
    }

    #[test]
    fn restores_only_verified_objects_and_pins_snapshot() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("restored");
        let inv = inventory(b"ciphertext");
        let id = inv.snapshot;
        restore(
            &root,
            inv,
            BTreeMap::from([(id, "remote".into())]),
            |_, _| Ok(b"ciphertext".to_vec()),
            || Ok(()),
        )
        .unwrap();
        assert_eq!(fs::read(root.join(hex(id))).unwrap(), b"ciphertext");
        assert_eq!(fs::read(root.join("pinned-snapshot")).unwrap(), id.0);
        assert_eq!(fs::read(root.join("header-v1")).unwrap(), b"header");
        assert_eq!(fs::read_dir(root.join("refs")).unwrap().count(), 0);
    }

    #[test]
    fn incomplete_corrupt_or_cancelled_restore_never_publishes_header() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("missing");
        assert!(restore(
            &missing,
            inventory(b"good"),
            BTreeMap::new(),
            |_, _| unreachable!(),
            || Ok(())
        )
        .is_err());
        assert!(!missing.exists());
        let bad = tmp.path().join("bad");
        let inv = inventory(b"good");
        let id = inv.snapshot;
        assert!(restore(
            &bad,
            inv,
            BTreeMap::from([(id, "remote".into())]),
            |_, _| Ok(b"bad".to_vec()),
            || Ok(())
        )
        .is_err());
        assert!(!bad.join("header-v1").exists());
        let cancelled = tmp.path().join("cancelled");
        let inv = inventory(b"good");
        let id = inv.snapshot;
        let checks = Cell::new(0);
        assert!(restore(
            &cancelled,
            inv,
            BTreeMap::from([(id, "remote".into())]),
            |_, _| Ok(b"good".to_vec()),
            || {
                checks.set(checks.get() + 1);
                if checks.get() >= 4 {
                    Err(io::ErrorKind::Interrupted.into())
                } else {
                    Ok(())
                }
            }
        )
        .is_err());
        assert!(!cancelled.join("header-v1").exists());
    }
}
