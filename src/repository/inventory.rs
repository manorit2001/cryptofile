use super::{hex, invalid, ObjectId, Repository, HARDWARE, HEADER_LIMIT, LEGACY};
use std::io::Write;
use std::{
    collections::BTreeSet,
    fs::File,
    io::{self, Read},
    path::Path,
};

const MAGIC: &[u8; 8] = b"CFINV001";
// shortcut: inventories are capped at 64 MiB, raise the limit when larger snapshots are supported.
const LIMIT: usize = 64 * 1024 * 1024;

pub(crate) struct Inventory {
    pub(crate) snapshot: ObjectId,
    pub(crate) objects: BTreeSet<ObjectId>,
    pub(crate) header: Vec<u8>,
    pub(crate) header_name: &'static str,
}

impl Repository {
    /// Export a verified snapshot inventory and return its independently pinnable BLAKE3 hash.
    pub fn write_inventory(&self, snapshot: ObjectId, destination: &Path) -> io::Result<String> {
        self.write_inventory_guarded(snapshot, destination, || Ok(()))
    }
    pub(crate) fn write_inventory_guarded(
        &self,
        snapshot: ObjectId,
        destination: &Path,
        check: impl Fn() -> io::Result<()>,
    ) -> io::Result<String> {
        self.history(&[snapshot])?;
        let objects: BTreeSet<_> = self.verify(snapshot)?.into_iter().collect();
        let len = 8usize + 1 + 4 + 4 + 32 + self.header.len();
        let size = objects
            .len()
            .checked_mul(32)
            .and_then(|n| n.checked_add(len))
            .ok_or_else(invalid)?;
        if size > LIMIT || self.header.is_empty() || self.header.len() > HEADER_LIMIT {
            return Err(invalid());
        }
        let mut bytes = Vec::with_capacity(size);
        bytes.extend_from_slice(MAGIC);
        bytes.push(match self.header_name {
            LEGACY => 1,
            HARDWARE => 2,
            _ => return Err(invalid()),
        });
        bytes.extend_from_slice(&(self.header.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&(objects.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&snapshot.0);
        bytes.extend_from_slice(&self.header);
        for id in objects {
            bytes.extend_from_slice(&id.0);
        }
        let pin = hex(ObjectId(*blake3::hash(&bytes).as_bytes()));
        crate::client::export_guarded(
            &self.store.0,
            destination,
            |file| file.write_all(&bytes),
            check,
        )?;
        Ok(pin)
    }
}

pub(crate) fn read_inventory(path: &Path, pin: ObjectId) -> io::Result<Inventory> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT || blake3::hash(&bytes).as_bytes() != &pin.0 {
        return Err(invalid());
    }
    parse(&bytes)
}

fn parse(bytes: &[u8]) -> io::Result<Inventory> {
    if bytes.len() < 49 || &bytes[..8] != MAGIC {
        return Err(invalid());
    }
    let header_name = match bytes[8] {
        1 => LEGACY,
        2 => HARDWARE,
        _ => return Err(invalid()),
    };
    let header_len = u32::from_be_bytes(bytes[9..13].try_into().unwrap()) as usize;
    let count = u32::from_be_bytes(bytes[13..17].try_into().unwrap()) as usize;
    if header_len == 0 || header_len > HEADER_LIMIT || count == 0 {
        return Err(invalid());
    }
    let end = 49usize.checked_add(header_len).ok_or_else(invalid)?;
    let expected = count
        .checked_mul(32)
        .and_then(|n| end.checked_add(n))
        .ok_or_else(invalid)?;
    if expected != bytes.len() {
        return Err(invalid());
    }
    let snapshot = ObjectId(bytes[17..49].try_into().unwrap());
    let header = bytes[49..end].to_vec();
    let mut objects = BTreeSet::new();
    let mut previous = None;
    for chunk in bytes[end..].chunks_exact(32) {
        let id = ObjectId(chunk.try_into().unwrap());
        if previous.is_some_and(|p| p >= id) {
            return Err(invalid());
        }
        objects.insert(id);
        previous = Some(id);
    }
    if !objects.contains(&snapshot) {
        return Err(invalid());
    }
    Ok(Inventory {
        snapshot,
        objects,
        header,
        header_name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_and_pinned() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("inventory");
        let mut data = MAGIC.to_vec();
        data.push(1);
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&1u32.to_be_bytes());
        data.extend_from_slice(&[7; 32]);
        data.push(42);
        data.extend_from_slice(&[7; 32]);
        std::fs::write(&path, &data)?;
        let pin = ObjectId(*blake3::hash(&data).as_bytes());
        let result = read_inventory(&path, pin)?;
        assert_eq!(result.snapshot, ObjectId([7; 32]));
        assert_eq!(result.objects.len(), 1);
        assert_eq!(result.header, [42]);
        assert_eq!(result.header_name, LEGACY);
        data.push(0);
        std::fs::write(&path, &data)?;
        assert!(read_inventory(&path, pin).is_err());
        assert!(read_inventory(&path, ObjectId(*blake3::hash(&data).as_bytes())).is_err());
        Ok(())
    }
}
