//! Append-only ciphertext protection. Keep stripe IDs in authenticated snapshots.
use crate::{invalid, ObjectId, Store, HEADER, MAX_CHUNK, PREFIX, TAG};
use reed_solomon_simd::{decode, encode};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{self, Read},
};

const LIMIT: usize = HEADER + MAX_CHUNK + TAG;
const PARITY: &[u8] = b"vault-parity-v1";

#[derive(Serialize, Deserialize)]
struct Layout {
    data: Vec<(ObjectId, usize)>,
    parity: Vec<ObjectId>,
}

fn check_counts(data: usize, parity: usize) -> io::Result<()> {
    if !(1..=20).contains(&data) || parity == 0 || parity > data {
        return Err(invalid());
    }
    Ok(())
}

fn digest(bytes: &[u8]) -> ObjectId {
    ObjectId(*blake3::hash(bytes).as_bytes())
}

fn read(store: &Store, id: ObjectId) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(store.path(id))?
        .take((LIMIT + PARITY.len() + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > LIMIT + PARITY.len() || digest(&bytes) != id {
        return Err(invalid());
    }
    Ok(bytes)
}

fn publish(store: &Store, id: ObjectId, bytes: &[u8]) -> io::Result<()> {
    if digest(bytes) != id {
        return Err(invalid());
    }
    match crate::publish(&store.path(id), bytes) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => read(store, id).map(|_| ()),
        result => result,
    }
}

/// Copy an authenticated inventory, including manifests, to independent storage.
pub fn mirror(source: &Store, target: &Store, ids: &[ObjectId]) -> io::Result<()> {
    if source.0 == target.0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for &id in ids {
        publish(target, id, &read(source, id)?)?;
    }
    Ok(())
}

/// A digest check alone cannot establish that a restore drill succeeded.
#[derive(Debug)]
pub struct Health {
    pub checked: usize,
    pub damaged: Vec<ObjectId>,
    pub last_restore_drill: Option<u64>,
}

pub fn health(store: &Store, ids: &[ObjectId], last_restore_drill: Option<u64>) -> Health {
    Health {
        checked: ids.len(),
        damaged: scrub(store, ids),
        last_restore_drill,
    }
}

/// Return all missing, unreadable or damaged objects in the supplied inventory.
pub fn scrub(store: &Store, ids: &[ObjectId]) -> Vec<ObjectId> {
    ids.iter()
        .copied()
        .filter(|&id| read(store, id).is_err())
        .collect()
}

fn layout_key(key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("vault-core stripe layout v1", key)
}

/// Zero disables parity. Otherwise round the requested percentage up to whole shards.
pub fn protect(
    store: &Store,
    key: &[u8; 32],
    ids: &[ObjectId],
    percent: u8,
) -> io::Result<Option<ObjectId>> {
    if percent == 0 {
        return Ok(None);
    }
    if ids.len() > 20 || percent > 100 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let count = (ids.len() * percent as usize).div_ceil(100);
    check_counts(ids.len(), count)?;
    let mut layout = Layout {
        data: vec![],
        parity: vec![],
    };
    let mut shards = Vec::new();
    for (i, &id) in ids.iter().enumerate() {
        let bytes = read(store, id)?;
        if !bytes.starts_with(PREFIX)
            || !(HEADER + TAG..=LIMIT).contains(&bytes.len())
            || ids[..i].contains(&id)
        {
            return Err(invalid());
        }
        layout.data.push((id, bytes.len()));
        shards.push(bytes);
    }
    let width = shards.iter().map(Vec::len).max().ok_or_else(invalid)?;
    let width = width.next_multiple_of(2);
    for shard in &mut shards {
        shard.resize(width, 0);
    }
    for shard in encode(ids.len(), count, &shards).map_err(|_| invalid())? {
        let bytes = [PARITY, &shard].concat();
        let id = digest(&bytes);
        publish(store, id, &bytes)?;
        layout.parity.push(id);
    }
    store
        .put(&layout_key(key), &serde_json::to_vec(&layout)?)
        .map(Some)
}

fn layout(store: &Store, key: &[u8; 32], id: ObjectId) -> io::Result<Layout> {
    let layout: Layout = serde_json::from_slice(&store.get(&layout_key(key), id)?)?;
    check_counts(layout.data.len(), layout.parity.len())?;
    if layout
        .data
        .iter()
        .any(|(_, len)| !(HEADER + TAG..=LIMIT).contains(len))
    {
        return Err(invalid());
    }
    Ok(layout)
}

/// Inventory for scrubbing or exporting a complete stripe, including its layout.
pub fn inventory(store: &Store, key: &[u8; 32], id: ObjectId) -> io::Result<Vec<ObjectId>> {
    let layout = layout(store, key, id)?;
    Ok(layout
        .data
        .into_iter()
        .map(|(id, _)| id)
        .chain(layout.parity)
        .chain([id])
        .collect())
}

/// Reconstruct and verify the entire stripe before publishing to a separate store.
pub fn repair(source: &Store, target: &Store, key: &[u8; 32], id: ObjectId) -> io::Result<()> {
    if source.0 == target.0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let layout = layout(source, key, id)?;
    let width = layout
        .data
        .iter()
        .map(|(_, n)| *n)
        .max()
        .ok_or_else(invalid)?;
    let width = width.next_multiple_of(2);
    let n = layout.data.len();
    let m = layout.parity.len();
    let mut shards = std::collections::BTreeMap::new();
    for (i, &(id, len)) in layout.data.iter().enumerate() {
        if let Ok(mut bytes) = read(source, id) {
            if bytes.len() == len {
                bytes.resize(width, 0);
                shards.insert(i, bytes);
            }
        }
    }
    if shards.len() < n {
        let parity = layout.parity.iter().enumerate().filter_map(|(i, &id)| {
            let bytes = read(source, id).ok()?;
            (bytes.len() == width + PARITY.len() && bytes.starts_with(PARITY))
                .then(|| (i, bytes[PARITY.len()..].to_vec()))
        });
        let restored =
            decode(n, m, shards.iter().map(|(&i, b)| (i, b)), parity).map_err(|_| invalid())?;
        shards.extend(restored);
    }
    let parity = encode(n, m, shards.values()).map_err(|_| invalid())?;
    let mut verified = Vec::new();
    for (i, mut bytes) in shards.into_values().chain(parity).enumerate() {
        let expected = if let Some(&(id, len)) = layout.data.get(i) {
            bytes.truncate(len);
            id
        } else {
            bytes = [PARITY, &bytes].concat();
            layout.parity[i - layout.data.len()]
        };
        if digest(&bytes) != expected {
            return Err(invalid());
        }
        verified.push((expected, bytes));
    }
    for (expected, bytes) in verified {
        publish(target, expected, &bytes)?;
    }
    mirror(source, target, &[id])
}

/// Proposed calendar buckets; all snapshots remain retained regardless of age.
pub const RETENTION_DAILY_WEEKLY_MONTHLY: (usize, usize, usize) = (30, 12, 12);

pub fn scrub_due(now: u64, last_scrub: Option<u64>, charging: bool) -> bool {
    charging && last_scrub.is_none_or(|last| now.saturating_sub(last) >= 7 * 86400)
}

/// Estimated parity bytes excluding metadata, given the largest ciphertext length.
pub fn parity_bytes(width: u64, parity_shards: u8) -> Option<u64> {
    width
        .checked_add(width % 2)?
        .checked_add(PARITY.len() as u64)?
        .checked_mul(parity_shards as u64)
}

pub fn space_available(total: u64, free: u64, needed: u64) -> bool {
    free <= total
        && free
            .checked_sub(needed)
            .is_some_and(|left| left >= total.div_ceil(10))
}

/// Caller aggregates distinct existing files over 600s and deletion requests over 60s.
pub fn pause_publication(
    existing: usize,
    changed_10m: usize,
    deletions_1m: usize,
    initial_import: bool,
) -> bool {
    deletions_1m > 20 || (!initial_import && changed_10m > existing / 20)
}

/// Select representative snapshots for restore drills, newest first. Never prune.
/// Bucket IDs are absolute calendar day, week and month numbers, supplied by caller.
pub fn retention_targets(newest_first: &[(ObjectId, [u64; 3])]) -> Vec<ObjectId> {
    let (days, weeks, months) = RETENTION_DAILY_WEEKLY_MONTHLY;
    let mut seen = [const { std::collections::BTreeSet::new() }; 3];
    let mut targets = Vec::new();
    for &(id, buckets) in newest_first {
        let mut selected = false;
        for (i, limit) in [days, weeks, months].into_iter().enumerate() {
            selected |= seen[i].len() < limit && seen[i].insert(buckets[i]);
        }
        if selected {
            targets.push(id);
        }
    }
    targets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FileVersion;
    use std::io::Write;
    const KEY: [u8; 32] = [7; 32];

    #[test]
    fn two_erasures_and_no_clobber() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("primary"))?;
        let ids = (0..10)
            .map(|i| store.put(&KEY, &vec![42; i]))
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(protect(&store, &KEY, &ids, 0)?, None);
        let stripe = protect(&store, &KEY, &ids, 20)?.unwrap();
        let all = inventory(&store, &KEY, stripe)?;
        assert_eq!(all.len(), 13);
        assert!(inventory(&store, &[0; 32], stripe).is_err());
        for (name, lost) in [
            ("data", vec![0, 1]),
            ("mixed", vec![1, 10]),
            ("beyond", vec![0, 1, 2]),
        ] {
            let damaged = Store::open(dir.path().join(name))?;
            let target = Store::open(dir.path().join(format!("{name}-stage")))?;
            for (i, &id) in all.iter().enumerate() {
                if !lost.contains(&i) {
                    mirror(&store, &damaged, &[id])?;
                }
            }
            File::create_new(damaged.path(all[lost[0]]))?.write_all(b"bad")?;
            let report = health(&damaged, &all, Some(123));
            assert_eq!(report.checked, 13);
            assert_eq!(report.last_restore_drill, Some(123));
            assert_eq!(report.damaged.len(), lost.len());
            assert!(mirror(&store, &damaged, &[all[lost[0]]]).is_err());
            if lost.len() > 2 {
                assert!(repair(&damaged, &target, &KEY, stripe).is_err());
                assert_eq!(scrub(&target, &all), all);
            } else {
                repair(&damaged, &target, &KEY, stripe)?;
                assert!(scrub(&target, &all).is_empty());
                for (i, &id) in ids.iter().enumerate() {
                    assert_eq!(target.get(&KEY, id)?, vec![42; i]);
                }
            }
            assert_eq!(std::fs::read(damaged.path(all[lost[0]]))?, b"bad");
        }
        Ok(())
    }

    #[test]
    fn offline_history_survives_primary_loss() -> io::Result<()> {
        let disk = tempfile::tempdir()?;
        let backup = Store::open(disk.path())?;
        let version = FileVersion {
            vault_id: [1; 16],
            file_id: [2; 16],
            generation: 1,
        };
        let next = FileVersion {
            generation: 2,
            ..version
        };
        let (old, new, stripe) = {
            let primary = tempfile::tempdir()?;
            let store = Store::open(primary.path())?;
            let old = store.put_file(&KEY, version, b"old")?;
            let new = store.put_file(&KEY, next, b"new")?;
            let mut ids = store.visit_file(&KEY, version, old, |_| Ok(()))?.1;
            ids.extend(store.visit_file(&KEY, next, new, |_| Ok(()))?.1);
            ids.extend([old, new]);
            ids.sort();
            ids.dedup();
            let stripe = protect(&store, &KEY, &ids, 50)?.unwrap();
            mirror(&store, &backup, &inventory(&store, &KEY, stripe)?)?;
            (old, new, stripe)
        };
        let reopened = Store::open(disk.path())?;
        assert!(scrub(&reopened, &inventory(&reopened, &KEY, stripe)?).is_empty());
        assert_eq!(reopened.restore_file(&KEY, version, old)?, b"old");
        assert_eq!(reopened.restore_file(&KEY, next, new)?, b"new");
        assert!(reopened.restore_file(&KEY, next, old).is_err());
        Ok(())
    }

    #[test]
    fn policy_boundaries() {
        assert!(!pause_publication(100, 5, 20, false));
        assert!(pause_publication(100, 6, 20, false));
        assert!(!pause_publication(100, 99, 20, true));
        assert!(pause_publication(100, 0, 21, true));
        assert_eq!(parity_bytes(100, 2), Some(2 * (100 + PARITY.len() as u64)));
        assert!(space_available(100, 30, 20));
        assert!(!space_available(101, 30, 20));
        assert!(scrub_due(604800, Some(0), true));
        assert!(!scrub_due(604799, Some(0), true));
        assert!(!scrub_due(604800, None, false));
        let history: Vec<_> = (0..100u8)
            .rev()
            .map(|i| (ObjectId([i; 32]), [i as u64, i as u64 / 7, i as u64 / 30]))
            .collect();
        let targets = retention_targets(&history);
        assert_eq!(
            &targets[..30],
            &history[..30].iter().map(|x| x.0).collect::<Vec<_>>()
        );
        assert!(targets.contains(&ObjectId([29; 32])));
        assert!(!targets.contains(&ObjectId([28; 32])));
    }
}
