//! Append-only ciphertext protection. Keep stripe IDs in authenticated snapshots.
#[cfg(not(target_arch = "wasm32"))]
use crate::PREFIX;
use crate::{invalid, ObjectId, ObjectStorage, Store, HEADER, MAX_OBJECT as LIMIT, TAG};
use reed_solomon_simd::{decode, encode};
use serde::{Deserialize, Serialize};
use std::io;

pub const MAX_SHARD: usize = LIMIT + PARITY.len();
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

fn read(store: &Store<impl ObjectStorage>, id: ObjectId) -> io::Result<Vec<u8>> {
    let bytes = store.0.read_shard(id)?;
    if bytes.len() > MAX_SHARD || digest(&bytes) != id {
        return Err(invalid());
    }
    Ok(bytes)
}

#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(not(target_arch = "wasm32"))]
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

#[cfg(not(target_arch = "wasm32"))]
pub fn health(store: &Store, ids: &[ObjectId], last_restore_drill: Option<u64>) -> Health {
    Health {
        checked: ids.len(),
        damaged: scrub(store, ids),
        last_restore_drill,
    }
}

/// Return all missing, unreadable or damaged objects in the supplied inventory.
pub fn scrub(store: &Store<impl ObjectStorage>, ids: &[ObjectId]) -> Vec<ObjectId> {
    ids.iter()
        .copied()
        .filter(|&id| read(store, id).is_err())
        .collect()
}

fn layout_key(key: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("vault-core stripe layout v1", key)
}

#[cfg(not(target_arch = "wasm32"))]
fn shard_count(data: usize, percent: u8) -> io::Result<usize> {
    if percent == 0 {
        return Ok(0);
    }
    if !(1..=20).contains(&data) || percent > 100 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((data * percent as usize).div_ceil(100))
}

/// Upper bound on new parity and encrypted layout bytes for one verified group.
/// Excludes filesystem overhead, reference files and staging space.
#[cfg(not(target_arch = "wasm32"))]
pub fn protection_bytes(store: &Store, ids: &[ObjectId], percent: u8) -> io::Result<u64> {
    let count = shard_count(ids.len(), percent)?;
    if count == 0 {
        return Ok(0);
    }
    // Every byte in a JSON-encoded parity ID uses at most three digits.
    let mut layout = Layout {
        data: Vec::new(),
        parity: vec![ObjectId([255; 32]); count],
    };
    let mut width = 0;
    for (i, &id) in ids.iter().enumerate() {
        let len = store.path(id).metadata()?.len();
        if !((HEADER + TAG) as u64..=LIMIT as u64).contains(&len) || ids[..i].contains(&id) {
            return Err(invalid());
        }
        width = width.max(len);
        layout.data.push((id, len as usize));
    }
    let layout_bytes = HEADER + serde_json::to_vec(&layout)?.len() + TAG;
    Ok(parity_bytes(width, count as u8).ok_or_else(invalid)? + layout_bytes as u64)
}

/// Zero disables parity. Otherwise round the requested percentage up to whole shards.
#[cfg(not(target_arch = "wasm32"))]
pub fn protect(
    store: &Store,
    key: &[u8; 32],
    ids: &[ObjectId],
    percent: u8,
) -> io::Result<Option<ObjectId>> {
    let count = shard_count(ids.len(), percent)?;
    if count == 0 {
        return Ok(None);
    }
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

fn layout(store: &Store<impl ObjectStorage>, key: &[u8; 32], id: ObjectId) -> io::Result<Layout> {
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
pub fn inventory(
    store: &Store<impl ObjectStorage>,
    key: &[u8; 32],
    id: ObjectId,
) -> io::Result<Vec<ObjectId>> {
    let layout = layout(store, key, id)?;
    Ok(layout
        .data
        .into_iter()
        .map(|(id, _)| id)
        .chain(layout.parity)
        .chain([id])
        .collect())
}

/// Authenticate the layout and check every listed ciphertext and parity shard.
pub fn verify_layout(
    store: &Store<impl ObjectStorage>,
    key: &[u8; 32],
    id: ObjectId,
) -> io::Result<()> {
    let ids = inventory(store, key, id)?;
    if !scrub(store, &ids).is_empty() {
        return Err(invalid());
    }
    Ok(())
}

/// Reconstruct and verify the entire stripe before publishing to a separate store.
#[cfg(not(target_arch = "wasm32"))]
pub fn repair(source: &Store, target: &Store, key: &[u8; 32], id: ObjectId) -> io::Result<()> {
    repair_with_layout(source, source, target, key, id)
}

/// Use an independently saved layout when the primary layout is missing or corrupt.
/// All data and parity shards are read from `source` only.
#[cfg(not(target_arch = "wasm32"))]
pub fn repair_with_layout(
    source: &Store,
    layouts: &Store,
    target: &Store,
    key: &[u8; 32],
    id: ObjectId,
) -> io::Result<()> {
    if source.0 == target.0 || layouts.0 == target.0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    for (expected, bytes) in verified_shards(source, layout(layouts, key, id)?, false)? {
        publish(target, expected, &bytes)?;
    }
    mirror(layouts, target, &[id])
}

/// Return only missing or corrupt shards without modifying the source.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
pub(crate) fn reconstruct(
    store: &Store<impl ObjectStorage>,
    key: &[u8; 32],
    id: ObjectId,
) -> io::Result<Vec<(ObjectId, Vec<u8>)>> {
    verified_shards(store, layout(store, key, id)?, true)
}

fn verified_shards(
    source: &Store<impl ObjectStorage>,
    layout: Layout,
    damaged_only: bool,
) -> io::Result<Vec<(ObjectId, Vec<u8>)>> {
    let width = layout
        .data
        .iter()
        .map(|(_, n)| *n)
        .max()
        .ok_or_else(invalid)?;
    let width = width.next_multiple_of(2);
    let n = layout.data.len();
    let m = layout.parity.len();
    let mut intact = vec![false; n + m];
    let mut shards = std::collections::BTreeMap::new();
    for (i, &(id, len)) in layout.data.iter().enumerate() {
        if let Ok(mut bytes) = read(source, id) {
            if bytes.len() == len {
                bytes.resize(width, 0);
                intact[i] = true;
                shards.insert(i, bytes);
            }
        }
    }
    let mut parity = layout.parity.iter().enumerate().filter_map(|(i, &id)| {
        let bytes = read(source, id).ok()?;
        intact[n + i] = bytes.len() == width + PARITY.len() && bytes.starts_with(PARITY);
        intact[n + i].then_some((i, bytes))
    });
    if shards.len() < n {
        let restored = decode(
            n,
            m,
            shards.iter().map(|(&i, b)| (i, b)),
            parity
                .by_ref()
                .map(|(i, bytes)| (i, bytes[PARITY.len()..].to_vec())),
        )
        .map_err(|_| invalid())?;
        shards.extend(restored);
    }
    if damaged_only {
        // Check parity even when decoding needed none or only a subset.
        parity.for_each(drop);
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
        if !damaged_only || !intact[i] {
            verified.push((expected, bytes));
        }
    }
    Ok(verified)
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

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::{FileVersion, MAX_CHUNK};
    use std::{fs::File, io::Write};

    #[test]
    fn two_erasures_and_no_clobber() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path().join("primary"))?;
        let ids = (0..10)
            .map(|i| store.put(&key, &vec![42; i]))
            .collect::<io::Result<Vec<_>>>()?;
        assert_eq!(protect(&store, &key, &ids, 0)?, None);
        let stripe = protect(&store, &key, &ids, 20)?.unwrap();
        let all = inventory(&store, &key, stripe)?;
        verify_layout(&store, &key, stripe)?;
        assert_eq!(all.len(), 13);
        assert!(reconstruct(&store, &key, stripe)?.is_empty());
        assert!(reconstruct(&store, &[0; 32], stripe).is_err());
        assert!(inventory(&store, &[0; 32], stripe).is_err());
        let mut inconsistent = layout(&store, &key, stripe)?;
        inconsistent.parity[1] = ObjectId([0; 32]);
        let bad = store.put(&layout_key(&key), &serde_json::to_vec(&inconsistent)?)?;
        assert!(reconstruct(&store, &key, bad).is_err());
        for (name, lost) in [
            ("data", vec![0, 1]),
            ("mixed", vec![1, 10]),
            ("parity", vec![10, 11]),
            ("no-parity", vec![0, 10, 11]),
            ("beyond", vec![0, 1, 2]),
        ] {
            let damaged = Store::open(dir.path().join(name))?;
            let target = Store::open(dir.path().join(format!("{name}-stage")))?;
            for (i, &id) in all.iter().enumerate() {
                if !lost.contains(&i) {
                    mirror(&store, &damaged, &[id])?;
                }
            }
            assert!(verify_layout(&damaged, &key, stripe).is_err());
            File::create_new(damaged.path(all[lost[0]]))?.write_all(b"bad")?;
            assert!(verify_layout(&damaged, &key, stripe).is_err());
            let report = health(&damaged, &all, Some(123));
            assert_eq!(report.checked, 13);
            assert_eq!(report.last_restore_drill, Some(123));
            assert_eq!(report.damaged.len(), lost.len());
            assert!(mirror(&store, &damaged, &[all[lost[0]]]).is_err());
            let recovered = reconstruct(&damaged, &key, stripe);
            assert_eq!(scrub(&damaged, &all), report.damaged);
            if lost.len() > 2 {
                assert!(recovered.is_err());
                assert!(repair(&damaged, &target, &key, stripe).is_err());
                assert_eq!(scrub(&target, &all), all);
            } else {
                let recovered = recovered?;
                assert_eq!(recovered.len(), lost.len());
                for ((id, bytes), &index) in recovered.iter().zip(&lost) {
                    assert_eq!(*id, all[index]);
                    assert_eq!(*bytes, read(&store, *id)?);
                }
                repair(&damaged, &target, &key, stripe)?;
                assert!(scrub(&target, &all).is_empty());
                for (i, &id) in ids.iter().enumerate() {
                    assert_eq!(target.get(&key, id)?, vec![42; i]);
                }
            }
            assert_eq!(std::fs::read(damaged.path(all[lost[0]]))?, b"bad");
        }
        Ok(())
    }

    #[test]
    fn offline_history_survives_primary_loss() -> io::Result<()> {
        let key = crate::keys::random()?;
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
            let old = store.put_file(&key, version, b"old")?;
            let new = store.put_file(&key, next, b"new")?;
            let mut ids = store.visit_file(&key, version, old, |_| Ok(()))?.1;
            ids.extend(store.visit_file(&key, next, new, |_| Ok(()))?.1);
            ids.extend([old, new]);
            ids.sort();
            ids.dedup();
            let stripe = protect(&store, &key, &ids, 50)?.unwrap();
            mirror(&store, &backup, &inventory(&store, &key, stripe)?)?;
            (old, new, stripe)
        };
        let reopened = Store::open(disk.path())?;
        assert!(scrub(&reopened, &inventory(&reopened, &key, stripe)?).is_empty());
        assert_eq!(reopened.restore_file(&key, version, old)?, b"old");
        assert_eq!(reopened.restore_file(&key, next, new)?, b"new");
        assert!(reopened.restore_file(&key, next, old).is_err());
        Ok(())
    }

    #[test]
    fn independent_layout_restores_large_file_and_manifest() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let source = Store::open(dir.path().join("source"))?;
        let layouts = Store::open(dir.path().join("layouts"))?;
        let stage = Store::open(dir.path().join("stage"))?;
        let version = FileVersion {
            vault_id: [1; 16],
            file_id: [2; 16],
            generation: 1,
        };
        let data = vec![42; MAX_CHUNK + 1];
        let manifest = source.put_file(&key, version, &data)?;
        let mut ids = source.visit_file(&key, version, manifest, |_| Ok(()))?.1;
        ids.push(manifest);
        let bound = protection_bytes(&source, &ids, 50)?;
        let id = protect(&source, &key, &ids, 50)?.unwrap();
        verify_layout(&source, &key, id)?;
        let all = inventory(&source, &key, id)?;
        let actual: u64 = all[ids.len()..]
            .iter()
            .map(|&id| source.path(id).metadata().unwrap().len())
            .sum();
        assert!(actual <= bound && bound - actual <= 2 * 32 * 2);
        mirror(&source, &layouts, &[id])?;
        std::fs::write(source.path(id), b"bad")?;
        assert!(verify_layout(&source, &key, id).is_err());
        std::fs::remove_file(source.path(ids[0]))?;
        std::fs::remove_file(source.path(manifest))?;
        assert!(repair(&source, &stage, &key, id).is_err());
        assert!(repair_with_layout(&source, &layouts, &layouts, &key, id).is_err());
        assert!(repair_with_layout(&source, &layouts, &stage, &[0; 32], id).is_err());
        assert_eq!(scrub(&stage, &all), all);
        repair_with_layout(&source, &layouts, &stage, &key, id)?;
        assert!(scrub(&stage, &all).is_empty());
        assert_eq!(stage.restore_file(&key, version, manifest)?, data);
        assert_eq!(std::fs::read(source.path(id))?, b"bad");
        assert_eq!(scrub(&source, &all), [ids[0], manifest, id]);
        Ok(())
    }

    #[test]
    fn capacity_includes_rounding_and_rejects_invalid_groups() -> io::Result<()> {
        let key = crate::keys::random()?;
        let dir = tempfile::tempdir()?;
        let store = Store::open(dir.path())?;
        let id = store.put(&key, &[1])?;
        assert_eq!(protection_bytes(&store, &[], 0)?, 0);
        assert!(protection_bytes(&store, &[], 10).is_err());
        assert!(protection_bytes(&store, &[id, id], 10).is_err());
        assert!(protection_bytes(&store, &[id], 101).is_err());
        assert_eq!(shard_count(10, 11)?, 2);
        assert_eq!(shard_count(20, 100)?, 20);
        assert!(shard_count(21, 10).is_err());
        assert_eq!(parity_bytes(u64::MAX, 1), None);
        assert_eq!(parity_bytes(u64::MAX / 2, 2), None);
        let bound = protection_bytes(&store, &[id], 1)?;
        let layout = protect(&store, &key, &[id], 1)?.unwrap();
        let all = inventory(&store, &key, layout)?;
        let parity = store.path(all[1]).metadata()?.len();
        assert_eq!(
            Some(parity),
            parity_bytes(store.path(id).metadata()?.len(), 1)
        );
        assert!(parity + store.path(layout).metadata()?.len() <= bound);
        assert!(space_available(10000, 1000 + bound, bound));
        assert!(!space_available(10000, 999 + bound, bound));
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
