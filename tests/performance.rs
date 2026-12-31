//! Synthetic functional benchmark; no timing threshold on shared runners.
use std::{fs, io, time::Instant};
use vault_core::repository::Repository;

fn disk_bytes(path: &std::path::Path) -> io::Result<u64> {
    fs::read_dir(path)?.try_fold(0, |total, entry| {
        let path = entry?.path();
        Ok(total
            + if path.is_dir() {
                disk_bytes(&path)?
            } else {
                path.metadata()?.len()
            })
    })
}

#[test]
#[ignore = "run the release benchmark via the performance workflow"]
fn synthetic_vault_operations() -> io::Result<()> {
    let temp = tempfile::tempdir()?;
    let root = temp.path().join("vault");
    let backup = temp.path().join("backup");
    let secret = Repository::create(&root)?;
    let repo = Repository::open(&root, &secret)?;
    // Fixed, non-secret input with enough variety to exercise multiple chunks.
    let payload: Vec<u8> = (0..8 * 1024 * 1024)
        .map(|i| ((i * 31 + i / 251) % 256) as u8)
        .collect();
    let start = Instant::now();
    let id = repo.import_reader("synthetic.bin", &payload[..], payload.len() as u64)?;
    let import_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    assert!(!repo.verify(id)?.is_empty());
    let verify_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    let mut restored = Vec::new();
    repo.restore_to(id, "synthetic.bin", &mut restored)?;
    assert_eq!(restored, payload);
    let restore_ms = start.elapsed().as_secs_f64() * 1000.0;
    let start = Instant::now();
    repo.backup(&backup)?;
    let backup_ms = start.elapsed().as_secs_f64() * 1000.0;
    let copied = Repository::open(&backup, &secret)?;
    assert_eq!(copied.restore(id, "synthetic.bin")?, payload);
    assert_eq!(copied.history(&[])?.len(), 1);
    let metrics = serde_json::json!({
        "input_bytes": payload.len(), "vault_bytes": disk_bytes(&root)?,
        "backup_bytes": disk_bytes(&backup)?, "import_ms": import_ms,
        "verify_ms": verify_ms, "restore_ms": restore_ms, "backup_ms": backup_ms
    });
    if let Some(path) = std::env::var_os("VAULT_PERFORMANCE_JSON") {
        fs::write(path, serde_json::to_vec_pretty(&metrics)?)?;
    }
    println!("{metrics}");
    Ok(())
}
