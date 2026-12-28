use std::{fs, io, sync::Barrier, thread};
use vault_core::{publish, repository::hex, FileVersion, Store};

#[test]
fn authenticated_manifest_mutations() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let store = Store::open(dir.path())?;
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).map_err(|_| io::Error::other("entropy unavailable"))?;
    let version = FileVersion {
        vault_id: [1; 16],
        file_id: [2; 16],
        generation: 3,
    };
    let id = store.put_file(&key, version, b"abc")?;
    let manifest_key = blake3::derive_key("cryptofile file manifest v1", &key);
    let bytes = store.get(&manifest_key, id)?;
    // Re-seal each input so it reaches the parser. Leave the chunk ID intact.
    let reject = |input: &[u8]| -> io::Result<()> {
        let bad = store.put(&manifest_key, input)?;
        let err = store.restore_file(&key, version, bad).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        Ok(())
    };
    for end in 0..bytes.len() {
        reject(&bytes[..end])?;
    }
    let mut mutated = bytes.clone();
    for i in (0..bytes.len() - 36).chain(bytes.len() - 4..bytes.len()) {
        mutated[i] ^= 0xff;
        reject(&mutated)?;
        mutated[i] ^= 0xff;
    }
    mutated.push(0);
    reject(&mutated)?;
    assert_eq!(store.restore_file(&key, version, id)?, b"abc");
    Ok(())
}

#[test]
fn concurrent_publish_keeps_one_complete_write() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("destination");
    let start = Barrier::new(2);
    let write = |bytes: &[u8]| {
        start.wait();
        publish(&path, bytes)
    };
    let (first, second) = thread::scope(|scope| {
        let a = scope.spawn(|| write(b"first"));
        let b = write(b"second");
        (a.join().unwrap(), b)
    });
    let (winner, error): (&[u8], _) = match first {
        Ok(()) => (b"first", second.unwrap_err()),
        Err(err) => {
            second?;
            (b"second", err)
        }
    };
    assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(path)?, winner);
    assert_eq!(fs::read_dir(dir.path())?.count(), 1);
    Ok(())
}

#[test]
fn truncated_then_missing_object_fails_after_reopen() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let mut key = [0; 32];
    getrandom::getrandom(&mut key).map_err(|_| io::Error::other("entropy unavailable"))?;
    let store = Store::open(dir.path())?;
    let old = store.put(&key, b"previous")?;
    let new = store.put(&key, b"replacement")?;
    let path = dir.path().join(hex(new));
    let file = fs::OpenOptions::new().write(true).open(&path)?;
    file.set_len(file.metadata()?.len() - 1)?;
    drop(file);
    let reopened = Store::open(dir.path())?;
    assert_eq!(
        reopened.get(&key, new).unwrap_err().kind(),
        io::ErrorKind::InvalidData
    );
    fs::remove_file(path)?;
    assert_eq!(
        reopened.get(&key, new).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );
    assert_eq!(reopened.get(&key, old)?, b"previous");
    Ok(())
}
