use std::io;
use vault_core::{
    keys::{Admin, Device, Grant, Header, Request, VaultState},
    FileVersion, Store,
};

#[test]
fn approval_requires_the_independently_confirmed_request() -> io::Result<()> {
    let (slot, secret) = Admin::provision_recovery()?;
    let admin = || slot.recover(slot.admin_id(), &secret);
    let header = admin()?.create_vault()?;
    let state = header.state;
    let device = Device::generate()?;
    let original = device.request(state)?;
    let confirmed = original.code()?;
    let mut incorrect = confirmed;
    incorrect[31] ^= 1;
    assert!(admin()?
        .approve(&header, state, original, incorrect)
        .is_err());

    let replacement = Device::generate()?.request(state)?;
    let retry = device.request(state)?;
    for substituted in [replacement, retry] {
        assert!(admin()?
            .approve(&header, state, substituted, confirmed)
            .is_err());
    }
    let grant = admin()?.approve(&header, state, original, confirmed)?;
    assert!(device.unlock(state, retry, &grant).is_err());
    device.unlock(state, original, &grant)?;
    Ok(())
}

#[test]
fn rotation_after_restart_excludes_lost_device_from_future_writes() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let (slot, secret) = Admin::provision_recovery()?;
    let admin = || slot.recover(slot.admin_id(), &secret);
    let header = admin()?.create_vault()?;
    let state = header.state;
    let version = FileVersion {
        vault_id: state.id,
        file_id: [1; 16],
        generation: 1,
    };
    let (old_id, old_key, protected_secret, saved_pairing) = {
        let store = Store::open(dir.path())?;
        let mut owner = admin()?.open(&header, state)?;
        let (id, key) = owner.put_file(&store, version, b"before")?;
        let device = Device::generate()?;
        let request = device.request(state)?;
        let grant = admin()?.approve(&header, state, request, request.code()?)?;
        // Simulate separate secret custody; only public pairing data is serialized.
        (
            id,
            key,
            device.secret(),
            serde_json::to_vec(&(request, grant))?,
        )
    };
    let store = Store::open(dir.path())?;
    let lost = Device::from_secret(protected_secret);
    let (request, grant): (Request, Grant) = serde_json::from_slice(&saved_pairing)?;
    let mut offline = lost.unlock(state, request, &grant)?;
    assert_eq!(
        offline.restore_file(&store, version, old_id, &old_key)?,
        b"before"
    );

    let rotated = admin()?.rotate(&header, state)?;
    let pin = serde_json::to_vec(&rotated.state)?;
    let saved_header = serde_json::to_vec(&rotated)?;
    let current: VaultState = serde_json::from_slice(&pin)?;
    let current_header: Header = serde_json::from_slice(&saved_header)?;
    assert_eq!(current.epoch, state.epoch + 1);
    assert!(admin()?.open(&header, current).is_err());
    assert!(admin()?.rotate(&header, current).is_err());
    assert!(admin()?
        .approve(&current_header, current, request, request.code()?)
        .is_err());
    assert!(lost.unlock(current, request, &grant).is_err());

    let next = FileVersion {
        generation: 2,
        ..version
    };
    let mut owner = admin()?.open(&current_header, current)?;
    let (id, key) = owner.put_file(&store, next, b"after")?;
    assert!(offline.restore_file(&store, next, id, &key).is_err());
    assert_eq!(
        offline.restore_file(&store, version, old_id, &old_key)?,
        b"before"
    );

    let replacement = Device::generate()?;
    let fresh = replacement.request(current)?;
    let approved = admin()?.approve(&current_header, current, fresh, fresh.code()?)?;
    let mut paired = replacement.unlock(current, fresh, &approved)?;
    assert_eq!(paired.restore_file(&store, next, id, &key)?, b"after");
    Ok(())
}
