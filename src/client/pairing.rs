//! Drive relays public keys and an encrypted invitation. The two screens authenticate the exchange.
use super::*;
use crate::{
    keys::{random, PrfMode},
    pairing_channel::{label, offer_key, Channel, TTL},
    repository::Authenticator,
    sync::Drive,
};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};

static STATE: Mutex<Option<Pair>> = Mutex::new(None);
static EPOCH: AtomicU64 = AtomicU64::new(0);
struct Pair {
    root: PathBuf,
    started: Instant,
    drive: Drive,
    remote: Option<String>,
    step: Step,
}
enum Step {
    Offered(Box<Repository>, Zeroizing<String>, StaticSecret),
    Confirm(Box<Repository>, Zeroizing<String>, Channel),
    Waiting(Channel),
    Ready(Zeroizing<Vec<u8>>),
    Catalog(Vec<String>),
    Selected(Vec<u8>),
}
fn transport(error: crate::sync::Error) -> io::Error {
    match error {
        crate::sync::Error::Local(e) => e,
        _ => io::Error::other("Drive pairing failed"),
    }
}
pub(super) fn clear() {
    let mut state = STATE.lock().unwrap_or_else(|e| e.into_inner());
    EPOCH.fetch_add(1, Ordering::SeqCst);
    *state = None;
}
fn save(pair: Pair, epoch: u64, check: &impl Fn() -> io::Result<()>) -> io::Result<()> {
    let mut state = STATE.lock().map_err(|_| invalid())?;
    check()?;
    if EPOCH.load(Ordering::SeqCst) != epoch
        || state.as_ref().is_some_and(|p| p.started.elapsed() < TTL)
        || pair.started.elapsed() >= TTL
    {
        return Err(invalid());
    }
    *state = Some(pair);
    Ok(())
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| invalid())?
        .as_secs())
}
pub(super) fn offer(
    root: &Path,
    repo: Repository,
    token: Zeroizing<String>,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let epoch = EPOCH.load(Ordering::SeqCst);
    check()?;
    let drive = Drive::new(&token);
    let secret = StaticSecret::from(random::<32>()?);
    let mut bytes = now()?.to_be_bytes().to_vec();
    bytes.extend(PublicKey::from(&secret).as_bytes());
    let remote = drive
        .pairing_put("offer", &bytes, check)
        .map_err(transport)?;
    save(
        Pair {
            root: root.into(),
            started: Instant::now(),
            drive,
            remote: Some(remote),
            step: Step::Offered(Box::new(repo), token, secret),
        },
        epoch,
        check,
    )?;
    Ok(json!({"ok":true}))
}
fn join(
    root: &Path,
    drive: Drive,
    epoch: u64,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let offers = drive.pairing_get("offer", check).map_err(transport)?;
    let time = now()?;
    let public = offers
        .iter()
        .find_map(|bytes| offer_key(bytes, time))
        .ok_or_else(invalid)?;
    let secret = StaticSecret::from(random::<32>()?);
    let reply = PublicKey::from(&secret);
    let channel = Channel::new(
        secret,
        public,
        false,
        drive.permission_id().map_err(transport)?,
    )?;
    let remote = drive
        .pairing_put(&label(&public), reply.as_bytes(), check)
        .map_err(transport)?;
    let result = json!({"ok":true,"code":channel.code});
    save(
        Pair {
            root: root.into(),
            started: Instant::now(),
            drive,
            remote: Some(remote),
            step: Step::Waiting(channel),
        },
        epoch,
        check,
    )?;
    Ok(result)
}
fn catalog(
    root: &Path,
    drive: Drive,
    vaults: Vec<String>,
    epoch: u64,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let result = json!({"ok":true,"vaults":vaults});
    save(
        Pair {
            root: root.into(),
            started: Instant::now(),
            drive,
            remote: None,
            step: Step::Catalog(vaults),
        },
        epoch,
        check,
    )?;
    Ok(result)
}

pub(super) fn mode(root: &Path) -> io::Result<PrfMode> {
    let state = STATE.lock().map_err(|_| invalid())?;
    let Some(Pair {
        root: path,
        started,
        step,
        ..
    }) = state.as_ref()
    else {
        return Err(invalid());
    };
    if path != root || started.elapsed() >= TTL {
        return Err(invalid());
    }
    match step {
        Step::Ready(data) => Repository::pairing_mode(data),
        Step::Selected(header) => Repository::header_prf_mode(header),
        _ => Err(invalid()),
    }
}
pub(super) fn operate(
    root: &Path,
    req: &Request<'_>,
    base: &Path,
    client: &str,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    if req.session.is_some() || req.secret.is_some() || req.hardware.is_some() {
        return Err(invalid());
    }
    let epoch = EPOCH.load(Ordering::SeqCst);
    check()?;
    let ok = json!({"ok":true});
    if req.op == "pair-cancel" {
        let pair = {
            let mut state = STATE.lock().map_err(|_| invalid())?;
            if state.as_ref().is_some_and(|p| p.root != root) {
                return Err(invalid());
            }
            EPOCH.fetch_add(1, Ordering::SeqCst);
            state.take()
        };
        if let Some(pair) = pair {
            if let Some(remote) = &pair.remote {
                let _ = pair.drive.pairing_delete(remote);
            }
        } else if !root.try_exists()? && crate::oauth::mobile::client().is_some() {
            crate::oauth::mobile::clear();
        }
        return Ok(ok);
    }
    if matches!(req.op, "pair-begin" | "pair-join" | "pair-list") {
        if root.try_exists()? {
            return Err(invalid());
        }
        let token = if crate::oauth::mobile::client().is_some() {
            let slot = format!("pair-{}", label(root.as_os_str().as_encoded_bytes()));
            if req.op == "pair-begin" {
                return Ok(
                    json!({"ok":true,"url":crate::oauth::mobile::begin(slot,client,check)?}),
                );
            }
            crate::oauth::mobile::finish(&slot, client, req.data.ok_or_else(invalid)?, check)?;
            let access = crate::oauth::mobile::access(&slot)?;
            crate::oauth::mobile::clear();
            access
        } else if req.op != "pair-begin" && req.data.is_none() {
            crate::oauth::authorize_once(client, check)?
        } else {
            return Err(invalid());
        };
        let drive = Drive::new(&token);
        if req.op == "pair-list" {
            drive.permission_id().map_err(transport)?;
            check()?;
            let vaults = drive.vaults().map_err(transport)?;
            return catalog(root, drive, vaults, epoch, check);
        }
        return join(root, drive, epoch, check);
    }
    let mut pair = take(root)?;
    let active = guard(pair.started, epoch, check);
    active()?;
    let waiting = json!({"ok":true,"waiting":true});
    let result = match (req.op, &pair.step) {
        ("pair-invite", Step::Catalog(_)) if req.data.is_none() => {
            return join(root, pair.drive, epoch, &active);
        }
        ("pair-select", Step::Catalog(ids)) => {
            let id = req.data.ok_or_else(invalid)?;
            if !ids.iter().any(|candidate| candidate == id) || root.try_exists()? {
                return Err(invalid());
            }
            let mut vault = [0; 16];
            for (byte, digits) in vault.iter_mut().zip(id.as_bytes().as_chunks::<2>().0) {
                *byte = u8::from_str_radix(std::str::from_utf8(digits).map_err(|_| invalid())?, 16)
                    .map_err(|_| invalid())?;
            }
            pair.drive = pair.drive.for_vault(&vault);
            let header = Repository::drive_header(&pair.drive, &vault, &active)?;
            pair.step = Step::Selected(header);
            json!({"ok":true,"ready":true})
        }
        ("pair-check", Step::Offered(_, _, secret)) => {
            let replies = pair
                .drive
                .pairing_get(&label(PublicKey::from(secret).as_bytes()), &active)
                .map_err(transport)?;
            if let Some(bytes) = replies.first() {
                let Step::Offered(repo, token, secret) = pair.step else {
                    unreachable!()
                };
                let channel = Channel::new(
                    secret,
                    bytes.as_slice().try_into().map_err(|_| invalid())?,
                    true,
                    pair.drive.permission_id().map_err(transport)?,
                )?;
                let result = json!({"ok":true,"code":channel.code});
                pair.step = Step::Confirm(repo, token, channel);
                result
            } else {
                waiting
            }
        }
        ("pair-send", Step::Confirm(repo, token, channel)) => {
            Repository::check_identity(root, base)?;
            let data = repo.pairing_package(&repo.pairing_drive(token), &active)?;
            pair.drive
                .pairing_put(&channel.label, &channel.seal(&data)?, &active)
                .map_err(transport)?;
            if let Some(remote) = &pair.remote {
                let _ = pair.drive.pairing_delete(remote);
            }
            return Ok(ok);
        }
        ("pair-receive", Step::Waiting(channel)) => {
            let messages = pair
                .drive
                .pairing_get(&channel.label, &active)
                .map_err(transport)?;
            if let Some(data) = messages.first() {
                let package = channel.open(data)?;
                Repository::pairing_mode(&package)?;
                pair.step = Step::Ready(package);
                json!({"ok":true,"ready":true})
            } else {
                waiting
            }
        }
        _ => return Err(invalid()),
    };
    save(pair, epoch, check)?;
    Ok(result)
}

fn take(root: &Path) -> io::Result<Pair> {
    let mut state = STATE.lock().map_err(|_| invalid())?;
    if state.as_ref().is_none_or(|p| p.root != root) {
        return Err(invalid());
    }
    state.take().ok_or_else(invalid)
}
fn guard(
    started: Instant,
    epoch: u64,
    check: &impl Fn() -> io::Result<()>,
) -> impl Fn() -> io::Result<()> + '_ {
    move || {
        check()?;
        if EPOCH.load(Ordering::SeqCst) != epoch || started.elapsed() >= TTL {
            return Err(invalid());
        }
        Ok(())
    }
}
// Selection and invitation expire, but a consumed grant may take longer to download.
fn begin_transfer(
    started: Instant,
    epoch: u64,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<impl Fn() -> io::Result<()> + '_> {
    guard(started, epoch, check)()?;
    Ok(move || {
        check()?;
        if EPOCH.load(Ordering::SeqCst) != epoch {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    })
}
pub(super) fn finish(
    root: &Path,
    base: &Path,
    rp: &str,
    adapter: &mut dyn Authenticator,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Repository> {
    let epoch = EPOCH.load(Ordering::SeqCst);
    let pair = take(root)?;
    let active = begin_transfer(pair.started, epoch, check)?;
    match pair.step {
        Step::Selected(header) => {
            Repository::accept_drive(root, base, &header, pair.drive, rp, adapter, &active)
        }
        Step::Ready(package) => {
            if let Some(remote) = &pair.remote {
                let _ = pair.drive.pairing_delete(remote);
            }
            Repository::accept_pairing(root, base, &package, pair.drive, rp, adapter, &active)
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transfer_requires_fresh_selection_and_remains_revocable() -> io::Result<()> {
        let _serial = CLIENT_STATE_TEST.lock().unwrap();
        let epoch = EPOCH.load(Ordering::SeqCst);
        let cancelled = std::cell::Cell::new(false);
        let check = || {
            if cancelled.get() {
                Err(invalid())
            } else {
                Ok(())
            }
        };
        assert!(begin_transfer(Instant::now() - TTL, epoch, &check).is_err());
        let active = begin_transfer(Instant::now(), epoch, &check)?;
        active()?;
        cancelled.set(true);
        assert!(active().is_err());
        cancelled.set(false);
        lock_session();
        assert_eq!(active().unwrap_err().kind(), io::ErrorKind::Interrupted);
        Ok(())
    }

    #[test]
    fn catalog_selection_is_bound_to_account_session_and_destination() -> io::Result<()> {
        let _serial = CLIENT_STATE_TEST.lock().unwrap();
        lock_session();
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("new");
        let check = || Ok(());
        let id = "ab".repeat(16);
        let list = || {
            catalog(
                &root,
                Drive::offline(),
                vec![id.clone()],
                EPOCH.load(Ordering::SeqCst),
                &check,
            )
        };
        assert_eq!(list()?["vaults"], json!([id]));
        let request = serde_json::from_str(
            r#"{"op":"pair-select","data":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#,
        )?;
        assert!(operate(&root, &request, tmp.path(), "test", &check).is_err());
        assert!(take(&root).is_err());
        list()?;
        assert!(mode(&root).is_err());
        assert!(take(tmp.path()).is_err());
        lock_session();
        assert!(take(&root).is_err());
        assert!(!root.exists());
        Ok(())
    }

    #[test]
    fn join_is_bound_to_the_destination_and_revoked_on_lock() -> io::Result<()> {
        let _serial = CLIENT_STATE_TEST.lock().unwrap();
        lock_session();
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().join("new");
        let check = || Ok(());
        let drive = Drive::offline();
        let secret = StaticSecret::from(random::<32>()?);
        let public = PublicKey::from(&secret);
        let mut bytes = now()?.to_be_bytes().to_vec();
        bytes.extend(public.as_bytes());
        drive
            .pairing_put("offer", &bytes, &check)
            .map_err(transport)?;
        let epoch = EPOCH.load(Ordering::SeqCst);
        let result = join(&root, drive, epoch, &check)?;
        assert!(take(tmp.path()).is_err());
        let pair = take(&root)?;
        let replies = pair
            .drive
            .pairing_get(&label(public.as_bytes()), &check)
            .map_err(transport)?;
        let sender = Channel::new(
            secret,
            replies[0].as_slice().try_into().unwrap(),
            true,
            "fixture",
        )?;
        assert_eq!(result["code"], sender.code);
        save(pair, epoch, &check)?;
        let request = serde_json::from_str(r#"{"op":"pair-receive"}"#)?;
        assert_eq!(
            operate(&root, &request, tmp.path(), "test", &check)?["waiting"],
            true
        );
        assert!(mode(&root).is_err());
        assert!(guard(Instant::now() - TTL, epoch, &check)().is_err());
        lock_session();
        assert!(take(&root).is_err());
        assert!(guard(Instant::now(), epoch, &check)().is_err());
        assert!(!root.exists());
        Ok(())
    }
}

#[cfg(test)]
mod drive_journey;
