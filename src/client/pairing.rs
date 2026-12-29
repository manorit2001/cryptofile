//! Drive relays public keys and an encrypted invitation. The two screens authenticate the exchange.
use super::*;
use crate::{
    keys::{random, PrfMode, Secret},
    repository::Authenticator,
    sync::Drive,
};
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use x25519_dalek::{PublicKey, StaticSecret};

const TTL: Duration = Duration::from_secs(600);
static STATE: Mutex<Option<Pair>> = Mutex::new(None);
static EPOCH: AtomicU64 = AtomicU64::new(0);
struct Pair {
    root: PathBuf,
    started: Instant,
    drive: Drive,
    remote: String,
    step: Step,
}
enum Step {
    Offered(Box<Repository>, Zeroizing<String>, StaticSecret),
    Confirm(Box<Repository>, Zeroizing<String>, Channel),
    Waiting(Channel),
    Ready(Zeroizing<Vec<u8>>),
}
struct Channel {
    key: Secret,
    label: String,
    code: String,
}
fn label(public: &[u8]) -> String {
    blake3::hash(public).to_hex().to_string()
}
fn transport(error: crate::sync::Error) -> io::Error {
    match error {
        crate::sync::Error::Local(e) => e,
        _ => io::Error::other("Drive pairing failed"),
    }
}
impl Channel {
    fn new(secret: StaticSecret, peer: [u8; 32], owner: bool, account: &str) -> io::Result<Self> {
        let own = PublicKey::from(&secret).to_bytes();
        let shared = secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() || own == peer {
            return Err(invalid());
        }
        let (source, target) = if owner { (own, peer) } else { (peer, own) };
        let mut hash = blake3::Hasher::new_derive_key("cryptofile Drive pairing v1");
        hash.update(shared.as_bytes())
            .update(&source)
            .update(&target)
            .update(account.as_bytes());
        let mut output = hash.finalize_xof();
        let mut key = Zeroizing::new([0; 32]);
        output.fill(&mut *key);
        let mut comparison = [0; 12];
        output.fill(&mut comparison);
        let code = comparison
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| format!("{:02X}{:02X}", p[0], p[1]))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(Self {
            key,
            label: label(&target),
            code,
        })
    }
    fn seal(&self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = random::<24>()?;
        let mut data = nonce.to_vec();
        data.extend(
            XChaCha20Poly1305::new((&*self.key).into())
                .encrypt((&nonce).into(), bytes)
                .map_err(|_| invalid())?,
        );
        Ok(data)
    }
    fn open(&self, data: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let (nonce, body) = data.split_at_checked(24).ok_or_else(invalid)?;
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt(nonce.into(), body)
            .map(Zeroizing::new)
            .map_err(|_| invalid())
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
            remote,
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
        .find_map(|bytes| {
            let (date, key) = bytes.split_at_checked(8)?;
            let issued = u64::from_be_bytes(date.try_into().ok()?);
            (issued <= time.saturating_add(60) && time.saturating_sub(issued) < TTL.as_secs())
                .then(|| key.try_into().ok())
                .flatten()
        })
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
            remote,
            step: Step::Waiting(channel),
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
        step: Step::Ready(data),
        ..
    }) = state.as_ref()
    else {
        return Err(invalid());
    };
    if path != root || started.elapsed() >= TTL {
        return Err(invalid());
    }
    Repository::pairing_mode(data)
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
            let _ = pair.drive.pairing_delete(&pair.remote);
        } else if !root.try_exists()? && crate::oauth::mobile::client().is_some() {
            crate::oauth::mobile::clear();
        }
        return Ok(ok);
    }
    if matches!(req.op, "pair-begin" | "pair-join") {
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
        } else if req.op == "pair-join" && req.data.is_none() {
            crate::oauth::authorize_once(client, check)?
        } else {
            return Err(invalid());
        };
        return join(root, Drive::new(&token), epoch, check);
    }
    let mut pair = take(root)?;
    let active = guard(pair.started, epoch, check);
    active()?;
    let waiting = json!({"ok":true,"waiting":true});
    let result = match (req.op, &pair.step) {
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
            let _ = pair.drive.pairing_delete(&pair.remote);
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
pub(super) fn finish(
    root: &Path,
    base: &Path,
    rp: &str,
    adapter: &mut dyn Authenticator,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<Repository> {
    let epoch = EPOCH.load(Ordering::SeqCst);
    let pair = take(root)?;
    let Step::Ready(package) = pair.step else {
        return Err(invalid());
    };
    guard(pair.started, epoch, check)()?;
    let _ = pair.drive.pairing_delete(&pair.remote);
    // The invitation is consumed. Slow downloads still honor lock and cancellation.
    Repository::accept_pairing(root, base, &package, pair.drive, rp, adapter, &|| {
        check()?;
        if EPOCH.load(Ordering::SeqCst) != epoch {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invitation_requires_matching_devices_roles_and_account() -> io::Result<()> {
        let source = StaticSecret::from(random::<32>()?);
        let target = StaticSecret::from(random::<32>()?);
        let a = PublicKey::from(&source).to_bytes();
        let b = PublicKey::from(&target).to_bytes();
        let sender = Channel::new(source.clone(), b, true, "alice")?;
        let receiver = Channel::new(target.clone(), a, false, "alice")?;
        assert_eq!(sender.code, receiver.code);
        assert_eq!(sender.code.split_whitespace().count(), 6);
        assert_eq!(sender.label, receiver.label);
        let mut data = sender.seal(b"current checkpoint")?;
        assert_eq!(&**receiver.open(&data)?, b"current checkpoint");
        for other in [
            Channel::new(target.clone(), a, true, "alice")?,
            Channel::new(target, a, false, "bob")?,
            Channel::new(StaticSecret::from(random::<32>()?), a, false, "alice")?,
        ] {
            assert_ne!(sender.code, other.code);
            assert!(other.open(&data).is_err());
        }
        assert!(Channel::new(source.clone(), a, true, "alice").is_err());
        assert!(Channel::new(source, [0; 32], true, "alice").is_err());
        data[24] ^= 1;
        assert!(receiver.open(&data).is_err());
        assert!(receiver.open(&data[..23]).is_err());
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
