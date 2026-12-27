//! Software test fixture only. No platform calls or real credentials.
use std::io;
use vault_core::{
    client::{client, hardware_client},
    keys::{PrfMode, Secret, VerifiedPrf, CTAP2_RP_ID},
    repository::{Authenticator, Repository},
};
#[derive(Default)]
struct Fixture {
    selected: u8,
    challenges: Vec<[u8; 32]>,
    unstable: bool,
    unavailable: bool,
    duplicate: bool,
    direct: bool,
    passkey: bool,
}
impl Authenticator for Fixture {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        if self.direct {
            assert_eq!(rp, CTAP2_RP_ID);
            if !exclude.is_empty() {
                assert_eq!(exclude, [1]);
            }
        }
        let i = if exclude.is_empty() || self.duplicate {
            1
        } else {
            2
        };
        Ok((vec![i], vec![i]))
    }
    fn select(&mut self, key: &[u8]) -> io::Result<()> {
        self.selected = key[0];
        Ok(())
    }
}
impl VerifiedPrf for Fixture {
    fn mode(&self) -> PrfMode {
        if self.direct {
            PrfMode::Ctap2HmacSecret
        } else if self.passkey {
            PrfMode::Passkey
        } else {
            PrfMode::WebAuthn
        }
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        challenge: &[u8; 32],
    ) -> io::Result<Secret> {
        if self.direct {
            assert_eq!(rp, CTAP2_RP_ID);
        }
        if self.unavailable {
            return Err(io::ErrorKind::Unsupported.into());
        }
        assert!(!self.challenges.contains(challenge));
        self.challenges.push(*challenge);
        if id != [self.selected] {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut result = Secret::new(*salt);
        result[0] ^= self.selected;
        if self.unstable {
            result[1] ^= self.challenges.len() as u8;
        }
        Ok(result)
    }
}
const RP: &str = "vault.example";
#[test]
fn independent_slots_backup_and_legacy() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let mut f = Fixture::default();
    let secret = Repository::create_hardware(&root, RP, &mut f, true)?.unwrap();
    assert_eq!(f.challenges.len(), 5);
    let primary = Repository::open_hardware(&root, RP, &mut f, false)?;
    assert_eq!(f.selected, 2);
    assert!(primary.import("sample", b"blocked").is_err());
    let drill = tmp.path().join("offline");
    primary.backup(&drill)?;
    assert!(Repository::drill(&root, &root, RP, &mut f).is_err());
    Repository::drill(&root, &drill, RP, &mut f)?;
    let recovery = Repository::open(&root, &secret)?;
    assert_eq!(
        recovery.import("x", b"blocked").unwrap_err().kind(),
        io::ErrorKind::PermissionDenied
    );
    let id = primary.import("sample", b"test")?;
    let layouts = primary.protect(id, 20)?;
    let dest = tmp.path().join("copy");
    primary.backup(&dest)?;
    let backup = Repository::open_hardware(&dest, RP, &mut f, true)?;
    assert_eq!(f.selected, 1);
    assert_eq!(backup.restore(id, "sample")?, b"test");
    assert_eq!(backup.layouts()?, layouts);
    assert_eq!(backup.scrub()?, (1, 1));
    let (objects, bytes) = backup.coverage(id)?;
    assert_eq!(objects, 3);
    assert!(bytes > 4);
    let repair = vault_core::Store::open(tmp.path().join("repaired"))?;
    backup.repair(&repair, layouts[0])?;
    assert_eq!(
        Repository::open(&dest, &secret)?.restore(id, "sample")?,
        b"test"
    );
    assert!(Repository::open(&dest, &[0; 32]).is_err());
    assert!(Repository::open_hardware(&root, "wrong.example", &mut f, false).is_err());
    f.unavailable = true;
    assert!(Repository::open_hardware(&root, RP, &mut f, false).is_err());
    let legacy = tmp.path().join("legacy");
    let old = Repository::create(&legacy)?;
    assert!(Repository::open_hardware(&legacy, RP, &mut f, false).is_err());
    assert!(Repository::create_hardware(&legacy, RP, &mut f, true).is_err());
    Repository::open(&legacy, &old)?;
    Ok(())
}
#[test]
fn hardware_only_never_falls_back() -> io::Result<()> {
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let init = br#"{"op":"init","hardware":"hardware-only"}"#;
    assert!(client(&root, init).is_err());
    for mut f in [
        Fixture {
            unstable: true,
            ..Default::default()
        },
        Fixture {
            duplicate: true,
            ..Default::default()
        },
        Fixture {
            unavailable: true,
            ..Default::default()
        },
    ] {
        assert!(hardware_client(&root, init, RP, &mut f).is_err());
        assert!(!root.exists());
    }
    let mut f = Fixture::default();
    let result = hardware_client(&root, init, RP, &mut f)?;
    assert!(result["secret"].is_null());
    assert_eq!(f.challenges.len(), 4);
    assert!(Repository::open(&root, &[0; 32]).is_err());
    let list = br#"{"op":"list","hardware":"primary"}"#;
    assert!(client(&root, list).is_err());
    hardware_client(&root, list, RP, &mut f)?;
    assert!(hardware_client(
        &root,
        br#"{"op":"list","hardware":"primary","secret":"invalid"}"#,
        RP,
        &mut f
    )
    .is_err());
    std::fs::write(root.join("header-v1"), b"invalid")?;
    assert!(hardware_client(&root, list, RP, &mut f).is_err());
    Ok(())
}
#[test]
fn lost_or_replaced_checkpoint_blocks_access() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("root");
    let base = dir.path().join("trusted");
    let secret = Repository::create(&root)?;
    Repository::initialize_checkpoint(&root, &base)?;
    let repo = Repository::open(&root, &secret)?.checked(&base)?;
    let id = repo.import("sample", b"one")?;
    let next = repo.import("sample", b"two")?;
    let marker = root
        .join("refs")
        .join(format!("{}.ref", vault_core::repository::hex(next)));
    std::fs::remove_file(&marker)?;
    assert!(repo.history(&[]).is_err());
    assert!(repo.import("other", b"wrong branch").is_err());
    assert!(repo.backup(&dir.path().join("backup")).is_err());
    assert!(repo.enqueue(id).is_err());
    assert!(Repository::open(&root, &secret)?.checked(&base).is_err());
    std::fs::write(marker, [])?;
    let pin = std::fs::read_dir(&base)?.next().unwrap()?.path();
    std::fs::remove_file(pin)?;
    assert!(Repository::open(&root, &secret)?.checked(&base).is_err());
    assert!(Repository::initialize_checkpoint(&root, &base).is_err());
    Ok(())
}
#[test]
fn windows_dispatch_requires_checkpoint_or_explicit_read_only_restore() -> io::Result<()> {
    use vault_core::client::dispatch;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let copy = tmp.path().join("copy");
    let mut f = Fixture::default();
    let mut run = |path: &std::path::Path, input: &[u8]| {
        dispatch(path, input, Some((RP, &mut f)), Some(&base))
    };
    run(&root, br#"{"op":"init","hardware":"hardware-only"}"#)?;
    let list = br#"{"op":"list","hardware":"primary"}"#;
    assert_eq!(run(&root, list)?["needsDrill"], true);
    let req = |op: &str, role: &str| {
        serde_json::to_vec(&serde_json::json!({"op":op,"hardware":role,"path":copy})).unwrap()
    };
    run(&root, &req("backup", "primary"))?;
    assert!(run(&copy, list).is_err());
    run(
        &copy,
        br#"{"op":"list","hardware":"backup","offline_restore":true}"#,
    )?;
    assert!(run(
        &copy,
        br#"{"op":"capture","name":"x","data":"YQ==","hardware":"backup","offline_restore":true}"#
    )
    .is_err());
    let drill = copy.join("drill-v2");
    let bytes = std::fs::read(&drill)?;
    std::fs::write(&drill, [0; 32])?;
    assert!(run(&root, &req("drill", "backup")).is_err());
    std::fs::write(&drill, bytes)?;
    run(&root, &req("drill", "backup"))?;
    assert_eq!(run(&root, list)?["needsDrill"], false);
    run(
        &root,
        br#"{"op":"capture","name":"x","data":"YQ==","hardware":"primary"}"#,
    )?;
    let original = run(&root, list)?["versions"][0]["snapshot"].clone();
    let delete = serde_json::to_vec(
        &serde_json::json!({"op":"delete","hardware":"primary","snapshot":original,"name":"x"}),
    )?;
    run(&root, &delete)?;
    assert!(run(&root, &delete).is_err());
    let deleted = run(&root, list)?["versions"][0].clone();
    assert_eq!(deleted["files"], serde_json::json!([]));
    let restore = serde_json::to_vec(
        &serde_json::json!({"op":"restore-version","hardware":"primary","snapshot":original,"heads":[deleted["snapshot"]]}),
    )?;
    run(&root, &restore)?;
    assert!(run(&root, &restore).is_err());
    let history = run(&root, list)?;
    assert_eq!(history["versions"].as_array().unwrap().len(), 3);
    assert_eq!(history["versions"][0]["files"][0]["name"], "x");
    let second = tmp.path().join("second-pc");
    run(
        &root,
        &serde_json::to_vec(
            &serde_json::json!({"op":"backup","hardware":"primary","path":second}),
        )?,
    )?;
    let header = blake3::hash(&std::fs::read(second.join("header-v2"))?)
        .to_hex()
        .to_string();
    let enroll = |snapshot: &serde_json::Value| {
        serde_json::to_vec(
            &serde_json::json!({"op":"enroll-copy","hardware":"primary","header":header,"snapshot":snapshot}),
        )
    };
    assert!(run(&second, &enroll(&original)?).is_err());
    let setup = enroll(&history["versions"][0]["snapshot"])?;
    run(&second, &setup)?;
    assert!(run(&second, &setup).is_err());
    assert_eq!(run(&second, list)?["needsDrill"], true);
    std::fs::remove_file(
        std::fs::read_dir(root.join("refs"))?
            .next()
            .unwrap()?
            .path(),
    )?;
    assert!(run(&root, list).is_err());
    let other = tmp.path().join("other");
    let old = Repository::create(&other)?;
    std::fs::remove_file(root.join("header-v2"))?;
    std::fs::copy(other.join("header-v1"), root.join("header-v1"))?;
    let legacy = serde_json::to_vec(
        &serde_json::json!({"op":"list","secret":vault_core::repository::hex(vault_core::ObjectId(*old))}),
    )?;
    assert!(run(&root, &legacy).is_err());
    Ok(())
}

#[test]
fn post_write_scrub_requires_power_and_the_reviewed_owner() -> io::Result<()> {
    use vault_core::client::dispatch_host_with_power;
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("owner");
    let pins = dir.path().join("pins");
    let copy = dir.path().join("backup");
    let mut f = Fixture::default();
    Repository::create_hardware(&root, RP, &mut f, false)?;
    Repository::initialize_checkpoint(&root, &pins)?;
    let repo = Repository::open_hardware(&root, RP, &mut f, false)?.checked(&pins)?;
    repo.backup(&copy)?;
    Repository::drill(&root, &copy, RP, &mut f)?;
    repo.import("memo", b"local")?;
    let hash = blake3::hash(&std::fs::read(root.join("header-v2"))?).to_hex();
    let mut run = |power, pin: &str| {
        let input = serde_json::to_vec(
            &serde_json::json!({"op":"list","hardware":"primary","auto_scrub":true,"header":pin}),
        )?;
        dispatch_host_with_power(
            &root,
            &input,
            Some((RP, &mut f)),
            Some(&pins),
            None,
            || Ok(()),
            power,
        )
    };
    assert_eq!(run(true, "wrong")?["maintenance"], "blocked");
    assert_eq!(run(false, &hash)?["maintenance"], "battery");
    assert_eq!(run(true, &hash)?["maintenance"], "scrubbed");
    assert_eq!(run(true, &hash)?["maintenance"], "current");
    Ok(())
}

#[test]
fn direct_slots_reopen_across_hosts_and_require_a_distinct_backup() -> io::Result<()> {
    assert_eq!(CTAP2_RP_ID, "com.manorit.cryptofile");
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let mut first = Fixture {
        direct: true,
        duplicate: true,
        ..Default::default()
    };
    assert!(Repository::create_hardware(&root, CTAP2_RP_ID, &mut first, false).is_err());
    assert!(!root.exists());
    first.duplicate = false;
    Repository::create_hardware(&root, CTAP2_RP_ID, &mut first, false)?;
    let mut other = Fixture {
        direct: true,
        ..Default::default()
    };
    let primary = Repository::open_hardware(&root, CTAP2_RP_ID, &mut other, false)?;
    assert_eq!(other.selected, 2);
    let copy = tmp.path().join("drill");
    primary.backup(&copy)?;
    Repository::drill(&root, &copy, CTAP2_RP_ID, &mut other)?;
    assert_eq!(other.selected, 1);
    assert!(!primary.needs_drill()?);
    assert!(Repository::open_hardware(&root, CTAP2_RP_ID, &mut Fixture::default(), false).is_err());
    Ok(())
}

#[test]
fn passkey_dispatch_is_explicit_and_mode_bound() -> io::Result<()> {
    use vault_core::client::{dispatch_host_with_power, dispatch_with_passkeys, HardwareHost};
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("passkey");
    let pins = tmp.path().join("pins");
    let mut direct = Fixture {
        direct: true,
        ..Default::default()
    };
    let mut passkey = Fixture {
        passkey: true,
        ..Default::default()
    };
    let config = br#"{"op":"get-config"}"#;
    let init = br#"{"op":"init","hardware":"passkey-only"}"#;
    let list = br#"{"op":"list","hardware":"primary"}"#;
    fn host(direct: Option<&mut dyn Authenticator>) -> HardwareHost<'_> {
        HardwareHost {
            direct,
            webauthn: None,
            custody: None,
            drive_custody: None,
        }
    }
    let result = dispatch_with_passkeys(
        &root,
        config,
        host(None),
        &pins,
        || Ok(()),
        false,
        Some((RP, &mut passkey)),
    )?;
    assert_eq!(result["passkey_available"], true);
    assert_eq!(result["hardware_available"], false);
    assert_eq!(result["enrollment_available"], false);
    let localhost = dispatch_with_passkeys(
        &root,
        config,
        host(None),
        &pins,
        || Ok(()),
        false,
        Some(("localhost", &mut passkey)),
    )?;
    assert_eq!(localhost["passkey_available"], true);
    assert!(dispatch_with_passkeys(
        &root,
        init,
        host(Some(&mut direct)),
        &pins,
        || Ok(()),
        false,
        None
    )
    .is_err());
    assert!(dispatch_with_passkeys(
        &root,
        init,
        host(None),
        &pins,
        || Ok(()),
        false,
        Some((RP, &mut direct))
    )
    .is_err());
    assert!(dispatch_with_passkeys(
        &root,
        init,
        host(None),
        &pins,
        || Ok(()),
        false,
        Some(("invalid rp", &mut passkey))
    )
    .is_err());
    assert!(dispatch_host_with_power(
        &root,
        init,
        Some((RP, &mut direct)),
        None,
        None,
        || Ok(()),
        false
    )
    .is_err());
    assert!(dispatch_host_with_power(
        &root,
        br#"{"op":"init","hardware":"hardware-only"}"#,
        Some((RP, &mut passkey)),
        None,
        None,
        || Ok(()),
        false
    )
    .is_err());
    dispatch_with_passkeys(
        &root,
        init,
        host(Some(&mut direct)),
        &pins,
        || Ok(()),
        false,
        Some((RP, &mut passkey)),
    )?;
    assert!(dispatch_with_passkeys(
        &root,
        list,
        host(Some(&mut direct)),
        &pins,
        || Ok(()),
        false,
        None
    )
    .is_err());
    assert!(dispatch_with_passkeys(
        &root,
        list,
        host(None),
        &pins,
        || Ok(()),
        false,
        Some((RP, &mut direct))
    )
    .is_err());
    dispatch_with_passkeys(
        &root,
        list,
        host(Some(&mut direct)),
        &pins,
        || Ok(()),
        false,
        Some((RP, &mut passkey)),
    )?;
    let recovery_root = tmp.path().join("recovery");
    let recovery_pins = tmp.path().join("recovery-pins");
    let recovery = dispatch_with_passkeys(
        &recovery_root,
        br#"{"op":"init","hardware":"passkey-with-recovery"}"#,
        host(None),
        &recovery_pins,
        || Ok(()),
        false,
        Some(("localhost", &mut passkey)),
    )?;
    assert!(recovery["secret"].is_string());
    dispatch_with_passkeys(
        &recovery_root,
        list,
        host(None),
        &recovery_pins,
        || Ok(()),
        false,
        Some(("localhost", &mut passkey)),
    )?;
    dispatch_with_passkeys(
        &recovery_root,
        br#"{"op":"list","hardware":"backup"}"#,
        host(None),
        &recovery_pins,
        || Ok(()),
        false,
        Some(("localhost", &mut passkey)),
    )?;
    let deferred = tmp.path().join("deferred");
    let mut send = |request: &[u8]| {
        dispatch_with_passkeys(
            &deferred,
            request,
            host(Some(&mut direct)),
            &pins,
            || Ok(()),
            false,
            Some((RP, &mut passkey)),
        )
    };
    send(br#"{"op":"init","hardware":"passkey-only","defer_backup":true}"#)?;
    assert_eq!(send(list)?["needsBackupKey"], true);
    send(br#"{"op":"add-backup-key","hardware":"primary"}"#)?;
    assert_eq!(
        send(br#"{"op":"list","hardware":"backup"}"#)?["needsDrill"],
        true
    );
    let prepared = send(br#"{"op":"add-recovery-key","hardware":"primary"}"#)?;
    let confirmation = serde_json::to_vec(&serde_json::json!({
        "op":"confirm-recovery-key", "hardware":"primary", "secret":prepared["secret"],
        "header":prepared["header"], "proof":prepared["proof"]
    }))?;
    send(&confirmation)?;
    assert_eq!(send(list)?["can_add_recovery"], false);
    assert!(direct.challenges.is_empty());
    let old = tmp.path().join("direct");
    let oldpins = tmp.path().join("oldpins");
    dispatch_with_passkeys(
        &old,
        br#"{"op":"init","hardware":"hardware-only"}"#,
        host(Some(&mut direct)),
        &oldpins,
        || Ok(()),
        false,
        Some((RP, &mut passkey)),
    )?;
    dispatch_with_passkeys(
        &old,
        list,
        host(Some(&mut direct)),
        &oldpins,
        || Ok(()),
        false,
        Some((RP, &mut passkey)),
    )?;
    assert!(dispatch_with_passkeys(
        &old,
        list,
        host(None),
        &oldpins,
        || Ok(()),
        false,
        Some((RP, &mut passkey))
    )
    .is_err());
    Ok(())
}

#[test]
fn deferred_backup_preserves_files_recovery_and_checkpoint() -> io::Result<()> {
    use vault_core::client::dispatch;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let copy = tmp.path().join("copy");
    let mut f = Fixture {
        direct: true,
        ..Default::default()
    };
    let run =
        |f: &mut Fixture, input: &[u8]| dispatch(&root, input, Some((CTAP2_RP_ID, f)), Some(&base));
    let init = br#"{"op":"init","hardware":"with-recovery","defer_backup":true}"#;
    let result = run(&mut f, init)?;
    let recovery = vault_core::client::key(result["secret"].as_str().unwrap())?;
    let list = br#"{"op":"list","hardware":"primary"}"#;
    let backup = br#"{"op":"list","hardware":"backup"}"#;
    let add = br#"{"op":"add-backup-key","hardware":"primary"}"#;
    let capture = br#"{"op":"capture","name":"x","data":"YQ==","hardware":"primary"}"#;
    assert!(run(&mut f, backup).is_err());
    let state = run(&mut f, list)?;
    assert_eq!(state["needsBackupKey"], true);
    assert_eq!(state["hasRecoveryKey"], true);
    assert_eq!(state["needsDrill"], false);
    run(&mut f, capture)?;
    let versions = run(&mut f, list)?["versions"].clone();
    let header = root.join("header-v2");
    let before = std::fs::read(&header)?;
    let pin = std::fs::read_dir(&base)?.next().unwrap()?.path();
    let mut intent: serde_json::Value = serde_json::from_slice(&std::fs::read(&pin)?)?;
    f.duplicate = true;
    assert!(run(&mut f, add).is_err());
    f.duplicate = false;
    assert_eq!(std::fs::read(&header)?, before);
    assert!(run(&mut f, br#"{"op":"add-backup-key","hardware":"backup"}"#).is_err());
    run(&mut f, add)?;
    assert!(run(&mut f, add).is_err());
    // Simulate a crash after replacing the header but before finalizing its pin.
    let committed: serde_json::Value = serde_json::from_slice(&std::fs::read(&pin)?)?;
    intent["enrollment"] = committed["header"].clone();
    std::fs::write(&pin, serde_json::to_vec(&intent)?)?;
    let state = run(&mut f, backup)?;
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&pin)?)?,
        committed
    );
    assert_eq!(state["versions"], versions);
    assert_eq!(state["needsDrill"], true);
    assert!(run(&mut f, capture).is_err());
    let id = vault_core::repository::parse_id(versions[0]["snapshot"].as_str().unwrap())?;
    assert_eq!(Repository::open(&root, &recovery)?.restore(id, "x")?, b"a");
    Repository::open_hardware(&root, CTAP2_RP_ID, &mut f, false)?.backup(&copy)?;
    Repository::drill(&root, &copy, CTAP2_RP_ID, &mut f)?;
    run(&mut f, capture)?;
    std::fs::write(header, before)?;
    assert!(run(&mut f, list).is_err());
    Ok(())
}

#[test]
fn later_recovery_requires_confirmation_and_preserves_vault() -> io::Result<()> {
    use vault_core::client::dispatch;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let mut f = Fixture {
        direct: true,
        ..Default::default()
    };
    let run =
        |f: &mut Fixture, input: &[u8]| dispatch(&root, input, Some((CTAP2_RP_ID, f)), Some(&base));
    run(
        &mut f,
        br#"{"op":"init","hardware":"hardware-only","defer_backup":true}"#,
    )?;
    run(
        &mut f,
        br#"{"op":"capture","name":"x","data":"YQ==","hardware":"primary"}"#,
    )?;
    let list = br#"{"op":"list","hardware":"primary"}"#;
    let state = run(&mut f, list)?;
    assert_eq!(state["can_add_recovery"], true);
    assert_eq!(state["hasRecoveryKey"], false);
    let versions = state["versions"].clone();
    let original = std::fs::read(root.join("header-v2"))?;
    let prepare = br#"{"op":"add-recovery-key","hardware":"primary"}"#;
    let abandoned = run(&mut f, prepare)?;
    assert_eq!(std::fs::read(root.join("header-v2"))?, original);
    let next = run(&mut f, prepare)?;
    assert_ne!(abandoned["secret"], next["secret"]);
    let request = |secret: &serde_json::Value,
                   header: &serde_json::Value,
                   proof: &serde_json::Value| {
        serde_json::to_vec(&serde_json::json!({"op":"confirm-recovery-key", "hardware":"primary", "secret":secret, "header":header, "proof":proof})).unwrap()
    };
    assert!(run(
        &mut f,
        &request(&abandoned["secret"], &next["header"], &next["proof"])
    )
    .is_err());
    assert!(run(
        &mut f,
        &request(
            &next["secret"],
            &serde_json::json!("00".repeat(32)),
            &next["proof"]
        )
    )
    .is_err());
    assert_eq!(std::fs::read(root.join("header-v2"))?, original);
    let confirm = request(&next["secret"], &next["header"], &next["proof"]);
    let pin = std::fs::read_dir(&base)?.next().unwrap()?.path();
    let saved_pin = std::fs::read(&pin)?;
    let mut pending: serde_json::Value = serde_json::from_slice(&saved_pin)?;
    pending["pending"] = true.into();
    std::fs::write(&pin, serde_json::to_vec(&pending)?)?;
    assert!(run(&mut f, &confirm).is_err());
    assert_eq!(std::fs::read(root.join("header-v2"))?, original);
    std::fs::write(&pin, saved_pin)?;
    assert!(run(&mut f, br#"{"op":"add-recovery-key","hardware":"backup"}"#).is_err());
    assert!(run(
        &mut f,
        br#"{"op":"add-recovery-key","hardware":"primary","offline_restore":true}"#
    )
    .is_err());
    run(&mut f, &confirm)?;
    assert!(run(&mut f, &confirm).is_err());
    assert!(run(&mut f, prepare).is_err());
    let state = run(&mut f, list)?;
    assert_eq!(state["can_add_recovery"], false);
    assert_eq!(state["hasRecoveryKey"], true);
    assert_eq!(state["versions"], versions);
    assert_eq!(state["needsBackupKey"], true);
    let secret = vault_core::client::key(next["secret"].as_str().unwrap())?;
    let id = vault_core::repository::parse_id(versions[0]["snapshot"].as_str().unwrap())?;
    assert_eq!(Repository::open(&root, &secret)?.restore(id, "x")?, b"a");
    Ok(())
}

#[test]
fn recovery_confirmation_rejects_changed_header() -> io::Result<()> {
    use vault_core::client::dispatch;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let mut f = Fixture {
        direct: true,
        ..Default::default()
    };
    let run =
        |f: &mut Fixture, input: &[u8]| dispatch(&root, input, Some((CTAP2_RP_ID, f)), Some(&base));
    run(
        &mut f,
        br#"{"op":"init","hardware":"hardware-only","defer_backup":true}"#,
    )?;
    let prepared = run(&mut f, br#"{"op":"add-recovery-key","hardware":"primary"}"#)?;
    run(&mut f, br#"{"op":"add-backup-key","hardware":"primary"}"#)?;
    let before = std::fs::read(root.join("header-v2"))?;
    let confirm = serde_json::to_vec(&serde_json::json!({
        "op":"confirm-recovery-key", "hardware":"primary", "secret":prepared["secret"],
        "header":prepared["header"], "proof":prepared["proof"]
    }))?;
    assert!(run(&mut f, &confirm).is_err());
    assert_eq!(std::fs::read(root.join("header-v2"))?, before);
    assert_eq!(
        run(&mut f, br#"{"op":"list","hardware":"primary"}"#)?["can_add_recovery"],
        true
    );
    Ok(())
}

static ROUTINE_SESSION_TEST: std::sync::Mutex<()> = std::sync::Mutex::new(());
#[test]
fn routine_hardware_session_reuses_only_routine_keys() -> io::Result<()> {
    let _guard = ROUTINE_SESSION_TEST.lock().unwrap();
    use serde_json::json;
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let mut f = Fixture::default();
    Repository::create_hardware(&root, RP, &mut f, false)?;
    let offline = tmp.path().join("offline");
    Repository::open_hardware(&root, RP, &mut f, false)?.backup(&offline)?;
    Repository::drill(&root, &offline, RP, &mut f)?;
    let before = f.challenges.len();
    for role in ["primary", "backup"] {
        let response = hardware_client(
            &root,
            &serde_json::to_vec(&json!({"op":"unlock","hardware":role}))?,
            RP,
            &mut f,
        )?;
        let handle = response["session"].as_str().unwrap();
        assert_eq!(handle.len(), 64);
        let count = f.challenges.len();
        let request = |op| serde_json::to_vec(&json!({"op":op,"session":handle})).unwrap();
        client(
            &root,
            &serde_json::to_vec(
                &json!({"op":"capture","session":handle,"name":"note","data":"aGVsbG8="}),
            )?,
        )?;
        let listed = client(&root, &request("list"))?;
        let snapshot = &listed["versions"][0]["snapshot"];
        let document = client(
            &root,
            &serde_json::to_vec(
                &json!({"op":"document","session":handle,"snapshot":snapshot,"name":"note"}),
            )?,
        )?;
        assert_eq!(document["data"], "aGVsbG8=");
        assert_eq!(listed["recoveryOnly"], response["recoveryOnly"]);
        for op in [
            "start-replica",
            "approve",
            "rotate",
            "add-backup-key",
            "prepare-recovery-key",
            "inventory",
            "backup",
        ] {
            assert!(client(&root, &request(op)).is_err(), "{op}");
        }
        assert!(client(&tmp.path().join("other"), &request("list")).is_err());
        assert_eq!(f.challenges.len(), count);
        vault_core::client::lock_session();
        assert!(client(&root, &request("list")).is_err());
    }
    assert_eq!(f.challenges.len(), before + 2);
    let response = hardware_client(
        &root,
        br#"{"op":"unlock","hardware":"primary"}"#,
        RP,
        &mut f,
    )?;
    let request = serde_json::to_vec(&json!({"op":"list","session":response["session"]}))?;
    std::fs::write(root.join("header-v1"), b"replacement")?;
    assert!(client(&root, &request).is_err());
    Ok(())
}

#[test]
fn routine_session_rechecks_retained_trust_checkpoint() -> io::Result<()> {
    let _guard = ROUTINE_SESSION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let mut f = Fixture::default();
    Repository::create_hardware(&root, RP, &mut f, false)?;
    Repository::initialize_checkpoint(&root, &base)?;
    let response = vault_core::client::dispatch(
        &root,
        br#"{"op":"unlock","hardware":"primary"}"#,
        Some((RP, &mut f)),
        Some(&base),
    )?;
    let request =
        serde_json::to_vec(&serde_json::json!({"op":"list","session":response["session"]}))?;
    client(&root, &request)?;
    let pin = std::fs::read_dir(&base)?.next().unwrap()?.path();
    std::fs::remove_file(pin)?;
    assert!(client(&root, &request).is_err());
    Ok(())
}

#[test]
fn routine_session_preserves_opt_in_after_save_maintenance() -> io::Result<()> {
    use serde_json::json;
    use vault_core::client::{dispatch, dispatch_host_with_power};
    let _guard = ROUTINE_SESSION_TEST.lock().unwrap();
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let base = tmp.path().join("trusted");
    let mut f = Fixture::default();
    Repository::create_hardware(&root, RP, &mut f, false)?;
    let owner = Repository::open_hardware(&root, RP, &mut f, false)?;
    let offline = tmp.path().join("offline");
    owner.backup(&offline)?;
    Repository::drill(&root, &offline, RP, &mut f)?;
    Repository::initialize_checkpoint(&root, &base)?;
    owner.checked(&base)?.import("note", b"saved")?;
    let unlocked = dispatch(
        &root,
        br#"{"op":"unlock","hardware":"primary"}"#,
        Some((RP, &mut f)),
        Some(&base),
    )?;
    let header = blake3::hash(&std::fs::read(root.join("header-v2"))?)
        .to_hex()
        .to_string();
    let count = f.challenges.len();
    let run = |header: &str, ac, upload| {
        dispatch_host_with_power(
            &root,
            &serde_json::to_vec(&json!({
                "op":"list", "session":unlocked["session"], "header":header,
                "auto_scrub":true, "auto_upload":upload
            }))?,
            None,
            Some(&base),
            None,
            || Ok(()),
            ac,
        )
    };
    assert_eq!(run("wrong-header", true, false)?["maintenance"], "blocked");
    assert_eq!(run(&header, false, false)?["maintenance"], "battery");
    assert_eq!(run(&header, true, false)?["maintenance"], "scrubbed");
    assert_eq!(run(&header, true, false)?["maintenance"], "current");
    // Automatic maintenance cannot acquire a new Drive account/credential.
    assert_eq!(run(&header, true, true)?["maintenance"], "failed");
    assert_eq!(f.challenges.len(), count);
    let pin = base.join(
        blake3::hash(root.canonicalize()?.as_os_str().as_encoded_bytes())
            .to_hex()
            .as_str(),
    );
    std::fs::remove_file(pin)?;
    assert!(run(&header, true, false).is_err());
    Ok(())
}
