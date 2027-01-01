//! Native JSON requests with real vaults and isolated Unix diagnostic storage.
#![cfg(unix)]

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    io::{self, Write},
    path::Path,
    sync::Mutex,
};
use vault_core::{
    client::{self, Custody, HardwareHost},
    diagnostics,
    keys::{PrfMode, Secret, VerifiedPrf},
    repository::Authenticator,
};
use zeroize::Zeroizing;

// Session handles and the diagnostic directory are process-wide.
static CLIENT: Mutex<()> = Mutex::new(());

fn call(root: &Path, request: Value) -> io::Result<Value> {
    let trace = diagnostics::Request::new("client");
    let result = client::client(root, &serde_json::to_vec(&request)?);
    trace.finish(&result);
    result
}

fn head(list: &Value) -> Value {
    let mut heads = list["versions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|v| v["head"] == true);
    let id = heads.next().unwrap()["snapshot"].clone();
    assert!(id.is_string() && heads.next().is_none());
    id
}

#[test]
fn edit_restore_and_reopen_offline() -> io::Result<()> {
    let _guard = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    diagnostics::configure(&dir.join("logs"));
    let root = dir.join("vault");
    let run = |req| call(&root, req);
    let secret = run(json!({"op":"init"}))?["secret"].clone();
    assert!(run(json!({"op":"unlock","secret":"00".repeat(32)})).is_err());
    let unlocked = run(json!({"op":"unlock","secret":secret}))?;
    let session = &unlocked["session"];
    let list = || run(json!({"op":"list","session":session,"auto_scrub":true}));
    assert_eq!(list()?["maintenance"], "blocked");
    assert!(call(&dir.join("other"), json!({"op":"list","session":session})).is_err());
    let source = dir.join("private.txt");
    fs::write(&source, b"original")?;
    run(json!({"op":"import","session":session,"path":source}))?;
    let original = head(&list()?);
    let document = |snapshot: &Value| {
        run(json!({"op":"document","session":session,"snapshot":snapshot,"name":"private.txt"}))
    };
    assert_eq!(document(&original)?["data"], STANDARD.encode("original"));
    let edit = json!({"op":"replace","session":session,"snapshot":original,"name":"private.txt","data":STANDARD.encode("edit")});
    run(edit.clone())?;
    assert!(run(edit).is_err());
    let edited = head(&list()?);
    assert_eq!(document(&edited)?["data"], STANDARD.encode("edit"));
    fs::write(&source, b"from disk")?;
    run(
        json!({"op":"replace","session":session,"snapshot":edited,"name":"private.txt","path":source}),
    )?;
    let disk = head(&list()?);
    assert_eq!(document(&disk)?["data"], STANDARD.encode("from disk"));
    run(
        json!({"op":"move","session":session,"snapshot":disk,"name":"private.txt","data":"renamed.txt"}),
    )?;
    let moved = head(&list()?);
    run(json!({"op":"delete","session":session,"snapshot":moved,"name":"renamed.txt"}))?;
    let deleted = head(&list()?);
    assert!(run(
        json!({"op":"document","session":session,"snapshot":deleted,"name":"renamed.txt"})
    )
    .is_err());
    run(json!({"op":"restore-version","session":session,"snapshot":original,"heads":[deleted]}))?;
    let restored = head(&list()?);
    assert_ne!(restored, original);
    assert_eq!(document(&restored)?["data"], STANDARD.encode("original"));
    let verified = run(json!({"op":"verify","session":session,"snapshot":restored}))?;
    assert!(verified["verifiedBytes"].as_u64().unwrap() >= 8);
    let inventory = dir.join("inventory");
    let pin =
        run(json!({"op":"inventory","session":session,"snapshot":restored,"path":inventory}))?;
    assert!(pin["pin"].is_string() && inventory.is_file());
    let protected =
        run(json!({"op":"protect","session":session,"snapshot":restored,"percent":20}))?;
    assert!(protected["layouts"].as_u64().unwrap() > 0);
    assert_eq!(
        run(json!({"op":"scrub","session":session}))?["layouts"],
        protected["layouts"]
    );
    assert!(run(json!({"op":"review","session":session}))?["review"].is_object());
    let backup = dir.join("backup");
    run(json!({"op":"backup","session":session,"path":backup}))?;
    client::lock_session();
    assert!(list().is_err());
    let offline = call(
        &backup,
        json!({"op":"unlock","secret":secret,"offline_restore":true}),
    )?;
    assert_eq!(head(&offline), restored);
    let handle = &offline["session"];
    assert!(call(&backup, json!({"op":"list","session":handle})).is_err());
    assert!(call(&backup,json!({"op":"delete","snapshot":restored,"name":"private.txt","session":handle,"offline_restore":true})).is_err());
    call(
        &backup,
        json!({"op":"scrub","session":handle,"offline_restore":true}),
    )?;
    let out = dir.join("out.txt");
    let export = |path: &Path| {
        call(
            &backup,
            json!({"op":"export","session":handle,"offline_restore":true,"snapshot":restored,"name":"private.txt","path":path}),
        )
    };
    assert!(export(&backup.join("leak")).is_err());
    assert!(export(&source).is_err());
    assert_eq!(fs::read(source)?, b"from disk");
    export(&out)?;
    assert_eq!(fs::read(out)?, b"original");
    client::lock_session();
    let report = diagnostics::read();
    for sensitive in [
        secret.as_str().unwrap(),
        session.as_str().unwrap(),
        "private.txt",
        "original",
    ] {
        assert!(!report.contains(sensitive));
    }
    assert!(report.contains("success") && report.contains("failure"));
    Ok(())
}

#[derive(Default)]
struct MemoryStore(RefCell<HashMap<String, Zeroizing<Vec<u8>>>>);
impl Custody for MemoryStore {
    fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
        self.0
            .borrow()
            .get(name)
            .cloned()
            .ok_or(io::ErrorKind::NotFound.into())
    }
    fn save(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        self.0
            .borrow_mut()
            .insert(name.into(), Zeroizing::new(bytes.to_vec()));
        Ok(())
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.0.borrow_mut().remove(name);
        Ok(())
    }
}

struct Key(u8, PrfMode);
impl Authenticator for Key {
    fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let id = if exclude.is_empty() { 1 } else { 2 };
        Ok((vec![id], vec![id]))
    }
    fn select(&mut self, key: &[u8]) -> io::Result<()> {
        self.0 = key[0];
        Ok(())
    }
}
impl VerifiedPrf for Key {
    fn mode(&self) -> PrfMode {
        self.1
    }
    fn evaluate(
        &mut self,
        _: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        assert_eq!(id, [self.0]);
        Ok(Secret::new(*blake3::keyed_hash(salt, id).as_bytes()))
    }
}

#[test]
fn owner_drills_offline_backup_and_grants_peer_access() -> io::Result<()> {
    let _guard = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    diagnostics::configure(&dir.join("logs"));
    let root = dir.join("owner");
    let pins = dir.join("pins");
    let store = MemoryStore::default();
    let send = |req: Value, ac: bool| {
        client::dispatch_with_settings(
            &root,
            &serde_json::to_vec(&req)?,
            HardwareHost {
                direct: Some(&mut Key(0, PrfMode::Ctap2HmacSecret)),
                webauthn: None,
                custody: Some(&store),
                drive_custody: None,
            },
            &pins,
            || Ok(()),
            ac,
        )
    };
    let run = |req| send(req, true);
    assert_eq!(
        run(json!({"op":"get-config"}))?["enrollment_available"],
        true
    );
    run(json!({"op":"init","hardware":"hardware-only","defer_backup":true}))?;
    let list = || run(json!({"op":"list","hardware":"primary"}));
    assert_eq!(list()?["needsBackupKey"], true);
    run(json!({"op":"add-backup-key","hardware":"primary"}))?;
    assert_eq!(list()?["needsDrill"], true);
    let copy = dir.join("offline");
    run(json!({"op":"backup","hardware":"primary","path":copy}))?;
    run(json!({"op":"drill","hardware":"backup","path":copy}))?;
    assert_eq!(list()?["needsDrill"], false);
    let prepared = run(json!({"op":"add-recovery-key","hardware":"primary"}))?;
    let mut confirm = json!({"op":"confirm-recovery-key","hardware":"primary","secret":prepared["secret"],"header":prepared["header"],"proof":prepared["proof"]});
    let proof = confirm["proof"].take();
    confirm["proof"] = json!(STANDARD.encode([0; 32]));
    assert!(run(confirm.clone()).is_err());
    assert_eq!(list()?["hasRecoveryKey"], false);
    confirm["proof"] = proof;
    run(confirm)?;
    assert_eq!(list()?["needsDrill"], true);
    let updated = dir.join("updated");
    run(json!({"op":"backup","hardware":"primary","path":updated}))?;
    run(json!({"op":"drill","hardware":"backup","path":updated}))?;
    let owner = run(json!({"op":"unlock","hardware":"primary"}))?;
    assert_eq!(owner["hasRecoveryKey"], true);
    let session = &owner["session"];
    let header = &owner["header"];
    assert!(run(json!({"op":"backup","session":session,"path":dir.join("denied")})).is_err());
    run(
        json!({"op":"capture","session":session,"name":"peer.txt","data":STANDARD.encode("shared")}),
    )?;
    let maintain = json!({"op":"list","session":session,"header":header,"auto_scrub":true});
    let on_battery = send(maintain.clone(), false)?;
    assert_eq!(on_battery["maintenance"], "battery");
    assert_eq!(run(maintain.clone())?["maintenance"], "scrubbed");
    assert_eq!(run(maintain)?["maintenance"], "current");
    let snapshot = head(&on_battery);
    client::lock_session();
    let recovered = run(json!({"op":"list","secret":prepared["secret"]}))?;
    assert_eq!(recovered["recoveryOnly"], true);
    assert_eq!(head(&recovered), snapshot);
    let peer = MemoryStore::default();
    let request = |req: Value| {
        client::dispatch_host(
            &root,
            &serde_json::to_vec(&req)?,
            None,
            None,
            Some(&peer),
            || Ok(()),
        )
    };
    let ask = json!({"op":"peer-request","header":header});
    let pending = request(ask.clone())?;
    assert_eq!(pending, request(ask)?);
    let mut approve = json!({"op":"approve","hardware":"primary","header":header,"name":"00".repeat(32),"data":pending["request"]});
    assert!(run(approve.clone()).is_err());
    approve["name"] = pending["code"].clone();
    let grant = run(approve)?;
    let mut files =
        json!({"op":"peer-list","header":header,"snapshot":snapshot,"data":grant["grant"]});
    assert_eq!(request(files.clone())?["files"][0]["name"], "peer.txt");
    let out = dir.join("peer.txt");
    files["op"] = json!("peer-export");
    files["name"] = json!("peer.txt");
    files["path"] = json!(out);
    request(files.clone())?;
    assert_eq!(fs::read(&out)?, b"shared");
    let rotated = dir.join("rotated");
    let rotate = |expected: &Value| {
        run(
            json!({"op":"rotate","hardware":"primary","header":expected,"snapshot":snapshot,"path":rotated}),
        )
    };
    assert!(rotate(&json!("00".repeat(32))).is_err());
    assert!(!rotated.exists());
    let next = rotate(header)?;
    let data = call(
        &rotated,
        json!({"op":"document","secret":prepared["secret"],"snapshot":next["snapshot"],"name":"peer.txt"}),
    )?;
    assert_eq!(data["data"], STANDARD.encode("shared"));
    peer.remove(&format!("peer-{}", header.as_str().unwrap()))?;
    files["path"] = json!(dir.join("denied"));
    assert!(request(files).is_err());
    assert!(!dir.join("denied").exists());
    Ok(())
}

#[test]
fn invalid_or_cancelled_requests_leave_the_head_and_destination_untouched() -> io::Result<()> {
    let _guard = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    let logs = dir.join("logs");
    diagnostics::configure(&logs);
    let root = dir.join("vault");
    let run = |req| call(&root, req);
    assert!(client::client(&root, b"{").is_err());
    assert!(call(Path::new("relative"), json!({"op":"init"})).is_err());
    let secret = run(json!({"op":"init"}))?["secret"].clone();
    run(json!({"op":"capture","name":"note","secret":secret,"data":STANDARD.encode("private")}))?;
    let unlocked = run(json!({"op":"unlock","secret":secret}))?;
    let session = &unlocked["session"];
    let snapshot = head(&unlocked);
    for request in [
        json!({"op":"unknown-private-name","session":session}),
        json!({"op":"init","secret":secret}),
        json!({"op":"unlock","session":session}),
        json!({"op":"list","secret":secret,"session":session}),
        json!({"op":"list","session":session,"manual":true}),
        json!({"op":"list","session":session,"defer_backup":true}),
        json!({"op":"pair-finish","secret":secret}),
        json!({"op":"peer-request","session":session}),
        json!({"op":"replica-tick","session":session}),
        json!({"op":"enroll-copy","secret":secret}),
        json!({"op":"rotate","secret":secret}),
        json!({"op":"approve","secret":secret}),
        json!({"op":"drill","hardware":"primary"}),
        json!({"op":"add-backup-key","hardware":"backup"}),
        json!({"op":"add-recovery-key","hardware":"backup"}),
        json!({"op":"restore-drive","session":session}),
        json!({"op":"import","session":session,"path":"relative"}),
        json!({"op":"import","session":session,"path":dir}),
        json!({"op":"capture","session":session,"name":"note","data":"!"}),
        json!({"op":"replace","session":session,"name":"note","snapshot":snapshot,"path":dir,"data":""}),
        json!({"op":"replace","session":session,"name":"note","snapshot":snapshot}),
        json!({"op":"restore-version","session":session,"snapshot":snapshot,"heads":[]}),
        json!({"op":"resolve","session":session,"snapshot":snapshot,"heads":["bad-id"]}),
    ] {
        let op = request["op"].clone();
        assert!(run(request).is_err(), "unexpected success for {op}");
    }
    let out = dir.join("cancelled");
    let request = serde_json::to_vec(
        &json!({"op":"export","session":session,"name":"note","snapshot":snapshot,"path":out}),
    )?;
    let checks = std::cell::Cell::new(0);
    let result = client::dispatch_guarded(&root, &request, None, None, || {
        checks.set(checks.get() + 1);
        if checks.get() == 2 {
            client::lock_session();
        }
        Ok(())
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
    assert!(!out.exists());
    assert_eq!(head(&run(json!({"op":"list","secret":secret}))?), snapshot);
    let log = logs.join("events.jsonl");
    let mut file = fs::OpenOptions::new().append(true).open(&log)?;
    writeln!(file, "untrusted data")?;
    let mut forged: Value = serde_json::from_str(diagnostics::read().lines().next().unwrap())?;
    forged["stage"] = json!("unknown-private-name");
    writeln!(file, "{forged}")?;
    file.set_len(256 * 1024 - 1)?;
    writeln!(file)?;
    drop(file);
    diagnostics::event("client", "success", Some(42));
    let report = diagnostics::read();
    assert!(report.contains("\"code\":42") && report.contains("failure"));
    assert!(!report.contains("untrusted data") && !report.contains("unknown-private-name"));
    diagnostics::clear();
    assert!(diagnostics::read().is_empty());
    std::os::unix::fs::symlink(&out, &log)?;
    diagnostics::event("client", "success", None);
    assert!(!out.exists());
    Ok(())
}

#[test]
fn legacy_settings_enable_unlock_only_for_valid_relying_parties() -> io::Result<()> {
    let _guard = CLIENT.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path().canonicalize()?;
    diagnostics::configure(&dir.join("logs"));
    let store = MemoryStore::default();
    let root = dir.join("vault");
    let pins = dir.join("pins");
    client::dispatch(
        &root,
        br#"{"op":"init","hardware":"hardware-only"}"#,
        Some(("vault.test", &mut Key(0, PrfMode::WebAuthn))),
        Some(&pins),
    )?;
    let run = |req: &[u8]| {
        client::dispatch_with_settings(
            &root,
            req,
            HardwareHost {
                direct: None,
                webauthn: Some(&mut Key(0, PrfMode::WebAuthn)),
                custody: Some(&store),
                drive_custody: None,
            },
            &pins,
            || Ok(()),
            true,
        )
    };
    let config = || run(br#"{"op":"get-config"}"#);
    let reopen = || run(br#"{"op":"list","hardware":"primary"}"#);
    assert_eq!(config()?["hardware_available"], false);
    assert!(reopen().is_err());
    for rp in [
        "",
        "localhost",
        "a..test",
        "-vault.test",
        "vault-.test",
        "vault.TEST",
        "vault.123",
        "vault.test",
    ] {
        store.save(
            "app-settings-v1",
            &serde_json::to_vec(&json!({"rp":rp,"client_id":"retired"}))?,
        )?;
        assert_eq!(client::configured(&store), rp == "vault.test");
        if rp.is_empty() || rp == "vault.test" {
            let settings = config()?;
            assert_eq!(settings["hardware_available"], !rp.is_empty());
            assert_eq!(settings["enrollment_available"], false);
        } else {
            assert!(config().is_err());
        }
    }
    assert_eq!(reopen()?["needsDrill"], true);
    Ok(())
}
