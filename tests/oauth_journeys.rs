#![cfg(all(feature = "integration-fixtures", not(target_arch = "wasm32")))]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::digest::{digest, SHA256};
use serde_json::{json, Value};
use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    io::{self, ErrorKind, Read, Write},
    net::TcpStream,
    path::PathBuf,
    rc::Rc,
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};
use url::{form_urlencoded, Url};
use vault_core::{
    client,
    oauth::{
        self,
        fixtures::{with_provider, Provider},
        Error,
    },
};

const ID: &str = "123-offline.apps.googleusercontent.com";
const PLAY: &str = "android:org.cryptofile.cryptofile";
const SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const INTERRUPTED: ErrorKind = ErrorKind::Interrupted;
type Fields = HashMap<String, String>;

fn tokens() -> Value {
    json!({"access_token":"access+1", "refresh_token":"refresh+1", "expires_in":3600,"token_type":"Bearer","scope":SCOPE})
}

fn consent(url: &str) -> Fields {
    let url = Url::parse(url).unwrap();
    assert_eq!(
        &url[..url::Position::AfterPath],
        "https://accounts.google.com/o/oauth2/v2/auth"
    );
    let fields: Fields = url.query_pairs().into_owned().collect();
    assert_eq!(fields["client_id"], ID);
    assert_eq!(fields["response_type"], "code");
    assert_eq!(fields["scope"], SCOPE);
    assert_eq!(fields["prompt"], "consent");
    assert_eq!(fields["code_challenge_method"], "S256");
    for key in ["state", "code_challenge"] {
        assert_eq!(URL_SAFE_NO_PAD.decode(&fields[key]).unwrap().len(), 32);
    }
    assert!(!fields.contains_key("code_verifier"));
    fields
}

#[derive(Default)]
enum Browser {
    #[default]
    Allow,
    Deny,
    Unavailable,
    Wait,
    InvalidThenAllow,
}

#[derive(Default)]
struct Google {
    mobile: Option<&'static str>,
    browser: Browser,
    request: RefCell<Option<Fields>>,
    callback: RefCell<Option<thread::JoinHandle<()>>>,
    response: RefCell<Option<(u16, String)>>,
    posts: Cell<usize>,
    lock_on_post: Cell<bool>,
}

impl Google {
    fn respond(&self, status: u16, body: impl ToString) {
        self.response.replace(Some((status, body.to_string())));
    }
    fn join(&self) {
        if let Some(handle) = self.callback.take() {
            handle.join().unwrap();
        }
    }
}

impl Provider for Google {
    fn mobile_client(&self) -> Option<&'static str> {
        self.mobile
    }
    fn open(&self, url: &str) -> Result<(), Error> {
        assert!(self.mobile.is_none());
        let fields = consent(url);
        assert_eq!(fields["access_type"], "offline");
        let redirect = Url::parse(&fields["redirect_uri"]).unwrap();
        assert_eq!(redirect.scheme(), "http");
        assert_eq!(redirect.host_str(), Some("127.0.0.1"));
        assert_eq!(redirect.path(), "/");
        let host = format!("127.0.0.1:{}", redirect.port().unwrap());
        let state = fields["state"].clone();
        self.request.replace(Some(fields));
        match self.browser {
            Browser::Unavailable => return Err(Error::Browser),
            Browser::Wait => return Ok(()),
            _ => (),
        }
        let deny = matches!(self.browser, Browser::Deny);
        let invalid = matches!(self.browser, Browser::InvalidThenAllow);
        self.callback.replace(Some(thread::spawn(move || {
            let send = |query: &str, headers: &str, status: &str| {
                let mut socket = TcpStream::connect(&host).unwrap();
                if invalid && status == "HTTP/1.1 200" {
                    // Let the listener accept the valid callback before any bytes arrive.
                    thread::sleep(Duration::from_millis(150));
                }
                socket
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                write!(socket, "GET /?{query} HTTP/1.1\r\n{headers}\r\n\r\n").unwrap();
                let mut reply = String::new();
                socket.read_to_string(&mut reply).unwrap();
                assert!(reply.starts_with(status));
                assert!(reply.contains("Cache-Control: no-store"));
                assert!(reply.contains("Referrer-Policy: no-referrer"));
                assert!(!reply.contains(&state));
            };
            let header = format!("Host: {host}");
            let good = format!("state={state}&code=a%2Bb%3Dc");
            if invalid {
                for bad in [
                    "Host: other.invalid".into(),
                    format!("{header}\r\n{header}"),
                    "Accept: */*".into(),
                    "broken".into(),
                ] {
                    send(&good, &bad, "HTTP/1.1 400");
                }
                for bad in [
                    "state=other&code=x".into(),
                    format!("{good}&state={state}"),
                    format!("{good}&code=x"),
                    format!("{good}&error=denied"),
                    format!("{good}#fragment"),
                    format!("state={state}&code=%00"),
                    format!("state={state}"),
                ] {
                    send(&bad, &header, "HTTP/1.1 400");
                }
            }
            if deny {
                send(
                    &format!("state={state}&error=access_denied"),
                    &header,
                    "HTTP/1.1 400",
                );
            } else {
                send(&good, &header, "HTTP/1.1 200");
            }
        })));
        Ok(())
    }
    fn post(&self, endpoint: &str, form: &[u8]) -> Result<ureq::http::Response<ureq::Body>, Error> {
        self.posts.set(self.posts.get() + 1);
        let fields: Fields = form_urlencoded::parse(form).into_owned().collect();
        if endpoint == TOKEN {
            assert_eq!(fields["client_id"], ID);
            assert!(!fields.contains_key("client_secret"));
            match fields["grant_type"].as_str() {
                "authorization_code" => {
                    let consent = self.request.take().unwrap();
                    assert_eq!(fields["redirect_uri"], consent["redirect_uri"]);
                    assert_eq!(fields["code"], "a+b=c");
                    let challenge = digest(&SHA256, fields["code_verifier"].as_bytes());
                    assert_eq!(
                        URL_SAFE_NO_PAD.encode(challenge.as_ref()),
                        consent["code_challenge"]
                    );
                }
                "refresh_token" => assert_eq!(fields["refresh_token"], "refresh+1"),
                _ => panic!("unexpected grant"),
            }
        } else {
            assert_eq!(endpoint, "https://oauth2.googleapis.com/revoke");
            assert_eq!(fields.len(), 1);
            assert_eq!(fields["token"], "refresh+1");
        }
        if self.lock_on_post.replace(false) {
            client::lock_session();
        }
        let (status, body) = self.response.take().expect("unexpected provider request");
        Ok(ureq::http::Response::builder()
            .status(status)
            .body(ureq::Body::builder().data(body))
            .unwrap())
    }
}

fn desktop(browser: Browser, run: impl FnOnce(&Google)) {
    let google = Rc::new(Google {
        browser,
        ..Default::default()
    });
    with_provider(google.clone(), || run(&google));
    google.join();
}

fn connect() -> io::Result<zeroize::Zeroizing<String>> {
    let start = Instant::now();
    oauth::connect(ID, || {
        if start.elapsed() > Duration::from_secs(8) {
            Err(ErrorKind::TimedOut.into())
        } else {
            Ok(())
        }
    })
}

#[test]
fn desktop_recovers_from_unrelated_callbacks_then_refreshes_and_revokes() {
    desktop(Browser::InvalidThenAllow, |google| {
        google.respond(200, tokens());
        let refresh = connect().unwrap();
        assert_eq!(&*refresh, "refresh+1");
        google.respond(
            200,
            json!({"token_type":"bearer","access_token":"next","expires_in":100}),
        );
        assert_eq!(&*oauth::refresh(ID, &refresh).unwrap(), "next");
        google.respond(200, "");
        oauth::disconnect(&refresh).unwrap();
        assert_eq!(google.posts.get(), 3);
    });
}

#[test]
fn desktop_rejects_invalid_configuration_before_launch_or_post() {
    desktop(Browser::Allow, |google| {
        for id in ["", "invalid", "bad.id.apps.googleusercontent.com"] {
            assert_eq!(
                oauth::connect(id, || Ok(())).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(
                oauth::refresh(id, "refresh+1").unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
        }
        for token in ["", "space here", "\n", &"x".repeat(8193)] {
            assert_eq!(
                oauth::refresh(ID, token).unwrap_err().kind(),
                ErrorKind::InvalidInput
            );
            assert_eq!(oauth::disconnect(token), Err(Error::Configuration));
        }
        assert!(google.request.borrow().is_none());
        assert_eq!(google.posts.get(), 0);
    });
}

#[test]
fn desktop_distinguishes_denied_browser_failure_and_cancellation() {
    desktop(Browser::Deny, |_| {
        assert_eq!(connect().unwrap_err().kind(), ErrorKind::ConnectionRefused)
    });
    desktop(Browser::Unavailable, |_| {
        assert_eq!(connect().unwrap_err().kind(), ErrorKind::Other)
    });
    desktop(Browser::Wait, |google| {
        let cancel = || Err(io::Error::new(INTERRUPTED, "host cancelled"));
        assert_eq!(oauth::connect(ID, cancel).unwrap_err().kind(), INTERRUPTED);
        assert!(google.request.borrow().is_none());
        let result = oauth::connect(ID, || {
            if google.request.borrow().is_some() {
                cancel()
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err().to_string(), "host cancelled");
        assert_eq!(google.posts.get(), 0);
    });
    desktop(Browser::Allow, |google| {
        google.respond(200, tokens());
        let start = Instant::now();
        let result = oauth::connect(ID, || {
            if google.posts.get() > 0 || start.elapsed() > Duration::from_secs(8) {
                Err(INTERRUPTED.into())
            } else {
                Ok(())
            }
        });
        assert_eq!(result.unwrap_err().kind(), INTERRUPTED);
        assert_eq!(google.posts.get(), 1);
    });
}

#[test]
fn desktop_requires_refresh_scope_and_bounded_responses() {
    desktop(Browser::Allow, |google| {
        for (key, value) in [
            ("scope", Value::Null),
            ("refresh_token", Value::Null),
            ("access_token", json!("")),
            ("token_type", json!("Basic")),
            ("expires_in", json!(0)),
            ("expires_in", json!(u64::MAX)),
        ] {
            let mut response = tokens();
            response[key] = value;
            google.respond(200, response);
            assert_eq!(connect().unwrap_err().kind(), ErrorKind::InvalidData);
            google.join();
        }
        google.respond(200, "x".repeat(65537));
        assert_eq!(
            oauth::refresh(ID, "refresh+1").unwrap_err().kind(),
            ErrorKind::Other
        );
        google.respond(200, "not json");
        assert_eq!(
            oauth::refresh(ID, "refresh+1").unwrap_err().kind(),
            ErrorKind::InvalidData
        );
    });
}

#[test]
fn grant_rejection_is_distinct_from_provider_outage() {
    desktop(Browser::Allow, |google| {
        for reason in [
            "invalid_client",
            "invalid_grant",
            "invalid_request",
            "unauthorized_client",
            "invalid_scope",
            "untrusted detail",
        ] {
            google.respond(400, json!({"error":reason}));
            let err = oauth::refresh(ID, "refresh+1").unwrap_err();
            assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
            assert!(!err.to_string().contains(reason));
        }
        for status in [429, 500, 503] {
            google.respond(status, "x".repeat(4097));
            assert_eq!(oauth::disconnect("refresh+1"), Err(Error::Transport));
        }
        google.respond(302, "");
        assert_eq!(oauth::disconnect("refresh+1"), Err(Error::Rejected));
    });
}

// The client deliberately shares one mobile session across all vaults.
static MOBILE: Mutex<()> = Mutex::new(());
fn mobile(id: &'static str, run: impl FnOnce(&Google, &Vault)) {
    let _guard = MOBILE.lock().unwrap_or_else(|e| e.into_inner());
    client::lock_session();
    let dir = tempfile::tempdir().unwrap();
    let google = Rc::new(Google {
        mobile: Some(id),
        ..Default::default()
    });
    with_provider(google.clone(), || {
        let vault = Vault::new(dir.path().join("vault"));
        run(&google, &vault);
    });
    client::lock_session();
}

struct Vault {
    root: PathBuf,
    secret: Value,
}
impl Vault {
    fn new(root: PathBuf) -> Self {
        let mut result = client::client(&root, br#"{"op":"init"}"#).unwrap();
        Self {
            root,
            secret: result["secret"].take(),
        }
    }
    fn call(&self, op: &str, path: Option<&str>) -> io::Result<Value> {
        let request = json!({"op":op,"secret":self.secret,"path":path});
        client::client(&self.root, &serde_json::to_vec(&request)?)
    }
    fn begin(&self, google: &Google) -> String {
        let result = self.call("begin-drive", None).unwrap();
        let fields = consent(result["url"].as_str().unwrap());
        assert_eq!(
            fields["redirect_uri"],
            "com.googleusercontent.apps.123-offline:/oauth2redirect"
        );
        assert!(!fields.contains_key("access_type"));
        let callback = format!(
            "{}?state={}&code=a%2Bb%3Dc",
            fields["redirect_uri"], fields["state"]
        );
        google.request.replace(Some(fields));
        callback
    }
    fn finish(&self, callback: &str) -> io::Result<()> {
        assert_eq!(self.call("finish-drive", Some(callback))?["ok"], true);
        Ok(())
    }
    fn expect_access(&self, connected: bool) {
        let request = json!({"op":"check-drive","secret":self.secret,"snapshot":"00".repeat(32)});
        // Allow opening the vault, then cancel after token lookup, before Drive I/O.
        let opened = Cell::new(false);
        let error = client::dispatch_guarded(
            &self.root,
            &serde_json::to_vec(&request).unwrap(),
            None,
            None,
            || {
                if opened.replace(true) {
                    Err(INTERRUPTED.into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert_eq!(
            error.kind(),
            if connected {
                INTERRUPTED
            } else {
                ErrorKind::PermissionDenied
            }
        );
    }
}

#[test]
fn ios_exchange_is_bound_to_vault_and_cleared_by_disconnect_or_lock() {
    mobile(ID, |google, vault| {
        let other = Vault::new(vault.root.with_file_name("other"));
        let callback = vault.begin(google);
        assert_eq!(
            other.finish(&callback).unwrap_err().kind(),
            ErrorKind::Other
        );
        google.respond(200, tokens());
        vault.finish(&callback).unwrap();
        vault.expect_access(true);
        other.expect_access(false);
        assert_eq!(
            vault.finish(&callback).unwrap_err().kind(),
            ErrorKind::Other
        );
        vault.call("disconnect-drive", None).unwrap();
        vault.expect_access(false);
        let callback = vault.begin(google);
        let mut session = tokens();
        session["refresh_token"] = Value::Null;
        google.respond(200, session);
        vault.finish(&callback).unwrap();
        vault.expect_access(true);
        client::lock_session();
        vault.expect_access(false);
        assert_eq!(google.posts.get(), 2);
    });
}

#[test]
fn ios_rejects_misdirected_stale_and_denied_callbacks_before_exchange() {
    mobile(ID, |google, vault| {
        let first = vault.begin(google);
        let next = vault.begin(google);
        assert_ne!(first, next);
        assert_eq!(
            vault.finish(&first).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        assert_eq!(vault.finish(&next).unwrap_err().kind(), ErrorKind::Other);
        for suffix in [
            "",
            "?state=unknown&code=1",
            "?code=1",
            &format!("?{}", "x".repeat(8192)),
        ] {
            let callback = vault.begin(google);
            let (redirect, _) = callback.split_once('?').unwrap();
            assert_eq!(
                vault
                    .finish(&format!("{redirect}{suffix}"))
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
        let callback = vault
            .begin(google)
            .replace(":/oauth2redirect", "://oauth2redirect");
        assert_eq!(
            vault.finish(&callback).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        let denied = vault
            .begin(google)
            .replace("code=a%2Bb%3Dc", "error=access_denied");
        assert_eq!(
            vault.finish(&denied).unwrap_err().kind(),
            ErrorKind::PermissionDenied
        );
        let pending = vault.begin(google);
        client::lock_session();
        assert_eq!(vault.finish(&pending).unwrap_err().kind(), ErrorKind::Other);
        vault.expect_access(false);
        assert_eq!(google.posts.get(), 0);
    });
}

#[test]
fn ios_discards_wrong_scope_and_tokens_received_after_lock() {
    mobile(ID, |google, vault| {
        let callback = vault.begin(google);
        let mut broad = tokens();
        broad["scope"] = json!("https://www.googleapis.com/auth/drive");
        google.respond(200, broad);
        assert_eq!(
            vault.finish(&callback).unwrap_err().kind(),
            ErrorKind::InvalidData
        );
        vault.expect_access(false);
        let callback = vault.begin(google);
        google.lock_on_post.set(true);
        google.respond(200, tokens());
        assert_eq!(
            vault.finish(&callback).unwrap_err().kind(),
            ErrorKind::Other
        );
        vault.expect_access(false);
        assert_eq!(google.posts.get(), 2);
    });
}

#[test]
fn android_accepts_only_play_bearers_for_pending_vault() {
    mobile(PLAY, |google, vault| {
        let other = Vault::new(vault.root.with_file_name("other"));
        assert_eq!(
            vault.call("begin-drive", None).unwrap()["url"],
            "google-drive-file"
        );
        for invalid in ["", "a b", "code?state=1", "scheme:token", "token#fragment"] {
            assert_eq!(vault.finish(invalid).unwrap_err().kind(), ErrorKind::Other);
        }
        assert_eq!(
            other.finish("play-token").unwrap_err().kind(),
            ErrorKind::Other
        );
        vault.expect_access(false);
        vault.finish("play-token").unwrap();
        vault.expect_access(true);
        other.expect_access(false);
        assert_eq!(vault.finish("replay").unwrap_err().kind(), ErrorKind::Other);
        vault.call("disconnect-drive", None).unwrap();
        vault.expect_access(false);
        vault.call("begin-drive", None).unwrap();
        client::lock_session();
        assert_eq!(vault.finish("late").unwrap_err().kind(), ErrorKind::Other);
        assert_eq!(google.posts.get(), 0);
    });
}
