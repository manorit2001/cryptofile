//! Blocking Google desktop OAuth. The host owns browser launch and secure storage.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ring::digest::{digest, SHA256};
use serde::Deserialize;
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, TcpListener, TcpStream},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
use url::{form_urlencoded, Url};
use zeroize::Zeroizing;

pub(crate) mod mobile;

#[cfg(feature = "integration-fixtures")]
#[doc(hidden)]
pub mod fixtures {
    use super::*;
    use std::{cell::RefCell, rc::Rc};

    pub trait Provider {
        fn desktop_client(&self) -> Option<&'static str> {
            None
        }
        fn mobile_client(&self) -> Option<&'static str>;
        fn open(&self, url: &str) -> Result<(), Error>;
        fn post(
            &self,
            endpoint: &str,
            form: &[u8],
        ) -> Result<ureq::http::Response<ureq::Body>, Error>;
    }

    thread_local! {
        static PROVIDER: RefCell<Option<Rc<dyn Provider>>> = const { RefCell::new(None) };
    }

    pub(super) fn provider() -> Option<Rc<dyn Provider>> {
        PROVIDER.with_borrow(Clone::clone)
    }

    pub fn with_provider(provider: Rc<dyn Provider>, run: impl FnOnce()) {
        struct Restore(Option<Rc<dyn Provider>>);
        impl Drop for Restore {
            fn drop(&mut self) {
                PROVIDER.set(self.0.take());
            }
        }
        let _restore = Restore(PROVIDER.replace(Some(provider)));
        run();
    }
}

const SCOPE: &str = "https://www.googleapis.com/auth/drive.file";
const TOKEN: &str = "https://oauth2.googleapis.com/token";
const WAIT: Duration = Duration::from_secs(300);

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Random,
    Loopback,
    Browser,
    Cancelled,
    Timeout,
    InvalidCallback,
    Denied,
    Transport,
    Rejected,
    InvalidResponse,
}

#[derive(Clone, Copy)]
pub struct Config<'a> {
    pub client_id: &'a str,
}

// Mobile requires the native redirect flow; never send it through desktop loopback.
fn desktop_credentials() -> (Option<&'static str>, Option<&'static str>) {
    #[cfg(feature = "integration-fixtures")]
    if let Some(provider) = fixtures::provider() {
        return (provider.desktop_client(), None);
    }
    match std::env::consts::OS {
        "windows" => (
            option_env!("CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID"),
            option_env!("CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_SECRET"),
        ),
        "linux" => (
            option_env!("CRYPTOFILE_GOOGLE_LINUX_CLIENT_ID"),
            option_env!("CRYPTOFILE_GOOGLE_LINUX_CLIENT_SECRET"),
        ),
        "macos" => (
            option_env!("CRYPTOFILE_GOOGLE_MACOS_CLIENT_ID"),
            option_env!("CRYPTOFILE_GOOGLE_MACOS_CLIENT_SECRET"),
        ),
        _ => (None, None),
    }
}

pub(crate) fn desktop_client() -> Option<&'static str> {
    let (client_id, _) = desktop_credentials();
    let client_id = client_id?;
    Config { client_id }.validate().ok()?;
    Some(client_id)
}

fn valid(s: &str) -> bool {
    !s.is_empty() && s.len() <= 8192 && s.bytes().all(|b| b.is_ascii_graphic())
}

pub(crate) fn valid_refresh_token(token: &[u8]) -> bool {
    std::str::from_utf8(token).is_ok_and(valid)
}

impl Config<'_> {
    pub(crate) fn validate(self) -> Result<(), Error> {
        if self
            .client_id
            .strip_suffix(".apps.googleusercontent.com")
            .is_some_and(|prefix| {
                (1..=128).contains(&prefix.len())
                    && prefix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            Ok(())
        } else {
            Err(Error::Configuration)
        }
    }
}

pub struct Tokens {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    expires: Instant,
}

impl Tokens {
    /// Use with `crate::sync::Drive::new` while unexpired.
    pub fn access_token(&self) -> &str {
        &self.access
    }
    pub fn refresh_token(&self) -> &str {
        &self.refresh
    }
    pub fn expires_in(&self) -> Duration {
        self.expires.saturating_duration_since(Instant::now())
    }
}

fn random() -> Result<Zeroizing<String>, Error> {
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *bytes).map_err(|_| Error::Random)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_slice())))
}

fn authorize(client: &str, redirect: &str, state: &str, verifier: &str) -> Url {
    let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()).as_ref());
    let mut url = Url::parse("https://accounts.google.com/o/oauth2/v2/auth").unwrap();
    url.query_pairs_mut().extend_pairs([
        ("client_id", client),
        ("response_type", "code"),
        ("redirect_uri", redirect),
        ("scope", SCOPE),
        ("prompt", "consent"),
        ("state", state),
        ("code_challenge_method", "S256"),
        ("code_challenge", &challenge),
    ]);
    url
}

fn io_error(error: Error) -> io::Error {
    let outcome = match error {
        Error::Configuration => "configuration",
        Error::Random => "random",
        Error::Loopback => "loopback",
        Error::Browser => "browser",
        Error::Cancelled => "cancelled",
        Error::Timeout => "timeout",
        Error::InvalidCallback => "invalid_callback",
        Error::Denied => "denied",
        Error::Transport => "transport",
        Error::Rejected => "rejected",
        Error::InvalidResponse => "invalid_response",
    };
    crate::diagnostics::event("drive.authorization", outcome, None);
    let kind = match error {
        Error::Configuration => ErrorKind::InvalidInput,
        Error::Timeout => ErrorKind::TimedOut,
        Error::Denied => ErrorKind::PermissionDenied,
        Error::Rejected => ErrorKind::ConnectionRefused,
        Error::InvalidCallback | Error::InvalidResponse => ErrorKind::InvalidData,
        _ => ErrorKind::Other,
    };
    io::Error::new(kind, format!("OAuth: {error:?}"))
}

fn open_browser(url: &str) -> Result<(), Error> {
    #[cfg(feature = "integration-fixtures")]
    if let Some(provider) = fixtures::provider() {
        return provider.open(url);
    }
    #[cfg(target_os = "windows")]
    let mut command = {
        let root = std::env::var_os("SystemRoot").ok_or(Error::Browser)?;
        let mut c = Command::new(std::path::PathBuf::from(root).join("System32/rundll32.exe"));
        c.arg("url.dll,FileProtocolHandler");
        c
    };
    #[cfg(target_os = "macos")]
    let mut command = Command::new("open");
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    let mut command = Command::new("xdg-open");
    command
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Error::Browser)?;
    Ok(())
}

/// Run on a worker thread; `check` provides cooperative cancellation.
pub fn connect(
    client_id: &str,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Zeroizing<String>> {
    Ok(authorize_tokens(client_id, check)?.refresh)
}

pub(crate) fn authorize_once(
    client_id: &str,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Zeroizing<String>> {
    Ok(authorize_tokens(client_id, check)?.access)
}
fn authorize_tokens(client_id: &str, check: impl Fn() -> io::Result<()>) -> io::Result<Tokens> {
    let config = Config { client_id };
    config.validate().map_err(io_error)?;
    check()?;
    let cancelled = std::cell::RefCell::new(None);
    let checked = || match check() {
        Ok(()) => Ok(()),
        Err(error) => {
            *cancelled.borrow_mut() = Some(error);
            Err(io::Error::new(ErrorKind::Interrupted, "OAuth cancelled"))
        }
    };
    match connect_inner(config, &checked) {
        Ok(tokens) => Ok(tokens),
        Err(Error::Cancelled) => Err(cancelled
            .into_inner()
            .unwrap_or_else(|| io_error(Error::Cancelled))),
        Err(Error::Denied) => Err(io::Error::new(
            ErrorKind::ConnectionRefused,
            io_error(Error::Denied),
        )),
        Err(error) => Err(io_error(error)),
    }
}

fn connect_inner(config: Config<'_>, check: &impl Fn() -> io::Result<()>) -> Result<Tokens, Error> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(|_| Error::Loopback)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::Loopback)?;
    let host = listener
        .local_addr()
        .map_err(|_| Error::Loopback)?
        .to_string();
    let redirect = format!("http://{host}/");
    let state = random()?;
    let verifier = random()?;
    let mut url = authorize(config.client_id, &redirect, &state, &verifier);
    url.query_pairs_mut().append_pair("access_type", "offline");
    open_browser(url.as_str())?;
    let start = Instant::now();
    let code = loop {
        if check().is_err() {
            return Err(Error::Cancelled);
        }
        if start.elapsed() >= WAIT {
            return Err(Error::Timeout);
        }
        match listener.accept() {
            Ok((mut stream, _)) => {
                // macOS inherits the listener's nonblocking mode; receive uses a read deadline.
                stream.set_nonblocking(false).map_err(|_| Error::Loopback)?;
                let result = receive(&mut stream, &host, &state);
                let status = if result.is_ok() {
                    "200 OK"
                } else {
                    "400 Bad Request"
                };
                stream
                    .set_write_timeout(Some(Duration::from_millis(500)))
                    .map_err(|_| Error::Loopback)?;
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\nReturn to the app to check sign-in.");
                match result {
                    Err(Error::InvalidCallback) => continue,
                    other => break other?,
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(50)),
            Err(_) => return Err(Error::Loopback),
        }
    };
    drop(listener);
    if check().is_err() {
        return Err(Error::Cancelled);
    }
    if start.elapsed() >= WAIT {
        return Err(Error::Timeout);
    }
    let tokens = exchange(
        config,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &redirect),
            ("code_verifier", &verifier),
        ],
        Grant::Desktop,
    )?;
    if check().is_err() {
        return Err(Error::Cancelled);
    }
    Ok(tokens)
}

fn receive(stream: &mut TcpStream, host: &str, state: &str) -> Result<Zeroizing<String>, Error> {
    let start = Instant::now();
    let mut buf = Zeroizing::new([0u8; 16384]);
    let mut n = 0;
    loop {
        let left = Duration::from_secs(1)
            .checked_sub(start.elapsed())
            .ok_or(Error::InvalidCallback)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| Error::InvalidCallback)?;
        if n == buf.len() {
            return Err(Error::InvalidCallback);
        }
        let count = stream
            .read(&mut buf[n..])
            .map_err(|_| Error::InvalidCallback)?;
        if count == 0 {
            return Err(Error::InvalidCallback);
        }
        n += count;
        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
            return callback(
                std::str::from_utf8(&buf[..n]).map_err(|_| Error::InvalidCallback)?,
                host,
                state,
            );
        }
    }
}

fn callback(request: &str, host: &str, expected: &str) -> Result<Zeroizing<String>, Error> {
    let bad = Error::InvalidCallback;
    let mut lines = request
        .strip_suffix("\r\n\r\n")
        .ok_or(Error::InvalidCallback)?
        .split("\r\n");
    let query = lines
        .next()
        .and_then(|line| line.strip_prefix("GET /?"))
        .and_then(|s| s.strip_suffix(" HTTP/1.1"))
        .ok_or(Error::InvalidCallback)?;
    let mut seen_host = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidCallback)?;
        if name.eq_ignore_ascii_case("host") {
            if seen_host || value.trim() != host {
                return Err(bad);
            }
            seen_host = true;
        }
    }
    if !seen_host {
        return Err(bad);
    }
    callback_query(query, expected)
}
fn callback_query(query: &str, expected: &str) -> Result<Zeroizing<String>, Error> {
    let bad = Error::InvalidCallback;
    if !valid(query) || query.contains('#') {
        return Err(bad);
    }
    let (mut state, mut code, mut denied) = (false, None, false);
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        match key.as_ref() {
            "state" if !state && value == expected => state = true,
            "code" if code.is_none() && valid(&value) => {
                code = Some(Zeroizing::new(value.into_owned()))
            }
            "error" if !denied && valid(&value) => denied = true,
            "state" | "code" | "error" => return Err(bad),
            _ => (),
        }
    }
    match (state, code, denied) {
        (true, Some(code), false) => Ok(code),
        (true, None, true) => Err(Error::Denied),
        _ => Err(bad),
    }
}

fn rejection_reason(body: &[u8]) -> &'static str {
    #[derive(Deserialize)]
    struct Reply<'a> {
        error: &'a str,
    }
    match serde_json::from_slice::<Reply<'_>>(body).map(|reply| reply.error) {
        Ok("invalid_client") => "invalid_client",
        Ok("invalid_grant") => "invalid_grant",
        Ok("invalid_request") => "invalid_request",
        Ok("unauthorized_client") => "unauthorized_client",
        Ok("invalid_scope") => "invalid_scope",
        _ => "failure",
    }
}

fn token_http_error(status: u16) -> Error {
    if status == 429 || (500..600).contains(&status) {
        Error::Transport
    } else {
        Error::Rejected
    }
}

fn send(endpoint: &str, body: &[u8]) -> Result<ureq::http::Response<ureq::Body>, Error> {
    #[cfg(feature = "integration-fixtures")]
    if let Some(provider) = fixtures::provider() {
        return provider.post(endpoint, body);
    }
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(30)))
        .build()
        .into();
    agent
        .post(endpoint)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .send(body)
        .map_err(|_| Error::Transport)
}

fn post(endpoint: &str, fields: &[(&str, &str)]) -> Result<ureq::Body, Error> {
    let body = Zeroizing::new(
        form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish(),
    );
    let response = send(endpoint, body.as_bytes())?;
    if response.status() != 200 {
        let status = i64::from(response.status().as_u16());
        let body = response
            .into_body()
            .into_with_config()
            .limit(4096)
            .read_to_vec();
        let reason = body
            .map(Zeroizing::new)
            .map_or("failure", |bytes| rejection_reason(&bytes));
        crate::diagnostics::event("drive.token_http", reason, Some(status));
        return Err(token_http_error(status as u16));
    }
    Ok(response.into_body())
}

#[derive(Clone, Copy)]
enum Grant<'a> {
    Desktop,
    Session,
    Refresh(&'a str),
}
fn token_fields<'a>(
    client_id: &'a str,
    desktop: (Option<&'a str>, Option<&'a str>),
    grant: &[(&'a str, &'a str)],
    kind: Grant<'_>,
) -> Vec<(&'a str, &'a str)> {
    let mut fields = vec![("client_id", client_id)];
    let (desktop_id, secret) = desktop;
    if !matches!(kind, Grant::Session) && desktop_id == Some(client_id) {
        if let Some(secret) = secret.filter(|secret| valid(secret)) {
            fields.push(("client_secret", secret));
        }
    }
    fields.extend_from_slice(grant);
    fields
}

fn exchange(config: Config<'_>, grant: &[(&str, &str)], kind: Grant<'_>) -> Result<Tokens, Error> {
    let start = Instant::now();
    let fields = token_fields(config.client_id, desktop_credentials(), grant, kind);
    let bytes = Zeroizing::new(
        post(TOKEN, &fields)?
            .into_with_config()
            .limit(65536)
            .read_to_vec()
            .map_err(|_| Error::Transport)?,
    );
    parse_tokens(&bytes, kind, start)
}

fn parse_tokens(bytes: &[u8], kind: Grant<'_>, start: Instant) -> Result<Tokens, Error> {
    #[derive(Deserialize)]
    struct Response<'a> {
        access_token: &'a str,
        refresh_token: Option<&'a str>,
        expires_in: u64,
        token_type: &'a str,
        scope: Option<&'a str>,
    }
    let reply: Response<'_> = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResponse)?;
    let refresh = match kind {
        Grant::Session => "",
        Grant::Refresh(previous) => reply.refresh_token.unwrap_or(previous),
        Grant::Desktop => reply.refresh_token.ok_or(Error::InvalidResponse)?,
    };
    let expires = start
        .checked_add(Duration::from_secs(reply.expires_in))
        .ok_or(Error::InvalidResponse)?;
    if !reply.token_type.eq_ignore_ascii_case("bearer")
        || !valid(reply.access_token)
        || (!matches!(kind, Grant::Session) && !valid(refresh))
        || expires <= Instant::now()
        || (reply.scope != Some(SCOPE)
            && !(reply.scope.is_none() && matches!(kind, Grant::Refresh(_))))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Tokens {
        access: Zeroizing::new(reply.access_token.to_owned()),
        refresh: Zeroizing::new(refresh.to_owned()),
        expires,
    })
}

/// Exchange a refresh token for an access token.
pub fn refresh(client_id: &str, refresh_token: &str) -> io::Result<Zeroizing<String>> {
    let config = Config { client_id };
    config.validate().map_err(io_error)?;
    if !valid(refresh_token) {
        return Err(io_error(Error::Configuration));
    }
    exchange(
        config,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ],
        Grant::Refresh(refresh_token),
    )
    .map(|tokens| tokens.access)
    .map_err(io_error)
}

/// Revoke Google's grant. The caller must separately discard local credentials.
pub fn disconnect(refresh_token: &str) -> Result<(), Error> {
    if !valid(refresh_token) {
        return Err(Error::Configuration);
    }
    post(
        "https://oauth2.googleapis.com/revoke",
        &[("token", refresh_token)],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_desktop_client_is_valid() {
        let configured = match std::env::consts::OS {
            "windows" => option_env!("CRYPTOFILE_GOOGLE_WINDOWS_CLIENT_ID"),
            "linux" => option_env!("CRYPTOFILE_GOOGLE_LINUX_CLIENT_ID"),
            "macos" => option_env!("CRYPTOFILE_GOOGLE_MACOS_CLIENT_ID"),
            _ => None,
        };
        if let Some(id) = configured.filter(|id| !id.is_empty()) {
            assert_eq!(desktop_client(), Some(id));
        } else {
            assert_eq!(desktop_client(), None);
        }
    }

    #[test]
    fn public_client_uses_s256_and_only_drive_file() {
        let url = authorize(
            "app.apps.googleusercontent.com",
            "http://127.0.0.1:1234/",
            "nonce",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        );
        let fields: std::collections::HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(
            fields["code_challenge"],
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_eq!(fields["code_challenge_method"], "S256");
        assert_eq!(
            fields["scope"],
            "https://www.googleapis.com/auth/drive.file"
        );
        assert!(!fields.contains_key("client_secret"));
    }
    #[test]
    fn desktop_token_requests_send_configured_secret_for_both_grants() {
        let secret = Some("test-desktop-secret");
        let desktop = (Some("desktop"), secret);
        let code = [
            ("grant_type", "authorization_code"),
            ("code_verifier", "verifier"),
        ];
        let refresh = [("grant_type", "refresh_token"), ("refresh_token", "token")];
        for (grant, kind) in [
            (&code[..], Grant::Desktop),
            (&refresh[..], Grant::Refresh("token")),
        ] {
            let fields = token_fields("desktop", desktop, grant, kind);
            assert!(fields.contains(&("client_secret", "test-desktop-secret")));
            assert_eq!(&fields[2..], grant);
        }
        for fields in [
            token_fields("desktop", desktop, &code, Grant::Session),
            token_fields("other", desktop, &code, Grant::Desktop),
            token_fields("desktop", (None, secret), &code, Grant::Desktop),
            token_fields(
                "desktop",
                (Some("desktop"), Some("")),
                &code,
                Grant::Desktop,
            ),
        ] {
            assert!(!fields.iter().any(|(name, _)| *name == "client_secret"));
        }
    }

    #[test]
    fn token_rejection_only_reports_known_error_codes() {
        assert_eq!(
            rejection_reason(br#"{"error":"invalid_client","error_description":"sensitive"}"#),
            "invalid_client"
        );
        assert_eq!(
            rejection_reason(br#"{"error":"unexpected sensitive text"}"#),
            "failure"
        );
        assert_eq!(
            io_error(Error::Rejected).kind(),
            ErrorKind::ConnectionRefused
        );
    }

    #[test]
    fn token_outages_are_not_grant_rejections() {
        for status in [429, 500, 503, 599] {
            assert_eq!(token_http_error(status), Error::Transport);
            assert_ne!(
                io_error(token_http_error(status)).kind(),
                ErrorKind::ConnectionRefused
            );
        }
        for status in [400, 401, 403] {
            assert_eq!(token_http_error(status), Error::Rejected);
            assert_eq!(
                io_error(token_http_error(status)).kind(),
                ErrorKind::ConnectionRefused
            );
        }
    }

    #[test]
    fn callback_requires_matching_state_and_host() {
        let request = "GET /?code=abc&state=secret HTTP/1.1\r\nHost: 127.0.0.1:1234\r\n\r\n";
        assert_eq!(
            &*callback(request, "127.0.0.1:1234", "secret").unwrap(),
            "abc"
        );
        assert!(callback(request, "127.0.0.1:1234", "wrong").is_err());
        assert!(callback(request, "127.0.0.1:4321", "secret").is_err());
    }
}
