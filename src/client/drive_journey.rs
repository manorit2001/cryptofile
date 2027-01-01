//! Linux FFI journey only. The normal bridge has no route to these providers.
use super::{Custody, HardwareHost};
use crate::{
    keys::{PrfMode, Secret, VerifiedPrf},
    oauth::{fixtures, Error},
    repository::Authenticator,
    sync::Drive,
};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    net::{Ipv4Addr, TcpStream},
    path::Path,
    rc::Rc,
};
use url::Url;

struct Google(u16, &'static str);
impl fixtures::Provider for Google {
    fn desktop_client(&self) -> Option<&'static str> {
        Some(self.1)
    }
    fn mobile_client(&self) -> Option<&'static str> {
        None
    }
    fn open(&self, url: &str) -> Result<(), Error> {
        let url = Url::parse(url).map_err(|_| Error::Browser)?;
        let param = |name: &str| {
            url.query_pairs()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v)
                .ok_or(Error::Browser)
        };
        let redirect = Url::parse(&param("redirect_uri")?).map_err(|_| Error::Browser)?;
        let port = redirect.port().ok_or(Error::Browser)?;
        let state = param("state")?;
        let mut callback =
            TcpStream::connect((Ipv4Addr::LOCALHOST, port)).map_err(|_| Error::Loopback)?;
        write!(
            callback,
            "GET /?state={state}&code=fixture HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"
        )
        .map_err(|_| Error::Loopback)
    }
    fn post(&self, endpoint: &str, _: &[u8]) -> Result<ureq::http::Response<ureq::Body>, Error> {
        assert_eq!(endpoint, "https://oauth2.googleapis.com/token");
        let reply = json!({
            "access_token": Drive::fixture_token(self.0), "refresh_token": "fixture",
            "token_type": "Bearer", "scope": "https://www.googleapis.com/auth/drive.file",
            "expires_in": 3600
        });
        Ok(ureq::http::Response::new(
            ureq::Body::builder().data(reply.to_string().into_bytes()),
        ))
    }
}
struct Key;
impl Authenticator for Key {
    fn register(&mut self, _: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        assert!(exclude.is_empty());
        Ok((vec![1], vec![1]))
    }
    fn select(&mut self, key: &[u8]) -> io::Result<()> {
        assert_eq!(key, [1]);
        Ok(())
    }
}
impl VerifiedPrf for Key {
    fn mode(&self) -> PrfMode {
        PrfMode::Ctap2HmacSecret
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        assert_eq!(id, [1]);
        Ok(Secret::new(
            *blake3::keyed_hash(salt, &[rp.as_bytes(), id].concat()).as_bytes(),
        ))
    }
}
pub fn dispatch(
    root: &Path,
    input: &[u8],
    store: &dyn Custody,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let profile = root.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let config = super::parse_request(root, input)?.0.op == "get-config";
    let base = std::env::var_os("CRYPTOFILE_TEST_ROOT").ok_or(io::ErrorKind::PermissionDenied)?;
    if !config
        && !profile
            .canonicalize()?
            .starts_with(Path::new(&base).canonicalize()?)
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    // Each installation has its own OAuth client and therefore a separate token slot.
    let client = match profile.file_name().and_then(|n| n.to_str()) {
        Some("owner") => "owner.apps.googleusercontent.com",
        Some("second") => "second.apps.googleusercontent.com",
        Some("restore") => "restore.apps.googleusercontent.com",
        _ if config => "fixture.apps.googleusercontent.com",
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let port = if config {
        0
    } else {
        std::fs::read_to_string(profile.join("drive.port"))?
            .parse()
            .map_err(|_| io::ErrorKind::InvalidInput)?
    };
    let mut result = Err(io::ErrorKind::Unsupported.into());
    fixtures::with_provider(Rc::new(Google(port, client)), || {
        let host = HardwareHost {
            direct: Some(&mut Key),
            webauthn: None,
            custody: None,
            drive_custody: Some(store),
        };
        result = super::dispatch_with_settings(
            root,
            input,
            host,
            &profile.join("checkpoints"),
            check,
            true,
        );
    });
    result
}
