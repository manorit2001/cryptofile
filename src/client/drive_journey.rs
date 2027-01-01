//! Debug FFI journey only. The normal bridge has no route to these providers.
use super::{Custody, HardwareHost};
use crate::{
    keys::{PrfMode, Secret, VerifiedPrf},
    oauth::{fixtures, Error},
    repository::Authenticator,
    sync::Drive,
};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    io::{self, Read, Write},
    net::{Ipv4Addr, TcpStream},
    path::Path,
    rc::Rc,
};
use url::Url;

struct Google {
    port: u16,
    client: &'static str,
    callback: Cell<Option<TcpStream>>,
}
impl fixtures::Provider for Google {
    fn desktop_client(&self) -> Option<&'static str> {
        Some(self.client)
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
        let request =
            format!("GET /?state={state}&code=fixture HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
        callback
            .write_all(request.as_bytes())
            .map_err(|_| Error::Loopback)?;
        // The listener accepts the browser connection only after open returns.
        self.callback.set(Some(callback));
        Ok(())
    }
    fn post(&self, endpoint: &str, _: &[u8]) -> Result<ureq::http::Response<ureq::Body>, Error> {
        assert_eq!(endpoint, "https://oauth2.googleapis.com/token");
        if let Some(mut socket) = self.callback.take() {
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .map_err(|_| Error::Loopback)?;
            let mut reply = String::new();
            socket
                .read_to_string(&mut reply)
                .map_err(|_| Error::Loopback)?;
            if !reply.starts_with("HTTP/1.1 200 OK\r\n") {
                return Err(Error::InvalidCallback);
            }
        }
        let reply = json!({
            "access_token": Drive::fixture_token(self.port), "refresh_token": "fixture",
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
    #[cfg(not(target_os = "linux"))] base: impl FnOnce() -> io::Result<std::path::PathBuf>,
    store: &dyn Custody,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let config = super::parse_request(root, input)?.0.op == "get-config";
    let profile = root.parent().unwrap_or(root);
    #[cfg(target_os = "linux")]
    {
        let base =
            std::env::var_os("CRYPTOFILE_TEST_ROOT").ok_or(io::ErrorKind::PermissionDenied)?;
        if !config
            && !profile
                .canonicalize()?
                .starts_with(Path::new(&base).canonicalize()?)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    #[cfg(not(target_os = "linux"))]
    if !config {
        validate_profile(&base()?, root, profile)?;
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
    let google = Rc::new(Google {
        port,
        client,
        callback: Cell::default(),
    });
    fixtures::with_provider(google, || {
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
    let mut result = result?;
    if config && cfg!(any(target_os = "android", target_os = "ios")) {
        // The fixture completes OAuth over loopback without a native redirect.
        result["mobile_oauth"] = json!(false);
        result["play_services"] = json!(false);
    }
    Ok(result)
}

#[cfg(not(target_os = "linux"))]
fn validate_profile(base: &Path, root: &Path, profile: &Path) -> io::Result<()> {
    let denied = io::ErrorKind::PermissionDenied;
    let run = profile.parent().ok_or(denied)?;
    let name = run.file_name().and_then(|n| n.to_str()).ok_or(denied)?;
    let expected = base
        .canonicalize()?
        .join(name)
        .join(profile.file_name().ok_or(denied)?);
    if !name.starts_with("cf-drive-")
        || name == "cf-drive-"
        || root != profile.join("vault")
        || profile.canonicalize()? != expected
    {
        return Err(denied.into());
    }
    for child in ["vault", "checkpoints", "drive.port"] {
        let path = profile.join(child);
        match path.symlink_metadata() {
            Ok(meta) if meta.is_symlink() || path.canonicalize()? != expected.join(child) => {
                return Err(denied.into())
            }
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
            _ => (),
        }
    }
    Ok(())
}
