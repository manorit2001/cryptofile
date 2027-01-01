//! Keep the PKCE verifier and token in Rust, scoped to the current unlocked vault.
use super::*;
use std::sync::Mutex;

// Play services identifies this app by package and signing certificate. This
// local slot namespace is never sent as a client ID to Google.
const ANDROID: &str = "android:org.cryptofile.cryptofile";
const PLAY_REQUEST: &str = "google-drive-file";
pub(crate) fn client() -> Option<&'static str> {
    #[cfg(feature = "integration-fixtures")]
    if let Some(provider) = fixtures::provider() {
        return provider.mobile_client();
    }
    let client_id = match std::env::consts::OS {
        "ios" => option_env!("CRYPTOFILE_GOOGLE_IOS_CLIENT_ID"),
        "android" => return Some(ANDROID),
        _ => None,
    }?;
    redirect_uri(client_id).ok()?;
    Some(client_id)
}
fn redirect_uri(id: &str) -> Result<String, Error> {
    Config { client_id: id }.validate()?;
    let prefix = id
        .strip_suffix(".apps.googleusercontent.com")
        .ok_or(Error::Configuration)?;
    let (project, suffix) = prefix.split_once('-').ok_or(Error::Configuration)?;
    if project.is_empty() || !project.bytes().all(|b| b.is_ascii_digit()) || suffix.is_empty() {
        return Err(Error::Configuration);
    }
    Ok(format!(
        "com.googleusercontent.apps.{prefix}:/oauth2redirect"
    ))
}
struct Pending {
    state: Zeroizing<String>,
    verifier: Zeroizing<String>,
    redirect: String,
    started: Instant,
}
impl Pending {
    fn start(id: &str) -> Result<(Self, Url), Error> {
        let redirect = redirect_uri(id)?;
        let state = random()?;
        let verifier = random()?;
        let url = authorize(id, &redirect, &state, &verifier);
        Ok((
            Self {
                state,
                verifier,
                redirect,
                started: Instant::now(),
            },
            url,
        ))
    }
    fn code(&self, callback: &str) -> Result<Zeroizing<String>, Error> {
        if self.started.elapsed() >= WAIT {
            return Err(Error::Timeout);
        }
        let (target, query) = callback.split_once('?').ok_or(Error::InvalidCallback)?;
        if target != self.redirect || callback.len() > 8192 {
            return Err(Error::InvalidCallback);
        }
        callback_query(query, &self.state)
    }
}
// A new request, disconnect or lock invalidates any in-flight exchange.
enum Session {
    Android(Instant),
    Waiting(Pending),
    Exchanging(Zeroizing<String>),
    Connected(Tokens),
}
static SESSION: Mutex<Option<(String, Session)>> = Mutex::new(None);
pub(crate) fn clear() {
    *SESSION.lock().unwrap_or_else(|e| e.into_inner()) = None;
}
pub(crate) fn begin(
    slot: String,
    id: &str,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<String> {
    let (pending, url) = if id == ANDROID {
        (Session::Android(Instant::now()), PLAY_REQUEST.to_owned())
    } else {
        let (pending, url) = Pending::start(id).map_err(io_error)?;
        (Session::Waiting(pending), url.to_string())
    };
    let mut session = SESSION.lock().map_err(|_| io_error(Error::Cancelled))?;
    check()?;
    *session = Some((slot, pending));
    Ok(url)
}
pub(crate) fn finish(
    slot: &str,
    id: &str,
    callback: &str,
    check: &impl Fn() -> io::Result<()>,
) -> io::Result<()> {
    let cancelled = || io_error(Error::Cancelled);
    let pending = {
        let mut session = SESSION.lock().map_err(|_| cancelled())?;
        check()?;
        if id == ANDROID {
            let Some((owner, Session::Android(start))) = session.as_ref() else {
                return Err(cancelled());
            };
            if owner != slot
                || start.elapsed() >= WAIT
                || !valid(callback)
                || callback.contains(['?', '#', ':'])
            {
                return Err(cancelled());
            }
            // AuthorizationClient returns a bearer token, never a redirect or
            // refresh token. Limit local reuse even if Play services caches it.
            let tokens = Tokens {
                access: Zeroizing::new(callback.to_owned()),
                refresh: Zeroizing::default(),
                expires: Instant::now() + Duration::from_secs(3000),
            };
            *session = Some((slot.to_owned(), Session::Connected(tokens)));
            return Ok(());
        }
        let Some((owner, Session::Waiting(p))) = session.as_ref() else {
            return Err(cancelled());
        };
        if owner != slot {
            return Err(cancelled());
        }
        let marker = Session::Exchanging(p.state.clone());
        let Some((_, Session::Waiting(p))) = session.replace((slot.to_owned(), marker)) else {
            unreachable!()
        };
        p
    };
    let code = pending.code(callback).map_err(io_error)?;
    check()?;
    let tokens = exchange(
        Config { client_id: id },
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", &pending.redirect),
            ("code_verifier", &pending.verifier),
        ],
        Grant::Session,
    )
    .map_err(io_error)?;
    let mut session = SESSION.lock().map_err(|_| cancelled())?;
    check()?;
    if !matches!(&*session,Some((owner,Session::Exchanging(state))) if owner==slot && state==&pending.state)
    {
        return Err(cancelled());
    }
    *session = Some((slot.to_owned(), Session::Connected(tokens)));
    Ok(())
}
pub(crate) fn access(slot: &str) -> io::Result<Zeroizing<String>> {
    let session = SESSION.lock().map_err(|_| io_error(Error::Cancelled))?;
    match &*session {
        Some((owner, Session::Connected(tokens)))
            if owner == slot && !tokens.expires_in().is_zero() =>
        {
            Ok(tokens.access.clone())
        }
        _ => Err(io_error(Error::Denied)),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    const ID: &str = "123-test.apps.googleusercontent.com";
    #[test]
    fn exact_redirect_and_fresh_state() {
        let (mut p, url) = Pending::start(ID).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
        assert_eq!(
            params["redirect_uri"],
            "com.googleusercontent.apps.123-test:/oauth2redirect"
        );
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["scope"], SCOPE);
        assert!(!params.contains_key("access_type"));
        assert!(!url.as_str().contains(p.verifier.as_str()));
        let callback = format!("{}?state={}&code=a%2Bb", p.redirect, p.state.as_str());
        assert_eq!(*p.code(&callback).unwrap(), "a+b");
        for bad in [
            callback.replace("123-test", "other"),
            callback.replace(":/", "://"),
            callback.replace("redirect?", "redirect/x?"),
            format!("{callback}#fragment"),
            format!("{callback}&code=c"),
            format!("{callback}&state=x"),
            callback.replace("code=a%2Bb", "error=access_denied"),
        ] {
            assert!(p.code(&bad).is_err())
        }
        assert!(Pending::start(ID).unwrap().0.code(&callback).is_err());
        p.started -= WAIT;
        assert_eq!(p.code(&callback), Err(Error::Timeout));
        for id in [
            "",
            ".apps.googleusercontent.com",
            "bad/path.apps.googleusercontent.com",
            "bad@id.apps.googleusercontent.com",
            "not-ios.apps.googleusercontent.com",
        ] {
            assert!(Pending::start(id).is_err())
        }
    }
    #[test]
    fn mobile_accepts_only_scoped_access_and_discards_refresh() {
        let reply = serde_json::json!({"access_token":"fixture","expires_in":3600,"token_type":"Bearer","scope":SCOPE});
        let parse = |value: &serde_json::Value, kind| {
            parse_tokens(value.to_string().as_bytes(), kind, Instant::now())
        };
        assert!(parse(&reply, Grant::Desktop).is_err());
        assert!(parse(&reply, Grant::Session).unwrap().refresh.is_empty());
        let mut reply = reply;
        reply["refresh_token"] = "unexpected".into();
        assert!(parse(&reply, Grant::Session).unwrap().refresh.is_empty());
        for scope in [
            serde_json::Value::Null,
            "https://www.googleapis.com/auth/drive".into(),
        ] {
            reply["scope"] = scope;
            assert!(parse(&reply, Grant::Session).is_err());
        }
    }
    #[test]
    fn cancelled_and_cross_vault_callbacks_never_reach_exchange() {
        let url = Url::parse(&begin("vault-a".into(), ID, &|| Ok(())).unwrap()).unwrap();
        let params: std::collections::HashMap<_, _> = url.query_pairs().collect();
        let callback = format!(
            "{}?state={}&code=unused",
            params["redirect_uri"], params["state"]
        );
        assert!(finish("vault-b", ID, &callback, &|| Ok(())).is_err());
        assert!(finish("vault-a", ID, &callback, &|| Err(
            io::ErrorKind::Interrupted.into()
        ))
        .is_err());
        clear();
        assert!(finish("vault-a", ID, &callback, &|| Ok(())).is_err());
        assert_eq!(
            begin("android".into(), ANDROID, &|| Ok(())).unwrap(),
            PLAY_REQUEST
        );
        assert!(finish("android", ANDROID, &callback, &|| Ok(())).is_err());
        assert!(finish("wrong", ANDROID, "fixture", &|| Ok(())).is_err());
        finish("android", ANDROID, "fixture", &|| Ok(())).unwrap();
        assert_eq!(access("android").unwrap().as_str(), "fixture");
        assert!(finish("android", ANDROID, "replay", &|| Ok(())).is_err());
        clear();
        assert!(access("android").is_err());
        assert!(access("vault-a").is_err());
    }
}
