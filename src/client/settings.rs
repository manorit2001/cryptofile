use super::*;
const SLOT: &str = "app-settings-v1";

pub fn valid_rp(rp: &str) -> bool {
    !(rp.len() > 253
        || !rp.contains('.')
        || rp.split('.').any(|s| {
            s.is_empty()
                || s.len() > 63
                || s.starts_with('-')
                || s.ends_with('-')
                || !s
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        || rp
            .rsplit('.')
            .next()
            .unwrap()
            .bytes()
            .all(|b| b.is_ascii_digit()))
}

#[derive(Default, Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    pub(super) rp: String,
    google_id: String,
    google_secret: String,
}
impl Drop for Settings {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.google_secret.zeroize();
    }
}
pub fn configured(store: &dyn Custody) -> bool {
    Settings::load(store).is_ok_and(|s| !s.rp.is_empty())
}
impl Settings {
    fn validate(&self) -> io::Result<()> {
        if !self.rp.is_empty() && !valid_rp(&self.rp) {
            return Err(invalid());
        }
        if !self.google_id.is_empty() || !self.google_secret.is_empty() {
            crate::oauth::Config {
                client_id: &self.google_id,
                client_secret: &self.google_secret,
            }
            .validate()
            .map_err(|_| invalid())?;
        }
        Ok(())
    }
    pub(super) fn load(store: &dyn Custody) -> io::Result<Self> {
        let bytes = match store.load(SLOT) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            other => other?,
        };
        let settings: Self = serde_json::from_slice(&bytes)?;
        settings.validate()?;
        Ok(settings)
    }
    pub(super) fn google(&self) -> Option<(&str, &str)> {
        (!self.google_id.is_empty()).then_some((&self.google_id, &self.google_secret))
    }
    pub(super) fn public(&self) -> Value {
        json!({"ok":true,"rp":self.rp,"google_id":self.google_id,"google_configured":self.google().is_some(),"hardware_available":true,"drive_available":true})
    }
    pub(super) fn save(mut self, store: &dyn Custody, input: &[u8]) -> io::Result<Value> {
        #[derive(Deserialize)]
        struct Update {
            #[serde(flatten)]
            settings: Settings,
            #[serde(rename = "op")]
            _op: String,
        }
        if input.len() > 32768 {
            return Err(invalid());
        }
        let mut next = serde_json::from_slice::<Update>(input)?.settings;
        if !next.google_id.is_empty()
            && next.google_id == self.google_id
            && next.google_secret.is_empty()
        {
            std::mem::swap(&mut next.google_secret, &mut self.google_secret);
        }
        next.validate()?;
        store.replace_settings(SLOT, &Zeroizing::new(serde_json::to_vec(&next)?))?;
        Ok(next.public())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(std::cell::RefCell<Option<Vec<u8>>>);
    impl Custody for Memory {
        fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            assert_eq!(name, SLOT);
            self.0
                .borrow()
                .clone()
                .map(Zeroizing::new)
                .ok_or(io::ErrorKind::NotFound.into())
        }
        fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn replace_settings(&self, name: &str, data: &[u8]) -> io::Result<()> {
            assert_eq!(name, SLOT);
            *self.0.borrow_mut() = Some(data.to_vec());
            Ok(())
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            unreachable!()
        }
    }
    #[test]
    fn settings_round_trip_redacts_and_rejects_invalid_changes() -> io::Result<()> {
        let store = Memory::default();
        let save = |rp: &str, id: &str, secret: &str| {
            Settings::load(&store)?.save(
                &store,
                &serde_json::to_vec(
                    &json!({"op":"save-config","rp":rp,"google_id":id,"google_secret":secret}),
                )?,
            )
        };
        let id = "fixture.apps.googleusercontent.com";
        assert!(!configured(&store));
        let result = save("vault.example", id, "fake-value")?;
        assert!(configured(&store));
        assert_eq!(result["google_configured"], true);
        assert!(!result.to_string().contains("fake-value"));
        for rp in [
            "localhost",
            "https://example.com",
            "example..com",
            "127.0.0.1",
            "-bad.example",
        ] {
            assert!(save(rp, id, "").is_err());
        }
        assert!(save("vault.example", "other.apps.googleusercontent.com", "").is_err());
        save("second.example", id, "")?;
        assert_eq!(Settings::load(&store)?.google(), Some((id, "fake-value")));
        save("second.example", "", "")?;
        assert!(Settings::load(&store)?.google().is_none());
        Ok(())
    }
}
