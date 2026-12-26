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

// Read the previous preview's RP only to reopen credentials already enrolled.
// Ignore retired OAuth fields; never use a user-supplied client for new grants.
pub(super) fn legacy_rp(store: &dyn Custody) -> io::Result<Option<String>> {
    #[derive(Deserialize)]
    struct Legacy {
        rp: String,
    }
    let bytes = match store.load(SLOT) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    let Legacy { rp } = serde_json::from_slice(&bytes)?;
    if rp.is_empty() {
        return Ok(None);
    }
    if !valid_rp(&rp) {
        return Err(invalid());
    }
    Ok(Some(rp))
}
pub fn configured(store: &dyn Custody) -> bool {
    matches!(legacy_rp(store), Ok(Some(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Previous(&'static [u8]);
    impl Custody for Previous {
        fn load(&self, name: &str) -> io::Result<Zeroizing<Vec<u8>>> {
            assert_eq!(name, SLOT);
            Ok(Zeroizing::new(self.0.to_vec()))
        }
        fn save(&self, _: &str, _: &[u8]) -> io::Result<()> {
            unreachable!()
        }
        fn remove(&self, _: &str) -> io::Result<()> {
            unreachable!()
        }
    }
    #[test]
    fn previous_preview_only_supplies_legacy_unlock_identity() {
        let old =
            Previous(br#"{"rp":"vault.example","google_id":"retired","google_secret":"fixture"}"#);
        assert_eq!(legacy_rp(&old).unwrap().as_deref(), Some("vault.example"));
        assert!(!configured(&Previous(br#"{"rp":"https://bad.example"}"#)));
        assert!(!configured(&Previous(br#"{"rp":""}"#)));
    }
}
