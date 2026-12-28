use super::*;

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10_000;
const MAX_TOKEN: usize = 2048;

fn page(
    value: &serde_json::Value,
    wanted: &BTreeMap<String, ObjectId>,
    found: &mut BTreeMap<ObjectId, String>,
) -> Result<Option<String>> {
    page_matching(value, found, false, |filename| {
        wanted.get(filename).copied()
    })
}

fn page_matching(
    value: &serde_json::Value,
    found: &mut BTreeMap<ObjectId, String>,
    allow_duplicates: bool,
    identify: impl Fn(&str) -> Option<ObjectId>,
) -> Result<Option<String>> {
    let files = value
        .get("files")
        .and_then(|v| v.as_array())
        .ok_or(Error::InvalidResponse)?;
    if files.len() > PAGE_SIZE
        || value.get("error").is_some()
        || value.get("incompleteSearch").is_some_and(|v| v != false)
    {
        return Err(Error::InvalidResponse);
    }
    for file in files {
        let remote = file
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?;
        validate_id(remote)?;
        if remote.len() > MAX_TOKEN {
            return Err(Error::InvalidResponse);
        }
        let filename = file
            .get("name")
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?;
        if let Some(id) = identify(filename) {
            if let std::collections::btree_map::Entry::Vacant(entry) = found.entry(id) {
                entry.insert(remote.into());
            } else if !allow_duplicates {
                return Err(Error::InvalidResponse);
            }
        }
    }
    match value.get("nextPageToken") {
        None => Ok(None),
        Some(v) => {
            let token = v.as_str().ok_or(Error::InvalidResponse)?;
            if token.is_empty() || token.len() > MAX_TOKEN || token.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            Ok(Some(token.into()))
        }
    }
}

impl Drive {
    pub(crate) fn announcements(
        &self,
        prefix: &str,
        check_cancelled: &impl Fn() -> io::Result<()>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        self.list_pages(check_cancelled, true, |value, found| {
            page_matching(value, found, true, |filename| {
                announcement_id(filename, prefix)
            })
        })
    }
    pub(crate) fn discover_in_vault(
        &self,
        vault: &[u8; 16],
        wanted: &BTreeSet<ObjectId>,
        check_cancelled: impl Fn() -> io::Result<()>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        self.set_vault(vault)?;
        let mut found = self.discover(wanted, &check_cancelled)?;
        let missing = wanted
            .iter()
            .filter(|id| !found.contains_key(id))
            .copied()
            .collect();
        found.extend(self.discover_unscoped(&missing, &check_cancelled)?);
        Ok(found)
    }
    pub fn discover(
        &self,
        wanted: &BTreeSet<ObjectId>,
        check_cancelled: impl Fn() -> io::Result<()>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        let names: BTreeMap<_, _> = wanted.iter().map(|id| (name(*id), *id)).collect();
        if wanted.is_empty() {
            return Ok(BTreeMap::new());
        }
        self.list_pages(&check_cancelled, true, |value, found| {
            page(value, &names, found)
        })
    }
    pub(crate) fn discover_unscoped(
        &self,
        wanted: &BTreeSet<ObjectId>,
        check_cancelled: impl Fn() -> io::Result<()>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        if wanted.is_empty() {
            return Ok(BTreeMap::new());
        }
        let names: BTreeMap<_, _> = wanted.iter().map(|id| (name(*id), *id)).collect();
        self.list_pages(&check_cancelled, false, |value, found| {
            page(value, &names, found)
        })
    }
    fn list_pages(
        &self,
        check_cancelled: &impl Fn() -> io::Result<()>,
        scoped: bool,
        parse_page: impl Fn(
            &serde_json::Value,
            &mut BTreeMap<ObjectId, String>,
        ) -> Result<Option<String>>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        let mut found = BTreeMap::new();
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            check_cancelled()?;
            let f = fixture.lock().unwrap();
            let files = f
                .files
                .iter()
                .filter(|(_, (_, bytes))| !bytes.is_empty())
                .map(|(id, (name, _))| serde_json::json!({"id":id,"name":name}))
                .collect::<Vec<_>>();
            for page in files.chunks(PAGE_SIZE) {
                parse_page(&serde_json::json!({"files":page}), &mut found)?;
            }
            return Ok(found);
        }
        check_cancelled()?;
        let scope = if scoped && self.vault.get().is_some() {
            let folders = self.vault_folders()?;
            check_cancelled()?;
            let mut parents = vec!["'root' in parents".to_owned()];
            parents.extend(
                folders
                    .iter()
                    .map(|folder| format!("'{folder}' in parents")),
            );
            format!("trashed = false and ({})", parents.join(" or "))
        } else {
            "trashed = false".to_owned()
        };
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        for _ in 0..MAX_PAGES {
            check_cancelled()?;
            let mut url = Url::parse(&format!("{}/drive/v3/files", self.base))
                .map_err(|_| Error::InvalidResponse)?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("q", &scope);
                query.append_pair("spaces", "drive");
                query.append_pair("pageSize", &PAGE_SIZE.to_string());
                query.append_pair("fields", "nextPageToken,incompleteSearch,files(id,name)");
                if let Some(ref token) = token {
                    query.append_pair("pageToken", token);
                }
            }
            let mut response = check(
                self.agent
                    .get(url.as_str())
                    .header("Authorization", self.auth.as_str())
                    .call()?,
            )?;
            if response.status() != 200 {
                return Err(Error::InvalidResponse);
            }
            token = parse_page(&json(&mut response)?, &mut found)?;
            if found.len() > 131072 {
                return Err(Error::InvalidResponse);
            }
            match &token {
                None => return Ok(found),
                Some(t) if !seen.insert(t.clone()) => return Err(Error::InvalidResponse),
                _ => {}
            }
        }
        Err(Error::InvalidResponse)
    }

    pub fn retrieve(&self, id: ObjectId, remote: &str) -> Result<Vec<u8>> {
        let mut bytes = Vec::new();
        self.download(remote, id, &mut bytes)?;
        Ok(bytes)
    }
}

fn announcement_id(filename: &str, prefix: &str) -> Option<ObjectId> {
    let digest = filename.strip_prefix(prefix)?.as_bytes();
    if digest.len() != 64
        || !digest
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
    {
        return None;
    }
    let mut bytes = [0; 32];
    for (byte, pair) in bytes.iter_mut().zip(digest.as_chunks::<2>().0) {
        let nibble = |b: u8| if b <= b'9' { b - b'0' } else { b - b'a' + 10 };
        *byte = nibble(pair[0]) << 4 | nibble(pair[1]);
    }
    Some(ObjectId(bytes))
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn pages_only_select_wanted_and_reject_duplicates() {
        let id = ObjectId([1; 32]);
        let wanted = BTreeMap::from([(name(id), id)]);
        let mut found = BTreeMap::new();
        let data = json!({"files": [{"id":"other", "name":"unrelated"}, {"id":"good_1", "name":name(id)}], "nextPageToken":"next+/="});
        assert_eq!(
            page(&data, &wanted, &mut found).unwrap().as_deref(),
            Some("next+/=")
        );
        assert_eq!(found.get(&id).unwrap(), "good_1");
        assert!(page(
            &json!({"files":[{"id":"second", "name":name(id)}]}),
            &wanted,
            &mut found
        )
        .is_err());
    }

    #[test]
    fn announcement_pages_validate_names_and_allow_retries() {
        let id = ObjectId([0xab; 32]);
        let filename = format!("announce-{}", name(id));
        let mut found = BTreeMap::new();
        let parse = |v: &serde_json::Value, found: &mut BTreeMap<ObjectId, String>| {
            page_matching(v, found, true, |name| announcement_id(name, "announce-"))
        };
        assert_eq!(
            parse(
                &json!({"files":[
            {"id":"first", "name":filename},
            {"id":"ignored", "name":format!("announce-{}", name(id).to_uppercase())},
            {"id":"short", "name":"announce-ab"}
        ], "nextPageToken":"next"}),
                &mut found
            )
            .unwrap()
            .as_deref(),
            Some("next")
        );
        parse(
            &json!({"files":[{"id":"retry", "name":filename}]}),
            &mut found,
        )
        .unwrap();
        assert_eq!(found, BTreeMap::from([(id, "first".into())]));
        assert!(parse(&json!({"files":[], "incompleteSearch":true}), &mut found).is_err());
        assert!(parse(
            &json!({"files":[{"id":"../bad", "name":filename}]}),
            &mut found
        )
        .is_err());
    }
    #[test]
    fn malformed_pages_are_rejected() {
        let wanted = BTreeMap::new();
        for data in [
            json!({}),
            json!({"files":[], "error":{}}),
            json!({"files":[], "incompleteSearch":true}),
            json!({"files":[], "nextPageToken":"bad\ntoken"}),
            json!({"files":[{"id":"../bad", "name":"x"}]}),
            json!({"files":[{"id":"ok"}]}),
        ] {
            assert!(page(&data, &wanted, &mut BTreeMap::new()).is_err());
        }
    }
}
