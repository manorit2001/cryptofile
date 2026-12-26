use super::*;

const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 10_000;
const MAX_TOKEN: usize = 2048;

fn page(
    value: &serde_json::Value,
    wanted: &BTreeMap<String, ObjectId>,
    found: &mut BTreeMap<ObjectId, String>,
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
        if let Some(id) = wanted.get(filename) {
            if found.insert(*id, remote.into()).is_some() {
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
    pub fn discover(
        &self,
        wanted: &BTreeSet<ObjectId>,
        check_cancelled: impl Fn() -> io::Result<()>,
    ) -> Result<BTreeMap<ObjectId, String>> {
        let names: BTreeMap<_, _> = wanted.iter().map(|id| (name(*id), *id)).collect();
        let mut found = BTreeMap::new();
        let mut token: Option<String> = None;
        let mut seen = BTreeSet::new();
        if wanted.is_empty() {
            return Ok(found);
        }
        for _ in 0..MAX_PAGES {
            check_cancelled()?;
            let mut url = Url::parse(&format!("{}/drive/v3/files", self.base))
                .map_err(|_| Error::InvalidResponse)?;
            {
                let mut query = url.query_pairs_mut();
                query.append_pair("q", "trashed = false");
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
            token = page(&json(&mut response)?, &names, &mut found)?;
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
