use super::*;

const MAX_PAYLOAD: usize = 96 * 1024;
const MAX_FILES: usize = 1;

fn filename(label: &str) -> Result<String> {
    if label != "offer"
        && (label.len() != 64
            || !label
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(format!("cf-pair-v1-{label}"))
}

impl Drive {
    pub(crate) fn pairing_put(
        &self,
        label: &str,
        data: &[u8],
        check_cancel: &impl Fn() -> io::Result<()>,
    ) -> Result<String> {
        let name = filename(label)?;
        if self.vault.get().is_some() || data.len() > MAX_PAYLOAD {
            return Err(Error::InvalidResponse);
        }
        check_cancel()?;
        #[cfg(test)]
        let remote = if let Some(fixture) = &self.fixture {
            let fixture = fixture.lock().unwrap();
            (0..)
                .map(|n| format!("pair{n}"))
                .find(|id| !fixture.files.contains_key(id))
                .ok_or(Error::InvalidResponse)?
        } else {
            self.generate_id()?
        };
        #[cfg(not(test))]
        let remote = self.generate_id()?;
        validate_id(&remote)?;
        check_cancel()?;
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            fixture
                .lock()
                .unwrap()
                .files
                .insert(remote.clone(), (name, data.to_vec()));
            self.pairing_owned
                .lock()
                .map_err(|_| Error::InvalidResponse)?
                .insert(remote.clone());
            return Ok(remote);
        }
        // Multipart avoids resumable-upload edge cases for empty payloads.
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| io::Error::other("entropy unavailable"))?;
        let boundary = format!(
            "cf-{}",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        if data
            .windows(boundary.len())
            .any(|part| part == boundary.as_bytes())
        {
            return Err(Error::InvalidResponse);
        }
        let metadata = serde_json::to_string(&serde_json::json!({"id":remote,"name":name}))
            .map_err(|_| Error::InvalidResponse)?;
        let mut body = format!("--{boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n{metadata}\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\n\r\n").into_bytes();
        body.extend_from_slice(data);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let mut response = check(
            self.agent
                .post(format!(
                    "{}/upload/drive/v3/files?uploadType=multipart&fields=id",
                    self.base
                ))
                .header("Authorization", self.auth.as_str())
                .header(
                    "Content-Type",
                    format!("multipart/related; boundary={boundary}"),
                )
                .send(body.as_slice())?,
        )?;
        if !matches!(response.status().as_u16(), 200 | 201) || json(&mut response)?["id"] != remote
        {
            return Err(Error::InvalidResponse);
        }
        self.pairing_owned
            .lock()
            .map_err(|_| Error::InvalidResponse)?
            .insert(remote.clone());
        Ok(remote)
    }

    pub(crate) fn pairing_get(
        &self,
        label: &str,
        check_cancel: &impl Fn() -> io::Result<()>,
    ) -> Result<Vec<Vec<u8>>> {
        let name = filename(label)?;
        if self.vault.get().is_some() {
            return Err(Error::InvalidResponse);
        }
        check_cancel()?;
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            let fixture = fixture.lock().unwrap();
            let mut out = Vec::new();
            for (_, (_, data)) in fixture
                .files
                .iter()
                .rev()
                .filter(|(_, (n, _))| n == &name)
                .take(MAX_FILES)
            {
                check_cancel()?;
                if data.len() > MAX_PAYLOAD {
                    return Err(Error::InvalidResponse);
                }
                out.push(data.clone());
            }
            return Ok(out);
        }
        let mut url = Url::parse(&format!("{}/drive/v3/files", self.base))
            .map_err(|_| Error::InvalidResponse)?;
        url.query_pairs_mut()
            .append_pair("q", &format!("name = '{name}' and trashed = false"))
            .append_pair("spaces", "drive")
            .append_pair("pageSize", "1")
            .append_pair("orderBy", "createdTime desc")
            .append_pair("fields", "files(id),incompleteSearch");
        let mut response = check(
            self.agent
                .get(url.as_str())
                .header("Authorization", self.auth.as_str())
                .call()?,
        )?;
        if response.status() != 200 {
            return Err(Error::InvalidResponse);
        }
        // Bound the list independently of the server's requested page size.
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(16385)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::Transient)?;
        if bytes.len() > 16384 {
            return Err(Error::InvalidResponse);
        }
        let list: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| Error::InvalidResponse)?;
        if list.get("incompleteSearch").is_some_and(|v| v != false) || list.get("error").is_some() {
            return Err(Error::InvalidResponse);
        }
        let files = list
            .get("files")
            .and_then(|v| v.as_array())
            .ok_or(Error::InvalidResponse)?;
        if files.len() > MAX_FILES {
            return Err(Error::InvalidResponse);
        }
        let mut out = Vec::with_capacity(files.len());
        for file in files {
            check_cancel()?;
            let id = file
                .get("id")
                .and_then(|v| v.as_str())
                .ok_or(Error::InvalidResponse)?;
            validate_id(id)?;
            let mut response = check(
                self.agent
                    .get(format!("{}/drive/v3/files/{id}?alt=media", self.base))
                    .header("Authorization", self.auth.as_str())
                    .header("Accept-Encoding", "identity")
                    .call()?,
            )?;
            if response.status() != 200 {
                return Err(Error::InvalidResponse);
            }
            let mut data = Vec::new();
            response
                .body_mut()
                .as_reader()
                .take((MAX_PAYLOAD + 1) as u64)
                .read_to_end(&mut data)
                .map_err(|_| Error::Transient)?;
            if data.len() > MAX_PAYLOAD {
                return Err(Error::InvalidResponse);
            }
            out.push(data);
        }
        Ok(out)
    }

    pub(crate) fn pairing_delete(&self, remote: &str) -> Result<()> {
        validate_id(remote)?;
        let mut owned = self
            .pairing_owned
            .lock()
            .map_err(|_| Error::InvalidResponse)?;
        if !owned.contains(remote) {
            return Err(Error::InvalidResponse);
        }
        #[cfg(test)]
        if let Some(fixture) = &self.fixture {
            fixture.lock().unwrap().files.remove(remote);
            owned.remove(remote);
            return Ok(());
        }
        let response = self
            .agent
            .delete(format!("{}/drive/v3/files/{remote}", self.base))
            .header("Authorization", self.auth.as_str())
            .call()?;
        if response.status() != 204 {
            check(response)?;
            return Err(Error::InvalidResponse);
        }
        owned.remove(remote);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mailbox_bounds_and_ownership() {
        let drive = Drive::offline();
        let check = || Ok(());
        assert!(drive.pairing_put("bad'", b"x", &check).is_err());
        assert!(drive
            .pairing_put("offer", &vec![0; MAX_PAYLOAD + 1], &check)
            .is_err());
        let id = drive.pairing_put("offer", b"hello", &check).unwrap();
        assert_eq!(
            drive.pairing_get("offer", &check).unwrap(),
            vec![b"hello".to_vec()]
        );
        assert!(drive.pairing_delete("../bad").is_err());
        assert!(Drive::offline().pairing_delete(&id).is_err());
        drive.pairing_delete(&id).unwrap();
        assert!(drive.pairing_get("offer", &check).unwrap().is_empty());
        let empty = drive.pairing_put(&"a".repeat(64), b"", &check).unwrap();
        assert_eq!(
            drive.pairing_get(&"a".repeat(64), &check).unwrap(),
            vec![Vec::<u8>::new()]
        );
        drive.pairing_delete(&empty).unwrap();
    }

    #[test]
    fn latest_and_hostile_fixture_are_bounded() {
        let drive = Drive::offline();
        let check = || Ok(());
        drive.pairing_put("offer", b"old", &check).unwrap();
        drive.pairing_put("offer", b"new", &check).unwrap();
        assert_eq!(
            drive.pairing_get("offer", &check).unwrap(),
            vec![b"new".to_vec()]
        );
        drive
            .fixture
            .as_ref()
            .unwrap()
            .lock()
            .unwrap()
            .files
            .insert(
                "zzz".into(),
                ("cf-pair-v1-offer".into(), vec![0; MAX_PAYLOAD + 1]),
            );
        assert!(drive.pairing_get("offer", &check).is_err());
        assert!(drive
            .pairing_get("offer", &|| Err(io::ErrorKind::Interrupted.into()))
            .is_err());
        assert!(Drive::offline()
            .for_vault(&[0; 16])
            .pairing_get("offer", &check)
            .is_err());
    }
}
