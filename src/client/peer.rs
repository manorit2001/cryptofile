use super::*;
use crate::keys::{Device, Grant, Request as Pairing};

pub(super) fn decode<T: serde::de::DeserializeOwned>(text: &str) -> io::Result<T> {
    serde_json::from_slice(&STANDARD.decode(text).map_err(|_| invalid())?).map_err(|_| invalid())
}

pub(super) fn operate(
    root: &Path,
    req: &Request<'_>,
    store: &dyn Custody,
    check: impl Fn() -> io::Result<()>,
) -> io::Result<Value> {
    let header = parse_id(req.header.ok_or_else(invalid)?)?;
    let slot = format!("peer-{}", hex(header));
    let (device, request) = match store.load(&slot) {
        Ok(saved) => {
            let key = Zeroizing::new(
                saved
                    .get(..32)
                    .ok_or_else(invalid)?
                    .try_into()
                    .map_err(|_| invalid())?,
            );
            (
                Device::from_secret(key),
                serde_json::from_slice::<Pairing>(&saved[32..])?,
            )
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound && req.op == "peer-request" => {
            let device = Device::generate()?;
            let request = Repository::peer_request(root, header.0, &device)?;
            let data = serde_json::to_vec(&request)?;
            let mut saved = Zeroizing::new(Vec::with_capacity(32 + data.len()));
            saved.extend_from_slice(&*device.secret());
            saved.extend_from_slice(&data);
            check()?;
            store.save(&slot, &saved)?;
            (device, request)
        }
        Err(e) => return Err(e),
    };
    if req.op == "peer-request" {
        return Ok(
            json!({"ok":true,"request":STANDARD.encode(serde_json::to_vec(&request)?),"code":hex(ObjectId(request.code()?))}),
        );
    }
    let grant: Grant = decode(req.data.ok_or_else(invalid)?)?;
    let snapshot = parse_id(req.snapshot.ok_or_else(invalid)?)?;
    check()?;
    if req.op == "peer-list" {
        let files = Repository::peer_list(root, header.0, snapshot, &device, request, &grant)?;
        return Ok(json!({"ok":true,"files":files}));
    }
    let path = Path::new(req.path.as_deref().ok_or_else(invalid)?);
    if !path.is_absolute() {
        return Err(invalid());
    }
    let (store, directory) =
        Repository::peer_directory(root, header.0, snapshot, &device, request, &grant)?;
    let name = req.name.as_deref().ok_or_else(invalid)?;
    export_guarded(root, path, |f| directory.restore_to(&store, name, f), check)?;
    Ok(json!({"ok":true}))
}
