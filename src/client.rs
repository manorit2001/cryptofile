//! Shared, bounded request handler for Flutter and the recovery executable.
use crate::{
    publish,
    repository::{hex, parse_id, Repository},
    ObjectId, MAX_FILE,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};
use zeroize::Zeroizing;
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid request")
}
pub fn source(path: &Path) -> io::Result<Zeroizing<Vec<u8>>> {
    if !path.symlink_metadata()?.is_file() {
        return Err(invalid());
    }
    let mut file = File::open(path)?;
    let len = usize::try_from(file.metadata()?.len()).map_err(|_| invalid())?;
    if len > MAX_FILE {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0])? != 0 {
        return Err(invalid());
    }
    Ok(bytes)
}
pub fn export(root: &Path, dest: &Path, bytes: Zeroizing<Vec<u8>>) -> io::Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if parent.canonicalize()?.starts_with(root.canonicalize()?) {
        return Err(invalid());
    }
    publish(dest, &bytes)
}
pub fn key(text: &str) -> io::Result<Zeroizing<[u8; 32]>> {
    Ok(Zeroizing::new(parse_id(text)?.0))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    op: &'a str,
    secret: Option<&'a str>,
    path: Option<String>,
    name: Option<String>,
    snapshot: Option<&'a str>,
    data: Option<&'a str>,
}
pub const MAX_REQUEST: usize = MAX_FILE.div_ceil(3) * 4 + 8192;
pub fn client(root: &Path, input: &[u8]) -> io::Result<Value> {
    if input.len() > MAX_REQUEST || !root.is_absolute() {
        return Err(invalid());
    }
    let req: Request = serde_json::from_slice(input).map_err(|_| invalid())?;
    if req.op == "init" {
        return Ok(json!({"secret":hex(ObjectId(*Repository::create(root)?))}));
    }
    let repo = Repository::open(root, &*key(req.secret.ok_or_else(invalid)?)?)?;
    let path = || {
        req.path
            .as_deref()
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .ok_or_else(invalid)
    };
    let name = || req.name.as_deref().ok_or_else(invalid);
    let snapshot = || parse_id(req.snapshot.ok_or_else(invalid)?);
    match req.op {
        "list" => return Ok(json!({"versions":repo.history(&[])?})),
        "verify" => {
            repo.verify(snapshot()?)?;
        }
        "export" => export(
            root,
            path()?,
            Zeroizing::new(repo.restore(snapshot()?, name()?)?),
        )?,
        "import" => {
            let p = path()?;
            repo.import(
                p.file_name().and_then(|n| n.to_str()).ok_or_else(invalid)?,
                &source(p)?,
            )?;
        }
        "capture" => {
            let bytes = Zeroizing::new(
                STANDARD
                    .decode(req.data.ok_or_else(invalid)?)
                    .map_err(|_| invalid())?,
            );
            repo.import(name()?, &bytes)?;
        }
        _ => return Err(invalid()),
    }
    Ok(json!({"ok":true}))
}
