//! Offline recovery and the local Flutter subprocess interface.
use serde_json::{json, Value};
use std::{
    env,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};
use vault_core::client::{client, export, export_file, import_file, key, MAX_REQUEST};
use vault_core::{
    repository::{hex, parse_id, Repository},
    FileVersion, ObjectId, Store,
};
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid request")
}
fn read(reader: impl Read, limit: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(Vec::new());
    reader.take(limit as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > limit {
        return Err(invalid());
    }
    Ok(buf)
}
fn id16(text: &str) -> io::Result<[u8; 16]> {
    if text.len() != 32 || !text.is_ascii() {
        return Err(invalid());
    }
    let mut bytes = [0; 16];
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).map_err(|_| invalid())?
    }
    Ok(bytes)
}
fn run() -> io::Result<Value> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [op, root, rest @ ..] = args.as_slice() else {
        return Err(invalid());
    };
    let root = Path::new(root);
    if op == "client" && rest.is_empty() {
        let input = read(io::stdin(), MAX_REQUEST)?;
        return client(root, &input);
    }
    if op == "init" && rest.is_empty() {
        return Ok(json!({"secret":hex(ObjectId(*Repository::create(root)?))}));
    }
    let buf = read(io::stdin(), 66)?;
    let secret = key(std::str::from_utf8(&buf).map_err(|_| invalid())?.trim_end())?;
    if let ("restore-file", [vault, file, generation, id, dest]) = (op.as_str(), rest) {
        let version = FileVersion {
            vault_id: id16(vault)?,
            file_id: id16(file)?,
            generation: generation.parse().map_err(|_| invalid())?,
        };
        if !root.is_dir() {
            return Err(invalid());
        }
        let bytes =
            Zeroizing::new(Store::open(root)?.restore_file(&secret, version, parse_id(id)?)?);
        export(root, Path::new(dest), bytes)?;
        return Ok(json!({"ok":true}));
    }
    let repo = Repository::open(root, &secret)?;
    match (op.as_str(), rest) {
        ("list", pins) => {
            let pins = pins
                .iter()
                .map(|p| parse_id(p))
                .collect::<io::Result<Vec<_>>>()?;
            Ok(json!({"versions":repo.history(&pins)?}))
        }
        ("import", [path]) => {
            let id = import_file(&repo, Path::new(path))?;
            Ok(json!({"snapshot":hex(id)}))
        }
        ("layouts", []) => {
            Ok(json!({"layouts":repo.layouts()?.into_iter().map(hex).collect::<Vec<_>>()}))
        }
        ("backup", [dest]) => {
            repo.backup(Path::new(dest))?;
            Ok(json!({"ok":true}))
        }
        ("enqueue", [id]) => Ok(json!({"pending":repo.enqueue(parse_id(id)?)?})),
        ("protect", [id, percent]) => Ok(
            json!({"layouts":repo.protect(parse_id(id)?,percent.parse().map_err(|_|invalid())?)?.into_iter().map(hex).collect::<Vec<_>>()}),
        ),
        ("repair-from", [saved, dest, layouts @ ..]) if !layouts.is_empty() => {
            if !Path::new(saved).is_dir() {
                return Err(invalid());
            }
            let saved = Store::open(saved)?;
            let target = Store::open(dest)?;
            for layout in layouts {
                repo.repair_with_layout(&saved, &target, parse_id(layout)?)?
            }
            Ok(json!({"ok":true}))
        }
        ("repair", [dest, layouts @ ..]) if !layouts.is_empty() => {
            let target = Store::open(dest)?;
            for layout in layouts {
                repo.repair(&target, parse_id(layout)?)?
            }
            Ok(json!({"ok":true}))
        }
        ("verify", [id]) => Ok(json!({"verified_objects":repo.verify(parse_id(id)?)?.len()})),
        ("restore", [id, name, dest]) => {
            export_file(&repo, root, parse_id(id)?, name, Path::new(dest))?;
            Ok(json!({"ok":true}))
        }
        _ => Err(invalid()),
    }
}
fn main() -> ExitCode {
    let request = vault_core::diagnostics::Request::new(&env::args().nth(1).unwrap_or_default());
    let result = run();
    request.finish(&result);
    match result {
        Ok(value) => {
            println!("{value}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("vault: {}", e.kind());
            ExitCode::FAILURE
        }
    }
}
