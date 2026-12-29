//! Canonical signed inventory shared by Drive replication and paired reads.
use super::{invalid, io, BTreeSet, ObjectId, Signature, VerifyingKey, Zeroizing};
use crate::MAX_CHUNK;

pub(crate) const DOMAIN: &[u8] = b"cryptofile snapshot announcement v1\0";
const MAGIC: &[u8; 8] = b"CFA\0\0\0\0\x01";
const FIXED: usize = 8 + 32 + 4 + 64;

pub(crate) fn key(vault_key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(
        "cryptofile Drive announcements v1",
        vault_key,
    ))
}

#[cfg(any(not(target_arch = "wasm32"), test))]
pub(crate) fn encode(
    snapshot: ObjectId,
    objects: &BTreeSet<ObjectId>,
    header: &[u8],
    signer: &ed25519_dalek::SigningKey,
) -> io::Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    if !objects.contains(&snapshot) {
        return Err(invalid());
    }
    let len = objects
        .len()
        .checked_mul(32)
        .and_then(|n| n.checked_add(FIXED))
        .ok_or_else(invalid)?;
    if len > MAX_CHUNK {
        return Err(invalid());
    }
    let mut bytes = Vec::with_capacity(len);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&snapshot.0);
    bytes.extend_from_slice(&(objects.len() as u32).to_be_bytes());
    for id in objects {
        bytes.extend_from_slice(&id.0);
    }
    let message = [DOMAIN, blake3::hash(header).as_bytes(), &bytes].concat();
    bytes.extend_from_slice(&signer.sign(&message).to_bytes());
    Ok(bytes)
}

pub(crate) fn decode(
    bytes: &[u8],
    id: ObjectId,
    vault_key: &[u8; 32],
    header: &[u8],
    signer: VerifyingKey,
) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
    let plain = Zeroizing::new(crate::decrypt_chunk(&key(vault_key), id, bytes)?);
    read(&plain, header, signer)
}

pub(crate) fn read(
    bytes: &[u8],
    header: &[u8],
    signer: VerifyingKey,
) -> io::Result<(ObjectId, BTreeSet<ObjectId>)> {
    if bytes.len() < FIXED || bytes.len() > MAX_CHUNK || &bytes[..8] != MAGIC {
        return Err(invalid());
    }
    let snapshot = ObjectId(bytes[8..40].try_into().map_err(|_| invalid())?);
    let count = u32::from_be_bytes(bytes[40..44].try_into().map_err(|_| invalid())?) as usize;
    let expected = count
        .checked_mul(32)
        .and_then(|n| n.checked_add(FIXED))
        .ok_or_else(invalid)?;
    if bytes.len() != expected {
        return Err(invalid());
    }
    let (body, sig) = bytes.split_at(bytes.len() - 64);
    let message = [DOMAIN, blake3::hash(header).as_bytes(), body].concat();
    signer
        .verify_strict(
            &message,
            &Signature::from_slice(sig).map_err(|_| invalid())?,
        )
        .map_err(|_| invalid())?;
    let mut objects = BTreeSet::new();
    let mut previous = None;
    for chunk in body[44..].as_chunks::<32>().0 {
        let id = ObjectId(*chunk);
        if previous.is_some_and(|prev| prev >= id) {
            return Err(invalid());
        }
        objects.insert(id);
        previous = Some(id);
    }
    if !objects.contains(&snapshot) {
        return Err(invalid());
    }
    Ok((snapshot, objects))
}
