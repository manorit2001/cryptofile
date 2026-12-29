//! Drive pairing channel shared by browser and native transports.
use crate::keys::{random, Secret};
use chacha20poly1305::{aead::Aead, KeyInit, XChaCha20Poly1305};
use std::io;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid request")
}

pub struct Channel {
    key: Secret,
    pub label: String,
    pub code: String,
}
pub fn label(public: &[u8]) -> String {
    blake3::hash(public).to_hex().to_string()
}
impl Channel {
    pub fn new(
        secret: StaticSecret,
        peer: [u8; 32],
        owner: bool,
        account: &str,
    ) -> io::Result<Self> {
        let own = PublicKey::from(&secret).to_bytes();
        let shared = secret.diffie_hellman(&PublicKey::from(peer));
        if !shared.was_contributory() || own == peer {
            return Err(invalid());
        }
        let (source, target) = if owner { (own, peer) } else { (peer, own) };
        let mut hash = blake3::Hasher::new_derive_key("cryptofile Drive pairing v1");
        hash.update(shared.as_bytes())
            .update(&source)
            .update(&target)
            .update(account.as_bytes());
        let mut output = hash.finalize_xof();
        let mut key = Zeroizing::new([0; 32]);
        output.fill(&mut *key);
        let mut comparison = [0; 12];
        output.fill(&mut comparison);
        let code = comparison
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[a, b]| format!("{a:02X}{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        Ok(Self {
            key,
            label: label(&target),
            code,
        })
    }
    pub fn seal(&self, bytes: &[u8]) -> io::Result<Vec<u8>> {
        let nonce = random::<24>()?;
        let mut data = nonce.to_vec();
        data.extend(
            XChaCha20Poly1305::new((&*self.key).into())
                .encrypt((&nonce).into(), bytes)
                .map_err(|_| invalid())?,
        );
        Ok(data)
    }
    pub fn open(&self, data: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
        let (nonce, body) = data.split_at_checked(24).ok_or_else(invalid)?;
        XChaCha20Poly1305::new((&*self.key).into())
            .decrypt(nonce.into(), body)
            .map(Zeroizing::new)
            .map_err(|_| invalid())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_arch = "wasm32")]
    use wasm_bindgen_test::wasm_bindgen_test as test;

    #[test]
    fn invitation_requires_matching_devices_roles_and_account() -> io::Result<()> {
        let source = StaticSecret::from(random::<32>()?);
        let target = StaticSecret::from(random::<32>()?);
        let a = PublicKey::from(&source).to_bytes();
        let b = PublicKey::from(&target).to_bytes();
        let sender = Channel::new(source.clone(), b, true, "alice")?;
        let receiver = Channel::new(target.clone(), a, false, "alice")?;
        assert_eq!(sender.code, receiver.code);
        assert_eq!(sender.code.split_whitespace().count(), 6);
        assert_eq!(sender.label, receiver.label);
        let mut data = sender.seal(b"current checkpoint")?;
        assert_eq!(&**receiver.open(&data)?, b"current checkpoint");
        for other in [
            Channel::new(target.clone(), a, true, "alice")?,
            Channel::new(target, a, false, "bob")?,
            Channel::new(StaticSecret::from(random::<32>()?), a, false, "alice")?,
        ] {
            assert_ne!(sender.code, other.code);
            assert!(other.open(&data).is_err());
        }
        assert!(Channel::new(source.clone(), a, true, "alice").is_err());
        assert!(Channel::new(source, [0; 32], true, "alice").is_err());
        data[24] ^= 1;
        assert!(receiver.open(&data).is_err());
        assert!(receiver.open(&data[..23]).is_err());
        Ok(())
    }
}
