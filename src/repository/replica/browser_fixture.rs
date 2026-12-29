//! Synthetic credentials only. Never include this fixture in a web build.
use super::*;
use crate::{
    keys::PrfMode,
    pairing_channel::{Package, MAGIC},
    ObjectStorage,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ring::{
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use serde_json::json;

struct Passkey {
    id: [u8; 32],
    public: Vec<u8>,
    prf: Secret,
    salt: Option<[u8; 32]>,
}

impl Authenticator for Passkey {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        assert_eq!(rp, "localhost");
        assert!(exclude.is_empty());
        Ok((self.id.to_vec(), self.public.clone()))
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        assert_eq!(public, self.public);
        Ok(())
    }
}
impl VerifiedPrf for Passkey {
    fn mode(&self) -> PrfMode {
        PrfMode::Passkey
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        _: &[u8; 32],
    ) -> io::Result<Secret> {
        assert_eq!(rp, "localhost");
        assert_eq!(id, self.id);
        assert_eq!(self.salt.get_or_insert(*salt), salt);
        Ok(self.prf.clone())
    }
}

#[test]
#[ignore = "set CF_BROWSER_FIXTURE to a new JSON path for browser E2E tests"]
fn generate() -> io::Result<()> {
    let path = std::env::var_os("CF_BROWSER_FIXTURE").expect("set CF_BROWSER_FIXTURE");
    let rng = SystemRandom::new();
    let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
    let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
    let key = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
    let mut provider = Passkey {
        id: random()?,
        public: key.public_key().as_ref().to_vec(),
        prf: Secret::new(random()?),
        salt: None,
    };
    let tmp = tempfile::tempdir()?;
    let root = tmp.path().join("vault");
    let pins = tmp.path().join("pins");
    Repository::setup_hardware(&root, "localhost", &mut provider, false, true)?;
    Repository::initialize_checkpoint(&root, &pins)?;
    let repo =
        Repository::open_hardware(&root, "localhost", &mut provider, false)?.checked(&pins)?;
    let name = "hello.txt";
    let content = "Hello from the native vault!\n";
    let head = repo.import(name, content.as_bytes())?;
    assert_eq!(repo.restore(head, name)?, content.as_bytes());
    let mut ids = repo.verify(head)?.into_iter().collect();
    let announcement = repo.seal_announcement(head, &ids)?;
    assert_eq!(repo.open_announcement(announcement)?, (head, ids.clone()));
    ids.insert(announcement);
    let mut objects = BTreeMap::new();
    for id in ids {
        let bytes = root.read_object(id)?;
        assert_eq!(blake3::hash(&bytes).as_bytes(), &id.0);
        objects.insert(hex(id), B64.encode(bytes));
    }
    // Pairing normally assembles these pins after a successful Drive round trip.
    let invitation = [
        MAGIC.as_slice(),
        blake3::hash(&repo.header).as_bytes(),
        &head.0,
        &announcement.0,
        &repo.header,
    ]
    .concat();
    let parsed = Package::parse(&invitation)?;
    assert_eq!(parsed.header, repo.header);
    assert_eq!((parsed.head, parsed.announcement), (head, announcement));
    // Expose the second update only after the browser publishes its own edit.
    let mut updates = Vec::new();
    let mut inventory = repo.verify(head)?.into_iter().collect::<BTreeSet<_>>();
    for text in ["Native fast-forward", "Concurrent native edit"] {
        let next = repo.import(name, text.as_bytes())?;
        inventory.extend(repo.verify(next)?);
        let digest = repo.seal_announcement(next, &inventory)?;
        assert_eq!(repo.open_announcement(digest)?, (next, inventory.clone()));
        let mut data = BTreeMap::new();
        for &id in inventory.iter().chain([&digest]) {
            data.insert(hex(id), B64.encode(root.read_object(id)?));
        }
        updates.push(json!({"objects": data, "announcement": hex(digest), "content": text}));
    }
    let fixture = json!({
        "updates": updates,
        "header": B64.encode(&repo.header), "invitation": B64.encode(invitation),
        "vaultId": format!("{:032x}",u128::from_be_bytes(repo.vault)),
        "head": hex(head), "snapshots": [hex(head)], "announcement": hex(announcement),
        "objects": objects, "fileName": name, "content": content,
        "credential": {"id": B64.encode(provider.id), "pkcs8": B64.encode(doc.as_ref()),
            "prf": B64.encode(*provider.prf), "salt": B64.encode(provider.salt.unwrap())}
    });
    serde_json::to_writer(File::create_new(path)?, &fixture)?;
    Ok(())
}
