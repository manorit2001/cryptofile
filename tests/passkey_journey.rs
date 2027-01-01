//! Exercise the same JSON/CBOR boundary as a platform passkey provider.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use ciborium::Value as Cbor;
use ring::{
    digest::{digest, SHA256},
    rand::SystemRandom,
    signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING},
};
use serde_json::json;
use std::io;
use vault_core::{
    keys::{PrfMode, Secret, VerifiedPrf},
    repository::{Authenticator, Repository},
    webauthn,
};

const RP: &str = "vault.example";
const ORIGIN: &str = "https://vault.example";
struct Provider {
    keys: Vec<EcdsaKeyPair>,
    public: Vec<u8>,
    origin: &'static str,
}

impl Authenticator for Provider {
    fn register(&mut self, rp: &str, exclude: &[u8]) -> io::Result<(Vec<u8>, Vec<u8>)> {
        let alg = &ECDSA_P256_SHA256_ASN1_SIGNING;
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap();
        let point = pair.public_key().as_ref();
        let cose = Cbor::Map(vec![
            (1.into(), 2.into()),
            (3.into(), (-7).into()),
            ((-1).into(), 1.into()),
            ((-2).into(), Cbor::Bytes(point[1..33].to_vec())),
            ((-3).into(), Cbor::Bytes(point[33..].to_vec())),
        ]);
        let id = self.keys.len() as u8;
        let mut auth = digest(&SHA256, rp.as_bytes()).as_ref().to_vec();
        auth.push(0x45);
        auth.extend([0; 20]);
        auth.extend([0, 1, id]);
        ciborium::into_writer(&cose, &mut auth).unwrap();
        let mut att = Vec::new();
        ciborium::into_writer(
            &Cbor::Map(vec![
                ("fmt".into(), "none".into()),
                ("attStmt".into(), Cbor::Map(vec![])),
                ("authData".into(), Cbor::Bytes(auth)),
            ]),
            &mut att,
        )
        .unwrap();
        let challenge = [id; 32];
        let data =
            json!({"type":"webauthn.create","challenge":B64.encode(challenge),"origin":ORIGIN});
        let response = json!({"type":"public-key","id":B64.encode([id]),"rawId":B64.encode([id]),"response":{"clientDataJSON":B64.encode(data.to_string()),"attestationObject":B64.encode(att)}});
        let registered = webauthn::registration(&response, rp, ORIGIN, &challenge, exclude)?;
        assert_eq!(registered.1, point);
        self.keys.push(pair);
        Ok(registered)
    }
    fn select(&mut self, public: &[u8]) -> io::Result<()> {
        self.public = public.to_vec();
        Ok(())
    }
}
impl VerifiedPrf for Provider {
    fn mode(&self) -> PrfMode {
        PrfMode::Passkey
    }
    fn evaluate(
        &mut self,
        rp: &str,
        id: &[u8],
        salt: &[u8; 32],
        challenge: &[u8; 32],
    ) -> io::Result<Secret> {
        let options = webauthn::assertion_options(rp, id, salt, challenge)?;
        let input = &options["extensions"]["prf"]["eval"]["first"];
        assert_eq!(input, &B64.encode(salt));
        let requested = B64.decode(input.as_str().unwrap()).unwrap();
        let result_bytes = digest(&SHA256, &[id, &requested].concat());
        let client =
            json!({"type":"webauthn.get","origin":self.origin,"challenge":options["challenge"]})
                .to_string();
        let mut auth = digest(&SHA256, rp.as_bytes()).as_ref().to_vec();
        auth.extend([5, 0, 0, 0, 1]);
        let signed = [auth.as_slice(), digest(&SHA256, client.as_bytes()).as_ref()].concat();
        let sig = self.keys[id[0] as usize]
            .sign(&SystemRandom::new(), &signed)
            .unwrap();
        let result = json!({"type":"public-key","id":B64.encode(id),"rawId":B64.encode(id),"response":{"clientDataJSON":B64.encode(client),"authenticatorData":B64.encode(auth),"signature":B64.encode(sig)},"clientExtensionResults":{"prf":{"results":{"first":B64.encode(result_bytes)}}}});
        let (secret, _) =
            webauthn::verify_assertion(result, rp, ORIGIN, id, &self.public, challenge, 0)?;
        Ok(secret)
    }
}

#[test]
fn registered_credentials_reopen_after_backup_drill_and_reject_wrong_origin() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path().join("vault");
    let backup = dir.path().join("backup");
    let mut provider = Provider {
        keys: vec![],
        public: vec![],
        origin: ORIGIN,
    };
    Repository::create_hardware(&root, RP, &mut provider, false)?;
    let repo = Repository::open_hardware(&root, RP, &mut provider, false)?;
    repo.backup(&backup)?;
    Repository::drill(&root, &backup, RP, &mut provider)?;
    let head = repo.import("proof", b"fixture")?;
    drop(repo);
    provider.origin = "https://other.example";
    assert!(Repository::open_hardware(&root, RP, &mut provider, false).is_err());
    provider.origin = ORIGIN;
    let reopened = Repository::open_hardware(&root, RP, &mut provider, false)?;
    assert_eq!(reopened.restore(head, "proof")?, b"fixture");
    Ok(())
}
