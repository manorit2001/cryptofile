//! Short-lived, one-use pairing keys never leave the WebAssembly instance.
use super::*;
use wasm_bindgen::prelude::*;
use web_time::{Instant, SystemTime, UNIX_EPOCH};

fn failed() -> JsError {
    JsError::new("Invalid or expired pairing")
}

fn now() -> Result<u64, JsError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failed())?
        .as_secs())
}

#[wasm_bindgen]
pub struct Pairing {
    started: Instant,
    channel: Channel,
    sender: bool,
}

#[wasm_bindgen]
pub struct Offer {
    started: Instant,
    secret: StaticSecret,
    issued: u64,
}

#[wasm_bindgen]
impl Offer {
    pub fn create() -> Result<Offer, JsError> {
        Ok(Self {
            started: Instant::now(),
            secret: StaticSecret::from(random::<32>()?),
            issued: now()?,
        })
    }

    pub fn message(&self) -> Vec<u8> {
        [
            self.issued.to_be_bytes().as_slice(),
            PublicKey::from(&self.secret).as_bytes(),
        ]
        .concat()
    }

    pub fn reply_label(&self) -> String {
        label(PublicKey::from(&self.secret).as_bytes())
    }

    pub fn accept(self, reply: &[u8], account: &str) -> Result<Pairing, JsError> {
        if self.started.elapsed() >= TTL || account.is_empty() {
            return Err(failed());
        }
        let channel = Channel::new(
            self.secret,
            reply.try_into().map_err(|_| failed())?,
            true,
            account,
        )?;
        Ok(Pairing {
            started: self.started,
            channel,
            sender: true,
        })
    }
}

#[wasm_bindgen]
pub struct Join {
    reply: [u8; 32],
    reply_label: String,
    pairing: Pairing,
}

#[wasm_bindgen]
impl Join {
    pub fn create(offer: &[u8], account: &str) -> Result<Join, JsError> {
        if account.is_empty() {
            return Err(failed());
        }
        let public = offer_key(offer, now()?).ok_or_else(failed)?;
        let secret = StaticSecret::from(random::<32>()?);
        let reply = PublicKey::from(&secret).to_bytes();
        let channel = Channel::new(secret, public, false, account)?;
        Ok(Self {
            reply,
            reply_label: label(&public),
            pairing: Pairing {
                started: Instant::now(),
                channel,
                sender: false,
            },
        })
    }

    pub fn reply(&self) -> Vec<u8> {
        self.reply.to_vec()
    }
    pub fn reply_label(&self) -> String {
        self.reply_label.clone()
    }
    pub fn finish(self) -> Pairing {
        self.pairing
    }
}

#[wasm_bindgen]
impl Pairing {
    pub fn code(&self) -> String {
        self.channel.code.clone()
    }
    pub fn label(&self) -> String {
        self.channel.label.clone()
    }

    pub fn approve(self, package: &[u8]) -> Result<Vec<u8>, JsError> {
        if !self.sender || self.started.elapsed() >= TTL {
            return Err(failed());
        }
        Package::parse(package)?;
        Ok(self.channel.seal(package)?)
    }

    pub fn receive(self, message: &[u8]) -> Result<Invitation, JsError> {
        if self.sender || self.started.elapsed() >= TTL || message.len() >= MAX_PACKAGE + 40 {
            return Err(failed());
        }
        let bytes = self.channel.open(message)?;
        let package = Package::parse(&bytes)?;
        Ok(Invitation {
            header: package.header.to_vec(),
            head: package.head,
            announcement: package.announcement,
        })
    }
}

// Pins still require credential and signed history verification before publication.
#[wasm_bindgen]
pub struct Invitation {
    header: Vec<u8>,
    head: ObjectId,
    announcement: ObjectId,
}

#[wasm_bindgen]
impl Invitation {
    pub fn header(&self) -> Vec<u8> {
        self.header.clone()
    }
    pub fn head(&self) -> String {
        blake3::Hash::from_bytes(self.head.0).to_hex().to_string()
    }
    pub fn announcement_prefix(&self) -> String {
        format!("cf-head-v1-{}-", blake3::hash(&self.header).to_hex())
    }
    pub fn announcement(&self) -> String {
        blake3::Hash::from_bytes(self.announcement.0)
            .to_hex()
            .to_string()
    }
}
