//! Envelope encryption of stored values.
//!
//! Each value has its own random data key. The value is encrypted with the data key, the data key
//! with the server's public key: writing needs the public key only, reading needs the private one.
//!
//! What is bound into the encryption, so that a record moved to another place does not open:
//! - the body: its algorithm and the record's kind, name and version;
//! - the wrapped key: its algorithm, the server key's id and the record's kind, name and version.
//!
//! The limit: anyone who has the public key and can write to the store can replace a value with one
//! of their own that opens. Moved, mixed or changed records are what the format detects, not a whole
//! record made anew, nor a rollback of the whole store to an older state.
//!
//! A new wrap algorithm is a new number in `WrapAlgorithm` and a `rewrap` of the wrapped keys. The
//! bodies stay as they are.

mod native;

use envelope_format as format;

pub use native::{random, sha256, Secret};

const DATA_KEY: usize = 32;
const TAG: usize = 16;
/// AES-256-GCM with a random 96-bit nonce. A data key encrypts one value once.
const BODY_AES_256_GCM: u16 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WrapAlgorithm {
    /// HPKE base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
    X25519 = 1,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Error {
    /// The stored bytes are not an envelope of a known layout.
    Malformed,
    UnknownAlgorithm,
    /// None of the given keys is the one the record names.
    UnknownKey,
    /// Changed bytes, another record's bytes or a wrong key. Which of them is not known.
    /// A whole record made anew with the public key is not rejected.
    Rejected,
    TooLarge,
    /// The cryptographic library failed.
    Internal,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    KvValue,
    GithubAppKey,
    KubeCredential,
}

impl Kind {
    /// Part of every stored record: a changed label makes the old records unreadable.
    fn label(self) -> &'static [u8] {
        match self {
            Kind::KvValue => b"kv",
            Kind::GithubAppKey => b"github-app",
            Kind::KubeCredential => b"kube",
        }
    }
}

/// The place of a value in the store.
#[derive(Clone, Copy)]
pub struct Record<'a> {
    pub kind: Kind,
    pub name: &'a str,
    pub version: u64,
}

pub struct Sealed {
    pub key_id: String,
    pub wrapped_key: Vec<u8>,
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    bytes: [u8; 32],
    id: String,
}

impl PublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; 32] = bytes.try_into().map_err(|_| Error::Malformed)?;
        let named = context(b"exodes key id 1", &[&(WrapAlgorithm::X25519 as u16).to_be_bytes(), &bytes]);
        let digest = native::sha256(&named)?;
        let mut id = String::from("key_");
        for byte in &digest[..16] {
            id.push_str(&format!("{byte:02x}"));
        }
        Ok(Self { bytes, id })
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Derived from the key, so a key and its id cannot be mismatched.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// Opens data keys. The private key may live in this process or in a device that never gives it out.
pub trait KeyOpener {
    fn key_id(&self) -> &str;
    /// `info` and `aad` are HPKE's. A failure is `Rejected`, without a cause.
    fn open_data_key(&self, wrapped: &format::Wrapped<'_>, info: &[u8], aad: &[u8]) -> Result<Secret, Error>;
}

/// A private key held in this process, wiped when dropped.
pub struct PrivateKey {
    bytes: Secret,
    public: PublicKey,
}

impl PrivateKey {
    pub fn generate() -> Result<Self, Error> {
        let (private, public) = native::keygen()?;
        Ok(Self { bytes: private, public: PublicKey::from_bytes(&public)? })
    }

    /// Any 32 bytes are a private key: compare `public().id()` with the one in use.
    pub fn from_secret(bytes: Secret) -> Result<Self, Error> {
        if bytes.as_bytes().len() != 32 {
            return Err(Error::Malformed);
        }
        let public = PublicKey::from_bytes(&native::public_key(&bytes)?)?;
        Ok(Self { bytes, public })
    }

    pub fn public(&self) -> &PublicKey {
        &self.public
    }

    /// For splitting into shares.
    pub fn secret(&self) -> &Secret {
        &self.bytes
    }
}

impl KeyOpener for PrivateKey {
    fn key_id(&self) -> &str {
        self.public.id()
    }

    fn open_data_key(&self, wrapped: &format::Wrapped<'_>, info: &[u8], aad: &[u8]) -> Result<Secret, Error> {
        if wrapped.algorithm != WrapAlgorithm::X25519 as u16 {
            return Err(Error::UnknownAlgorithm);
        }
        let encapsulated: &[u8; 32] = wrapped.encapsulated.try_into().map_err(|_| Error::Malformed)?;
        let encrypted: &[u8; DATA_KEY + TAG] = wrapped.encrypted_key.try_into().map_err(|_| Error::Malformed)?;
        native::unwrap(&self.bytes, encapsulated, info, aad, encrypted)
    }
}

pub fn seal(key: &PublicKey, record: &Record<'_>, value: &[u8]) -> Result<Sealed, Error> {
    let data_key = Secret::random(DATA_KEY)?;
    let mut nonce = [0u8; format::NONCE_LEN];
    native::random(&mut nonce)?;
    let ciphertext = native::seal_body(&data_key, &nonce, &body_context(record), value)?;
    Ok(Sealed {
        key_id: key.id.clone(),
        wrapped_key: wrap(key, record, &data_key)?,
        body: format::write_body(BODY_AES_256_GCM, &nonce, &ciphertext),
    })
}

/// `keys` are the keys in use: one, or both while a rewrap runs.
pub fn open(keys: &[&dyn KeyOpener], record: &Record<'_>, sealed: &Sealed) -> Result<Secret, Error> {
    let body = format::parse_body(&sealed.body).map_err(|_| Error::Malformed)?;
    if body.algorithm != BODY_AES_256_GCM {
        return Err(Error::UnknownAlgorithm);
    }
    let nonce: &[u8; format::NONCE_LEN] = body.nonce.try_into().map_err(|_| Error::Malformed)?;
    let data_key = unwrap(keys, record, &sealed.key_id, &sealed.wrapped_key)?;
    native::open_body(&data_key, nonce, &body_context(record), body.ciphertext)
}

/// The wrapped key of the same value for another server key. The body does not change.
pub fn rewrap(
    keys: &[&dyn KeyOpener],
    to: &PublicKey,
    record: &Record<'_>,
    key_id: &str,
    wrapped_key: &[u8],
) -> Result<Vec<u8>, Error> {
    let data_key = unwrap(keys, record, key_id, wrapped_key)?;
    wrap(to, record, &data_key)
}

fn wrap(key: &PublicKey, record: &Record<'_>, data_key: &Secret) -> Result<Vec<u8>, Error> {
    let algorithm = WrapAlgorithm::X25519 as u16;
    let (encapsulated, encrypted) =
        native::wrap(&key.bytes, &wrap_info(algorithm, &key.id), &wrap_context(record), data_key)?;
    format::write_wrapped(algorithm, &encapsulated, &encrypted).map_err(|_| Error::Internal)
}

fn unwrap(keys: &[&dyn KeyOpener], record: &Record<'_>, key_id: &str, wrapped_key: &[u8]) -> Result<Secret, Error> {
    let wrapped = format::parse_wrapped(wrapped_key).map_err(|_| Error::Malformed)?;
    let key = keys.iter().find(|key| key.key_id() == key_id).ok_or(Error::UnknownKey)?;
    let data_key = key.open_data_key(&wrapped, &wrap_info(wrapped.algorithm, key_id), &wrap_context(record))?;
    if data_key.as_bytes().len() != DATA_KEY {
        return Err(Error::Internal);
    }
    Ok(data_key)
}

fn wrap_info(algorithm: u16, key_id: &str) -> Vec<u8> {
    context(b"exodes wrap 1", &[&algorithm.to_be_bytes(), key_id.as_bytes()])
}

fn wrap_context(record: &Record<'_>) -> Vec<u8> {
    context(b"exodes data key 1", &[record.kind.label(), record.name.as_bytes(), &record.version.to_be_bytes()])
}

fn body_context(record: &Record<'_>) -> Vec<u8> {
    context(
        b"exodes body 1",
        &[
            &BODY_AES_256_GCM.to_be_bytes(),
            record.kind.label(),
            record.name.as_bytes(),
            &record.version.to_be_bytes(),
        ],
    )
}

/// Each field with its length in front, so two different lists of fields never give the same bytes.
fn context(label: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in std::iter::once(&label).chain(fields.iter()) {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

#[cfg(test)]
mod tests;
