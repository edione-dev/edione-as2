//! The cryptography of AS2 (RFC 4130) in pure Rust: signing, checking signatures, decrypting, and the MIC.
//!
//! It does no HTTP and doesn't write the MDN's text: that is your program's part. It opens no files, needs no clock
//! and no network, so it also runs as WebAssembly (`wasm32-wasip1`).
//!
//! ```no_run
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let (content_type, body) = ("", b"");
//! use edione_as2::{open, Certificate, Digest, PrivateKey};
//!
//! let key = PrivateKey::from_pem(&std::fs::read_to_string("our.key")?)?;
//! let ours = Certificate::from_pem(&std::fs::read_to_string("our.pem")?)?;
//! let partner = Certificate::from_pem(&std::fs::read_to_string("partner.pem")?)?;
//!
//! match open(content_type, "", body, &key, &ours, Some(&partner)) {
//!     Ok(m) => println!("{} bytes, MIC {}", m.payload.len(), m.mic.get(Digest::Sha256)),
//!     Err(e) => {
//!         eprintln!("{e}"); // the real reason: for your log only
//!         println!("processed/error: {}", e.disposition()); // for the partner
//!     }
//! }
//! # Ok(()) }
//! ```
#![forbid(unsafe_code)]

mod der;
mod error;
mod keys;
mod mime;
mod open;
mod sign;

pub use error::{Error, ErrorKind};
pub use keys::{Certificate, PrivateKey};
pub use open::open;
pub use sign::{sign, verify};

use base64::{engine::general_purpose::STANDARD, Engine};
use sha2::Digest as _;

/// The digests that are accepted. No MD5 and no SHA-1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Digest {
    Sha256,
    Sha384,
    Sha512,
}

impl Digest {
    /// From a `micalg` value: `sha-256` or, as many AS2 programs write it, `sha256`.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().replace('-', "").as_str() {
            "sha256" => Some(Digest::Sha256),
            "sha384" => Some(Digest::Sha384),
            "sha512" => Some(Digest::Sha512),
            _ => None,
        }
    }

    /// `sha-256`, `sha-384` or `sha-512`.
    pub fn name(self) -> &'static str {
        match self {
            Digest::Sha256 => "sha-256",
            Digest::Sha384 => "sha-384",
            Digest::Sha512 => "sha-512",
        }
    }

    fn of(self, data: &[u8]) -> Vec<u8> {
        match self {
            Digest::Sha256 => sha2::Sha256::digest(data).to_vec(),
            Digest::Sha384 => sha2::Sha384::digest(data).to_vec(),
            Digest::Sha512 => sha2::Sha512::digest(data).to_vec(),
        }
    }

    fn oid(self) -> [u8; 9] {
        let last = match self { Digest::Sha256 => 1, Digest::Sha384 => 2, Digest::Sha512 => 3 };
        [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]
    }

    fn from_oid(oid: &[u8]) -> Option<Self> {
        [Digest::Sha256, Digest::Sha384, Digest::Sha512].into_iter().find(|d| d.oid() == oid)
    }
}

/// The message integrity check (RFC 4130 section 7.3.1), for `Received-Content-MIC`: base64 digests of the signed part
/// with its headers, or of the decrypted content when the message was only encrypted.
#[derive(Clone, Debug)]
pub struct Mic([String; 3]);

impl Mic {
    /// For a message that is neither signed nor encrypted: the MIC of its body, without the headers.
    pub fn of(data: &[u8]) -> Self {
        Mic([Digest::Sha256, Digest::Sha384, Digest::Sha512].map(|d| STANDARD.encode(d.of(data))))
    }

    pub fn get(&self, digest: Digest) -> &str {
        &self.0[digest as usize]
    }
}

#[derive(Clone, Debug)]
pub struct SignatureInfo {
    pub digest: Digest,
    /// Does the message name the partner's certificate as its signer? When not, the same key has another certificate
    /// (a renewed one, for example); the signature is valid in both cases.
    pub signer_matches: bool,
}

#[derive(Clone, Debug)]
pub struct EncryptionInfo {
    /// Such as `aes-256-gcm`.
    pub cipher: &'static str,
    /// The key came with RSAES-OAEP; `false`: with RSA PKCS#1 v1.5.
    pub oaep: bool,
}

/// A message that was checked and opened.
#[derive(Clone, Debug)]
pub struct Received {
    /// The business document, without its transfer encoding.
    pub payload: Vec<u8>,
    pub content_type: String,
    pub content_disposition: String,
    pub mic: Mic,
    /// `None`: the message wasn't signed.
    pub signature: Option<SignatureInfo>,
    /// `None`: the message wasn't encrypted.
    pub encryption: Option<EncryptionInfo>,
}
