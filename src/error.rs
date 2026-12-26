use std::fmt;

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// The input of the call itself is wrong.
    BadInput,
    /// Not an RSA key in unencrypted PKCS#8 PEM, or shorter than 2048 bits.
    BadPrivateKey,
    /// Not an X.509 certificate in PEM with an RSA key.
    BadCertificate,
    /// The certificate doesn't belong to the private key.
    CertKeyMismatch,
    /// The MIME structure isn't what AS2 needs.
    BadMime,
    /// The signature is malformed, or doesn't verify with the partner's certificate.
    BadSignature,
    /// The content isn't what was signed.
    DigestMismatch,
    /// A signature algorithm that isn't accepted (SHA-1) or not supported (RSASSA-PSS).
    WeakSignature,
    /// The decrypted message isn't signed, but the partner has to sign.
    NotSigned,
    /// The decrypted message is signed, but no certificate was given to check it.
    NoPartnerCertificate,
    /// The encrypted message is malformed.
    BadEncryption,
    /// An encryption algorithm that isn't accepted (3DES) or not supported.
    WeakEncryption,
    /// The message can't be decrypted with our key.
    DecryptionFailed,
    /// The host gives no randomness.
    NoRandom,
}

/// An error with a detailed reason, for your own log, and a [`disposition`](Error::disposition) for the partner.
#[derive(Clone, Debug)]
pub struct Error {
    kind: ErrorKind,
    message: String,
    after_key: bool,
}

impl Error {
    pub(crate) fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Error { kind, message: message.into(), after_key: false }
    }

    /// Marks an error that happened after our private key was used.
    pub(crate) fn after_key(mut self) -> Self {
        self.after_key = true;
        self
    }

    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// The kind as text, such as `bad_signature`.
    pub fn code(&self) -> &'static str {
        match self.kind {
            ErrorKind::BadInput => "bad_input",
            ErrorKind::BadPrivateKey => "bad_private_key",
            ErrorKind::BadCertificate => "bad_certificate",
            ErrorKind::CertKeyMismatch => "cert_key_mismatch",
            ErrorKind::BadMime => "bad_mime",
            ErrorKind::BadSignature => "bad_signature",
            ErrorKind::DigestMismatch => "digest_mismatch",
            ErrorKind::WeakSignature => "weak_signature",
            ErrorKind::NotSigned => "not_signed",
            ErrorKind::NoPartnerCertificate => "no_partner_certificate",
            ErrorKind::BadEncryption => "bad_encryption",
            ErrorKind::WeakEncryption => "weak_encryption",
            ErrorKind::DecryptionFailed => "decryption_failed",
            ErrorKind::NoRandom => "no_random",
        }
    }

    /// The detailed reason. For your own log only: never send it to the partner (see [`disposition`](Error::disposition)).
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The error for the MDN (`processed/error: …`, RFC 4130 section 7.5.3): the only part that is safe to send.
    ///
    /// Every error after our private key was used gives the same `decryption-failed`. A sender who could tell "wrong
    /// padding" from "wrong signature" could use the answers to decrypt a message it has intercepted.
    pub fn disposition(&self) -> &'static str {
        if self.after_key {
            return "decryption-failed";
        }
        match self.kind {
            ErrorKind::BadSignature => "authentication-failed",
            ErrorKind::DigestMismatch => "integrity-check-failed",
            ErrorKind::WeakSignature | ErrorKind::WeakEncryption | ErrorKind::NotSigned | ErrorKind::NoPartnerCertificate => {
                "insufficient-message-security"
            }
            ErrorKind::BadEncryption | ErrorKind::DecryptionFailed => "decryption-failed",
            _ => "unexpected-processing-error",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for Error {}
