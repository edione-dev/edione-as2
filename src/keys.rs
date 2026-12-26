use crate::{der, mime::base64_loose, Error, ErrorKind};
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::traits::PublicKeyParts;

/// Our RSA private key. Its numbers are wiped from memory when it is dropped.
pub struct PrivateKey(pub(crate) rsa::PrivateKey);

impl PrivateKey {
    /// From unencrypted PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`), at least 2048 bits.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let bad = |m: String| Error::new(ErrorKind::BadPrivateKey, m);
        let key = rsa::PrivateKey::from_pkcs8_pem(pem.trim()).map_err(|e| bad(format!("not an unencrypted PKCS#8 RSA key in PEM: {e}")))?;
        let key = PrivateKey(key);
        if key.bits() < 2048 {
            return Err(bad(format!("the RSA key has {} bits; at least 2048 are needed", key.bits())));
        }
        Ok(key)
    }

    pub fn bits(&self) -> usize {
        self.0.size() * 8
    }
}

/// An X.509 certificate with an RSA key: ours, or the partner's.
///
/// AS2 partners exchange certificates directly, so it is a container for the key: its dates, its issuer and its
/// revocation are **not** checked.
pub struct Certificate {
    pub(crate) der: Vec<u8>,
    /// IssuerAndSerialNumber, which names a certificate in CMS
    pub(crate) id: Vec<u8>,
    pub(crate) key: rsa::PublicKey,
}

impl Certificate {
    /// From PEM (`-----BEGIN CERTIFICATE-----`); the first one, when there are several.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let bad = |m: &str| Error::new(ErrorKind::BadCertificate, m);
        let body = pem
            .trim()
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .and_then(|r| r.split_once("-----END CERTIFICATE-----"))
            .ok_or_else(|| bad("not a PEM certificate (-----BEGIN CERTIFICATE-----)"))?
            .0;
        let der = base64_loose(body.as_bytes()).ok_or_else(|| bad("the certificate isn't base64"))?;
        // Certificate: SEQUENCE { tbsCertificate, … }
        // tbsCertificate: SEQUENCE { [0] version?, serial, signature, issuer, validity, subject, publicKey, … }
        let outer = der::at(&der, 0).map_err(bad)?;
        let tbs = der::children(&der, &outer).map_err(bad)?.into_iter().next().filter(|t| t.tag == 0x30 && outer.tag == 0x30);
        let mut fields = der::children(&der, &tbs.ok_or_else(|| bad("not an X.509 certificate"))?).map_err(bad)?;
        if fields.first().is_some_and(|f| f.tag == 0xa0) {
            fields.remove(0);
        }
        if fields.len() < 6 || fields[0].tag != 0x02 {
            return Err(bad("not an X.509 certificate"));
        }
        let raw = |i: usize| &der[fields[i].start..fields[i].end];
        let key = rsa::PublicKey::from_public_key_der(raw(5)).map_err(|_| bad("the certificate has no usable RSA key"))?;
        let id = der::write(0x30, &[raw(2), raw(0)]);
        Ok(Certificate { id, key, der })
    }
}
