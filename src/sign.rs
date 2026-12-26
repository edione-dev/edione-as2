//! CMS SignedData (RFC 5652): making and checking detached S/MIME signatures.

use crate::{der, keys::*, mime, Digest, Error, ErrorKind, Mic, Received, SignatureInfo};
use sha2::{Sha256, Sha384, Sha512};

const PKCS7: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07]; // + 1 data, 2 signedData
const PKCS9: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09]; // + 3 contentType, 4 messageDigest
const PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01]; // + 1 rsa, 10 pss, 11/12/13 with SHA-2
const SHA1: &[u8] = &[0x2b, 0x0e, 0x03, 0x02, 0x1a];

fn oid(arc: &[u8], last: u8) -> Vec<u8> {
    der::write(0x06, &[arc, &[last]])
}

fn is(o: &[u8], arc: &[u8], last: u8) -> bool {
    o.split_last() == Some((&last, arc))
}

/// Signs `part` (a MIME entity: headers, empty line and body, with CRLF, exactly as it is sent) and returns the
/// detached CMS signature in DER, for the `application/pkcs7-signature` part. RSA PKCS#1 v1.5.
pub fn sign(part: &[u8], key: &PrivateKey, certificate: &Certificate, digest: Digest) -> Result<Vec<u8>, Error> {
    if certificate.key != *key.0.as_public_key() {
        return Err(Error::new(ErrorKind::CertKeyMismatch, "the certificate doesn't belong to the private key"));
    }
    let data = oid(PKCS7, 1);
    let digest_alg = der::write(0x30, &[&der::write(0x06, &[&digest.oid()])]);
    // The signed attributes. A DER SET OF is sorted.
    let mut attrs = [
        der::write(0x30, &[&oid(PKCS9, 3), &der::write(0x31, &[&data])]),
        der::write(0x30, &[&oid(PKCS9, 4), &der::write(0x31, &[&der::write(0x04, &[&digest.of(part)])])]),
    ];
    attrs.sort();
    let attrs = attrs.concat();
    let to_sign = der::write(0x31, &[&attrs]); // signed as a SET, stored as [0]
    let signature = match digest {
        Digest::Sha256 => key.0.pkcs1v15_sign::<Sha256>(&to_sign),
        Digest::Sha384 => key.0.pkcs1v15_sign::<Sha384>(&to_sign),
        Digest::Sha512 => key.0.pkcs1v15_sign::<Sha512>(&to_sign),
    }
    .map_err(|e| Error::new(ErrorKind::BadPrivateKey, format!("signing failed: {e}")))?;

    let one = der::write(0x02, &[&[1]]);
    let signer = der::write(0x30, &[
        &one,
        &certificate.id,
        &digest_alg,
        &der::write(0xa0, &[&attrs]),
        &der::write(0x30, &[&oid(PKCS1, 1), &[0x05, 0x00]]),
        &der::write(0x04, &[&signature]),
    ]);
    let signed_data = der::write(0x30, &[
        &one,
        &der::write(0x31, &[&digest_alg]),
        &der::write(0x30, &[&data]), // detached: no content
        &der::write(0xa0, &[&certificate.der]),
        &der::write(0x31, &[&signer]),
    ]);
    Ok(der::write(0x30, &[&oid(PKCS7, 2), &der::write(0xa0, &[&signed_data])]))
}

struct Signer {
    digest: Digest,
    id: Vec<u8>,
    /// as they were signed: a DER SET OF
    attrs: Option<Vec<u8>>,
    signature: Vec<u8>,
}

fn parse(d: &[u8]) -> Result<Signer, Error> {
    let bad = |m: &str| Error::new(ErrorKind::BadSignature, m);
    let weak = |m: &str| Error::new(ErrorKind::WeakSignature, m);
    let info = der::children(d, &der::at(d, 0).map_err(bad)?).map_err(bad)?;
    if info.len() < 2 || !is(&d[info[0].from..info[0].to], PKCS7, 2) {
        return Err(bad("not a CMS SignedData"));
    }
    let data = der::children(d, &info[1]).map_err(bad)?;
    let data = der::children(d, data.first().ok_or_else(|| bad("empty SignedData"))?).map_err(bad)?;
    // version, digestAlgorithms, encapContentInfo, [0] certificates?, [1] crls?, signerInfos
    let signers = data.last().filter(|x| x.tag == 0x31 && data.len() >= 4).ok_or_else(|| bad("no signerInfos"))?;
    let signers = der::children(d, signers).map_err(bad)?;
    if signers.len() != 1 {
        return Err(bad("exactly one signer is supported"));
    }
    // version, sid, digestAlgorithm, [0] signedAttrs?, signatureAlgorithm, signature, [1] unsignedAttrs?
    let s = der::children(d, &signers[0]).map_err(bad)?;
    if s.len() < 5 {
        return Err(bad("a short SignerInfo"));
    }
    let digest_oid = der::algorithm(d, &s[2]).map_err(bad)?.0;
    let digest = Digest::from_oid(digest_oid).ok_or_else(|| {
        weak(if digest_oid == SHA1 { "signed with SHA-1, which isn't accepted" } else { "the digest isn't SHA-256, SHA-384 or SHA-512" })
    })?;
    let mut i = 3;
    let mut attrs = None;
    if s[i].tag == 0xa0 {
        if d[s[i].start + 1] == 0x80 {
            return Err(bad("the signed attributes aren't DER"));
        }
        let mut a = d[s[i].start..s[i].end].to_vec();
        a[0] = 0x31;
        attrs = Some(a);
        i += 1;
    }
    if s.len() < i + 2 {
        return Err(bad("a short SignerInfo"));
    }
    let alg = der::algorithm(d, &s[i]).map_err(bad)?.0;
    if is(alg, PKCS1, 10) {
        return Err(weak("RSASSA-PSS signatures aren't supported yet"));
    }
    let with_digest = match digest { Digest::Sha256 => 11, Digest::Sha384 => 12, Digest::Sha512 => 13 };
    if !is(alg, PKCS1, 1) && !is(alg, PKCS1, with_digest) {
        return Err(weak("not an RSA signature with SHA-256, SHA-384 or SHA-512"));
    }
    let signature = der::octets(d, &s[i + 1]).map_err(bad)?;
    Ok(Signer { digest, id: d[s[1].start..s[1].end].to_vec(), attrs, signature })
}

/// The one value of a signed attribute.
fn attribute(attrs: &[u8], last: u8) -> Result<Option<der::El>, &'static str> {
    let mut found = None;
    for a in der::children(attrs, &der::at(attrs, 0)?)? {
        let a = der::children(attrs, &a)?;
        if a.len() == 2 && is(&attrs[a[0].from..a[0].to], PKCS9, last) {
            let values = der::children(attrs, &a[1])?;
            if found.is_some() || values.len() != 1 {
                return Err("a signed attribute must have exactly one value");
            }
            found = Some(values[0]);
        }
    }
    Ok(found)
}

/// Checks a `multipart/signed` body (its Content-Type gives the boundary) with the partner's certificate that you
/// have on file. A certificate inside the message is never used.
pub fn verify(content_type: &str, body: &[u8], partner: &Certificate) -> Result<Received, Error> {
    let bad_mime = |m: &str| Error::new(ErrorKind::BadMime, m);
    let bad = |m: &str| Error::new(ErrorKind::BadSignature, m);
    if mime::media_type(content_type) != "multipart/signed" {
        return Err(bad_mime("the message isn't multipart/signed"));
    }
    let boundary = mime::param(content_type, "boundary").filter(|b| !b.is_empty()).ok_or_else(|| bad_mime("multipart/signed without a boundary"))?;
    let parts = mime::multipart(body, &boundary).map_err(bad_mime)?;
    let [part, sig] = parts[..] else { return Err(bad_mime("multipart/signed needs exactly 2 parts")) };
    let sig = mime::Entity::parse(sig).map_err(bad_mime)?;
    if !["application/pkcs7-signature", "application/x-pkcs7-signature"].contains(&mime::media_type(sig.header("content-type")).as_str()) {
        return Err(bad_mime("the second part isn't application/pkcs7-signature"));
    }
    let s = parse(&sig.decoded().map_err(bad_mime)?)?;

    let digest = s.digest.of(part);
    let signed: &[u8] = match &s.attrs {
        Some(a) => {
            let kind = attribute(a, 3).map_err(bad)?.ok_or_else(|| bad("the signed attributes have no contentType"))?;
            if kind.tag != 0x06 || !is(&a[kind.from..kind.to], PKCS7, 1) {
                return Err(bad("the signed content type isn't data"));
            }
            let md = attribute(a, 4).map_err(bad)?.ok_or_else(|| bad("the signed attributes have no messageDigest"))?;
            if der::octets(a, &md).map_err(bad)? != digest {
                return Err(Error::new(ErrorKind::DigestMismatch, "the content isn't the signed one: the message was changed on the way"));
            }
            a
        }
        None => part,
    };
    let signer_matches = s.id == partner.id;
    match s.digest {
        Digest::Sha256 => partner.key.pkcs1v15_verify::<Sha256>(signed, &s.signature),
        Digest::Sha384 => partner.key.pkcs1v15_verify::<Sha384>(signed, &s.signature),
        Digest::Sha512 => partner.key.pkcs1v15_verify::<Sha512>(signed, &s.signature),
    }
    .map_err(|_| {
        bad(if signer_matches {
            "the signature doesn't verify with the partner's certificate"
        } else {
            "the message is signed by another certificate than the partner's on file"
        })
    })?;

    let content = mime::Entity::parse(part).map_err(bad_mime)?;
    Ok(Received {
        payload: content.decoded().map_err(bad_mime)?,
        content_type: content.header("content-type").to_string(),
        content_disposition: content.header("content-disposition").to_string(),
        mic: Mic::of(part),
        signature: Some(SignatureInfo { digest: s.digest, signer_matches }),
        encryption: None,
    })
}
