//! Decryption: CMS EnvelopedData with AES-CBC (RFC 5652, 3565), AuthEnvelopedData with AES-GCM (RFC 5083, 5084).

use crate::{der, keys::*, mime, sign, Digest, EncryptionInfo, Error, ErrorKind, Mic, Received};
use aes::{Aes128, Aes192, Aes256};
use aes_gcm::aead::{consts::*, Aead, KeyInit, Payload};
use aes_gcm::AesGcm;
use rsa::Oaep;
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

const ENVELOPED: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x03];
const AUTH_ENVELOPED: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x01, 0x17];
const RSA_PKCS1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const RSA_OAEP: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x07];
const AES: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01]; // + CBC 2/22/42, GCM 6/26/46

fn bad(m: &str) -> Error {
    Error::new(ErrorKind::BadEncryption, m)
}
fn weak(m: &str) -> Error {
    Error::new(ErrorKind::WeakEncryption, m)
}

enum Transport {
    Pkcs1,
    Oaep(Digest, Digest),
}

enum Cipher {
    Cbc { iv: Vec<u8> },
    Gcm { nonce: Vec<u8>, tag: Vec<u8>, aad: Vec<u8> },
}

/// Everything read from the message before our key is used.
struct Envelope {
    transport: Transport,
    wrapped_key: Vec<u8>,
    name: &'static str,
    key_len: usize,
    cipher: Cipher,
    content: Vec<u8>,
}

/// RSAES-OAEP-params: SEQUENCE { [0] hash, [1] MGF1 with its hash, [2] label }; the defaults are SHA-1.
fn oaep(d: &[u8], params: Option<der::El>) -> Result<Transport, Error> {
    const ONLY_SHA2: &str = "RSAES-OAEP with SHA-1 (the default) or another hash isn't supported; SHA-256, SHA-384 and SHA-512 are";
    let sha2 = |oid: &[u8]| Digest::from_oid(oid).ok_or_else(|| weak(ONLY_SHA2));
    let (mut hash, mut mgf) = (None, None);
    for p in params.filter(|p| p.tag == 0x30).map_or(Ok(vec![]), |p| der::children(d, &p)).map_err(bad)? {
        let inner = der::children(d, &p).map_err(bad)?;
        let alg = inner.first().ok_or_else(|| bad("empty OAEP parameters"))?;
        match p.tag {
            0xa0 => hash = Some(sha2(der::algorithm(d, alg).map_err(bad)?.0)?),
            0xa1 => {
                let h = der::algorithm(d, alg).map_err(bad)?.1.ok_or_else(|| weak(ONLY_SHA2))?;
                mgf = Some(sha2(der::algorithm(d, &h).map_err(bad)?.0)?);
            }
            _ => return Err(weak("RSAES-OAEP with a label isn't supported")),
        }
    }
    match (hash, mgf) {
        (Some(h), Some(m)) => Ok(Transport::Oaep(h, m)),
        _ => Err(weak(ONLY_SHA2)),
    }
}

/// GCMParameters: SEQUENCE { nonce, ICVlen DEFAULT 12 }.
fn gcm_params(d: &[u8], params: Option<der::El>) -> Result<(Vec<u8>, usize), Error> {
    let p = params.filter(|p| p.tag == 0x30).ok_or_else(|| bad("AES-GCM without its parameters"))?;
    let k = der::children(d, &p).map_err(bad)?;
    let nonce = k.first().filter(|n| n.tag == 0x04).ok_or_else(|| bad("AES-GCM without a nonce"))?;
    let tag_len = match k.get(1) {
        None => 12,
        Some(n) if n.tag == 0x02 && n.to - n.from == 1 => d[n.from] as usize,
        _ => return Err(bad("a malformed AES-GCM tag length")),
    };
    if nonce.to - nonce.from != 12 {
        return Err(weak("an AES-GCM nonce that isn't 12 bytes isn't supported"));
    }
    if !(12..=16).contains(&tag_len) {
        return Err(weak("an AES-GCM tag must have 12 to 16 bytes"));
    }
    Ok((d[nonce.from..nonce.to].to_vec(), tag_len))
}

fn parse(d: &[u8], ours: &Certificate) -> Result<Envelope, Error> {
    let info = der::children(d, &der::at(d, 0).map_err(bad)?).map_err(bad)?;
    if info.len() < 2 || info[0].tag != 0x06 {
        return Err(bad("not a CMS ContentInfo"));
    }
    let auth = match &d[info[0].from..info[0].to] {
        o if o == AUTH_ENVELOPED => true,
        o if o == ENVELOPED => false,
        _ => return Err(bad("not a CMS EnvelopedData or AuthEnvelopedData (compressed messages aren't supported)")),
    };
    let data = der::children(d, &info[1]).map_err(bad)?;
    let data = der::children(d, data.first().ok_or_else(|| bad("empty EnvelopedData"))?).map_err(bad)?;
    // version, [0] originatorInfo?, recipientInfos, encryptedContentInfo, …
    let r = data.iter().position(|x| x.tag == 0x31).ok_or_else(|| bad("no recipientInfos"))?;
    let eci = data.get(r + 1).filter(|x| x.tag == 0x30).ok_or_else(|| bad("no encryptedContentInfo"))?;

    // Our recipient: a KeyTransRecipientInfo for our certificate, or the only one there is.
    let mut rsa_recipients = Vec::new();
    for x in der::children(d, &data[r]).map_err(bad)?.iter().filter(|x| x.tag == 0x30) {
        let k = der::children(d, x).map_err(bad)?;
        if k.len() < 4 {
            return Err(bad("a short KeyTransRecipientInfo"));
        }
        rsa_recipients.push(k);
    }
    if rsa_recipients.is_empty() {
        return Err(weak("no recipient with RSA key transport (key agreement isn't supported)"));
    }
    let k = match rsa_recipients.iter().find(|k| d[k[1].start..k[1].end] == ours.id) {
        Some(k) => k,
        None if rsa_recipients.len() == 1 => &rsa_recipients[0],
        None => return Err(Error::new(ErrorKind::DecryptionFailed, "the message isn't encrypted for our certificate")),
    };
    let transport = match der::algorithm(d, &k[2]).map_err(bad)? {
        (o, _) if o == RSA_PKCS1 => Transport::Pkcs1,
        (o, params) if o == RSA_OAEP => oaep(d, params)?,
        _ => return Err(weak("the key transport isn't RSA (PKCS#1 v1.5 or OAEP)")),
    };
    let wrapped_key = der::octets(d, &k[3]).map_err(bad)?;

    // contentType, algorithm, [0] content
    let e = der::children(d, eci).map_err(bad)?;
    if e.len() < 3 {
        return Err(bad("no encrypted content"));
    }
    let (oid, params) = der::algorithm(d, &e[1]).map_err(bad)?;
    let mode = match oid.split_last() {
        Some((last, arc)) if arc == AES => *last,
        _ => return Err(weak("the content isn't encrypted with AES-CBC or AES-GCM (3DES, RC2 and others aren't accepted)")),
    };
    let (name, key_len) = match (auth, mode) {
        (false, 2) => ("aes-128-cbc", 16),
        (false, 22) => ("aes-192-cbc", 24),
        (false, 42) => ("aes-256-cbc", 32),
        (true, 6) => ("aes-128-gcm", 16),
        (true, 26) => ("aes-192-gcm", 24),
        (true, 46) => ("aes-256-gcm", 32),
        (false, 6 | 26 | 46) => return Err(weak("AES-GCM needs AuthEnvelopedData (here its tag can't be checked)")),
        (true, _) => return Err(weak("AuthEnvelopedData with an algorithm other than AES-GCM")),
        _ => return Err(weak("an AES mode other than CBC or GCM")),
    };
    let cipher = if auth {
        let (nonce, tag_len) = gcm_params(d, params)?;
        // after the content: authAttrs [1]?, mac, unauthAttrs [2]? (not protected: ignored)
        let after = &data[r + 2..];
        let mac = after.iter().find(|x| x.tag & 0x1f == 0x04).ok_or_else(|| bad("AuthEnvelopedData without a mac"))?;
        let tag = der::octets(d, mac).map_err(bad)?;
        if tag.len() != tag_len {
            return Err(bad("the AES-GCM tag hasn't the length its parameters say"));
        }
        // the AAD: the attributes in DER, as a SET OF (RFC 5083 section 2.2)
        let aad = after.iter().find(|x| x.tag == 0xa1).map(|x| der::write(0x31, &[&d[x.from..x.to]])).unwrap_or_default();
        Cipher::Gcm { nonce, tag, aad }
    } else {
        let iv = params.map_or(Ok(vec![]), |p| der::octets(d, &p)).map_err(bad)?;
        if iv.len() != 16 {
            return Err(bad("the AES-CBC IV isn't 16 bytes"));
        }
        Cipher::Cbc { iv }
    };
    let content = match e[2].tag {
        0x80 => d[e[2].from..e[2].to].to_vec(),
        0xa0 => der::octets(d, &e[2]).map_err(bad)?, // BER: in pieces
        _ => return Err(bad("no encrypted content")),
    };
    Ok(Envelope { transport, wrapped_key, name, key_len, cipher, content })
}

fn unwrap_oaep(key: &rsa::PrivateKey, hash: Digest, mgf: Digest, wrapped: &[u8]) -> Option<Vec<u8>> {
    macro_rules! with {
        ($h:ty) => {
            match mgf {
                Digest::Sha256 => key.decrypt(Oaep::<$h, Sha256>::new_with_mgf_hash(), wrapped),
                Digest::Sha384 => key.decrypt(Oaep::<$h, Sha384>::new_with_mgf_hash(), wrapped),
                Digest::Sha512 => key.decrypt(Oaep::<$h, Sha512>::new_with_mgf_hash(), wrapped),
            }
        };
    }
    match hash {
        Digest::Sha256 => with!(Sha256),
        Digest::Sha384 => with!(Sha384),
        Digest::Sha512 => with!(Sha512),
    }
    .ok()
}

fn decrypt_gcm(key: &[u8], nonce: &[u8], tag: &[u8], aad: &[u8], content: &[u8]) -> Option<Vec<u8>> {
    let msg = [content, tag].concat();
    macro_rules! with {
        ($aes:ty, $tag:ty) => {
            AesGcm::<$aes, U12, $tag>::new_from_slice(key).ok()?.decrypt(nonce.try_into().ok()?, Payload { msg: &msg, aad }).ok()
        };
    }
    macro_rules! by_tag {
        ($aes:ty) => {
            match tag.len() {
                12 => with!($aes, U12),
                13 => with!($aes, U13),
                14 => with!($aes, U14),
                15 => with!($aes, U15),
                16 => with!($aes, U16),
                _ => None,
            }
        };
    }
    match key.len() {
        16 => by_tag!(Aes128),
        24 => by_tag!(Aes192),
        32 => by_tag!(Aes256),
        _ => None,
    }
}

fn decrypt_cbc(key: &[u8], iv: &[u8], content: &[u8]) -> Option<Vec<u8>> {
    use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, KeyIvInit};
    macro_rules! with {
        ($aes:ty) => {
            cbc::Decryptor::<$aes>::new_from_slices(key, iv).ok()?.decrypt_padded_vec::<Pkcs7>(content).ok()
        };
    }
    match key.len() {
        16 => with!(Aes128),
        24 => with!(Aes192),
        32 => with!(Aes256),
        _ => None,
    }
}

fn decrypt(e: &Envelope, key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>, Error> {
    // A key that can't be unwrapped is replaced by a random one, so a wrong RSA padding fails like a wrong key
    // (no Bleichenbacher oracle).
    let mut random = Zeroizing::new(vec![0u8; e.key_len]);
    getrandom::fill(&mut random).map_err(|e| Error::new(ErrorKind::NoRandom, format!("no randomness from the host: {e}")))?;
    let unwrapped = match e.transport {
        Transport::Pkcs1 => key.0.pkcs1v15_decrypt(&e.wrapped_key).ok(),
        Transport::Oaep(h, m) => unwrap_oaep(&key.0, h, m, &e.wrapped_key),
    }
    .map(Zeroizing::new);
    let cek = unwrapped.filter(|k| k.len() == e.key_len).unwrap_or(random);
    match &e.cipher {
        Cipher::Cbc { iv } => decrypt_cbc(&cek, iv, &e.content),
        Cipher::Gcm { nonce, tag, aad } => decrypt_gcm(&cek, nonce, tag, aad, &e.content),
    }
    .map(Zeroizing::new)
    .ok_or_else(|| Error::new(ErrorKind::DecryptionFailed, "the message can't be decrypted with our key (another certificate, or changed on the way)"))
}

/// Opens an encrypted message (`application/pkcs7-mime`): decrypts it with our key, then checks the signature inside.
///
/// * `transfer_encoding`: the Content-Transfer-Encoding header, or `""`.
/// * `partner`: the partner's certificate that you have on file. With it, the message **must** be signed. With `None`,
///   only unsigned messages are accepted, and nothing says who sent them.
pub fn open(
    content_type: &str,
    transfer_encoding: &str,
    body: &[u8],
    key: &PrivateKey,
    certificate: &Certificate,
    partner: Option<&Certificate>,
) -> Result<Received, Error> {
    let bad_mime = |m: &str| Error::new(ErrorKind::BadMime, m);
    if !["application/pkcs7-mime", "application/x-pkcs7-mime"].contains(&mime::media_type(content_type).as_str()) {
        return Err(bad_mime("the message isn't application/pkcs7-mime"));
    }
    if let Some(t) = mime::param(content_type, "smime-type") {
        if !["enveloped-data", "authenveloped-data"].contains(&t.to_ascii_lowercase().as_str()) {
            return Err(weak("the smime-type isn't enveloped-data or authEnveloped-data"));
        }
    }
    // some senders forget the header
    let encoding = if body.first() == Some(&0x30) { transfer_encoding } else { "base64" };
    let envelope = parse(&mime::decode(encoding, body).map_err(bad_mime)?, certificate)?;
    // From here on all errors look the same to the sender: see Error::disposition.
    let encryption = EncryptionInfo { cipher: envelope.name, oaep: matches!(envelope.transport, Transport::Oaep(..)) };
    let plain = decrypt(&envelope, key).map_err(Error::after_key)?;
    let mut received = read(&plain, partner).map_err(Error::after_key)?;
    received.encryption = Some(encryption);
    Ok(received)
}

fn read(plain: &[u8], partner: Option<&Certificate>) -> Result<Received, Error> {
    let bad_mime = |m: &str| Error::new(ErrorKind::BadMime, format!("the decrypted content: {m}"));
    let content = mime::Entity::parse(plain).map_err(bad_mime)?;
    let content_type = content.header("content-type");
    match (mime::media_type(content_type) == "multipart/signed", partner) {
        (true, Some(partner)) => {
            let received = sign::verify(content_type, content.body, partner)?;
            // Nothing may follow the signed part. Otherwise someone could add blocks to an intercepted AES-CBC message:
            // the signature stays valid, so "accepted" would tell that the padding of the added blocks is right.
            let boundary = mime::param(content_type, "boundary").unwrap_or_default();
            if !mime::epilogue(content.body, &boundary).iter().all(u8::is_ascii_whitespace) {
                return Err(bad_mime("something was added after the signed part"));
            }
            Ok(received)
        }
        (true, None) => Err(Error::new(ErrorKind::NoPartnerCertificate, "the message is signed, but there is no certificate to check it")),
        (false, Some(_)) => Err(Error::new(ErrorKind::NotSigned, "the message isn't signed")),
        (false, None) => Ok(Received {
            payload: content.decoded().map_err(bad_mime)?,
            content_type: content_type.to_string(),
            content_disposition: content.header("content-disposition").to_string(),
            mic: Mic::of(plain),
            signature: None,
            encryption: None,
        }),
    }
}
