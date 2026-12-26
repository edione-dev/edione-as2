//! Against openssl (3.0 or later must be in the PATH): it makes the messages we open, and checks what we sign.
//! The keys are made for each run and thrown away.
use edione_as2::*;
use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;

const ORDER: &str = "UNA:+.? 'UNH+1+ORDERS:D:96A:UN'BGM+220+PO-1+9'UNT+3+1'";
const PART: &str = "Content-Type: application/EDIFACT\r\nContent-Disposition: attachment; filename=\"o.edi\"\r\n\r\n";
const P7M: &str = "application/pkcs7-mime; smime-type=enveloped-data; name=smime.p7m";

struct Party {
    key: PrivateKey,
    cert: Certificate,
}

struct Setup {
    dir: PathBuf,
    us: Party,
    partner: Party,
    other: Party,
}

fn part() -> Vec<u8> {
    [PART, ORDER].concat().into_bytes()
}

fn setup() -> &'static Setup {
    static S: OnceLock<Setup> = OnceLock::new();
    S.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let party = |name: &str| {
            let (key, pem) = (format!("{name}.key"), format!("{name}.pem"));
            openssl(&dir, &["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", &format!("/CN={name}"), "-keyout", &key, "-out", &pem]);
            let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
            Party { key: PrivateKey::from_pem(&read(&key)).unwrap(), cert: Certificate::from_pem(&read(&pem)).unwrap() }
        };
        let (us, partner, other) = (party("us"), party("partner"), party("other"));
        Setup { us, partner, other, dir }
    })
}

fn openssl(dir: &PathBuf, args: &[&str]) {
    let o = Command::new("openssl").args(args).current_dir(dir).output().expect("openssl must be installed");
    assert!(o.status.success(), "openssl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
}

/// name: a different one per test, as tests run at the same time
fn encrypt(name: &str, cipher: &str, to: &str, content: &[u8], more: &[&str]) -> Vec<u8> {
    let dir = &setup().dir;
    let (input, output, recipient) = (format!("{name}.in"), format!("{name}.out"), format!("{to}.pem"));
    std::fs::write(dir.join(&input), content).unwrap();
    let mut args = vec!["cms", "-encrypt", "-binary", cipher, "-in", &input, "-outform", "DER", "-out", &output, "-recip", &recipient];
    args.extend(more);
    openssl(dir, &args);
    std::fs::read(dir.join(output)).unwrap()
}

const OAEP: &[&str] = &["-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256"];

fn unsigned(body: &[u8]) -> Result<Received, Error> {
    open(P7M, "", body, &setup().us.key, &setup().us.cert, None)
}

fn from_partner(body: &[u8]) -> Result<Received, Error> {
    open(P7M, "", body, &setup().us.key, &setup().us.cert, Some(&setup().partner.cert))
}

/// A multipart/signed message, with a signature made by our own `sign`.
fn signed(content: &[u8], signature: &[u8]) -> (&'static str, Vec<u8>) {
    let body = [b"--b\r\n", content, b"\r\n--b\r\nContent-Type: application/pkcs7-signature\r\nContent-Transfer-Encoding: binary\r\n\r\n", signature, b"\r\n--b--\r\n"].concat();
    (r#"multipart/signed; protocol="application/pkcs7-signature"; boundary="b""#, body)
}

fn entity((content_type, body): (&str, Vec<u8>)) -> Vec<u8> {
    [format!("Content-Type: {content_type}\r\n\r\n").as_bytes(), &body].concat()
}

fn kind<T>(r: Result<T, Error>) -> ErrorKind {
    r.err().expect("an error").kind()
}

#[test]
fn opens_every_cipher() {
    for bits in [128, 192, 256] {
        for mode in ["cbc", "gcm"] {
            for oaep in [false, true] {
                let cipher = format!("aes-{bits}-{mode}");
                let m = encrypt("every", &format!("-{cipher}"), "us", &part(), if oaep { OAEP } else { &[] });
                let r = unsigned(&m).unwrap_or_else(|e| panic!("{cipher}, oaep {oaep}: {e}"));
                assert_eq!(r.payload, ORDER.as_bytes());
                assert_eq!(r.content_disposition, "attachment; filename=\"o.edi\"");
                assert_eq!(r.mic.get(Digest::Sha256), Mic::of(&part()).get(Digest::Sha256));
                let e = r.encryption.unwrap();
                assert_eq!((e.cipher, e.oaep, r.signature.is_none()), (cipher.as_str(), oaep, true));
            }
        }
    }
}

#[test]
fn opens_other_oaep_hashes() {
    let more = ["-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha512", "-keyopt", "rsa_mgf1_md:sha256"];
    assert_eq!(unsigned(&encrypt("oaep512", "-aes-256-gcm", "us", &part(), &more)).unwrap().payload, ORDER.as_bytes());
    let sha1 = encrypt("oaep1", "-aes-256-gcm", "us", &part(), &["-keyopt", "rsa_padding_mode:oaep"]);
    assert_eq!(kind(unsigned(&sha1)), ErrorKind::WeakEncryption);
}

#[test]
fn opens_base64_and_ber() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    for cipher in ["-aes-256-cbc", "-aes-256-gcm"] {
        let name = format!("ber{cipher}");
        assert_eq!(unsigned(&encrypt(&name, cipher, "us", &part(), &["-stream"])).unwrap().payload, ORDER.as_bytes());
        let text = STANDARD.encode(encrypt(&name, cipher, "us", &part(), &[]));
        let lines = text.as_bytes().chunks(76).collect::<Vec<_>>().join(&b"\r\n"[..]);
        assert_eq!(unsigned(&lines).unwrap().payload, ORDER.as_bytes());
    }
}

#[test]
fn refuses_what_is_wrong() {
    let m = encrypt("wrong", "-aes-256-gcm", "us", &part(), &[]);
    let changed = |i: usize| { let mut c = m.clone(); let n = c.len(); c[n - i] ^= 1; c };
    assert_eq!(kind(unsigned(&changed(1))), ErrorKind::DecryptionFailed, "the tag");
    assert_eq!(kind(unsigned(&changed(20))), ErrorKind::DecryptionFailed, "the content");
    assert_eq!(kind(unsigned(&m[..m.len() - 5])), ErrorKind::BadEncryption, "cut off");
    assert_eq!(kind(unsigned(&encrypt("wrong", "-aes-256-gcm", "other", &part(), &[]))), ErrorKind::DecryptionFailed);
    assert_eq!(kind(unsigned(&encrypt("wrong", "-aes-256-cbc", "other", &part(), OAEP))), ErrorKind::DecryptionFailed);
    assert_eq!(kind(unsigned(&encrypt("wrong", "-des-ede3-cbc", "us", &part(), &[]))), ErrorKind::WeakEncryption);
    let s = setup();
    let compressed = open("application/pkcs7-mime; smime-type=compressed-data", "", &m, &s.us.key, &s.us.cert, None);
    assert_eq!(kind(compressed), ErrorKind::WeakEncryption);
}

#[test]
fn signs_what_openssl_accepts() {
    let s = setup();
    for digest in [Digest::Sha256, Digest::Sha384, Digest::Sha512] {
        std::fs::write(s.dir.join("sign.in"), part()).unwrap();
        std::fs::write(s.dir.join("sign.der"), sign(&part(), &s.us.key, &s.us.cert, digest).unwrap()).unwrap();
        openssl(&s.dir, &["cms", "-verify", "-binary", "-inform", "DER", "-in", "sign.der", "-content", "sign.in", "-CAfile", "us.pem", "-purpose", "any", "-out", "sign.out"]);
    }
    assert_eq!(kind(sign(&part(), &s.us.key, &s.partner.cert, Digest::Sha256)), ErrorKind::CertKeyMismatch);
}

#[test]
fn verifies_what_openssl_signs() {
    let s = setup();
    std::fs::write(s.dir.join("verify.in"), part()).unwrap();
    let make = |md: &str, more: &[&str]| {
        let mut args = vec!["cms", "-sign", "-binary", "-in", "verify.in", "-signer", "partner.pem", "-inkey", "partner.key", "-md", md, "-outform", "DER", "-out", "verify.der"];
        args.extend(more);
        openssl(&s.dir, &args);
        std::fs::read(s.dir.join("verify.der")).unwrap()
    };
    let check = |content: &[u8], sig: &[u8], cert: &Certificate| { let (ct, body) = signed(content, sig); verify(ct, &body, cert) };
    for (md, digest) in [("sha256", Digest::Sha256), ("sha384", Digest::Sha384), ("sha512", Digest::Sha512)] {
        for more in [&[][..], &["-noattr"], &["-stream"]] {
            let r = check(&part(), &make(md, more), &s.partner.cert).unwrap();
            let i = r.signature.unwrap();
            assert_eq!((r.payload.as_slice(), i.digest, i.signer_matches), (ORDER.as_bytes(), digest, true));
        }
    }
    let sig = make("sha256", &[]);
    let other = [PART, "UNA changed"].concat();
    let e = check(other.as_bytes(), &sig, &s.partner.cert).unwrap_err();
    assert_eq!((e.kind(), e.disposition()), (ErrorKind::DigestMismatch, "integrity-check-failed"));
    let e = check(&part(), &sig, &s.other.cert).unwrap_err();
    assert_eq!((e.kind(), e.disposition()), (ErrorKind::BadSignature, "authentication-failed"));
    assert_eq!(kind(check(other.as_bytes(), &make("sha256", &["-noattr"]), &s.partner.cert)), ErrorKind::BadSignature);
    assert_eq!(kind(check(&part(), &make("sha1", &[]), &s.partner.cert)), ErrorKind::WeakSignature);
    assert_eq!(kind(check(&part(), &make("sha256", &["-keyopt", "rsa_padding_mode:pss"]), &s.partner.cert)), ErrorKind::WeakSignature);
}

#[test]
fn opens_signed_and_encrypted() {
    let s = setup();
    let sig = sign(&part(), &s.partner.key, &s.partner.cert, Digest::Sha256).unwrap();
    let enc = |content: &[u8]| encrypt("both", "-aes-128-gcm", "us", content, OAEP);
    let m = enc(&entity(signed(&part(), &sig)));
    let r = from_partner(&m).unwrap();
    assert_eq!((r.payload.as_slice(), r.signature.is_some(), r.encryption.is_some()), (ORDER.as_bytes(), true, true));
    // the MIC is that of the signed part, not of everything that was encrypted
    assert_eq!(r.mic.get(Digest::Sha512), Mic::of(&part()).get(Digest::Sha512));

    // every other case fails, with the same answer to the sender
    let forged = sign(&part(), &s.other.key, &s.other.cert, Digest::Sha256).unwrap();
    for (r, k) in [
        (from_partner(&enc(&part())), ErrorKind::NotSigned),
        (unsigned(&m), ErrorKind::NoPartnerCertificate),
        (from_partner(&enc(&entity(signed(&part(), &forged)))), ErrorKind::BadSignature),
        (from_partner(&enc(&entity(signed(b"A: b\r\n\r\nchanged", &sig)))), ErrorKind::DigestMismatch),
        (from_partner(&enc(b"no headers")), ErrorKind::BadMime),
    ] {
        let e = r.unwrap_err();
        assert_eq!((e.kind(), e.disposition()), (k, "decryption-failed"));
    }
}

/// The padding oracle: with AES-CBC, some changes of an intercepted message leave a valid padding. The sender must
/// not learn which.
#[test]
fn cbc_padding_gives_one_answer() {
    let s = setup();
    let sig = sign(&part(), &s.partner.key, &s.partner.cert, Digest::Sha256).unwrap();
    let m = encrypt("oracle", "-aes-256-cbc", "us", &entity(signed(&part(), &sig)), &[]);
    assert!(from_partner(&m).is_ok());
    let mut kinds = Vec::new();
    for x in 1..=255 {
        let mut c = m.clone();
        let i = c.len() - 17; // changes the last byte of the padding
        c[i] ^= x;
        if let Err(e) = from_partner(&c) {
            assert_eq!(e.disposition(), "decryption-failed");
            kinds.push(e.kind());
        }
    }
    assert!(kinds.len() >= 254);
    // the same for the message without its last block: another padding, mostly invalid
    assert_eq!(from_partner(&m[..m.len() - 16]).unwrap_err().disposition(), "decryption-failed");
}

/// The same oracle through success: blocks added after the signed part leave the signature valid. For one value of
/// the last byte the padding is valid too; the message must not open then.
#[test]
fn cbc_added_blocks_never_open() {
    let s = setup();
    let sig = sign(&part(), &s.partner.key, &s.partner.cert, Digest::Sha256).unwrap();
    let m = encrypt("added", "-aes-256-cbc", "us", &entity(signed(&part(), &sig)), &["-stream"]);
    // the last content block of a BER message: … 04 n <ciphertext>, 00 00 …; an added OCTET STRING continues it
    let start = 2 + m.windows(2).rposition(|w| w == [0x04, 0x10]).expect("a last block");
    let (at, block) = (start + 16, m[start..][..16].to_vec());
    let mut kinds = Vec::new();
    for x in 0..=255 {
        let mut random = [0x5a; 16];
        random[15] = x;
        let c = [&m[..at], &[0x04, 0x20], &random, &block, &m[at..]].concat();
        match from_partner(&c) {
            Ok(_) => panic!("opened with added blocks (last byte {x:02x})"),
            Err(e) => {
                assert_eq!(e.disposition(), "decryption-failed");
                kinds.push(e.kind());
            }
        }
    }
    // the padding was valid at least once, so the test did reach the check
    assert!(kinds.iter().any(|k| *k != ErrorKind::DecryptionFailed));
}

/// Damaged input gives an error (or, where the byte isn't protected, the same content), never a panic.
#[test]
fn damaged_input_never_panics() {
    let s = setup();
    let sig = sign(&part(), &s.partner.key, &s.partner.cert, Digest::Sha256).unwrap();
    let (ct, plain) = signed(&part(), &sig);
    let gcm = encrypt("damaged", "-aes-256-gcm", "us", &part(), &[]);
    let mut n: u32 = 7;
    let mut random = move |max: usize| { n ^= n << 13; n ^= n >> 17; n ^= n << 5; n as usize % max };
    for round in 0..6000 {
        let source = if round % 6 == 0 { &gcm } else { &plain };
        let mut c = source.clone();
        for _ in 0..1 + random(3) {
            let i = random(c.len());
            match random(4) {
                0 => c.truncate(i.max(1)),
                1 => { c.remove(i); if c.is_empty() { c.push(0) } }
                2 => c[i] = [0, 0x80, 0xff, 0x30][random(4)],
                _ => c[i] ^= 1 << random(8),
            }
        }
        let r = if round % 6 == 0 { unsigned(&c) } else { verify(ct, &c, &s.partner.cert) };
        if let Ok(r) = r {
            assert_eq!(r.payload, ORDER.as_bytes());
        }
    }
}

#[test]
fn refuses_bad_keys() {
    let dir = &setup().dir;
    openssl(dir, &["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:1024", "-out", "small.key"]);
    openssl(dir, &["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-subj", "/CN=ec", "-keyout", "ec.key", "-out", "ec.pem"]);
    let read = |f: &str| std::fs::read_to_string(dir.join(f)).unwrap();
    for k in ["small.key", "ec.key", "us.pem"] {
        assert_eq!(PrivateKey::from_pem(&read(k)).err().unwrap().kind(), ErrorKind::BadPrivateKey, "{k}");
    }
    for c in ["ec.pem", "us.key"] {
        assert_eq!(Certificate::from_pem(&read(c)).err().unwrap().kind(), ErrorKind::BadCertificate, "{c}");
    }
}
