//! AuthEnvelopedData built here, for what openssl doesn't write: authenticated attributes, short tags, wrong parameters.
use aes_gcm::aead::{array::ArraySize, consts::*, Aead, KeyInit, Payload};
use aes_gcm::{aes::Aes256, AesGcm, TagSize};
use edione_as2::*;
use rsa::pkcs8::DecodePublicKey;
use std::process::Command;

const PART: &[u8] = b"Content-Type: text/plain\r\n\r\nhello";
const GCM: &[u8] = &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 46];
const AUTH: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 9, 16, 1, 23];

fn der(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    let n = body.len();
    let len = match n { 0..=127 => vec![n as u8], 128..=255 => vec![0x81, n as u8], _ => vec![0x82, (n >> 8) as u8, n as u8] };
    [vec![tag], len, body].concat()
}

struct Message { icv: Option<u8>, attrs: Option<Vec<u8>>, sent_attrs: Option<Vec<u8>>, nonce_len: usize, alg: &'static [u8], container: &'static [u8] }

impl Default for Message {
    fn default() -> Self {
        Message { icv: Some(16), attrs: None, sent_attrs: None, nonce_len: 12, alg: GCM, container: AUTH }
    }
}

fn build<T: TagSize + ArraySize>(public: &rsa::PublicKey, o: &Message) -> Vec<u8> {
    let (key, nonce) = ([7u8; 32], [9u8; 12]);
    let aad = o.attrs.as_ref().map(|a| der(0x31, &[a])).unwrap_or_default();
    let sealed = AesGcm::<Aes256, U12, T>::new(&key.into()).encrypt(&nonce.into(), Payload { msg: PART, aad: &aad }).unwrap();
    let (content, tag) = sealed.split_at(PART.len());
    let int = |n: u8| der(2, &[&[n]]);
    let rsa_oid = der(6, &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1]]);
    let recipient = der(0x30, &[&int(0), &der(0x30, &[&der(0x30, &[]), &int(1)]), &der(0x30, &[&rsa_oid, &[5, 0]]), &der(4, &[&public.pkcs1v15_encrypt(&key).unwrap()])]);
    let params = der(0x30, &[&der(4, &[&[&nonce[..], &[0; 4]].concat()[..o.nonce_len]]), &o.icv.map(int).unwrap_or_default()]);
    let data = der(6, &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1]]);
    let sent = o.sent_attrs.as_ref().or(o.attrs.as_ref()).map(|a| der(0xa1, &[a])).unwrap_or_default();
    let body = der(0x30, &[
        &int(0),
        &der(0x31, &[&recipient]),
        &der(0x30, &[&data, &der(0x30, &[&der(6, &[o.alg]), &params]), &der(0x80, &[content])]),
        &sent,
        &der(4, &[tag]),
    ]);
    der(0x30, &[&der(6, &[o.container]), &der(0xa0, &[&body])])
}

fn attribute(last: u8) -> Vec<u8> {
    let oid = |x: [u8; 2]| der(6, &[&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1], &x]);
    der(0x30, &[&oid([9, 3]), &der(0x31, &[&oid([7, last])])])
}

#[test]
fn authenveloped_variants() {
    let dir = env!("CARGO_TARGET_TMPDIR");
    let run = |args: &[&str]| assert!(Command::new("openssl").args(args).current_dir(dir).output().unwrap().status.success());
    run(&["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=av", "-keyout", "av.key", "-out", "av.pem"]);
    run(&["pkey", "-in", "av.key", "-pubout", "-out", "av.pub.pem"]);
    let read = |f: &str| std::fs::read_to_string(format!("{dir}/{f}")).unwrap();
    let public = rsa::PublicKey::from_public_key_pem(&read("av.pub.pem")).unwrap();
    let (key, cert) = (PrivateKey::from_pem(&read("av.key")).unwrap(), Certificate::from_pem(&read("av.pem")).unwrap());
    let open = |m: Vec<u8>| open("application/pkcs7-mime; smime-type=authEnveloped-data", "", &m, &key, &cert, None);
    let opens = |m: Vec<u8>| assert_eq!(open(m).unwrap().payload, b"hello");
    let fails = |m: Vec<u8>, k: ErrorKind| assert_eq!(open(m).unwrap_err().kind(), k);
    let m = Message::default;
    let tag = |n: u8| Message { icv: Some(n), ..m() };

    opens(build::<U16>(&public, &m()));
    opens(build::<U16>(&public, &Message { attrs: Some(attribute(1)), ..m() }));
    fails(build::<U16>(&public, &Message { attrs: Some(attribute(1)), sent_attrs: Some(attribute(2)), ..m() }), ErrorKind::DecryptionFailed);
    fails(build::<U16>(&public, &Message { sent_attrs: Some(attribute(1)), ..m() }), ErrorKind::DecryptionFailed);
    opens(build::<U12>(&public, &tag(12)));
    opens(build::<U13>(&public, &tag(13)));
    opens(build::<U14>(&public, &tag(14)));
    opens(build::<U15>(&public, &tag(15)));
    opens(build::<U12>(&public, &Message { icv: None, ..m() }));
    fails(build::<U12>(&public, &tag(16)), ErrorKind::BadEncryption);
    fails(build::<U16>(&public, &tag(4)), ErrorKind::WeakEncryption);
    fails(build::<U16>(&public, &Message { nonce_len: 16, ..m() }), ErrorKind::WeakEncryption);
    // GCM inside a plain EnvelopedData: its tag would be ignored
    fails(build::<U16>(&public, &Message { container: &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 3], ..m() }), ErrorKind::WeakEncryption);
    // CBC inside AuthEnvelopedData
    fails(build::<U16>(&public, &Message { alg: &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1, 42], ..m() }), ErrorKind::WeakEncryption);
}
