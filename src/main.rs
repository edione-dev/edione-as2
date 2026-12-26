//! The library as a program, for hosts that run WebAssembly (WASI): the function is the argument, the input is on
//! stdin, the result is JSON on stdout. An error: exit code 1 and JSON `{ code, message, disposition }` on stderr.
//!
//!   sign    { privateKey, certificate, content, micalg }     → { signature (base64, DER), micalg }
//!   mic     the raw bytes                                    → { "sha-256", "sha-384", "sha-512" }
//!   verify  { contentType, partnerCertificate } + "\n" + the HTTP body
//!   open    { contentType, transferEncoding, privateKey, certificate, partnerCertificate? } + "\n" + the HTTP body
//!           both → { payload (base64), contentType, contentDisposition, mic, signature, encryption }
//!
//! Keys and certificates are PEM. Without partnerCertificate, `open` accepts only unsigned messages.
use base64::{engine::general_purpose::STANDARD, Engine};
use edione_as2::{open, sign, verify, Certificate, Digest, Error, Mic, PrivateKey, Received};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::{json, Value};
use std::io::Read;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SignInput {
    private_key: Zeroizing<String>,
    certificate: String,
    content: String,
    micalg: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct VerifyInput {
    content_type: String,
    partner_certificate: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenInput {
    content_type: String,
    #[serde(default)]
    transfer_encoding: String,
    private_key: Zeroizing<String>,
    certificate: String,
    partner_certificate: Option<String>,
}

enum Failure {
    Input(String),
    As2(Error),
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Failure::As2(e)
    }
}

fn parse<T: DeserializeOwned>(json: &[u8]) -> Result<T, Failure> {
    serde_json::from_slice(json).map_err(|e| Failure::Input(format!("bad JSON input: {e}")))
}

/// One JSON line, then raw bytes.
fn framed<T: DeserializeOwned>(raw: &[u8]) -> Result<(T, &[u8]), Failure> {
    let nl = raw.iter().position(|b| *b == b'\n').ok_or_else(|| Failure::Input("a JSON line, then the body".into()))?;
    Ok((parse(&raw[..nl])?, &raw[nl + 1..]))
}

fn mic(m: &Mic) -> Value {
    [Digest::Sha256, Digest::Sha384, Digest::Sha512].into_iter().map(|d| (d.name().to_string(), json!(m.get(d)))).collect()
}

fn received(r: Received) -> Value {
    json!({
        "payload": STANDARD.encode(&r.payload),
        "contentType": r.content_type,
        "contentDisposition": r.content_disposition,
        "mic": mic(&r.mic),
        "signature": r.signature.map(|s| json!({ "digest": s.digest.name(), "signerMatches": s.signer_matches })),
        "encryption": r.encryption.map(|e| json!({ "cipher": e.cipher, "oaep": e.oaep })),
    })
}

fn call(function: &str, raw: &[u8]) -> Result<Value, Failure> {
    match function {
        "mic" => Ok(mic(&Mic::of(raw))),
        "sign" => {
            let i: SignInput = parse(raw)?;
            let digest = Digest::from_name(&i.micalg).ok_or_else(|| Failure::Input("micalg must be sha-256, sha-384 or sha-512".into()))?;
            let signature = sign(i.content.as_bytes(), &PrivateKey::from_pem(&i.private_key)?, &Certificate::from_pem(&i.certificate)?, digest)?;
            Ok(json!({ "signature": STANDARD.encode(signature), "micalg": digest.name() }))
        }
        "verify" => {
            let (i, body): (VerifyInput, _) = framed(raw)?;
            Ok(received(verify(&i.content_type, body, &Certificate::from_pem(&i.partner_certificate)?)?))
        }
        "open" => {
            let (i, body): (OpenInput, _) = framed(raw)?;
            let partner = i.partner_certificate.as_deref().map(Certificate::from_pem).transpose()?;
            let (key, certificate) = (PrivateKey::from_pem(&i.private_key)?, Certificate::from_pem(&i.certificate)?);
            Ok(received(open(&i.content_type, &i.transfer_encoding, body, &key, &certificate, partner.as_ref())?))
        }
        _ => Err(Failure::Input("usage: edione-as2 sign | mic | verify | open (the input on stdin)".into())),
    }
}

fn main() {
    let function = std::env::args().nth(1).unwrap_or_default();
    let mut raw = Zeroizing::new(Vec::new());
    let result = match std::io::stdin().read_to_end(&mut raw) {
        Ok(_) => call(&function, &raw),
        Err(e) => Err(Failure::Input(format!("can't read the input: {e}"))),
    };
    let (code, message, disposition) = match result {
        Ok(v) => return println!("{v}"),
        Err(Failure::As2(e)) => (e.code(), e.message().to_string(), e.disposition()),
        Err(Failure::Input(m)) => ("bad_input", m, "unexpected-processing-error"),
    };
    eprintln!("{}", json!({ "code": code, "message": message, "disposition": disposition }));
    drop(raw); // exit() runs no destructors: wipe the input first
    std::process::exit(1)
}
