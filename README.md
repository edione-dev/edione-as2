# edione-as2

[![Tests](https://github.com/edione-dev/edione-as2/actions/workflows/test.yml/badge.svg)](https://github.com/edione-dev/edione-as2/actions/workflows/test.yml)

The cryptography of [AS2](https://www.rfc-editor.org/rfc/rfc4130) (EDI over HTTP) in pure Rust: S/MIME signatures,
decryption and the MIC. No OpenSSL, no network, no async runtime. Use it as a Rust library, or as a small WebAssembly
(WASI) program from any language.

> **Early version, not audited.** Nobody independent has reviewed this code. Read [Security](#security) before you use
> it for real messages.

## What it does

| | Supported | Refused |
|---|---|---|
| Sign (messages, MDNs) | RSA PKCS#1 v1.5 with SHA-256, SHA-384, SHA-512 | SHA-1, MD5 |
| Check a signature | the same, DER and BER | SHA-1; RSASSA-PSS (not yet) |
| Decrypt | AES-128/192/256 in CBC and GCM mode | 3DES, RC2 |
| Key transport | RSA PKCS#1 v1.5; RSAES-OAEP with SHA-256, SHA-384, SHA-512 | RSAES-OAEP with SHA-1; ECDH |
| MIC | SHA-256, SHA-384, SHA-512 | SHA-1, MD5 |

It does **not**: speak HTTP, write the text of the MDN, encrypt messages, decompress, or check the dates, issuer or
revocation of a certificate (AS2 partners exchange certificates directly).

## As a library

Needs Rust 1.89 or later. Not on crates.io yet:

```toml
[dependencies]
edione-as2 = { git = "https://github.com/edione-dev/edione-as2" }
```

```rust,ignore
use edione_as2::{open, Certificate, Digest, PrivateKey};

let key = PrivateKey::from_pem(&our_key_pem)?;          // PKCS#8, at least 2048 bits
let ours = Certificate::from_pem(&our_certificate_pem)?;
let partner = Certificate::from_pem(&partner_certificate_pem)?;

// content_type, transfer_encoding: the HTTP headers; body: the raw HTTP body
match open(content_type, transfer_encoding, body, &key, &ours, Some(&partner)) {
    Ok(m) => {
        save(m.payload);
        reply("processed", m.mic.get(Digest::Sha256));  // Received-Content-MIC
    }
    Err(e) => {
        log(e.to_string());                             // the real reason: for your log only
        reply(format!("processed/error: {}", e.disposition()));
    }
}
```

`verify` checks a message that is signed but not encrypted, `sign` makes a signature, `Mic::of` is the MIC of a plain
message.

## As a WebAssembly program

```sh
cargo build --release --target wasm32-wasip1    # → target/wasm32-wasip1/release/edione-as2.wasm
```

The function is the argument, the input is on stdin, the result is JSON on stdout. The top of
[`src/main.rs`](src/main.rs) lists the inputs and outputs. [`examples/node`](examples/node) shows how to use it from Node,
with `node:wasi`. It works as a normal command too:

```sh
$ printf 'hello' | cargo run -q -- mic
{"sha-256":"LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=", …}
```

## Security

- **Use the partner's certificate** in `open` whenever you have it: the message must then be signed. Without it nothing
  says who sent the message.
- **Tell the partner only `Error::disposition()`**, never the message or the code of an error. After our key was used,
  every failure gives the same `decryption-failed`. A sender who sees "wrong padding" in one answer and "not signed" in
  another can use them to decrypt an intercepted AES-CBC message (a padding oracle).
  - For the same reason nothing but white space may follow the signed part of an encrypted message.
  - The time of an answer can still differ a little between these cases.
  - An unsigned AES-CBC message that is accepted (`partner: None`) shows by its success that the padding was right.
    Require signatures, or AES-GCM.
- **RSA:** this needs `rsa` 0.10 or later. Version 0.9 leaks through its timing (Marvin attack,
  [RUSTSEC-2023-0071](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)). Prefer RSAES-OAEP to PKCS#1 v1.5 when
  the partner can do it.
- The program takes the private key as input: keep it encrypted where you store it.

Found a security problem? Please report it privately, with "Report a vulnerability" on the repository's Security page,
not in a public issue.

## Tests

```sh
cargo test    # needs openssl 3.0 or later in the PATH
```

openssl makes the messages that are opened and checks the signatures that are made, with new keys for each run.

## License

[MIT](LICENSE)
