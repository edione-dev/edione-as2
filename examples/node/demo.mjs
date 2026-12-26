// A partner signs and encrypts an order; we open it. See README.md.
import assert from "node:assert/strict"
import { execFileSync } from "node:child_process"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { As2Error, mic, open, sign, verify } from "./as2.mjs"

// Test keys, made for this run and deleted at the end. Real private keys don't belong in a temporary folder.
const dir = mkdtempSync(join(tmpdir(), "as2-demo-"))
process.on("exit", () => rmSync(dir, { recursive: true, force: true }))
const openssl = (...args) => execFileSync("openssl", args, { cwd: dir, stdio: ["ignore", "pipe", "pipe"] })
function party(name) {
  openssl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "2", "-subj", `/CN=${name}`, "-keyout", `${name}.key`, "-out", `${name}.pem`)
  return { privateKey: readFileSync(join(dir, `${name}.key`), "utf8"), certificate: readFileSync(join(dir, `${name}.pem`), "utf8") }
}
const us = party("us")
const partner = party("partner")

// 1. The partner signs the order: the signature covers the part with its headers.
const order = "UNA:+.? 'UNH+1+ORDERS:D:96A:UN'BGM+220+PO-1+9'UNT+3+1'"
const part = `Content-Type: application/EDIFACT\r\nContent-Disposition: attachment; filename="order.edi"\r\n\r\n${order}`
const signature = await sign({ ...partner, content: part })
const signedType = 'multipart/signed; protocol="application/pkcs7-signature"; micalg=sha-256; boundary="demo"'
const signedBody = Buffer.from(
  `--demo\r\n${part}\r\n--demo\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\n` +
    `Content-Transfer-Encoding: base64\r\n\r\n${signature.toString("base64")}\r\n--demo--\r\n`,
)

// 2. We check a message that is only signed.
const checked = await verify({ contentType: signedType, partnerCertificate: partner.certificate }, signedBody)
assert.equal(checked.payload.toString(), order)
console.log("signed:              ", checked.contentType, checked.signature)

// 3. The partner encrypts it. edione-as2 only decrypts, so openssl does this here.
writeFileSync(join(dir, "signed"), Buffer.concat([Buffer.from(`Content-Type: ${signedType}\r\n\r\n`), signedBody]))
openssl("cms", "-encrypt", "-binary", "-aes-256-gcm", "-in", "signed", "-outform", "DER", "-out", "encrypted", "-recip", "us.pem",
  "-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256")
const encrypted = readFileSync(join(dir, "encrypted"))

// 4. We open it: decrypt with our key, check the signature with the partner's certificate.
const head = { contentType: "application/pkcs7-mime; smime-type=authEnveloped-data", ...us, partnerCertificate: partner.certificate }
const message = await open(head, encrypted)
assert.equal(message.payload.toString(), order)
assert.deepEqual(message.mic, await mic(Buffer.from(part))) // the MIC is that of the signed part
console.log("signed and encrypted:", message.contentType, message.encryption, message.signature)
console.log("for the MDN:          Received-Content-MIC:", message.mic["sha-256"] + ", sha-256")

// 5. A changed message: the log gets the reason, the partner only the disposition.
encrypted[encrypted.length - 1] ^= 1
await assert.rejects(open(head, encrypted), (e) => {
  assert(e instanceof As2Error)
  console.log("changed, for our log: ", `${e.code}: ${e.message}`)
  console.log("changed, for the MDN: ", `processed/error: ${e.disposition}`)
  return e.code === "decryption_failed" && e.disposition === "decryption-failed"
})
