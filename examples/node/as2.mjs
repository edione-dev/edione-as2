// edione-as2 for Node: sign, verify, open and mic as async functions.
//
// Each call runs run.mjs in its own process, so the server isn't blocked meanwhile, and the private key goes through a
// pipe: it is never written to a file or shown in the process list.
import { spawn } from "node:child_process"
import { fileURLToPath } from "node:url"

const RUN = fileURLToPath(new URL("run.mjs", import.meta.url))

/** code and message: for your own log only. disposition: for the partner, in the MDN. */
export class As2Error extends Error {
  constructor({ code, message, disposition }) {
    super(message)
    this.name = "As2Error"
    this.code = code
    this.disposition = disposition
  }
}

function call(name, input) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--no-warnings", RUN, name], { stdio: "pipe", timeout: 30_000 })
    const out = [], err = []
    child.stdout.on("data", (d) => out.push(d))
    child.stderr.on("data", (d) => err.push(d))
    child.stdin.on("error", () => {}) // the program ended early: "close" tells why
    child.on("error", reject)
    child.on("close", (exitCode, signal) => {
      const text = Buffer.concat(exitCode === 0 ? out : err).toString()
      try {
        const json = JSON.parse(text)
        exitCode === 0 ? resolve(json) : reject(new As2Error(json))
      } catch {
        reject(new Error(`edione-as2 didn't run (${signal || "exit code " + exitCode}): ${text.slice(0, 500)}`))
      }
    })
    child.stdin.end(input)
  })
}

// One JSON line, then the raw HTTP body.
const framed = (head, body) => Buffer.concat([Buffer.from(JSON.stringify(head) + "\n"), body])
const received = (r) => ({ ...r, payload: Buffer.from(r.payload, "base64") })

/** The MIC of a message that is neither signed nor encrypted. */
export const mic = (body) => call("mic", body)

/** Signs a MIME part (text, with CRLF). → the signature: DER, as a Buffer. */
export const sign = async ({ privateKey, certificate, content, micalg = "sha-256" }) =>
  Buffer.from((await call("sign", JSON.stringify({ privateKey, certificate, content, micalg }))).signature, "base64")

/** Checks a multipart/signed body. */
export const verify = async ({ contentType, partnerCertificate }, body) =>
  received(await call("verify", framed({ contentType, partnerCertificate }, body)))

/** Decrypts an application/pkcs7-mime body, then checks the signature inside. */
export const open = async ({ contentType, transferEncoding = "", privateKey, certificate, partnerCertificate }, body) =>
  received(await call("open", framed({ contentType, transferEncoding, privateKey, certificate, partnerCertificate }, body)))
