// Runs the WebAssembly program with node:wasi, as a command: the function is the argument, the input comes on stdin.
//   printf hello | node --no-warnings run.mjs mic
import { readFileSync } from "node:fs"
import { WASI } from "node:wasi"

const file = process.env.AS2_WASM || new URL("../../target/wasm32-wasip1/release/edione-as2.wasm", import.meta.url)
const wasi = new WASI({ version: "preview1", args: ["edione-as2", process.argv[2] || ""] }) // no files, no environment
const module = new WebAssembly.Module(readFileSync(file))
process.exitCode = wasi.start(new WebAssembly.Instance(module, wasi.getImportObject()))
