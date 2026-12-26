# edione-as2 in Node

The WebAssembly program with [`node:wasi`](https://nodejs.org/api/wasi.html), without any npm package.

```sh
# in the repository's folder; needs Rust, Node 22 or later, and openssl 3 (for the demo's test keys)
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1
node examples/node/demo.mjs
```

| File | |
|---|---|
| `run.mjs` | runs the program: the smallest `node:wasi` example |
| `as2.mjs` | `sign`, `verify`, `open` and `mic` as async functions, for your own code |
| `demo.mjs` | a partner signs and encrypts an order, we open it; then a changed one is refused |

`as2.mjs` starts a process for each call. That costs some milliseconds, but the server isn't blocked, and the private key
goes through a pipe instead of a file. To use another copy of the program, set `AS2_WASM` to its path.

Node 20 crashes when the input is larger than about 5 MB: use Node 22 or later.

`node:wasi` is still experimental in Node, and its documentation says it is no safe sandbox for untrusted code. Run only a
`.wasm` file that you trust: this one gets your private key.
