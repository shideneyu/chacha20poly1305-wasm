# chacha20poly1305-wasm

WebAssembly bindings exposing [RustCrypto's `chacha20poly1305`](https://docs.rs/chacha20poly1305)
AEAD to the browser. Pure Rust, no external protocol: just `encrypt` /
`decrypt`.

- `encrypt` / `decrypt` — ChaCha20-Poly1305 (RFC 8439, **12-byte** nonce)
- `xencrypt` / `xdecrypt` — XChaCha20-Poly1305 (**24-byte** nonce; safe with random nonces)

The returned ciphertext is `ciphertext || tag` (the last 16 bytes are the
Poly1305 tag). Verified against the RFC 8439 §2.8.2 known-answer vector.

## Build

```sh
rustup target add wasm32-unknown-unknown   # once
cargo install wasm-pack                     # once

wasm-pack build --release --target web --out-dir pkg
# optional size pass:
wasm-opt -Oz pkg/chacha20poly1305_wasm_bg.wasm -o pkg/chacha20poly1305_wasm_bg.wasm
```

`--target web` → ESM, works with Vite / plain `<script type=module>`.
Use `--target bundler` for webpack, `--target nodejs` for Node.

## Use it (target `web`)

```js
import init, { xencrypt, xdecrypt } from './pkg/chacha20poly1305_wasm.js';

await init();                                  // load the .wasm once

const key   = crypto.getRandomValues(new Uint8Array(32));
const nonce = crypto.getRandomValues(new Uint8Array(24));   // 12 for encrypt/decrypt
const aad   = new TextEncoder().encode('optional header');  // or new Uint8Array()

const ct = xencrypt(key, nonce, new TextEncoder().encode('secret'), aad);
const pt = xdecrypt(key, nonce, ct, aad);
console.log(new TextDecoder().decode(pt));     // "secret"
```

`decrypt`/`xdecrypt` **throw** if the key, nonce, or AAD is wrong or the
ciphertext was tampered with — that is the authentication working.

## Rules

- `key` = 32 bytes, `nonce` = 12 (plain) or 24 (x-variant) bytes.
- **Never reuse a (key, nonce) pair.** With random 12-byte nonces, switch to the
  `x*` variants (random 24-byte nonce) to avoid birthday-bound reuse.
- Generate `key` / `nonce` with `crypto.getRandomValues` — the wasm links no RNG.

## License

`MIT OR Apache-2.0`.
