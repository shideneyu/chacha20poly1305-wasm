import * as w from './pkg-node/chacha20poly1305_wasm.js';

const hex = (s) => Uint8Array.from(s.match(/../g).map((b) => parseInt(b, 16)));
const toHex = (u) => Buffer.from(u).toString('hex');
let ok = true;
const check = (name, cond) => { console.log(`${cond ? '✅' : '❌'} ${name}`); ok &&= cond; };

// 1) XChaCha20-Poly1305 round-trip
const key = new Uint8Array(32).fill(7);
const nonce = new Uint8Array(24).fill(9);
const aad = new TextEncoder().encode('some-header');
const msg = new TextEncoder().encode('hello from wasm');
const ct = w.xencrypt(key, nonce, msg, aad);
const pt = w.xdecrypt(key, nonce, ct, aad);
check('xchacha round-trip', new TextDecoder().decode(pt) === new TextDecoder().decode(msg));
check('ciphertext = plaintext + 16-byte tag', ct.length === msg.length + 16);

// 2) Tampered ciphertext must be rejected by the Poly1305 tag
const bad = ct.slice(); bad[0] ^= 1;
let rejected = false;
try { w.xdecrypt(key, nonce, bad, aad); } catch { rejected = true; }
check('tampered ciphertext rejected', rejected);

// 3) Wrong AAD must be rejected
let aadRejected = false;
try { w.xdecrypt(key, nonce, ct, new TextEncoder().encode('other-header')); } catch { aadRejected = true; }
check('wrong AAD rejected', aadRejected);

// 4) RFC 8439 §2.8.2 known-answer test (ChaCha20-Poly1305, 12-byte nonce)
const kKey = hex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
const kNonce = hex('070000004041424344454647');
const kAad = hex('50515253c0c1c2c3c4c5c6c7');
const kPt = new TextEncoder().encode(
  "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.");
const kExpect =
  'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6' +
  '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36' +
  '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc' +
  '3ff4def08e4b7a9de576d26586cec64b6116' + '1ae10b594f09e26a7e902ecbd0600691';
const kCt = w.encrypt(kKey, kNonce, kPt, kAad);
check('RFC 8439 §2.8.2 known-answer vector', toHex(kCt) === kExpect);

console.log(ok ? '\nALL PASS' : '\nFAILURES');
process.exit(ok ? 0 : 1);
