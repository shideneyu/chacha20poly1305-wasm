//! WebAssembly bindings for RustCrypto's ChaCha20-Poly1305 AEAD.
//!
//! This crate is pure Rust and self-contained: it exposes the RFC 8439
//! ChaCha20-Poly1305 (96-bit nonce) and the extended XChaCha20-Poly1305
//! (192-bit nonce) authenticated-encryption constructions straight to
//! JavaScript via [`wasm_bindgen`]. There is no protocol, no key exchange and
//! no external dependency beyond `chacha20poly1305` itself.
//!
//! Conventions:
//! - `key` is exactly **32 bytes**.
//! - `nonce` is **12 bytes** for [`encrypt`]/[`decrypt`], **24 bytes** for
//!   [`xencrypt`]/[`xdecrypt`].
//! - the value returned by an `encrypt` call is `ciphertext || tag`, where the
//!   trailing 16 bytes are the Poly1305 authentication tag; pass that exact
//!   buffer back to the matching `decrypt`.
//! - `aad` is the optional additional authenticated data (pass an empty array
//!   if unused); it is authenticated but not encrypted, and must match on
//!   decrypt.
//!
//! Generate `key` and `nonce` in the browser with `crypto.getRandomValues`.
//! **Never reuse a (key, nonce) pair.** With random 12-byte nonces the reuse
//! risk grows after ~2^32 messages — prefer the `x*` (XChaCha20) variants and
//! a random 24-byte nonce when nonces are random rather than counter-based.

use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce,
};
use wasm_bindgen::prelude::*;

/// ChaCha20-Poly1305 (RFC 8439, 12-byte nonce): encrypt `plaintext`, returning
/// `ciphertext || tag`.
#[wasm_bindgen]
pub fn encrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    if key.len() != 32 {
        return Err(JsError::new("key must be exactly 32 bytes"));
    }
    if nonce.len() != 12 {
        return Err(JsError::new("nonce must be exactly 12 bytes (use xencrypt for 24)"));
    }
    ChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| JsError::new("encryption failed"))
}

/// ChaCha20-Poly1305 (RFC 8439, 12-byte nonce): verify the tag and decrypt
/// `ciphertext` (which must be `ciphertext || tag`), returning the plaintext.
#[wasm_bindgen]
pub fn decrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    if key.len() != 32 {
        return Err(JsError::new("key must be exactly 32 bytes"));
    }
    if nonce.len() != 12 {
        return Err(JsError::new("nonce must be exactly 12 bytes (use xdecrypt for 24)"));
    }
    ChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| JsError::new("decryption failed: wrong key/nonce/aad or tampered ciphertext"))
}

/// XChaCha20-Poly1305 (24-byte nonce): encrypt `plaintext`, returning
/// `ciphertext || tag`. The larger nonce makes random nonces safe.
#[wasm_bindgen]
pub fn xencrypt(key: &[u8], nonce: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    if key.len() != 32 {
        return Err(JsError::new("key must be exactly 32 bytes"));
    }
    if nonce.len() != 24 {
        return Err(JsError::new("nonce must be exactly 24 bytes"));
    }
    XChaCha20Poly1305::new(Key::from_slice(key))
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| JsError::new("encryption failed"))
}

/// XChaCha20-Poly1305 (24-byte nonce): verify the tag and decrypt `ciphertext`
/// (which must be `ciphertext || tag`), returning the plaintext.
#[wasm_bindgen]
pub fn xdecrypt(key: &[u8], nonce: &[u8], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, JsError> {
    if key.len() != 32 {
        return Err(JsError::new("key must be exactly 32 bytes"));
    }
    if nonce.len() != 24 {
        return Err(JsError::new("nonce must be exactly 24 bytes"));
    }
    XChaCha20Poly1305::new(Key::from_slice(key))
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ciphertext, aad })
        .map_err(|_| JsError::new("decryption failed: wrong key/nonce/aad or tampered ciphertext"))
}
