//! Thin wrappers over audited RustCrypto and dalek crates. Callers never touch the crates directly, so the
//! primitives in use stay listed in one place.

use alloc::vec::Vec;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

/// Errors of the wrappers. They carry no detail on purpose: a caller learns only that the operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// HKDF was asked for more than 255 * 32 bytes.
    Length,
    /// Authentication of a ciphertext failed, or the input was malformed.
    Aead,
    /// A signature or a public key did not verify.
    Signature,
}

/// SHA-256.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// HKDF-SHA-256 (RFC 5869): fills `out` from `ikm`, `salt` and `info`.
pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), Error> {
    Hkdf::<Sha256>::new(Some(salt), ikm).expand(info, out).map_err(|_| Error::Length)
}

/// XChaCha20-Poly1305 with associated data: returns ciphertext followed by the 16-byte tag.
pub fn xchacha_seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| Error::Aead)
}

/// Opens what [`xchacha_seal`] produced; fails if the ciphertext, tag, nonce or associated data changed.
pub fn xchacha_open(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: sealed, aad })
        .map_err(|_| Error::Aead)
}

/// Ed25519 (RFC 8032) public key of a 32-byte secret seed.
pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

/// Ed25519 signature of `message` by the secret seed.
pub fn ed25519_sign(seed: &[u8; 32], message: &[u8]) -> [u8; 64] {
    SigningKey::from_bytes(seed).sign(message).to_bytes()
}

/// Strict Ed25519 verification: rejects small-order keys and non-canonical signatures.
pub fn ed25519_verify(public: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> Result<(), Error> {
    let key = VerifyingKey::from_bytes(public).map_err(|_| Error::Signature)?;
    key.verify_strict(message, &Signature::from_bytes(signature)).map_err(|_| Error::Signature)
}
