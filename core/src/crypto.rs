//! Thin wrappers over audited RustCrypto and dalek crates. Callers never touch the crates directly, so the
//! primitives in use stay listed in one place.

use alloc::vec::Vec;
use chacha20poly1305::aead::stream::{NewStream, StreamBE32, StreamPrimitive};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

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

/// SHA-256 of what comes in pieces.
#[derive(Clone, Default)]
pub struct Hasher(Sha256);

impl Hasher {
    pub fn add(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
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

/// STREAM (Hoang, Reyhanitabar, Rogaway, Vizar 2015) with a 32-bit big-endian counter over XChaCha20-Poly1305, as in the
/// `aead` crate. Every key encrypts one file only, so the rest of the nonce is zero.
fn stream(key: &[u8; 32]) -> StreamBE32<XChaCha20Poly1305> {
    StreamBE32::from_aead(XChaCha20Poly1305::new(key.into()), &Default::default())
}

/// Encrypts part `index` of a file.
pub fn stream_seal(
    key: &[u8; 32],
    index: u32,
    last: bool,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    stream(key).encrypt(index, last, Payload { msg: plaintext, aad }).map_err(|_| Error::Aead)
}

/// Opens what [`stream_seal`] made; fails also for another index or a wrong `last`.
pub fn stream_open(key: &[u8; 32], index: u32, last: bool, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, Error> {
    stream(key).decrypt(index, last, Payload { msg: sealed, aad }).map_err(|_| Error::Aead)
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

/// X25519 public key of a secret key.
pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    *SecretKey::from(*secret).public_key().as_bytes()
}

/// A 32-byte secret sealed to `public`: libsodium's `crypto_box_seal`. `entropy` must be fresh random bytes.
pub fn seal_secret(public: &[u8; 32], entropy: &[u8; 32], secret: &[u8; 32]) -> Result<[u8; 80], Error> {
    let sealed = PublicKey::from(*public).seal(&mut Given::new(entropy), secret).map_err(|_| Error::Aead)?;
    sealed.try_into().map_err(|_| Error::Aead)
}

/// Opens what [`seal_secret`] produced, with the recipient's secret key.
pub fn open_secret(key: &[u8; 32], sealed: &[u8; 80]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let opened = Zeroizing::new(SecretKey::from(*key).unseal(sealed).map_err(|_| Error::Aead)?);
    Ok(Zeroizing::new(opened.as_slice().try_into().map_err(|_| Error::Aead)?))
}

/// Hands the caller's random bytes to crates that want a generator, each byte once.
pub(crate) struct Given<'a>(&'a [u8]);

impl<'a> Given<'a> {
    pub(crate) fn new(entropy: &'a [u8]) -> Self {
        Self(entropy)
    }
}

impl RngCore for Given<'_> {
    fn next_u32(&mut self) -> u32 {
        rand_core::impls::next_u32_via_fill(self)
    }

    fn next_u64(&mut self) -> u64 {
        rand_core::impls::next_u64_via_fill(self)
    }

    /// Panics rather than repeat a byte. The pinned crates ask for a fixed amount, which the tests cover.
    fn fill_bytes(&mut self, out: &mut [u8]) {
        let (now, later) = self.0.split_at(out.len());
        out.copy_from_slice(now);
        self.0 = later;
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(out);
        Ok(())
    }
}

impl CryptoRng for Given<'_> {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_in_pieces() {
        let mut hasher = Hasher::default();
        hasher.add(b"ab");
        hasher.add(b"");
        hasher.add(b"c");
        assert_eq!(hasher.finish(), sha256(b"abc"));
    }

    #[test]
    fn sealed_secrets() {
        // Alice's key pair of RFC 7748, 6.1.
        let hex = |s: &str| -> [u8; 32] {
            core::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        let public = x25519_public(&key);
        assert_eq!(public, hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"));

        let sealed = seal_secret(&public, &[3; 32], &[5; 32]).unwrap();
        assert_eq!(sealed[..32], x25519_public(&[3; 32]));
        assert_eq!(*open_secret(&key, &sealed).unwrap(), [5; 32]);
        assert_eq!(open_secret(&[1; 32], &sealed), Err(Error::Aead));
        for index in 0..sealed.len() {
            let mut changed = sealed;
            changed[index] ^= 1;
            assert_eq!(open_secret(&key, &changed), Err(Error::Aead));
        }
    }
}
