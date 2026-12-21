//! Known-answer self-test, run by each client once at start of Sync and in its tests. It proves on the device
//! that the linked core computes the published test vectors, so a broken build or a wrong target never touches
//! user data.

use crate::crypto;

/// What failed. `None` from [`run`] means every vector passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Failure {
    Hkdf = 1,
    AeadSeal = 2,
    AeadOpen = 3,
    AeadTamperAccepted = 4,
    Ed25519Public = 5,
    Ed25519Sign = 6,
    Ed25519Verify = 7,
    Ed25519ForgeryAccepted = 8,
}

/// Runs every vector; returns the first failure.
pub fn run() -> Option<Failure> {
    hkdf().err().or_else(|| aead().err()).or_else(|| ed25519().err())
}

// RFC 5869, appendix A.1 (test case 1).
const HKDF_IKM: [u8; 22] = [0x0b; 22];
const HKDF_SALT: &str = "000102030405060708090a0b0c";
const HKDF_INFO: &str = "f0f1f2f3f4f5f6f7f8f9";
const HKDF_OKM: &str = "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";

// draft-irtf-cfrg-xchacha-03, appendix A.3.1.
const X_KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
const X_NONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
const X_AAD: &str = "50515253c0c1c2c3c4c5c6c7";
const X_PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
const X_SEALED: &str = concat!(
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
    "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
    "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
    "21f9664c97637da9768812f615c68b13b52e",
    "c0875924c1c7987947deafd8780acf49",
);

// RFC 8032, section 7.1, TEST 1 (empty message).
const ED_SEED: &str = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
const ED_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
const ED_SIGNATURE: &str = concat!(
    "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155",
    "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
);

fn hkdf() -> Result<(), Failure> {
    let salt: [u8; 13] = hex(HKDF_SALT).ok_or(Failure::Hkdf)?;
    let info: [u8; 10] = hex(HKDF_INFO).ok_or(Failure::Hkdf)?;
    let expected: [u8; 42] = hex(HKDF_OKM).ok_or(Failure::Hkdf)?;
    let mut okm = [0u8; 42];
    crypto::hkdf_sha256(&salt, &HKDF_IKM, &info, &mut okm).map_err(|_| Failure::Hkdf)?;
    if okm == expected { Ok(()) } else { Err(Failure::Hkdf) }
}

fn aead() -> Result<(), Failure> {
    let key: [u8; 32] = hex(X_KEY).ok_or(Failure::AeadSeal)?;
    let nonce: [u8; 24] = hex(X_NONCE).ok_or(Failure::AeadSeal)?;
    let aad: [u8; 12] = hex(X_AAD).ok_or(Failure::AeadSeal)?;
    let expected: [u8; 130] = hex(X_SEALED).ok_or(Failure::AeadSeal)?;
    let sealed = crypto::xchacha_seal(&key, &nonce, &aad, X_PLAINTEXT).map_err(|_| Failure::AeadSeal)?;
    if sealed[..] != expected[..] {
        return Err(Failure::AeadSeal);
    }
    let opened = crypto::xchacha_open(&key, &nonce, &aad, &sealed).map_err(|_| Failure::AeadOpen)?;
    if opened[..] != X_PLAINTEXT[..] {
        return Err(Failure::AeadOpen);
    }
    let mut tampered = expected;
    tampered[0] ^= 1;
    if crypto::xchacha_open(&key, &nonce, &aad, &tampered).is_ok() {
        return Err(Failure::AeadTamperAccepted);
    }
    if crypto::xchacha_open(&key, &nonce, b"", &expected).is_ok() {
        return Err(Failure::AeadTamperAccepted);
    }
    Ok(())
}

fn ed25519() -> Result<(), Failure> {
    let seed: [u8; 32] = hex(ED_SEED).ok_or(Failure::Ed25519Public)?;
    let public: [u8; 32] = hex(ED_PUBLIC).ok_or(Failure::Ed25519Public)?;
    let expected: [u8; 64] = hex(ED_SIGNATURE).ok_or(Failure::Ed25519Sign)?;
    if crypto::ed25519_public(&seed) != public {
        return Err(Failure::Ed25519Public);
    }
    let signature = crypto::ed25519_sign(&seed, b"");
    if signature != expected {
        return Err(Failure::Ed25519Sign);
    }
    crypto::ed25519_verify(&public, b"", &signature).map_err(|_| Failure::Ed25519Verify)?;
    if crypto::ed25519_verify(&public, b"x", &signature).is_ok() {
        return Err(Failure::Ed25519ForgeryAccepted);
    }
    Ok(())
}

/// Decodes lowercase hex of exactly `N` bytes.
fn hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != 2 * N {
        return None;
    }
    let mut out = [0u8; N];
    for (i, pair) in bytes.chunks_exact(2).enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn vectors_pass() {
        assert_eq!(super::run(), None);
    }
}
