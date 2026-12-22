//! Key hierarchy: scopes, epochs and what is derived from their secrets (specification, 6.1).

use alloc::format;
use zeroize::Zeroizing;

use crate::crypto::hkdf_sha256;

pub const PREFIX: &str = "tghub-sync/v1/";

pub type Secret = Zeroizing<[u8; 32]>;

/// What a secret opens. Every connected device is a member of `Main`; `Sensitive` is joined explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    Main,
    Sensitive,
}

impl Scope {
    pub const ALL: [Scope; 2] = [Scope::Main, Scope::Sensitive];

    pub fn code(self) -> u64 {
        self as u64
    }

    pub fn from_code(code: u64) -> Option<Self> {
        Self::ALL.into_iter().find(|scope| scope.code() == code)
    }

    fn label(self) -> &'static str {
        match self {
            Scope::Main => "main",
            Scope::Sensitive => "sensitive",
        }
    }
}

/// What a subkey of a scope's secret is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// Records in the log.
    Record,
    /// Records that carry the keys of media files.
    MediaKey,
    /// HMAC that finds media uploaded twice.
    Dedup,
}

pub(crate) fn derive<const N: usize>(secret: &[u8; 32], info: &str) -> Zeroizing<[u8; N]> {
    let mut out = Zeroizing::new([0; N]);
    // HKDF fails only above 255 * 32 bytes; every N here is at most 32.
    hkdf_sha256(&[], secret, info.as_bytes(), &mut *out).expect("HKDF output length");
    out
}

/// Subkey of the secret of `scope` in `epoch`.
pub fn scope_key(secret: &[u8; 32], scope: Scope, epoch: u32, purpose: Purpose) -> Secret {
    let purpose = match purpose {
        Purpose::Record => "rec",
        Purpose::MediaKey => "mkey",
        Purpose::Dedup => "dedup",
    };
    derive(secret, &format!("{PREFIX}{}/{epoch}/{purpose}", scope.label()))
}

/// Identifies a scope's secret without revealing it. The link that starts an epoch carries it, so every recipient can
/// tell that it was given the same secret as the others.
pub fn commitment(secret: &[u8; 32], scope: Scope, epoch: u32) -> [u8; 32] {
    *derive(secret, &format!("{PREFIX}{}/{epoch}/commit", scope.label()))
}

/// Everything the optional recovery key gives; nothing of it is stored.
pub struct Recovery {
    /// Ed25519 seed that signs links on behalf of the recovery key.
    pub sign_seed: Secret,
    /// X25519 secret key the epoch secrets are sealed to.
    pub box_secret: Secret,
    /// Finds the space on the server.
    pub locator: [u8; 16],
}

impl Recovery {
    pub fn derive(key: &[u8; 32]) -> Self {
        Self {
            sign_seed: derive(key, &format!("{PREFIX}recovery/sign")),
            box_secret: derive(key, &format!("{PREFIX}recovery/box")),
            locator: *derive(key, &format!("{PREFIX}recovery/locator")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_derived_key_is_distinct() {
        let secret = [7; 32];
        let mut seen = BTreeSet::new();
        for scope in Scope::ALL {
            assert_eq!(Scope::from_code(scope.code()), Some(scope));
            for epoch in [0, 1, 11] {
                for purpose in [Purpose::Record, Purpose::MediaKey, Purpose::Dedup] {
                    assert!(seen.insert(*scope_key(&secret, scope, epoch, purpose)));
                }
                assert!(seen.insert(commitment(&secret, scope, epoch)));
            }
        }
        let recovery = Recovery::derive(&secret);
        assert!(seen.insert(*recovery.sign_seed) && seen.insert(*recovery.box_secret));
        assert!(!seen.iter().any(|key| key[..16] == recovery.locator));
        assert_eq!(Scope::from_code(2), None);
    }

    // Fixes the labels: computed independently with Python's hmac and hashlib.
    #[test]
    fn known_answers() {
        let secret: [u8; 32] = core::array::from_fn(|i| i as u8);
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<std::string::String>();
        let recovery = Recovery::derive(&secret);
        assert_eq!(
            [
                hex(&*scope_key(&secret, Scope::Main, 0, Purpose::Record)),
                hex(&*scope_key(&secret, Scope::Sensitive, 12, Purpose::MediaKey)),
                hex(&*recovery.sign_seed),
                hex(&recovery.locator),
            ],
            KNOWN,
        );
    }

    const KNOWN: [&str; 4] = [
        "94a773bb431b05284c7190e7f1714704ae34015eecc69e8b5106c7bfdbacb01b",
        "b86a8c079d83222534b94eb0b3e73232caf95fbc7c2a381b154b677651278113",
        "b5c807cf82f406100411f42d8917f5e141dc0f7e5bc3aee23008e573831e853b",
        "5a2bd57a9d0698ae1d875da543be2f33",
    ];
}
