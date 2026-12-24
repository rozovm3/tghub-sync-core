//! Key hierarchy: scopes, epochs and what is derived from their secrets (specification, 6.1).

use alloc::format;
use zeroize::Zeroizing;

use crate::crypto::{Error, hkdf_sha256, xchacha_open, xchacha_seal};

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
    /// The keys of media files, which the server keeps beside them.
    MediaKey,
    /// Tags by which the server tells records that free space: [`crate::record::tag`].
    Tag,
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
        Purpose::Tag => "tag",
    };
    derive(secret, &format!("{PREFIX}{}/{epoch}/{purpose}", scope.label()))
}

/// The key of one snapshot, by the id of its file: a new random id for every snapshot, or the encryption breaks.
pub fn snapshot_key(secret: &[u8; 32], scope: Scope, epoch: u32, blob: &[u8; 16]) -> Secret {
    let blob = u128::from_be_bytes(*blob);
    derive(secret, &format!("{PREFIX}{}/{epoch}/snapshot/{blob:032x}", scope.label()))
}

/// Identifies a scope's secret without revealing it. The link that starts an epoch carries it, so every recipient can
/// tell that it was given the same secret as the others.
pub fn commitment(secret: &[u8; 32], scope: Scope, epoch: u32) -> [u8; 32] {
    *derive(secret, &format!("{PREFIX}{}/{epoch}/commit", scope.label()))
}

/// A secret of 32 bytes and its tag.
pub const WRAPPED: usize = 48;

/// The key that wraps the secret of `earlier` for whoever has the one of `epoch`. It encrypts that one value only, so the
/// nonce is zero.
fn previous_key(secret: &[u8; 32], scope: Scope, epoch: u32, earlier: u32) -> Secret {
    derive(secret, &format!("{PREFIX}{}/{epoch}/prev/{earlier}", scope.label()))
}

/// The secret of the epoch `earlier`, encrypted with the secret of `epoch`: whoever is given the newest secret reaches
/// all earlier ones, however many there are.
pub fn wrap_previous(
    secret: &[u8; 32],
    scope: Scope,
    epoch: u32,
    earlier: u32,
    previous: &[u8; 32],
) -> Result<[u8; WRAPPED], Error> {
    let key = previous_key(secret, scope, epoch, earlier);
    xchacha_seal(&key, &[0; 24], &[], previous)?.try_into().map_err(|_| Error::Aead)
}

/// Opens what [`wrap_previous`] made. Check the result with [`crate::chain::Chain::is_secret`] for the epoch `earlier`.
pub fn open_previous(
    secret: &[u8; 32],
    scope: Scope,
    epoch: u32,
    earlier: u32,
    wrapped: &[u8; WRAPPED],
) -> Result<Secret, Error> {
    let key = previous_key(secret, scope, epoch, earlier);
    let opened = Zeroizing::new(xchacha_open(&key, &[0; 24], &[], wrapped)?);
    Ok(Zeroizing::new(opened.as_slice().try_into().map_err(|_| Error::Aead)?))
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
                for purpose in [Purpose::Record, Purpose::MediaKey, Purpose::Tag] {
                    assert!(seen.insert(*scope_key(&secret, scope, epoch, purpose)));
                }
                assert!(seen.insert(*snapshot_key(&secret, scope, epoch, &[0; 16])));
                assert!(seen.insert(*snapshot_key(&secret, scope, epoch, &[1; 16])));
                assert!(seen.insert(commitment(&secret, scope, epoch)));
                assert!(seen.insert(*previous_key(&secret, scope, epoch, 0)));
                assert!(seen.insert(*previous_key(&secret, scope, epoch, 1)));
            }
        }
        let recovery = Recovery::derive(&secret);
        assert!(seen.insert(*recovery.sign_seed) && seen.insert(*recovery.box_secret));
        assert!(!seen.iter().any(|key| key[..16] == recovery.locator));
        assert_eq!(Scope::from_code(2), None);
    }

    #[test]
    fn earlier_secrets_are_reached_from_the_newest() {
        let secrets = [[1; 32], [2; 32], [3; 32]];
        let wrap = |epoch: u32| {
            let at = epoch as usize;
            wrap_previous(&secrets[at], Scope::Main, epoch, epoch - 1, &secrets[at - 1]).unwrap()
        };
        let second = open_previous(&secrets[2], Scope::Main, 2, 1, &wrap(2)).unwrap();
        assert_eq!(*open_previous(&second, Scope::Main, 1, 0, &wrap(1)).unwrap(), secrets[0]);
        // Not the other way round, nor in another scope or epoch.
        assert!(open_previous(&secrets[0], Scope::Main, 1, 0, &wrap(1)).is_err());
        assert!(open_previous(&secrets[1], Scope::Sensitive, 1, 0, &wrap(1)).is_err());
        assert!(open_previous(&secrets[1], Scope::Main, 2, 0, &wrap(1)).is_err());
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
