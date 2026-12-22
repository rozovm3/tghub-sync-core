//! Client core of TGHub Sync.
//!
//! What is here: thin wrappers over audited primitives with a known-answer self-test ([`crypto`], [`selftest`]), the
//! key hierarchy ([`keys`]), the signed chain of devices ([`chain`]) and the encrypted per-device logs
//! ([`envelope`]). Still to come: sealing epoch secrets to devices, pairing by code, record types and their merge.
//! No primitive is implemented here. The crate has no clock, no randomness and no input or output: the caller
//! passes Telegram's time and fresh random bytes in.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod cbor;
pub mod chain;
pub mod crypto;
pub mod envelope;
pub mod keys;
pub mod selftest;

/// Version of this crate, as the clients show it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
