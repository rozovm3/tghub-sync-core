//! Client core of TGHub Sync.
//!
//! What is here: thin wrappers over audited primitives with a known-answer self-test ([`crypto`], [`selftest`]), the
//! key hierarchy ([`keys`]), the signed chain of devices ([`chain`]), the encrypted per-device logs ([`envelope`]) and
//! connecting a device by a short code ([`pairing`]), what the logs carry ([`record`]), how it merges ([`merge`]), encrypted
//! files ([`blob`]), the keys of media files ([`media`]) and the state in one of them, for whoever comes when old records are gone
//! ([`snapshot`]), what is said to the server ([`api`]), and the [`engine`] that drives all of this for a client.
//! No primitive is implemented here. The crate has no clock, no randomness and no input or output: the caller
//! passes Telegram's time and fresh random bytes in.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod api;
pub mod blob;
pub mod cbor;
pub mod chain;
mod codec;
pub mod crypto;
pub mod engine;
pub mod envelope;
pub mod keys;
pub mod media;
pub mod merge;
pub mod pairing;
pub mod record;
pub mod selftest;
pub mod snapshot;

/// Version of this crate, as the clients show it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[cfg(test)]
mod removal_tests;
