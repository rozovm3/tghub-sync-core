//! Client core of TGHub Sync.
//!
//! Stage 0.5 holds only what every client needs to prove the integration: the version and thin wrappers over
//! audited primitives (HKDF-SHA-256, XChaCha20-Poly1305, Ed25519) with a known-answer self-test. The protocol
//! itself (spaces, logs, device chain, pairing) comes in later stages. No primitive is implemented here.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod crypto;
pub mod selftest;

/// Version of this crate, as the clients show it.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
