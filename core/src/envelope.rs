//! Envelopes: one encrypted, signed record each, in an append-only log per device (specification, 6.3-6.4).
//!
//! The header is readable by the server and bound into both the ciphertext (as associated data) and the signature, so
//! a record cannot be moved to another account, device, scope, epoch or place in the log.

use alloc::vec::Vec;

use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{self, Chain, Comparison, Hash, Id, LogHead, read_epoch, read_scope};
use crate::crypto::{ed25519_sign, ed25519_verify, sha256, xchacha_open, xchacha_seal};
use crate::keys::Scope;
use crate::record::Reached;

const VERSION: u64 = 1;
const RECORD_DOMAIN: &[u8] = b"tghub-sync/v1/rec";
const ENVELOPE_DOMAIN: &[u8] = b"tghub-sync/v1/env";
/// Longest record, before padding.
pub const MAX_RECORD: usize = 64 * 1024;
const PAD: usize = 256;
const TAG: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    TooLong,
    /// The signature or the ciphertext does not verify.
    Forged,
    /// Another account's envelope.
    Account,
    /// The author has seen links this device has not: fetch the chain first.
    NeedChain,
    /// Its chain or its log contradicts what is already known. Synchronisation must stop.
    Fork,
    /// Envelopes in between are missing.
    Gap,
    /// The author may not write this: removed, not a member of the scope, or a wrong epoch.
    Author(chain::Error),
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Error::Malformed
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub account: Id,
    pub scope: Scope,
    pub epoch: u32,
    pub device: Id,
    /// 1 for the first envelope of the device's log.
    pub log_seq: u64,
    pub prev: Hash,
    /// The author's chain head when it wrote this.
    pub chain: (u64, Hash),
}

impl Header {
    fn write(&self, w: &mut Writer) {
        w.uint(VERSION).bytes(&self.account).uint(self.scope.code()).uint(self.epoch.into()).bytes(&self.device);
        w.uint(self.log_seq).bytes(&self.prev).uint(self.chain.0).bytes(&self.chain.1);
    }

    const ITEMS: usize = 9;

    fn associated_data(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(Self::ITEMS);
        self.write(&mut w);
        [RECORD_DOMAIN, &w.finish()].concat()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub header: Header,
    pub(crate) nonce: [u8; 24],
    sealed: Vec<u8>,
    signature: [u8; 64],
}

fn unsigned(header: &Header, nonce: &[u8; 24], sealed: &[u8], items: usize) -> Writer {
    let mut w = Writer::new();
    w.array(items);
    header.write(&mut w);
    w.bytes(nonce).bytes(sealed);
    w
}

fn message(header: &Header, nonce: &[u8; 24], sealed: &[u8]) -> Vec<u8> {
    [ENVELOPE_DOMAIN, &unsigned(header, nonce, sealed, Header::ITEMS + 2).finish()].concat()
}

/// ISO/IEC 7816-4: 0x80, then zeros up to a multiple of `block`, so that the length tells little.
pub(crate) fn pad(data: &[u8], block: usize) -> Vec<u8> {
    let mut padded = Vec::with_capacity((data.len() / block + 1) * block);
    padded.extend_from_slice(data);
    padded.push(0x80);
    padded.resize(padded.len().next_multiple_of(block), 0);
    padded
}

pub(crate) fn unpad(mut padded: Vec<u8>, block: usize) -> Result<Vec<u8>, Malformed> {
    let end = padded.iter().rposition(|byte| *byte != 0).ok_or(Malformed)?;
    if padded[end] != 0x80 || padded.len() != (end / block + 1) * block {
        return Err(Malformed);
    }
    padded.truncate(end);
    Ok(padded)
}

impl Envelope {
    /// Encrypts `record` with the scope's record key and signs it with the device's seed.
    ///
    /// `nonce` must be 24 fresh bytes from the system's random generator: repeating one under the same key breaks
    /// the encryption.
    pub fn seal(
        header: Header,
        key: &[u8; 32],
        nonce: [u8; 24],
        seed: &[u8; 32],
        record: &[u8],
    ) -> Result<Self, Error> {
        if record.len() > MAX_RECORD {
            return Err(Error::TooLong);
        }
        let sealed =
            xchacha_seal(key, &nonce, &header.associated_data(), &pad(record, PAD)).map_err(|_| Error::TooLong)?;
        let signature = ed25519_sign(seed, &message(&header, &nonce, &sealed));
        Ok(Self { header, nonce, sealed, signature })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = unsigned(&self.header, &self.nonce, &self.sealed, Header::ITEMS + 3);
        w.bytes(&self.signature);
        w.finish()
    }

    /// Parses an envelope. Nothing in it is trusted until [`Log::accept`].
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        r.tuple(Header::ITEMS + 3)?;
        if r.uint()? != VERSION {
            return Err(Error::Malformed);
        }
        let header = Header {
            account: r.fixed()?,
            scope: read_scope(&mut r)?,
            epoch: read_epoch(&mut r)?,
            device: r.fixed()?,
            log_seq: r.uint()?,
            prev: r.fixed()?,
            chain: (r.uint()?, r.fixed()?),
        };
        let nonce = r.fixed()?;
        let sealed = r.bytes()?;
        let signature = r.fixed()?;
        r.finish()?;
        if header.log_seq == 0 || (header.log_seq == 1) != (header.prev == [0; 32]) {
            return Err(Error::Malformed);
        }
        if sealed.len() < PAD + TAG
            || (sealed.len() - TAG) % PAD != 0
            || sealed.len() > (MAX_RECORD / PAD + 1) * PAD + TAG
        {
            return Err(Error::Malformed);
        }
        Ok(Self { header, nonce, sealed: sealed.to_vec(), signature })
    }

    /// Decrypts the record of an envelope [`Log::accept`] has accepted.
    pub fn open(&self, key: &[u8; 32]) -> Result<Vec<u8>, Error> {
        let padded = xchacha_open(key, &self.nonce, &self.header.associated_data(), &self.sealed)
            .map_err(|_| Error::Forged)?;
        Ok(unpad(padded, PAD)?)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    New,
    /// Already accepted earlier, or older than the last one.
    Known,
}

/// What a device remembers of one device's log, its own included.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    pub device: Id,
    pub head: LogHead,
    /// The latest chain link the author has shown to know; it cannot forget it.
    pub chain_seq: u64,
}

impl Log {
    pub fn new(device: Id) -> Self {
        Self { device, head: LogHead::default(), chain_seq: 0 }
    }

    /// The header of the next envelope of this log.
    pub fn next(&self, chain: &Chain, scope: Scope) -> Result<Header, Error> {
        let epoch = chain.epoch(scope).filter(|_| chain.is_member(&self.device, scope));
        Ok(Header {
            account: chain.account,
            scope,
            epoch: epoch.ok_or(Error::Author(chain::Error::State))?,
            device: self.device,
            log_seq: self.head.seq + 1,
            prev: self.head.hash,
            chain: chain.head(),
        })
    }

    /// Compares this log with how far another device says it has read it. `Ahead`: the other one has more, so unless
    /// it can be fetched now, the server is holding it back. `Behind` may also hide a difference: only the last hash is
    /// kept.
    pub fn compare(&self, reached: &Reached) -> Comparison {
        match reached.seq.cmp(&self.head.seq) {
            core::cmp::Ordering::Greater => Comparison::Ahead,
            core::cmp::Ordering::Less => Comparison::Behind,
            core::cmp::Ordering::Equal if reached.hash == self.head.hash => Comparison::Same,
            core::cmp::Ordering::Equal => Comparison::Fork,
        }
    }

    /// Whether it has been read past the end the chain gives it now, or into another branch: the state made from it holds
    /// what no longer counts, see [`crate::merge::State::must_rebuild`]. Read on from an earlier point then.
    pub fn beyond(&self, chain: &Chain) -> bool {
        let left = chain.devices().iter().find(|device| device.keys.id == self.device);
        let end = left.and_then(|device| device.left.as_ref()).map(|left| left.log);
        let other = |end: LogHead| self.head.seq == end.seq && self.head.hash != end.hash;
        self.head.seq > 0 && end.is_some_and(|end| self.head.seq > end.seq || other(end))
    }

    /// Verifies the next envelope against the chain and the log, and moves past it. On an error nothing changes.
    /// The order matters: the signature first, and only then anything the header claims has consequences.
    pub fn accept(&mut self, chain: &Chain, envelope: &Envelope) -> Result<Accepted, Error> {
        let header = &envelope.header;
        if header.account != chain.account {
            return Err(Error::Account);
        }
        if header.device != self.device {
            return Err(Error::Author(chain::Error::State));
        }
        let key = chain.devices().iter().find(|device| device.keys.id == self.device).map(|d| d.keys.sign);
        let Some(key) = key else {
            return Err(Error::NeedChain);
        };
        ed25519_verify(&key, &message(header, &envelope.nonce, &envelope.sealed), &envelope.signature)
            .map_err(|_| Error::Forged)?;
        match chain.compare(header.chain.0, &header.chain.1) {
            Comparison::Ahead => return Err(Error::NeedChain),
            Comparison::Fork => return Err(Error::Fork),
            Comparison::Same | Comparison::Behind => {}
        }
        let hash = sha256(&envelope.encode());
        if header.log_seq <= self.head.seq {
            // Only the last hash is kept, so an older difference is not noticed here; it cannot be applied either.
            let differs = header.log_seq == self.head.seq && hash != self.head.hash;
            return if differs { Err(Error::Fork) } else { Ok(Accepted::Known) };
        }
        if header.log_seq > self.head.seq + 1 {
            return Err(Error::Gap);
        }
        if header.prev != self.head.hash || header.chain.0 < self.chain_seq {
            return Err(Error::Fork);
        }
        let head = LogHead { seq: header.log_seq, hash };
        chain.author(&self.device, header.chain.0, header.scope, header.epoch, head).map_err(Error::Author)?;
        self.head = head;
        self.chain_seq = header.chain.0;
        Ok(Accepted::New)
    }
}

#[cfg(test)]
#[path = "envelope_tests.rs"]
mod tests;
