//! Connecting a device by a 9-digit code (specification, 4.2): three digits find a slot on the server, six are a
//! secret the server never sees. SPAKE2 turns the secret into a strong key; the server only passes messages on.
//!
//! ```text
//! inviter (connected)                     joiner (new)
//! Inviter::start  ── first ─────────────▶  Joiner::start
//! Inviter::finish ◀──────────── second ──
//!                 ── third ─────────────▶  Joiner::finish
//! Channel         ◀──────────── request ─  Channel
//!                 ── welcome ───────────▶
//! ```
//!
//! A code is good for one exchange: every step consumes its state, on failure too, so guessing again takes a new code.
//! A hostile server sits between the two and can try one guess on each side, so a code falls with probability at most
//! 2 in a million, and every miss is a visible failure. Limiting how many codes are shown in a row is up to the client.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use spake2::{Ed25519Group, Identity, Password, Spake2};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{DeviceKeys, Hash, Id, read_device, read_epoch, read_list, read_scope, write_device};
use crate::crypto::{Given, xchacha_open, xchacha_seal};
use crate::keys::{PREFIX, Scope, Secret, derive};

const VERSION: u64 = 1;
const ELEMENT: usize = 33;
const TAG: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A wrong code, a different server at the other end, or interference: they cannot be told apart.
    Failed,
    Malformed,
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Error::Malformed
    }
}

/// The code as the user reads it from one screen and types it on the other.
#[derive(Clone, PartialEq, Eq)]
pub struct Code {
    /// The slot on the server, 0-999.
    pub slot: u16,
    secret: Zeroizing<[u8; 6]>,
}

impl Code {
    /// A new secret for `slot`, or `None` if there is no such slot. `entropy` must be fresh random bytes.
    pub fn generate(slot: u16, entropy: &[u8; 16]) -> Option<Self> {
        // 128 bits: the remainder favours no value noticeably.
        let mut rest = u128::from_le_bytes(*entropy) % 1_000_000;
        let mut secret = Zeroizing::new([b'0'; 6]);
        for digit in secret.iter_mut().rev() {
            *digit += (rest % 10) as u8;
            rest /= 10;
        }
        (slot < 1000).then_some(Self { slot, secret })
    }

    /// Nine digits; spaces and hyphens between them do not matter.
    pub fn parse(text: &str) -> Option<Self> {
        let mut digits = Zeroizing::new([0; 9]);
        let mut count = 0;
        for char in text.chars().filter(|char| !char.is_whitespace() && *char != '-') {
            *digits.get_mut(count)? = u8::try_from(char).ok().filter(u8::is_ascii_digit)?;
            count += 1;
        }
        if count != 9 {
            return None;
        }
        let slot = digits[..3].iter().fold(0, |slot, digit| slot * 10 + u16::from(digit - b'0'));
        let mut secret = Zeroizing::new([0; 6]);
        secret.copy_from_slice(&digits[3..]);
        Some(Self { slot, secret })
    }

    /// `482 193 071`.
    pub fn show(&self) -> Zeroizing<String> {
        let mut text = Zeroizing::new(alloc::format!("{:03}", self.slot));
        for (index, digit) in self.secret.iter().enumerate() {
            if index % 3 == 0 {
                text.push(' ');
            }
            text.push(char::from(*digit));
        }
        text
    }

    fn password(&self) -> Password {
        Password::new(&self.secret[..])
    }

    /// Both roles, bound to the protocol version, the slot and the server's identity, so that a run cannot be carried
    /// over to another slot or server, nor a message returned to its sender.
    fn identities(&self, server: &[u8; 32]) -> (Identity, Identity) {
        let identity = |role: &str| {
            let mut w = Writer::new();
            w.array(5).text(PREFIX).text("pair").uint(VERSION).uint(self.slot.into()).bytes(server);
            let mut identity = w.finish();
            identity.extend_from_slice(role.as_bytes());
            Identity::new(&identity)
        };
        (identity("inviter"), identity("joiner"))
    }
}

impl fmt::Debug for Code {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Code({:03} ...)", self.slot)
    }
}

/// Everything that follows from the shared key. SPAKE2 hashes the secret, both identities and both messages into it,
/// so equal tags mean that both sides saw the same run.
struct Keys {
    inviter_tag: Secret,
    joiner_tag: Secret,
    to_joiner: Secret,
    to_inviter: Secret,
}

impl Keys {
    fn new(state: Spake2<Ed25519Group>, message: &[u8]) -> Result<Self, Error> {
        let shared = Zeroizing::new(state.finish(message).map_err(|_| Error::Failed)?);
        let shared: Secret = Zeroizing::new(shared.as_slice().try_into().map_err(|_| Error::Failed)?);
        let key = |label: &str| derive(&shared, &alloc::format!("{PREFIX}pair/{label}"));
        Ok(Self {
            inviter_tag: key("confirm/inviter"),
            joiner_tag: key("confirm/joiner"),
            to_joiner: key("data/to-joiner"),
            to_inviter: key("data/to-inviter"),
        })
    }
}

fn confirm(expected: &Secret, tag: &[u8]) -> Result<(), Error> {
    if bool::from(expected.as_slice().ct_eq(tag)) { Ok(()) } else { Err(Error::Failed) }
}

/// The connected device, showing the code.
pub struct Inviter(Spake2<Ed25519Group>);

impl Inviter {
    /// `server` is the fingerprint of the server's identity, `entropy` fresh random bytes.
    pub fn start(code: &Code, server: &[u8; 32], entropy: &[u8; 64]) -> (Self, Vec<u8>) {
        let (inviter, joiner) = code.identities(server);
        let (state, first) = Spake2::start_a_with_rng(&code.password(), &inviter, &joiner, Given::new(entropy));
        (Self(state), first)
    }

    /// Takes the only answer this code gets. Whatever comes back, show a new code for another attempt.
    pub fn finish(self, second: &[u8]) -> Result<(Channel, Vec<u8>), Error> {
        let (element, tag) = second.split_at_checked(ELEMENT).ok_or(Error::Failed)?;
        let keys = Keys::new(self.0, element)?;
        confirm(&keys.joiner_tag, tag)?;
        let third = keys.inviter_tag.to_vec();
        Ok((Channel::new(keys.to_joiner, keys.to_inviter), third))
    }
}

/// The new device, where the code was typed.
pub struct Joiner(Keys);

impl Joiner {
    pub fn start(
        code: &Code,
        server: &[u8; 32],
        entropy: &[u8; 64],
        first: &[u8],
    ) -> Result<(Self, Vec<u8>), Error> {
        let (inviter, joiner) = code.identities(server);
        let (state, mut second) =
            Spake2::start_b_with_rng(&code.password(), &inviter, &joiner, Given::new(entropy));
        let keys = Keys::new(state, first)?;
        second.extend_from_slice(&*keys.joiner_tag);
        debug_assert_eq!(second.len(), ELEMENT + TAG);
        Ok((Self(keys), second))
    }

    pub fn finish(self, third: &[u8]) -> Result<Channel, Error> {
        confirm(&self.0.inviter_tag, third)?;
        Ok(Channel::new(self.0.to_inviter, self.0.to_joiner))
    }
}

/// The encrypted channel both sides have once each has proved that it knows the code. Messages arrive in order or not
/// at all.
pub struct Channel {
    send: Secret,
    receive: Secret,
    sent: u64,
    received: u64,
}

impl Channel {
    fn new(send: Secret, receive: Secret) -> Self {
        Self { send, receive, sent: 0, received: 0 }
    }

    /// The keys live for one pairing and each direction has its own, so a counter never repeats under a key.
    fn nonce(count: u64) -> [u8; 24] {
        let mut nonce = [0; 24];
        nonce[..8].copy_from_slice(&count.to_le_bytes());
        nonce
    }

    pub fn seal(&mut self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sealed = xchacha_seal(&self.send, &Self::nonce(self.sent), &[], message);
        self.sent += 1;
        sealed.map_err(|_| Error::Malformed)
    }

    pub fn open(&mut self, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        let message = xchacha_open(&self.receive, &Self::nonce(self.received), &[], sealed);
        let message = message.map_err(|_| Error::Failed)?;
        self.received += 1;
        Ok(Zeroizing::new(message))
    }
}

/// The new device introduces itself. The connected one asks its user, then adds these keys to the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub device: DeviceKeys,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(2).uint(VERSION);
        write_device(&mut w, &self.device);
        w.finish()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        r.tuple(2)?;
        if r.uint()? != VERSION {
            return Err(Error::Malformed);
        }
        let device = read_device(&mut r)?;
        r.finish()?;
        Ok(Self { device })
    }
}

/// What the new device needs to begin: the space, the chain head to pin and the newest secret of every scope it may
/// read. Earlier secrets follow from those by [`crate::keys::open_previous`].
/// It fetches the chain itself, checks that it leads to `head`, that its own keys are in it, and every secret with
/// [`crate::chain::Chain::is_secret`].
#[derive(Clone, PartialEq, Eq)]
pub struct Welcome {
    pub account: Id,
    pub head: (u64, Hash),
    pub secrets: Vec<(Scope, u32, Secret)>,
}

impl Welcome {
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut w = Writer::new();
        w.array(5).uint(VERSION).bytes(&self.account).uint(self.head.0).bytes(&self.head.1);
        w.array(self.secrets.len());
        for (scope, epoch, secret) in &self.secrets {
            w.array(3).uint(scope.code()).uint((*epoch).into()).bytes(&**secret);
        }
        Zeroizing::new(w.finish())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes);
        r.tuple(5)?;
        if r.uint()? != VERSION {
            return Err(Error::Malformed);
        }
        let (account, head) = (r.fixed()?, (r.uint()?, r.fixed()?));
        let secrets = read_list(&mut r, |r| {
            r.tuple(3)?;
            Ok((read_scope(r)?, read_epoch(r)?, Zeroizing::new(r.fixed()?)))
        })?;
        r.finish()?;
        Ok(Self { account, head, secrets })
    }
}

#[cfg(test)]
#[path = "pairing_tests.rs"]
mod tests;
