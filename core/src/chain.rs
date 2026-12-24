//! The device chain: an append-only list of signed links that says which devices belong to a space, since when, and
//! which epoch of each scope's secret is current (specification, 4.3 and 6.3-6.4).
//!
//! Every device, and the server for defence in depth, replays the chain through [`Chain::apply`]. A link is accepted
//! whole or not at all. The server cannot create a link (it has no keys), and showing an older or different chain is
//! caught by the pinned head: [`Error::Fork`], [`Chain::compare`].
//!
//! Sealed epoch secrets are opaque here: the chain checks who they are addressed to, the recipient opens them.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::cbor::{Malformed, Reader, Writer};
use crate::crypto::{ed25519_sign, ed25519_verify, sha256};
use crate::keys::{Scope, WRAPPED, commitment};

pub type Id = [u8; 16];
pub type Hash = [u8; 32];

const VERSION: u64 = 1;
const LINK_DOMAIN: &[u8] = b"tghub-sync/v1/link";
pub const MAX_LINK: usize = 16 * 1024;
const MAX_TEXT: usize = 128;
/// X25519 ephemeral key, 32-byte secret, Poly1305 tag.
pub const SEALED: usize = 80;
/// Devices connected at once. What the server keeps grows with their square, and a stolen device must not be able to
/// flood the space. Resetting by the recovery key removes all of them first, so it always has room.
pub const MAX_DEVICES: usize = 32;
/// A device may connect or disconnect others only this long after it joined; the first one may connect them at once.
/// Otherwise a new device could connect another one for each that is removed, and there would be no end to it.
pub const MATURITY_MS: u64 = 24 * 60 * 60 * 1000;
/// How far ahead of the verifier's clock (Telegram's time) a link may be dated.
pub const CLOCK_SKEW_MS: u64 = 10 * 60 * 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    /// Not signed by whom the link needs, or a signature is wrong.
    Unauthorized,
    /// A device younger than 24 hours tried what only an older one may do.
    TooYoung,
    /// Dated before the previous link or in the future.
    Time,
    /// A later link than the next one: fetch the missing part.
    Gap,
    /// A different link at a place already known. Synchronisation must stop.
    Fork,
    /// The link does not fit the state: unknown or removed device, reused id or key, wrong epoch or recipients.
    State,
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Error::Malformed
    }
}

/// The Telegram session a device runs in, as its own `getAuthorizations` entry describes it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Session {
    pub hash: u64,
    pub date_created: u64,
    pub api_id: u64,
    pub platform: String,
    pub device_model: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceKeys {
    pub id: Id,
    pub sign: [u8; 32],
    pub seal: [u8; 32],
    pub session: Session,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKeys {
    pub sign: [u8; 32],
    pub seal: [u8; 32],
    pub locator: Id,
}

/// Where a device's log ends: how many envelopes it has and the hash of the last (zeros if none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LogHead {
    pub seq: u64,
    pub hash: Hash,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Party {
    Device(Id),
    /// The recovery key the space has before the link.
    Recovery,
    /// The recovery key the link itself brings, which signs it too: whoever brings a key has it.
    NewRecovery,
}

/// The secret of an earlier epoch, wrapped with [`crate::keys::wrap_previous`]: of the newest one whose secret the author
/// has. That is not always the one before, because a member may have been given a wrong one. Whoever opens it checks it with
/// [`Chain::is_secret`], since the chain cannot, and warns if it is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Previous {
    pub epoch: u32,
    pub wrapped: [u8; WRAPPED],
}

/// A new epoch of a scope: its secret sealed to every member, [`commitment`] to it, and the way to the
/// earlier ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub scope: Scope,
    pub epoch: u32,
    pub commitment: [u8; 32],
    /// `None` in the first epoch and where `Sensitive` starts anew, because nobody has its earlier secrets.
    pub previous: Option<Previous>,
    pub sealed: Vec<(Party, [u8; SEALED])>,
}

/// The secret of a scope's newest epoch, sealed to the one party the link is about. Earlier ones follow from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingEntry {
    pub scope: Scope,
    pub epoch: u32,
    pub sealed: [u8; SEALED],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevokeReason {
    User,
    /// The target's Telegram session has ended. Any connected device may say so, however young; the others should
    /// check their own `getAuthorizations` and warn if the session is still there.
    SessionEnded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Genesis {
        account: Id,
        device: DeviceKeys,
        recovery: Option<RecoveryKeys>,
        rotations: Vec<Rotation>,
    },
    AddDevice {
        device: DeviceKeys,
    },
    /// `log` is where the target's log ends for everyone: what it writes later is refused, whatever chain head it
    /// claims to have seen. Of a device that has left already this only lowers the end, without new epochs, or says that
    /// it has not been trusted.
    ///
    /// `since`: whoever signs this does not trust the target since then, in milliseconds. So the others know which of the
    /// links it has signed itself are worth nothing.
    Revoke {
        target: Id,
        reason: RevokeReason,
        since: Option<u64>,
        log: LogHead,
        rotations: Vec<Rotation>,
    },
    /// The recovery key takes the space back: every device leaves, a new one joins. The only way it connects a device,
    /// so that nobody else is in the space afterwards, whatever chain it was shown.
    ///
    /// `logs`, by ascending id: the ends of all logs, of the connected devices and of those that have left before. An
    /// end of the latter can only become lower, and one that is not here has no log from now on.
    Reset {
        device: DeviceKeys,
        logs: Vec<(Id, LogHead)>,
        rotations: Vec<Rotation>,
    },
    SelfRemove {
        log: LogHead,
    },
    Rotate {
        rotations: Vec<Rotation>,
    },
    /// Joins `Sensitive`: with the existing secrets, or, if nobody is a member, with a new epoch.
    ScopeJoin {
        target: Id,
        ring: Vec<RingEntry>,
        rotations: Vec<Rotation>,
    },
    ScopeLeave {
        target: Id,
        rotations: Vec<Rotation>,
    },
    SetRecovery {
        recovery: Option<RecoveryKeys>,
        ring: Vec<RingEntry>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub seq: u64,
    pub prev: Hash,
    /// Telegram's time in milliseconds.
    pub at: u64,
    pub body: Body,
}

// ---------------------------------------------------------------- encoding

fn write_party(w: &mut Writer, party: &Party) {
    match party {
        Party::Device(id) => w.bytes(id),
        Party::Recovery => w.null(),
        Party::NewRecovery => w.bytes(&[]),
    };
}

fn read_party(r: &mut Reader) -> Result<Party, Malformed> {
    if r.null() {
        return Ok(Party::Recovery);
    }
    match r.bytes()? {
        [] => Ok(Party::NewRecovery),
        id => Ok(Party::Device(id.try_into().map_err(|_| Malformed)?)),
    }
}

pub(crate) fn write_device(w: &mut Writer, device: &DeviceKeys) {
    w.array(4).bytes(&device.id).bytes(&device.sign).bytes(&device.seal);
    write_session(w, &device.session);
}

pub(crate) fn write_session(w: &mut Writer, session: &Session) {
    w.array(5).uint(session.hash).uint(session.date_created).uint(session.api_id);
    w.text(&session.platform).text(&session.device_model);
}

fn read_text(r: &mut Reader) -> Result<String, Malformed> {
    let text = r.text()?;
    if text.len() > MAX_TEXT { Err(Malformed) } else { Ok(text.to_string()) }
}

pub(crate) fn read_device(r: &mut Reader) -> Result<DeviceKeys, Malformed> {
    r.tuple(4)?;
    Ok(DeviceKeys { id: r.fixed()?, sign: r.fixed()?, seal: r.fixed()?, session: read_session(r)? })
}

pub(crate) fn read_session(r: &mut Reader) -> Result<Session, Malformed> {
    r.tuple(5)?;
    Ok(Session {
        hash: r.uint()?,
        date_created: r.uint()?,
        api_id: r.uint()?,
        platform: read_text(r)?,
        device_model: read_text(r)?,
    })
}

fn write_recovery(w: &mut Writer, recovery: &Option<RecoveryKeys>) {
    match recovery {
        Some(keys) => w.array(3).bytes(&keys.sign).bytes(&keys.seal).bytes(&keys.locator),
        None => w.null(),
    };
}

fn read_recovery(r: &mut Reader) -> Result<Option<RecoveryKeys>, Malformed> {
    if r.null() {
        return Ok(None);
    }
    r.tuple(3)?;
    Ok(Some(RecoveryKeys { sign: r.fixed()?, seal: r.fixed()?, locator: r.fixed()? }))
}

fn write_log(w: &mut Writer, log: &LogHead) {
    w.array(2).uint(log.seq).bytes(&log.hash);
}

fn read_log(r: &mut Reader) -> Result<LogHead, Malformed> {
    r.tuple(2)?;
    let log = LogHead { seq: r.uint()?, hash: r.fixed()? };
    if (log.seq == 0) != (log.hash == [0; 32]) { Err(Malformed) } else { Ok(log) }
}

pub(crate) fn read_scope(r: &mut Reader) -> Result<Scope, Malformed> {
    Scope::from_code(r.uint()?).ok_or(Malformed)
}

pub(crate) fn read_epoch(r: &mut Reader) -> Result<u32, Malformed> {
    r.uint()?.try_into().map_err(|_| Malformed)
}

pub(crate) fn read_list<T>(
    r: &mut Reader,
    mut item: impl FnMut(&mut Reader) -> Result<T, Malformed>,
) -> Result<Vec<T>, Malformed> {
    let len = r.array()?;
    let mut list = Vec::new();
    for _ in 0..len {
        list.push(item(r)?);
    }
    Ok(list)
}

fn write_rotations(w: &mut Writer, rotations: &[Rotation]) {
    w.array(rotations.len());
    for rotation in rotations {
        w.array(5).uint(rotation.scope.code()).uint(rotation.epoch.into()).bytes(&rotation.commitment);
        match &rotation.previous {
            Some(previous) => w.array(2).uint(previous.epoch.into()).bytes(&previous.wrapped),
            None => w.null(),
        };
        w.array(rotation.sealed.len());
        for (party, sealed) in &rotation.sealed {
            w.array(2);
            write_party(w, party);
            w.bytes(sealed);
        }
    }
}

fn read_rotations(r: &mut Reader) -> Result<Vec<Rotation>, Malformed> {
    read_list(r, |r| {
        r.tuple(5)?;
        let (scope, epoch, commitment) = (read_scope(r)?, read_epoch(r)?, r.fixed()?);
        let previous = if r.null() {
            None
        } else {
            r.tuple(2)?;
            Some(Previous { epoch: read_epoch(r)?, wrapped: r.fixed()? })
        };
        let sealed = read_list(r, |r| {
            r.tuple(2)?;
            Ok((read_party(r)?, r.fixed()?))
        })?;
        Ok(Rotation { scope, epoch, commitment, previous, sealed })
    })
}

fn write_ring(w: &mut Writer, ring: &[RingEntry]) {
    w.array(ring.len());
    for entry in ring {
        w.array(3).uint(entry.scope.code()).uint(entry.epoch.into()).bytes(&entry.sealed);
    }
}

fn read_ring(r: &mut Reader) -> Result<Vec<RingEntry>, Malformed> {
    read_list(r, |r| {
        r.tuple(3)?;
        Ok(RingEntry { scope: read_scope(r)?, epoch: read_epoch(r)?, sealed: r.fixed()? })
    })
}

impl Body {
    fn write(&self, w: &mut Writer) {
        match self {
            Body::Genesis { account, device, recovery, rotations } => {
                w.uint(0).array(4).bytes(account);
                write_device(w, device);
                write_recovery(w, recovery);
                write_rotations(w, rotations);
            }
            Body::AddDevice { device } => {
                w.uint(1).array(1);
                write_device(w, device);
            }
            Body::Revoke { target, reason, since, log, rotations } => {
                w.uint(2).array(5).bytes(target).uint(matches!(reason, RevokeReason::SessionEnded).into());
                match since {
                    Some(since) => w.uint(*since),
                    None => w.null(),
                };
                write_log(w, log);
                write_rotations(w, rotations);
            }
            Body::Reset { device, logs, rotations } => {
                w.uint(3).array(3);
                write_device(w, device);
                w.array(logs.len());
                for (id, log) in logs {
                    w.array(2).bytes(id);
                    write_log(w, log);
                }
                write_rotations(w, rotations);
            }
            Body::SelfRemove { log } => {
                w.uint(4).array(1);
                write_log(w, log);
            }
            Body::Rotate { rotations } => {
                w.uint(5).array(1);
                write_rotations(w, rotations);
            }
            Body::ScopeJoin { target, ring, rotations } => {
                w.uint(6).array(3).bytes(target);
                write_ring(w, ring);
                write_rotations(w, rotations);
            }
            Body::ScopeLeave { target, rotations } => {
                w.uint(7).array(2).bytes(target);
                write_rotations(w, rotations);
            }
            Body::SetRecovery { recovery, ring } => {
                w.uint(8).array(2);
                write_recovery(w, recovery);
                write_ring(w, ring);
            }
        }
    }

    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        Ok(match r.uint()? {
            0 => {
                r.tuple(4)?;
                Body::Genesis {
                    account: r.fixed()?,
                    device: read_device(r)?,
                    recovery: read_recovery(r)?,
                    rotations: read_rotations(r)?,
                }
            }
            1 => {
                r.tuple(1)?;
                Body::AddDevice { device: read_device(r)? }
            }
            2 => {
                r.tuple(5)?;
                Body::Revoke {
                    target: r.fixed()?,
                    reason: match r.uint()? {
                        0 => RevokeReason::User,
                        1 => RevokeReason::SessionEnded,
                        _ => return Err(Malformed),
                    },
                    since: if r.null() { None } else { Some(r.uint()?) },
                    log: read_log(r)?,
                    rotations: read_rotations(r)?,
                }
            }
            3 => {
                r.tuple(3)?;
                Body::Reset {
                    device: read_device(r)?,
                    logs: read_list(r, |r| {
                        r.tuple(2)?;
                        Ok((r.fixed()?, read_log(r)?))
                    })?,
                    rotations: read_rotations(r)?,
                }
            }
            4 => {
                r.tuple(1)?;
                Body::SelfRemove { log: read_log(r)? }
            }
            5 => {
                r.tuple(1)?;
                Body::Rotate { rotations: read_rotations(r)? }
            }
            6 => {
                r.tuple(3)?;
                Body::ScopeJoin { target: r.fixed()?, ring: read_ring(r)?, rotations: read_rotations(r)? }
            }
            7 => {
                r.tuple(2)?;
                Body::ScopeLeave { target: r.fixed()?, rotations: read_rotations(r)? }
            }
            8 => {
                r.tuple(2)?;
                Body::SetRecovery { recovery: read_recovery(r)?, ring: read_ring(r)? }
            }
            _ => return Err(Malformed),
        })
    }
}

impl Link {
    /// Reads an encoded link and who claims to have signed it. Nothing is verified: only for a link that
    /// [`Chain::apply`] has accepted, or to show who made a fork.
    pub fn read(bytes: &[u8]) -> Result<(Self, Vec<Party>), Error> {
        let signed = Signed::read(bytes)?;
        Ok((signed.link, signed.signers.into_iter().map(|(party, _)| party).collect()))
    }

    /// The recovery key this link brings.
    fn new_recovery(&self) -> Option<&RecoveryKeys> {
        match &self.body {
            Body::Genesis { recovery, .. } | Body::SetRecovery { recovery, .. } => recovery.as_ref(),
            _ => None,
        }
    }

    /// What the signers sign: the content together with the list of who signs, so that nobody can drop one of two
    /// signatures and pass the rest off as another link.
    fn message(&self, signers: impl ExactSizeIterator<Item = Party>) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(6).uint(VERSION).uint(self.seq).bytes(&self.prev).uint(self.at);
        w.array(2);
        self.body.write(&mut w);
        w.array(signers.len());
        signers.for_each(|party| write_party(&mut w, &party));
        [LINK_DOMAIN, &w.finish()].concat()
    }

    /// The encoded link, signed by every given Ed25519 seed.
    pub fn sign(&self, signers: &[(Party, &[u8; 32])]) -> Vec<u8> {
        let message = self.message(signers.iter().map(|(party, _)| *party));
        let mut w = Writer::new();
        w.array(2).bytes(&message[LINK_DOMAIN.len()..]).array(signers.len());
        for (_, seed) in signers {
            w.bytes(&ed25519_sign(seed, &message));
        }
        w.finish()
    }
}

/// A decoded link whose signatures are not checked yet.
struct Signed {
    link: Link,
    message: Vec<u8>,
    signers: Vec<(Party, [u8; 64])>,
}

impl Signed {
    fn read(bytes: &[u8]) -> Result<Self, Malformed> {
        if bytes.len() > MAX_LINK {
            return Err(Malformed);
        }
        let mut r = Reader::new(bytes);
        r.tuple(2)?;
        let content = r.bytes()?;
        let signatures = read_list(&mut r, |r| r.fixed())?;
        r.finish()?;

        let mut r = Reader::new(content);
        r.tuple(6)?;
        if r.uint()? != VERSION {
            return Err(Malformed);
        }
        let (seq, prev, at) = (r.uint()?, r.fixed()?, r.uint()?);
        r.tuple(2)?;
        let body = Body::read(&mut r)?;
        let parties = read_list(&mut r, read_party)?;
        r.finish()?;
        if parties.len() != signatures.len() {
            return Err(Malformed);
        }
        Ok(Self {
            link: Link { seq, prev, at, body },
            message: [LINK_DOMAIN, content].concat(),
            signers: parties.into_iter().zip(signatures).collect(),
        })
    }
}

/// Who has signed a link. Says nothing about the signatures: only of a link that [`Chain::apply`] has accepted.
pub fn signers(link: &[u8]) -> Result<Vec<Party>, Malformed> {
    Ok(Signed::read(link)?.signers.into_iter().map(|(party, _)| party).collect())
}

// ---------------------------------------------------------------- state

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Left {
    pub seq: u64,
    /// When, in milliseconds: see [`crate::merge::State::follow`].
    pub at: u64,
    pub log: LogHead,
    /// It has not been trusted since then: the earliest moment a link has named.
    pub since: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    pub keys: DeviceKeys,
    pub joined_seq: u64,
    pub joined_at: u64,
    /// The device that connected it. `None`: it began the space, or took it back with the recovery key.
    pub by: Option<Id>,
    pub left: Option<Left>,
    /// Changes of membership in `Sensitive`: the link and whether the device is a member from it on.
    sensitive: Vec<(u64, bool)>,
}

impl Device {
    fn active_at(&self, seq: u64) -> bool {
        self.joined_seq <= seq && self.left.as_ref().is_none_or(|left| left.seq > seq)
    }

    fn member_at(&self, scope: Scope, seq: u64) -> bool {
        self.active_at(seq)
            && match scope {
                Scope::Main => true,
                Scope::Sensitive => {
                    self.sensitive.iter().rev().find(|(at, _)| *at <= seq).is_some_and(|(_, member)| *member)
                }
            }
    }
}

/// An epoch of a scope from a link on. `due`: a member has left without a new epoch, so nobody may write until one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Epoch {
    seq: u64,
    number: u32,
    commitment: [u8; 32],
    due: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Applied {
    New,
    /// This very link was applied before.
    Known,
}

/// How a chain somebody else reports compares with this one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Comparison {
    Same,
    /// They know links we do not: fetch them before writing anything.
    Ahead,
    /// They stop earlier on the same chain. From another device that is a delay; from the server it is a rollback.
    Behind,
    Fork,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chain {
    pub account: Id,
    pub recovery: Option<RecoveryKeys>,
    /// The device that has brought it. A key that takes the place of another by its own signature is no better than that
    /// one. `None`: it came with the space.
    brought: Option<Id>,
    devices: Vec<Device>,
    epochs: [Vec<Epoch>; 2],
    hashes: Vec<Hash>,
    at: u64,
}

impl Chain {
    /// Starts from the first link. `now` is Telegram's time in milliseconds, here and in [`Chain::apply`].
    pub fn genesis(bytes: &[u8], now: u64) -> Result<Self, Error> {
        let signed = Signed::read(bytes)?;
        let new_recovery = signed.link.new_recovery().cloned();
        let Link { seq: 0, prev, at, body: Body::Genesis { account, device, recovery, rotations } } = signed.link
        else {
            return Err(Error::State);
        };
        if prev != [0; 32] {
            return Err(Error::State);
        }
        if at > now.saturating_add(CLOCK_SKEW_MS) {
            return Err(Error::Time);
        }
        let (signer, by_recovery) = match (&signed.signers[..], &new_recovery) {
            ([signer], None) => (signer, None),
            ([signer, (Party::NewRecovery, signature)], Some(keys)) => (signer, Some((&keys.sign, signature))),
            _ => return Err(Error::Unauthorized),
        };
        if signer.0 != Party::Device(device.id) {
            return Err(Error::Unauthorized);
        }
        for (key, signature) in [Some((&device.sign, &signer.1)), by_recovery].into_iter().flatten() {
            ed25519_verify(key, &signed.message, signature).map_err(|_| Error::Unauthorized)?;
        }

        let mut chain = Self {
            account,
            recovery,
            brought: None,
            devices: Vec::new(),
            epochs: [Vec::new(), Vec::new()],
            hashes: Vec::new(),
            at,
        };
        chain.join(device, 0, at, None)?;
        chain.rotate(rotations, 0, &Scope::ALL)?;
        chain.require_rotated(&Scope::ALL, 0)?;
        chain.hashes.push(sha256(bytes));
        Ok(chain)
    }

    pub fn head(&self) -> (u64, Hash) {
        let last = self.hashes.len() - 1;
        (last as u64, self.hashes[last])
    }

    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// The next link with `body`, dated `now` but never before the last one.
    pub fn next(&self, now: u64, body: Body) -> Link {
        let (seq, prev) = self.head();
        Link { seq: seq + 1, prev, at: now.max(self.at), body }
    }

    /// The epoch to write `scope` in, or `None` while a new epoch is due.
    pub fn epoch(&self, scope: Scope) -> Option<u32> {
        self.epoch_at(scope, self.head().0)
    }

    /// The number the next epoch of `scope` must have.
    pub fn next_epoch(&self, scope: Scope) -> u32 {
        self.epochs[scope as usize].last().map_or(0, |epoch| epoch.number + 1)
    }

    /// Whether `secret` is the one `epoch` of `scope` was started with. Check every secret received, however it came,
    /// before using it.
    pub fn is_secret(&self, scope: Scope, epoch: u32, secret: &[u8; 32]) -> bool {
        let known = self.epochs[scope as usize].iter().find(|known| known.number == epoch);
        known.is_some_and(|known| known.commitment == commitment(secret, scope, epoch))
    }

    pub fn is_member(&self, device: &Id, scope: Scope) -> bool {
        self.device(device).is_some_and(|device| device.member_at(scope, self.head().0))
    }

    pub fn compare(&self, seq: u64, hash: &Hash) -> Comparison {
        let (last, _) = self.head();
        match usize::try_from(seq).ok().and_then(|seq| self.hashes.get(seq)) {
            None => Comparison::Ahead,
            Some(known) if known != hash => Comparison::Fork,
            Some(_) if seq == last => Comparison::Same,
            Some(_) => Comparison::Behind,
        }
    }

    /// Checks that `device`, having seen the chain up to `chain_seq`, may write envelope `log_seq` to `scope` in
    /// `epoch`, and returns its verification key.
    pub fn author(
        &self,
        device: &Id,
        chain_seq: u64,
        scope: Scope,
        epoch: u32,
        log: LogHead,
    ) -> Result<&[u8; 32], Error> {
        let author = self.device(device).ok_or(Error::State)?;
        if !author.member_at(scope, chain_seq) || self.epoch_at(scope, chain_seq) != Some(epoch) {
            return Err(Error::State);
        }
        if let Some(left) = &author.left {
            if log.seq > left.log.seq || (log.seq == left.log.seq && log.hash != left.log.hash) {
                return Err(Error::Unauthorized);
            }
        }
        Ok(&author.keys.sign)
    }

    fn epoch_at(&self, scope: Scope, seq: u64) -> Option<u32> {
        let epoch = self.epochs[scope as usize].iter().rev().find(|epoch| epoch.seq <= seq)?;
        (!epoch.due).then_some(epoch.number)
    }

    fn device(&self, id: &Id) -> Option<&Device> {
        self.devices.iter().find(|device| device.keys.id == *id)
    }

    fn active(&self, seq: u64) -> impl Iterator<Item = &Device> {
        self.devices.iter().filter(move |device| device.active_at(seq))
    }

    /// Verifies the next link and moves the state past it. On an error nothing changes.
    pub fn apply(&mut self, bytes: &[u8], now: u64) -> Result<Applied, Error> {
        let signed = Signed::read(bytes)?;
        let seq = signed.link.seq;
        let hash = sha256(bytes);
        match self.compare(seq, &hash) {
            Comparison::Same | Comparison::Behind => return Ok(Applied::Known),
            Comparison::Fork => return Err(Error::Fork),
            Comparison::Ahead => {}
        }
        let (last, last_hash) = self.head();
        if seq != last + 1 {
            return Err(Error::Gap);
        }
        if signed.link.prev != last_hash {
            return Err(Error::Fork);
        }
        if signed.link.at < self.at || signed.link.at > now.saturating_add(CLOCK_SKEW_MS) {
            return Err(Error::Time);
        }
        let signers = self.verify(&signed)?;
        let mut next = self.clone();
        next.step(signed.link, &signers)?;
        next.hashes.push(hash);
        *self = next;
        Ok(Applied::New)
    }

    /// Every signer must be connected (or the recovery key), different from the others, and its signature right.
    fn verify(&self, signed: &Signed) -> Result<Vec<Party>, Error> {
        let (last, _) = self.head();
        let mut parties = Vec::new();
        for (party, signature) in &signed.signers {
            let key = match party {
                Party::Recovery => &self.recovery.as_ref().ok_or(Error::Unauthorized)?.sign,
                Party::Device(id) => {
                    let device = self.device(id).filter(|device| device.active_at(last));
                    &device.ok_or(Error::Unauthorized)?.keys.sign
                }
                Party::NewRecovery => &signed.link.new_recovery().ok_or(Error::Unauthorized)?.sign,
            };
            ed25519_verify(key, &signed.message, signature).map_err(|_| Error::Unauthorized)?;
            if parties.contains(party) {
                return Err(Error::Unauthorized);
            }
            parties.push(*party);
        }
        Ok(parties)
    }

    /// Scopes whose secrets the party holds before this link.
    fn scopes_of(&self, party: &Party, last: u64) -> Vec<Scope> {
        Scope::ALL
            .into_iter()
            .filter(|scope| match party {
                Party::Recovery => true,
                Party::Device(id) => self.device(id).is_some_and(|device| device.member_at(*scope, last)),
                Party::NewRecovery => false,
            })
            .collect()
    }

    fn mature(&self, party: &Party, at: u64) -> Result<(), Error> {
        match party {
            Party::Recovery => Ok(()),
            Party::Device(id) => {
                let device = self.device(id).ok_or(Error::State)?;
                if at.saturating_sub(device.joined_at) >= MATURITY_MS { Ok(()) } else { Err(Error::TooYoung) }
            }
            Party::NewRecovery => Err(Error::Unauthorized),
        }
    }

    fn step(&mut self, link: Link, signers: &[Party]) -> Result<(), Error> {
        let Link { seq, at, body, .. } = link;
        let last = seq - 1;
        match body {
            Body::Genesis { .. } => return Err(Error::State),
            Body::AddDevice { device } => {
                let [signer @ Party::Device(by)] = signers else { return Err(Error::Unauthorized) };
                if self.device(by).is_some_and(|device| device.by.is_some()) {
                    self.mature(signer, at)?;
                }
                self.join(device, seq, at, Some(*by))?;
            }
            Body::Revoke { target, reason, since, log, rotations } => {
                let [signer] = signers else { return Err(Error::Unauthorized) };
                if *signer == Party::Device(target) {
                    return Err(Error::Unauthorized);
                }
                let gone = self.device(&target).ok_or(Error::State)?.left.is_some();
                if gone || reason == RevokeReason::User || since.is_some() {
                    self.mature(signer, at)?;
                }
                if since.is_some_and(|since| since > at) {
                    return Err(Error::State);
                }
                if !gone {
                    self.remove_with_new_epochs(&target, log, rotations, signer, seq, at)?;
                } else if !rotations.is_empty() {
                    return Err(Error::State);
                }
                let earlier = self.suspect(&target, since);
                if gone && !self.lower(&target, log) && !(earlier && self.ends_at(&target, log)) {
                    return Err(Error::State);
                }
                let suspect = self.brought.is_some_and(|id| self.is_suspect(&id));
                if self.recovery.is_some() && since.is_some() && suspect {
                    (self.recovery, self.brought) = (None, None);
                    // It opens the epochs in use.
                    Scope::ALL.into_iter().for_each(|scope| self.set_due(scope, seq));
                }
            }
            Body::Reset { device, logs, rotations } => {
                let [Party::Recovery] = signers else { return Err(Error::Unauthorized) };
                if !logs.is_sorted_by(|a, b| a.0 < b.0) {
                    return Err(Error::State);
                }
                let mut left = 0;
                for device in &mut self.devices {
                    let named =
                        logs.binary_search_by_key(&device.keys.id, |(id, _)| *id).ok().map(|at| logs[at].1);
                    left += usize::from(named.is_some());
                    match (&mut device.left, named) {
                        (None, Some(log)) => device.left = Some(Left { seq, at, log, since: None }),
                        // A connected device was forgotten.
                        (None, None) => return Err(Error::State),
                        (Some(left), _) => {
                            let log = named.unwrap_or_default();
                            if log != left.log && log.seq >= left.log.seq {
                                return Err(Error::State);
                            }
                            left.log = log;
                        }
                    }
                }
                if left != logs.len() {
                    return Err(Error::State);
                }
                self.join(device, seq, at, None)?;
                self.rotate(rotations, seq, &Scope::ALL)?;
                self.require_rotated(&Scope::ALL, seq)?;
            }
            Body::SelfRemove { log } => {
                let [Party::Device(id)] = signers else { return Err(Error::Unauthorized) };
                self.leave(id, log, seq, at)?;
            }
            Body::Rotate { rotations } => {
                let [signer] = signers else { return Err(Error::Unauthorized) };
                if rotations.is_empty() {
                    return Err(Error::State);
                }
                let scopes = self.scopes_of(signer, last);
                self.rotate(rotations, seq, &scopes)?;
            }
            Body::ScopeJoin { target, ring, rotations } => {
                let device = self.device(&target).filter(|device| device.active_at(last)).ok_or(Error::State)?;
                if device.member_at(Scope::Sensitive, last) {
                    return Err(Error::State);
                }
                let empty = !self.active(last).any(|device| device.member_at(Scope::Sensitive, last));
                let target = Party::Device(target);
                match signers {
                    // Nobody holds the secrets: the first member starts a new epoch, older records stay closed.
                    [signer] if *signer == target && empty => {
                        self.set_sensitive(signer, seq, true);
                        self.start_epochs(rotations, seq, &[Scope::Sensitive], true)?;
                        self.require_rotated(&[Scope::Sensitive], seq)?;
                        if !ring.is_empty() {
                            return Err(Error::State);
                        }
                    }
                    [member, joining]
                        if *joining == target && self.scopes_of(member, last).contains(&Scope::Sensitive) =>
                    {
                        self.check_ring(&ring, &[Scope::Sensitive])?;
                        if !rotations.is_empty() || ring.is_empty() {
                            return Err(Error::State);
                        }
                        self.set_sensitive(joining, seq, true);
                    }
                    _ => return Err(Error::Unauthorized),
                }
            }
            Body::ScopeLeave { target, rotations } => {
                let [signer] = signers else { return Err(Error::Unauthorized) };
                if !self.device(&target).is_some_and(|device| device.member_at(Scope::Sensitive, last)) {
                    return Err(Error::State);
                }
                let target = Party::Device(target);
                let itself = *signer == target;
                if !itself {
                    self.mature(signer, at)?;
                    if !self.scopes_of(signer, last).contains(&Scope::Sensitive) {
                        return Err(Error::Unauthorized);
                    }
                }
                self.set_sensitive(&target, seq, false);
                self.set_due(Scope::Sensitive, seq);
                if itself {
                    // It must not choose the secret it is leaving.
                    if !rotations.is_empty() {
                        return Err(Error::State);
                    }
                } else {
                    self.rotate(rotations, seq, &[Scope::Sensitive])?;
                    self.require_rotated(&[Scope::Sensitive], seq)?;
                }
            }
            Body::SetRecovery { recovery, ring } => {
                let signers = match signers {
                    [signers @ .., Party::NewRecovery] if recovery.is_some() => signers,
                    signers if recovery.is_none() => signers,
                    _ => return Err(Error::Unauthorized),
                };
                self.may_set_recovery(signers, at)?;
                // `Sensitive` only if a signer has it; otherwise the recovery key gets it with the next epoch.
                let scopes: Vec<_> = signers.iter().flat_map(|signer| self.scopes_of(signer, last)).collect();
                self.check_ring(&ring, &scopes)?;
                let main = ring.iter().any(|entry| entry.scope == Scope::Main);
                if recovery.is_some() != main || (recovery.is_none() && !ring.is_empty()) {
                    return Err(Error::State);
                }
                // The old key opens the epochs in use.
                if self.recovery.is_some() {
                    Scope::ALL.into_iter().for_each(|scope| self.set_due(scope, seq));
                }
                if let [Party::Device(id)] = signers {
                    self.brought = Some(*id);
                }
                self.recovery = recovery;
            }
        }
        self.at = at;
        Ok(())
    }

    /// Who sets, replaces or removes the recovery key, the owner's last resort.
    fn may_set_recovery(&self, signers: &[Party], at: u64) -> Result<(), Error> {
        match (&self.recovery, signers) {
            // Only the old key itself. There is no other way, whatever devices sign.
            (Some(_), [Party::Recovery]) => Ok(()),
            // The first key: an old enough device, or the only one there has ever been, not the last one left.
            (None, [signer @ Party::Device(_)]) => {
                if self.devices.len() > 1 {
                    self.mature(signer, at)
                } else {
                    Ok(())
                }
            }
            _ => Err(Error::Unauthorized),
        }
    }

    fn join(&mut self, keys: DeviceKeys, seq: u64, at: u64, by: Option<Id>) -> Result<(), Error> {
        // Ids and keys are never reused, not even those of devices that left.
        let reused = self.devices.iter().any(|device| {
            device.keys.id == keys.id || device.keys.sign == keys.sign || device.keys.seal == keys.seal
        });
        if reused || self.active(seq).count() >= MAX_DEVICES {
            return Err(Error::State);
        }
        let sensitive = if by.is_none() { [(seq, true)].into() } else { Vec::new() };
        self.devices.push(Device { keys, joined_seq: seq, joined_at: at, by, left: None, sensitive });
        Ok(())
    }

    fn leave(&mut self, id: &Id, log: LogHead, seq: u64, at: u64) -> Result<(), Error> {
        let device = self.devices.iter_mut().find(|device| device.keys.id == *id && device.left.is_none());
        let device = device.ok_or(Error::State)?;
        let sensitive = device.member_at(Scope::Sensitive, seq);
        device.left = Some(Left { seq, at, log, since: None });
        self.set_due(Scope::Main, seq);
        if sensitive {
            self.set_due(Scope::Sensitive, seq);
        }
        Ok(())
    }

    /// Ends the log of a device that has left earlier than it does now.
    fn lower(&mut self, id: &Id, log: LogHead) -> bool {
        let left = self.devices.iter_mut().find(|device| device.keys.id == *id).and_then(|d| d.left.as_mut());
        let Some(left) = left.filter(|left| log.seq < left.log.seq) else { return false };
        left.log = log;
        true
    }

    fn ends_at(&self, id: &Id, log: LogHead) -> bool {
        self.device(id).and_then(|device| device.left.as_ref()).is_some_and(|left| left.log == log)
    }

    /// Whether this is an earlier moment than was known.
    fn suspect(&mut self, id: &Id, since: Option<u64>) -> bool {
        let left = self.devices.iter_mut().find(|device| device.keys.id == *id).and_then(|d| d.left.as_mut());
        let (Some(left), Some(since)) = (left, since) else { return false };
        let earlier = left.since.is_none_or(|known| since < known);
        if earlier {
            left.since = Some(since);
        }
        earlier
    }

    /// Whether a device is not trusted: a link has said so, or one that was not trusted by then has connected it. A
    /// recovery key that such a device has brought is void, whenever that was: whoever has stolen the device would have
    /// it, go on reading with it, and take the space back. As any device can say this of another, only a key that came with
    /// the space is safe from that.
    fn is_suspect(&self, id: &Id) -> bool {
        let (mut next, mut joined) = (self.device(id), u64::MAX);
        while let Some(device) = next {
            let since = device.left.as_ref().and_then(|left| left.since);
            // It dates its links itself, and may be wrong by so much.
            if since.is_some_and(|since| joined.saturating_add(CLOCK_SKEW_MS) >= since) {
                return true;
            }
            (next, joined) = (device.by.and_then(|by| self.device(&by)), device.joined_at.min(joined));
        }
        false
    }

    /// Removes `target`; the signer gives new epochs of every scope it can. If the target held `Sensitive` and the
    /// signer does not, that scope stays due until one of its members rotates it.
    fn remove_with_new_epochs(
        &mut self,
        target: &Id,
        log: LogHead,
        rotations: Vec<Rotation>,
        signer: &Party,
        seq: u64,
        at: u64,
    ) -> Result<(), Error> {
        let held = self.scopes_of(&Party::Device(*target), seq - 1);
        let mut scopes = self.scopes_of(signer, seq - 1);
        scopes.retain(|scope| held.contains(scope));
        self.leave(target, log, seq, at)?;
        // With the last member gone there is nobody to seal a new epoch of `Sensitive` to.
        scopes.retain(|scope| self.recovery.is_some() || self.members(*scope, seq).next().is_some());
        self.rotate(rotations, seq, &scopes)?;
        self.require_rotated(&scopes, seq)
    }

    fn members(&self, scope: Scope, seq: u64) -> impl Iterator<Item = &Device> {
        self.devices.iter().filter(move |device| device.member_at(scope, seq))
    }

    fn set_sensitive(&mut self, party: &Party, seq: u64, member: bool) {
        for device in &mut self.devices {
            if *party == Party::Device(device.keys.id) {
                device.sensitive.push((seq, member));
            }
        }
    }

    fn set_due(&mut self, scope: Scope, seq: u64) {
        let epochs = &mut self.epochs[scope as usize];
        if let Some(epoch) = epochs.last().copied() {
            epochs.push(Epoch { seq, due: true, ..epoch });
        }
    }

    /// Adds the new epochs of a link: only of `allowed` scopes, each numbered next, sealed to exactly the members as
    /// they are after the link and, if there is a recovery key, to it too. Nobody can be left out unseen: whoever is
    /// not to read on has to be removed.
    fn rotate(&mut self, rotations: Vec<Rotation>, seq: u64, allowed: &[Scope]) -> Result<(), Error> {
        self.start_epochs(rotations, seq, allowed, false)
    }

    /// [`Chain::rotate`]; `anew`: whoever starts the epoch does not have the secret before it.
    fn start_epochs(
        &mut self,
        rotations: Vec<Rotation>,
        seq: u64,
        allowed: &[Scope],
        anew: bool,
    ) -> Result<(), Error> {
        let mut done = Vec::new();
        for Rotation { scope, epoch, commitment, previous, sealed } in rotations {
            if done.contains(&scope) || !allowed.contains(&scope) || epoch != self.next_epoch(scope) {
                return Err(Error::State);
            }
            done.push(scope);
            let fits = match previous {
                Some(previous) => !anew && previous.epoch < epoch,
                None => anew || epoch == 0,
            };
            if !fits {
                return Err(Error::State);
            }
            let mut to = Vec::new();
            for (party, _) in &sealed {
                let known = match party {
                    Party::Recovery => self.recovery.is_some(),
                    Party::Device(id) => self.device(id).is_some_and(|device| device.member_at(scope, seq)),
                    Party::NewRecovery => false,
                };
                if !known || to.contains(party) {
                    return Err(Error::State);
                }
                to.push(*party);
            }
            let everyone = self.members(scope, seq).all(|device| to.contains(&Party::Device(device.keys.id)));
            if to.is_empty() || !everyone || (self.recovery.is_some() && !to.contains(&Party::Recovery)) {
                return Err(Error::State);
            }
            self.epochs[scope as usize].push(Epoch { seq, number: epoch, commitment, due: false });
        }
        Ok(())
    }

    fn require_rotated(&self, scopes: &[Scope], seq: u64) -> Result<(), Error> {
        let rotated = |scope: &Scope| self.epochs[*scope as usize].last().is_some_and(|e| e.seq == seq && !e.due);
        if scopes.iter().all(rotated) { Ok(()) } else { Err(Error::State) }
    }

    /// The newest epoch of some of the `allowed` scopes, each once.
    fn check_ring(&self, ring: &[RingEntry], allowed: &[Scope]) -> Result<(), Error> {
        for (index, entry) in ring.iter().enumerate() {
            let twice = ring[..index].iter().any(|other| other.scope == entry.scope);
            let newest = self.epochs[entry.scope as usize].last().is_some_and(|epoch| epoch.number == entry.epoch);
            if twice || !newest || !allowed.contains(&entry.scope) {
                return Err(Error::State);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "chain_tests.rs"]
pub(crate) mod tests;
