//! Snapshots: the whole state of a scope in one encrypted file, for a device that comes when the server no longer has
//! the old records (specification, 4.10 and 4.12).
//!
//! A snapshot is written as the shortest set of records that gives the same state, so reading it is ordinary merging
//! and nothing erased returns. It also says how far it goes in every log; from there the device reads the logs.
//!
//! What makes it genuine is a record in its author's signed log, the [`Announcement`], with the digest of the file. A
//! device that has been removed cannot add one, because the chain fixes where its log ends. Until the announcement has
//! been met the contents are only a claim: see [`Pending`].
//!
//! Only a device that has read every record up to the heads it names may write one. Records it does not understand go
//! in as they are, see [`State::keep`].

use alloc::vec::Vec;

use crate::blob::{self, Digest, PART};
use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{Chain, Id, LogHead};
use crate::codec::{Codec, structure};
use crate::crypto;
use crate::envelope::{Header, Log, pad, unpad};
use crate::keys::{Scope, Secret, snapshot_key};
use crate::merge::{Authored, Entry, Kept, State, Terms};
use crate::record::{AHEAD, Announcement, encode};

const VERSION: u64 = 1;
/// The last part is padded to a multiple of this.
const LAST: usize = 64 * 1024;
/// Room for the head of the array and the padding.
const OVERHEAD: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Malformed,
    /// A later version has written something this one cannot read. After an update it can.
    Unknown,
    /// A part does not decrypt: damaged, out of place, or written in another epoch or scope.
    Forged,
    /// Parts are missing.
    Incomplete,
    /// One entry is larger than a part.
    TooLong,
    /// This is not the announcement of this snapshot, or its author's log has not been read as far as it must be.
    NotAnnounced,
    /// It knows devices or links this device does not: fetch the chain first.
    NeedChain,
    /// Since it was written the chain has ended a log earlier than it goes, or a device whose records it holds, or its
    /// author, has left before their date. That is nobody's fault: take another snapshot, or read the logs from the beginning.
    Outdated,
    /// The state itself holds such records: [`State::must_rebuild`].
    Rebuild,
    /// It contradicts another snapshot. Synchronisation must stop.
    Fork,
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Error::Malformed
    }
}

impl From<crypto::Error> for Error {
    fn from(_: crypto::Error) -> Self {
        Error::Forged
    }
}

structure! {
    /// How far a snapshot goes in the log of one device.
    Covered { device: Id, seq: u64, hash: [u8; 32], chain_seq: u64, }
}

/// Which snapshot it is. The server says the id of the file; the epoch is the newest or, rarely, one of those before:
/// try them from the newest until the first part opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub account: Id,
    /// The Telegram account.
    pub user: u64,
    pub scope: Scope,
    pub epoch: u32,
    /// Random and new for every snapshot, also when writing one again after a failure.
    pub blob: Id,
}

impl Place {
    fn context(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(6).uint(VERSION).bytes(&self.account).uint(self.user).uint(self.scope.code());
        w.uint(self.epoch.into()).bytes(&self.blob);
        [b"tghub-sync/v1/snapshot".as_slice(), &w.finish()].concat()
    }
}

/// Packs entries into parts. One part is held back, because the last is encrypted differently.
struct Packer<'a, F> {
    key: Secret,
    context: Vec<u8>,
    out: &'a mut F,
    index: u32,
    digest: Digest,
    entries: usize,
    bytes: Vec<u8>,
}

impl<F: FnMut(Vec<u8>)> Packer<'_, F> {
    fn add(&mut self, entry: &impl Codec) -> Result<(), Error> {
        let mut w = Writer::new();
        entry.write(&mut w);
        let entry = w.finish();
        if entry.len() > PART - OVERHEAD {
            return Err(Error::TooLong);
        }
        if self.bytes.len() + entry.len() > PART - OVERHEAD {
            self.flush(false)?;
        }
        self.bytes.extend_from_slice(&entry);
        self.entries += 1;
        Ok(())
    }

    fn flush(&mut self, last: bool) -> Result<(), Error> {
        let mut w = Writer::new();
        w.array(core::mem::take(&mut self.entries));
        let data = [w.finish(), core::mem::take(&mut self.bytes)].concat();
        let data = pad(&data, if last { LAST } else { PART });
        let sealed = blob::seal(&self.key, &self.context, self.index, last, &data).map_err(|_| Error::TooLong)?;
        self.digest.add(&sealed);
        self.index = self.index.checked_add(1).ok_or(Error::TooLong)?;
        (self.out)(sealed);
        Ok(())
    }
}

/// Writes the state of a scope without what the server is not to keep any longer: `terms` are [`State::terms`] of the
/// scope `Main`, also for another one. `out` receives the encrypted parts in order. `logs` are the heads up to which
/// `state` has everything, for all devices, also removed ones; the `chain` is the newest known. Upload the file, then
/// write the returned announcement to the same scope, and only then register the snapshot on the server.
pub fn write(
    place: &Place,
    secret: &[u8; 32],
    chain: &Chain,
    logs: &[Log],
    state: &State,
    terms: Terms,
    out: &mut impl FnMut(Vec<u8>),
) -> Result<Announcement, Error> {
    if state.must_rebuild(chain, logs) {
        return Err(Error::Rebuild);
    }
    let mut covered: Vec<_> = logs
        .iter()
        .filter(|log| log.head.seq > 0)
        .map(|log| Covered {
            device: log.device,
            seq: log.head.seq,
            hash: log.head.hash,
            chain_seq: log.chain_seq,
        })
        .collect();
    covered.sort();
    let mut packer = Packer {
        key: snapshot_key(secret, place.scope, place.epoch, &place.blob),
        context: place.context(),
        out,
        index: 0,
        digest: Digest::default(),
        entries: 0,
        bytes: Vec::new(),
    };
    packer.add(&covered)?;
    for entry in state.entries(terms.copies) {
        packer.add(&for_older(place.user, entry))?;
    }
    packer.flush(true)?;
    Ok(Announcement { blob: place.blob, digest: packer.digest.finish() })
}

/// A core cannot open a snapshot with an entry it does not know. So what the first one did not know goes in as the
/// record it was: an older core keeps that, as it would from a log, and this one reads it in [`Pending::confirm`].
fn for_older(user: u64, entry: Entry) -> Entry {
    match entry {
        Entry::Authored(Authored { author, through, body }) if body.understood_since() > 1 => {
            Entry::Unknown(Kept { author, through, record: encode(user, &body) })
        }
        entry => entry,
    }
}

/// A snapshot being read, part by part.
pub struct Opening {
    place: Place,
    key: Secret,
    context: Vec<u8>,
    now: u64,
    index: u32,
    digest: Digest,
    logs: Option<Vec<Log>>,
    state: State,
    reach: u64,
    complete: bool,
}

impl Opening {
    /// `now` is Telegram's time in seconds.
    pub fn new(place: Place, secret: &[u8; 32], now: u64) -> Self {
        Self {
            place,
            key: snapshot_key(secret, place.scope, place.epoch, &place.blob),
            context: place.context(),
            now,
            index: 0,
            digest: Digest::default(),
            logs: None,
            state: State::default(),
            reach: 0,
            complete: false,
        }
    }

    /// Reads the next part. `last`: whether it is the last by the size of the file. After an error the snapshot is of
    /// no use; only if the very first part is [`Error::Forged`] is it worth trying another epoch.
    pub fn add(&mut self, sealed: &[u8], last: bool) -> Result<(), Error> {
        if self.complete {
            return Err(Error::Malformed);
        }
        let data = blob::open(&self.key, &self.context, self.index, last, sealed)?;
        self.digest.add(sealed);
        self.index = self.index.checked_add(1).ok_or(Error::Malformed)?;
        let data = unpad(data, if last { LAST } else { PART })?;
        let mut r = Reader::new(&data);
        let mut entries = r.array()?;
        if self.logs.is_none() {
            entries = entries.checked_sub(1).ok_or(Error::Malformed)?;
            let covered = Vec::<Covered>::read(&mut r)?;
            if !covered.is_sorted_by(|a, b| a.device < b.device) || covered.iter().any(|log| log.seq == 0) {
                return Err(Error::Malformed);
            }
            let log = |c: Covered| Log {
                device: c.device,
                head: LogHead { seq: c.seq, hash: c.hash },
                chain_seq: c.chain_seq,
            };
            self.logs = Some(covered.into_iter().map(log).collect());
        }
        for _ in 0..entries {
            let rest = r.clone();
            let entry = Entry::read(&mut r).map_err(|_| unreadable(rest))?;
            // Whatever has been merged had come to its time. Only what an author is named with may still wait.
            let ahead = entry.latest() > self.now.saturating_add(AHEAD) && !matches!(entry, Entry::Authored(_));
            if !entry.valid() || ahead {
                return Err(Error::Malformed);
            }
            self.reach = self.reach.max(entry.reach(self.now));
            self.state.join(entry, self.now);
        }
        r.finish()?;
        self.complete = last;
        Ok(())
    }

    pub fn finish(self) -> Result<Pending, Error> {
        let (true, Some(logs)) = (self.complete, self.logs) else { return Err(Error::Incomplete) };
        let Self { place, digest, state, reach, now, .. } = self;
        Ok(Pending { place, digest: digest.finish(), logs, state, reach, now })
    }
}

/// What is wrong with an entry that has not been read.
fn unreadable(mut entry: Reader) -> Error {
    if entry.skip().is_ok() { Error::Unknown } else { Error::Malformed }
}

/// A snapshot read to the end but not confirmed. Read the logs from [`start`], keeping aside what they carry, until the
/// announcement of this snapshot; its author's log to the very end if the author has been removed since. Then
/// [`Pending::confirm`]. If the announcement is not there, the snapshot and all that was kept aside must be dropped.
#[derive(Debug)]
pub struct Pending {
    place: Place,
    digest: [u8; 32],
    logs: Vec<Log>,
    state: State,
    /// Of all that is merged in it, see [`State::vouched_by`].
    reach: u64,
    now: u64,
}

impl Pending {
    /// How far the snapshot goes in every log.
    pub fn logs(&self) -> &[Log] {
        &self.logs
    }

    /// Gives the state out once its author's log has announced it. `header` is of the envelope with the announcement,
    /// which `author` has accepted. The state follows `chain` already ([`State::follow`]).
    pub fn confirm(
        self,
        chain: &Chain,
        author: &Log,
        header: &Header,
        announcement: &Announcement,
    ) -> Result<State, Error> {
        let announced = announcement.blob == self.place.blob
            && announcement.digest == self.digest
            && header.account == self.place.account
            && header.scope == self.place.scope
            && header.device == author.device
            && header.log_seq <= author.head.seq
            // It comes after everything the snapshot was made of.
            && self.logs.iter().all(|log| log.device != author.device || header.log_seq > log.head.seq);
        let known = |id: &Id| chain.devices().iter().find(|device| device.keys.id == *id);
        let writer = known(&author.device).ok_or(Error::NeedChain)?;
        // The heads it was read from came from the snapshot itself. Only at the fixed end of a removed device's log is
        // it certain that the server and that device have not made up the rest between them.
        let certain = writer.left.as_ref().is_none_or(|left| left.log == author.head);
        if !announced || !certain {
            return Err(Error::NotAnnounced);
        }
        if self.logs.iter().any(|log| known(&log.device).is_none() || log.chain_seq > chain.head().0) {
            return Err(Error::NeedChain);
        }
        // In a snapshot most records have no author any more, so all count as those of whoever wrote it.
        let mut state = self.state;
        state.vouched_by(author.device, self.reach);
        state.follow(chain, self.now);
        // The writer may have had an older version.
        state.reread(self.place.user, self.now);
        if state.must_rebuild(chain, &self.logs) {
            return Err(Error::Outdated);
        }
        Ok(state)
    }
}

/// From where to read the logs with the snapshots of all scopes this device reads: from the earliest of them, because a
/// log carries the records of every scope, and never earlier than what the device has read itself. A device that is not
/// in the result is read from the beginning.
///
/// A device that joins a scope later has read past records of it that it could not open. It must not go on from its own
/// logs: with `own` empty and only the snapshots of that scope this gives logs of their own for it. Read them beside the
/// others, open only the envelopes of that scope (in the epochs whose secrets the device has), and once every one of
/// them has come to where the log of the same device stands, drop them. Until then the state of that scope is not
/// complete: no snapshot of it, and nothing is deleted from the server as unneeded.
pub fn start(own: &[Log], snapshots: &[&[Log]]) -> Result<Vec<Log>, Error> {
    let find = |logs: &[Log], id: &Id| logs.iter().find(|log| log.device == *id).cloned();
    let agree = |a: &Log, b: &Log| a.head.seq != b.head.seq || a.head.hash == b.head.hash;
    let mut result = own.to_vec();
    let Some((first, others)) = snapshots.split_first() else { return Ok(result) };
    for log in *first {
        let mut earliest = Some(log.clone());
        for logs in others {
            let other = find(logs, &log.device);
            if other.as_ref().is_some_and(|other| !agree(log, other)) {
                return Err(Error::Fork);
            }
            earliest = earliest.zip(other).map(|(a, b)| if b.head.seq < a.head.seq { b } else { a });
        }
        let Some(earliest) = earliest else { continue };
        match result.iter_mut().find(|own| own.device == log.device) {
            None => result.push(earliest),
            Some(own) if !agree(own, &earliest) => return Err(Error::Fork),
            Some(own) if own.head.seq < earliest.head.seq => *own = earliest,
            Some(_) => {}
        }
    }
    Ok(result)
}

#[cfg(test)]
#[path = "snapshot_tests.rs"]
mod tests;
