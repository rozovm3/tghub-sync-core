//! What is saved: a table from keys to values. The first byte of a key says what the row is.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use zeroize::Zeroize;

use super::types::*;
use super::{Engine, Receiving, Sending};
use crate::api::{Head, Position};
use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{Chain, Hash, Id, LogHead, Session};
use crate::codec::{Codec, structure};
use crate::envelope::Log;
use crate::keys::Scope;
use crate::merge::{ALWAYS, Entry, Slot, State};
use crate::record::{Announcement, Body, File, Held, Reached, Stamp, Target, UNDERSTANDS};

pub(super) const IDENTITY: u8 = b'i';
pub(super) const META: u8 = b'm';
/// Links of the chain, by number.
pub(super) const LINK: u8 = b'c';
/// Epoch secrets, by scope and epoch.
pub(super) const SECRET: u8 = b's';
/// How far each log has been read.
pub(super) const LOG: u8 = b'l';
/// One slot of the state of a scope.
pub(super) const STATE: u8 = b'd';
/// Records that wait to be sent.
pub(super) const QUEUE: u8 = b'q';
/// Envelopes of this device, by number: numbered for ever, sent or not.
pub(super) const ENVELOPE: u8 = b'e';
/// Of which of them the server has said that it has them, by the last number of a batch.
pub(super) const SENT: u8 = b'a';
pub(super) const UPLOAD: u8 = b'u';
pub(super) const FILE_KEY: u8 = b'k';
/// Hashes of the parts of an upload that have been encrypted.
pub(super) const PART: u8 = b'p';
pub(super) const DOWNLOAD: u8 = b'w';
/// Files to be deleted from the server.
pub(super) const DELETE: u8 = b'x';
/// Up to where a log had been read at some time, by log and time.
pub(super) const MARK: u8 = b't';
/// What another device has erased, by scope and slot: since when it is hidden.
pub(super) const HIDDEN: u8 = b'h';
/// The same for media erased up to a moment, by scope, moment and slot.
pub(super) const HIDDEN_MEDIA: u8 = b'o';
/// Files on the server that another device has erased: since when.
pub(super) const KEPT_BLOB: u8 = b'b';

pub(super) fn row(kind: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut key = Vec::from([kind]);
    parts.iter().for_each(|part| key.extend_from_slice(part));
    key
}

pub(super) fn encoded(value: &impl Codec) -> Vec<u8> {
    let mut w = Writer::new();
    value.write(&mut w);
    w.finish()
}

pub(super) fn decoded<T: Codec>(bytes: &[u8]) -> Result<T, Malformed> {
    let mut r = Reader::new(bytes);
    let value = T::read(&mut r)?;
    r.finish()?;
    Ok(value)
}

structure! {
    /// Who this device is. Secret.
    Identity {
        user: u64,
        server: [u8; 32],
        space: Id,
        device: Id,
        sign: [u8; 32],
        seal: [u8; 32],
        /// Of the person; only on the device that made the space.
        member: Option<[u8; 32]>,
        session: Session,
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.sign.zeroize();
        self.seal.zeroize();
        self.member.zeroize();
    }
}

structure! {
    /// The space is not on the server yet.
    Creating { invite: Option<[u8; 16]>, }
}

structure! {
    /// What has been written to a scope since its last snapshot.
    Fresh { scope: Scope, records: u64, bytes: u64, at: u64, }
}

structure! {
    /// A snapshot that is on the server and announced by the record with this number in the queue, but not registered.
    Written { scope: Scope, blob: Id, covers: Vec<Position>, record: u64, }
}

structure! {
    /// An announcement that was read in its author's log. Who begins from that snapshot later, because other logs have
    /// moved on, will not find it there again.
    Announced {
        scope: Scope,
        author: Id,
        seq: u64,
        announcement: Announcement,
        /// When this device read it.
        at: u64,
    }
}

structure! {
    /// Envelopes of which it is not known whether the server has them. They were made of these records of the queue.
    #[derive(Default)]
    Batch { first: u64, last: u64, records: Vec<u64>, }
}

structure! {
    /// What this device could not read, though it is a member of the scope: the first and the last such record of a log.
    #[derive(Copy)]
    Hole { scope: Scope, device: Id, first: u64, last: u64, }
}

structure! {
    /// What a [`crate::record::Server`] setting says since this moment, by the change of `stamp`; 0 days: for ever.
    #[derive(Copy)]
    Allowed { media: bool, days: u32, at: u64, stamp: Option<Stamp>, }
}

structure! {
    /// A file that another upload has made superfluous, and since when.
    #[derive(Copy)]
    Surplus { blob: Id, at: u64, }
}

structure! {
    /// Everything small.
    #[derive(Default)]
    Meta {
        /// The device all these rows belong to. The keys are in another place and may be there without them, or not.
        device: Option<Id>,
        create: Option<Creating>,
        generation: Option<Id>,
        /// When this device noticed that the server had been restored.
        restored: Option<u64>,
        /// It has not confirmed our chain since: it may have fewer links.
        unconfirmed: bool,
        /// Look which files the server has lost, …
        check_files: bool,
        /// … which of their keys are none, …
        check_keys: bool,
        /// … and encrypt the others with the newest secret.
        rewrap: bool,
        /// Tell the server which files are of use.
        tidy: bool,
        /// Files another device could not open.
        broken: Vec<Id>,
        /// The head of the chain the other device named when it connected this one, until the chain is here.
        pin: Option<Head>,
        stop: Option<Stop>,
        /// Number of the next record in the queue.
        next: u64,
        seen_sent: u64,
        reported: u64,
        /// What the core understood that has gone through the records it had not known.
        understands: u32,
        fresh: Vec<Fresh>,
        written: Vec<Written>,
        announced: Vec<Announced>,
        /// Signed and perhaps sent: no other link may be signed for its place.
        link: Option<Vec<u8>>,
        revoke: Vec<Revoke>,
        distrust: Vec<Distrust>,
        /// Copies and versions saved before this (seconds) may be missing in snapshots only because they were too old
        /// for the server.
        left_out: u32,
        /// The devices whose snapshots the state has come from.
        begun: Vec<Id>,
        /// Since when there is nothing to make the state anew from.
        stuck: Option<u64>,
        /// Since when nothing has been sent of what is to be sent before it.
        leave: Option<u64>,
        holes: Vec<Hole>,
        /// Logs of which the server has shown something else than what was read here.
        forked: Vec<Id>,
        allowed: Vec<Allowed>,
        surplus: Vec<Surplus>,
        /// When codes have failed.
        failures: Vec<u64>,
        held: Vec<Held>,
        batch: Option<Batch>,
    }
}

structure! {
    /// The log of a removed device is to end here, or further on if somebody turns out to have read more before `since`.
    /// Not `known`: nobody can say so far how far it went by then, and it ends where the removal has ended it.
    #[derive(Copy)]
    Distrust { since: u64, end: Reached, known: bool, }
}

structure! {
    #[derive(Copy)]
    Mark { at: u64, reached: Reached, }
}

structure! {
    Queued { scope: Scope, body: Body, }
}

structure! {
    /// `pins`: the files it speaks of.
    Sealed { envelope: Vec<u8>, tag: Option<Id>, pins: Vec<Id>, }
}

structure! {
    /// A batch the server has: from this number on, to be kept until this position is in a backup.
    #[derive(Copy)]
    Sent { first: u64, position: u64, bytes: u64, }
}

structure! {
    /// [`Log`], and the least end of this log the server may show.
    LogRow { seq: u64, hash: Hash, chain_seq: u64, floor: u64, }
}

structure! {
    UploadRow { scope: Scope, target: Target, size: u64, content: Hash, }
}

structure! {
    /// `done`: how many parts the client has written.
    DownloadRow { scope: Scope, file: File, done: u32, }
}

#[derive(Debug, Clone)]
pub(super) struct Reading {
    pub log: Log,
    pub floor: u64,
}

impl Reading {
    pub fn new(device: Id) -> Self {
        Self { log: Log::new(device), floor: 0 }
    }

    pub fn row(&self) -> LogRow {
        let Log { head, chain_seq, .. } = &self.log;
        LogRow { seq: head.seq, hash: head.hash, chain_seq: *chain_seq, floor: self.floor }
    }
}

/// An engine that is being given its rows.
pub struct Loading {
    engine: Engine,
    links: BTreeMap<u64, Vec<u8>>,
    /// Of all rows, for the case that they are to be deleted.
    keys: Vec<Vec<u8>>,
}

/// Where the row is kept.
fn class_of(kind: u8) -> Class {
    match kind {
        IDENTITY | SECRET | FILE_KEY => Class::Secret,
        ENVELOPE => Class::Lazy,
        _ => Class::Plain,
    }
}

impl Loading {
    /// `user`: the Telegram account. `server`: the key of the server from the invitation.
    pub fn new(user: u64, server: [u8; 32]) -> Self {
        Self { engine: Engine::empty(user, server), links: BTreeMap::new(), keys: Vec::new() }
    }

    /// Takes one saved row, in any order; those of [`Class::Lazy`] may be left out.
    pub fn row(&mut self, key: &[u8], value: &[u8]) -> Result<(), Error> {
        self.take(key, value).map_err(|_| Error::Damaged)?;
        self.keys.push(key.into());
        Ok(())
    }

    fn take(&mut self, key: &[u8], value: &[u8]) -> Result<(), Malformed> {
        let engine = &mut self.engine;
        let (kind, rest) = key.split_first().ok_or(Malformed)?;
        let id = || Id::try_from(rest).map_err(|_| Malformed);
        let number = || rest.try_into().map(u64::from_be_bytes).map_err(|_| Malformed);
        let scope = |code: &u8| Scope::from_code((*code).into()).ok_or(Malformed);
        match *kind {
            IDENTITY => {
                engine.me = Some(decoded(value)?);
            }
            META => engine.meta = decoded(value)?,
            LINK => {
                self.links.insert(number()?, value.into());
            }
            SECRET => {
                let (code, epoch) = rest.split_first().ok_or(Malformed)?;
                let epoch = epoch.try_into().map(u32::from_be_bytes).map_err(|_| Malformed)?;
                let secret: [u8; 32] = value.try_into().map_err(|_| Malformed)?;
                engine.secrets.insert((scope(code)?, epoch), secret.into());
            }
            LOG => {
                let row: LogRow = decoded(value)?;
                let head = LogHead { seq: row.seq, hash: row.hash };
                let log = Log { device: id()?, head, chain_seq: row.chain_seq };
                engine.logs.insert(log.device, Reading { log, floor: row.floor });
            }
            STATE => {
                let (code, slot) = rest.split_first().ok_or(Malformed)?;
                let (slot, entries): (Slot, Vec<Entry>) = (decoded(slot)?, decoded(value)?);
                engine.states[scope(code)? as usize].restore(&slot, entries);
            }
            QUEUE => {
                let queued: Queued = decoded(value)?;
                engine.queue.insert((!super::logs::removes(&queued.body), number()?), queued);
            }
            SENT => {
                engine.sent.insert(number()?, decoded(value)?);
            }
            UPLOAD => {
                engine.uploads.entry(id()?).or_default().row = Some(decoded(value)?);
            }
            FILE_KEY => {
                let secret: [u8; 32] = value.try_into().map_err(|_| Malformed)?;
                engine.uploads.entry(id()?).or_default().key = Some(secret.into());
            }
            PART => {
                let (blob, index) = rest.split_first_chunk::<16>().ok_or(Malformed)?;
                let index = index.try_into().map(u32::from_be_bytes).map_err(|_| Malformed)?;
                engine.uploads.entry(*blob).or_default().hashes.insert(index, decoded(value)?);
            }
            DOWNLOAD => {
                engine.downloads.insert(id()?, Receiving::new(decoded(value)?));
            }
            DELETE => {
                engine.deletes.insert(id()?);
            }
            MARK => {
                let (log, rest) = rest.split_first_chunk::<16>().ok_or(Malformed)?;
                let time = rest.try_into().map(u64::from_be_bytes).map_err(|_| Malformed)?;
                engine.marks.insert((*log, time), decoded(value)?);
            }
            HIDDEN => {
                let (code, slot) = rest.split_first().ok_or(Malformed)?;
                engine.hidden.insert((scope(code)?, decoded(slot)?, ALWAYS), decoded(value)?);
            }
            HIDDEN_MEDIA => {
                let (code, rest) = rest.split_first().ok_or(Malformed)?;
                let (until, slot) = rest.split_first_chunk::<4>().ok_or(Malformed)?;
                let key = (scope(code)?, decoded(slot)?, u32::from_be_bytes(*until));
                engine.hidden.insert(key, decoded(value)?);
            }
            KEPT_BLOB => {
                engine.kept.insert(id()?, decoded(value)?);
            }
            ENVELOPE => {}
            _ => return Err(Malformed),
        }
        Ok(())
    }

    /// The engine as it was when the last of these changes was handed out. Without any rows it is a new one, which waits
    /// for [`Command::Create`] or [`Command::Join`].
    ///
    /// The keys and the rest are kept in two places, so one may be there without the other: after a loss of power, if
    /// the keys have outlived the application, or if a backup was without them. Either half alone is worth nothing. The
    /// engine then begins as a new one and deletes what is left.
    pub fn finish(self) -> Result<Engine, Error> {
        let Self { mut engine, links, keys } = self;
        let device = engine.me.as_ref().map(|me| me.device);
        let stray = |key: &Vec<u8>| key[0] != META;
        if device != engine.meta.device || (device.is_none() && keys.iter().any(stray)) {
            return Ok(engine.anew(keys));
        }
        if engine.me.as_ref().is_some_and(|me| me.user != engine.user || me.server != engine.server) {
            return Err(Error::Damaged);
        }
        for (index, (number, link)) in links.into_iter().enumerate() {
            if number != index as u64 {
                return Err(Error::Damaged);
            }
            // Its time was checked when it came.
            match &mut engine.chain {
                None => {
                    engine.chain = Some(Chain::genesis(&link, u64::MAX).map_err(|_| Error::Damaged)?);
                }
                Some(chain) => {
                    chain.apply(&link, u64::MAX).map_err(|_| Error::Damaged)?;
                }
            }
            engine.links.push(link);
        }
        engine.saved_meta = encoded(&engine.meta);
        // The time is not known here. What is due is merged at the first call.
        engine.follow_chain(0);
        engine.mend_uploads();
        engine.mend_secrets();
        engine.tell_again();
        Ok(engine)
    }
}

impl Engine {
    /// A new engine that deletes these rows.
    fn anew(self, keys: Vec<Vec<u8>>) -> Self {
        let mut engine = Self::empty(self.user, self.server);
        // Of the user and the telephone, not of the device that has gone.
        (engine.meta.failures, engine.meta.held) = (self.meta.failures, self.meta.held);
        let batches = self.sent.iter().map(|(last, sent)| (sent.first, *last));
        let batches = batches.chain(self.meta.batch.map(|batch| (batch.first, batch.last)));
        let envelopes = batches.flat_map(|(first, last)| first..=last);
        let envelopes = envelopes.map(|seq| row(ENVELOPE, &[&seq.to_be_bytes()]));
        let keys: BTreeSet<Vec<u8>> = keys.into_iter().chain(envelopes).collect();
        for key in keys {
            let class = class_of(key[0]);
            engine.delete(key, class);
        }
        engine.warn(Warning::NotConnected(()));
        engine
    }

    pub(super) fn warn_not_understood(&mut self) {
        for device in self.states.iter().flat_map(State::not_understood).collect::<Vec<_>>() {
            self.warn(Warning::NotUnderstood(device));
        }
    }

    /// What the client has been told before, or was to be, and still holds. The rest comes when it is met again.
    fn tell_again(&mut self) {
        self.devices_changed = self.chain.is_some();
        self.out.events.extend(self.meta.stop.clone().map(Event::Stopped));
        // After an update they are read once more first.
        if self.meta.understands >= UNDERSTANDS {
            self.warn_not_understood();
        }
        for device in self.holes().map(|hole| hole.device).collect::<Vec<_>>() {
            self.warn(Warning::Unreadable(device));
        }
    }

    /// A key and its upload may have been saved one without the other.
    fn mend_uploads(&mut self) {
        let whole = |upload: &Sending| upload.row.is_some() && upload.key.is_some();
        let halves: Vec<Id> = self.uploads.iter().filter(|(_, u)| !whole(u)).map(|(blob, _)| *blob).collect();
        for blob in halves {
            self.keyless.extend(self.uploads.get(&blob).and_then(|upload| upload.row.clone()));
            self.drop_upload(blob);
        }
    }

    /// Whatever the links have for this device can be opened again.
    fn mend_secrets(&mut self) {
        let Some(chain) = &self.chain else { return };
        let missing = |scope: &Scope| {
            (0..chain.next_epoch(*scope)).any(|epoch| !self.secrets.contains_key(&(*scope, epoch)))
        };
        if Scope::ALL.iter().any(missing) {
            for link in self.links.clone() {
                if let Ok((link, _)) = crate::chain::Link::read(&link) {
                    self.take_sealed(&link.body);
                }
            }
            self.find_secrets();
        }
    }
}
