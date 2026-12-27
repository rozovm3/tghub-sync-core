//! Records: from the client into the queue, from the queue into envelopes, and from the logs of all devices into the
//! state and back to the client.
//!
//! An envelope gets its number only when it is about to be sent, and keeps it until the server has said clearly that
//! it has not taken it. A lost answer is no such word: then the same bytes go again.

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::erased::KEPT;
use super::erased::erasures;
use super::halt::Halt;
use super::snapshots::Starting;
use super::*;
use crate::api::{
    Append, Appended, End, Failure, MAX_ENVELOPE_BYTES, MAX_ENVELOPES, MAX_IDS, News, Outgoing, Position, Wait,
};
use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{self, Comparison, LogHead};
use crate::codec::{Codec, variants};
use crate::crypto::sha256;
use crate::envelope::{self, Accepted, Envelope, MAX_RECORD};
use crate::keys::{Purpose, scope_key};
use crate::merge::{ALWAYS, Slot};
use crate::record::{
    self, Body, Broken, Copy, EraseMedia, EraseMessages, EraseVersions, Evict, MsgId, Peer, Reached, Report,
    SettingKey, Target, UNDERSTANDS, Value, VersionKey,
};

/// Most ids in one record that removes something, so that it stays below [`record::MAX_REMOVAL`].
const REMOVED_MESSAGES: usize = 250;
const REMOVED_VERSIONS: usize = 50;
const REMOVED_FILES: usize = 160;
/// Random bytes that sealing leaves for the other lanes.
pub(super) const SPARE_RANDOM: usize = 1024;
/// "Seen" marks go at once, but by themselves at most so often. The server may guess from that when somebody reads, but
/// not in which chat.
const SEEN_PAUSE: u64 = 3 * 1000;
/// A call for news that comes back empty sooner did not wait.
const SHORTEST_WAIT: u64 = 1000;
const CONFIRM_PAUSE: u64 = 10 * MINUTE;
const CONFIRM_COUNT: u64 = 500;
/// Most bytes of sent envelopes kept for the case that the server is restored from a backup.
const MAX_SENT: u64 = 500 * 1024 * 1024;
/// After a restoration the authors need time to bring back what the server has lost.
pub(super) const RESTORATION: u64 = 14 * DAY;
/// Announcements of snapshots to be remembered, for each scope.
const MAX_ANNOUNCED: usize = 4;
/// Entries of a page of [`Command::Show`].
const PAGE: usize = 500;

variants! {
    /// Where [`Command::Show`] goes on: after this slot of a scope.
    Shown { Main(Slot) = 0, Sensitive(Slot) = 1, }
}

/// What the server still takes. Tried anew after an hour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Room {
    Free,
    OnlyRemovals(u64),
    Full(u64),
}

impl Room {
    pub fn is_full(self, now: u64) -> bool {
        matches!(self, Room::Full(until) if until > now)
    }

    fn takes(self, removal: bool, now: u64) -> bool {
        match self {
            Room::Free => true,
            Room::OnlyRemovals(until) => removal || until <= now,
            Room::Full(until) => until <= now,
        }
    }

    pub fn until(self) -> Option<u64> {
        match self {
            Room::Free => None,
            Room::OnlyRemovals(until) | Room::Full(until) => Some(until),
        }
    }
}

/// Whether the server takes the record even when the space is used up.
pub(super) fn removes(body: &Body) -> bool {
    matches!(body, Body::EraseMessages(_) | Body::EraseVersions(_) | Body::EraseMedia(_) | Body::Evict(_))
}

fn chunks<T: Clone>(items: Vec<T>, size: usize) -> Vec<Vec<T>> {
    if items.is_empty() { Vec::from([items]) } else { items.chunks(size).map(<[T]>::to_vec).collect() }
}

/// Cuts long lists. What goes by time goes with the first piece; the time media was erased at is that of all pieces.
fn split(body: Body) -> Vec<Body> {
    fn pieces<T: Clone>(
        items: Vec<T>,
        size: usize,
        mut until: Option<u32>,
        body: impl Fn(Vec<T>, Option<u32>) -> Body,
    ) -> Vec<Body> {
        chunks(items, size).into_iter().map(|items| body(items, until.take())).collect()
    }
    match body {
        Body::EraseMessages(EraseMessages { peer, ids, until }) => {
            pieces(ids, REMOVED_MESSAGES, until, |ids, until| {
                Body::EraseMessages(EraseMessages { peer, ids, until })
            })
        }
        Body::EraseVersions(EraseVersions { peer, keys, until }) => {
            pieces(keys, REMOVED_VERSIONS, until, |keys, until| {
                Body::EraseVersions(EraseVersions { peer, keys, until })
            })
        }
        Body::EraseMedia(EraseMedia { peer, ids, kinds, until }) => {
            let mut kinds = Some(kinds);
            let pieces = chunks(ids, REMOVED_MESSAGES).into_iter();
            let piece = |ids| EraseMedia { peer, ids, kinds: kinds.take().unwrap_or_default(), until };
            pieces.map(piece).map(Body::EraseMedia).collect()
        }
        Body::Evict(Evict { blobs }) => {
            pieces(blobs, REMOVED_FILES, None, |blobs, _| Body::Evict(Evict { blobs }))
        }
        body => Vec::from([body]),
    }
}

/// An envelope that was accepted into its author's log.
pub(super) struct Read {
    pub scope: Scope,
    pub header: envelope::Header,
    pub size: u64,
    pub contents: Contents,
}

pub(super) enum Contents {
    Record(Box<Body>),
    /// The record, of a kind this version does not know.
    Unknown(Vec<u8>),
    /// Of a scope this device does not read, or not a record at all.
    Nothing,
    /// The secret has not come to this device.
    Unreadable,
}

impl Engine {
    // ------------------------------------------------------------ from the client

    pub(super) fn record(&mut self, now: u64, Merged { scope, mut body }: Merged) -> Result<(), Error> {
        let id = self.id();
        match &self.chain {
            // A device whose chain has not come yet, or that has stopped, goes on saving.
            None if self.me.is_none() => return Err(Error::State),
            None if scope != Scope::Main => return Err(Error::Scope),
            Some(chain) if !chain.is_member(&id, scope) => return Err(Error::Scope),
            _ => {}
        }
        // Those have commands of their own.
        let own = matches!(body, Body::Change(_) | Body::Snapshot(_) | Body::Report(_));
        if own
            || matches!(body, Body::Broken(_))
            || !body.valid()
            || (scope != Scope::Main && matches!(body, Body::Seen(_)))
        {
            return Err(Error::Invalid);
        }
        if removes(&body) {
            // Those it has replaced go with it, or they would count again.
            if let Body::Evict(Evict { blobs }) = &mut body {
                *blobs = self.states[scope as usize].with_replaced(blobs);
            }
            let before = self.needed_blobs();
            for body in self.by_the_clock(now, scope, body) {
                for piece in split(body.clone()) {
                    self.write(now, scope, piece);
                }
                self.erased_by_user(scope, &body);
            }
            let after = self.needed_blobs();
            before.difference(&after).for_each(|blob| self.delete_blob(*blob));
            return Ok(());
        }
        if record::encode(self.user, &body).len() > MAX_RECORD {
            return Err(Error::TooLong);
        }
        if let Body::File(_) = body {
            // It is on the server for some days after its record has stopped counting: look whether it still is.
            self.meta.check_files |= self.write(now, scope, body).is_some();
            return Ok(());
        }
        // The server is not to keep it any longer.
        let term = self.terms(now).copies;
        let old = match &body {
            Body::Copy(copy) => copy.captured < term,
            Body::Version(version) => version.captured < term,
            _ => false,
        };
        if !old {
            let slot = self.states[scope as usize].slot_of(&body);
            let local = Merged { scope, body: body.clone() };
            if self.write(now, scope, body).is_some() {
                self.local = Some(local);
            } else {
                // Nothing new for the others, but perhaps for this client: it was erased, or there is a fuller one.
                let local = Event::Merged(local);
                let events = self.events_of(scope, slot.iter());
                self.out.events.extend(events.into_iter().filter(|event| *event != local));
            }
        }
        Ok(())
    }

    pub(super) fn set(&mut self, now: u64, Setting { key, value }: Setting) -> Result<(), Error> {
        if self.me.is_none() {
            return Err(Error::State);
        }
        let change = Body::Change(self.states[0].change(self.id(), key, value, now));
        if !change.valid() {
            return Err(Error::Invalid);
        }
        self.write(now, Scope::Main, change);
        Ok(())
    }

    /// Merges a record of this device and puts it into the queue, unless it says nothing new. Returns its number there.
    pub(super) fn write(&mut self, now: u64, scope: Scope, body: Body) -> Option<u64> {
        self.note_terms(now, &body);
        let state = &mut self.states[scope as usize];
        let (_, touched) = state.apply_apart(self.me.as_ref()?.device, body.clone(), now / 1000);
        let new = !touched.is_empty() || matches!(body, Body::Snapshot(_) | Body::Broken(_));
        if !new {
            return None;
        }
        if let Body::Seen(seen) = &body {
            // Only the last one of each chat matters.
            let place = (seen.peer, seen.root);
            let old = |queued: &Queued| matches!(&queued.body, Body::Seen(s) if (s.peer, s.root) == place);
            let sealed = self.meta.batch.as_ref().map(|batch| batch.records.clone()).unwrap_or_default();
            let found = self.queue.iter().find(|((_, number), queued)| old(queued) && !sealed.contains(number));
            if let Some(key) = found.map(|(key, _)| *key) {
                self.drop_queued(key);
            }
        }
        Some(self.enqueue(scope, body))
    }

    fn enqueue(&mut self, scope: Scope, body: Body) -> u64 {
        debug_assert!(body.valid(), "{body:?}");
        let number = self.meta.next;
        self.meta.next += 1;
        let queued = Queued { scope, body };
        self.put(row(QUEUE, &[&number.to_be_bytes()]), encoded(&queued));
        self.queue.insert((!removes(&queued.body), number), queued);
        number
    }

    /// Takes from the queue what has been erased meanwhile. Not while the erasure of another device may be taken back:
    /// then it stays there and is not sent. Nor may this device erase for the others what is only hidden here.
    fn drop_moot(&mut self, now: u64) {
        if !self.meta.distrust.is_empty() || self.must_rebuild() {
            return;
        }
        self.note_all_erased(now);
        let moot = |queued: &Queued| {
            self.states[queued.scope as usize].is_moot(&queued.body) && !self.is_hidden(queued.scope, &queued.body)
        };
        let moot: Vec<_> = self.queue.iter().filter(|(_, queued)| moot(queued)).map(|(key, _)| *key).collect();
        let mut messages = BTreeMap::<(Scope, Peer), BTreeSet<MsgId>>::new();
        let mut versions = BTreeMap::<(Scope, Peer), BTreeSet<VersionKey>>::new();
        for key in moot {
            let Some(Queued { scope, body }) = self.queue.get(&key).cloned() else { continue };
            self.drop_queued(key);
            if !self.states[scope as usize].is_erased_by_age(&body) {
                continue;
            }
            match body {
                Body::Copy(Copy { key, .. }) => {
                    messages.entry((scope, key.peer)).or_default().insert(key.within());
                }
                Body::Version(version) => {
                    versions.entry((scope, version.message.peer)).or_default().insert(version.key());
                }
                _ => {}
            }
        }
        let messages = messages.into_iter().map(|((scope, peer), ids)| {
            let ids = ids.into_iter().collect();
            (scope, Body::EraseMessages(EraseMessages { peer, ids, until: None }))
        });
        let versions = versions.into_iter().map(|((scope, peer), keys)| {
            let keys = keys.into_iter().collect();
            (scope, Body::EraseVersions(EraseVersions { peer, keys, until: None }))
        });
        for (scope, body) in messages.chain(versions).collect::<Vec<_>>() {
            for piece in split(body) {
                self.enqueue(scope, piece);
            }
        }
    }

    pub(super) fn drop_queued(&mut self, key: (bool, u64)) {
        if self.queue.remove(&key).is_some() {
            self.delete(row(QUEUE, &[&key.1.to_be_bytes()]), Class::Plain);
        }
    }

    fn drop_record(&mut self, number: u64) {
        self.drop_queued((false, number));
        self.drop_queued((true, number));
    }

    /// How many records there are to be sent, without those that are erased for now.
    pub(super) fn unsent(&self) -> usize {
        let moot = |queued: &&Queued| !self.states[queued.scope as usize].is_moot(&queued.body);
        self.queue.values().filter(moot).count()
    }

    pub(super) fn is_queued(&self, number: u64) -> bool {
        self.queue.contains_key(&(true, number)) || self.queue.contains_key(&(false, number))
    }

    // ------------------------------------------------------------ to the server

    pub(super) fn own_log(&self) -> envelope::Log {
        let id = self.id();
        self.logs.get(&id).map_or_else(|| envelope::Log::new(id), |reading| reading.log.clone())
    }

    pub(super) fn read_so_far(&self) -> Vec<Position> {
        self.positions(&self.logs)
    }

    /// What a removed device wrote behind its end counts for nobody, so all of that has been read. The server may have
    /// deleted it together with what a snapshot covered.
    fn positions(&self, logs: &BTreeMap<Id, Reading>) -> Vec<Position> {
        let mut read: BTreeMap<Id, u64> =
            logs.iter().map(|(device, reading)| (*device, reading.log.head.seq)).collect();
        for (device, end) in self.ends.iter().flatten() {
            let seq = read.entry(*device).or_default();
            if *seq >= self.end_of(device) || self.closed.contains(device) {
                *seq = end.seq.max(*seq);
            }
        }
        let read = read.into_iter().filter(|(_, seq)| *seq > 0);
        read.map(|(device, seq)| Position { device, seq }).collect()
    }

    /// The server has to say it before it is asked for news for the first time.
    pub(super) fn wants_ends(&self) -> bool {
        self.ends.is_none() && self.chain.iter().flat_map(Chain::devices).any(|device| device.left.is_some())
    }

    pub(super) fn take_ends(&mut self, ends: &[End]) {
        self.ends = Some(ends.iter().map(|end| (end.device, LogHead { seq: end.last, hash: end.hash })).collect());
    }

    fn others_so_far(&self) -> Vec<Position> {
        let id = self.id();
        self.read_so_far().into_iter().filter(|position| position.device != id).collect()
    }

    /// Makes envelopes of what is in the queue. Only once everything has been read: a record may have become
    /// pointless, and whoever writes should know what he answers.
    pub(super) fn seal(&mut self, at: &mut Moment) -> bool {
        let now = at.now;
        self.drop_moot(now);
        let seen_waits = self.seen_waits(now);
        let is_seen = |queued: &Queued| matches!(queued.body, Body::Seen(_));
        // They go last: with anything else that goes, but not before their time because of something that cannot go.
        let (marks, others): (Vec<_>, Vec<_>) = self.queue.iter().partition(|(_, queued)| is_seen(queued));
        let sealed_to: Vec<_> = others.iter().chain(&marks).map(|(key, queued)| (**key, queued.scope)).collect();
        let mut keys: BTreeMap<Scope, Option<(Secret, Secret)>> = BTreeMap::new();
        let mut log = self.own_log();
        let first = log.head.seq + 1;
        let (mut batch, mut records) = (Vec::new(), Vec::new());
        let (mut bytes, mut pinned) = (0, 0);
        let mut seen = false;
        for (key @ (other, number), scope) in sealed_to {
            if !self.room.takes(!other, now) || at.random.left.len() < SPARE_RANDOM {
                break;
            }
            let (Some(queued), Some(chain), Some(me)) = (self.queue.get(&key), &self.chain, &self.me) else {
                break;
            };
            let is_seen = is_seen(queued);
            if is_seen && seen_waits && batch.is_empty() {
                break;
            }
            if self.states[scope as usize].is_moot(&queued.body) {
                continue;
            }
            // `None`: a new epoch is due, or this device is not a member any more.
            let Ok(header) = log.next(chain, scope) else { continue };
            let epoch = header.epoch;
            let secret = || self.secrets.get(&(scope, epoch));
            let of = |purpose| secret().map(|secret| scope_key(secret, scope, epoch, purpose));
            let keys = keys.entry(scope).or_insert_with(|| of(Purpose::Record).zip(of(Purpose::Tag)));
            let Some((key, tag_key)) = keys else { continue };
            let nonce = at.random.take();
            let record = record::encode(self.user, &queued.body);
            let Ok(envelope) = Envelope::seal(header, key, nonce, &me.sign, &record) else { continue };
            let envelope = envelope.encode();
            let pins: Vec<Id> = if let Body::File(file) = &queued.body { [file.blob].into() } else { Vec::new() };
            let full = batch.len() >= MAX_ENVELOPES || pinned + pins.len() > MAX_IDS;
            if full || bytes + envelope.len() > MAX_ENVELOPE_BYTES {
                break;
            }
            (bytes, pinned) = (bytes + envelope.len(), pinned + pins.len());
            log.head = LogHead { seq: log.head.seq + 1, hash: sha256(&envelope) };
            log.chain_seq = chain.head().0;
            seen |= is_seen;
            records.push(number);
            batch.push(Sealed { envelope, tag: record::tag(tag_key, &queued.body), pins });
        }
        if batch.is_empty() {
            return false;
        }
        if seen {
            (self.meta.seen_sent, self.seen_due) = (now, None);
        }
        for (seq, sealed) in (first..).zip(&batch) {
            let (key, value) = (row(ENVELOPE, &[&seq.to_be_bytes()]), Some(encoded(sealed)));
            self.out.changes.push(Change { key, value, class: Class::Lazy });
        }
        self.meta.batch = Some(Batch { first, last: log.head.seq, records });
        self.batch = Some(batch);
        true
    }

    /// Whether "seen" marks by themselves are to wait, and until when if there are any.
    fn seen_waits(&mut self, now: u64) -> bool {
        let due = self.meta.seen_sent.saturating_add(SEEN_PAUSE);
        // The clock may have gone back since.
        let waits = self.meta.seen_sent <= now && now < due && self.meta.leave.is_none();
        let any = self.queue.values().any(|queued| matches!(queued.body, Body::Seen(_)));
        self.seen_due = (waits && any).then_some(due);
        waits
    }

    /// Sends the batch, or first asks for it after a restart.
    pub(super) fn append(&mut self) -> Option<(Job, Ask)> {
        let batch = self.meta.batch.as_ref()?;
        let Some(sealed) = &self.batch else {
            let keys = (batch.first..=batch.last).map(|seq| row(ENVELOPE, &[&seq.to_be_bytes()]));
            return Some((Job::LoadBatch, Ask::Load(keys.collect())));
        };
        let call = self.append_call(self.own_log().head.hash, sealed);
        Some((Job::Append, call))
    }

    fn append_call(&self, prev: [u8; 32], sealed: &[Sealed]) -> Ask {
        let outgoing = |sealed: &Sealed| Outgoing { envelope: sealed.envelope.clone(), tag: sealed.tag };
        Ask::Call(Call::Append(Append {
            author: self.id(),
            prev,
            base: self.others_so_far(),
            envelopes: sealed.iter().map(outgoing).collect(),
            pin: sealed.iter().flat_map(|sealed| sealed.pins.iter().copied()).collect(),
        }))
    }

    pub(super) fn loaded(&mut self, job: Job, result: Option<Vec<u8>>) -> bool {
        let rows = result.and_then(|bytes| decoded::<Vec<Option<Vec<u8>>>>(&bytes).ok());
        let Some(rows) = rows else { return false };
        let sealed = rows.into_iter().map(|row| decoded::<Sealed>(&row?).ok()).collect::<Option<Vec<_>>>();
        match (job, sealed) {
            (Job::LoadBatch, Some(sealed)) => {
                let expected = self.meta.batch.as_ref().map_or(0, |batch| batch.last + 1 - batch.first);
                if sealed.len() as u64 != expected {
                    return false;
                }
                self.batch = Some(sealed);
            }
            (Job::LoadSent(last), Some(sealed)) if !sealed.is_empty() => self.refill = Some((last, sealed)),
            // They are saved together with the number of the batch: the client has lost them.
            _ => self.halt(Stop::LogLost(())),
        }
        true
    }

    pub(super) fn appended(&mut self, now: u64, Appended { last, absent, position }: Appended) -> bool {
        let (Some(batch), Some(sealed)) = (self.meta.batch.clone(), self.batch.take()) else { return false };
        if last < batch.last {
            self.batch = Some(sealed);
            return false;
        }
        self.meta.batch = None;
        self.meta.leave = self.meta.leave.map(|_| now);
        if batch.records.iter().any(|number| self.queue.contains_key(&(true, *number))) {
            self.room = Room::Free;
            self.told.warnings.retain(|warning| !matches!(warning, Warning::NoRoom(_)));
        }
        batch.records.iter().for_each(|number| self.drop_record(*number));
        let id = self.id();
        let chain_seq = sealed.last().and_then(|sealed| Envelope::decode(&sealed.envelope).ok());
        let chain_seq = chain_seq.map_or(0, |envelope| envelope.header.chain.0);
        let own = self.logs.entry(id).or_insert_with(|| Reading::new(id));
        if own.log.head.seq < batch.last {
            let hash = sealed.last().map_or([0; 32], |sealed| sha256(&sealed.envelope));
            own.log.head = LogHead { seq: batch.last, hash };
            own.log.chain_seq = own.log.chain_seq.max(chain_seq);
        }
        own.floor = own.floor.max(batch.last);
        self.changed_logs.insert(id);
        for sealed in &sealed {
            if let Ok(envelope) = Envelope::decode(&sealed.envelope) {
                self.count(now, envelope.header.scope, sealed.envelope.len() as u64);
            }
        }
        let bytes = sealed.iter().map(|sealed| sealed.envelope.len() as u64).sum();
        self.keep_sent(batch.last, Sent { first: batch.first, position, bytes });
        self.files_absent(&absent);
        // More than was sent: another copy of this device writes to the same log.
        if last > batch.last {
            self.synced = false;
        }
        true
    }

    pub(super) fn append_refused(&mut self, now: u64, failure: Failure) {
        let first = self.meta.batch.as_ref().map_or(0, |batch| batch.first);
        match failure {
            Failure::NoRoom(limit) => {
                let only_removals = self.meta.batch.as_ref().is_some_and(|batch| {
                    batch.records.iter().all(|number| self.queue.contains_key(&(false, *number)))
                });
                let until = now.saturating_add(HOUR);
                self.room = if only_removals { Room::Full(until) } else { Room::OnlyRemovals(until) };
                self.warn(Warning::NoRoom(limit));
                self.unseal();
            }
            Failure::LogConflict(next) if next < first => self.log_is_shorter(next.saturating_sub(1)),
            // This device was put back to an earlier state, by a backup of the phone for instance. Read the rest.
            Failure::LogConflict(_) | Failure::Conflict(()) => {
                self.unseal();
                self.synced = false;
                self.lanes[SPACE].fail(now);
            }
            Failure::NeedChain(()) => {
                if let Some(session) = &mut self.session {
                    session.confirmed = false;
                }
                self.lanes[SPACE].fail(now);
            }
            Failure::Invalid(()) | Failure::Refused(()) => {
                self.unseal();
                (self.synced, self.behind) = (false, true);
                self.lanes[SPACE].fail(now);
            }
            _ => self.lanes[SPACE].fail(now),
        }
    }

    /// Takes the numbers back. Only after the server has refused the batch in so many words.
    fn unseal(&mut self) {
        self.batch = None;
        let Some(batch) = self.meta.batch.take() else { return };
        for seq in batch.first..=batch.last {
            self.delete(row(ENVELOPE, &[&seq.to_be_bytes()]), Class::Lazy);
        }
    }

    // ------------------------------------------------------------ what the server may lose

    fn keep_sent(&mut self, last: u64, sent: Sent) {
        self.put(row(SENT, &[&last.to_be_bytes()]), encoded(&sent));
        self.sent.insert(last, sent);
        let mut total: u64 = self.sent.values().map(|sent| sent.bytes).sum();
        while total > MAX_SENT {
            let Some((last, sent)) = self.sent.first_key_value().map(|(last, sent)| (*last, *sent)) else { break };
            total -= sent.bytes;
            self.forget(last, sent);
        }
    }

    pub(super) fn forget_sent(&mut self, safe: impl Fn(&Sent) -> bool) {
        let safe: Vec<_> = self.sent.iter().filter(|(_, sent)| safe(sent)).map(|(l, s)| (*l, *s)).collect();
        safe.into_iter().for_each(|(last, sent)| self.forget(last, sent));
    }

    fn forget(&mut self, last: u64, sent: Sent) {
        self.sent.remove(&last);
        self.delete(row(SENT, &[&last.to_be_bytes()]), Class::Plain);
        for seq in sent.first..=last {
            self.delete(row(ENVELOPE, &[&seq.to_be_bytes()]), Class::Lazy);
        }
    }

    /// The server's copy of this device's log ends before ours.
    fn log_is_shorter(&mut self, end: u64) {
        let floor = self.logs.get(&self.id()).map_or(0, |own| own.floor);
        if end < floor { self.halt(Stop::Rollback(())) } else { self.lost_from = Some(end) }
    }

    pub(super) fn next_refill(&mut self) -> Option<(Job, Ask)> {
        let end = self.lost_from?;
        if end >= self.own_log().head.seq {
            (self.lost_from, self.refill) = (None, None);
            return None;
        }
        // The batch in which the first lost one was sent.
        let batch = self.sent.range(end + 1..).next().map(|(last, sent)| (*last, *sent));
        let Some((last, sent)) = batch.filter(|(_, sent)| sent.first <= end + 1) else {
            self.halt(Stop::LogLost(()));
            return None;
        };
        match &self.refill {
            Some((loaded, sealed)) if *loaded == last => {
                let envelope = |sealed: &Sealed| Envelope::decode(&sealed.envelope).ok();
                let lost = sealed.iter().position(|s| envelope(s).is_some_and(|e| e.header.log_seq > end))?;
                let prev = envelope(&sealed[lost])?.header.prev;
                Some((Job::Refill(last), self.append_call(prev, &sealed[lost..])))
            }
            _ => {
                let keys = (sent.first..=last).map(|seq| row(ENVELOPE, &[&seq.to_be_bytes()]));
                Some((Job::LoadSent(last), Ask::Load(keys.collect())))
            }
        }
    }

    pub(super) fn refilled(&mut self, last: u64, Appended { last: end, absent, position }: Appended) -> bool {
        if end < last {
            return false;
        }
        self.refill = None;
        self.lost_from = Some(end);
        let id = self.id();
        if let Some(own) = self.logs.get_mut(&id) {
            own.floor = own.floor.max(end.min(own.log.head.seq));
            self.changed_logs.insert(id);
        }
        if let Some(sent) = self.sent.get(&last).copied() {
            self.keep_sent(last, Sent { position, ..sent });
        }
        self.files_absent(&absent);
        true
    }

    // ------------------------------------------------------------ from the server

    pub(super) fn wait(&self, wait: u32) -> Ask {
        let chain = self.chain.as_ref().map_or(0, |chain| chain.head().0);
        let starting = self.starting.as_ref().and_then(|starting| starting.logs.as_ref());
        let logs = starting.unwrap_or(&self.logs);
        let since = self.positions(logs);
        Ask::Call(Call::Wait(Wait { since, chain, wait }))
    }

    /// Where the log of a removed device ends for everybody; the greatest number if it is still connected.
    pub(super) fn end_of(&self, device: &Id) -> u64 {
        let device = self.chain.iter().flat_map(Chain::devices).find(|d| d.keys.id == *device);
        device.and_then(|device| device.left.as_ref()).map_or(u64::MAX, |left| left.log.seq)
    }

    /// Moves logs past the envelopes that continue them, and opens those. `closed`: receives the devices of which
    /// nothing more can count. `anew`: into logs that begin somewhere else than ours.
    pub(super) fn read(
        &self,
        logs: &mut BTreeMap<Id, Reading>,
        envelopes: &[Vec<u8>],
        closed: &mut BTreeSet<Id>,
        anew: bool,
    ) -> (Vec<Read>, Option<Halt>) {
        let mut reads = Vec::new();
        let Some(chain) = &self.chain else { return (reads, Some(Halt::NeedChain)) };
        let id = self.id();
        for bytes in envelopes {
            let Ok(envelope) = Envelope::decode(bytes) else {
                return (reads, Some(Halt::Stop(Stop::Damaged(()))));
            };
            let (device, scope, epoch) = (envelope.header.device, envelope.header.scope, envelope.header.epoch);
            // Whether the server has a batch is found out by sending it again, not here.
            let is_new = envelope.header.log_seq > self.own_log().head.seq;
            if device == id && self.meta.batch.is_some() && is_new {
                continue;
            }
            if !anew && self.is_forked(&device) {
                closed.insert(device);
                continue;
            }
            let reading = logs.entry(device).or_insert_with(|| Reading::new(device));
            let mut log = reading.log.clone();
            let halt = match log.accept(chain, &envelope) {
                Ok(Accepted::Known) => continue,
                Ok(Accepted::New) => None,
                Err(envelope::Error::NeedChain) => Some(Halt::NeedChain),
                Err(envelope::Error::Gap) => Some(Halt::Gap),
                Err(envelope::Error::Fork) => Some(Halt::Stop(Stop::LogFork(device))),
                // Written after the device was removed, or before but not seen by whoever removed it.
                Err(envelope::Error::Author(chain::Error::Unauthorized)) => {
                    // Whoever has removed it named an end that its log does not have.
                    if envelope.header.log_seq <= self.end_of(&device) {
                        closed.insert(device);
                    }
                    continue;
                }
                Err(_) => Some(Halt::Stop(Stop::Damaged(()))),
            };
            if halt.is_some() {
                return (reads, halt);
            }
            let contents = match self.secrets.get(&(scope, epoch)) {
                None if !chain.is_member(&id, scope) => Contents::Nothing,
                None => Contents::Unreadable,
                Some(secret) => match envelope.open(&scope_key(secret, scope, epoch, Purpose::Record)) {
                    Ok(bytes) => match record::decode(self.user, &bytes) {
                        Ok(body) => Contents::Record(Box::new(body)),
                        Err(record::Error::Unknown) => Contents::Unknown(bytes.to_vec()),
                        Err(record::Error::Malformed) => Contents::Nothing,
                    },
                    Err(_) => Contents::Nothing,
                },
            };
            reading.log = log;
            reads.push(Read { scope, header: envelope.header, size: bytes.len() as u64, contents });
        }
        (reads, None)
    }

    /// `false`: ask again later.
    pub(super) fn take_news(&mut self, now: u64, news: News) -> bool {
        let Some(chain) = &self.chain else { return false };
        // The envelopes may depend on links that are not here yet: they are asked for again after them.
        if chain.compare(news.head.seq, &news.head.hash) != Comparison::Same {
            self.synced = false;
            return self.compare_head(news.head, true);
        }
        let mut starting = self.starting.take();
        let mut logs = match starting.as_mut().and_then(|starting| starting.logs.take()) {
            Some(logs) => logs,
            None => core::mem::take(&mut self.logs),
        };
        let mut closed = BTreeSet::new();
        let (reads, halt) = self.read(&mut logs, &news.envelopes, &mut closed, starting.is_some());
        let nothing_new = reads.is_empty() && closed.is_subset(&self.closed);
        self.closed.extend(closed);
        self.take_ends(&news.ends);
        let halt = halt.map(|halt| match halt {
            Halt::Stop(Stop::LogFork(log)) => self.fork_of(starting.as_ref(), &logs, log),
            halt => halt,
        });
        let ends = self.check_ends(&mut logs, starting.as_ref(), &news, reads.is_empty(), halt.is_none());
        match &mut starting {
            Some(starting) => starting.logs = Some(logs),
            None => self.logs = logs,
        }
        self.starting = starting;
        // A server that has nothing new to say but does not wait would be asked again and again.
        let waited = now.saturating_sub(self.listening_since) >= SHORTEST_WAIT || !self.synced;
        let progress = !nothing_new || (news.envelopes.is_empty() && news.complete && waited);
        let (halt, honest) = match (halt, ends) {
            (None, Err(halt)) => (Some(halt), true),
            (halt, ends) => (halt, ends.unwrap_or(true)),
        };
        if let Some(Halt::Untrue(blobs)) = halt {
            // None of it has been merged yet: takes earlier ones.
            self.snapshots_untrue(blobs);
            return false;
        }
        for read in reads {
            match &mut self.starting {
                Some(starting) => starting.aside.push(read),
                None => {
                    self.changed_logs.insert(read.header.device);
                    self.apply(now, read);
                }
            }
        }
        match halt {
            None | Some(Halt::Untrue(_)) => {}
            Some(Halt::NeedChain) => {
                self.behind = true;
                return false;
            }
            Some(Halt::Gap) => return false,
            Some(Halt::Stop(stop)) => {
                self.halt(stop);
                return true;
            }
        }
        if news.complete {
            if self.starting.is_some() {
                self.confirm_snapshots(now);
            }
            if self.starting.is_none() {
                (self.links_first, self.heard) = (false, now);
                self.compare_reports(now);
                self.check_left_out();
                if !core::mem::replace(&mut self.synced, true) {
                    self.event(Event::Synced(()));
                }
            }
        }
        // If the server keeps something back, asking again at once will not help.
        progress && honest
    }

    /// An envelope does not continue what was read before: by this device, or by the word of a snapshot.
    fn fork_of(&self, starting: Option<&Starting>, logs: &BTreeMap<Id, Reading>, log: Id) -> Halt {
        let head = logs.get(&log).map(|reading| reading.log.head).unwrap_or_default();
        let untrue = self.claimed(starting, &log, &head);
        if untrue.is_empty() { Halt::Stop(Stop::LogFork(log)) } else { Halt::Untrue(untrue) }
    }

    /// The server says where every log ends: nothing that was there may be missing, and nothing may be kept back.
    fn check_ends(
        &mut self,
        logs: &mut BTreeMap<Id, Reading>,
        starting: Option<&Starting>,
        news: &News,
        nothing_new: bool,
        whole: bool,
    ) -> Result<bool, Halt> {
        let id = self.id();
        let known = |id: &Id| self.chain.iter().flat_map(Chain::devices).any(|device| device.keys.id == *id);
        for end in news.ends.iter().filter(|end| known(&end.device)) {
            logs.entry(end.device).or_insert_with(|| Reading::new(end.device));
        }
        let mut withheld = Vec::new();
        for (device, reading) in logs {
            let end = news.ends.iter().find(|end| end.device == *device);
            let (mut last, hash) = end.map_or((0, [0; 32]), |end| (end.last, end.hash));
            // What a removed device wrote behind the end named at its removal counts for nobody.
            let end = self.end_of(device);
            last = last.min(end);
            if self.closed.contains(device) || (starting.is_none() && self.is_forked(device)) {
                continue;
            }
            if last < reading.floor.min(end) {
                return Err(Halt::Stop(Stop::Rollback(())));
            }
            let head = reading.log.head;
            let other = last == head.seq && last < end && hash != head.hash;
            if other || last < head.seq.min(end) {
                let untrue = self.claimed(starting, device, &head);
                if !untrue.is_empty() {
                    return Err(Halt::Untrue(untrue));
                }
            }
            if other {
                return Err(Halt::Stop(Stop::LogFork(*device)));
            }
            let floor = last.min(head.seq);
            if floor > reading.floor {
                reading.floor = floor;
                self.changed_logs.insert(*device);
            }
            if *device == id {
                self.lost_from = (last < head.seq).then_some(last);
            } else if last > head.seq && news.complete && whole && nothing_new {
                withheld.push(*device);
            }
        }
        let whole = withheld.is_empty();
        withheld.into_iter().for_each(|device| self.warn(Warning::Withheld(device)));
        Ok(whole)
    }

    /// Merges what an envelope carried.
    pub(super) fn apply(&mut self, now: u64, Read { scope, header, size, contents }: Read) {
        self.count(now, scope, size);
        match contents {
            Contents::Nothing => {}
            Contents::Unreadable => {
                self.note_hole(scope, header.device, header.log_seq);
                // Of the newest epoch: see `check_left_out`.
                let newest = self.chain.as_ref().is_some_and(|chain| header.epoch + 1 >= chain.next_epoch(scope));
                if scope == Scope::Main && !newest {
                    self.warn(Warning::Unreadable(header.device));
                }
            }
            Contents::Unknown(record) => {
                self.states[scope as usize].keep(header.device, record);
                self.warn(Warning::NotUnderstood(header.device));
            }
            Contents::Record(body) => {
                if let Body::Snapshot(announcement) = &*body {
                    let (author, seq) = (header.device, header.log_seq);
                    let announcement = announcement.clone();
                    self.note_announced(now, Announced { scope, author, seq, announcement, at: now });
                    let fresh = self.fresh(now, scope);
                    (fresh.records, fresh.bytes, fresh.at) = (0, 0, now);
                }
                if header.device != self.id() {
                    let blobs = self.states[scope as usize].blobs_at_risk(&body);
                    self.keep_blobs(now, blobs);
                }
                self.note_terms(now, &body);
                if let (Body::Broken(Broken { blobs }), true) = (&*body, header.device != self.id()) {
                    self.meta.broken.extend(blobs);
                }
                self.states[scope as usize].apply(header.device, *body, now / 1000);
            }
        }
    }

    /// Forgets those the server has not got any more. It keeps the newest, the last one that is older than a week,
    /// however many follow, and the next to become as old.
    fn note_announced(&mut self, now: u64, new: Announced) {
        let known = &mut self.meta.announced;
        known.retain(|known| (known.author, known.seq) != (new.author, new.seq));
        let of_scope = |known: &[Announced]| -> Vec<usize> {
            let places = known.iter().enumerate();
            places.filter(|(_, known)| known.scope == new.scope).map(|(place, _)| place).collect()
        };
        while let [first, second, ..] = of_scope(known)[..] {
            if known[second].at.saturating_add(KEPT + DAY) > now {
                break;
            }
            known.remove(first);
        }
        if let Some([.., last]) = of_scope(known).get(MAX_ANNOUNCED - 1..) {
            known.remove(*last);
        }
        known.push(new);
    }

    /// Before how long copies are kept on the server changes: what snapshots may have left out until now, or may while
    /// others have not heard of a later change.
    fn note_terms(&mut self, now: u64, body: &Body) {
        let Body::Change(record::Change { key: SettingKey::Server(record::Server::KeepCopies), value, .. }) = body
        else {
            return;
        };
        self.raise_left_out(self.states[Scope::Main as usize].terms(now / 1000).copies);
        if let Value::Number(days @ 1..) = value {
            let from = now.saturating_sub(u64::from(*days) * DAY) / 1000;
            self.raise_left_out(u32::try_from(from).unwrap_or(u32::MAX));
        }
    }

    /// Counts a record towards the next snapshot.
    fn count(&mut self, now: u64, scope: Scope, bytes: u64) {
        let fresh = self.fresh(now, scope);
        fresh.records += 1;
        fresh.bytes += bytes;
    }

    pub(super) fn fresh(&mut self, now: u64, scope: Scope) -> &mut Fresh {
        let index = self.meta.fresh.iter().position(|fresh| fresh.scope == scope);
        let index = index.unwrap_or_else(|| {
            self.meta.fresh.push(Fresh { scope, records: 0, bytes: 0, at: now });
            self.meta.fresh.len() - 1
        });
        &mut self.meta.fresh[index]
    }

    pub(super) fn next_confirm_read(&self, now: u64) -> Option<(Job, Ask)> {
        let sum = self.others_so_far().iter().map(|position| position.seq).sum::<u64>();
        let (last, confirmed) = self.confirmed;
        let due = now.saturating_sub(last) >= CONFIRM_PAUSE || sum.saturating_sub(confirmed) >= CONFIRM_COUNT;
        let call = || Ask::Call(Call::ConfirmRead(self.read_so_far()));
        (sum != confirmed && due).then(|| (Job::ConfirmRead(sum), call()))
    }

    // ------------------------------------------------------------ once a day

    pub(super) fn is_daily_due(&self, now: u64) -> bool {
        self.meta.reported.saturating_add(DAY) <= now
    }

    pub(super) fn daily(&mut self, now: u64) {
        self.meta.reported = now;
        let Some(chain) = &self.chain else { return };
        let connected = |id: &Id| chain.devices().iter().any(|d| d.keys.id == *id && d.left.is_none());
        let logs = self.logs.iter().filter(|(id, reading)| reading.log.head.seq > 0 && connected(id));
        let reached = |(id, reading): (&Id, &Reading)| {
            let LogHead { seq, hash } = reading.log.head;
            Reached { device: *id, seq, hash }
        };
        let report = Report {
            at: u32::try_from(now / 1000).unwrap_or(u32::MAX),
            understands: UNDERSTANDS,
            reached: logs.map(reached).collect(),
            held: self.meta.held.clone(),
        };
        self.write(now, Scope::Main, Body::Report(report));
        self.thin_marks(now);
        // What does not count may be a term or an erasure as well.
        if self.must_rebuild() || !self.meta.distrust.is_empty() {
            return;
        }
        // What has been taken back in this very call is not hidden any more.
        self.note_all_erased(now);
        self.delete_for_good(now);
        let terms = self.terms(now);
        let surplus: BTreeSet<Id> = self.states.iter().flat_map(State::surplus_blobs).collect();
        let surplus = self.old_surplus(now, &surplus);
        for scope in Scope::ALL {
            let state = &self.states[scope as usize];
            let mut old = state.expired_blobs(terms);
            let here = state.surplus_blobs();
            old.extend(surplus.iter().filter(|blob| here.contains(*blob)));
            let old: Vec<Id> = old.into_iter().collect();
            let member = self.chain.as_ref().is_some_and(|chain| chain.is_member(&self.id(), scope));
            if !old.is_empty() && member {
                for piece in split(Body::Evict(Evict { blobs: old.clone() })) {
                    self.write(now, scope, piece);
                }
                old.into_iter().for_each(|blob| self.delete_blob(blob));
            }
        }
    }

    // ------------------------------------------------------------ to the client

    /// Hands out what has changed in a state, as rows and as events.
    pub(super) fn save_state(&mut self, now: u64, scope: Scope) {
        let touched = self.states[scope as usize].take_touched();
        for slot in &touched {
            let entries = self.states[scope as usize].stored(slot);
            self.note_erased(now, scope, slot);
            let key = row(STATE, &[&[scope as u8], &encoded(slot)]);
            match entries.is_empty() {
                true => self.delete(key, Class::Plain),
                false => self.put(key, encoded(&entries)),
            }
        }
        // A file may have come before its message: now there is something to show it with.
        let state = &self.states[scope as usize];
        let target = |slot: &Slot| match slot {
            Slot::Item(key) => Some(Target::Copy(*key)),
            Slot::Version(key) => Some(Target::Version(*key)),
            _ => None,
        };
        let files = touched.iter().filter_map(target).filter(|target| state.file_of(target).is_some());
        let shown: BTreeSet<Slot> = files.map(Slot::Files).chain(touched.iter().cloned()).collect();
        let events = self.events_of(scope, shown.iter());
        let local = self.local.take_if(|local| local.scope == scope).map(Event::Merged);
        // The client knows what it has just said.
        self.out.events.extend(events.into_iter().filter(|event| Some(event) != local.as_ref()));
    }

    fn events_of<'a>(&self, scope: Scope, slots: impl Iterator<Item = &'a Slot>) -> Vec<Event> {
        let state = &self.states[scope as usize];
        let merged = |body| Event::Merged(Merged { scope, body });
        let mut events = Vec::new();
        let (mut hidden, mut erased) = (Vec::new(), Vec::new());
        let mut media = BTreeSet::new();
        for slot in slots {
            media.extend(state.erased_with(slot).map(|(key, _)| key));
            let entries = state.stored(slot);
            let mut bodies = entries.into_iter().filter_map(|entry| entry.record());
            match slot {
                Slot::Dead(_) | Slot::DeadVersion(_) => {
                    let kept = self.hidden.contains_key(&(scope, slot.clone(), ALWAYS));
                    let erased = if kept { &mut hidden } else { &mut erased };
                    erased.extend(bodies.next().map(|_| (slot, ALWAYS)));
                }
                Slot::DeadMedia(key) => media.extend([*key]),
                Slot::Item(key) => match (bodies.next(), state.item(key)) {
                    (Some(body), Some(_)) => events.push(merged(body)),
                    (Some(_), None) => events.push(Event::Hidden(*key)),
                    // Told as erased.
                    (None, _) => {}
                },
                Slot::Files(target) => match state.file_of(target) {
                    Some((file, true)) => events.push(merged(Body::File(file.clone()))),
                    Some((file, false)) => {
                        events.push(merged(Body::Evict(Evict { blobs: [file.blob].into() })));
                    }
                    None => {}
                },
                Slot::Setting(key) => {
                    let value = state.setting(key).cloned();
                    let setting = value.map(|value| Setting { key: key.clone(), value });
                    events.extend(setting.map(Event::Setting));
                }
                Slot::Report(device) => {
                    let report = state.report(device).cloned();
                    events.extend(report.map(|report| Event::Reported(Reported { device: *device, report })));
                }
                // What an erasure by time has hit is told by itself.
                Slot::ErasedUntil(_)
                | Slot::VersionsErasedUntil(_)
                | Slot::MediaErasedUntil(_)
                | Slot::Cleared(_)
                | Slot::Waiting(_)
                | Slot::Dated(_)
                | Slot::Unknown(_) => {}
                Slot::Seen(_) | Slot::Version(_) | Slot::Evicted(_) => events.extend(bodies.map(merged)),
            }
        }
        let kept = |body| Event::Erased(Merged { scope, body });
        let first = erasures(hidden).into_iter().map(kept).chain(erasures(erased).into_iter().map(merged));
        // The client compares when each copy and version was saved, so it has to have been told that before.
        let [hidden, erased] = self
            .media_erased(scope, media)
            .map(|media| erasures(media.iter().map(|(slot, until)| (slot, *until))));
        let last = hidden.into_iter().map(kept).chain(erased.into_iter().map(merged));
        first.chain(events).chain(last).collect()
    }

    pub(super) fn show(&mut self, after: Option<Vec<u8>>) -> Result<(), Error> {
        let after: Option<Shown> = after.map(|bytes| decoded(&bytes)).transpose()?;
        let (scope, after) = match after {
            None => (Scope::Main, None),
            Some(Shown::Main(slot)) => (Scope::Main, Some(slot)),
            Some(Shown::Sensitive(slot)) => (Scope::Sensitive, Some(slot)),
        };
        let page = self.page(scope, after.as_ref());
        let events = self.events_of(scope, page.iter());
        self.out.events.extend(events);
        let next = match (page.into_iter().next_back(), scope) {
            (Some(slot), Scope::Main) => Some(Shown::Main(slot)),
            (Some(slot), Scope::Sensitive) => Some(Shown::Sensitive(slot)),
            // Before every slot of the next scope there is none to name, so it comes with this page.
            (None, Scope::Main) => return self.show_sensitive(),
            (None, Scope::Sensitive) => None,
        };
        self.event(Event::Shown(next.map(|next| encoded(&next))));
        Ok(())
    }

    fn page(&self, scope: Scope, after: Option<&Slot>) -> Vec<Slot> {
        self.states[scope as usize].slots().filter(|slot| Some(slot) > after).take(PAGE).collect()
    }

    fn show_sensitive(&mut self) -> Result<(), Error> {
        let page = self.page(Scope::Sensitive, None);
        let events = self.events_of(Scope::Sensitive, page.iter());
        self.out.events.extend(events);
        let next = page.into_iter().next_back().map(|slot| encoded(&Shown::Sensitive(slot)));
        self.event(Event::Shown(next));
        Ok(())
    }

    pub(super) fn stored_blobs(&self) -> BTreeSet<Id> {
        self.states.iter().flat_map(State::stored_blobs).collect()
    }

    /// Also those whose place another upload has taken: they go with an `Evict` a week later.
    pub(super) fn needed_blobs(&self) -> BTreeSet<Id> {
        let surplus = self.states.iter().flat_map(State::surplus_blobs);
        self.stored_blobs().into_iter().chain(surplus).collect()
    }

    /// The scope and the message of a file on the server.
    pub(super) fn files_named(&self, blobs: &BTreeSet<Id>) -> Vec<Merged> {
        let mut found = Vec::new();
        for scope in Scope::ALL {
            let files = self.states[scope as usize].stored_files().filter(|file| blobs.contains(&file.blob));
            found.extend(files.map(|file| Merged { scope, body: Body::File(file.clone()) }));
        }
        found
    }
}
