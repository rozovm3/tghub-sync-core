//! Merging (specification, 4.4 and 4.6): devices that have received the same records, in whatever order and however
//! many times, hold the same state.
//!
//! It works because everything here only grows: the earliest time a copy was saved goes down, flags are added, the
//! fuller snapshot replaces the poorer, what is erased stays erased. Each rule looks at the joined state, never at the
//! order in which it came about.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;
use core::cmp::Reverse;

use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{Chain, Device, Id, Left, LogHead};
use crate::codec::{Codec, structure, variants};
use crate::crypto::sha256;
use crate::envelope::{Log, MAX_RECORD};
use crate::record::{Error as RecordError, *};

/// Deletions that my own clearing of a chat causes reach other devices up to this long before its recorded time, and
/// the clocks of the two may differ as much.
const CLEAR_SLACK: u32 = 2 * 60;
const DAY: u64 = 24 * 60 * 60;
/// How many days of reports are kept, back from the last one of each device: see [`State::reached_by`].
const REPORTS: u32 = 30;

/// Most ids in one record of [`State::entries`].
const GROUP: usize = 1024;

structure! {
    /// `through`: only in what still waits. The devices whose snapshots it has come through, so that their word is all
    /// there is for its author; none if it was read in the log of its author.
    Authored { author: Id, through: Vec<Id>, body: Body, }
}

structure! {
    /// Kinds of media other devices have reported for a copy, besides the one in its content.
    Kinds { key: MsgKey, kinds: Vec<MediaKind>, }
}

structure! {
    /// How late a device may not have left for all that has been merged on its word to count, see [`State::follow`].
    Dated { author: Id, at: u64, }
}

structure! {
    /// A record this version does not know, as it was in its envelope. `through` as in [`Authored`].
    Kept { author: Id, through: Vec<Id>, record: Vec<u8>, }
}

variants! {
    /// A part of a state. The author is left out where merging does not look at it.
    Entry { Record(Body) = 0, Authored(Authored) = 1, Kinds(Kinds) = 2, Dated(Dated) = 3, Unknown(Kept) = 4, }
}

impl Entry {
    pub(crate) fn record(self) -> Option<Body> {
        match self {
            Self::Record(body) | Self::Authored(Authored { body, .. }) => Some(body),
            Self::Kinds(_) | Self::Dated(_) | Self::Unknown(_) => None,
        }
    }

    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Record(body) => {
                body.valid() && !matches!(body, Body::Change(_) | Body::Report(_) | Body::Snapshot(_))
            }
            Self::Authored(Authored { through, body, .. }) => {
                body.valid() && !matches!(body, Body::Snapshot(_)) && through.is_sorted_by(|a, b| a < b)
            }
            Self::Kinds(kinds) => !kinds.kinds.is_empty() && kinds.kinds.is_sorted_by(|a, b| a < b),
            Self::Dated(dated) => dated.at > 0,
            Self::Unknown(kept) => kept.record.len() <= MAX_RECORD && kept.through.is_sorted_by(|a, b| a < b),
        }
    }

    /// The latest moment in it.
    pub(crate) fn latest(&self) -> u64 {
        match self {
            Self::Record(body) | Self::Authored(Authored { body, .. }) => body.latest(),
            Self::Dated(dated) => dated.at,
            Self::Kinds(kinds) => kinds.key.date.into(),
            Self::Unknown(_) => 0,
        }
    }

    /// How late whoever vouches for it may not have left, as [`Body::reach`], if it is merged at `now`.
    pub(crate) fn reach(&self, now: u64) -> u64 {
        match self {
            Self::Record(body) => body.reach(),
            Self::Authored(Authored { body, .. }) => body.clone().split(now).0.map_or(0, |body| body.reach()),
            Self::Kinds(kinds) => kinds.key.date.into(),
            // What they are about stands for itself.
            Self::Dated(_) | Self::Unknown(_) => 0,
        }
    }
}

structure! {
    #[derive(Copy)]
    Kinded { peer: Peer, kind: MediaKind, }
}

structure! {
    #[derive(Copy)]
    ClearedAt { peer: Peer, at: u32, last: MsgId, }
}

structure! {
    /// By when it is due and the hash of the entry.
    #[derive(Copy)]
    Awaited { at: u64, hash: [u8; 32], }
}

structure! {
    #[derive(Copy)]
    SeenIn { peer: Peer, root: Option<u32>, }
}

variants! {
    /// One value of a state that changes by itself, for saving a state piece by piece: [`State::stored`]. What is erased
    /// comes first, as in [`State::entries`].
    Slot {
        Dead(MsgKey) = 0,
        ErasedUntil(Peer) = 1,
        DeadVersion(VersionKey) = 2,
        VersionsErasedUntil(Peer) = 3,
        DeadMedia(MsgKey) = 4,
        MediaErasedUntil(Kinded) = 5,
        Cleared(ClearedAt) = 6,
        Seen(SeenIn) = 7,
        Item(MsgKey) = 8,
        Version(VersionKey) = 9,
        Files(Target) = 10,
        Evicted(Id) = 11,
        Setting(SettingKey) = 12,
        Report(Id) = 13,
        Waiting(Awaited) = 14,
        Dated(Id) = 15,
        /// By the hash of the entry.
        Unknown([u8; 32]) = 16,
    }
}

/// The time of an erasure of media that has none: whatever is saved, also later.
pub(crate) const ALWAYS: u32 = u32::MAX;

/// Media of these messages, saved up to a moment.
pub(crate) fn erased_media(peer: Peer, ids: Vec<MsgId>, until: u32) -> Body {
    Body::EraseMedia(EraseMedia { peer, ids, kinds: Vec::new(), until: (until != ALWAYS).then_some(until) })
}

/// Joins neighbours with the same chat, [`GROUP`] at most.
fn grouped<K: PartialEq, T>(items: impl Iterator<Item = (K, T)>) -> impl Iterator<Item = (K, Vec<T>)> {
    let mut items = items.peekable();
    core::iter::from_fn(move || {
        let (peer, first) = items.next()?;
        let mut group = Vec::from([first]);
        while group.len() < GROUP {
            let Some((_, item)) = items.next_if(|(next, _)| *next == peer) else { break };
            group.push(item);
        }
        Some((peer, group))
    })
}

/// Of several files for the same message the one of the highest rank counts.
pub(crate) fn rank(file: &File) -> (u64, Reverse<Id>) {
    (file.size, Reverse(file.blob))
}

/// All copies of one message joined.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// The earliest time any device saved it.
    pub captured: u32,
    pub flags: u32,
    /// Every kind of media a device has reported for it: clients classify some files differently.
    kinds: BTreeSet<MediaKind>,
    pub content: Content,
}

impl Item {
    fn entries(&self, key: &MsgKey) -> Vec<Entry> {
        let Item { captured, flags, content, .. } = self.clone();
        let own = content.media.as_ref().map(|media| media.kind);
        let kinds: Vec<_> = self.kinds.iter().copied().filter(|kind| Some(*kind) != own).collect();
        let kinds = (!kinds.is_empty()).then_some(Entry::Kinds(Kinds { key: *key, kinds }));
        let copy = Body::Copy(Copy { key: *key, captured, flags, content });
        [Some(Entry::Record(copy)), kinds].into_iter().flatten().collect()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Register {
    /// The last change by every device.
    values: BTreeMap<Id, (Stamp, Value)>,
    /// For every device, the last change of it that somebody has replaced.
    seen: BTreeMap<Id, Stamp>,
}

impl Register {
    /// Whether anything has changed.
    fn add(&mut self, device: Id, change: &Change) -> bool {
        let mut changed = false;
        // No device gives two changes one stamp; if it does, all others still agree on one of them.
        let new = (change.stamp, change.value.clone());
        if self.values.get(&device).is_none_or(|known| new > *known) {
            self.values.insert(device, new);
            changed = true;
        }
        for seen in &change.seen {
            let known = self.seen.entry(seen.device).or_default();
            changed |= seen.stamp > *known;
            *known = seen.stamp.max(*known);
        }
        changed
    }

    /// Changes that make up the register. All that has been seen goes with the latest of them: whoever saw a change
    /// made a later one, so this is a valid record.
    fn changes(&self, key: &SettingKey) -> impl Iterator<Item = Entry> {
        let latest = self.values.iter().max_by_key(|(device, (stamp, _))| (*stamp, **device)).map(|(id, _)| *id);
        self.values.iter().map(move |(author, (stamp, value))| {
            let all = self.seen.iter().filter(|_| latest == Some(*author));
            let seen = all.map(|(device, stamp)| SeenChange { device: *device, stamp: *stamp }).collect();
            let change = Change { key: key.clone(), value: value.clone(), stamp: *stamp, seen };
            Entry::Authored(Authored { author: *author, through: Vec::new(), body: Body::Change(change) })
        })
    }

    /// Of the changes nobody has replaced, the most private one, or the last where privacy does not matter.
    fn value(&self, key: &SettingKey) -> Option<&Value> {
        let current = self
            .values
            .iter()
            .filter(|(device, (stamp, _))| self.seen.get(*device).is_none_or(|seen| stamp > seen));
        current.max_by_key(|(device, (stamp, value))| (key.privacy(value), *stamp, **device)).map(|(_, v)| &v.1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// It, or what of it is not in the future.
    Applied,
    /// All of it is dated in the future: kept aside until [`State::advance`] reaches its time.
    Waits,
    /// All of it is dated after its author had left: of no effect, see [`State::follow`].
    Void,
}

/// What still waits, or is not known yet: from whom, and [`Authored::through`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct Claim<T> {
    author: Id,
    through: Vec<Id>,
    record: T,
}

/// Keeps it, the shortest way it has come if it is there already. Whether anything has changed.
fn hold<K: Ord, T>(map: &mut BTreeMap<K, Claim<T>>, key: K, new: Claim<T>) -> bool {
    let rank = |held: &Claim<T>| (held.through.len(), held.through.clone());
    if map.get(&key).is_some_and(|known| rank(known) <= rank(&new)) {
        return false;
    }
    map.insert(key, new);
    true
}

/// Whether what is erased up to a moment includes something saved at `captured` that has existed since `since`.
fn reaches(until: Option<&u32>, captured: u32, since: u32) -> bool {
    until.is_some_and(|until| captured.max(since) <= *until)
}

/// Moments, in seconds, by the [`Server`] settings: what was saved before them is to leave the server. The settings are
/// in the scope `Main` and hold for the others as well. The default: nothing leaves.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Terms {
    /// Of copies with their versions.
    pub copies: u32,
    pub media: u32,
}

/// Everything synchronised in one scope of one account.
#[derive(Debug, Clone, Default)]
pub struct State {
    items: BTreeMap<MsgKey, Item>,
    versions: BTreeMap<VersionKey, Version>,
    /// Erased for ever. A message deleted in Telegram is not deleted again, nor can the same version return, so nothing
    /// new is ever lost to these.
    dead: BTreeSet<MsgKey>,
    dead_versions: BTreeSet<VersionKey>,
    /// Media of a message saved up to this moment, or [`ALWAYS`]. The latest counts.
    dead_media: BTreeMap<MsgKey, u32>,
    erased_until: BTreeMap<Peer, u32>,
    versions_erased_until: BTreeMap<Peer, u32>,
    media_erased_until: BTreeMap<(Peer, MediaKind), u32>,
    cleared: BTreeSet<ClearedAt>,
    /// Uploads of each target, usually one: devices that were apart may have uploaded the same twice.
    files: BTreeMap<Target, BTreeMap<Id, File>>,
    evicted: BTreeSet<Id>,
    /// The last report of each of the last [`REPORTS`] days, by the day.
    reports: BTreeMap<Id, BTreeMap<u32, Report>>,
    seen: BTreeMap<(Peer, Option<u32>), MsgId>,
    settings: BTreeMap<SettingKey, Register>,
    /// By when it is due, and the hash.
    waiting: BTreeMap<(u64, [u8; 32]), Claim<Body>>,
    /// By the hash.
    unknown: BTreeMap<[u8; 32], Claim<Vec<u8>>>,
    /// The greatest [`Body::reach`] of what has changed something here on the word of every device.
    dates: BTreeMap<Id, u64>,
    /// When the devices that have left did so. From the chain, not saved with the state.
    left: BTreeMap<Id, u64>,
    /// The latest stamp met: a change made here is dated after it.
    clock: Stamp,
    /// What has changed since [`State::take_touched`].
    touched: BTreeSet<Slot>,
}

/// What is merged, without the clock, the dates of the authors, and what still waits or is not known.
impl PartialEq for State {
    fn eq(&self, other: &Self) -> bool {
        self.items == other.items
            && self.versions == other.versions
            && self.dead == other.dead
            && self.dead_versions == other.dead_versions
            && self.dead_media == other.dead_media
            && self.erased_until == other.erased_until
            && self.versions_erased_until == other.versions_erased_until
            && self.media_erased_until == other.media_erased_until
            && self.cleared == other.cleared
            && self.files == other.files
            && self.evicted == other.evicted
            && self.reports == other.reports
            && self.seen == other.seen
            && self.settings == other.settings
    }
}

/// Whether the value has grown.
fn raise<K: Ord, V: Ord>(map: &mut BTreeMap<K, V>, key: K, value: V) -> bool {
    match map.get_mut(&key) {
        Some(known) if *known >= value => false,
        Some(known) => {
            *known = value;
            true
        }
        None => {
            map.insert(key, value);
            true
        }
    }
}

fn authored(author: &Id, report: &Report) -> Entry {
    Entry::Authored(Authored { author: *author, through: Vec::new(), body: Body::Report(report.clone()) })
}

fn waits(held: Claim<Body>) -> Entry {
    Entry::Authored(Authored { author: held.author, through: held.through, body: held.record })
}

fn kept(held: Claim<Vec<u8>>) -> Entry {
    Entry::Unknown(Kept { author: held.author, through: held.through, record: held.record })
}

fn entry_hash(author: &Id, record: &impl Codec) -> [u8; 32] {
    let mut w = Writer::new();
    author.write(&mut w);
    record.write(&mut w);
    sha256(&w.finish())
}

/// When a device left, in seconds.
fn left_at(left: &Left) -> u64 {
    left.at / 1000
}

/// Whether a copy was made only because I cleared the chat myself: of a message that was there, and not saved before.
fn hides(ClearedAt { at, last, .. }: &ClearedAt, message: MsgId, captured: u32) -> bool {
    message.id <= last.id
        && message.date <= last.date.min(at.saturating_add(CLEAR_SLACK))
        && captured >= at.saturating_sub(CLEAR_SLACK)
}

impl State {
    /// Merges a record of `author`, the device whose envelope carried it. `now` is Telegram's time in seconds.
    pub fn apply(&mut self, author: Id, body: Body, now: u64) -> Outcome {
        self.admit(Claim { author, through: Vec::new(), record: body }, now)
    }

    fn admit(&mut self, held: Claim<Body>, now: u64) -> Outcome {
        let Claim { author, through, record: body } = held;
        let left = |device: &Id| self.left.get(device).copied();
        let Some(body) = (match left(&author) {
            Some(last) => body.until_left(last),
            None => Some(body),
        }) else {
            return Outcome::Void;
        };
        // Whoever vouches for it cannot have had it. If it is genuine all the same, others have it from its author.
        let reach = body.reach();
        let doubted: Vec<_> =
            through.iter().filter(|device| left(device).is_some_and(|last| reach > last)).copied().collect();
        if !doubted.is_empty() {
            doubted.into_iter().for_each(|device| self.date(device, reach));
            return Outcome::Void;
        }
        let (present, later) = body.split(now);
        if let Some(body) = later {
            let (at, hash) = (body.due(), entry_hash(&author, &body));
            let held = Claim { author, through: through.clone(), record: body };
            if hold(&mut self.waiting, (at, hash), held) {
                self.touched.insert(Slot::Waiting(Awaited { at, hash }));
            }
        }
        let Some(body) = present else { return Outcome::Waits };
        let reach = body.reach();
        let before = core::mem::take(&mut self.touched);
        self.put(author, body);
        // What changes nothing here would change nothing either if its author turned out to have left before.
        if !self.touched.is_empty() {
            through.into_iter().chain([author]).for_each(|device| self.date(device, reach));
        }
        // There may be far more of the earlier ones.
        let new = core::mem::replace(&mut self.touched, before);
        self.touched.extend(new);
        Outcome::Applied
    }

    fn date(&mut self, author: Id, at: u64) {
        if at > self.dates.get(&author).copied().unwrap_or(0) {
            self.dates.insert(author, at);
            self.touched.insert(Slot::Dated(author));
        }
    }

    /// Takes over from the chain which devices have left. Call it whenever the chain has changed, and once for a state
    /// made of its saved pieces. `now` as in [`State::apply`].
    ///
    /// Of a device that has left nothing counts for a message dated after that, to the second, since Telegram gives
    /// these dates. Times of its own that erase, hide or replace something hold up to the moment it left; others may be
    /// a day later, as its clock may have been ahead. This applies to what waited as well. What has been merged already
    /// stays, and [`State::must_rebuild`] tells.
    pub fn follow(&mut self, chain: &Chain, now: u64) {
        let devices = chain.devices().iter();
        self.left = devices.filter_map(|device| Some((device.keys.id, left_at(device.left.as_ref()?)))).collect();
        let concerned = |held: &Claim<Body>| {
            let reach = held.record.reach();
            let mut named = held.through.iter().chain([&held.author]);
            named.any(|device| self.left.get(device).is_some_and(|last| reach > *last))
        };
        let concerned: Vec<_> =
            self.waiting.iter().filter(|(_, held)| concerned(held)).map(|(key, _)| *key).collect();
        for (at, hash) in concerned {
            self.touched.insert(Slot::Waiting(Awaited { at, hash }));
            if let Some(held) = self.waiting.remove(&(at, hash)) {
                self.admit(held, now);
            }
        }
    }

    /// Whether the state holds something that, by the chain, never counted: records behind the end a log has been given
    /// since they were read, or what [`State::follow`] does not let count. Merging cannot be undone, so then this state
    /// is to be made anew from a snapshot and the logs, or it would differ from everyone else's for ever.
    ///
    /// `logs`: how far they have been read for this state, of all devices.
    pub fn must_rebuild(&self, chain: &Chain, logs: &[Log]) -> bool {
        logs.iter().any(|log| log.beyond(chain)) || chain.devices().iter().any(|device| self.has_void(device))
    }

    /// Whether something counts here that the device has dated after it left.
    pub(crate) fn has_void(&self, device: &Device) -> bool {
        let last = device.left.as_ref().map(left_at);
        last.zip(self.dates.get(&device.keys.id)).is_some_and(|(last, at)| *at > last)
    }

    /// Takes all that has been merged as if it counted, when the state cannot be made anew.
    pub(crate) fn accept(&mut self) {
        for (device, last) in &self.left {
            if let Some(at) = self.dates.get_mut(device).filter(|at| **at > *last) {
                *at = *last;
                self.touched.insert(Slot::Dated(*device));
            }
        }
    }

    /// The state has come from a snapshot of `writer`, and what is merged in it reaches as far as `reach`. So it is
    /// `writer` who vouches for that, and for who wrote what still waits or is not known.
    pub(crate) fn vouched_by(&mut self, writer: Id, reach: u64) {
        self.date(writer, reach);
        let ways = self.waiting.values_mut().map(|held| &mut held.through);
        for through in ways.chain(self.unknown.values_mut().map(|held| &mut held.through)) {
            if let Err(place) = through.binary_search(&writer) {
                through.insert(place, writer);
            }
        }
    }

    /// Keeps a record of `author` that [`crate::record::decode`] does not know, for the snapshots and until an update.
    pub fn keep(&mut self, author: Id, record: Vec<u8>) {
        self.keep_from(Claim { author, through: Vec::new(), record });
    }

    fn keep_from(&mut self, held: Claim<Vec<u8>>) {
        let hash = entry_hash(&held.author, &held.record);
        if hold(&mut self.unknown, hash, held) {
            self.touched.insert(Slot::Unknown(hash));
        }
    }

    /// Merges those of the kept records that this version knows. Call it once after an update, and after
    /// [`State::follow`]; `user` is the Telegram account, `now` as in [`State::apply`].
    pub fn reread(&mut self, user: u64, now: u64) {
        for (hash, held) in core::mem::take(&mut self.unknown) {
            match decode(user, &held.record) {
                Err(RecordError::Unknown) => {
                    self.unknown.insert(hash, held);
                    continue;
                }
                Err(RecordError::Malformed) => {}
                Ok(record) => {
                    self.admit(Claim { author: held.author, through: held.through, record }, now);
                }
            }
            self.touched.insert(Slot::Unknown(hash));
        }
    }

    fn put(&mut self, author: Id, body: Body) {
        match body {
            Body::Copy(copy) => self.copy(copy),
            Body::Version(version) => self.version(version),
            Body::EraseMessages(erase) => {
                for message in erase.ids {
                    self.kill(MsgKey::new(erase.peer, message));
                }
                if let Some(until) = erase.until {
                    if raise(&mut self.erased_until, erase.peer, until) {
                        self.touched.insert(Slot::ErasedUntil(erase.peer));
                    }
                    for key in self.keys_of(erase.peer) {
                        self.settle(key);
                    }
                }
            }
            Body::EraseVersions(erase) => {
                for key in erase.keys {
                    self.kill_version(key);
                }
                if let Some(until) = erase.until {
                    if raise(&mut self.versions_erased_until, erase.peer, until) {
                        self.touched.insert(Slot::VersionsErasedUntil(erase.peer));
                    }
                    let old = self.versions.iter().filter(|(key, version)| {
                        key.message.peer == erase.peer && reaches(Some(&until), version.captured, key.since())
                    });
                    for key in old.map(|(key, _)| *key).collect::<Vec<_>>() {
                        self.kill_version(key);
                    }
                }
            }
            Body::EraseMedia(erase) => {
                for message in erase.ids {
                    let key = MsgKey::new(erase.peer, message);
                    if !self.dead.contains(&key) {
                        self.kill_media(key, erase.until.unwrap_or(ALWAYS));
                    }
                }
                if let Some(until) = erase.until.filter(|_| !erase.kinds.is_empty()) {
                    let versions = self.versions.range(Self::versions_in(erase.peer));
                    let mut messages: BTreeSet<MsgKey> = versions.map(|(key, _)| key.message).collect();
                    messages.extend(self.keys_of(erase.peer));
                    let before: Vec<_> = messages.into_iter().map(|key| (key, self.media_erased(&key))).collect();
                    for kind in erase.kinds {
                        if raise(&mut self.media_erased_until, (erase.peer, kind), until) {
                            self.touched.insert(Slot::MediaErasedUntil(Kinded { peer: erase.peer, kind }));
                        }
                    }
                    before.into_iter().for_each(|(key, before)| self.media_changed(key, before));
                }
            }
            Body::OwnClear(clear) => {
                let OwnClear { peer, last, at } = clear;
                let clearing = ClearedAt { peer, at, last };
                if self.cleared.insert(clearing) {
                    // These may no longer be shown.
                    let items = self.items.range(Self::messages_of(peer));
                    let hidden = items.filter(|(key, item)| hides(&clearing, key.within(), item.captured));
                    self.touched.extend(hidden.map(|(key, _)| Slot::Item(*key)));
                    self.touched.insert(Slot::Cleared(clearing));
                }
            }
            Body::Seen(seen) => {
                if raise(&mut self.seen, (seen.peer, seen.root), seen.last) {
                    self.touched.insert(Slot::Seen(SeenIn { peer: seen.peer, root: seen.root }));
                }
            }
            Body::Change(change) => {
                self.clock = self.clock.max(change.stamp);
                if self.settings.entry(change.key.clone()).or_default().add(author, &change) {
                    self.touched.insert(Slot::Setting(change.key));
                }
            }
            Body::File(file) => self.file(file),
            Body::Evict(evict) => {
                let mut new = evict.blobs;
                new.retain(|blob| self.evicted.insert(*blob));
                if !new.is_empty() {
                    // Another upload may take its place.
                    let of = self.files.iter().filter(|(_, uploads)| new.iter().any(|b| uploads.contains_key(b)));
                    self.touched.extend(of.map(|(target, _)| Slot::Files(target.clone())));
                    self.touched.extend(new.into_iter().map(Slot::Evicted));
                }
            }
            Body::Report(report) => {
                let days = self.reports.entry(author).or_default();
                let day = report.at / DAY as u32;
                let old = days.last_key_value().is_some_and(|(last, _)| day + REPORTS <= *last);
                if !old && raise(days, day, report) {
                    if let Some((last, _)) = days.last_key_value() {
                        *days = days.split_off(&(last + 1).saturating_sub(REPORTS));
                    }
                    self.touched.insert(Slot::Report(author));
                }
            }
            // Concerns only a device that starts from it.
            Body::Snapshot(_) | Body::Broken(_) => {}
        }
    }

    /// Merges what has been waiting for its time.
    pub fn advance(&mut self, now: u64) {
        while let Some(first) = self.waiting.first_entry() {
            let (at, hash) = *first.key();
            if at > now {
                break;
            }
            let held = first.remove();
            self.touched.insert(Slot::Waiting(Awaited { at, hash }));
            self.admit(held, now);
        }
    }

    fn copy(&mut self, copy: Copy) {
        if self.dead.contains(&copy.key) {
            return;
        }
        let (key, before) = (copy.key, self.media_erased(&copy.key));
        let kind = copy.content.media.as_ref().map(|media| media.kind);
        match self.items.get_mut(&copy.key) {
            None => {
                let kinds = kind.into_iter().collect();
                let item = Item { captured: copy.captured, flags: copy.flags, kinds, content: copy.content };
                self.items.insert(copy.key, item);
                self.touched.insert(Slot::Item(copy.key));
            }
            Some(item) => {
                let before = (item.captured, item.flags, item.kinds.len());
                item.captured = item.captured.min(copy.captured);
                item.flags |= copy.flags;
                item.kinds.extend(kind);
                let fuller = copy.content.fullness() > item.content.fullness();
                if fuller {
                    item.content = copy.content;
                }
                if fuller || before != (item.captured, item.flags, item.kinds.len()) {
                    self.touched.insert(Slot::Item(copy.key));
                }
            }
        }
        self.settle(key);
        self.media_changed(key, before);
    }

    /// Applies the erasures by time to a joined item. For its media see [`State::erased_by_kind`].
    fn settle(&mut self, key: MsgKey) {
        let Some(item) = self.items.get(&key) else { return };
        // One device saved it before the clearing, so this is what was cleared, even if others saved it later.
        if reaches(self.erased_until.get(&key.peer), item.captured, key.date) {
            return self.kill(key);
        }
        // It may have been saved earlier than was known.
        self.drop_erased(Target::Copy(key));
    }

    fn version(&mut self, version: Version) {
        let key = version.key();
        if self.dead.contains(&key.message) || self.dead_versions.contains(&key) {
            return;
        }
        let before = self.media_erased(&key.message);
        let known = self.versions.remove(&key);
        let joined = match known.clone() {
            None => version,
            Some(known) => {
                let captured = known.captured.min(version.captured);
                let fullness = |version: &Version| {
                    let formatting = version.text.entities.clone();
                    (version.media.is_some(), formatting.len(), formatting, version.media.clone())
                };
                let fuller = if fullness(&version) > fullness(&known) { version } else { known };
                Version { captured, ..fuller }
            }
        };
        if reaches(self.versions_erased_until.get(&key.message.peer), joined.captured, key.since()) {
            if known.is_some() {
                self.touched.insert(Slot::Version(key));
            }
            self.kill_version(key);
        } else {
            if known.as_ref() != Some(&joined) {
                self.touched.insert(Slot::Version(key));
            }
            self.versions.insert(key, joined);
            self.drop_erased(Target::Version(key));
        }
        self.media_changed(key.message, before);
    }

    /// `before`: what [`State::media_erased`] said. A version or the copy may have changed that.
    fn media_changed(&mut self, message: MsgKey, before: Option<u32>) {
        if self.media_erased(&message) != before {
            self.touched.insert(Slot::DeadMedia(message));
        }
    }

    fn versions_in(peer: Peer) -> core::ops::RangeInclusive<VersionKey> {
        let (first, last) = Self::messages_of(peer).into_inner();
        *Self::versions_of(first).start()..=*Self::versions_of(last).end()
    }

    fn versions_of(message: MsgKey) -> core::ops::RangeInclusive<VersionKey> {
        VersionKey { message, date: 0, text: [0; 16] }..=VersionKey { message, date: u32::MAX, text: [255; 16] }
    }

    fn file(&mut self, file: File) {
        let message = file.target.message();
        let version = matches!(&file.target, Target::Version(key) if self.dead_versions.contains(key));
        if self.dead.contains(message) || self.is_file_erased(&file.target) || version {
            return;
        }
        let uploads = self.files.entry(file.target.clone()).or_default();
        if uploads.get(&file.blob).is_none_or(|known| file > *known) {
            self.touched.insert(Slot::Files(file.target.clone()));
            uploads.insert(file.blob, file);
        }
    }

    fn remove_files(&mut self, target: Target) {
        if self.files.remove(&target).is_some() {
            self.touched.insert(Slot::Files(target));
        }
    }

    fn targets_of(&self, message: MsgKey) -> Vec<Target> {
        let versions = Self::versions_of(message);
        let versions = Target::Version(*versions.start())..=Target::Version(*versions.end());
        let versions = self.files.range(versions).map(|(target, _)| target.clone());
        versions.chain([Target::Copy(message)]).collect()
    }

    /// Whether the file is erased for ever as media of its message. Not before it is known when what it belongs to was
    /// saved: until then nobody is shown the file either.
    fn is_file_erased(&self, target: &Target) -> bool {
        let captured = self.captured(target).unwrap_or(ALWAYS);
        self.dead_media.get(target.message()).is_some_and(|until| captured <= *until)
    }

    fn drop_erased(&mut self, target: Target) {
        if self.is_file_erased(&target) {
            self.remove_files(target);
        }
    }

    fn kill_media(&mut self, key: MsgKey, until: u32) {
        if raise(&mut self.dead_media, key, until) {
            self.touched.insert(Slot::DeadMedia(key));
            self.targets_of(key).into_iter().for_each(|target| self.drop_erased(target));
        }
    }

    fn kill(&mut self, key: MsgKey) {
        let before = self.media_erased(&key);
        if self.dead.insert(key) {
            self.touched.insert(Slot::Dead(key));
            if self.items.remove(&key).is_some() {
                self.touched.insert(Slot::Item(key));
            }
            if self.dead_media.remove(&key).is_some() {
                self.touched.insert(Slot::DeadMedia(key));
            }
            self.targets_of(key).into_iter().for_each(|target| self.remove_files(target));
            let versions = Self::versions_of(key);
            for version in self.versions.range(versions.clone()).map(|(key, _)| *key).collect::<Vec<_>>() {
                self.versions.remove(&version);
                self.touched.insert(Slot::Version(version));
            }
            for version in self.dead_versions.range(versions).copied().collect::<Vec<_>>() {
                self.dead_versions.remove(&version);
                self.touched.insert(Slot::DeadVersion(version));
            }
            self.media_changed(key, before);
        }
    }

    fn kill_version(&mut self, key: VersionKey) {
        let before = self.media_erased(&key.message);
        if self.versions.remove(&key).is_some() {
            self.touched.insert(Slot::Version(key));
        }
        self.remove_files(Target::Version(key));
        if !self.dead.contains(&key.message) && self.dead_versions.insert(key) {
            self.touched.insert(Slot::DeadVersion(key));
        }
        self.media_changed(key.message, before);
    }

    fn messages_of(peer: Peer) -> core::ops::RangeInclusive<MsgKey> {
        MsgKey { peer, date: 0, id: 0 }..=MsgKey { peer, date: u32::MAX, id: u32::MAX }
    }

    fn keys_of(&self, peer: Peer) -> Vec<MsgKey> {
        self.items.range(Self::messages_of(peer)).map(|(key, _)| *key).collect()
    }

    /// The shortest set of records that gives this state, what waits included: applied to an empty state they make the
    /// same one, applied to any other they join the two. What is erased comes first, so that it is never built up.
    /// Copies and versions saved before `from` are left out.
    pub(crate) fn entries(&self, from: u32) -> impl Iterator<Item = Entry> {
        let message = |key: &MsgKey| (key.peer, key.within());
        let dead = grouped(self.dead.iter().map(message))
            .map(|(peer, ids)| Body::EraseMessages(EraseMessages { peer, ids, until: None }));
        let erased = self.erased_until.iter().map(|(peer, until)| {
            Body::EraseMessages(EraseMessages { peer: *peer, ids: Vec::new(), until: Some(*until) })
        });
        let dead_versions = grouped(self.dead_versions.iter().map(|key| (key.message.peer, *key)))
            .map(|(peer, keys)| Body::EraseVersions(EraseVersions { peer, keys, until: None }));
        let erased_versions = self.versions_erased_until.iter().map(|(peer, until)| {
            Body::EraseVersions(EraseVersions { peer: *peer, keys: Vec::new(), until: Some(*until) })
        });
        let mut dead_media: Vec<_> =
            self.dead_media.iter().map(|(key, until)| ((key.peer, *until), key.within())).collect();
        dead_media.sort();
        let dead_media =
            grouped(dead_media.into_iter()).map(|((peer, until), ids)| erased_media(peer, ids, until));
        let erased_media = self.media_erased_until.iter().map(|((peer, kind), until)| {
            let (kinds, until) = ([*kind].into(), Some(*until));
            Body::EraseMedia(EraseMedia { peer: *peer, ids: Vec::new(), kinds, until })
        });
        let cleared = self.cleared.iter();
        let cleared = cleared
            .map(|ClearedAt { peer, at, last }| Body::OwnClear(OwnClear { peer: *peer, last: *last, at: *at }));
        let seen = self.seen.iter();
        let seen = seen.map(|((peer, root), last)| Body::Seen(Seen { peer: *peer, root: *root, last: *last }));
        let copies = self.items.iter().filter(move |(_, item)| item.captured >= from);
        let copies = copies.flat_map(|(key, item)| item.entries(key));
        let versions = self.versions.values().filter(move |version| version.captured >= from);
        let versions = versions.cloned().map(Body::Version);
        // The file may have come before the message.
        let fresh = move |target: &Target| self.captured(target).is_none_or(|captured| captured >= from);
        let files = self.files.iter().filter(move |(target, _)| fresh(target)).map(|(_, uploads)| uploads);
        let files = files.flat_map(|uploads| uploads.values().cloned().map(Body::File));
        let mut evicted = self.evicted.iter().copied();
        let evicted = core::iter::from_fn(move || {
            let blobs: Vec<_> = evicted.by_ref().take(GROUP).collect();
            (!blobs.is_empty()).then_some(Body::Evict(Evict { blobs }))
        });
        let versions = versions.chain(files).chain(evicted);
        let settings = self.settings.iter().flat_map(|(key, register)| register.changes(key));
        let reports = self.reports.iter().flat_map(|(author, days)| days.values().map(|r| authored(author, r)));
        let waiting = self.waiting.values().cloned().map(waits);
        let dates = self.dates.iter().map(|(author, at)| Entry::Dated(Dated { author: *author, at: *at }));
        let unknown = self.unknown.values().cloned().map(kept);

        let first = dead.chain(erased).chain(dead_versions).chain(erased_versions).chain(dead_media);
        let first = first.chain(erased_media).chain(cleared).chain(seen).map(Entry::Record);
        let merged = first.chain(copies).chain(versions.map(Entry::Record)).chain(settings).chain(reports);
        merged.chain(waiting).chain(dates).chain(unknown)
    }

    pub(crate) fn join(&mut self, entry: Entry, now: u64) {
        match entry {
            // It has been merged elsewhere, so its time had come.
            Entry::Record(body) => self.put([0; 16], body),
            Entry::Authored(Authored { author, through, body }) => {
                self.admit(Claim { author, through, record: body }, now);
            }
            Entry::Kinds(Kinds { key, kinds }) => {
                let erased = self.media_erased(&key);
                if let Some(item) = self.items.get_mut(&key) {
                    let before = item.kinds.len();
                    item.kinds.extend(kinds);
                    if item.kinds.len() != before {
                        self.touched.insert(Slot::Item(key));
                    }
                    self.settle(key);
                    self.media_changed(key, erased);
                }
            }
            Entry::Dated(Dated { author, at }) => self.date(author, at),
            Entry::Unknown(Kept { author, through, record }) => self.keep_from(Claim { author, through, record }),
        }
    }

    /// What has changed since the last call. A record that changes nothing says nothing new to other devices either.
    pub(crate) fn take_touched(&mut self) -> BTreeSet<Slot> {
        core::mem::take(&mut self.touched)
    }

    /// Merges a record like [`State::apply`] and says what it alone has changed. There may be far more from before.
    pub(crate) fn apply_apart(&mut self, author: Id, body: Body, now: u64) -> (Outcome, BTreeSet<Slot>) {
        let before = core::mem::take(&mut self.touched);
        let outcome = self.apply(author, body, now);
        let new = core::mem::replace(&mut self.touched, before);
        self.touched.extend(new.iter().cloned());
        (outcome, new)
    }

    /// Counts these as changed (again).
    pub(crate) fn touch(&mut self, slots: BTreeSet<Slot>) {
        self.touched.extend(slots);
    }

    /// The entries that make up one slot; none: it is empty now. The slots together are the state.
    pub(crate) fn stored(&self, slot: &Slot) -> Vec<Entry> {
        let one = |body: Option<Body>| body.map(Entry::Record).into_iter().collect();
        match slot {
            Slot::Dead(key) => one(self.dead.contains(key).then(|| {
                Body::EraseMessages(EraseMessages { peer: key.peer, ids: [key.within()].into(), until: None })
            })),
            Slot::ErasedUntil(peer) => one(self.erased_until.get(peer).map(|until| {
                Body::EraseMessages(EraseMessages { peer: *peer, ids: Vec::new(), until: Some(*until) })
            })),
            Slot::DeadVersion(key) => one(self.dead_versions.contains(key).then(|| {
                Body::EraseVersions(EraseVersions { peer: key.message.peer, keys: [*key].into(), until: None })
            })),
            Slot::VersionsErasedUntil(peer) => one(self.versions_erased_until.get(peer).map(|until| {
                Body::EraseVersions(EraseVersions { peer: *peer, keys: Vec::new(), until: Some(*until) })
            })),
            Slot::DeadMedia(key) => {
                one(self.dead_media.get(key).map(|until| erased_media(key.peer, [key.within()].into(), *until)))
            }
            Slot::MediaErasedUntil(Kinded { peer, kind }) => {
                one(self.media_erased_until.get(&(*peer, *kind)).map(|until| {
                    let (kinds, until) = ([*kind].into(), Some(*until));
                    Body::EraseMedia(EraseMedia { peer: *peer, ids: Vec::new(), kinds, until })
                }))
            }
            Slot::Cleared(clearing) => one(self.cleared.get(clearing).map(|ClearedAt { peer, at, last }| {
                Body::OwnClear(OwnClear { peer: *peer, last: *last, at: *at })
            })),
            Slot::Seen(SeenIn { peer, root }) => {
                let last = self.seen.get(&(*peer, *root));
                one(last.map(|last| Body::Seen(Seen { peer: *peer, root: *root, last: *last })))
            }
            Slot::Item(key) => self.items.get(key).map(|item| item.entries(key)).unwrap_or_default(),
            Slot::Version(key) => one(self.versions.get(key).cloned().map(Body::Version)),
            Slot::Files(target) => {
                let uploads = self.files.get(target).into_iter().flat_map(BTreeMap::values);
                uploads.cloned().map(|file| Entry::Record(Body::File(file))).collect()
            }
            Slot::Evicted(blob) => {
                one(self.evicted.contains(blob).then(|| Body::Evict(Evict { blobs: [*blob].into() })))
            }
            Slot::Setting(key) => {
                self.settings.get(key).map(|register| register.changes(key).collect()).unwrap_or_default()
            }
            Slot::Report(author) => {
                let days = self.reports.get(author).into_iter().flat_map(BTreeMap::values);
                days.map(|report| authored(author, report)).collect()
            }
            Slot::Waiting(Awaited { at, hash }) => {
                self.waiting.get(&(*at, *hash)).cloned().map(waits).into_iter().collect()
            }
            Slot::Dated(author) => {
                let at = self.dates.get(author);
                at.map(|at| Entry::Dated(Dated { author: *author, at: *at })).into_iter().collect()
            }
            Slot::Unknown(hash) => self.unknown.get(hash).cloned().map(kept).into_iter().collect(),
        }
    }

    /// Puts back what [`State::stored`] gave, in any order. What waited goes on waiting until [`State::advance`].
    pub(crate) fn restore(&mut self, slot: &Slot, entries: Vec<Entry>) {
        for entry in entries {
            match (slot, entry) {
                (Slot::Waiting(Awaited { at, hash }), Entry::Authored(Authored { author, through, body })) => {
                    self.waiting.insert((*at, *hash), Claim { author, through, record: body });
                }
                // Everything else was applied once, so nothing in it is ahead of its time.
                (_, entry) => self.join(entry, u64::MAX - AHEAD),
            }
        }
        self.touched.clear();
    }

    /// All slots a client can be shown, in order.
    pub(crate) fn slots(&self) -> impl Iterator<Item = Slot> {
        let dead = self.dead.iter().copied().map(Slot::Dead);
        let dead = dead.chain(self.erased_until.keys().copied().map(Slot::ErasedUntil));
        let dead = dead.chain(self.dead_versions.iter().copied().map(Slot::DeadVersion));
        let dead = dead.chain(self.versions_erased_until.keys().copied().map(Slot::VersionsErasedUntil));
        let dead = dead.chain(self.dead_media.keys().copied().map(Slot::DeadMedia));
        let kinded =
            |(peer, kind): &(Peer, MediaKind)| Slot::MediaErasedUntil(Kinded { peer: *peer, kind: *kind });
        let dead = dead.chain(self.media_erased_until.keys().map(kinded));
        let seen = |(peer, root): &(Peer, Option<u32>)| Slot::Seen(SeenIn { peer: *peer, root: *root });
        dead.chain(self.seen.keys().map(seen))
            .chain(self.items.keys().copied().map(Slot::Item))
            .chain(self.versions.keys().copied().map(Slot::Version))
            .chain(self.files.keys().cloned().map(Slot::Files))
            .chain(self.evicted.iter().copied().map(Slot::Evicted))
            .chain(self.settings.keys().cloned().map(Slot::Setting))
            .chain(self.reports.keys().copied().map(Slot::Report))
    }

    /// All slots there are.
    pub(crate) fn all_slots(&self) -> impl Iterator<Item = Slot> {
        let cleared = self.cleared.iter().copied().map(Slot::Cleared);
        let waiting = self.waiting.keys().map(|(at, hash)| Slot::Waiting(Awaited { at: *at, hash: *hash }));
        let others = self.dates.keys().copied().map(Slot::Dated);
        let others = others.chain(self.unknown.keys().copied().map(Slot::Unknown));
        self.slots().chain(cleared).chain(waiting).chain(others)
    }

    /// What clients have been shown of this state and `new` neither has nor has erased; for copies and versions, and for
    /// files that have gone with them, also when they were saved.
    pub(crate) fn lost(&self, new: &State) -> impl Iterator<Item = (Slot, Option<u32>)> {
        self.slots().filter_map(|slot| {
            let (lost, target) = match &slot {
                Slot::Item(key) => (new.lacks(&slot) && self.item(key).is_some(), Some(Target::Copy(*key))),
                Slot::Version(key) => (new.lacks(&slot), Some(Target::Version(*key))),
                Slot::Files(target) => {
                    let lost = self.file_of(target).is_some() && new.lacks(&slot);
                    (lost, new.captured(target).is_none().then(|| target.clone()))
                }
                Slot::Seen(SeenIn { peer, root }) => (new.seen(*peer, *root).is_none(), None),
                Slot::Setting(key) => (self.setting(key).is_some() && new.setting(key).is_none(), None),
                _ => return None,
            };
            lost.then(|| (slot, target.and_then(|target| self.captured(&target))))
        })
    }

    /// Whether a copy, a version or a file is neither here nor erased.
    pub(crate) fn lacks(&self, slot: &Slot) -> bool {
        match slot {
            Slot::Item(key) => !self.items.contains_key(key) && !self.dead.contains(key),
            Slot::Version(key) => {
                let erased = self.dead.contains(&key.message) || self.dead_versions.contains(key);
                !self.versions.contains_key(key) && !erased
            }
            Slot::Files(target) => {
                let message = target.message();
                let version = matches!(target, Target::Version(key) if self.dead_versions.contains(key));
                let erased = version || self.dead.contains(message) || self.has_erased_file(target);
                self.file_of(target).is_none() && !erased
            }
            _ => false,
        }
    }

    /// Whether it holds records this version does not know: nobody can say what they speak of.
    pub(crate) fn has_unknown(&self) -> bool {
        !self.unknown.is_empty()
    }

    pub(crate) fn not_understood(&self) -> Vec<Id> {
        self.unknown.values().map(|claim| claim.author).collect()
    }

    /// Whether a record would change nothing any more, because what it speaks of has been erased meanwhile.
    pub(crate) fn is_moot(&self, body: &Body) -> bool {
        match body {
            Body::Copy(copy) => self.dead.contains(&copy.key),
            Body::Version(version) => {
                self.dead.contains(&version.message) || self.dead_versions.contains(&version.key())
            }
            Body::File(file) => {
                let message = file.target.message();
                let version = matches!(&file.target, Target::Version(key) if self.dead_versions.contains(key));
                // One that has been evicted still says that there was a file: it is not to be uploaded again.
                version || self.dead.contains(message) || self.is_file_erased(&file.target)
            }
            _ => false,
        }
    }

    /// Whether what this record brings was erased only because of its age. Other devices may meet the same message with
    /// a later date and would keep it, so they have to be told.
    pub(crate) fn is_erased_by_age(&self, body: &Body) -> bool {
        let reached = |map: &BTreeMap<Peer, u32>, peer, at: u32| map.get(peer).is_some_and(|until| at <= *until);
        match body {
            Body::Copy(copy) => reached(&self.erased_until, &copy.key.peer, copy.captured),
            Body::Version(version) => {
                reached(&self.versions_erased_until, &version.message.peer, version.captured)
            }
            _ => false,
        }
    }

    /// Where to look for what has become of a copy or a version.
    pub(crate) fn slot_of(&self, body: &Body) -> Option<Slot> {
        let (message, version) = match body {
            Body::Copy(copy) => (copy.key, None),
            Body::Version(version) => (version.message, Some(version.key())),
            _ => return None,
        };
        Some(match version {
            _ if self.dead.contains(&message) => Slot::Dead(message),
            None => Slot::Item(message),
            Some(key) if self.dead_versions.contains(&key) => Slot::DeadVersion(key),
            Some(key) => Slot::Version(key),
        })
    }

    /// Joins the state of a snapshot into what this device already has. `now` as in [`State::apply`].
    pub fn merge(&mut self, other: &State, now: u64) {
        for entry in other.entries(0) {
            self.join(entry, now);
        }
    }

    /// The copy of a message, unless erased or made only because I cleared the chat myself.
    pub fn item(&self, key: &MsgKey) -> Option<&Item> {
        let item = self.items.get(key)?;
        // By `hides`, the clearings between these.
        let clearing = |at, last| ClearedAt { peer: key.peer, at, last };
        let first = key.date.saturating_sub(CLEAR_SLACK);
        let last = item.captured.saturating_add(CLEAR_SLACK).max(first);
        let end = MsgId { date: u32::MAX, id: u32::MAX };
        let mut clearings = self.cleared.range(clearing(first, MsgId { date: 0, id: 0 })..=clearing(last, end));
        let mine = clearings.any(|clearing| hides(clearing, key.within(), item.captured));
        (!mine).then_some(item)
    }

    /// Up to when media of this message is erased, by the time it was saved; [`u32::MAX`]: all of it.
    pub fn media_erased(&self, key: &MsgKey) -> Option<u32> {
        self.dead_media.get(key).copied().max(self.erased_by_kind(key))
    }

    /// The same because of kinds of media erased in the whole chat: up to the last media of such a kind, in the copy or a
    /// version, before which nothing of another kind was saved, since that is to stay. It follows from what there is, and
    /// that may be erased or change before others hear of it. So it is not remembered: then the devices would differ.
    fn erased_by_kind(&self, message: &MsgKey) -> Option<u32> {
        if self.media_erased_until.is_empty() {
            return None;
        }
        let known = self.dead_media.get(message);
        let copy = self.items.get(message).filter(|item| !item.kinds.is_empty()).map(|item| item.captured);
        let versions = self.versions(*message).filter(|version| version.media.is_some());
        let versions =
            versions.map(|version| (version.captured, self.has_erased_kind(&Target::Version(version.key()))));
        let media = versions.chain(copy.map(|captured| (captured, self.has_erased_kind(&Target::Copy(*message)))));
        let (gone, stay): (Vec<_>, Vec<_>) = media.partition(|(_, erased)| *erased);
        let stay = stay.into_iter().map(|(captured, _)| captured);
        let first = stay.filter(|captured| known.is_none_or(|known| captured > known)).min();
        let gone = gone.into_iter().map(|(captured, _)| captured);
        gone.filter(|captured| first.is_none_or(|first| *captured < first)).max()
    }

    /// Whether the media of this copy or version is of a kind erased in the whole chat later. One of the kinds of a copy
    /// is enough: they are names for the same file.
    fn has_erased_kind(&self, target: &Target) -> bool {
        let MsgKey { peer, date, .. } = *target.message();
        let erased =
            |kind: &MediaKind, captured| reaches(self.media_erased_until.get(&(peer, *kind)), captured, date);
        match target {
            Target::Copy(key) => {
                self.items.get(key).is_some_and(|item| item.kinds.iter().any(|kind| erased(kind, item.captured)))
            }
            Target::Version(key) => self.versions.get(key).is_some_and(|version| {
                version.media.as_ref().is_some_and(|media| erased(&media.kind, version.captured))
            }),
        }
    }

    /// The messages of which [`State::media_erased`] says more than their own slot holds.
    pub(crate) fn erased_by_kinds(&self) -> impl Iterator<Item = Slot> {
        let versions = self.versions.keys().map(|key| key.message);
        let messages: BTreeSet<MsgKey> = versions.chain(self.items.keys().copied()).collect();
        let more = |key: &MsgKey| self.erased_by_kind(key) > self.dead_media.get(key).copied();
        messages.into_iter().filter(more).map(Slot::DeadMedia)
    }

    /// Whether the file is not to be shown, for ever or only as long as the copy and the versions are as they are. That is
    /// so also if media of another kind was saved before it: then no event can say it.
    pub(crate) fn has_erased_file(&self, target: &Target) -> bool {
        self.has_erased_kind(target) || self.is_told_erased(target)
    }

    /// Whether [`State::media_erased`] says it of the file.
    fn is_told_erased(&self, target: &Target) -> bool {
        let until = self.media_erased(target.message());
        until.is_some_and(|until| self.captured(target).unwrap_or(ALWAYS) <= until)
    }

    /// The same if this copy or version has media and that was saved by then. Not if all of it is erased, whenever it
    /// was saved: then nothing depends on when that was.
    pub(crate) fn erased_with(&self, slot: &Slot) -> Option<(MsgKey, u32)> {
        let (key, captured) = match slot {
            Slot::Item(key) => (*key, self.items.get(key).filter(|item| !item.kinds.is_empty())?.captured),
            Slot::Version(key) => {
                (key.message, self.versions.get(key).filter(|version| version.media.is_some())?.captured)
            }
            _ => return None,
        };
        let until = self.media_erased(&key).filter(|until| *until != ALWAYS && captured <= *until)?;
        Some((key, until))
    }

    /// Whether media that an erasure included by the time it was saved is there in `new` and not included any more.
    pub(crate) fn has_freed(&self, new: &State, message: MsgKey) -> bool {
        let slots = self.versions.range(Self::versions_of(message)).map(|(key, _)| Slot::Version(*key));
        let mut slots = slots.chain([Slot::Item(message)]);
        slots.any(|slot| {
            self.erased_with(&slot).is_some() && !new.stored(&slot).is_empty() && new.erased_with(&slot).is_none()
        })
    }

    /// Whether there is media of this message that was saved later than `now`: by a clock that is ahead.
    pub(crate) fn has_media_ahead(&self, key: &MsgKey, now: u64) -> bool {
        let copy = self.items.get(key).filter(|item| !item.kinds.is_empty()).map(|item| item.captured);
        let versions = self.versions(*key).filter(|version| version.media.is_some());
        versions.map(|version| version.captured).chain(copy).any(|captured| u64::from(captured) > now)
    }

    /// The file of a target and whether it is on the server. If not, it has been evicted: do not upload it again
    /// unless asked. `None`: never uploaded, or there is nothing to show it with.
    ///
    /// Of several uploads the largest is taken, then the one with the smallest id, on every device the same.
    pub fn file_of(&self, target: &Target) -> Option<(&File, bool)> {
        let present = match target {
            Target::Copy(key) => self.item(key).is_some(),
            Target::Version(key) => self.versions.contains_key(key),
        };
        let uploads = (present && !self.has_erased_file(target)).then(|| self.files.get(target)).flatten()?;
        let stored = |file: &File| !self.evicted.contains(&file.blob);
        let best = uploads.values().max_by_key(|file| (stored(file), rank(file)))?;
        Some((best, stored(best)))
    }

    /// Files the server must keep; all others may be deleted from it. Before erasing or evicting, the files that will
    /// not be in this list afterwards are the ones to delete. Only a device that has read every log may tell the server
    /// that the rest is garbage.
    pub fn stored_blobs(&self) -> BTreeSet<Id> {
        self.stored_files().map(|file| file.blob).collect()
    }

    /// Every message's file the server must have.
    pub(crate) fn stored_files(&self) -> impl Iterator<Item = &File> {
        let files = self.files.keys().filter_map(|target| self.file_of(target));
        files.filter(|(_, stored)| *stored).map(|(file, _)| file)
    }

    /// The files on the server that merging this record may take from what [`State::stored_blobs`] and
    /// [`State::surplus_blobs`] name, and whether they do name it now.
    pub(crate) fn blobs_at_risk(&self, body: &Body) -> Vec<(Id, bool)> {
        let of = |(target, uploads): (&Target, &BTreeMap<Id, File>)| {
            let present = self.file_of(target).is_some();
            let blobs = uploads.keys().map(|blob| (*blob, present && !self.evicted.contains(blob)));
            blobs.collect::<Vec<_>>()
        };
        let within = |first: MsgKey, last: MsgKey| {
            let copies = Target::Copy(first)..=Target::Copy(last);
            let (first, last) = (*Self::versions_of(first).start(), *Self::versions_of(last).end());
            let versions = Target::Version(first)..=Target::Version(last);
            let found = self.files.range(copies).chain(self.files.range(versions));
            found.flat_map(of).collect::<Vec<_>>()
        };
        let all = |peer| within(*Self::messages_of(peer).start(), *Self::messages_of(peer).end());
        // It turns out to have been saved before an erasure.
        let earlier = |key: &MsgKey, captured: u32| {
            let kinds = self.media_erased_until.range((key.peer, MediaKind::ALL[0])..);
            let kinds = kinds.take_while(|((peer, _), _)| *peer == key.peer).map(|(_, until)| until);
            let messages = self.erased_until.get(&key.peer).into_iter().chain(self.dead_media.get(key));
            let mut all = messages.chain(self.versions_erased_until.get(&key.peer)).chain(kinds);
            if all.any(|until| captured <= *until) { within(*key, *key) } else { Vec::new() }
        };
        match body {
            Body::Copy(copy) => earlier(&copy.key, copy.captured),
            Body::Version(version) => earlier(&version.message, version.captured),
            Body::EraseMedia(EraseMedia { peer, kinds, until: Some(_), .. }) if !kinds.is_empty() => all(*peer),
            Body::EraseMessages(EraseMessages { peer, until: Some(_), .. })
            | Body::EraseVersions(EraseVersions { peer, until: Some(_), .. }) => all(*peer),
            Body::EraseMessages(EraseMessages { peer, ids, .. })
            | Body::EraseMedia(EraseMedia { peer, ids, .. }) => {
                ids.iter().map(|id| MsgKey::new(*peer, *id)).flat_map(|key| within(key, key)).collect()
            }
            Body::EraseVersions(erase) => erase
                .keys
                .iter()
                .filter_map(|key| self.files.get_key_value(&Target::Version(*key)))
                .flat_map(of)
                .collect(),
            Body::Evict(evict) => evict.blobs.iter().map(|blob| (*blob, !self.evicted.contains(blob))).collect(),
            _ => Vec::new(),
        }
    }

    /// The same for all that [`State::advance`] is going to merge.
    pub(crate) fn blobs_due(&self, now: u64) -> Vec<(Id, bool)> {
        let due = self.waiting.iter().take_while(|((at, _), _)| *at <= now);
        due.flat_map(|(_, held)| self.blobs_at_risk(&held.record)).collect()
    }

    /// Up to when what is erased by this slot was saved, if it is about media; otherwise [`ALWAYS`].
    pub(crate) fn until(&self, slot: &Slot) -> u32 {
        match slot {
            Slot::DeadMedia(key) => self.media_erased(key).unwrap_or(ALWAYS),
            _ => ALWAYS,
        }
    }

    /// Whether what this slot is about is erased, by itself or with its message. `until`: media up to when.
    pub(crate) fn has_erased(&self, slot: &Slot, until: u32) -> bool {
        match slot {
            Slot::Dead(key) => self.dead.contains(key),
            Slot::DeadMedia(key) => {
                self.dead.contains(key) || self.media_erased(key).is_some_and(|erased| erased >= until)
            }
            Slot::DeadVersion(key) | Slot::Version(key) => {
                self.dead_versions.contains(key) || self.dead.contains(&key.message)
            }
            _ => false,
        }
    }

    fn captured(&self, target: &Target) -> Option<u32> {
        match target {
            Target::Copy(key) => self.items.get(key).map(|item| item.captured),
            Target::Version(key) => self.versions.get(key).map(|version| version.captured),
        }
    }

    /// What is to leave the server now. Ask the state of the scope `Main`, whatever scope it is for: nobody else has the
    /// settings.
    pub fn terms(&self, now: u64) -> Terms {
        let term = |setting| match self.setting(&SettingKey::Server(setting)) {
            Some(Value::Number(days)) if *days > 0 => {
                u32::try_from(now.saturating_sub(u64::from(*days) * DAY)).unwrap_or(u32::MAX)
            }
            _ => 0,
        };
        let copies = term(Server::KeepCopies);
        Terms { copies, media: copies.max(term(Server::KeepMedia)) }
    }

    /// Files whose time on the server is up. Any device that has read every log writes an
    /// [`Evict`] for them once a day and deletes them. Copies and versions need nothing of the kind: they are left out
    /// of the next snapshot, so with a term set one must be written now and then even if little is new.
    pub fn expired_blobs(&self, terms: Terms) -> BTreeSet<Id> {
        let (mut expired, mut kept) = (BTreeSet::new(), BTreeSet::new());
        for (target, uploads) in &self.files {
            let old = self.captured(target).is_some_and(|captured| captured < terms.media);
            let side = if old { &mut expired } else { &mut kept };
            side.extend(uploads.keys().filter(|blob| !self.evicted.contains(*blob)));
        }
        &expired - &kept
    }

    /// Files on the server that nobody will open, because another upload of the same is taken instead. They may be
    /// evicted like the expired ones.
    pub(crate) fn surplus_blobs(&self) -> BTreeSet<Id> {
        let uploaded = self.files.iter().filter(|(target, _)| self.file_of(target).is_some());
        let uploaded = uploaded.flat_map(|(_, uploads)| uploads.keys());
        let mut surplus: BTreeSet<Id> = uploaded.filter(|blob| !self.evicted.contains(*blob)).copied().collect();
        for blob in self.stored_blobs() {
            surplus.remove(&blob);
        }
        surplus
    }

    /// The last report of a device. Those of removed devices stay, so look at the chain first.
    pub fn report(&self, device: &Id) -> Option<&Report> {
        self.reports.get(device)?.last_key_value().map(|(_, report)| report)
    }

    /// How far the log of `device` had come by `moment`, in seconds: the furthest that the `witnesses` said they had
    /// read by then. To let nothing count that `device` has written since, end its log there. `None`: nobody said
    /// anything, or it was more than 30 days ago.
    ///
    /// Name only devices that are trusted, this one first; the word of `device` itself is not taken. Up to a day of
    /// what it wrote before `moment` may be lost, because devices report once a day. This device may know better from
    /// when it received each record.
    pub fn reached_by(&self, device: &Id, moment: u64, witnesses: &[Id]) -> Option<LogHead> {
        let trusted = witnesses.iter().filter(|witness| *witness != device);
        let reports = trusted.filter_map(|witness| self.reports.get(witness)).flat_map(BTreeMap::values);
        let reached = reports.filter(|report| u64::from(report.at) <= moment).flat_map(|report| &report.reached);
        let furthest = reached.filter(|reached| reached.device == *device).max_by_key(|reached| reached.seq)?;
        Some(LogHead { seq: furthest.seq, hash: furthest.hash })
    }

    /// All that is on the server for a message, whichever counts.
    pub(crate) fn uploads_of(&self, target: &Target) -> impl Iterator<Item = &File> {
        let uploads = self.files.get(target).into_iter().flat_map(BTreeMap::values);
        uploads.filter(|file| !self.evicted.contains(&file.blob))
    }

    /// These files and those whose place they have taken, if they are of no other use.
    pub(crate) fn with_replaced(&self, blobs: &[Id]) -> Vec<Id> {
        let surplus = self.surplus_blobs();
        let counts = |target: &Target| self.file_of(target).is_some_and(|(file, _)| blobs.contains(&file.blob));
        let replaced = self.files.iter().filter(|(target, _)| counts(target));
        let replaced = replaced.flat_map(|(_, uploads)| uploads.keys()).filter(|blob| surplus.contains(*blob));
        let all: BTreeSet<Id> = replaced.chain(blobs).copied().collect();
        all.into_iter().collect()
    }

    /// Files that were on the server for messages of which no file is there in the new state, though there was one.
    pub(crate) fn no_longer_stored(&self, new: &State) -> Vec<Id> {
        let went = |file: &&File| new.file_of(&file.target).is_some_and(|(_, stored)| !stored);
        let went: BTreeSet<Id> = self.stored_files().filter(went).map(|file| file.blob).collect();
        went.into_iter().collect()
    }

    /// A file on the server with this SHA-256, to be named again rather than uploaded again.
    pub fn stored_content(&self, content: &[u8; 32]) -> Option<&File> {
        let files = self.files.iter().filter(|(_, uploads)| uploads.values().any(|file| file.content == *content));
        let mut files = files.filter_map(|(target, _)| self.file_of(target));
        files.find(|(file, stored)| *stored && file.content == *content).map(|(file, _)| file)
    }

    /// Replaced versions of a message, oldest first.
    pub fn versions(&self, message: MsgKey) -> impl Iterator<Item = &Version> {
        self.versions.range(Self::versions_of(message)).map(|(_, version)| version)
    }

    /// Whether a copy waiting to be sent has been erased meanwhile.
    pub fn is_erased(&self, key: &MsgKey) -> bool {
        self.dead.contains(key)
    }

    /// The last message seen, by date and then by id.
    pub fn seen(&self, peer: Peer, root: Option<u32>) -> Option<MsgId> {
        self.seen.get(&(peer, root)).copied()
    }

    /// The common value of a setting; `None` if nobody has set it.
    pub fn setting(&self, key: &SettingKey) -> Option<&Value> {
        self.settings.get(key)?.value(key)
    }

    /// When a setting was changed last.
    pub(crate) fn changed(&self, key: &SettingKey) -> Option<Stamp> {
        self.settings.get(key)?.values.values().map(|(stamp, _)| *stamp).max()
    }

    /// The last change of a setting by each device.
    pub(crate) fn changes_of(&self, key: &SettingKey) -> impl Iterator<Item = (&Id, &(Stamp, Value))> {
        self.settings.get(key).into_iter().flat_map(|register| &register.values)
    }

    /// Takes back a change by `device` that nobody else has seen: its clock was wrong. `now` in seconds.
    pub(crate) fn forget_change(&mut self, device: Id, change: &Change, now: u64) {
        if let Some(register) = self.settings.get_mut(&change.key) {
            if register.values.get(&device).is_some_and(|(stamp, _)| *stamp == change.stamp) {
                register.values.remove(&device);
                self.touched.insert(Slot::Setting(change.key.clone()));
            }
        }
        if let Some(at) = self.dates.get_mut(&device).filter(|at| **at > now) {
            *at = now;
            self.touched.insert(Slot::Dated(device));
        }
        let registers = self.settings.values();
        let stamps = registers
            .flat_map(|register| register.values.values().map(|(stamp, _)| stamp).chain(register.seen.values()));
        self.clock = stamps.max().copied().unwrap_or_default();
    }

    /// A change of a setting made on `device` now (milliseconds). Apply it here like any other record.
    pub fn change(&self, device: Id, key: SettingKey, value: Value, now_ms: u64) -> Change {
        let stamp = if now_ms > self.clock.ms {
            Stamp { ms: now_ms, counter: 0 }
        } else {
            match self.clock.counter.checked_add(1) {
                Some(counter) => Stamp { ms: self.clock.ms, counter },
                None => Stamp { ms: self.clock.ms + 1, counter: 0 },
            }
        };
        let known = self.settings.get(&key);
        let known = known.into_iter().flat_map(|register| &register.values);
        let seen = known
            .filter(|(id, _)| **id != device)
            .map(|(id, (stamp, _))| SeenChange { device: *id, stamp: *stamp })
            .collect();
        Change { key, value, stamp, seen }
    }
}

#[cfg(test)]
#[path = "merge_tests.rs"]
mod tests;
