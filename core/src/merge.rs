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
use crate::chain::Id;
use crate::codec::{Codec, structure, variants};
use crate::record::*;

/// Records dated further ahead of Telegram's time wait. They are not refused: another device, seeing them later, would
/// accept them, and the two would differ.
const AHEAD: u64 = 24 * 60 * 60;
/// Deletions that my own clearing of a chat causes reach other devices up to this long before its recorded time.
const CLEAR_SLACK: u32 = 2 * 60;
const DAY: u64 = 24 * 60 * 60;

/// Most ids in one record of [`State::entries`].
const GROUP: usize = 1024;

structure! {
    Authored { author: Id, body: Body, }
}

structure! {
    /// Kinds of media other devices have reported for a copy, besides the one in its content.
    Kinds { key: MsgKey, kinds: Vec<MediaKind>, }
}

variants! {
    /// A part of a state. The author is left out where merging does not look at it.
    Entry { Record(Body) = 0, Authored(Authored) = 1, Kinds(Kinds) = 2, }
}

impl Entry {
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::Record(body) => {
                body.valid() && !matches!(body, Body::Change(_) | Body::Report(_) | Body::Snapshot(_))
            }
            Self::Authored(authored) => authored.body.valid() && !matches!(authored.body, Body::Snapshot(_)),
            Self::Kinds(kinds) => !kinds.kinds.is_empty() && kinds.kinds.is_sorted_by(|a, b| a < b),
        }
    }
}

/// Joins neighbours with the same chat, [`GROUP`] at most.
fn grouped<T>(items: impl Iterator<Item = (Peer, T)>) -> impl Iterator<Item = (Peer, Vec<T>)> {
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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Register {
    /// The last change by every device.
    values: BTreeMap<Id, (Stamp, Value)>,
    /// For every device, the last change of it that somebody has replaced.
    seen: BTreeMap<Id, Stamp>,
}

impl Register {
    fn add(&mut self, device: Id, change: &Change) {
        if self.values.get(&device).is_none_or(|(stamp, _)| change.stamp > *stamp) {
            self.values.insert(device, (change.stamp, change.value.clone()));
        }
        for seen in &change.seen {
            let known = self.seen.entry(seen.device).or_default();
            *known = seen.stamp.max(*known);
        }
    }

    /// Changes that make up the register. All that has been seen goes with the latest of them: whoever saw a change
    /// made a later one, so this is a valid record.
    fn changes(&self, key: &SettingKey) -> impl Iterator<Item = Entry> {
        let latest = self.values.iter().max_by_key(|(device, (stamp, _))| (*stamp, **device)).map(|(id, _)| *id);
        self.values.iter().map(move |(author, (stamp, value))| {
            let all = self.seen.iter().filter(|_| latest == Some(*author));
            let seen = all.map(|(device, stamp)| SeenChange { device: *device, stamp: *stamp }).collect();
            let change = Change { key: key.clone(), value: value.clone(), stamp: *stamp, seen };
            Entry::Authored(Authored { author: *author, body: Body::Change(change) })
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
    Applied,
    /// Dated in the future: kept aside until [`State::advance`] reaches its time.
    Waits,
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
    dead_media: BTreeSet<MsgKey>,
    erased_until: BTreeMap<Peer, u32>,
    versions_erased_until: BTreeMap<Peer, u32>,
    media_erased_until: BTreeMap<(Peer, MediaKind), u32>,
    cleared: BTreeSet<OwnClear>,
    /// Uploads of each target, usually one: devices that were apart may have uploaded the same twice.
    files: BTreeMap<Target, BTreeMap<Id, File>>,
    evicted: BTreeSet<Id>,
    reports: BTreeMap<Id, Report>,
    seen: BTreeMap<(Peer, Option<u32>), u32>,
    settings: BTreeMap<SettingKey, Register>,
    waiting: Vec<(Id, Body)>,
    /// The latest stamp met: a change made here is dated after it.
    clock: Stamp,
}

/// What is merged, without what still waits and the clock.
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

fn raise<K: Ord>(map: &mut BTreeMap<K, u32>, key: K, value: u32) {
    let known = map.entry(key).or_default();
    *known = value.max(*known);
}

impl State {
    /// Merges a record of `author`, the device whose envelope carried it. `now` is Telegram's time in seconds.
    pub fn apply(&mut self, author: Id, body: Body, now: u64) -> Outcome {
        let ahead = |seconds: u32| u64::from(seconds) > now + AHEAD;
        let waits = match &body {
            Body::EraseMessages(EraseMessages { until: Some(until), .. })
            | Body::EraseVersions(EraseVersions { until: Some(until), .. })
            | Body::EraseMedia(EraseMedia { until: Some(until), .. }) => ahead(*until),
            Body::Change(change) => change.stamp.ms / 1000 > now + AHEAD,
            Body::Report(report) => ahead(report.at),
            _ => false,
        };
        if waits {
            if !self.waiting.iter().any(|(id, waiting)| *id == author && *waiting == body) {
                self.waiting.push((author, body));
            }
            return Outcome::Waits;
        }
        match body {
            Body::Copy(copy) => self.copy(copy),
            Body::Version(version) => self.version(version),
            Body::EraseMessages(erase) => {
                for id in erase.ids {
                    self.kill(MsgKey { peer: erase.peer, id });
                }
                if let Some(until) = erase.until {
                    raise(&mut self.erased_until, erase.peer, until);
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
                    raise(&mut self.versions_erased_until, erase.peer, until);
                    let old = self
                        .versions
                        .iter()
                        .filter(|(key, version)| key.message.peer == erase.peer && version.captured <= until);
                    for key in old.map(|(key, _)| *key).collect::<Vec<_>>() {
                        self.kill_version(key);
                    }
                }
            }
            Body::EraseMedia(erase) => {
                for id in erase.ids {
                    let key = MsgKey { peer: erase.peer, id };
                    if !self.dead.contains(&key) {
                        self.kill_media(key);
                    }
                }
                if let Some(until) = erase.until {
                    for kind in erase.kinds {
                        raise(&mut self.media_erased_until, (erase.peer, kind), until);
                    }
                    for key in self.keys_of(erase.peer) {
                        self.settle(key);
                    }
                }
            }
            Body::OwnClear(clear) => {
                self.cleared.insert(clear);
            }
            Body::Seen(seen) => raise(&mut self.seen, (seen.peer, seen.root), seen.id),
            Body::Change(change) => {
                self.clock = self.clock.max(change.stamp);
                self.settings.entry(change.key.clone()).or_default().add(author, &change);
            }
            Body::File(file) => self.file(file),
            Body::Evict(evict) => self.evicted.extend(evict.blobs),
            Body::Report(report) => {
                if self.reports.get(&author).is_none_or(|known| report > *known) {
                    self.reports.insert(author, report);
                }
            }
            // Concerns only a device that starts from it.
            Body::Snapshot(_) => {}
        }
        Outcome::Applied
    }

    /// Merges what has been waiting for its time.
    pub fn advance(&mut self, now: u64) {
        for (author, body) in core::mem::take(&mut self.waiting) {
            self.apply(author, body, now);
        }
    }

    fn copy(&mut self, copy: Copy) {
        if self.dead.contains(&copy.key) {
            return;
        }
        let kind = copy.content.media.as_ref().map(|media| media.kind);
        match self.items.get_mut(&copy.key) {
            None => {
                let kinds = kind.into_iter().collect();
                let item = Item { captured: copy.captured, flags: copy.flags, kinds, content: copy.content };
                self.items.insert(copy.key, item);
            }
            Some(item) => {
                item.captured = item.captured.min(copy.captured);
                item.flags |= copy.flags;
                item.kinds.extend(kind);
                if copy.content.fullness() > item.content.fullness() {
                    item.content = copy.content;
                }
            }
        }
        self.settle(copy.key);
    }

    /// Applies the erasures by time to a joined item.
    fn settle(&mut self, key: MsgKey) {
        let Some(item) = self.items.get(&key) else { return };
        // One device saved it before the clearing, so this is what was cleared, even if others saved it later.
        if self.erased_until.get(&key.peer).is_some_and(|until| item.captured <= *until) {
            return self.kill(key);
        }
        let until = |kind: &MediaKind| self.media_erased_until.get(&(key.peer, *kind));
        if item.kinds.iter().any(|kind| until(kind).is_some_and(|until| item.captured <= *until)) {
            self.kill_media(key);
        }
    }

    fn version(&mut self, version: Version) {
        let key = version.key();
        if self.dead.contains(&key.message) || self.dead_versions.contains(&key) {
            return;
        }
        let joined = match self.versions.remove(&key) {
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
        let erased = self.versions_erased_until.get(&key.message.peer);
        if erased.is_some_and(|until| joined.captured <= *until) {
            self.kill_version(key);
        } else {
            self.versions.insert(key, joined);
        }
    }

    fn versions_of(message: MsgKey) -> core::ops::RangeInclusive<VersionKey> {
        VersionKey { message, date: 0, text: [0; 16] }..=VersionKey { message, date: u32::MAX, text: [255; 16] }
    }

    fn file(&mut self, file: File) {
        let message = file.target.message();
        let version = matches!(&file.target, Target::Version(key) if self.dead_versions.contains(key));
        if self.dead.contains(message) || self.dead_media.contains(message) || version {
            return;
        }
        let uploads = self.files.entry(file.target.clone()).or_default();
        let known = uploads.entry(file.blob).or_insert_with(|| file.clone());
        if file > *known {
            *known = file;
        }
    }

    fn drop_files(&mut self, message: MsgKey) {
        self.files.remove(&Target::Copy(message));
        let versions = Self::versions_of(message);
        let versions = Target::Version(*versions.start())..=Target::Version(*versions.end());
        for target in self.files.range(versions).map(|(target, _)| target.clone()).collect::<Vec<_>>() {
            self.files.remove(&target);
        }
    }

    fn kill_media(&mut self, key: MsgKey) {
        if self.dead_media.insert(key) {
            self.drop_files(key);
        }
    }

    fn kill(&mut self, key: MsgKey) {
        if self.dead.insert(key) {
            self.items.remove(&key);
            self.dead_media.remove(&key);
            self.drop_files(key);
            let versions = Self::versions_of(key);
            for version in self.versions.range(versions.clone()).map(|(key, _)| *key).collect::<Vec<_>>() {
                self.versions.remove(&version);
            }
            for version in self.dead_versions.range(versions).copied().collect::<Vec<_>>() {
                self.dead_versions.remove(&version);
            }
        }
    }

    fn kill_version(&mut self, key: VersionKey) {
        self.versions.remove(&key);
        self.files.remove(&Target::Version(key));
        if !self.dead.contains(&key.message) {
            self.dead_versions.insert(key);
        }
    }

    fn keys_of(&self, peer: Peer) -> Vec<MsgKey> {
        self.items.range(MsgKey { peer, id: 0 }..=MsgKey { peer, id: u32::MAX }).map(|(key, _)| *key).collect()
    }

    /// The shortest set of records that gives this state, what waits included: applied to an empty state they make the
    /// same one, applied to any other they join the two. What is erased comes first, so that it is never built up.
    /// Copies and versions saved before `from` are left out.
    pub(crate) fn entries(&self, from: u32) -> impl Iterator<Item = Entry> {
        let message = |key: &MsgKey| (key.peer, key.id);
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
        let dead_media = grouped(self.dead_media.iter().map(message))
            .map(|(peer, ids)| Body::EraseMedia(EraseMedia { peer, ids, kinds: Vec::new(), until: None }));
        let erased_media = self.media_erased_until.iter().map(|((peer, kind), until)| {
            let (kinds, until) = ([*kind].into(), Some(*until));
            Body::EraseMedia(EraseMedia { peer: *peer, ids: Vec::new(), kinds, until })
        });
        let cleared = self.cleared.iter().cloned().map(Body::OwnClear);
        let seen =
            self.seen.iter().map(|((peer, root), id)| Body::Seen(Seen { peer: *peer, root: *root, id: *id }));
        let copies = self.items.iter().filter(move |(_, item)| item.captured >= from).flat_map(|(key, item)| {
            let Item { captured, flags, content, .. } = item.clone();
            let own = content.media.as_ref().map(|media| media.kind);
            let kinds: Vec<_> = item.kinds.iter().copied().filter(|kind| Some(*kind) != own).collect();
            let kinds = (!kinds.is_empty()).then_some(Entry::Kinds(Kinds { key: *key, kinds }));
            let copy = Body::Copy(Copy { key: *key, captured, flags, content });
            [Some(Entry::Record(copy)), kinds].into_iter().flatten()
        });
        let versions = self.versions.values().filter(move |version| version.captured >= from);
        let versions = versions.cloned().map(Body::Version);
        // The file may have come before the message.
        let kept = move |target: &Target| self.captured(target).is_none_or(|captured| captured >= from);
        let files = self.files.iter().filter(move |(target, _)| kept(target)).map(|(_, uploads)| uploads);
        let files = files.flat_map(|uploads| uploads.values().cloned().map(Body::File));
        let mut evicted = self.evicted.iter().copied();
        let evicted = core::iter::from_fn(move || {
            let blobs: Vec<_> = evicted.by_ref().take(GROUP).collect();
            (!blobs.is_empty()).then_some(Body::Evict(Evict { blobs }))
        });
        let versions = versions.chain(files).chain(evicted);
        let settings = self.settings.iter().flat_map(|(key, register)| register.changes(key));
        let reports = self.reports.iter().map(|(author, report)| {
            Entry::Authored(Authored { author: *author, body: Body::Report(report.clone()) })
        });
        let waiting =
            self.waiting.iter().cloned().map(|(author, body)| Entry::Authored(Authored { author, body }));

        let first = dead.chain(erased).chain(dead_versions).chain(erased_versions).chain(dead_media);
        let first = first.chain(erased_media).chain(cleared).chain(seen).map(Entry::Record);
        first.chain(copies).chain(versions.map(Entry::Record)).chain(settings).chain(reports).chain(waiting)
    }

    pub(crate) fn join(&mut self, entry: Entry, now: u64) {
        match entry {
            Entry::Record(body) => {
                self.apply([0; 16], body, now);
            }
            Entry::Authored(Authored { author, body }) => {
                self.apply(author, body, now);
            }
            Entry::Kinds(Kinds { key, kinds }) => {
                if let Some(item) = self.items.get_mut(&key) {
                    item.kinds.extend(kinds);
                    self.settle(key);
                }
            }
        }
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
        let mine = |clear: &OwnClear| {
            clear.peer == key.peer
                && key.id <= clear.max_id
                && item.captured >= clear.at.saturating_sub(CLEAR_SLACK)
        };
        (!self.cleared.iter().any(mine)).then_some(item)
    }

    pub fn is_media_erased(&self, key: &MsgKey) -> bool {
        self.dead_media.contains(key)
    }

    /// The file of a target and whether it is on the server. If not, it has been evicted: do not upload it again
    /// unless asked. `None`: never uploaded, or there is nothing to show it with.
    ///
    /// Of several uploads the largest is taken, then the one with the smallest id, on every device the same.
    pub fn file_of(&self, target: &Target) -> Option<(&File, bool)> {
        let present = match target {
            Target::Copy(key) => self.item(key).is_some(),
            Target::Version(key) => self.versions.get(key).is_some_and(|version| {
                let kind = version.media.as_ref().map(|media| media.kind);
                let until = kind.and_then(|kind| self.media_erased_until.get(&(key.message.peer, kind)));
                until.is_none_or(|until| version.captured > *until)
            }),
        };
        let uploads = present.then(|| self.files.get(target)).flatten()?;
        let stored = |file: &File| !self.evicted.contains(&file.blob);
        let best = uploads.values().max_by_key(|file| (stored(file), file.size, Reverse(file.blob)))?;
        Some((best, stored(best)))
    }

    /// Files the server must keep; all others may be deleted from it. Before erasing or evicting, the files that will
    /// not be in this list afterwards are the ones to delete. Only a device that has read every log may tell the server
    /// that the rest is garbage.
    pub fn stored_blobs(&self) -> BTreeSet<Id> {
        let files = self.files.keys().filter_map(|target| self.file_of(target));
        files.filter(|(_, stored)| *stored).map(|(file, _)| file.blob).collect()
    }

    fn captured(&self, target: &Target) -> Option<u32> {
        match target {
            Target::Copy(key) => self.items.get(key).map(|item| item.captured),
            Target::Version(key) => self.versions.get(key).map(|version| version.captured),
        }
    }

    /// What was saved before these moments is to leave the server: copies with versions, and media. 0: nothing.
    pub(crate) fn terms(&self, now: u64) -> (u32, u32) {
        let term = |setting| match self.setting(&SettingKey::Server(setting)) {
            Some(Value::Number(days)) if *days > 0 => {
                u32::try_from(now.saturating_sub(u64::from(*days) * DAY)).unwrap_or(u32::MAX)
            }
            _ => 0,
        };
        let copies = term(Server::KeepCopies);
        (copies, copies.max(term(Server::KeepMedia)))
    }

    /// Files whose time on the server is up, by the [`Server`] settings. Any device that has read every log writes an
    /// [`Evict`] for them once a day and deletes them. Copies and versions need nothing of the kind: they are left out
    /// of the next snapshot, so with a term set one must be written now and then even if little is new.
    pub fn expired_blobs(&self, now: u64) -> BTreeSet<Id> {
        let (_, term) = self.terms(now);
        let (mut expired, mut kept) = (BTreeSet::new(), BTreeSet::new());
        for (target, uploads) in &self.files {
            let old = self.captured(target).is_some_and(|captured| captured < term);
            let side = if old { &mut expired } else { &mut kept };
            side.extend(uploads.keys().filter(|blob| !self.evicted.contains(*blob)));
        }
        &expired - &kept
    }

    /// The last report of a device. Those of removed devices stay, so look at the chain first.
    pub fn report(&self, device: &Id) -> Option<&Report> {
        self.reports.get(device)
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

    pub fn seen(&self, peer: Peer, root: Option<u32>) -> Option<u32> {
        self.seen.get(&(peer, root)).copied()
    }

    /// The common value of a setting; `None` if nobody has set it.
    pub fn setting(&self, key: &SettingKey) -> Option<&Value> {
        self.settings.get(key)?.value(key)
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
