//! Merging (specification, 4.4 and 4.6): devices that have received the same records, in whatever order and however
//! many times, hold the same state.
//!
//! It works because everything here only grows: the earliest time a copy was saved goes down, flags are added, the
//! fuller snapshot replaces the poorer, what is erased stays erased. Each rule looks at the joined state, never at the
//! order in which it came about.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::chain::Id;
use crate::record::*;

/// Records dated further ahead of Telegram's time wait. They are not refused: another device, seeing them later, would
/// accept them, and the two would differ.
const AHEAD: u64 = 24 * 60 * 60;
/// Deletions that my own clearing of a chat causes reach other devices up to this long before its recorded time.
const CLEAR_SLACK: u32 = 2 * 60;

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
                        self.dead_media.insert(key);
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
            self.dead_media.insert(key);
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

    fn kill(&mut self, key: MsgKey) {
        if self.dead.insert(key) {
            self.items.remove(&key);
            self.dead_media.remove(&key);
            self.versions.retain(|version, _| version.message != key);
            self.dead_versions.retain(|version| version.message != key);
        }
    }

    fn kill_version(&mut self, key: VersionKey) {
        self.versions.remove(&key);
        if !self.dead.contains(&key.message) {
            self.dead_versions.insert(key);
        }
    }

    fn keys_of(&self, peer: Peer) -> Vec<MsgKey> {
        self.items.range(MsgKey { peer, id: 0 }..=MsgKey { peer, id: u32::MAX }).map(|(key, _)| *key).collect()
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
