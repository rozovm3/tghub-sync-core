//! How long the server keeps copies and media. A setting that has them deleted may come from a stolen device, and what is
//! deleted does not come back when the setting is taken back. So a term counts only once it has been here, unchanged,
//! for as long as erasures of other devices wait (see `erased.rs`), whoever has set it. Until then nothing is deleted for
//! its age: a device that was off does not know what was said between the last change it has seen and the one before.
//! And no term becomes shorter only because the change that made it longer does not count any more: a device that has
//! seen that one makes it again.

use alloc::vec::Vec;

use super::erased::KEPT;
use super::*;
use crate::merge::Terms;
use crate::record::{Body, Server, SettingKey, Stamp, Value};

const TERMS: [(bool, Server); 2] = [(false, Server::KeepCopies), (true, Server::KeepMedia)];

/// To compare terms by: 0 is for ever.
fn length(days: u32) -> u32 {
    if days == 0 { u32::MAX } else { days }
}

fn days(state: &State, key: Server) -> u32 {
    match state.setting(&SettingKey::Server(key)) {
        Some(Value::Number(days)) => *days,
        _ => 0,
    }
}

impl Engine {
    /// Remembers what the settings say now, if that is new.
    pub(super) fn note_allowed(&mut self, now: u64) {
        let state = &self.states[Scope::Main as usize];
        for (media, key) in TERMS {
            let (days, stamp) = (days(state, key), state.changed(&SettingKey::Server(key)));
            let last = self.meta.allowed.iter().find(|allowed| allowed.media == media);
            if last.map_or((0, None), |last| (last.days, last.stamp)) != (days, stamp) {
                self.meta.allowed.retain(|allowed| allowed.media != media);
                self.meta.allowed.push(Allowed { media, days, at: now, stamp });
            }
        }
    }

    /// The state has been made anew from all logs, and `old` was there before. With the date it had, the change yields
    /// to every later one, also to one that this device has not seen; and if several devices make it, it is the same.
    /// Below a later one it is made as well: that one may be taken back next. So may the same change by another device.
    pub(super) fn keep_terms(&mut self, now: u64, old: &State) {
        for (_, key) in TERMS {
            let (new, setting) = (&self.states[Scope::Main as usize], SettingKey::Server(key));
            let last = new.changed(&setting);
            // What would be said if it were not made again, and nothing later counted.
            let before = |stamp: &Stamp| {
                let earlier = new.changes_of(&setting).filter(|(_, (at, _))| at <= stamp);
                match earlier.max_by_key(|(_, (at, _))| at) {
                    Some((_, (_, Value::Number(days)))) => length(*days),
                    _ => length(0),
                }
            };
            let lost = old.changes_of(&setting).filter_map(|(device, (stamp, value))| match value {
                Value::Number(days) if length(*days) >= before(stamp) => {
                    let there = new.changes_of(&setting).any(|(id, (at, _))| id == device && at >= stamp);
                    (!there).then_some((*stamp, *days))
                }
                _ => None,
            });
            if let Some((stamp, days)) = lost.max_by_key(|(at, days)| (Some(*at) > last, length(*days), *at)) {
                let mut change = new.change(self.id(), setting, Value::Number(days), now);
                change.stamp = stamp;
                change.seen.retain(|seen| seen.stamp < stamp);
                self.write(now, Scope::Main, Body::Change(change));
            }
        }
    }

    /// What was saved before these moments is to leave the server. Nothing while something is about to be taken back.
    pub(super) fn terms(&self, now: u64) -> Terms {
        if !self.meta.distrust.is_empty() {
            return Terms::default();
        }
        let term = |media: bool| {
            let counts = |allowed: &&Allowed| allowed.media == media && allowed.at.saturating_add(KEPT) <= now;
            let days = self.meta.allowed.iter().find(counts)?.days;
            let from = now.checked_sub(u64::from(days) * DAY)? / 1000;
            (days > 0).then(|| u32::try_from(from).unwrap_or(u32::MAX))
        };
        let copies = term(false).unwrap_or(0);
        Terms { copies, media: copies.max(term(true).unwrap_or(0)) }
    }

    /// Files that another upload has made superfluous for as long: that one may be taken back too.
    pub(super) fn old_surplus(&mut self, now: u64, surplus: &BTreeSet<Id>) -> Vec<Id> {
        self.meta.surplus.retain(|known| surplus.contains(&known.blob));
        let known: BTreeSet<Id> = self.meta.surplus.iter().map(|known| known.blob).collect();
        self.meta.surplus.extend(surplus.difference(&known).map(|blob| Surplus { blob: *blob, at: now }));
        let old = self.meta.surplus.iter().filter(|known| known.at.saturating_add(KEPT) <= now);
        old.map(|known| known.blob).collect()
    }
}
