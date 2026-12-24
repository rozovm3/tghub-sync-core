//! What other devices have erased. It is hidden at once, but a client deletes it for good only some days later: the
//! erasure may have come from a stolen device and be taken back (see `trust.rs`), and then nobody else may have the
//! texts and files any more. What the user erases on this device is deleted at once.

use alloc::vec::Vec;

use super::*;
use crate::merge::Slot;
use crate::record::{Body, EraseMedia, EraseMessages, EraseVersions, File, MsgId, Peer, Target, VersionKey};

/// How long what others have erased is kept.
pub(super) const KEPT: u64 = 7 * DAY;

/// Whether the slot says that something has been erased.
pub(super) fn is_erasure(slot: &Slot) -> bool {
    matches!(slot, Slot::Dead(_) | Slot::DeadVersion(_) | Slot::DeadMedia(_))
}

/// The erasures these slots stand for, as few records.
pub(super) fn erasures<'a>(slots: impl IntoIterator<Item = &'a Slot>) -> Vec<Body> {
    let (mut dead, mut media) = (BTreeMap::<Peer, Vec<MsgId>>::new(), BTreeMap::<Peer, Vec<MsgId>>::new());
    let mut versions = BTreeMap::<Peer, Vec<VersionKey>>::new();
    for slot in slots {
        match slot {
            Slot::Dead(key) => dead.entry(key.peer).or_default().push(key.within()),
            Slot::DeadMedia(key) => media.entry(key.peer).or_default().push(key.within()),
            Slot::DeadVersion(key) => versions.entry(key.message.peer).or_default().push(*key),
            _ => {}
        }
    }
    let dead = dead.into_iter().map(|(peer, ids)| EraseMessages { peer, ids, until: None });
    let media = media.into_iter().map(|(peer, ids)| EraseMedia { peer, ids, kinds: Vec::new(), until: None });
    let versions = versions.into_iter().map(|(peer, keys)| EraseVersions { peer, keys, until: None });
    let erased = dead.map(Body::EraseMessages).chain(media.map(Body::EraseMedia));
    erased.chain(versions.map(Body::EraseVersions)).collect()
}

/// Whether the record erases what the slot says was erased by another device at `at`.
fn covers(body: &Body, slot: &Slot, at: u64) -> bool {
    let (message, version) = match slot {
        Slot::Dead(key) | Slot::DeadMedia(key) => (key, None),
        Slot::DeadVersion(key) | Slot::Version(key) => (&key.message, Some(key)),
        _ => return false,
    };
    // It had been saved before it was erased.
    let late = |until: &Option<u32>| until.is_some_and(|until| u64::from(until) * 1000 + 999 >= at);
    let named = |ids: &[MsgId]| ids.binary_search(&message.within()).is_ok();
    match body {
        Body::EraseMessages(erase) => erase.peer == message.peer && (named(&erase.ids) || late(&erase.until)),
        Body::EraseMedia(EraseMedia { peer, ids, kinds, until }) => {
            let media = *peer == message.peer && matches!(slot, Slot::DeadMedia(_));
            media && (named(ids) || (kinds.is_empty() && late(until)))
        }
        Body::EraseVersions(erase) => {
            let named = version.is_some_and(|version| erase.keys.binary_search(version).is_ok());
            erase.peer == message.peer && version.is_some() && (named || late(&erase.until))
        }
        _ => false,
    }
}

impl Engine {
    /// Whether what this record brings has been erased by another device and is still kept.
    pub(super) fn is_hidden(&self, scope: Scope, body: &Body) -> bool {
        let hidden = |slot: Slot| self.hidden.contains_key(&(scope, slot));
        match body {
            Body::File(File { target, .. }) => {
                let message = *target.message();
                let version = matches!(target, Target::Version(key) if hidden(Slot::DeadVersion(*key)));
                version || hidden(Slot::Dead(message)) || hidden(Slot::DeadMedia(message))
            }
            body => self.states[scope as usize].slot_of(body).is_some_and(hidden),
        }
    }

    /// The user has erased this here: also what another device had erased before and this one still keeps.
    pub(super) fn erased_by_user(&mut self, scope: Scope, body: &Body) {
        let state = &mut self.states[scope as usize];
        let hidden = self.hidden.iter().filter(|((s, slot), at)| *s == scope && covers(body, slot, **at));
        state.touch(hidden.map(|((_, slot), _)| slot.clone()).collect());
        let touched = state.take_touched();
        self.erased_here.extend(touched.iter().filter(|slot| is_erasure(slot)).map(|slot| (scope, slot.clone())));
        state.touch(touched);
    }

    /// Takes note of a change of the state: an erasure has come, or, if it is not `there`, has gone.
    pub(super) fn note_erased(&mut self, now: u64, scope: Scope, slot: &Slot, there: bool) {
        let key = (scope, slot.clone());
        let hides = match slot {
            // It has gone with its message. Nobody else will remember that it was there.
            Slot::Version(version) => !there && self.hidden.contains_key(&(scope, Slot::Dead(version.message))),
            slot if is_erasure(slot) => there && !self.erased_here.contains(&key),
            _ => return,
        };
        if !hides {
            self.unhide(&key);
        } else if !self.hidden.contains_key(&key) {
            self.put(hidden_row(&key), encoded(&now));
            self.hidden.insert(key, now);
        }
    }

    /// The same for all changes of this call so far, before it ends.
    pub(super) fn note_all_erased(&mut self, now: u64) {
        for scope in Scope::ALL {
            let touched = self.states[scope as usize].take_touched();
            for slot in &touched {
                let there = !self.states[scope as usize].stored(slot).is_empty();
                self.note_erased(now, scope, slot, there);
            }
            self.states[scope as usize].touch(touched);
        }
    }

    fn unhide(&mut self, key: &(Scope, Slot)) {
        if self.hidden.remove(key).is_some() {
            self.delete(hidden_row(key), Class::Plain);
        }
    }

    /// The server is not to be told yet that these files are garbage: a record of another device has erased them.
    pub(super) fn keep_blobs(&mut self, now: u64, blobs: impl IntoIterator<Item = Id>) {
        for blob in blobs {
            if !self.kept.contains_key(&blob) {
                self.put(row(KEPT_BLOB, &[&blob]), encoded(&now));
                self.kept.insert(blob, now);
            }
        }
    }

    /// What was hidden by a clock that was ahead has been so since now: otherwise it would stay for as long.
    pub(super) fn date_hidden(&mut self, now: u64) {
        let hidden: Vec<_> = self.hidden.iter().filter(|(_, at)| **at > now).map(|(key, _)| key.clone()).collect();
        for key in hidden {
            self.put(hidden_row(&key), encoded(&now));
            self.hidden.insert(key, now);
        }
        let kept: Vec<Id> = self.kept.iter().filter(|(_, at)| **at > now).map(|(blob, _)| *blob).collect();
        for blob in kept {
            self.put(row(KEPT_BLOB, &[&blob]), encoded(&now));
            self.kept.insert(blob, now);
        }
    }

    /// Once a day, if nothing is about to be taken back: what has been hidden for long enough may be deleted.
    pub(super) fn delete_for_good(&mut self, now: u64) {
        let due = |at: &u64| at.saturating_add(KEPT) <= now;
        for scope in Scope::ALL {
            let old = self.hidden.iter().filter(|((s, _), at)| *s == scope && due(at));
            let old: Vec<_> = old.map(|(key, _)| key.clone()).collect();
            old.iter().for_each(|key| self.unhide(key));
            for body in erasures(old.iter().map(|(_, slot)| slot)) {
                self.event(Event::Merged(Merged { scope, body }));
            }
        }
        let old: Vec<Id> = self.kept.iter().filter(|(_, at)| due(at)).map(|(blob, _)| *blob).collect();
        if !old.is_empty() {
            // Of what was taken back nobody else tells the server that it is garbage now.
            let stored = self.stored_blobs();
            self.meta.tidy |= old.iter().any(|blob| !stored.contains(blob));
        }
        for blob in old {
            self.kept.remove(&blob);
            self.delete(row(KEPT_BLOB, &[&blob]), Class::Plain);
        }
    }

    /// The state of a scope has been made anew: tells once what does not count any more, and which erasures do not. What
    /// becomes of it is for the user to say: no link shows whether it was taken back rightly. `left_out`: copies saved
    /// before that may be missing only because they were too old for the server.
    /// `by`: of whose records some do not count.
    pub(super) fn tell_gone(&mut self, scope: Scope, old: &State, left_out: u32, by: &[Id]) {
        let new = &self.states[scope as usize];
        let lost = old.lost(new).filter(|(_, saved)| saved.is_none_or(|saved| saved >= left_out));
        let lost: BTreeSet<Slot> = lost.map(|(slot, _)| slot).collect();
        let with_message = |target: &Target| match target {
            Target::Copy(key) => lost.contains(&Slot::Item(*key)),
            Target::Version(key) => lost.contains(&Slot::Version(*key)),
        };
        let what = lost.iter().filter_map(|slot| match slot {
            Slot::Item(key) => Some(Lost::Message(Target::Copy(*key))),
            Slot::Version(key) => Some(Lost::Message(Target::Version(*key))),
            Slot::Files(target) if !with_message(target) => Some(Lost::File(target.clone())),
            Slot::Seen(place) => Some(Lost::Seen(*place)),
            Slot::Setting(key) => Some(Lost::Setting(key.clone())),
            _ => None,
        });
        let gone: Vec<Lost> = what.collect();

        // Those were deleted for good long ago.
        let before = old.slots().filter(is_erasure).map(|slot| (scope, slot));
        self.erased_here.extend(before.filter(|key| !self.hidden.contains_key(key)));
        let hidden = self.hidden.keys().filter(|(s, _)| *s == scope).map(|(_, slot)| slot);
        let back: Vec<Slot> = hidden.filter(|slot| !new.has_erased(slot)).cloned().collect();
        // Whoever has saved that does not count either. If it may only have been too old, it stays.
        let both = back.iter().filter_map(|slot| match slot {
            Slot::Dead(key) => Some((Slot::Item(*key), Target::Copy(*key))),
            Slot::DeadVersion(key) | Slot::Version(key) => Some((Slot::Version(*key), Target::Version(*key))),
            _ => None,
        });
        let both = both.filter(|(slot, _)| left_out == 0 && new.stored(slot).is_empty());
        let gone = gone.into_iter().chain(both.map(|(_, target)| Lost::Message(target)));
        let gone = gone.map(|what| Event::Gone(Gone { scope, what, by: by.to_vec() }));
        let back = erasures(&back).into_iter().map(|body| Event::Returned(Merged { scope, body }));
        let events: Vec<Event> = back.chain(gone).collect();
        self.out.events.extend(events);
    }
}

fn hidden_row((scope, slot): &(Scope, Slot)) -> Vec<u8> {
    row(HIDDEN, &[&[*scope as u8], &encoded(slot)])
}
