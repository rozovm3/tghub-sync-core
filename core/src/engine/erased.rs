//! What other devices have erased. It is hidden at once, but a client deletes it for good only some days later: the
//! erasure may have come from a stolen device and be taken back (see `trust.rs`), and then nobody else may have the
//! texts and files any more. What the user erases on this device is deleted at once.

use alloc::vec::Vec;

use super::*;
use crate::merge::{ALWAYS, Slot, erased_media};
use crate::record::{
    Body, EraseMedia, EraseMessages, EraseVersions, File, MsgId, MsgKey, Peer, Target, VersionKey,
};

/// How long what others have erased is kept.
pub(super) const KEPT: u64 = 7 * DAY;

/// What another device has erased: where, what, and media saved up to when, otherwise [`ALWAYS`]. Several erasures of the
/// same media may come one after the other, and each of them may be taken back.
pub(super) type Hidden = (Scope, Slot, u32);

/// Whether the slot says that something has been erased.
pub(super) fn is_erasure(slot: &Slot) -> bool {
    matches!(slot, Slot::Dead(_) | Slot::DeadVersion(_) | Slot::DeadMedia(_))
}

/// The erasures these slots stand for, as few records. With each slot up to when, if it is about media.
pub(super) fn erasures<'a>(slots: impl IntoIterator<Item = (&'a Slot, u32)>) -> Vec<Body> {
    let mut dead = BTreeMap::<Peer, Vec<MsgId>>::new();
    let mut media = BTreeMap::<(Peer, u32), Vec<MsgId>>::new();
    let mut versions = BTreeMap::<Peer, Vec<VersionKey>>::new();
    for (slot, until) in slots {
        match slot {
            Slot::Dead(key) => dead.entry(key.peer).or_default().push(key.within()),
            Slot::DeadMedia(key) => media.entry((key.peer, until)).or_default().push(key.within()),
            Slot::DeadVersion(key) => versions.entry(key.message.peer).or_default().push(*key),
            _ => {}
        }
    }
    let dead = dead.into_iter().map(|(peer, ids)| EraseMessages { peer, ids, until: None });
    let media = media.into_iter().map(|((peer, until), ids)| erased_media(peer, ids, until));
    let versions = versions.into_iter().map(|(peer, keys)| EraseVersions { peer, keys, until: None });
    let erased = dead.map(Body::EraseMessages).chain(media);
    erased.chain(versions.map(Body::EraseVersions)).collect()
}

/// Whether the record erases what the slot says was erased by another device at `at`; of media up to when.
fn covers(body: &Body, slot: &Slot, until: u32, at: u64) -> Option<u32> {
    let (message, version) = match slot {
        Slot::Dead(key) | Slot::DeadMedia(key) => (key, None),
        Slot::DeadVersion(key) | Slot::Version(key) => (&key.message, Some(key)),
        _ => return None,
    };
    // It had been saved before it was erased.
    let late = |until: &Option<u32>| until.is_some_and(|until| u64::from(until) * 1000 + 999 >= at);
    let named = |ids: &[MsgId]| ids.binary_search(&message.within()).is_ok();
    let covered = match body {
        Body::EraseMessages(erase) => erase.peer == message.peer && (named(&erase.ids) || late(&erase.until)),
        Body::EraseMedia(erase) => {
            let media = erase.peer == message.peer && matches!(slot, Slot::DeadMedia(_)) && named(&erase.ids);
            return media.then(|| erase.until.unwrap_or(ALWAYS).min(until));
        }
        Body::EraseVersions(erase) => {
            let named = version.is_some_and(|version| erase.keys.binary_search(version).is_ok());
            erase.peer == message.peer && version.is_some() && (named || late(&erase.until))
        }
        _ => false,
    };
    covered.then_some(until)
}

impl Engine {
    /// The user erases what is there now, whatever the clock of the client says. If media of a message was saved by a
    /// clock that is ahead, its time says nothing, and all media of that message is meant.
    pub(super) fn by_the_clock(&self, now: u64, scope: Scope, body: Body) -> Vec<Body> {
        let Body::EraseMedia(EraseMedia { peer, ids, kinds, until: Some(until) }) = body else {
            return Vec::from([body]);
        };
        let state = &self.states[scope as usize];
        let ahead = |id: &MsgId| state.has_media_ahead(&MsgKey::new(peer, *id), now / 1000);
        let (all, ids): (Vec<_>, Vec<_>) = ids.into_iter().partition(ahead);
        let all = (!all.is_empty()).then(|| erased_media(peer, all, ALWAYS));
        let of = |ids, kinds, until| Body::EraseMedia(EraseMedia { peer, ids, kinds, until: Some(until) });
        let time = u32::try_from(now / 1000).unwrap_or(u32::MAX);
        // Media of the whole chat may have been saved by the same clock: that waits for its time.
        let (kinds, whole) = if until > time { (Vec::new(), kinds) } else { (kinds, Vec::new()) };
        let named = (!ids.is_empty() || !kinds.is_empty()).then(|| of(ids, kinds, until.min(time)));
        let whole = (!whole.is_empty()).then(|| of(Vec::new(), whole, until));
        named.into_iter().chain(whole).chain(all).collect()
    }

    /// Whether what this record brings has been erased by another device and is still kept.
    pub(super) fn is_hidden(&self, scope: Scope, body: &Body) -> bool {
        let hidden = |slot: Slot| self.still_kept(scope, &slot).next().is_some();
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
        let touched = state.take_touched();
        let new = touched.iter().filter(|slot| is_erasure(slot)).map(|slot| (slot.clone(), state.until(slot)));
        let hidden = self.hidden.iter().filter(|((s, ..), _)| *s == scope);
        let hidden =
            hidden.filter_map(|((_, slot, until), at)| Some((slot.clone(), covers(body, slot, *until, *at)?)));
        let erased: Vec<_> = new.chain(hidden).collect();
        state.touch(touched);
        state.touch(erased.iter().map(|(slot, _)| slot.clone()).collect());
        for (slot, until) in erased {
            let known = self.erased_here.entry((scope, slot)).or_default();
            *known = until.max(*known);
        }
    }

    fn erased_here(&self, scope: Scope, slot: &Slot) -> Option<u32> {
        self.erased_here.get(&(scope, slot.clone())).copied()
    }

    /// What of the slot other devices have erased and this one still keeps.
    fn still_kept(&self, scope: Scope, slot: &Slot) -> impl Iterator<Item = &Hidden> {
        let range = (scope, slot.clone(), 0)..=(scope, slot.clone(), ALWAYS);
        self.hidden.range(range).map(|(key, _)| key)
    }

    /// Of the media erased of these messages: what is still kept, and what is not.
    pub(super) fn media_erased(
        &self,
        scope: Scope,
        messages: impl IntoIterator<Item = MsgKey>,
    ) -> [Vec<(Slot, u32)>; 2] {
        let (mut hidden, mut erased) = (Vec::new(), Vec::new());
        for key in messages {
            let Some(until) = self.states[scope as usize].media_erased(&key) else { continue };
            let slot = Slot::DeadMedia(key);
            let kept = self.hidden.contains_key(&(scope, slot.clone(), until));
            let here = self.erased_here.get(&(scope, slot.clone())).copied();
            if kept {
                hidden.push((slot.clone(), until));
            }
            erased.extend(if kept { here } else { Some(until) }.map(|until| (slot, until)));
        }
        [hidden, erased]
    }

    /// Takes note of a change of the state: an erasure has come or has gone.
    pub(super) fn note_erased(&mut self, now: u64, scope: Scope, slot: &Slot) {
        let state = &self.states[scope as usize];
        let there = match slot {
            Slot::DeadMedia(key) => state.media_erased(key).is_some(),
            slot => !state.stored(slot).is_empty(),
        };
        let until = state.until(slot);
        if let Some((message, until)) = state.erased_with(slot) {
            // Only now is it known that this erasure includes it. So it is kept for as long as if it had come now.
            let slot = Slot::DeadMedia(message);
            if self.erased_here(scope, &slot).is_none_or(|here| here < until) {
                self.hide((scope, slot, until), now);
            }
        }
        let here = self.erased_here(scope, slot);
        let stays = |kept: u32| match slot {
            // It has gone with its message. Nobody else will remember that it was there.
            Slot::Version(version) => {
                !there && self.hidden.contains_key(&(scope, Slot::Dead(version.message), ALWAYS))
            }
            // Of media what counts now may be less than it was.
            slot => is_erasure(slot) && there && kept <= until && here.is_none_or(|here| here < kept),
        };
        let hides = stays(until);
        let gone: Vec<_> = self.still_kept(scope, slot).filter(|(.., kept)| !stays(*kept)).cloned().collect();
        gone.iter().for_each(|key| self.unhide(key));
        if let Slot::DeadMedia(message) = slot {
            // A version has changed or gone, and with it less is erased than was told. What still is follows.
            let more = gone.iter().filter(|(.., kept)| !self.states[scope as usize].has_erased(slot, *kept));
            let more = more.map(|(.., kept)| erased_media(message.peer, [message.within()].into(), *kept));
            let more: Vec<_> = more.map(|body| Event::Returned(Merged { scope, body })).collect();
            self.out.events.extend(more);
        }
        let key = (scope, slot.clone(), until);
        if hides && !self.hidden.contains_key(&key) {
            self.hide(key, now);
        }
    }

    fn hide(&mut self, key: Hidden, now: u64) {
        self.put(hidden_row(&key), encoded(&now));
        self.hidden.insert(key, now);
    }

    /// The same for all changes of this call so far, before it ends.
    pub(super) fn note_all_erased(&mut self, now: u64) {
        for scope in Scope::ALL {
            let touched = self.states[scope as usize].take_touched();
            for slot in &touched {
                self.note_erased(now, scope, slot);
            }
            self.states[scope as usize].touch(touched);
        }
    }

    fn unhide(&mut self, key: &Hidden) {
        if self.hidden.remove(key).is_some() {
            self.delete(hidden_row(key), Class::Plain);
        }
    }

    /// The server is not to be told yet that these files are garbage: a record of another device may have erased them.
    /// Those that were needed until now have their week from now, also if they had been named before.
    pub(super) fn keep_blobs(&mut self, now: u64, blobs: impl IntoIterator<Item = (Id, bool)>) {
        for (blob, needed) in blobs {
            let known = self.kept.get(&blob);
            if known.is_none() || needed && known != Some(&now) {
                self.put(row(KEPT_BLOB, &[&blob]), encoded(&now));
                self.kept.insert(blob, now);
            }
        }
    }

    /// What was hidden by a clock that was ahead has been so since now: otherwise it would stay for as long.
    pub(super) fn date_hidden(&mut self, now: u64) {
        let hidden: Vec<_> = self.hidden.iter().filter(|(_, at)| **at > now).map(|(key, _)| key.clone()).collect();
        hidden.into_iter().for_each(|key| self.hide(key, now));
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
            let old = self.hidden.iter().filter(|((s, ..), at)| *s == scope && due(at));
            let old: Vec<_> = old.map(|(key, _)| key.clone()).collect();
            old.iter().for_each(|key| self.unhide(key));
            for body in erasures(old.iter().map(|(_, slot, until)| (slot, *until))) {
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
        let before = old.slots().filter(is_erasure).chain(old.erased_by_kinds());
        let before = before.map(|slot| (scope, slot.clone(), old.until(&slot)));
        let before = before.filter(|key| !self.hidden.contains_key(key));
        self.erased_here.extend(before.map(|(scope, slot, until)| ((scope, slot), until)));
        let hidden = self.hidden.keys().filter(|(s, ..)| *s == scope).map(|(_, slot, until)| (slot, *until));
        // The erasure may still count, but no longer include all it did. What it does include is told again.
        let freed = |slot: &Slot| matches!(slot, Slot::DeadMedia(message) if old.has_freed(new, *message));
        let back = hidden.filter(|(slot, until)| !new.has_erased(slot, *until) || freed(slot));
        let back: Vec<(&Slot, u32)> = back.collect();
        // Whoever has saved that does not count either. If it may only have been too old, it stays.
        let both = back.iter().filter_map(|(slot, _)| match slot {
            Slot::Dead(key) => Some((Slot::Item(*key), Target::Copy(*key))),
            Slot::DeadVersion(key) | Slot::Version(key) => Some((Slot::Version(*key), Target::Version(*key))),
            _ => None,
        });
        let both = both.filter(|(slot, _)| left_out == 0 && new.stored(slot).is_empty());
        let gone = gone.into_iter().chain(both.map(|(_, target)| Lost::Message(target)));
        let gone = gone.map(|what| Event::Gone(Gone { scope, what, by: by.to_vec() }));
        let back = erasures(back.iter().copied()).into_iter().map(|body| Event::Returned(Merged { scope, body }));
        let events: Vec<Event> = back.chain(gone).collect();
        self.out.events.extend(events);
        // `Returned` has told that, so [`Engine::note_erased`] is not to tell it again.
        let new = &self.states[scope as usize];
        let media = self.hidden.keys().filter(|(s, slot, _)| *s == scope && matches!(slot, Slot::DeadMedia(_)));
        let told: Vec<_> = media.filter(|(_, slot, until)| !new.has_erased(slot, *until)).cloned().collect();
        told.iter().for_each(|key| self.unhide(key));
    }
}

fn hidden_row((scope, slot, until): &Hidden) -> Vec<u8> {
    match *until {
        ALWAYS => row(HIDDEN, &[&[*scope as u8], &encoded(slot)]),
        until => row(HIDDEN_MEDIA, &[&[*scope as u8], &until.to_be_bytes(), &encoded(slot)]),
    }
}
