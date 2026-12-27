//! Snapshots: writing one when much has come since the last, and starting from one when the server has deleted the
//! records this device has not read.

use alloc::vec::Vec;

use super::files::Pass;
use super::logs::{Contents, Read};
use super::*;
use crate::api::{PartOf, Position, PutSnapshot};
use crate::blob::{PART, TAG};
use crate::chain::LogHead;
use crate::envelope::{Header, Log};
use crate::record::{Announcement, Body, Evict};
use crate::snapshot::{self, Opening, Pending, Place};

/// Records and bytes after which a snapshot is worth its size.
#[cfg(not(test))]
const RECORDS: u64 = 10_000;
#[cfg(test)]
const RECORDS: u64 = 40;
const BYTES: u64 = 50 * 1024 * 1024;
/// While old copies are to leave the server: they do so only with a snapshot.
const TERM_PAUSE: u64 = 7 * DAY;
/// A state that cannot be made anew for so long stays as it is.
const HOPELESS: u64 = 3 * DAY;
/// After a snapshot could not be written, or none could be read.
const SNAPSHOT_PAUSE: u64 = HOUR;

/// A snapshot on its way to the server. It is not saved: after a restart another one is written.
pub(super) struct Writing {
    pub scope: Scope,
    pub blob: Id,
    pub parts: Vec<Vec<u8>>,
    pub pass: Pass,
    announcement: Announcement,
    pub covers: Vec<Position>,
}

/// Beginning from snapshots. Nothing of it is merged or saved before the log of its author has proved each of them.
#[derive(Default)]
pub(super) struct Starting {
    list: Option<Vec<api::Snapshot>>,
    refused: BTreeSet<Id>,
    opening: Option<(Candidate, Option<Opening>, u32)>,
    read: Vec<(Candidate, Pending)>,
    /// Where the logs are read from here on.
    pub logs: Option<BTreeMap<Id, Reading>>,
    pub aside: Vec<Read>,
    /// The state is to be replaced, not added to: see [`Engine::must_rebuild`].
    anew: bool,
    /// Only for what this device could not read: it can go on without.
    healing: bool,
}

#[derive(Clone, Copy)]
struct Candidate {
    scope: Scope,
    author: Id,
    blob: Id,
}

impl Starting {
    /// Begins again without the snapshots that were no good.
    pub fn restart(&mut self) {
        *self = Self {
            refused: core::mem::take(&mut self.refused),
            anew: self.anew,
            healing: self.healing,
            ..Self::default()
        };
    }

    /// Those of the snapshots read that say the log goes exactly to `head`.
    pub fn naming(&self, device: &Id, head: &LogHead) -> BTreeSet<Id> {
        let names =
            |pending: &Pending| pending.logs().iter().any(|log| log.device == *device && log.head == *head);
        self.read.iter().filter(|(_, pending)| names(pending)).map(|(candidate, _)| candidate.blob).collect()
    }

    /// Reads the logs from their first records, without a snapshot.
    pub fn is_from_beginning(&self) -> bool {
        self.anew && self.logs.is_some() && self.read.is_empty()
    }
}

impl Engine {
    // ------------------------------------------------------------ writing

    pub(super) fn write_snapshots(&mut self, at: &mut Moment) {
        let now = at.now;
        let busy = !self.writing.is_empty() || !self.meta.written.is_empty();
        // A snapshot must not carry on what does not count, nor pass over what others can still read.
        if busy || self.must_rebuild() || self.has_holes() || self.snapshot_pause > now {
            return;
        }
        // Nor may it say what the others have not been told: see `drop_moot`.
        if self.unsent() < self.queue.len() {
            return;
        }
        let (Some(chain), id) = (&self.chain, self.id()) else { return };
        let turn = self.turn();
        let term = self.terms(now).copies > 0;
        let due = self.meta.fresh.iter().any(|fresh| {
            let more = |limit: u64| limit + limit / 4 * turn;
            let old = term && fresh.records > 0 && now.saturating_sub(fresh.at) >= TERM_PAUSE + DAY * turn;
            fresh.records >= more(RECORDS) || fresh.bytes >= more(BYTES) || old
        });
        if !due {
            return;
        }
        // The server deletes records only up to where the snapshots of all scopes reach.
        let used = |scope: &Scope| *scope == Scope::Main || self.meta.fresh.iter().any(|f| f.scope == *scope);
        let scopes: Vec<_> = Scope::ALL.into_iter().filter(|s| used(s) && chain.is_member(&id, *s)).collect();
        for scope in scopes {
            match self.write_snapshot(at, scope) {
                Some(writing) => self.writing.push(writing),
                None => self.snapshot_pause = now.saturating_add(SNAPSHOT_PAUSE),
            }
        }
    }

    /// The place of this device among those connected. One device is enough for what all could do; the next in line does
    /// it only if the first is not there.
    fn turn(&self) -> u64 {
        let connected = self.chain.iter().flat_map(Chain::devices).filter(|device| device.left.is_none());
        let id = self.id();
        connected.filter(|device| device.keys.id < id).count() as u64
    }

    pub(super) fn write_snapshot(&self, at: &mut Moment, scope: Scope) -> Option<Writing> {
        let chain = self.chain.as_ref()?;
        let epoch = chain.epoch(scope)?;
        let secret = self.secrets.get(&(scope, epoch))?;
        let place = Place { account: chain.account, user: self.user, scope, epoch, blob: at.random.take() };
        let logs: Vec<Log> = self.logs.values().map(|reading| reading.log.clone()).collect();
        let (state, mut parts) = (&self.states[scope as usize], Vec::new());
        let mut out = |part| parts.push(part);
        // Nobody else has the settings.
        let terms = self.terms(at.now);
        let announcement = snapshot::write(&place, secret, chain, &logs, state, terms, &mut out).ok()?;
        let covers = self.read_so_far();
        Some(Writing { scope, blob: place.blob, parts, pass: Pass::default(), announcement, covers })
    }

    /// The file is on the server: announces it.
    pub(super) fn snapshot_stored(&mut self, now: u64, writing: Writing) {
        let Writing { scope, blob, announcement, covers, .. } = writing;
        if let Some(record) = self.write(now, scope, Body::Snapshot(announcement)) {
            self.meta.written.push(Written { scope, blob, covers, record });
        }
        let fresh = self.fresh(now, scope);
        (fresh.records, fresh.bytes, fresh.at) = (0, 0, now);
    }

    pub(super) fn next_snapshot_call(&mut self) -> Option<(Job, Ask)> {
        let written = self.meta.written.iter().find(|written| !self.is_queued(written.record))?;
        let Written { scope, blob, covers, .. } = written.clone();
        Some((Job::PutSnapshot(blob), Ask::Call(Call::PutSnapshot(PutSnapshot { scope, blob, covers }))))
    }

    // ------------------------------------------------------------ starting

    pub(super) fn next_to_start(&mut self, at: &mut Moment) -> Option<(Job, Ask)> {
        let (chain, id) = (self.chain.as_ref()?, self.id());
        let scopes: Vec<_> = Scope::ALL.into_iter().filter(|scope| chain.is_member(&id, *scope)).collect();
        let starting = self.starting.as_mut()?;
        let Some(list) = &starting.list else {
            return Some((Job::ListSnapshots, Ask::Call(Call::Snapshots(()))));
        };
        if starting.logs.is_none() && starting.opening.is_none() {
            let unread = |scope: &&Scope| !starting.read.iter().any(|(candidate, _)| candidate.scope == **scope);
            for scope in scopes.iter().filter(unread) {
                let good = |s: &&api::Snapshot| s.scope == *scope && !starting.refused.contains(&s.blob);
                match list.iter().find(good) {
                    Some(found) => {
                        let candidate = Candidate { scope: *scope, author: found.device, blob: found.blob };
                        starting.opening = Some((candidate, None, 0));
                        break;
                    }
                    // Nothing has ever been written to it.
                    None if *scope == Scope::Sensitive && list.iter().all(|s| s.scope != *scope) => {}
                    // Perhaps nothing has been deleted yet.
                    None if starting.anew => {
                        starting.read.clear();
                        starting.logs = Some(BTreeMap::new());
                        break;
                    }
                    None if starting.healing => {
                        self.starting = None;
                        self.heal_at = at.now.saturating_add(DAY);
                        return self.next_for_space(at, false);
                    }
                    None => {
                        let scope = *scope;
                        self.starting = Some(Starting::default());
                        self.warn(Warning::NoSnapshot(scope));
                        // Whoever is to go may be the reason.
                        if !self.links_first && self.has_urgent_link() {
                            (self.links_first, self.ends) = (true, None);
                            return self.next_for_space(at, false);
                        }
                        self.lanes[SPACE].pause(at.now, SNAPSHOT_PAUSE, false);
                        return None;
                    }
                }
            }
        }
        if let Some((candidate, _, index)) = &starting.opening {
            let part = PartOf { blob: candidate.blob, index: *index };
            return Some((Job::SnapshotPart, Ask::Call(Call::GetPart(part))));
        }
        if starting.logs.is_none() {
            let own = self.logs.values().filter(|_| !starting.anew).map(|reading| reading.log.clone());
            let own: Vec<Log> = own.collect();
            let read: Vec<&[Log]> = starting.read.iter().map(|(_, pending)| pending.logs()).collect();
            let Ok(logs) = snapshot::start(&own, &read) else {
                // Which of them is wrong cannot be told, and none has been proved yet.
                self.snapshots_refused();
                self.lanes[SPACE].fail(at.now);
                return None;
            };
            let forked = |device: &Id| self.meta.forked.contains(device);
            let floor =
                |device: &Id| self.logs.get(device).filter(|_| !forked(device)).map_or(0, |reading| reading.floor);
            let logs = logs.into_iter().map(|log| (log.device, Reading { floor: floor(&log.device), log }));
            starting.logs = Some(logs.collect());
        }
        Some((Job::Wait, self.wait(0)))
    }

    pub(super) fn snapshots_listed(&mut self, list: Vec<api::Snapshot>) {
        match &mut self.starting {
            Some(starting) => starting.list = Some(list),
            None => self.listed_snapshots = Some(list),
        }
    }

    /// `false`: ask again later.
    pub(super) fn snapshot_part(&mut self, now: u64, part: &[u8]) -> bool {
        let Some(starting) = &mut self.starting else { return true };
        let Some((candidate, opening, index)) = &mut starting.opening else { return true };
        let candidate = *candidate;
        // The server does not say how many parts there are: a full one may be the last or not.
        let ends: &[bool] = if part.len() == PART + TAG { &[false, true] } else { &[true] };
        let mut last = None;
        match opening {
            Some(opening) => last = ends.iter().copied().find(|last| opening.add(part, *last).is_ok()),
            // Nor in which epoch it was written: the newest, most likely.
            None => {
                let secrets = self.secrets.range((candidate.scope, 0)..=(candidate.scope, u32::MAX)).rev();
                'found: for ((scope, epoch), secret) in secrets {
                    let Candidate { blob, .. } = candidate;
                    let account = self.me.as_ref().map_or([0; 16], |me| me.space);
                    let place = Place { account, user: self.user, scope: *scope, epoch: *epoch, blob };
                    for end in ends {
                        let mut attempt = Opening::new(place, secret, now / 1000);
                        if attempt.add(part, *end).is_ok() {
                            (*opening, last) = (Some(attempt), Some(*end));
                            break 'found;
                        }
                    }
                }
            }
        }
        *index += 1;
        match last {
            Some(false) => {}
            Some(true) => match starting.opening.take().and_then(|(_, opening, _)| opening?.finish().ok()) {
                Some(pending) => starting.read.push((candidate, pending)),
                None => self.snapshot_unusable(),
            },
            None => self.snapshot_unusable(),
        }
        true
    }

    /// The one being read is no good: takes the one before it.
    pub(super) fn snapshot_unusable(&mut self) {
        let Some(starting) = &mut self.starting else { return };
        if let Some((candidate, ..)) = starting.opening.take() {
            starting.refused.insert(candidate.blob);
        }
    }

    /// These name ends of logs that the server's envelopes contradict.
    pub(super) fn snapshots_untrue(&mut self, blobs: BTreeSet<Id>) {
        if let Some(starting) = &mut self.starting {
            starting.refused.extend(blobs);
            starting.restart();
        }
    }

    // ------------------------------------------------------------ what could not be read

    pub(super) fn note_hole(&mut self, scope: Scope, device: Id, seq: u64) {
        match self.meta.holes.iter_mut().find(|hole| (hole.scope, hole.device) == (scope, device)) {
            Some(hole) => (hole.first, hole.last) = (hole.first.min(seq), hole.last.max(seq)),
            None => self.meta.holes.push(Hole { scope, device, first: seq, last: seq }),
        }
    }

    /// The records this device could not read and that count, if it is to have them.
    pub(super) fn holes(&self) -> impl Iterator<Item = &Hole> {
        let member = |scope| self.chain.as_ref().is_some_and(|chain| chain.is_member(&self.id(), scope));
        self.meta.holes.iter().filter(move |hole| member(hole.scope) && hole.first <= self.end_of(&hole.device))
    }

    pub(super) fn has_holes(&self) -> bool {
        self.holes().next().is_some()
    }

    /// Whether this device knows everything there is, so that it can tell what nobody needs.
    pub(super) fn sees_all(&self) -> bool {
        let member = self.chain.as_ref().is_some_and(|chain| chain.is_member(&self.id(), Scope::Sensitive));
        member && !self.has_holes() && !self.states.iter().any(State::has_unknown)
    }

    pub(super) fn wants_to_heal(&self, now: u64) -> bool {
        self.listed_snapshots.is_none() && self.heal_at <= now && self.has_holes()
    }

    /// Takes in what another device could read, if there is a snapshot with it.
    pub(super) fn begin_healing(&mut self, now: u64) -> bool {
        if self.heal_at > now || !self.has_holes() {
            return false;
        }
        self.heal_at = now.saturating_add(SNAPSHOT_PAUSE);
        let list = self.listed_snapshots.take().unwrap_or_default();
        if list.is_empty() {
            return self.heal_with_announced(now);
        }
        let covers = |hole: &Hole| {
            let newest = list.iter().find(|snapshot| snapshot.scope == hole.scope);
            let covered = newest.and_then(|s| s.covers.iter().find(|position| position.device == hole.device));
            covered.is_some_and(|covered| covered.seq >= hole.last.min(self.end_of(&hole.device)))
        };
        if !self.holes().all(covers) {
            return false;
        }
        self.starting = Some(Starting { list: Some(list), healing: true, ..Starting::default() });
        true
    }

    /// As long as the server has all records it lists no snapshots, but the logs name them. What they cover is known
    /// only when they have been read, so each is tried once.
    fn heal_with_announced(&mut self, now: u64) -> bool {
        self.heal_at = now.saturating_add(DAY);
        let id = self.id();
        let mut list: Vec<api::Snapshot> = Vec::new();
        for known in self.meta.announced.iter().rev().filter(|known| known.author != id) {
            if list.iter().all(|snapshot| snapshot.scope != known.scope) {
                let (scope, device, blob) = (known.scope, known.author, known.announcement.blob);
                list.push(api::Snapshot { scope, device, blob, covers: Vec::new() });
            }
        }
        if !self.holes().all(|hole| list.iter().any(|snapshot| snapshot.scope == hole.scope))
            || !list.iter().any(|snapshot| self.tried.insert(snapshot.blob))
        {
            return false;
        }
        self.starting = Some(Starting { list: Some(list), healing: true, ..Starting::default() });
        true
    }

    /// None of those read is any good.
    pub(super) fn snapshots_refused(&mut self) {
        let Some(starting) = &mut self.starting else { return };
        let blobs: Vec<Id> = starting.read.iter().map(|(candidate, _)| candidate.blob).collect();
        starting.refused.extend(blobs);
        starting.restart();
    }

    /// All logs have been read to their ends: the announcements must have been there.
    pub(super) fn confirm_snapshots(&mut self, now: u64) {
        let (Some(mut starting), Some(chain)) = (self.starting.take(), &self.chain) else { return };
        let mut logs = starting.logs.take().unwrap_or_default();
        let (mut proved, mut refused) = (Vec::new(), Vec::new());
        let mut covered = BTreeMap::new();
        for (candidate, pending) in core::mem::take(&mut starting.read) {
            let Candidate { scope, author, blob } = candidate;
            let aside = starting.aside.iter().find_map(|read| {
                let Contents::Record(body) = &read.contents else { return None };
                let Body::Snapshot(announcement) = &**body else { return None };
                let this = read.header.device == author && read.scope == scope && announcement.blob == blob;
                this.then_some((read.header.log_seq, announcement))
            });
            let before = self.meta.announced.iter().find(|announced| {
                announced.author == author && announced.scope == scope && announced.announcement.blob == blob
            });
            let announced = aside.or(before.map(|announced| (announced.seq, &announced.announcement)));
            let positions = pending.logs().iter().map(|log| ((scope, log.device), log.head.seq));
            covered.extend(positions);
            let state = announced.zip(logs.get(&author)).and_then(|((seq, announcement), reading)| {
                // Only where it stands in the log is asked for here; the envelope was accepted into it.
                let (account, device, none) = (chain.account, author, [0; 32]);
                let header =
                    Header { account, scope, epoch: 0, device, log_seq: seq, prev: none, chain: (0, none) };
                pending.confirm(chain, &reading.log, &header, announcement).ok()
            });
            match state {
                Some(state) => proved.push((scope, author, state)),
                None => refused.push(blob),
            }
        }
        if !refused.is_empty() {
            starting.refused.extend(refused);
            starting.restart();
            self.starting = Some(starting);
            return;
        }
        if starting.anew {
            // Our own log is the one we have written, not what the server shows of it.
            let own = self.logs.get(&self.id()).cloned();
            let shown = logs.get(&self.id()).map(|reading| reading.log.head);
            if own.as_ref().map(|reading| reading.log.head).filter(|head| head.seq > 0)
                != shown.filter(|h| h.seq > 0)
            {
                return self.rebuild_later(now);
            }
            logs.extend(own.map(|own| (self.id(), own)));
        }
        let whole = proved.is_empty();
        let needed = self.needed_blobs();
        let (by, for_now) = (self.cut_short(), self.must_rebuild());
        let old = core::mem::take(&mut self.states);
        self.follow_chain(now / 1000);
        if starting.anew {
            self.meta.begun.clear();
            self.meta.holes.clear();
            self.meta.forked.clear();
            self.meta.stuck = None;
        }
        self.meta.holes.retain(|hole| covered.get(&(hole.scope, hole.device)).is_none_or(|seq| *seq < hole.last));
        for (scope, author, state) in proved {
            if !self.meta.begun.contains(&author) {
                self.meta.begun.push(author);
            }
            self.states[scope as usize].merge(&state, now / 1000);
        }
        self.changed_logs.extend(logs.keys());
        self.logs = logs;
        starting.aside.into_iter().for_each(|read| self.apply(now, read));
        let id = self.id();
        for Queued { scope, body } in self.queue.values() {
            self.states[*scope as usize].apply(id, body.clone(), now / 1000);
        }
        match starting.anew {
            true => self.replace_states(now, old, whole, &by),
            false => self.join_states(now, old, for_now),
        }
        // Others may have erased some of them.
        let erased: Vec<_> = needed.difference(&self.needed_blobs()).map(|blob| (*blob, true)).collect();
        self.keep_blobs(now, erased);
        self.told.warnings.retain(|warning| !matches!(warning, Warning::NoSnapshot(_)));
    }

    // ------------------------------------------------------------ making a state anew

    /// Whether something has been merged that, by the chain, does not count: records behind the end a log was given
    /// after they had been read. Merging cannot be undone, and without them this device would differ from all others.
    /// Or what a removed device has dated after its removal.
    pub(super) fn must_rebuild(&self) -> bool {
        let Some(chain) = &self.chain else { return false };
        if self.meta.forked.iter().any(|log| self.is_forked(log)) {
            return true;
        }
        let logs: Vec<Log> = self.logs.values().map(|reading| reading.log.clone()).collect();
        self.states.iter().any(|state| state.must_rebuild(chain, &logs))
    }

    /// The devices because of which that is so.
    fn cut_short(&self) -> Vec<Id> {
        let Some(chain) = &self.chain else { return Vec::new() };
        let cut = chain.devices().iter().filter(|device| {
            let beyond = self.logs.get(&device.keys.id).is_some_and(|reading| reading.log.beyond(chain));
            beyond || self.is_forked(&device.keys.id) || self.states.iter().any(|state| state.has_void(device))
        });
        cut.map(|device| device.keys.id).collect()
    }

    pub(super) fn begin_anew(&mut self) {
        self.starting = Some(Starting { anew: true, ..Starting::default() });
        // If a snapshot made of it were registered now, the server would delete what a good one could be made of.
        let written = core::mem::take(&mut self.meta.written).into_iter().map(|written| written.blob);
        let blobs: Vec<Id> = written.chain(self.writing.drain(..).map(|writing| writing.blob)).collect();
        blobs.into_iter().for_each(|blob| self.delete_blob(blob));
    }

    /// There is nothing to make it from. What there is stays, and is not passed on.
    pub(super) fn rebuild_later(&mut self, now: u64) {
        self.starting = None;
        let stuck = now.saturating_sub(*self.meta.stuck.get_or_insert(now));
        // One device is enough: the others begin from its snapshot. Nor is anything to stay that is about to be taken
        // back.
        let hopeless = stuck >= HOPELESS.saturating_add(DAY.saturating_mul(self.turn()));
        if hopeless && self.meta.distrust.is_empty() && self.accept_state(now) {
            return;
        }
        self.rebuild_at = now.saturating_add(DAY);
        self.synced = false;
        self.warn(Warning::NoSnapshot(Scope::Main));
    }

    /// Nobody could make it anew for so long. Then what does not count stays, or no device would ever write a snapshot
    /// again and new ones would find nothing: one link must not do that to a space. `false`: it is not only that.
    fn accept_state(&mut self, now: u64) -> bool {
        if self.meta.forked.iter().any(|log| self.is_forked(log)) {
            return false;
        }
        let Some(chain) = &self.chain else { return false };
        for device in chain.devices() {
            let id = device.keys.id;
            let (Some(left), Some(reading)) = (&device.left, self.logs.get_mut(&id)) else { continue };
            let beyond = reading.log.beyond(chain);
            if beyond {
                reading.log.head = left.log;
                reading.floor = reading.floor.min(left.log.seq);
                self.changed_logs.insert(id);
            }
            if beyond || self.states.iter().any(|state| state.has_void(device)) {
                self.out.events.push(Event::Warning(Warning::StillCounts(id)));
            }
        }
        self.states.iter_mut().for_each(State::accept);
        self.meta.stuck = None;
        // Now a snapshot is due, whoever is the first to write it.
        self.fresh(now, Scope::Main).records = RECORDS * 10;
        true
    }

    /// Tells the client what is not there any more. `whole`: nothing can be missing for another reason.
    fn replace_states(&mut self, now: u64, old: [State; 2], whole: bool, by: &[Id]) {
        self.raise_left_out(old[Scope::Main as usize].terms(now / 1000).copies);
        self.raise_left_out(self.states[Scope::Main as usize].terms(now / 1000).copies);
        let left_out = if whole { 0 } else { self.meta.left_out };
        self.keep_terms(now, &old[Scope::Main as usize]);
        for (scope, mut old) in Scope::ALL.into_iter().zip(old) {
            self.tell_gone(scope, &old, left_out, by);
            // The state only names the one that was evicted before.
            let went = old.no_longer_stored(&self.states[scope as usize]);
            if !went.is_empty() {
                self.event(Event::Merged(Merged { scope, body: Body::Evict(Evict { blobs: went }) }));
            }
            let new = &mut self.states[scope as usize];
            // Every slot counts as changed: what has not come back is to be deleted from what is saved.
            new.touch(old.all_slots().chain(old.erased_by_kinds()).collect());
            new.touch(old.take_touched());
        }
        // Files may have been deleted for what does not count, and others are not needed without it.
        (self.meta.check_files, self.meta.tidy) = (true, true);
    }

    /// Adds what has been read to what was there. `for_now`: that is to be made anew. Then something may be missing in
    /// what has been read because it does not count, not because it was too old, and the client has to be told.
    fn join_states(&mut self, now: u64, old: [State; 2], for_now: bool) {
        for (scope, old) in Scope::ALL.into_iter().zip(old) {
            let new = core::mem::take(&mut self.states[scope as usize]);
            if !for_now {
                let missing = old.lost(&new).filter_map(|(_, saved)| saved).max();
                self.raise_left_out(missing.map_or(0, |saved| saved.saturating_add(1)));
            }
            self.states[scope as usize] = old;
            self.states[scope as usize].merge(&new, now / 1000);
        }
    }

    pub(super) fn raise_left_out(&mut self, date: u32) {
        self.meta.left_out = self.meta.left_out.max(date);
    }
}
