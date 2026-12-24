//! Taking back what a stolen device has written since it was stolen.
//!
//! A removal ends the log of a device where it is. A second link ends it earlier: at the last position that a device
//! still trusted had seen before the given moment. Neither the times the stolen device wrote itself count, nor the word
//! of the server. So every device remembers when it has read which part of which log. That stays here. What the others
//! had read is in their daily reports, which the state keeps.

use alloc::vec::Vec;

use super::*;
use crate::chain::{Body, CLOCK_SKEW_MS, Left, LogHead, RevokeReason};
use crate::crypto::sha256;
use crate::envelope::Envelope;
use crate::record::Reached;

/// The last position within this time is remembered, …
const PRECISION: u64 = 5 * MINUTE;
/// … after so long only the last of every hour, …
const FRESH: u64 = 2 * DAY;
/// … and after so long only the very last.
const OLD: u64 = 30 * DAY;

impl Engine {
    // ------------------------------------------------------------ what had been read, and when

    /// This device has read a log up to here now (milliseconds).
    pub(super) fn mark(&mut self, now: u64, reached: Reached) {
        let log = reached.device;
        let mut known = self.marks.range((log, 0)..=(log, u64::MAX)).map(|(_, mark)| mark);
        if log == self.id() || known.any(|mark| mark.at <= now && mark.reached.seq >= reached.seq) {
            return;
        }
        let key = (log, now / PRECISION);
        if self.marks.get(&key).is_none_or(|mark| mark.at <= now) {
            let mark = Mark { at: now, reached };
            self.put(mark_row(&key), encoded(&mark));
            self.marks.insert(key, mark);
        }
    }

    pub(super) fn thin_marks(&mut self, now: u64) {
        let coarse = |at: u64| match now.saturating_sub(at) {
            age if age > OLD => 0,
            age if age > FRESH => at / HOUR,
            _ => at,
        };
        let mut last = BTreeMap::new();
        let places = self.marks.iter().map(|(key, mark)| (*key, (key.0, coarse(mark.at))));
        let earlier: Vec<_> = places.filter_map(|(key, place)| last.insert(place, key)).collect();
        for key in earlier {
            self.marks.remove(&key);
            self.delete(mark_row(&key), Class::Plain);
        }
    }

    /// The last position in the log of `device` that a device still trusted had read before `since`. `None`: not known.
    pub(super) fn read_before(&self, device: &Id, since: u64) -> Option<LogHead> {
        let devices = self.chain.as_ref()?.devices();
        if devices.iter().any(|known| known.keys.id == *device && known.joined_at >= since) {
            return Some(LogHead::default());
        }
        let marks = self.marks.range((*device, 0)..=(*device, u64::MAX)).map(|(_, mark)| mark);
        let here = marks.filter(|mark| mark.at < since).max_by_key(|mark| mark.reached.seq);
        let here = here.map(|mark| LogHead { seq: mark.reached.seq, hash: mark.reached.hash });
        // A device that is not trusted could put any reports into its own snapshot, in the name of the others.
        let taken_back = |id: &Id| id == device || self.meta.distrust.iter().any(|known| known.end.device == *id);
        let forged = self.meta.begun.iter().any(taken_back);
        let leaving = |id: &Id| self.meta.revoke.iter().any(|revoke| revoke.device == *id);
        // Nor is one a witness that was not there yet: whoever has connected it since may be who is to go.
        let there = devices
            .iter()
            .filter(|known| known.left.is_none() && known.joined_at.saturating_add(CLOCK_SKEW_MS) < since);
        let connected = there.map(|known| known.keys.id);
        let witnesses: Vec<Id> = connected.filter(|id| !leaving(id) && !taken_back(id)).collect();
        // Reports are dated in whole seconds: only those that were surely before it. Whoever has named a position that
        // is not one is no witness.
        let moment = (since / 1000).checked_sub(1).filter(|_| !forged);
        let state = &self.states[Scope::Main as usize];
        let told = |witness: &Id| state.reached_by(device, moment?, &[*witness]);
        let told = witnesses.iter().filter_map(told).filter(|head| self.is_position(device, head) != Some(false));
        here.into_iter().chain(told).max_by_key(|head| head.seq)
    }

    /// Whether the log goes through this position. `None`: this device cannot say. A link that ends the log where it
    /// never was could not be taken back, and the server does not notice.
    fn is_position(&self, log: &Id, head: &LogHead) -> Option<bool> {
        let here = self.logs.get(log).map(|reading| reading.log.head).unwrap_or_default();
        let marks = self.marks.range((*log, 0)..=(*log, u64::MAX)).map(|(_, mark)| mark.reached);
        let mut known = marks.map(|reached| LogHead { seq: reached.seq, hash: reached.hash }).chain([here]);
        if head.seq == 0 {
            return Some(*head == LogHead::default());
        }
        if let Some(known) = known.find(|known| known.seq == head.seq) {
            return Some(known == *head);
        }
        self.probed.get(&(*log, head.seq, head.hash)).copied()
    }

    /// The end of a log that only a report speaks of: the server has to show what is there.
    pub(super) fn unproved_end(&mut self) -> Option<(Id, LogHead)> {
        self.renew_ends();
        let ends = self.meta.distrust.iter().map(|distrust| distrust.end);
        let mut ends = ends.map(|end| (end.device, LogHead { seq: end.seq, hash: end.hash }));
        ends.find(|(log, head)| self.is_position(log, head).is_none())
    }

    pub(super) fn probe(&self, log: &Id, seq: u64) -> Ask {
        let mut since = self.read_so_far();
        since.retain(|position| position.device != *log);
        since.extend((seq > 1).then(|| api::Position { device: *log, seq: seq - 1 }));
        since.sort_by_key(|position| position.device);
        let chain = self.chain.as_ref().map_or(0, |chain| chain.head().0);
        Ask::Call(Call::Wait(api::Wait { since, chain, wait: 0 }))
    }

    /// `envelopes`: from this position on. If it is not among them, nobody can tell, and an earlier one is safer.
    pub(super) fn probed(&mut self, log: Id, head: LogHead, envelopes: &[Vec<u8>]) {
        let is = |bytes: &Vec<u8>| {
            let header = Envelope::decode(bytes).ok().map(|envelope| envelope.header);
            header.is_some_and(|header| (header.device, header.log_seq) == (log, head.seq))
        };
        let there = envelopes.iter().any(|bytes| is(bytes) && sha256(bytes) == head.hash);
        self.probed.insert((log, head.seq, head.hash), there);
    }

    /// Others may have known more, or have named a position that is not one.
    fn renew_ends(&mut self) {
        let newest = |Distrust { since, end, known }: &Distrust| {
            let before = self.read_before(&end.device, *since);
            if !known {
                return (before.is_some(), before.or_else(|| Some(self.present_end(&end.device))));
            }
            let known = Some(LogHead { seq: end.seq, hash: end.hash });
            let known = known.filter(|head| self.is_position(&end.device, head) != Some(false));
            (true, before.into_iter().chain(known).max_by_key(|head| head.seq))
        };
        let ends: Vec<(bool, Option<LogHead>)> = self.meta.distrust.iter().map(newest).collect();
        let before = core::mem::take(&mut self.meta.distrust);
        for (Distrust { since, end, .. }, (known, newest)) in before.into_iter().zip(ends) {
            match newest {
                Some(LogHead { seq, hash }) => {
                    self.meta.distrust.push(Distrust { since, end: Reached { seq, hash, ..end }, known });
                }
                None => self.event(Event::Warning(Warning::StillCounts(end.device))),
            }
        }
    }

    /// Where the log of a device ends if nothing is taken back: where the chain says, or as far as it has been read.
    fn present_end(&self, device: &Id) -> LogHead {
        let here = || self.logs.get(device).map(|reading| reading.log.head).unwrap_or_default();
        self.left(device).map_or_else(here, |left| left.log)
    }

    // ------------------------------------------------------------ taking it back

    /// If nobody knows any more what it had written by then, all of that stays. The device goes all the same, and what it
    /// has connected since: a theft may be noticed at any time.
    pub(super) fn distrust(&mut self, device: Id, since: u64) {
        let before = self.read_before(&device, since);
        if before.is_none() {
            self.event(Event::Warning(Warning::StillCounts(device)));
        }
        let LogHead { seq, hash } = before.unwrap_or_else(|| self.present_end(&device));
        self.meta.distrust.retain(|known| known.end.device != device);
        let end = Reached { device, seq, hash };
        self.meta.distrust.push(Distrust { since, end, known: before.is_some() });
    }

    /// Whoever could disconnect a device could connect others with it before. So what it has connected since it was not
    /// trusted any more, and what those have, goes with it. Not this one: the user holds it.
    pub(super) fn distrust_connected(&mut self) {
        let Some(chain) = &self.chain else { return };
        let mut also = Vec::new();
        let mut walk: Vec<(Id, u64)> = self.meta.distrust.iter().map(|d| (d.end.device, d.since)).collect();
        let mut index = 0;
        while let Some((by, since)) = walk.get(index).copied() {
            index += 1;
            for known in chain.devices() {
                let device = known.keys.id;
                // It dates the link itself; the server lets it be wrong by so much.
                let before = known.joined_at.saturating_add(CLOCK_SKEW_MS) < since;
                let other = known.by != Some(by) || before || device == self.id();
                if other || walk.iter().any(|(walked, _)| *walked == device) {
                    continue;
                }
                // Also through one of which nothing is left to be taken back.
                walk.push((device, since));
                if known.left.as_ref().is_some_and(|left| left.log.seq == 0) {
                    continue;
                }
                let end = Reached { device, seq: 0, hash: [0; 32] };
                self.meta.distrust.push(Distrust { since, end, known: true });
                if known.left.is_none() {
                    self.meta.revoke.retain(|revoke| revoke.device != device);
                    self.meta.revoke.push(Revoke { device, ended: false, since: Some(since) });
                    also.push(device);
                }
            }
        }
        if !also.is_empty() {
            self.synced = false;
            self.event(Event::Warning(Warning::AlsoRemoved(also)));
        }
    }

    /// The second link, when the device has been removed; whoever has done that.
    pub(super) fn next_lower_end(&mut self) -> Option<Body> {
        let ends: BTreeMap<Id, u64> =
            self.meta.distrust.iter().map(|d| (d.end.device, self.end_of(&d.end.device))).collect();
        // The others have to know the moment too, for what the device has signed.
        let untold = self.meta.distrust.iter().find_map(|Distrust { since, end, .. }| {
            let left = self.left(&end.device)?;
            let told = left.log.seq > end.seq || left.since.is_some_and(|known| known <= *since);
            (!told).then_some((end.device, *since, left.log))
        });
        if let Some((target, since, log)) = untold {
            let reason = RevokeReason::User;
            return Some(Body::Revoke { target, reason, since: Some(since), log, rotations: Vec::new() });
        }
        let known = core::mem::take(&mut self.meta.distrust).into_iter();
        let (waiting, done): (Vec<_>, Vec<_>) = known.partition(|d| ends[&d.end.device] > d.end.seq);
        self.meta.distrust = waiting;
        // Of those that had written nothing at all there is nothing to say, nor where it is not known.
        for Distrust { end, .. } in done.into_iter().filter(|distrust| distrust.known && distrust.end.seq > 0) {
            self.event(Event::Warning(Warning::NothingSince(end.device)));
        }
        // A device still connected has no end yet.
        let gone = |distrust: &&Distrust| ends[&distrust.end.device] != u64::MAX;
        let Distrust { since, end: Reached { device: target, seq, hash }, .. } =
            self.meta.distrust.iter().find(gone).copied()?;
        // If every snapshot has what is to be taken back and the records before them are deleted, nobody could begin
        // from anything any more, new devices neither.
        let list = self.listed_snapshots.take()?;
        let covers = |snapshot: &api::Snapshot| {
            snapshot.covers.iter().find(|position| position.device == target).map_or(0, |position| position.seq)
        };
        // Its own ones have to be announced in the part of its log that counts.
        let announced = |snapshot: &api::Snapshot| {
            let known = self.meta.announced.iter().find(|known| known.announcement.blob == snapshot.blob);
            snapshot.device != target || known.is_some_and(|known| known.seq <= seq)
        };
        let useful = |scope: &Scope| {
            let mut snapshots = list.iter().filter(|snapshot| snapshot.scope == *scope).peekable();
            snapshots.peek().is_none() || snapshots.any(|known| covers(known) <= seq && announced(known))
        };
        if !Scope::ALL.iter().all(useful) {
            self.meta.distrust.retain(|distrust| distrust.end.device != target);
            self.event(Event::Warning(Warning::StillCounts(target)));
            return None;
        }
        let log = LogHead { seq, hash };
        let reason = RevokeReason::User;
        Some(Body::Revoke { target, reason, since: Some(since), log, rotations: Vec::new() })
    }

    fn left(&self, device: &Id) -> Option<&Left> {
        let device = self.chain.as_ref()?.devices().iter().find(|known| known.keys.id == *device);
        device?.left.as_ref()
    }

    /// Whether [`Engine::next_lower_end`] has to be told of the snapshots first.
    pub(super) fn wants_snapshots(&self) -> bool {
        self.listed_snapshots.is_none()
            && self.meta.distrust.iter().any(|d| (d.end.seq + 1..u64::MAX).contains(&self.end_of(&d.end.device)))
    }
}

fn mark_row((log, time): &(Id, u64)) -> Vec<u8> {
    row(MARK, &[log, &time.to_be_bytes()])
}
