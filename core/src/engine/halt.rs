//! When the logs cannot be read to their ends. The engine stops only for what it has seen itself: the word of one device,
//! in a report or in a snapshot, is no proof against the server. And whoever is to be disconnected must not be able to
//! prevent it by making the logs unreadable, so a link that waits goes out before anything more is read.

use super::snapshots::Starting;
use super::*;
use crate::chain::Comparison;

/// After so many failures in a row links are sent without waiting for what fails.
const HELD_UP: u32 = 3;

/// Why reading went no further.
pub(super) enum Halt {
    NeedChain,
    Gap,
    Stop(Stop),
    /// These snapshots have named ends of logs that are not so.
    Untrue(BTreeSet<Id>),
}

/// Whether the engine may go on with links although it cannot read on.
fn is_of_logs(stop: &Stop) -> bool {
    matches!(stop, Stop::LogFork(_) | Stop::Rollback(()) | Stop::Damaged(()) | Stop::LogLost(()))
}

impl Engine {
    /// The logs cannot be read further. Stops, unless there is a link to be sent before.
    pub(super) fn halt(&mut self, stop: Stop) {
        if let Stop::LogFork(log) = &stop {
            if !self.meta.forked.contains(log) {
                self.meta.forked.push(*log);
            }
        }
        if !self.links_first && self.has_urgent_link() {
            (self.links_first, self.synced, self.ends) = (true, false, None);
        } else {
            self.stop(stop);
        }
    }

    /// The chain, if this device may still add links to it.
    pub(super) fn linking(&self) -> Result<&Chain, Error> {
        if self.meta.stop.as_ref().is_some_and(|stop| !is_of_logs(stop)) {
            return Err(Error::State);
        }
        self.chain.as_ref().ok_or(Error::State)
    }

    pub(super) fn resume(&mut self) {
        // If the reason is still there, a link that waits goes out then: see `halt`.
        (self.meta.stop, self.links_first, self.links_early) = (None, false, false);
        (self.session, self.synced) = (None, false);
    }

    pub(super) fn has_urgent_link(&self) -> bool {
        let connected = |revoke: &Revoke| self.end_of(&revoke.device) == u64::MAX;
        self.meta.leave.is_some() || self.meta.revoke.iter().any(connected)
    }

    /// Whether a device is to be disconnected and that may be tried now.
    pub(super) fn has_to_go(&self, now: u64) -> bool {
        let connected = |revoke: &Revoke| self.end_of(&revoke.device) == u64::MAX;
        self.link_pause <= now && self.meta.revoke.iter().any(connected)
    }

    /// Whether what comes before the links may take long, or for ever: nobody can say what whoever is to go has done.
    pub(super) fn is_held_up(&self) -> bool {
        self.starting.is_some() || self.lanes[SPACE].failures >= HELD_UP || self.must_rebuild()
    }

    /// Where the log of a device to be disconnected ends: as far as it has been read, and if it cannot be read, where the
    /// server says that it does. The server takes no link that names less.
    pub(super) fn end_to_name(&self, device: &Id) -> LogHead {
        let read = self.logs.get(device).map(|reading| reading.log.head).unwrap_or_default();
        let shown = self.ends.as_ref().filter(|_| self.links_first).and_then(|ends| ends.get(device));
        shown.copied().filter(|shown| shown.seq > 0 && shown.seq >= read.seq).unwrap_or(read)
    }

    /// The log of a device that has left, of which the server has another one than was read here. What was made of it is
    /// made anew from a snapshot; until then nothing more is read of it.
    pub(super) fn is_forked(&self, device: &Id) -> bool {
        self.meta.forked.contains(device) && self.end_of(device) != u64::MAX
    }

    /// The snapshots this device is beginning from that say the log goes exactly to `head`, if it does not know better.
    pub(super) fn claimed(&self, starting: Option<&Starting>, device: &Id, head: &LogHead) -> BTreeSet<Id> {
        if self.logs.get(device).is_some_and(|reading| reading.log.head == *head) {
            return BTreeSet::new();
        }
        starting.map(|starting| starting.naming(device, head)).unwrap_or_default()
    }

    /// Everything has been read, so whatever another device had read by the time of its report must be here too.
    pub(super) fn compare_reports(&mut self, now: u64) {
        let Some(chain) = &self.chain else { return };
        let id = self.id();
        let recent = self.meta.restored.is_some_and(|at| at.saturating_add(logs::RESTORATION) > now);
        let mut found = Vec::new();
        for device in chain.devices().iter().filter(|d| d.left.is_none() && d.keys.id != id) {
            let by = device.keys.id;
            let Some(report) = self.states[0].report(&by) else { continue };
            // It may have been written before the log ended here.
            for reached in report.reached.iter().filter(|reached| reached.seq <= self.end_of(&reached.device)) {
                let log = reached.device;
                match self.logs.get(&log).map_or(Comparison::Ahead, |reading| reading.log.compare(reached)) {
                    Comparison::Fork => found.push(Warning::Contradicts(Contradiction { log, by })),
                    // Of this device's own log the others cannot have more, unless it was put back to an earlier state.
                    Comparison::Ahead if !recent => found.push(Warning::Withheld(log)),
                    _ => {}
                }
            }
        }
        found.into_iter().for_each(|warning| self.warn(warning));
    }

    /// Somebody has begun an epoch and not given its secret to this device.
    pub(super) fn check_left_out(&mut self) {
        let Some(chain) = &self.chain else { return };
        let id = self.id();
        let missing = |scope: &Scope| {
            let epoch = chain.epoch(*scope).filter(|_| chain.is_member(&id, *scope))?;
            (!self.secrets.contains_key(&(*scope, epoch))).then_some((*scope, epoch))
        };
        let Some((scope, epoch)) = Scope::ALL.iter().find_map(missing) else { return };
        let begins = |link: &&Vec<u8>| {
            let rotations = crate::chain::Link::read(link).map(|(link, _)| devices::rotations_of(link.body));
            rotations.is_ok_and(|rotations| rotations.iter().any(|r| (r.scope, r.epoch) == (scope, epoch)))
        };
        let by = session::signers(self.links.iter().rev().find(begins).map(Vec::as_slice));
        self.warn(Warning::LeftOut(by));
    }
}
