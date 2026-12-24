//! The server: proving who it is and who we are, its generation, and what to ask it next about the space.

use alloc::vec::Vec;

use super::logs::Room;
use super::*;
use crate::api::{
    Answer, Call, Confirm, Confirmation, Denied, DeviceOf, Failure, Hello, Login, NewSpace, Statement, Who,
};
use crate::chain::{Comparison, Party};

/// Renew the token so long before it expires.
const EARLY: u64 = 2 * MINUTE;
/// What is done once a day goes by news that is not older.
const FRESH: u64 = 5 * MINUTE;
/// After the server has turned this device away, or has no room.
const REFUSED_PAUSE: u64 = HOUR;

impl Engine {
    /// The next step of the space, the most urgent first. Every branch depends on the ones above it being done.
    pub(super) fn next_for_space(&mut self, at: &mut Moment, listen: bool) -> Option<(Job, Ask)> {
        self.me.as_ref()?;
        if self.session.as_ref().is_some_and(|session| session.until <= at.now) {
            self.session = None;
        }
        let Some(session) = &self.session else { return self.log_in(at) };
        let confirmed = session.confirmed;
        if self.chain.is_none() {
            return Some((Job::Links, Ask::Call(Call::Links(0))));
        }
        if !confirmed {
            return self.confirm();
        }
        if self.behind {
            return Some((Job::Links, Ask::Call(Call::Links(self.links.len() as u64))));
        }
        if let Some(link) = &self.meta.link {
            return Some((Job::AppendLink, Ask::Call(Call::AppendLink(link.clone()))));
        }
        // Whoever is to go goes before anything that may take long or never end. While that cannot be, the rest goes on.
        if self.links_early && self.link_pause > at.now {
            (self.links_first, self.links_early) = (false, false);
        }
        if !self.links_first && self.has_to_go(at.now) && self.is_held_up() {
            (self.links_first, self.links_early, self.ends) = (true, true, None);
        }
        if self.links_first && self.has_urgent_link() {
            if self.link_pause > at.now {
                return None;
            }
            if self.ends.is_none() {
                return Some((Job::Ends, Ask::Call(Call::Ends(()))));
            }
            if let Some(link) = self.next_link(at) {
                self.meta.link = Some(link.clone());
                return Some((Job::AppendLink, Ask::Call(Call::AppendLink(link))));
            }
            if self.link_pause > at.now || self.meta.stop.is_some() {
                return None;
            }
        }
        if self.wants_ends() {
            return Some((Job::Ends, Ask::Call(Call::Ends(()))));
        }
        if self.starting.is_none() && self.rebuild_at <= at.now && self.must_rebuild() {
            self.begin_anew();
        }
        if self.starting.is_some() {
            return self.next_to_start(at);
        }
        if !self.room.is_full(at.now) {
            if let Some(next) = self.next_refill() {
                return Some(next);
            }
            if self.meta.batch.is_some() {
                return self.append();
            }
        }
        if self.meta.stop.is_some() {
            return None;
        }
        if !self.synced {
            return Some((Job::Wait, self.wait(0)));
        }
        if self.has_to_go(at.now) {
            if let Some(link) = self.next_link(at) {
                self.meta.link = Some(link.clone());
                return Some((Job::AppendLink, Ask::Call(Call::AppendLink(link))));
            }
            if self.meta.stop.is_some() {
                return None;
            }
        }
        if let Some((device, head)) = self.unproved_end() {
            return Some((Job::Probe(device, head), self.probe(&device, head.seq)));
        }
        if self.wants_snapshots() || self.wants_to_heal(at.now) {
            return Some((Job::ListSnapshots, Ask::Call(Call::Snapshots(()))));
        }
        if self.begin_healing(at.now) {
            return self.next_to_start(at);
        }
        if let Some(link) = self.next_link(at) {
            self.meta.link = Some(link.clone());
            return Some((Job::AppendLink, Ask::Call(Call::AppendLink(link))));
        }
        // It may have found that there is no way on.
        if self.meta.stop.is_some() {
            return None;
        }
        // A term may have become longer in this very call: what is deleted and what snapshots leave out goes by that.
        self.note_allowed(at.now);
        if self.is_daily_due(at.now) {
            // What has been read last may say that something is not to be deleted.
            if self.heard.saturating_add(FRESH) < at.now {
                self.synced = false;
                return Some((Job::Wait, self.wait(0)));
            }
            self.daily(at.now);
        }
        if self.meta.batch.is_none() && self.lost_from.is_none() && self.seal(at) {
            return self.append();
        }
        self.write_snapshots(at);
        self.next_snapshot_call()
            .or_else(|| self.next_confirm_read(at.now))
            .or_else(|| self.next_file_call())
            .or_else(|| listen.then(|| (Job::Wait, self.wait(api::MAX_WAIT))))
    }

    // ------------------------------------------------------------ logging in

    fn log_in(&mut self, at: &mut Moment) -> Option<(Job, Ask)> {
        let Some(challenge) = self.challenge.take() else {
            let nonce = at.random.take();
            return Some((Job::Hello(nonce), Ask::Hello(nonce)));
        };
        let me = self.me.as_ref()?;
        if let (Some(create), Some(member), Some(genesis)) = (&self.meta.create, &me.member, self.links.first()) {
            let new = NewSpace::sign(&self.server, challenge, create.invite, genesis.clone(), member);
            return Some((Job::NewSpace, Ask::Call(Call::NewSpace(new))));
        }
        self.entering = self.new_channel(&mut at.random);
        let me = self.me.as_ref()?;
        let who = Who::Device(DeviceOf { space: me.space, device: me.device });
        let login = Login::sign(&self.server, challenge, who, &me.sign);
        Some((Job::Login, Ask::Call(Call::Login(login))))
    }

    /// Whether this is the server of the invitation; if so, calls can be encrypted for it.
    pub(super) fn know_server(&mut self, now: u64, hello: &Hello, nonce: &[u8; 32]) -> Option<Statement> {
        let Some(statement) = hello.verify(&self.server, nonce) else {
            self.warn(Warning::Server(()));
            return None;
        };
        if self.is_ahead(now, statement.at) {
            return None;
        }
        self.server_seal = Some(statement.seal);
        Some(statement)
    }

    pub(super) fn greeted(&mut self, now: u64, hello: Hello, nonce: [u8; 32]) -> bool {
        let Some(statement) = self.know_server(now, &hello, &nonce) else { return false };
        let Statement { challenge, generation, restored_from, base_position, backed_up, .. } = statement;
        self.challenge = Some(challenge);
        if let Some(address) = statement.moved_to {
            self.warn(Warning::Moved(address));
        }
        if self.told.deleted_after != Some(statement.deleted_after) {
            self.told.deleted_after = Some(statement.deleted_after);
            self.event(Event::DeletedAfter(statement.deleted_after));
        }
        match self.meta.generation {
            None => self.meta.generation = Some(generation),
            Some(known) if known == generation => {}
            Some(_) => {
                self.meta.generation = Some(generation);
                self.meta.restored = Some(now);
                (self.meta.unconfirmed, self.meta.check_files) = (true, true);
                // From here on an older state is no surprise, but it may only grow.
                for (device, reading) in &mut self.logs {
                    reading.floor = 0;
                    self.changed_logs.insert(*device);
                }
                for (last, sent) in &mut self.sent {
                    if sent.position > base_position {
                        sent.position = u64::MAX;
                        self.out.changes.push(Change {
                            key: row(SENT, &[&last.to_be_bytes()]),
                            value: Some(encoded(sent)),
                            class: Class::Plain,
                        });
                    }
                }
                self.listed = None;
                self.event(Event::Warning(Warning::Restored(restored_from)));
            }
        }
        self.forget_sent(|sent| sent.position <= backed_up);
        true
    }

    /// After a restoration: gives the server the links it has lost, then tells it our head.
    fn confirm(&mut self) -> Option<(Job, Ask)> {
        if let Some(last) = self.server_links {
            if let Some(link) = self.links.get(last.saturating_add(1) as usize) {
                return Some((Job::Push(last + 1), Ask::Call(Call::AppendLink(link.clone()))));
            }
            self.server_links = None;
        }
        let (seq, hash) = self.chain.as_ref()?.head();
        let confirm = Confirm { generation: self.meta.generation?, head: api::Head { seq, hash } };
        Some((Job::Confirm, Ask::Call(Call::Confirm(confirm))))
    }

    pub(super) fn denied(&mut self, now: u64, denied: Denied) {
        match denied {
            Denied::Removed => self.stop(Stop::Removed(())),
            Denied::NotConfirmed => {
                if let Some(session) = &mut self.session {
                    session.confirmed = false;
                }
            }
            Denied::Unknown | Denied::Blocked | Denied::UserDisabled => {
                self.session = None;
                self.warn(Warning::Denied(denied));
                // The space was made after the backup the server was restored from: make it again.
                let lost = denied == Denied::Unknown && self.meta.restored.is_some();
                if lost && self.meta.create.is_none() && self.me.as_ref().is_some_and(|me| me.member.is_some()) {
                    self.meta.create = Some(Creating { invite: None });
                }
                self.lanes.iter_mut().for_each(|lane| lane.pause(now, REFUSED_PAUSE, false));
            }
        }
    }

    // ------------------------------------------------------------ answers

    /// `false`: the answer makes no sense.
    pub(super) fn done(&mut self, at: &mut Moment, job: Job, answer: Answer) -> bool {
        let now = at.now;
        match (job, answer) {
            (Job::Login, Answer::Session(session)) => {
                let until = now.saturating_add(u64::from(session.expires_in) * 1000).saturating_sub(EARLY);
                // The server does not ask for it after making a space anew.
                let confirmed = session.confirmed && !self.meta.unconfirmed;
                let Some(channel) = self.entering.take() else { return false };
                self.session = Some(Session::new(channel, until, confirmed));
                self.told.warnings.retain(|warning| !matches!(warning, Warning::Denied(_) | Warning::Server(())));
                self.synced = false;
            }
            (Job::NewSpace, Answer::Done(())) => {
                self.meta.create = None;
                self.told.warnings.remove(&Warning::InviteGone(()));
            }
            (Job::Confirm, Answer::Confirmation(confirmation)) => match confirmation {
                Confirmation::Confirmed(()) => {
                    if let Some(session) = &mut self.session {
                        session.confirmed = true;
                    }
                    self.meta.unconfirmed = false;
                    self.synced = false;
                }
                Confirmation::ServerBehind(head) => {
                    let compared = self.chain.as_ref().map(|chain| chain.compare(head.seq, &head.hash));
                    match compared {
                        Some(Comparison::Behind) => self.server_links = Some(head.seq),
                        Some(Comparison::Fork) => self.forked(head.seq, None),
                        _ => return false,
                    }
                }
                Confirmation::Fork(head) => self.forked(head.seq, None),
            },
            (Job::Push(seq), Answer::Head(_)) => self.server_links = Some(seq),
            (Job::Links, Answer::Links(links)) => return self.take_links(now, links),
            (Job::Ends, Answer::Ends(ends)) => self.take_ends(&ends),
            (Job::AppendLink, Answer::Head(head)) => return self.link_appended(now, head),
            (Job::Append, Answer::Appended(appended)) => return self.appended(now, appended),
            (Job::Refill(last), Answer::Appended(appended)) => return self.refilled(last, appended),
            (Job::Wait, Answer::News(news)) => return self.take_news(now, news),
            (Job::Probe(device, head), Answer::News(news)) => self.probed(device, head, &news.envelopes),
            (Job::ConfirmRead(sum), Answer::Done(())) => self.confirmed = (now, sum),
            (Job::ListSnapshots, Answer::Snapshots(list)) => self.snapshots_listed(list),
            (Job::SnapshotPart, Answer::Part(part)) => return self.snapshot_part(now, &part),
            (Job::PutSnapshot(blob), Answer::Done(())) => self.meta.written.retain(|written| written.blob != blob),
            (Job::ListBlobs, Answer::Blobs(blobs)) => self.blobs_listed(blobs),
            (Job::DeleteBlobs(blobs), Answer::Done(())) => self.deleted(&blobs),
            (Job::Keep, Answer::Done(())) => self.meta.tidy = false,
            (Job::Usage, Answer::Usage(usage)) => {
                self.usage = false;
                self.event(Event::Usage(usage));
            }
            (Job::OldKeys, Answer::Keys(keys)) => self.wrap_anew(at, keys),
            (Job::PutKeys(last), Answer::Done(())) => self.keys_put(last),
            (Job::Begin(blob), Answer::Upload(upload)) => self.begun(now, blob, upload),
            (Job::PutPart(blob), Answer::Done(())) => self.part_put(blob),
            (Job::Commit(blob), Answer::Done(())) => self.committed(now, blob),
            (Job::GetKey(blob), Answer::Key(key)) => self.key_came(now, blob, key),
            (Job::GetPart(blob), Answer::Part(part)) => self.part_came(now, blob, part),
            _ => return false,
        }
        true
    }

    /// Failures that depend on what was asked.
    pub(super) fn refused(&mut self, at: &mut Moment, lane: usize, job: Job, failure: Failure) {
        let now = at.now;
        match (job, failure) {
            // Not even the person is in the backup the server was restored from.
            (Job::NewSpace, Failure::InviteGone(()) | Failure::NotFound(())) => {
                self.warn(Warning::InviteGone(()));
                self.lanes[lane].pause(now, REFUSED_PAUSE, false);
            }
            (Job::NewSpace, Failure::NoRoom(limit)) => {
                self.warn(Warning::NoRoom(limit));
                self.lanes[lane].pause(now, REFUSED_PAUSE, false);
            }
            (Job::Push(_), Failure::ChainConflict(last)) if last < self.links.len() as u64 => {
                self.server_links = Some(last);
                self.lanes[lane].fail(now);
            }
            (Job::AppendLink, failure) => self.link_refused(now, failure),
            (Job::Append, failure) => self.append_refused(now, failure),
            // Another device has brought them back meanwhile, or the numbers have moved: look again.
            (Job::Refill(_), Failure::NoRoom(limit)) => {
                self.warn(Warning::NoRoom(limit));
                self.room = Room::Full(now.saturating_add(REFUSED_PAUSE));
            }
            (Job::Refill(_), _) => {
                (self.lost_from, self.synced) = (None, false);
                self.lanes[lane].fail(now);
            }
            (Job::SnapshotPart, Failure::NotFound(()) | Failure::FileLost(())) => self.snapshot_unusable(),
            // `NotSynced`: another device was quicker, and its snapshot covers more.
            (
                Job::PutSnapshot(blob),
                Failure::NotFound(()) | Failure::Invalid(()) | Failure::Refused(()) | Failure::NotSynced(()),
            ) => {
                self.meta.written.retain(|written| written.blob != blob);
                self.delete_blob(blob);
            }
            (Job::ConfirmRead(_) | Job::Keep, Failure::NotSynced(())) => {
                self.synced = false;
                self.lanes[lane].fail(now);
            }
            (Job::DeleteBlobs(blobs), Failure::NotFound(())) => self.deleted(&blobs),
            (
                job @ (Job::Begin(_) | Job::PutPart(_) | Job::Commit(_) | Job::GetKey(_) | Job::GetPart(_)),
                failure,
            ) => self.file_refused(now, job, failure),
            _ => self.lanes[lane].fail(now),
        }
    }

    pub(super) fn forked(&mut self, seq: u64, other: Option<&[u8]>) {
        let known = signers(self.links.get(seq as usize).map(Vec::as_slice));
        self.stop(Stop::Fork(Fork { seq, known, other: signers(other) }));
    }
}

/// The devices that have signed a link.
pub(super) fn signers(link: Option<&[u8]>) -> Vec<Id> {
    let parties = link.and_then(|link| crate::chain::Link::read(link).ok()).map(|(_, parties)| parties);
    let device = |party| if let Party::Device(id) = party { Some(id) } else { None };
    parties.into_iter().flatten().filter_map(device).collect()
}
