//! A server in memory that keeps to `api.rs`, for one space, and can be told to misbehave.

use super::*;
use crate::api::*;
use crate::api::{Reply, Sealed, Session, Upload};
use crate::blob::{PART, TAG};
use crate::chain::{Applied, CLOCK_SKEW_MS, Comparison, Hash, Link};
use crate::crypto::{ed25519_public, sha256};
use crate::envelope::{self, Envelope, Log};

pub const KEY: [u8; 32] = [77; 32];
pub const INVITE: [u8; 16] = [5; 16];
/// Envelopes in one answer: few, so that every test reads in pages.
pub const PAGE: usize = 7;
const WEEK: u64 = 7 * DAY;

#[derive(Clone)]
pub struct Stored {
    pub envelope: Vec<u8>,
    position: u64,
}

#[derive(Clone)]
pub struct ServerLog {
    pub log: Log,
    pub hashes: Vec<Hash>,
    pub envelopes: BTreeMap<u64, Stored>,
}

impl ServerLog {
    /// The last envelope that is not there any more.
    pub fn deleted(&self) -> u64 {
        self.envelopes.keys().next().map_or(self.log.head.seq, |first| first - 1)
    }
}

#[derive(Clone, Default)]
pub struct ServerBlob {
    size: u64,
    pub parts: BTreeMap<u32, Vec<u8>>,
    pub stored: bool,
    pub key: Option<FileKey>,
    pub lost: bool,
}

#[derive(Clone, Default)]
struct Pair {
    number: u32,
    tickets: [Option<Ticket>; 2],
    messages: [Vec<Vec<u8>>; 2],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Space {
    Free,
    OnlyRemovals,
    Full,
}

/// Which calls are meant.
pub type Which = fn(&Call) -> bool;

#[derive(Clone)]
pub struct Server {
    counter: u64,
    generation: Id,
    restored_from: Option<u64>,
    base_position: u64,
    pub backed_up: u64,
    pub position: u64,
    challenges: BTreeSet<[u8; 32]>,
    /// Channels that have logged in, and the devices on them.
    sessions: BTreeMap<Id, (Channel, Id)>,
    /// Takes nothing from these devices for a while: somebody is about to remove them.
    held: BTreeMap<Id, u64>,
    unconfirmed: BTreeSet<Id>,
    pub invited: bool,
    pub chain: Option<Chain>,
    pub links: Vec<Vec<u8>>,
    pub logs: BTreeMap<Id, ServerLog>,
    pub read: BTreeMap<Id, Vec<Position>>,
    pub snapshots: Vec<Snapshot>,
    /// When they came.
    dates: BTreeMap<Id, u64>,
    pub blobs: BTreeMap<Id, ServerBlob>,
    /// Files and keys that a device has deleted or replaced: they come back when it is removed soon enough.
    aside: BTreeMap<Id, (ServerBlob, Id, u64)>,
    former: BTreeMap<Id, (FileKey, Id, u64)>,
    slots: Vec<Pair>,
    pub space: Space,

    // Lies.
    /// Takes no link that ends the log of a removed device earlier.
    pub refuses_ends: bool,
    /// What there is still room for in the chain: 0 removals and epochs that are due, 1 ends of logs as well,
    /// 2 everything.
    pub chain_room: u8,
    /// Keeps back everything of this device from this number on, but not its end.
    pub hide: Option<(Id, u64)>,
    /// Pretends that this log ends here.
    pub cut: Option<(Id, u64)>,
    /// Sends these before anything else.
    pub replay: Vec<Vec<u8>>,
    /// Conceals the last link from whoever asks for them.
    pub short_chain: bool,
    /// How many keys it gives at once.
    pub keys_page: usize,
    /// How many envelopes. The real one gives up to 1000.
    pub page: usize,
    /// It has no room for larger files.
    pub largest: u64,
    /// Takes removals that name too short a log.
    pub careless: bool,
    /// Somebody in between answers instead.
    pub between: Option<Failure>,
    /// These calls of one device fail every time.
    pub fails: Option<(Id, Which)>,
    /// The person is not in the backup: only an invitation helps.
    pub stranger: bool,
    pub calls: BTreeMap<&'static str, usize>,
    /// What was last said in secret.
    pub said: Option<Response>,
}

impl Server {
    pub fn new() -> Self {
        Self {
            counter: 0,
            generation: [1; 16],
            restored_from: None,
            base_position: 0,
            backed_up: 0,
            position: 0,
            challenges: BTreeSet::new(),
            sessions: BTreeMap::new(),
            held: BTreeMap::new(),
            unconfirmed: BTreeSet::new(),
            invited: true,
            chain: None,
            links: vec![],
            logs: BTreeMap::new(),
            read: BTreeMap::new(),
            snapshots: vec![],
            dates: BTreeMap::new(),
            blobs: BTreeMap::new(),
            aside: BTreeMap::new(),
            former: BTreeMap::new(),
            slots: vec![],
            space: Space::Free,
            refuses_ends: false,
            chain_room: 2,
            hide: None,
            cut: None,
            replay: vec![],
            short_chain: false,
            keys_page: 2,
            page: PAGE,
            largest: u64::MAX,
            careless: false,
            between: None,
            fails: None,
            stranger: false,
            calls: BTreeMap::new(),
            said: None,
        }
    }

    pub fn public() -> [u8; 32] {
        ed25519_public(&KEY)
    }

    fn random(&mut self) -> [u8; 32] {
        self.counter += 1;
        sha256(&[&b"server"[..], &self.generation, &self.counter.to_be_bytes()].concat())
    }

    /// Goes back to `backup`, taken at `from`.
    pub fn restore(&mut self, backup: Server, from: u64) {
        let (counter, generation) = (self.counter + 1000, self.random());
        let position = self.position;
        *self = backup;
        self.counter = counter;
        self.generation.copy_from_slice(&generation[..16]);
        self.restored_from = Some(from);
        (self.base_position, self.position) = (self.position, position + 1000);
        self.backed_up = self.base_position;
        self.sessions.clear();
        self.slots.clear();
        self.unconfirmed = self.chain.iter().flat_map(Chain::devices).map(|device| device.keys.id).collect();
    }

    pub fn log_out(&mut self) {
        self.sessions.clear();
    }

    /// What the server does by itself: nothing goes before there is a snapshot that is a week old.
    pub fn tidy(&mut self, now: u64) {
        for scope in Scope::ALL {
            let of = self.snapshots.iter().filter(|s| s.scope == scope && self.is_usable(s));
            let of: Vec<Id> = of.map(|s| s.blob).collect();
            let is_old = |blob: &Id| self.dates.get(blob).is_none_or(|at| at + WEEK <= now);
            if !of.is_empty() && (of.len() < 2 || !of.last().is_some_and(is_old)) {
                return;
            }
        }
        self.compact();
    }

    /// Deletes what all snapshots cover, as if they were old enough.
    pub fn compact(&mut self) {
        let usable = self.snapshots.iter().filter(|snapshot| self.is_usable(snapshot));
        self.delete_covered(usable.map(|snapshot| snapshot.covers.clone()).collect());
    }

    /// One with more of a log than counts by now is of no use to anybody, so nothing is deleted for it.
    fn is_usable(&self, snapshot: &Snapshot) -> bool {
        let end = |id: &Id| self.logs.get(id).map_or(0, |log| log.log.head.seq);
        snapshot.covers.iter().all(|position| position.seq <= end(&position.device))
    }

    /// As if the others had been written long after.
    pub fn compact_behind_newest(&mut self) {
        let newest = |scope: &Scope| self.snapshots.iter().find(|s| s.scope == *scope && self.is_usable(s));
        self.delete_covered(Scope::ALL.iter().filter_map(newest).map(|s| s.covers.clone()).collect());
    }

    fn delete_covered(&mut self, covers: Vec<Vec<Position>>) {
        for (device, log) in &mut self.logs {
            let covered =
                |covers: &Vec<Position>| covers.iter().find(|p| p.device == *device).map_or(0, |p| p.seq);
            let end = covers.iter().map(covered).min().unwrap_or(0);
            log.envelopes.retain(|seq, _| *seq > end);
        }
    }

    /// What a log has behind the end the chain gives it is not there any more.
    fn cut_logs(&mut self) {
        for device in self.chain.iter().flat_map(Chain::devices) {
            let (Some(left), Some(log)) = (&device.left, self.logs.get_mut(&device.keys.id)) else { continue };
            if left.log.seq < log.log.head.seq {
                log.log.head = left.log;
                log.hashes.truncate(left.log.seq as usize);
                log.envelopes.retain(|seq, _| *seq <= left.log.seq);
            }
        }
    }

    /// `None`: hold the call open. `patient`: its time is not up yet.
    pub fn handle(&mut self, now: u64, body: &[u8], patient: bool) -> Option<Vec<u8>> {
        assert!(body.len() <= MAX_REQUEST);
        self.said = None;
        if let Some(failure) = &self.between {
            return Some(Reply::Failed(failure.clone()).encode());
        }
        let sealed = match Message::decode(body).expect("a message") {
            Message::Hello(nonce) => return Some(Reply::Hello(self.hello(now, nonce)).encode()),
            Message::Sealed(sealed) => sealed,
        };
        let Some((channel, device)) = self.channel(&sealed) else {
            return Some(Reply::Failed(Failure::Unauthorized(())).encode());
        };
        let call = Call::decode(&channel.open(&sealed).unwrap()).unwrap();
        let fails = self.fails.is_some_and(|(id, fails)| device == Some(id) && fails(&call));
        let answer =
            if fails { Err(Failure::Internal(())) } else { self.call(now, &channel, device, call, patient) };
        let response = match answer {
            Ok(None) => return None,
            Ok(Some(answer)) => Response::Done(answer),
            Err(failure) => Response::Failed(failure),
        };
        let mut nonce = [0; 24];
        nonce.copy_from_slice(&self.random()[..24]);
        let reply = channel.seal_reply(&sealed.nonce, nonce, &response).unwrap();
        self.said = Some(response);
        Some(reply.encode())
    }

    fn channel(&self, sealed: &Sealed) -> Option<(Channel, Option<Id>)> {
        match sealed.key {
            Key::New(_) => Some((Channel::accept(&KEY, sealed.key).unwrap(), None)),
            Key::Known(id) => self.sessions.get(&id).map(|(channel, device)| (channel.clone(), Some(*device))),
        }
    }

    /// What a request asks, and the name of its channel and nonce. `None`: hello, or of a session that is over.
    pub fn listen_in(&self, body: &[u8]) -> Option<(Call, Vec<u8>)> {
        let Ok(Message::Sealed(sealed)) = Message::decode(body) else { return None };
        let (channel, _) = self.channel(&sealed)?;
        let call = Call::decode(&channel.open(&sealed).unwrap()).unwrap();
        Some((call, [&channel.id()[..], &sealed.nonce].concat()))
    }

    /// Whether the call may be held open.
    pub fn may_wait(&self, body: &[u8]) -> bool {
        matches!(self.listen_in(body), Some((Call::Wait(_) | Call::ReceiveSlot(_), _)))
    }

    fn hello(&mut self, now: u64, nonce: [u8; 32]) -> Hello {
        let challenge = self.random();
        self.challenges.insert(challenge);
        let statement = Statement {
            version: VERSION,
            nonce,
            challenge,
            seal: seal_public(&KEY),
            at: now,
            generation: self.generation,
            restored_from: self.restored_from,
            base_position: self.base_position,
            backed_up: self.backed_up,
            deleted_after: Some(30),
            moved_to: None,
        };
        Hello::sign(&KEY, &statement)
    }

    fn count(&mut self, name: &'static str) {
        *self.calls.entry(name).or_default() += 1;
    }

    fn call(
        &mut self,
        now: u64,
        channel: &Channel,
        device: Option<Id>,
        call: Call,
        patient: bool,
    ) -> Result<Option<Answer>, Failure> {
        // Without a session.
        let call = match call {
            Call::Login(login) => {
                if !self.challenges.remove(&login.challenge) {
                    return Err(Failure::Unauthorized(()));
                }
                let Who::Device(DeviceOf { space, device }) = login.who else { panic!("not used here") };
                let chain = self.chain.as_ref().filter(|chain| chain.account == space);
                let known = chain.and_then(|chain| chain.devices().iter().find(|d| d.keys.id == device));
                let known = known.ok_or(Failure::Denied(Denied::Unknown))?;
                assert!(login.verify(&Self::public(), &known.keys.sign));
                if known.left.is_some() {
                    return Err(Failure::Denied(Denied::Removed));
                }
                self.sessions.insert(channel.id(), (channel.clone(), device));
                let confirmed = !self.unconfirmed.contains(&device);
                return Ok(Some(Answer::Session(Session { expires_in: 3600, space, confirmed })));
            }
            Call::NewSpace(new) => {
                if !self.challenges.remove(&new.challenge) {
                    return Err(Failure::Unauthorized(()));
                }
                assert!(new.verify(&Self::public()));
                if self.links.first() == Some(&new.genesis) {
                    return Ok(Some(Answer::Done(())));
                }
                assert!(self.chain.is_none(), "one space is enough here");
                if self.stranger && new.invite.is_none() {
                    return Err(Failure::NotFound(()));
                }
                if new.invite == Some(INVITE) && !self.invited {
                    return Err(Failure::InviteGone(()));
                }
                self.invited = false;
                self.chain = Some(Chain::genesis(&new.genesis, now).map_err(|_| Failure::Refused(()))?);
                self.links.push(new.genesis);
                if self.restored_from.is_some() {
                    let devices = self.chain.iter().flat_map(Chain::devices);
                    self.unconfirmed.extend(devices.map(|device| device.keys.id));
                }
                return Ok(Some(Answer::Done(())));
            }
            Call::ClaimSlot(number) => {
                let ticket = self.random();
                let slot = self.slots.iter_mut().find(|slot| slot.number == number && slot.tickets[1].is_none());
                slot.ok_or(Failure::NotFound(()))?.tickets[1] = Some(ticket);
                return Ok(Some(Answer::Slot(Slot { slot: number, ticket })));
            }
            Call::SendSlot(SendSlot { ticket, index, message }) => {
                assert!(message.len() <= MAX_SLOT_MESSAGE && index < MAX_SLOT_MESSAGES);
                let (slot, side) = self.slot(&ticket)?;
                let messages = &mut slot.messages[side];
                match messages.get(index as usize) {
                    Some(known) if *known == message => {}
                    Some(_) => return Err(Failure::Conflict(())),
                    None => {
                        assert_eq!(messages.len(), index as usize);
                        messages.push(message);
                    }
                }
                return Ok(Some(Answer::Done(())));
            }
            Call::ReceiveSlot(ReceiveSlot { ticket, index, .. }) => {
                let (slot, side) = self.slot(&ticket)?;
                let message = slot.messages[1 - side].get(index as usize).cloned();
                return Ok((message.is_some() || !patient).then_some(Answer::Message(message)));
            }
            Call::CloseSlot(ticket) => {
                self.slots.retain(|slot| !slot.tickets.contains(&Some(ticket)));
                return Ok(Some(Answer::Done(())));
            }
            call => call,
        };

        let device = device.ok_or(Failure::Unauthorized(()))?;
        let mut chain = self.chain.clone().ok_or(Failure::Denied(Denied::Unknown))?;
        if chain.devices().iter().any(|d| d.keys.id == device && d.left.is_some()) {
            return Err(Failure::Denied(Denied::Removed));
        }
        let (seq, hash) = chain.head();
        let head = Head { seq, hash };
        let call = match call {
            Call::Links(from) if self.short_chain => {
                let links = &self.links[..self.links.len() - 1];
                let head = Head { seq: links.len() as u64 - 1, hash: sha256(links.last().unwrap()) };
                let links = links.iter().skip(from as usize).cloned().collect();
                return Ok(Some(Answer::Links(Links { links, head })));
            }
            Call::Links(from) => {
                let links = self.links.iter().skip(from as usize).take(3).cloned().collect();
                return Ok(Some(Answer::Links(Links { links, head })));
            }
            Call::AppendLink(link) => {
                self.count("link");
                // Nobody can make a device older than it is, but what a restoration has lost may be given back.
                let old = Link::read(&link).unwrap().0.at.saturating_add(CLOCK_SKEW_MS) < now;
                if old && !self.links.contains(&link) && !self.unconfirmed.contains(&device) {
                    return Err(Failure::Refused(()));
                }
                match chain.apply(&link, now) {
                    Ok(Applied::Known) => {}
                    Ok(Applied::New) => {
                        self.whole_logs(now, &chain)?;
                        let left = |chain: &Chain| chain.devices().iter().filter(|d| d.left.is_some()).count();
                        let read = Link::read(&link).unwrap().0.body;
                        let again = self.chain.as_ref().is_some_and(|before| left(before) == left(&chain));
                        if self.refuses_ends && again && matches!(&read, crate::chain::Body::Revoke { .. }) {
                            return Err(Failure::Refused(()));
                        }
                        let is_due = |chain: &Chain| Scope::ALL.iter().any(|scope| chain.epoch(*scope).is_none());
                        let due = self.chain.as_ref().is_some_and(is_due);
                        let needs = match read {
                            _ if !again => 0,
                            crate::chain::Body::Rotate { .. } if due => 0,
                            crate::chain::Body::Revoke { .. } => 1,
                            _ => 2,
                        };
                        if needs > self.chain_room {
                            return Err(Failure::NoRoom(crate::api::Limit::Chain));
                        }
                        self.links.push(link);
                        self.bring_back(now, &chain);
                    }
                    Err(crate::chain::Error::Fork | crate::chain::Error::Gap) => {
                        return Err(Failure::ChainConflict(seq));
                    }
                    Err(_) => return Err(Failure::Refused(())),
                }
                let (seq, hash) = chain.head();
                self.chain = Some(chain);
                self.cut_logs();
                return Ok(Some(Answer::Head(Head { seq, hash })));
            }
            Call::Confirm(Confirm { generation, head: known }) => {
                if generation != self.generation {
                    return Err(Failure::GenerationChanged(()));
                }
                return Ok(Some(Answer::Confirmation(match chain.compare(known.seq, &known.hash) {
                    Comparison::Same | Comparison::Behind => {
                        self.unconfirmed.remove(&device);
                        Confirmation::Confirmed(())
                    }
                    Comparison::Ahead => Confirmation::ServerBehind(head),
                    Comparison::Fork => Confirmation::Fork(head),
                })));
            }
            Call::Ends(()) => return Ok(Some(Answer::Ends(self.ends()))),
            Call::Usage(()) => {
                let blobs = self.blobs.values().map(|blob| blob.size).sum();
                return Ok(Some(Answer::Usage(Usage { blobs, text: 1, user: blobs + 1, user_limit: None })));
            }
            call => call,
        };
        if self.unconfirmed.contains(&device) {
            return Err(Failure::Denied(Denied::NotConfirmed));
        }
        Ok(Some(match call {
            Call::Append(append) if self.held.get(&append.author).is_some_and(|until| *until > now) => {
                return Err(Failure::SlowDown(60));
            }
            Call::Append(append) => return self.append(&chain, append).map(|a| Some(Answer::Appended(a))),
            Call::Wait(wait) => {
                let news = self.news(head, &wait)?;
                let nothing = news.envelopes.is_empty() && wait.chain == seq;
                if nothing && wait.wait > 0 && patient {
                    return Ok(None);
                }
                Answer::News(news)
            }
            Call::ConfirmRead(read) => {
                self.read.insert(device, read);
                Answer::Done(())
            }
            Call::PutSnapshot(PutSnapshot { scope, blob, covers }) => {
                self.count("snapshot");
                let covered = |id: &Id| covers.iter().find(|p| p.device == *id).map_or(0, |p| p.seq);
                if self.logs.iter().any(|(id, log)| covered(id) > log.log.head.seq) {
                    return Err(Failure::Invalid(()));
                }
                let before = self.snapshots.iter().find(|snapshot| snapshot.scope == scope);
                let before = before.map(|snapshot| snapshot.covers.clone()).unwrap_or_default();
                let end = |id: &Id| self.logs.get(id).map_or(0, |log| log.log.head.seq);
                let less = before.iter().any(|b| covered(&b.device) < b.seq.min(end(&b.device)));
                if less || self.logs.iter().any(|(id, log)| covered(id) < log.deleted()) {
                    return Err(Failure::NotSynced(()));
                }
                if !self.blobs.get(&blob).is_some_and(|blob| blob.stored) {
                    return Err(Failure::NotFound(()));
                }
                if !self.snapshots.iter().any(|snapshot| snapshot.blob == blob) {
                    self.snapshots.insert(0, Snapshot { scope, device, blob, covers });
                    self.dates.insert(blob, now);
                    let useless = self.snapshots.iter().filter(|snapshot| !self.is_usable(snapshot));
                    let useless: Vec<Id> = useless.map(|snapshot| snapshot.blob).collect();
                    self.snapshots.retain(|snapshot| !useless.contains(&snapshot.blob));
                    // Three stay: the newest, the last of those that are a week old, and the next one to become as old.
                    let of = self.snapshots.iter().filter(|s| s.scope == scope).map(|s| s.blob);
                    let (mut kept, mut older): (Vec<Id>, Vec<Id>) = (of.collect(), vec![]);
                    let is_old = |blob: &Id| self.dates.get(blob).is_none_or(|at| at + WEEK <= now);
                    while kept.len() > 2 && is_old(&kept[kept.len() - 2]) {
                        older.extend(kept.pop());
                    }
                    while kept.len() > 3 {
                        older.push(kept.remove(1));
                    }
                    self.snapshots.retain(|snapshot| !older.contains(&snapshot.blob));
                    self.blobs.retain(|blob, _| !older.contains(blob));
                }
                Answer::Done(())
            }
            // As long as all records are there nobody needs one.
            Call::Snapshots(()) if self.logs.values().all(|log| log.deleted() == 0) => Answer::Snapshots(vec![]),
            Call::Snapshots(()) => Answer::Snapshots(self.snapshots.clone()),
            Call::BeginBlob(BeginBlob { size, .. }) if size > self.largest => {
                return Err(Failure::NoRoom(Limit::Space));
            }
            Call::BeginBlob(BeginBlob { blob, size }) => {
                let known = self.blobs.entry(blob).or_insert(ServerBlob { size, ..ServerBlob::default() });
                if known.size != size {
                    return Err(Failure::Conflict(()));
                }
                if known.stored && !known.lost {
                    return Ok(Some(Answer::Upload(Upload::Stored(()))));
                }
                let parts = size.div_ceil((PART + TAG) as u64) as u32;
                let missing = (0..parts).filter(|index| !known.parts.contains_key(index)).collect();
                Answer::Upload(Upload::Missing(missing))
            }
            Call::PutPart(PutPart { blob, index, part }) => {
                self.count("part");
                if self.space == Space::Full {
                    return Err(Failure::NoRoom(Limit::Space));
                }
                self.blobs.get_mut(&blob).ok_or(Failure::NotFound(()))?.parts.insert(index, part);
                Answer::Done(())
            }
            Call::CommitBlob(CommitBlob { blob, sha256: hash, key }) => {
                let blob = self.blobs.get_mut(&blob).ok_or(Failure::NotFound(()))?;
                let whole = blob.parts.values().map(Vec::as_slice).collect::<Vec<_>>().concat();
                if whole.len() as u64 != blob.size {
                    return Err(Failure::Incomplete(()));
                }
                if sha256(&whole) != hash {
                    blob.parts.clear();
                    return Err(Failure::Incomplete(()));
                }
                (blob.stored, blob.lost) = (true, false);
                blob.key = blob.key.or(key);
                Answer::Done(())
            }
            Call::GetPart(PartOf { blob, index }) => {
                self.count("get");
                let blob = self.blobs.get(&blob).filter(|blob| blob.stored).ok_or(Failure::NotFound(()))?;
                if blob.lost {
                    return Err(Failure::FileLost(()));
                }
                Answer::Part(blob.parts.get(&index).ok_or(Failure::NotFound(()))?.clone())
            }
            Call::GetKey(blob) => Answer::Key(self.blobs.get(&blob).and_then(|blob| blob.key)),
            Call::OldKeys(OldKeys { before, after }) => {
                let keys = self.blobs.iter().filter_map(|(blob, b)| Some(BlobKey { blob: *blob, key: b.key? }));
                let old = keys.filter(|key| key.key.epoch < before && Some(key.blob) > after);
                Answer::Keys(old.take(self.keys_page).collect())
            }
            Call::PutKeys(keys) => {
                for BlobKey { blob, key } in keys {
                    let known = self.blobs.get(&blob).and_then(|blob| blob.key);
                    if known.is_some_and(|known| known.epoch < key.epoch) {
                        self.replace_key(now, device, blob, key);
                    }
                }
                Answer::Done(())
            }
            Call::Blobs(ListBlobs { after, lost }) => {
                let blobs = self.blobs.iter().filter(|(id, b)| Some(**id) > after && b.stored && b.lost >= lost);
                let blob = |(id, b): (&Id, &ServerBlob)| Blob { blob: *id, size: b.size, lost: b.lost };
                Answer::Blobs(blobs.map(blob).take(2).collect())
            }
            Call::DeleteBlobs(blobs) => {
                blobs.into_iter().for_each(|blob| self.put_aside(now, device, blob));
                Answer::Done(())
            }
            Call::Keep(Keep { read, blobs }) => {
                let read = |id: &Id| read.iter().find(|p| p.device == *id).map_or(0, |p| p.seq);
                if self.logs.iter().any(|(id, log)| read(id) < log.log.head.seq) {
                    return Err(Failure::NotSynced(()));
                }
                let snapshots: Vec<Id> = self.snapshots.iter().map(|snapshot| snapshot.blob).collect();
                let useless = |blob: &Id| !blobs.contains(blob) && !snapshots.contains(blob);
                let useless: Vec<Id> = self.blobs.keys().copied().filter(useless).collect();
                useless.into_iter().for_each(|blob| self.put_aside(now, device, blob));
                Answer::Done(())
            }
            Call::OpenSlot(()) => {
                let (number, ticket) = (self.slots.len() as u32 + 100, self.random());
                self.slots.push(Pair { number, tickets: [Some(ticket), None], ..Pair::default() });
                Answer::Slot(Slot { slot: number, ticket })
            }
            _ => unreachable!(),
        }))
    }

    /// What a device that has left had put aside within a week.
    fn bring_back(&mut self, now: u64, after: &Chain) {
        let was =
            |id: &Id| self.chain.iter().flat_map(Chain::devices).any(|d| d.keys.id == *id && d.left.is_none());
        let left = after.devices().iter().filter(|device| device.left.is_some()).map(|device| device.keys.id);
        let left: BTreeSet<Id> = left.filter(was).collect();
        for (blob, (kept, _, _)) in
            self.aside.extract_if(.., |_, (_, by, at)| left.contains(by) && *at + WEEK > now)
        {
            self.blobs.entry(blob).or_insert(kept);
        }
        for (blob, (key, _, _)) in
            self.former.extract_if(.., |_, (_, by, at)| left.contains(by) && *at + WEEK > now)
        {
            if let Some(known) = self.blobs.get_mut(&blob) {
                known.key = Some(key);
            }
        }
    }

    /// A removal has to name the end of the log as it is.
    fn whole_logs(&mut self, now: u64, after: &Chain) -> Result<(), Failure> {
        let before = self.chain.iter().flat_map(Chain::devices);
        let connected: BTreeSet<Id> = before.filter(|d| d.left.is_none()).map(|d| d.keys.id).collect();
        for device in after.devices().iter().filter(|device| connected.contains(&device.keys.id)) {
            let end = self.logs.get(&device.keys.id).map_or(0, |log| log.log.head.seq);
            if !self.careless && device.left.as_ref().is_some_and(|left| left.log.seq < end) {
                self.held.insert(device.keys.id, now + 60_000);
                return Err(Failure::LogConflict(end + 1));
            }
        }
        Ok(())
    }

    fn slot(&mut self, ticket: &Ticket) -> Result<(&mut Pair, usize), Failure> {
        let side = |slot: &Pair| slot.tickets.iter().position(|known| *known == Some(*ticket));
        let slot = self.slots.iter_mut().find(|slot| side(slot).is_some()).ok_or(Failure::NotFound(()))?;
        let side = side(slot).unwrap();
        Ok((slot, side))
    }

    pub fn put_aside(&mut self, now: u64, by: Id, blob: Id) {
        let gone = self.blobs.remove(&blob);
        self.aside.extend(gone.map(|gone| (blob, (gone, by, now))));
    }

    pub fn replace_key(&mut self, now: u64, by: Id, blob: Id, key: FileKey) {
        let known = self.blobs.get_mut(&blob).and_then(|blob| blob.key.replace(key));
        self.former.extend(known.map(|known| (blob, (known, by, now))));
    }

    /// A file nobody can open.
    pub fn put_junk(&mut self, blob: Id) {
        let parts = [(0, vec![0; 100])].into();
        self.blobs.insert(blob, ServerBlob { size: 100, parts, stored: true, ..ServerBlob::default() });
    }

    /// What a device might send that this version of the engine would not.
    pub fn forge(&mut self, author: Id, envelope: Vec<u8>) {
        let (chain, prev) = (self.chain.clone().unwrap(), self.logs[&author].log.head.hash);
        let base = |(id, log): (&Id, &ServerLog)| Position { device: *id, seq: log.log.head.seq };
        let base = self.logs.iter().map(base).collect();
        let envelopes = vec![Outgoing { envelope, tag: None }];
        self.append(&chain, Append { author, prev, base, envelopes, pin: vec![] }).unwrap();
    }

    fn append(&mut self, chain: &Chain, append: Append) -> Result<Appended, Failure> {
        self.count("append");
        assert!(!append.envelopes.is_empty() && append.pin.len() <= MAX_IDS);
        assert!(append.envelopes.len() <= MAX_ENVELOPES);
        assert!(append.envelopes.iter().map(|e| e.envelope.len()).sum::<usize>() <= MAX_ENVELOPE_BYTES);
        let author = append.author;
        let base = |id: &Id| append.base.iter().find(|p| p.device == *id).map_or(0, |p| p.seq);
        if self.logs.iter().any(|(id, log)| *id != author && base(id) < log.deleted()) {
            return Err(Failure::Resync(()));
        }
        let empty = ServerLog { log: Log::new(author), hashes: vec![], envelopes: BTreeMap::new() };
        let mut log = self.logs.get(&author).cloned().unwrap_or(empty);
        let (mut position, mut new) = (self.position, false);
        let mut prev = append.prev;
        for Outgoing { envelope: bytes, tag } in &append.envelopes {
            let envelope = Envelope::decode(bytes).map_err(|_| Failure::Invalid(()))?;
            assert!(envelope.header.device == author && envelope.header.prev == prev);
            prev = sha256(bytes);
            let seq = envelope.header.log_seq;
            if let Some(known) = log.hashes.get(seq as usize - 1) {
                if *known != prev {
                    return Err(Failure::LogConflict(log.log.head.seq + 1));
                }
                continue;
            }
            if seq != log.log.head.seq + 1 {
                return Err(Failure::LogConflict(log.log.head.seq + 1));
            }
            match self.space {
                Space::Free => {}
                Space::OnlyRemovals if tag.is_some() => {}
                _ => return Err(Failure::NoRoom(Limit::Space)),
            }
            match log.log.accept(chain, &envelope) {
                Ok(_) => {}
                Err(envelope::Error::NeedChain) => return Err(Failure::NeedChain(())),
                Err(envelope::Error::Fork) => return Err(Failure::LogConflict(log.log.head.seq + 1)),
                Err(_) => return Err(Failure::Refused(())),
            }
            (position, new) = (position + 1, true);
            log.hashes.push(prev);
            log.envelopes.insert(seq, Stored { envelope: bytes.clone(), position });
        }
        let absent = append.pin.into_iter().filter(|blob| !self.blobs.get(blob).is_some_and(|blob| blob.stored));
        let answer = Appended { last: log.log.head.seq, absent: absent.collect(), position };
        if new {
            self.logs.insert(author, log);
        }
        self.position = position;
        Ok(answer)
    }

    fn news(&self, head: Head, wait: &Wait) -> Result<News, Failure> {
        let mut found = vec![];
        let since = |id: &Id| wait.since.iter().find(|p| p.device == *id).map_or(0, |p| p.seq);
        for (device, log) in &self.logs {
            let next = since(device) + 1;
            if next <= log.deleted() {
                return Err(Failure::Resync(()));
            }
            let shown = |seq: &u64| self.hide.is_none_or(|(id, from)| id != *device || *seq < from);
            let shown = |seq: &u64| shown(seq) && self.cut.is_none_or(|(id, last)| id != *device || *seq <= last);
            found.extend(log.envelopes.range(next..).filter(|(seq, _)| shown(seq)).map(|(_, stored)| stored));
        }
        found.sort_by_key(|stored| stored.position);
        let complete = found.len() <= self.page;
        let new = found.into_iter().take(self.page).map(|stored| stored.envelope.clone());
        let envelopes = self.replay.iter().cloned().chain(new).collect();
        Ok(News { head, envelopes, ends: self.ends(), complete })
    }

    fn ends(&self) -> Vec<End> {
        let end = |(device, log): (&Id, &ServerLog)| {
            let last = self.cut.filter(|(id, _)| id == device).map_or(log.log.head.seq, |(_, last)| last);
            let hash = log.hashes.get((last as usize).wrapping_sub(1)).copied().unwrap_or_default();
            End { device: *device, last, hash }
        };
        self.logs.iter().map(end).collect()
    }
}
