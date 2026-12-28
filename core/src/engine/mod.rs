//! The engine: everything between the building blocks of this crate and a client, for one Telegram account. A client
//! only translates its own storage to and from [`crate::record`], sends bytes by HTTPS, saves bytes, and supplies
//! random bytes and Telegram's time. How to drive it, step by step: `docs/engine.md`.
//!
//! There is one entry, [`Engine::handle`]: a [`Command`] goes in, an [`Output`] comes out. The engine does nothing by
//! itself. The caller must deal with an output in this order:
//!
//! 1. [`Output::events`]: put merged records, received parts of files and so on into the client's own storage;
//! 2. [`Output::changes`]: save all of them in one transaction;
//! 3. [`Output::tasks`]: only then send the requests, and bring every result back with [`Command::Answer`].
//!
//! That order is what makes a crash harmless. An envelope is saved before it is sent, so after a restart the same bytes
//! go out under the same number. A record is confirmed to the server only after it was saved; a crash before that makes
//! the engine read it, and tell of it, again, so handling an event twice must do no harm.
//!
//! Why a module of the core and not a crate of its own: it is made of the core's parts that are not public (the codec,
//! the entries of a state), and all three clients need both or neither.
//!
//! Why commands and outputs are encoded values rather than dozens of functions: the clients have to read and write
//! records in this very encoding anyway, so the C ABI stays at a handful of functions.

mod clock;
mod devices;
mod erased;
mod files;
mod halt;
mod logs;
mod pair;
mod session;
mod snapshots;
mod store;
mod terms;
mod trust;
mod types;
mod wire;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

use crate::api::{self, Call, Channel, Failure, Response};
use crate::chain::{Chain, DeviceKeys, Id, LogHead};
use crate::keys::{Scope, Secret};
use crate::merge::State;
use crate::record::{Reached, UNDERSTANDS};
use files::{Receiving, Sending};
use logs::Room;
use pair::Pairing;
use snapshots::{Starting, Writing};
use store::*;
use wire::{Ask, Asked, Heard, Session};

pub use store::Loading;
pub use types::*;

const MINUTE: u64 = 60 * 1000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// Pauses after failures grow from the first to the last of these.
const PAUSE: u64 = 5 * 1000;
const LONGEST_PAUSE: u64 = 6 * HOUR;
/// Seconds for an ordinary call and for one that carries much.
const TIMEOUT: u32 = 60;
const LONG_TIMEOUT: u32 = 300;

/// The time and the random bytes of one call.
struct Moment<'a> {
    now: u64,
    random: Random<'a>,
}

/// Gives every byte out once.
struct Random<'a> {
    left: &'a [u8],
    short: bool,
}

impl Random<'_> {
    /// If there are not enough, what follows must not leave the engine: see the end of [`Engine::handle`].
    fn take<const N: usize>(&mut self) -> [u8; N] {
        match self.left.split_first_chunk() {
            Some((taken, left)) => {
                self.left = left;
                *taken
            }
            None => {
                self.short = true;
                [0; N]
            }
        }
    }
}

/// What a task is for.
enum Job {
    Hello([u8; 32]),
    /// Only for the server's key, before a device without a session begins to pair.
    Knock([u8; 32]),
    Login,
    NewSpace,
    Confirm,
    /// A link the server has lost.
    Push(u64),
    Links,
    Ends,
    AppendLink,
    LoadBatch,
    Append,
    LoadSent(u64),
    /// Envelopes the server has lost, up to this number.
    Refill(u64),
    Wait,
    /// Whether a log on the server goes through this position.
    Probe(Id, LogHead),
    ConfirmRead(u64),
    ListSnapshots,
    SnapshotPart,
    PutSnapshot(Id),
    ListBlobs,
    DeleteBlobs(Vec<Id>),
    Keep,
    Usage,
    OldKeys,
    PutKeys(Id),

    Begin(Id),
    ReadPart(Id),
    PutPart(Id),
    Commit(Id),
    ReadBack(Id),
    GetKey(Id),
    GetPart(Id),

    Slot,
    CloseSlot,
}

/// Tasks of a lane follow one another; the lanes do not wait for each other. Three are enough: the space itself, whose
/// steps depend on one another; files, which take long; and pairing, which waits for people.
#[derive(Default)]
struct Lane {
    busy: Option<(u64, Job, Option<Asked>)>,
    /// The task may be dropped: it only waits for news, or is for a download that was given up.
    idle: bool,
    failures: u32,
    retry_at: u64,
    /// The server has named the pause.
    told: bool,
}

const SPACE: usize = 0;
const FILES: usize = 1;
const PAIRING: usize = 2;

impl Lane {
    fn fail(&mut self, now: u64) {
        let pause = PAUSE.saturating_mul(1 << self.failures.min(20)).min(LONGEST_PAUSE);
        self.failures += 1;
        self.retry_at = now.saturating_add(pause);
        self.told = false;
    }

    fn pause(&mut self, now: u64, pause: u64, told: bool) {
        self.retry_at = now.saturating_add(pause);
        self.told = told;
    }
}

/// One account's side of the synchronisation. Calls must not overlap; it may move between threads.
pub struct Engine {
    user: u64,
    server: [u8; 32],

    // Saved. `store.rs` says under which keys.
    me: Option<Identity>,
    meta: Meta,
    links: Vec<Vec<u8>>,
    chain: Option<Chain>,
    secrets: BTreeMap<(Scope, u32), Secret>,
    logs: BTreeMap<Id, Reading>,
    states: [State; 2],
    /// Those that free space first.
    queue: BTreeMap<(bool, u64), Queued>,
    sent: BTreeMap<u64, Sent>,
    uploads: BTreeMap<Id, Sending>,
    downloads: BTreeMap<Id, Receiving>,
    deletes: BTreeSet<Id>,
    marks: BTreeMap<(Id, u64), Mark>,
    /// What other devices have erased and is still kept, and since when. With a message also the versions it had.
    hidden: BTreeMap<erased::Hidden, u64>,
    kept: BTreeMap<Id, u64>,

    // Not saved: a restart begins from here.
    lanes: [Lane; 3],
    next_task: u64,
    listen: bool,
    session: Option<Session>,
    /// When the last call for news that may take long was made.
    listening_since: u64,
    /// To be signed at the next login.
    challenge: Option<[u8; 32]>,
    /// The key calls are encrypted for.
    server_seal: Option<[u8; 32]>,
    /// The channel of the login that is on its way.
    entering: Option<Channel>,
    /// The server's chain ends here, before ours.
    server_links: Option<u64>,
    /// There are links this device has not got.
    behind: bool,
    /// Everything has been read since the last login or since something asked for it.
    synced: bool,
    /// When everything had been read last.
    heard: u64,
    /// Where the logs end on the server, by its last word.
    ends: Option<BTreeMap<Id, LogHead>>,
    /// The logs cannot be read to their ends: links are sent without waiting for that.
    links_first: bool,
    /// Only because the rest may take long: it goes on while no link can be sent.
    links_early: bool,
    /// Logs of which the server has nothing more that counts, though the chain says that they go further.
    closed: BTreeSet<Id>,
    /// Positions in logs that other devices have reported, and whether they are so.
    probed: BTreeMap<(Id, u64, [u8; 32]), bool>,
    /// For the second link of a removal.
    listed_snapshots: Option<Vec<api::Snapshot>>,
    batch: Option<Vec<Sealed>>,
    /// Where the server's copy of this device's log ends, if before ours.
    lost_from: Option<u64>,
    /// A batch the server has lost, by its last number.
    refill: Option<(u64, Vec<Sealed>)>,
    link_pause: u64,
    /// How often the log of a device to be removed was longer than our link said.
    longer: u32,
    /// When a state that must be made anew may be tried again.
    rebuild_at: u64,
    snapshot_pause: u64,
    /// When to look again for a snapshot that has what this device could not read.
    heal_at: u64,
    /// Snapshots this device has looked into for what it could not read.
    tried: BTreeSet<Id>,
    /// There was no room for a file of this size: until then only smaller ones are tried.
    no_room: Option<(u64, u64)>,
    /// Uploads whose keys have been lost.
    keyless: Vec<UploadRow>,
    told_silence: u64,
    room: Room,
    seen_due: Option<u64>,
    confirmed: (u64, u64),
    starting: Option<Starting>,
    writing: Vec<Writing>,
    pairing: Option<Pairing>,
    closing: Option<api::Ticket>,
    adding: Option<DeviceKeys>,
    joining: Option<crate::chain::Session>,
    uploads_allowed: bool,
    listed: Option<files::Listed>,
    usage: bool,
    rewrap: Option<files::Rewrap>,
    /// The head of the chain when a key of a later epoch came.
    keys_ahead: Option<u64>,
    told: Told,

    local: Option<Merged>,
    /// Erasures of this call that are the user's own; of media up to when, otherwise `ALWAYS`.
    erased_here: BTreeMap<(Scope, crate::merge::Slot), u32>,
    changed_logs: BTreeSet<Id>,
    devices_changed: bool,
    saved_meta: Vec<u8>,
    last_random: [u8; 32],
    /// The time of the last call.
    latest: u64,
    broken: bool,
    out: Output,
}

/// What the client has been told since the start, to say it once.
#[derive(Default)]
struct Told {
    warnings: BTreeSet<Warning>,
    deleted_after: Option<Option<u32>>,
    /// The devices to be disconnected, or whose records are to be taken back.
    pending: BTreeSet<Id>,
}

impl Engine {
    fn empty(user: u64, server: [u8; 32]) -> Self {
        Self {
            user,
            server,
            me: None,
            meta: Meta::default(),
            links: Vec::new(),
            chain: None,
            secrets: BTreeMap::new(),
            logs: BTreeMap::new(),
            states: Default::default(),
            queue: BTreeMap::new(),
            sent: BTreeMap::new(),
            uploads: BTreeMap::new(),
            downloads: BTreeMap::new(),
            deletes: BTreeSet::new(),
            marks: BTreeMap::new(),
            hidden: BTreeMap::new(),
            kept: BTreeMap::new(),
            lanes: Default::default(),
            next_task: 1,
            listen: false,
            session: None,
            listening_since: 0,
            challenge: None,
            server_seal: None,
            entering: None,
            server_links: None,
            behind: false,
            synced: false,
            heard: 0,
            ends: None,
            links_first: false,
            links_early: false,
            closed: BTreeSet::new(),
            probed: BTreeMap::new(),
            listed_snapshots: None,
            batch: None,
            lost_from: None,
            refill: None,
            link_pause: 0,
            longer: 0,
            rebuild_at: 0,
            snapshot_pause: 0,
            heal_at: 0,
            tried: BTreeSet::new(),
            no_room: None,
            keyless: Vec::new(),
            told_silence: 0,
            room: Room::Free,
            seen_due: None,
            confirmed: (0, 0),
            starting: None,
            writing: Vec::new(),
            pairing: None,
            closing: None,
            adding: None,
            joining: None,
            uploads_allowed: false,
            listed: None,
            usage: false,
            rewrap: None,
            keys_ahead: None,
            told: Told::default(),
            local: None,
            erased_here: BTreeMap::new(),
            changed_logs: BTreeSet::new(),
            devices_changed: false,
            saved_meta: Vec::new(),
            last_random: [0; 32],
            latest: u64::MAX,
            broken: false,
            out: Output::default(),
        }
    }

    /// The only way in. `now`: Telegram's time in milliseconds. `random`: at least [`RANDOM`] bytes fresh from the
    /// system's generator, new ones for every call.
    ///
    /// After an error nothing has changed, except after [`Error::Broken`].
    pub fn handle(&mut self, now: u64, random: &[u8], command: Command) -> Result<Output, Error> {
        if self.broken {
            return Err(Error::Broken);
        }
        // A buffer that was not filled, or not filled anew, would break the encryption.
        let start = *random.first_chunk::<32>().ok_or(Error::Random)?;
        if random.len() < RANDOM || start == [0; 32] || start == self.last_random {
            return Err(Error::Random);
        }
        self.last_random = start;
        self.turn_back(now);
        let mut at = Moment { now, random: Random { left: &random[32..], short: false } };
        if self.me.is_some() && self.meta.understands < UNDERSTANDS {
            self.states.iter_mut().for_each(|state| state.reread(self.user, now / 1000));
            self.meta.understands = UNDERSTANDS;
            self.warn_not_understood();
        }
        self.command(&mut at, command)?;
        self.upload_anew(&mut at);
        let due = self.states.iter().flat_map(|state| state.blobs_due(now / 1000)).collect::<Vec<_>>();
        self.keep_blobs(now, due);
        self.states.iter_mut().for_each(|state| state.advance(now / 1000));
        self.plan(&mut at);
        self.save(now);
        if at.random.short {
            self.broken = true;
            return Err(Error::Broken);
        }
        self.out.wake = self.wake(now);
        self.out.queued = u32::try_from(self.queue.len()).unwrap_or(u32::MAX);
        Ok(core::mem::take(&mut self.out))
    }

    fn command(&mut self, at: &mut Moment, command: Command) -> Result<(), Error> {
        match command {
            Command::Tick(()) => {}
            Command::Answer(answered) => self.answer(at, answered),
            Command::Listen(listen) => {
                self.listen = listen;
                self.synced = false;
                for lane in &mut self.lanes {
                    lane.failures = 0;
                    if !lane.told {
                        lane.retry_at = 0;
                    }
                }
            }
            Command::Resume(()) => {
                if matches!(self.meta.stop, Some(Stop::Left(()) | Stop::Removed(()))) {
                    return Err(Error::State);
                }
                self.resume();
            }
            Command::Create(create) => self.create(at, create)?,
            Command::Join(join) => self.join(at, join)?,
            Command::Record(record) => self.record(at.now, record)?,
            Command::Set(setting) => self.set(at.now, setting)?,
            Command::Held(mut held) => {
                held.sort();
                held.dedup_by_key(|held| held.kind);
                self.meta.held = held;
            }
            Command::Show(after) => self.show(after)?,
            Command::Invite(insist) => self.invite(at.now, insist)?,
            Command::Approve(approved) => self.approve(approved)?,
            Command::StopPairing(()) => self.stop_pairing(),
            Command::Revoke(revoke) => self.revoke(at.now, revoke)?,
            Command::Leave(()) => {
                self.linking()?;
                if self.meta.stop.is_some() {
                    self.resume();
                }
                self.meta.leave.get_or_insert(at.now);
                self.synced = false;
            }
            Command::Upload(upload) => self.upload(at, upload)?,
            Command::Download(download) => self.download(download)?,
            Command::Cancel(target) => self.cancel(&target),
            Command::Uploads(allowed) => self.uploads_allowed = allowed,
            Command::Cleanup(()) => {
                self.started()?;
                if !self.sees_all() {
                    return Err(Error::Scope);
                }
                self.meta.tidy = true;
                self.synced = false;
            }
            Command::Rewrap(()) => {
                self.started()?;
                self.meta.rewrap = true;
            }
            Command::Usage(()) => {
                self.started()?;
                self.usage = true;
            }
        }
        Ok(())
    }

    /// The chain, if this device has one and has not stopped.
    fn started(&self) -> Result<&Chain, Error> {
        if self.meta.stop.is_some() {
            return Err(Error::State);
        }
        self.chain.as_ref().ok_or(Error::State)
    }

    /// Of this device; zeros before the start.
    fn id(&self) -> Id {
        self.me.as_ref().map_or([0; 16], |me| me.device)
    }

    // ------------------------------------------------------------ tasks

    /// Finds what can be done now.
    fn plan(&mut self, at: &mut Moment) {
        if self.meta.stop.is_some() {
            return;
        }
        let now = at.now;
        let free = |lane: &Lane| (lane.busy.is_none() || lane.idle) && lane.retry_at <= now;
        if free(&self.lanes[SPACE]) {
            let listen = self.listen && !self.lanes[SPACE].idle;
            if let Some((job, ask)) = self.next_for_space(at, listen) {
                self.start(at, SPACE, job, ask);
            }
        }
        // The above may have stopped everything.
        if self.meta.stop.is_some() {
            return;
        }
        if free(&self.lanes[FILES]) {
            if let Some((job, ask)) = self.next_for_files(at) {
                self.start(at, FILES, job, ask);
            }
        }
        self.expire_pairing(now);
        if free(&self.lanes[PAIRING]) {
            if let Some((job, ask)) = self.next_for_pairing(at) {
                self.start(at, PAIRING, job, ask);
            }
        }
    }

    fn start(&mut self, at: &mut Moment, lane: usize, job: Job, ask: Ask) {
        let now = at.now;
        let Some((action, asked)) = self.send(at, ask) else { return self.lanes[lane].fail(now) };
        let id = self.next_task;
        self.next_task += 1;
        let idle = matches!((&job, &action), (Job::Wait, Action::Send(send)) if send.timeout > TIMEOUT);
        if idle {
            self.listening_since = now;
        }
        let lane = &mut self.lanes[lane];
        let replaces = lane.busy.replace((id, job, asked)).map(|(id, ..)| id);
        lane.idle = idle;
        self.out.tasks.push(Task { id, replaces, action });
    }

    fn answer(&mut self, at: &mut Moment, Answered { task, result }: Answered) {
        let holds = |lane: &Lane| lane.busy.as_ref().is_some_and(|(id, ..)| *id == task);
        let Some(index) = self.lanes.iter().position(holds) else { return };
        let Some((_, job, asked)) = self.lanes[index].busy.take() else { return };
        // Of a download that was given up. The same file may have been asked for again since, and nothing could take the
        // place of this task yet.
        if core::mem::take(&mut self.lanes[index].idle) && index == FILES {
            return;
        }
        let done = match job {
            Job::LoadBatch | Job::LoadSent(_) => self.loaded(job, result),
            Job::ReadPart(blob) => self.read_part(blob, result),
            Job::ReadBack(blob) => self.read_back(at.now, blob, result),
            job => match (job, Self::hear(asked.as_ref(), result)) {
                (Job::Hello(nonce), Heard::Hello(hello)) => self.greeted(at.now, hello, nonce),
                (Job::Knock(nonce), Heard::Hello(hello)) => self.know_server(at.now, &hello, &nonce).is_some(),
                // Nobody has opened a slot or used up a code by this.
                (_, Heard::Unsigned(failure @ (Failure::Unauthorized(()) | Failure::GenerationChanged(())))) => {
                    return self.turned_away(at.now, index, asked.as_ref(), failure);
                }
                (job @ (Job::Slot | Job::CloseSlot), heard) => {
                    let response = if let Heard::Said(response) = heard { Some(response) } else { None };
                    return self.slot_answered(at, job, response);
                }
                (job, Heard::Said(Response::Done(answer))) => self.done(at, job, answer),
                (job, Heard::Said(Response::Failed(failure))) => return self.failed(at, index, job, failure),
                (_, Heard::Unsigned(failure)) => {
                    return self.turned_away(at.now, index, asked.as_ref(), failure);
                }
                _ => false,
            },
        };
        let lane = &mut self.lanes[index];
        if done {
            (lane.failures, lane.retry_at) = (0, 0);
        } else {
            lane.fail(at.now);
        }
    }

    /// Failures that mean the same whatever was asked; the rest goes to whoever asked.
    fn failed(&mut self, at: &mut Moment, lane: usize, job: Job, failure: Failure) {
        let now = at.now;
        match failure {
            Failure::Unauthorized(()) | Failure::GenerationChanged(()) => {
                self.session = None;
                self.challenge = None;
                // A login that fails again and again must not go round without a pause.
                if matches!(job, Job::Login | Job::NewSpace) {
                    self.lanes[lane].fail(now);
                }
            }
            Failure::SlowDown(seconds) | Failure::Maintenance(seconds) => {
                self.lanes[lane].pause(now, u64::from(seconds) * 1000, true);
            }
            Failure::Internal(()) => self.lanes[lane].fail(now),
            Failure::Denied(denied) => self.denied(now, denied),
            // Those records are deleted, so nobody can say.
            Failure::Resync(()) if matches!(job, Job::Probe(..)) => {
                if let Job::Probe(device, head) = job {
                    self.probed(device, head, &[]);
                }
            }
            Failure::Resync(()) => {
                // A snapshot may be of a time whose links this device has not seen.
                (self.synced, self.behind) = (false, true);
                match &mut self.starting {
                    Some(starting) if starting.is_from_beginning() => self.rebuild_later(now),
                    // What came after these snapshots is deleted: there may be newer ones by now.
                    Some(_) => {
                        self.snapshots_refused();
                        self.lanes[lane].fail(now);
                    }
                    None => self.starting = Some(Starting::default()),
                }
            }
            failure => self.refused(at, lane, job, failure),
        }
    }

    // ------------------------------------------------------------ results

    fn event(&mut self, event: Event) {
        self.out.events.push(event);
    }

    fn warn(&mut self, warning: Warning) {
        if self.told.warnings.insert(warning.clone()) {
            self.event(Event::Warning(warning));
        }
    }

    fn put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.out.changes.push(Change { key, value: Some(value), class: Class::Plain });
    }

    fn put_secret(&mut self, key: Vec<u8>, value: &[u8]) {
        self.out.changes.push(Change { key, value: Some(value.into()), class: Class::Secret });
    }

    /// `class` as when it was put: the client may keep the classes apart.
    fn delete(&mut self, key: Vec<u8>, class: Class) {
        self.out.changes.push(Change { key, value: None, class });
    }

    fn stop(&mut self, stop: Stop) {
        if self.meta.stop.is_none() {
            self.meta.stop = Some(stop.clone());
            self.lanes = Default::default();
            self.pairing = None;
            self.adding = None;
            self.starting = None;
            self.event(Event::Stopped(stop));
        }
    }

    /// Hands out as rows whatever has changed in this call.
    fn save(&mut self, now: u64) {
        for scope in Scope::ALL {
            self.save_state(now, scope);
        }
        self.note_allowed(now);
        self.local = None;
        self.erased_here.clear();
        for device in core::mem::take(&mut self.changed_logs) {
            if let Some(reading) = self.logs.get(&device) {
                let LogHead { seq, hash } = reading.log.head;
                self.put(row(LOG, &[&device]), encoded(&reading.row()));
                self.mark(now, Reached { device, seq, hash });
            }
        }
        let meta = encoded(&self.meta);
        if meta != self.saved_meta {
            self.put(row(META, &[]), meta.clone());
            self.saved_meta = meta;
        }
        self.tell_devices();
        self.check_silence(now);
    }

    fn wake(&self, now: u64) -> Option<u64> {
        if self.meta.stop.is_some() || (self.me.is_none() && self.pairing.is_none()) {
            return None;
        }
        let retries = self.lanes.iter().filter(|lane| lane.busy.is_none()).map(|lane| lane.retry_at);
        let daily = self.chain.is_some().then(|| self.meta.reported.saturating_add(DAY));
        let pairing = self.pairing.as_ref().map(|pairing| pairing.until);
        let room = self.room.until();
        let leave = self.meta.leave.map(|since| since.saturating_add(devices::LAST_WORDS));
        let files = self.no_room.map(|(_, until)| until);
        let others = pairing.into_iter().chain(room).chain(leave).chain(files);
        let times = retries.chain(daily).chain(others).chain(self.seen_due).chain([self.link_pause]);
        times.filter(|time| *time > now).min()
    }
}

#[cfg(test)]
mod tests;
