//! Devices around a server: what a client does with an engine, and everything that may go wrong on the way.

use super::server::{INVITE, Server};
use super::*;
use crate::api::{Append, Failure, Outgoing, PutPart};
use crate::chain::{Hash, Link, Party, Session};
use crate::crypto::sha256;
use crate::engine::{Change, Error};
use crate::envelope::Envelope;
use crate::merge::{SeenIn, Slot};
use crate::record::*;

pub const START: u64 = 1_790_000_000_000;
pub const USER: u64 = 1001;

/// Who signed a link, and for which place in the chain.
fn place(link: &[u8]) -> (Id, u64) {
    let (link, signers) = Link::read(link).unwrap();
    let Party::Device(signer) = signers[0] else { panic!("no engine has a recovery key") };
    (signer, link.seq)
}

/// Messages and files.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Saved {
    pub copies: BTreeMap<(Scope, MsgKey), Copy>,
    pub versions: BTreeMap<(Scope, VersionKey), Version>,
    /// And whether it is on the server.
    pub files: BTreeMap<(Scope, Target), (File, bool)>,
}

impl Saved {
    /// When each copy and version was saved.
    fn times(&self) -> impl Iterator<Item = ((Scope, Target), u32)> {
        let copies = self.copies.iter().map(|((scope, key), copy)| ((*scope, Target::Copy(*key)), copy.captured));
        let versions = self.versions.iter();
        copies.chain(versions.map(|((scope, key), version)| ((*scope, Target::Version(*key)), version.captured)))
    }

    /// Takes out what a record erases. `saved`: when what is here or elsewhere was saved.
    fn split(&mut self, scope: Scope, body: &Body, saved: &BTreeMap<(Scope, Target), u32>) -> Self {
        let named = |ids: &[MsgId], key: &MsgKey| ids.contains(&key.within());
        let late = |until: &Option<u32>, at: u32| until.is_some_and(|until| at <= until);
        let copies = self.copies.extract_if(.., |(s, key), copy| {
            let hit =
                |e: &EraseMessages| e.peer == key.peer && (named(&e.ids, key) || late(&e.until, copy.captured));
            *s == scope && matches!(body, Body::EraseMessages(erase) if hit(erase))
        });
        let copies: BTreeMap<_, _> = copies.collect();
        let versions = self.versions.extract_if(.., |(s, key), version| {
            let peer = key.message.peer;
            *s == scope
                && match body {
                    Body::EraseMessages(e) => e.peer == peer && named(&e.ids, &key.message),
                    Body::EraseVersions(e) => {
                        e.peer == peer && (e.keys.contains(key) || late(&e.until, version.captured))
                    }
                    _ => false,
                }
        });
        let versions = versions.collect();
        let files = self.files.extract_if(.., |(s, target), _| {
            let message = target.message();
            *s == scope
                && match body {
                    Body::EraseMessages(e) => {
                        e.peer == message.peer && named(&e.ids, message) || copies.contains_key(&(scope, *message))
                    }
                    Body::EraseMedia(e) => {
                        let in_time = |until| saved.get(&(scope, target.clone())).is_none_or(|at| *at <= until);
                        e.peer == message.peer && named(&e.ids, message) && e.until.is_none_or(in_time)
                    }
                    Body::EraseVersions(e) => matches!(target, Target::Version(key) if e.keys.contains(key)),
                    _ => false,
                }
        });
        let files = files.collect();
        Self { copies, versions, files }
    }

    /// What is here already stays as it is.
    fn add(&mut self, other: Self) {
        other.copies.into_iter().for_each(|(key, copy)| {
            self.copies.entry(key).or_insert(copy);
        });
        other.versions.into_iter().for_each(|(key, version)| {
            self.versions.entry(key).or_insert(version);
        });
        other.files.into_iter().for_each(|(key, file)| {
            self.files.entry(key).or_insert(file);
        });
    }

    /// With its file.
    fn take(&mut self, scope: Scope, target: &Target) -> Self {
        let mut taken = Self::default();
        match target {
            Target::Copy(key) => taken.copies.extend(self.copies.remove_entry(&(scope, *key))),
            Target::Version(key) => taken.versions.extend(self.versions.remove_entry(&(scope, *key))),
        }
        taken.files.extend(self.files.remove_entry(&(scope, target.clone())));
        taken
    }

    /// Files of what is gone.
    fn drop_files(&mut self) {
        let (copies, versions) = (&self.copies, &self.versions);
        self.files.retain(|(s, target), _| match target {
            Target::Copy(key) => copies.contains_key(&(*s, *key)),
            Target::Version(key) => versions.contains_key(&(*s, *key)),
        });
    }
}

/// What a client has in its own storage, by nothing but events and what it has saved itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct View {
    pub shown: Saved,
    /// Erased by another device, but still there.
    pub hidden: Saved,
    /// Not counted any more, but there until the user decides.
    pub gone: Saved,
    pub seen: BTreeMap<(Peer, Option<u32>), MsgId>,
    pub settings: BTreeMap<SettingKey, Value>,
}

impl View {
    fn times(&self) -> BTreeMap<(Scope, Target), u32> {
        self.gone.times().chain(self.hidden.times()).chain(self.shown.times()).collect()
    }

    pub fn apply(&mut self, event: &Event) {
        match event {
            // The joined state, also if that is less than before.
            Event::Merged(Merged { body: Body::Seen(Seen { peer, root, last }), .. }) => {
                self.seen.insert((*peer, *root), *last);
            }
            Event::Erased(Merged { scope, body }) => {
                let erased = self.shown.split(*scope, body, &self.times());
                self.hidden.add(erased);
            }
            Event::Returned(Merged { scope, body }) => {
                let mut back = self.hidden.split(*scope, body, &self.times());
                // If they still are, that is told again.
                back.files.values_mut().for_each(|(_, stored)| *stored = false);
                self.shown.add(back);
            }
            Event::Gone(Gone { scope, what, .. }) => {
                match what {
                    Lost::Message(target) => {
                        for from in [&mut self.shown, &mut self.hidden] {
                            let taken = from.take(*scope, target);
                            self.gone.add(taken);
                        }
                    }
                    Lost::File(target) => {
                        let place = (*scope, target.clone());
                        let file = self.shown.files.remove(&place);
                        self.gone.files.extend(file.map(|file| (place, file)));
                    }
                    Lost::Seen(SeenIn { peer, root }) => {
                        self.seen.remove(&(*peer, *root));
                    }
                    Lost::Setting(key) => {
                        self.settings.remove(key);
                    }
                }
                self.shown.drop_files();
            }
            Event::Setting(Setting { key, value }) => {
                self.settings.insert(key.clone(), value.clone());
            }
            Event::Hidden(key) => {
                Scope::ALL.iter().for_each(|scope| {
                    self.shown.copies.remove(&(*scope, *key));
                    self.shown.files.remove(&(*scope, Target::Copy(*key)));
                });
            }
            Event::Merged(Merged { scope, body }) => self.merge(*scope, body),
            _ => {}
        }
    }

    fn merge(&mut self, scope: Scope, body: &Body) {
        match body.clone() {
            Body::Copy(copy) => {
                self.gone.take(scope, &Target::Copy(copy.key));
                self.shown.copies.insert((scope, copy.key), copy);
            }
            Body::Version(version) => {
                self.gone.take(scope, &Target::Version(version.key()));
                self.shown.versions.insert((scope, version.key()), version);
            }
            Body::EraseMessages(_) | Body::EraseVersions(_) | Body::EraseMedia(_) => {
                let saved = self.times();
                [&mut self.shown, &mut self.hidden, &mut self.gone].into_iter().for_each(|from| {
                    from.split(scope, body, &saved);
                });
            }
            Body::Seen(Seen { peer, root, last }) => {
                let known = self.seen.entry((peer, root)).or_insert(last);
                *known = last.max(*known);
            }
            Body::File(file) => {
                self.shown.files.insert((scope, file.target.clone()), (file, true));
            }
            Body::Evict(Evict { blobs }) => {
                let evicted = self.shown.files.values_mut().filter(|(file, _)| blobs.contains(&file.blob));
                evicted.for_each(|(_, stored)| *stored = false);
            }
            _ => {}
        }
        self.shown.drop_files();
    }
}

pub struct Phone {
    pub engine: Engine,
    pub rows: BTreeMap<Vec<u8>, Vec<u8>>,
    pub view: View,
    /// Copies and versions this device has saved itself, and those of them that others no longer have.
    pub own: BTreeSet<(Scope, Target)>,
    pub again: Vec<(Scope, Target)>,
    pub events: Vec<Event>,
    pub tasks: Vec<Task>,
    /// The client's own media, and what has come so far.
    pub media: BTreeMap<Target, Vec<u8>>,
    pub coming: BTreeMap<Id, Vec<u8>>,
    pub fetched: BTreeMap<Target, Vec<u8>>,
    pub online: bool,
    pub listens: bool,
    pub uploads: bool,
    pub wake: Option<u64>,
    /// How far its clock is ahead.
    pub ahead: u64,
}

/// One thing that goes wrong, at the so manieth call or output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trouble {
    /// The call does not arrive.
    CallLost,
    /// It does, but the answer is lost.
    AnswerLost,
    /// The application dies before it has done anything with an output, …
    DiesAtOnce,
    /// … after it has taken the events, …
    DiesBeforeSaving,
    /// … after it has saved the keys, but not the rest, …
    DiesBetweenStores,
    /// … or after it has saved the changes.
    DiesAfterSaving,
    /// The server gets the call, and the application dies before the answer.
    DiesWaiting,
}

pub struct World {
    pub server: Server,
    pub now: u64,
    pub phones: Vec<Phone>,
    random: u64,
    pub trouble: Option<(Trouble, usize)>,
    /// For random trouble: one in so many.
    pub often: Option<u64>,
    pub calls: usize,
    pub outputs: usize,

    // What must never happen, whatever else does.
    /// A number of a log means the same contents for ever, unless the server has refused them.
    numbers: BTreeMap<(Id, u64), Hash>,
    /// Nor does a device sign two links for one place in the chain: they would pass for a fork.
    links: BTreeMap<(Id, u64), Hash>,
    /// Channel and nonce of every request: the server takes none twice.
    requests: BTreeSet<Vec<u8>>,
    /// No nonce is used for two different messages, and no part of a file is encrypted twice from different contents.
    nonces: BTreeMap<Vec<u8>, Hash>,
}

pub fn session(name: u8) -> Session {
    let device_model = alloc::format!("Phone {name}");
    Session { hash: name.into(), date_created: START / 1000, api_id: 1, platform: "test".into(), device_model }
}

impl World {
    pub fn new() -> Self {
        Self {
            server: Server::new(),
            now: START,
            phones: vec![],
            random: 0,
            trouble: None,
            often: None,
            calls: 0,
            outputs: 0,
            numbers: BTreeMap::new(),
            links: BTreeMap::new(),
            requests: BTreeSet::new(),
            nonces: BTreeMap::new(),
        }
    }

    /// A phone with the application just installed.
    pub fn phone(&mut self) -> usize {
        self.phones.push(Phone {
            engine: Loading::new(USER, Server::public()).finish().unwrap(),
            rows: BTreeMap::new(),
            view: View::default(),
            own: BTreeSet::new(),
            again: vec![],
            events: vec![],
            tasks: vec![],
            media: BTreeMap::new(),
            coming: BTreeMap::new(),
            fetched: BTreeMap::new(),
            online: true,
            listens: true,
            uploads: true,
            wake: None,
            ahead: 0,
        });
        self.phones.len() - 1
    }

    /// The first device, ready.
    pub fn first(&mut self) -> usize {
        let who = self.phone();
        let create = Create { invite: Some(INVITE), member: None, session: session(who as u8 + 1) };
        self.must(who, Command::Create(create));
        self.wake_up(who);
        self.settle();
        assert!(self.server.chain.is_some());
        who
    }

    /// Connects another device with the help of `by`, as often as it takes.
    pub fn connect(&mut self, by: usize) -> usize {
        let who = self.phone();
        for _ in 0..8 {
            if self.pair(by, who, |code| code) {
                return who;
            }
            self.pass(11 * MINUTE);
        }
        panic!("cannot connect");
    }

    /// One attempt; `typed`: what the user makes of the code.
    pub fn pair(
        &mut self,
        by: usize,
        who: usize,
        typed: impl Fn(alloc::string::String) -> alloc::string::String,
    ) -> bool {
        self.phones[by].events.clear();
        if self.command(by, Command::Invite(true)).is_err() {
            return false;
        }
        self.settle_for(MINUTE);
        let code = |event: &Event| if let Event::Code(shown) = event { Some(shown.code.clone()) } else { None };
        let Some(code) = self.phones[by].events.iter().find_map(code) else { return false };
        if self.command(who, Command::Join(Join { code: typed(code), session: session(who as u8 + 1) })).is_err() {
            return false;
        }
        self.settle_for(MINUTE);
        if !self.phones[by].events.contains(&Event::Asks(session(who as u8 + 1))) {
            return false;
        }
        if self.command(by, Command::Approve(true)).is_err() {
            return false;
        }
        self.settle_for(5 * MINUTE);
        if self.phones[who].engine.me.is_none() {
            return false;
        }
        self.wake_up(who);
        self.settle();
        true
    }

    /// What a client does whenever it starts.
    pub fn wake_up(&mut self, who: usize) {
        let (listens, uploads) = (self.phones[who].listens, self.phones[who].uploads);
        self.must(who, Command::Listen(listens));
        self.must(who, Command::Uploads(uploads));
    }

    pub fn restart(&mut self, who: usize) {
        let phone = &mut self.phones[who];
        phone.tasks.clear();
        let mut loading = Loading::new(USER, Server::public());
        for (key, value) in &phone.rows {
            // As if the engine had not to be given these.
            if key[0] != b'e' {
                loading.row(key, value).unwrap();
            }
        }
        phone.engine = loading.finish().unwrap();
        self.wake_up(who);
    }

    fn bytes(&mut self) -> Vec<u8> {
        self.random += 1;
        let block = |n: u64| sha256(&[&b"random"[..], &self.random.to_be_bytes(), &n.to_be_bytes()].concat());
        (0..(RANDOM / 32) as u64).flat_map(block).collect()
    }

    pub fn dice(&mut self, sides: u64) -> u64 {
        self.random += 1;
        let hash = sha256(&[&b"dice"[..], &self.random.to_be_bytes()].concat());
        u64::from_be_bytes(hash[..8].try_into().unwrap()) % sides
    }

    fn strikes(&mut self, output: bool) -> Option<Trouble> {
        use Trouble::*;
        let of_output = [DiesAtOnce, DiesBeforeSaving, DiesBetweenStores, DiesAfterSaving];
        let count = if output { &mut self.outputs } else { &mut self.calls };
        *count += 1;
        let count = *count;
        if let Some((trouble, at)) = self.trouble {
            if at == count && of_output.contains(&trouble) == output {
                self.trouble = None;
                return Some(trouble);
            }
        }
        if self.often.is_some_and(|often| self.dice(often) == 0) {
            let kinds: &[Trouble] = if output { &of_output } else { &[CallLost, AnswerLost, DiesWaiting] };
            return Some(kinds[self.dice(kinds.len() as u64) as usize]);
        }
        None
    }

    pub fn must(&mut self, who: usize, command: Command) {
        self.command(who, command).unwrap();
    }

    /// Gives the engine a command and does with the output what the documentation says.
    pub fn command(&mut self, who: usize, command: Command) -> Result<(), Error> {
        let ahead = self.phones[who].ahead;
        let (now, random) = (self.now + ahead, self.bytes());
        let output = self.phones[who].engine.handle(now, &random, command.clone())?;
        // Once more after a crash: the client still has what it was about to say.
        let again = !matches!(command, Command::Answer(_) | Command::Tick(()));
        let trouble = self.strikes(true);
        if trouble == Some(Trouble::DiesAtOnce) {
            self.restart(who);
            return if again { self.command(who, command) } else { Ok(()) };
        }
        let phone = &mut self.phones[who];
        let mut uploads = vec![];
        for event in &output.events {
            if let Event::Gone(Gone { scope, what: Lost::Message(target), .. }) = event {
                let own = (*scope, target.clone());
                if phone.own.contains(&own) {
                    // The message stays, but its file has to be passed again as well.
                    if let Some((_, stored)) = phone.view.shown.files.get_mut(&own) {
                        *stored = false;
                    }
                    uploads.extend(phone.media.get(target).map(|data| (target.clone(), data.clone())));
                    phone.again.push(own);
                    continue;
                }
            }
            phone.view.apply(event);
            match event {
                Event::Returned(Merged { scope, body }) => {
                    let saved = phone.view.times();
                    let Saved { copies, versions, files } = phone.view.shown.clone().split(*scope, body, &saved);
                    if let Body::EraseMedia(_) = body {
                        let own = files.into_keys().filter_map(|(_, target)| {
                            let data = phone.media.get(&target)?.clone();
                            Some((target, data))
                        });
                        uploads.extend(own);
                    }
                    let targets = copies.into_keys().map(|(_, key)| Target::Copy(key));
                    let targets = targets.chain(versions.into_keys().map(|(_, key)| Target::Version(key)));
                    let targets = targets.map(|target| (*scope, target));
                    phone.again.extend(targets.filter(|target| phone.own.contains(target)));
                }
                Event::Part(Part { blob, offset, data }) => {
                    let file = phone.coming.entry(*blob).or_default();
                    file.resize(*offset as usize, 0);
                    file.extend_from_slice(data);
                }
                Event::Downloaded(file) => {
                    let whole = phone.coming.get(&file.blob).cloned().unwrap_or_default();
                    assert_eq!(sha256(&whole[..file.size as usize]), file.content);
                    phone.fetched.insert(file.target.clone(), whole);
                }
                _ => {}
            }
        }
        phone.events.extend(output.events);
        if trouble == Some(Trouble::DiesBeforeSaving) {
            self.restart(who);
            return if again { self.command(who, command) } else { Ok(()) };
        }
        for Change { key, value, class } in output.changes {
            let secret = matches!(key[0], b'i' | b's' | b'k');
            assert_eq!(class == Class::Secret, secret, "{key:?}");
            assert_eq!(class == Class::Lazy, key[0] == b'e');
            if trouble == Some(Trouble::DiesBetweenStores) && !secret {
                continue;
            }
            match value {
                Some(value) => phone.rows.insert(key, value),
                None => phone.rows.remove(&key),
            };
        }
        if trouble == Some(Trouble::DiesBetweenStores) {
            self.restart(who);
            return if again { self.command(who, command) } else { Ok(()) };
        }
        if trouble == Some(Trouble::DiesAfterSaving) {
            self.restart(who);
            return Ok(());
        }
        for task in output.tasks {
            phone.tasks.retain(|old| Some(old.id) != task.replaces);
            phone.tasks.push(task);
        }
        assert!(phone.tasks.len() <= 3);
        phone.wake = output.wake.map(|wake| wake.saturating_sub(ahead));
        for (target, data) in uploads {
            self.upload(who, target, data, true);
        }
        if let Some((scope, target)) = self.phones[who].again.pop() {
            let saved = &self.phones[who].view.shown;
            let body = match target {
                Target::Copy(key) => saved.copies.get(&(scope, key)).cloned().map(Body::Copy),
                Target::Version(key) => saved.versions.get(&(scope, key)).cloned().map(Body::Version),
            };
            if let Some(body) = body {
                self.record(who, scope, body);
            }
        }
        Ok(())
    }

    /// Whatever the server gets must be the same as before under the same number.
    pub fn witness(&mut self, body: &[u8]) {
        let Some((call, name)) = self.server.listen_in(body) else { return };
        assert!(self.requests.insert(name), "a request sent twice");
        match call {
            Call::Append(Append { envelopes, .. }) => {
                for Outgoing { envelope, .. } in envelopes {
                    let (hash, envelope) = (sha256(&envelope), Envelope::decode(&envelope).unwrap());
                    let number = (envelope.header.device, envelope.header.log_seq);
                    assert_eq!(*self.numbers.entry(number).or_insert(hash), hash, "two contents of {number:?}");
                    self.nonce(envelope.nonce.to_vec(), hash);
                }
            }
            Call::AppendLink(bytes) => {
                let number = place(&bytes);
                let hash = sha256(&bytes);
                assert_eq!(*self.links.entry(number).or_insert(hash), hash, "two links {number:?}");
            }
            Call::PutPart(PutPart { blob, index, part }) => {
                self.nonce([&blob[..], &index.to_be_bytes()].concat(), sha256(&part));
            }
            _ => {}
        }
    }

    fn nonce(&mut self, nonce: Vec<u8>, hash: Hash) {
        assert_eq!(*self.nonces.entry(nonce).or_insert(hash), hash, "a nonce used twice");
    }

    /// The device has heard that these envelopes were refused.
    fn refused(&mut self, call: Call) {
        let refused = [
            Failure::NoRoom(api::Limit::Space),
            Failure::Conflict(()),
            Failure::Refused(()),
            Failure::Invalid(()),
        ];
        let Some(Response::Failed(failure)) = self.server.said.clone() else { return };
        if let Call::AppendLink(bytes) = &call {
            let transient = [Failure::Internal(()), Failure::Unauthorized(())].contains(&failure)
                || matches!(failure, Failure::SlowDown(_) | Failure::Maintenance(_));
            if !transient && !self.server.links.contains(bytes) {
                let number = place(bytes);
                self.links.remove(&number);
            }
        }
        if let (Call::Append(append), true) =
            (call, refused.contains(&failure) || matches!(failure, Failure::LogConflict(_)))
        {
            for Outgoing { envelope, .. } in append.envelopes {
                let header = Envelope::decode(&envelope).unwrap().header;
                let kept = self.server.logs.get(&header.device).is_some_and(|l| l.log.head.seq >= header.log_seq);
                if !kept {
                    self.numbers.remove(&(header.device, header.log_seq));
                }
            }
        }
    }

    /// Does one task. `false`: it still waits.
    fn perform(&mut self, who: usize, index: usize, patient: bool) -> bool {
        let Task { id, action, .. } = self.phones[who].tasks[index].clone();
        let mut dies = false;
        let result = match action {
            Action::Send(Send { body, .. }) if self.phones[who].online => {
                // Asking these changes nothing.
                let waits = body.len() < 10_000 && self.server.may_wait(&body);
                if waits && self.server.handle(self.now, &body, patient).is_none() {
                    return false;
                }
                let trouble = self.strikes(false);
                if trouble == Some(Trouble::CallLost) {
                    None
                } else {
                    self.witness(&body);
                    let call = self.server.listen_in(&body).map(|(call, _)| call);
                    let answer = self.server.handle(self.now, &body, patient).unwrap();
                    dies = trouble == Some(Trouble::DiesWaiting);
                    let lost = trouble == Some(Trouble::AnswerLost);
                    if !lost && !dies {
                        call.into_iter().for_each(|call| self.refused(call));
                    }
                    (!lost).then_some(answer)
                }
            }
            Action::Send(_) => None,
            Action::Load(keys) => {
                let rows: Vec<Option<Vec<u8>>> =
                    keys.iter().map(|key| self.phones[who].rows.get(key).cloned()).collect();
                Some(encoded(&rows))
            }
            Action::Read(ReadPart { upload, blob, offset, length }) => {
                let phone = &self.phones[who];
                let file = match &upload {
                    Some(target) => phone.media.get(target),
                    None => phone.coming.get(&blob),
                };
                file.and_then(|file| file.get(offset as usize..offset as usize + length as usize)).map(Vec::from)
            }
        };
        if dies {
            self.restart(who);
            return true;
        }
        self.phones[who].tasks.retain(|task| task.id != id);
        self.now += 1;
        self.must(who, Command::Answer(Answered { task: id, result }));
        true
    }

    pub fn step(&mut self, who: usize, index: usize) -> bool {
        self.perform(who, index, true)
    }

    /// Everything that can be done without waiting.
    pub fn work(&mut self) {
        for round in 0.. {
            assert!(round < 20_000, "goes round: {:?}", self.server.calls);
            let mut done = false;
            for who in 0..self.phones.len() {
                let mut index = 0;
                while index < self.phones[who].tasks.len() {
                    if self.perform(who, index, true) {
                        done = true;
                        // The list is another one now.
                        break;
                    }
                    index += 1;
                }
            }
            if !done {
                return;
            }
        }
    }

    /// Lets time pass. Whoever wants to be woken is.
    pub fn settle_for(&mut self, time: u64) {
        let end = self.now + time;
        loop {
            self.work();
            let next = self.phones.iter().filter_map(|phone| phone.wake).min();
            let Some(next) = next.filter(|next| *next <= end) else { break };
            self.now = self.now.max(next);
            for who in 0..self.phones.len() {
                if self.phones[who].wake.take_if(|wake| *wake <= self.now).is_some() {
                    self.must(who, Command::Tick(()));
                }
            }
        }
        self.now = self.now.max(end);
        // Calls that were held open come back empty.
        for who in 0..self.phones.len() {
            for index in (0..self.phones[who].tasks.len()).rev() {
                if index < self.phones[who].tasks.len() {
                    self.perform(who, index, false);
                }
            }
        }
        self.work();
    }

    /// Long enough for every short pause.
    pub fn settle(&mut self) {
        self.settle_for(50 * MINUTE);
    }

    pub fn pass(&mut self, time: u64) {
        self.settle_for(time);
    }

    // ------------------------------------------------------------ what a client does

    pub fn record(&mut self, who: usize, scope: Scope, body: Body) {
        let phone = &mut self.phones[who];
        let known = match &body {
            // Of two texts of the same second it is not known which was the first, so the client takes the new one.
            Body::Copy(copy) => {
                let known = phone.view.shown.copies.get(&(scope, copy.key));
                known.is_some_and(|known| known.captured != copy.captured)
            }
            Body::Version(version) => phone.view.shown.versions.contains_key(&(scope, version.key())),
            _ => false,
        };
        let own = match &body {
            Body::Copy(copy) => Some(Target::Copy(copy.key)),
            Body::Version(version) => Some(Target::Version(version.key())),
            _ => None,
        };
        phone.own.extend(own.map(|target| (scope, target)));
        if !known {
            phone.view.merge(scope, &body);
        }
        self.must(who, Command::Record(Merged { scope, body }));
    }

    pub fn copy(&mut self, who: usize, id: u32, words: &str) {
        let captured = (self.now / 1000) as u32;
        self.record(who, Scope::Main, copy(id, captured, words));
    }

    pub fn upload(&mut self, who: usize, target: Target, data: Vec<u8>, again: bool) {
        let (size, content) = (data.len() as u64, sha256(&data));
        self.phones[who].media.insert(target.clone(), data);
        let upload = Upload { scope: Scope::Main, target, size, content, again };
        self.must(who, Command::Upload(upload));
    }

    // ------------------------------------------------------------ what must be so

    pub fn state(&self, who: usize, scope: Scope) -> &State {
        &self.phones[who].engine.states[scope as usize]
    }

    /// What has been shown to the client is what would be shown to a new one.
    pub fn check_view(&mut self, who: usize) {
        let mut fresh = View::default();
        let mut after = None;
        loop {
            let (now, random) = (self.now, self.bytes());
            let shown = self.phones[who].engine.handle(now, &random, Command::Show(after)).unwrap();
            assert!(shown.changes.is_empty());
            let mut next = None;
            for event in shown.events {
                fresh.apply(&event);
                if let Event::Shown(Some(more)) = event {
                    next = Some(more);
                }
            }
            if next.is_none() {
                break;
            }
            after = next;
        }
        let left_out = self.phones[who].engine.meta.left_out;
        let mut view = self.phones[who].view.clone();
        // What a snapshot may only have left out for its age is not taken from the client.
        view.shown.copies.retain(|key, copy| fresh.shown.copies.contains_key(key) || copy.captured >= left_out);
        // If such a one has been saved here again, the client still has the date it had first.
        for (key, copy) in view.shown.copies.iter_mut().filter(|(_, copy)| copy.captured < left_out) {
            copy.captured = fresh.shown.copies[key].captured;
        }
        let known = &fresh.shown.versions;
        view.shown.versions.retain(|key, version| known.contains_key(key) || version.captured >= left_out);
        view.shown.drop_files();
        // Of a photo erased by its kind nobody is told if there was a film before it, so a client may still have it.
        let untold = |(scope, target): &(Scope, Target), captured: u32| {
            let state = self.state(who, *scope);
            let told = state.media_erased(target.message()).is_some_and(|until| captured <= until);
            state.file_of(target).is_none() && !state.lacks(&Slot::Files(target.clone())) && !told
        };
        let times: BTreeMap<_, _> = view.shown.times().collect();
        view.shown.files.retain(|key, _| !matches!(key.1, Target::Version(_)) || !untold(key, times[key]));
        let (view, seen, settings) = (&view.shown, &view.seen, &view.settings);
        assert_eq!(*settings, fresh.settings);
        assert_eq!(*seen, fresh.seen);
        let fresh = fresh.shown;
        let short = |copies: &BTreeMap<(Scope, MsgKey), Copy>| -> Vec<_> {
            copies.iter().map(|((_, key), copy)| (key.id, copy.captured, copy.content.text.text.clone())).collect()
        };
        assert_eq!(short(&view.copies), short(&fresh.copies), "{who} {left_out}");
        assert_eq!(view.copies, fresh.copies);
        for key in view.versions.keys() {
            assert!(fresh.versions.contains_key(key), "{who} {key:?} {:?}", view.versions[key]);
        }
        assert_eq!(view.versions, fresh.versions);
        // Of a file that has left the server nothing is shown but that.
        let stored = |view: &Saved| -> Vec<File> {
            view.files.values().filter(|(_, stored)| *stored).map(|(file, _)| file.clone()).collect()
        };
        assert_eq!(stored(view), stored(&fresh));
    }

    /// All these devices have the same, and nothing is left to do.
    pub fn check(&mut self, who: &[usize]) {
        let about = |slot: &Slot| match slot {
            Slot::Dead(key) | Slot::DeadMedia(key) | Slot::Item(key) => Some(*key),
            Slot::DeadVersion(key) | Slot::Version(key) => Some(key.message),
            Slot::Files(target) => Some(*target.message()),
            _ => None,
        };
        // Erased by another device before the others have heard of it: they do only when that is final.
        let queues = who.iter().flat_map(|index| self.phones[*index].engine.queue.values());
        let waiting = queues.filter_map(|queued| match &queued.body {
            Body::Copy(copy) => Some(copy.key),
            Body::Version(version) => Some(version.message),
            Body::File(file) => Some(*file.target.message()),
            _ => None,
        });
        let waiting: BTreeSet<MsgKey> = waiting.collect();
        for index in who {
            let engine = &self.phones[*index].engine;
            assert_eq!(engine.meta.stop, None, "{index}");
            assert!(engine.unsent() == 0 && engine.meta.batch.is_none(), "{index}: {:?}", engine.queue);
            assert!(engine.synced, "{index}");
            let strange =
                |warning: &Warning| matches!(warning, Warning::NotUnderstood(_) | Warning::NoSnapshot(_));
            assert!(!self.warnings(*index).iter().any(strange), "{index}");
            let (one, other) = (self.state(*index, Scope::Main), self.state(who[0], Scope::Main));
            let slots: BTreeSet<_> = one.all_slots().chain(other.all_slots()).collect();
            // The dates depend on what came first.
            let differs = |slot: &Slot| {
                let known = matches!(slot, Slot::Dated(_)) || waiting.iter().any(|key| about(slot) == Some(*key));
                !known && one.stored(slot) != other.stored(slot)
            };
            let different: Vec<_> = slots.into_iter().filter(differs).collect();
            assert!(different.is_empty(), "{index}: {different:?}");
            assert!(one == other || !waiting.is_empty(), "{index}");
            self.check_view(*index);
            self.check_rows(*index);
        }
    }

    /// The user has all that is hidden as gone brought back.
    pub fn bring_back(&mut self, who: usize) {
        let Saved { copies, versions, files } = self.phones[who].view.gone.clone();
        let copies = copies.into_iter().map(|((scope, _), copy)| (scope, Body::Copy(copy)));
        let versions = versions.into_iter().map(|((scope, _), version)| (scope, Body::Version(version)));
        for (scope, body) in copies.chain(versions).collect::<Vec<_>>() {
            // It is shown at once: the engine does not tell what it was told.
            self.phones[who].view.apply(&Event::Merged(Merged { scope, body: body.clone() }));
            self.must(who, Command::Record(Merged { scope, body }));
        }
        for ((scope, target), (file, _)) in files {
            self.phones[who].view.gone.files.remove(&(scope, target.clone()));
            match self.phones[who].media.get(&target).cloned() {
                Some(data) => self.upload(who, target, data, true),
                None => {
                    let body = Body::File(file);
                    self.phones[who].view.apply(&Event::Merged(Merged { scope, body: body.clone() }));
                    self.must(who, Command::Record(Merged { scope, body }));
                }
            }
        }
        self.settle();
    }

    /// What is saved gives the same engine again.
    pub fn check_rows(&self, who: usize) {
        let phone = &self.phones[who];
        let mut loading = Loading::new(USER, Server::public());
        phone.rows.iter().for_each(|(key, value)| loading.row(key, value).unwrap());
        let again = loading.finish().unwrap();
        let engine = &phone.engine;
        assert!(again.states == engine.states);
        assert_eq!(encoded(&again.meta), encoded(&engine.meta));
        assert!(again.secrets == engine.secrets && again.links == engine.links && again.queue == engine.queue);
        assert!(again.deletes == engine.deletes && again.sent == engine.sent);
        assert!(again.hidden == engine.hidden && again.kept == engine.kept && again.keyless.is_empty());
        assert!(again.uploads.keys().eq(engine.uploads.keys()));
        assert!(again.downloads.keys().eq(engine.downloads.keys()));
        let row = |(id, reading): (&Id, &Reading)| (*id, reading.row());
        // An empty log may or may not be saved.
        let rows = |engine: &Engine| -> Vec<_> {
            engine.logs.iter().map(row).filter(|(_, row)| *row != Reading::new([0; 16]).row()).collect()
        };
        assert_eq!(rows(&again), rows(engine));
    }

    pub fn warnings(&self, who: usize) -> Vec<Warning> {
        let warning =
            |event: &Event| if let Event::Warning(warning) = event { Some(warning.clone()) } else { None };
        self.phones[who].events.iter().filter_map(warning).collect()
    }
}

pub const PEER: Peer = Peer { kind: PeerKind::Channel, id: 42 };

pub fn key(id: u32) -> MsgKey {
    MsgKey::new(PEER, at(id))
}

/// All messages of the tests are of the same moment.
pub fn at(id: u32) -> MsgId {
    MsgId { date: 1_700_000_000, id }
}

pub fn photo() -> Media {
    Media {
        kind: MediaKind::Photo,
        size: 10,
        name: None,
        mime: None,
        width: None,
        height: None,
        duration_ms: None,
        title: None,
        performer: None,
        spoiler: false,
        preview: None,
        waveform: None,
    }
}

pub fn copy(id: u32, captured: u32, words: &str) -> Body {
    let content = Content {
        from: None,
        edited: None,
        topic: None,
        group: None,
        author: None,
        via_bot: None,
        text: Text::new(words.into(), vec![]),
        described: None,
        media: Some(photo()),
        reply: None,
        forward: None,
        views: None,
        reactions: vec![],
    };
    Body::Copy(Copy { key: key(id), captured, flags: flags::DELETED, content })
}

/// With a photo.
pub fn picture(id: u32, date: u32, captured: u32) -> Version {
    let text = Text::new(alloc::format!("version of {date}"), vec![]);
    Version { message: key(id), date, captured, text, media: Some(photo()) }
}

pub fn version(id: u32, date: u32, captured: u32) -> Body {
    let text = Text::new(alloc::format!("version of {date}"), vec![]);
    Body::Version(Version { message: key(id), date, captured, text, media: None })
}
