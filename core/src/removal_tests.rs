//! What counts of a device after it has left (specification, 4.4.4), whenever and however another one learns of it:
//! through the logs, through a snapshot, before the removal or long after.

use crate::chain::tests::*;
use crate::chain::*;
use crate::envelope::{Accepted, Envelope, Log};
use crate::keys::*;
use crate::merge::{State, Terms};
use crate::record::{self, Body, *};
use crate::snapshot::{self, Opening, Place};
use std::slice;
use std::vec;
use std::vec::Vec;

/// Device 2 leaves.
const LEFT: u64 = START / 1000;
const HOURS: u64 = 3600;
const USER: u64 = 1001;
const PEER: Peer = Peer { kind: PeerKind::User, id: 42 };
const SECRET: [u8; 32] = [100; 32];
/// A message sent after that,
const SENT: u32 = (LEFT + HOURS) as u32;
/// and when another device saves it.
const SAVED: u32 = SENT + 3600;
/// A message sent long before.
const OLD: u32 = LEFT as u32 - 5000;

fn key(id: u32, date: u32) -> MsgKey {
    MsgKey { peer: PEER, date, id }
}

fn ids(ids: &[(u32, u32)]) -> Vec<MsgId> {
    let mut ids: Vec<_> = ids.iter().map(|(id, date)| MsgId { date: *date, id: *id }).collect();
    ids.sort();
    ids
}

fn copy(id: u32, date: u32, captured: u32, words: &str) -> Copy {
    let content = Content {
        from: None,
        edited: None,
        topic: None,
        group: None,
        author: None,
        via_bot: None,
        text: Text::new(words.into(), vec![]),
        described: None,
        media: None,
        reply: None,
        forward: None,
        views: None,
        reactions: vec![],
    };
    Copy { key: key(id, date), captured, flags: flags::DELETED, content }
}

fn photo(id: u32, date: u32, captured: u32) -> Copy {
    let mut copy = copy(id, date, captured, "");
    copy.content.media = Some(Media {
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
    });
    copy
}

fn version(id: u32, sent: u32, date: u32) -> Version {
    Version {
        message: key(id, sent),
        date,
        captured: SAVED,
        text: Text::new("before".into(), vec![]),
        media: None,
    }
}

fn file(id: u32, date: u32, blob: u8, size: u64) -> Body {
    let target = Target::Copy(key(id, date));
    Body::File(File { target, blob: [blob; 16], size, content: [blob; 32] })
}

fn erase(messages: &[(u32, u32)], until: Option<u32>) -> Body {
    Body::EraseMessages(EraseMessages { peer: PEER, ids: ids(messages), until })
}

fn clear(id: u32, at: u32) -> Body {
    Body::OwnClear(OwnClear { peer: PEER, last: MsgId { date: at, id }, at })
}

fn seen(id: u32, date: u32) -> Body {
    Body::Seen(Seen { peer: PEER, root: None, last: MsgId { date, id } })
}

const ICONS: SettingKey = SettingKey::Saving(Saving::Icons);

fn change(value: u32, at: u64, seen: &[(u8, u64)]) -> Body {
    let stamp = |at| Stamp { ms: at * 1000, counter: 0 };
    let seen = seen.iter().map(|(device, at)| SeenChange { device: id(*device), stamp: stamp(*at) }).collect();
    Body::Change(Change { key: ICONS, value: Value::Number(value), stamp: stamp(at), seen })
}

type Records = Vec<(Envelope, Vec<u8>)>;

fn append(log: &mut Log, chain: &Chain, record: &[u8]) -> Envelope {
    let header = log.next(chain, Scope::Main).unwrap();
    let key = scope_key(&SECRET, Scope::Main, 0, Purpose::Record);
    let nonce = [header.log_seq as u8; 24];
    let envelope = Envelope::seal(header, &key, nonce, &seed(log.device[0]), record).unwrap();
    assert_eq!(log.accept(chain, &envelope), Ok(Accepted::New));
    envelope
}

fn connected() -> Chain {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    add(&mut chain, START, 3, device(1)).unwrap();
    chain
}

/// Device 2 leaves with its log ended at `whole`. Later that end is made `end`, if it is another.
fn removed(before: &Chain, whole: LogHead, end: LogHead) -> Chain {
    let mut chain = before.clone();
    let epoch = vec![rotation(Scope::Main, 1, &[device(1), device(3)])];
    step(&mut chain, START, revoke(2, RevokeReason::SessionEnded, whole, epoch), &[device(1)]).unwrap();
    if end != whole {
        step(&mut chain, START + 25 * HOUR, revoke(2, RevokeReason::User, end, vec![]), &[device(1)]).unwrap();
    }
    chain
}

#[derive(Clone)]
struct Reader {
    chain: Chain,
    logs: Vec<Log>,
    state: State,
}

impl Reader {
    fn new(chain: &Chain, now: u64) -> Self {
        let logs = [1, 2, 3].map(|n| Log::new(id(n))).into();
        let mut reader = Self { chain: chain.clone(), logs, state: State::default() };
        reader.state.follow(chain, now);
        reader
    }

    fn log(&mut self, device: Id) -> &mut Log {
        self.logs.iter_mut().find(|log| log.device == device).unwrap()
    }

    fn read(&mut self, records: &Records, now: u64) {
        for (envelope, record) in records {
            let (chain, author) = (self.chain.clone(), envelope.header.device);
            if self.log(author).accept(&chain, envelope) != Ok(Accepted::New) {
                continue;
            }
            match decode(USER, record) {
                Ok(body) => {
                    self.state.apply(author, body, now);
                }
                Err(record::Error::Unknown) => self.state.keep(author, record.clone()),
                Err(record::Error::Malformed) => panic!("{record:?}"),
            }
        }
    }

    fn learn(&mut self, chain: &Chain, now: u64) {
        self.chain = chain.clone();
        self.state.follow(chain, now);
        self.state.advance(now);
    }

    fn must_rebuild(&self) -> bool {
        self.state.must_rebuild(&self.chain, &self.logs)
    }

    /// Writes a snapshot as `writer` and announces it in its log.
    fn snapshot(&self, writer: u8) -> Snapshot {
        let place = Place { account: ACCOUNT, user: USER, scope: Scope::Main, epoch: 0, blob: [writer; 16] };
        let mut parts = vec![];
        let mut out = |part| parts.push(part);
        let announcement =
            snapshot::write(&place, &SECRET, &self.chain, &self.logs, &self.state, Terms::default(), &mut out);
        let announcement = announcement.unwrap();
        let mut log = self.logs.iter().find(|log| log.device == id(writer)).unwrap().clone();
        let envelope = append(&mut log, &self.chain, &encode(USER, &Body::Snapshot(announcement.clone())));
        Snapshot { place, parts, announcement, envelope, log }
    }
}

struct Snapshot {
    place: Place,
    parts: Vec<Vec<u8>>,
    announcement: Announcement,
    envelope: Envelope,
    /// Of the writer, up to the announcement.
    log: Log,
}

impl Snapshot {
    /// A device that starts from it.
    fn open(&self, chain: &Chain, now: u64) -> Result<Reader, snapshot::Error> {
        let mut opening = Opening::new(self.place, &SECRET, now);
        for (n, part) in self.parts.iter().enumerate() {
            opening.add(part, n + 1 == self.parts.len())?;
        }
        let pending = opening.finish()?;
        let mut logs = pending.logs().to_vec();
        let state = pending.confirm(chain, &self.log, &self.envelope.header, &self.announcement)?;
        logs.retain(|log| log.device != self.log.device);
        logs.push(self.log.clone());
        for n in [1, 2, 3].map(id) {
            if logs.iter().all(|log| log.device != n) {
                logs.push(Log::new(n));
            }
        }
        Ok(Reader { chain: chain.clone(), logs, state })
    }
}

/// Device 2 writes `theirs` as it leaves, device 1 writes `ours` in the hours after. Whoever reads both, in whatever
/// way, ends with `holds`, if need be after beginning anew. `end`: how many records of device 2 count in the end; if
/// not all, they were too many at first.
fn in_every_way(theirs: &[Body], ours: &[Body], end: usize, holds: impl Fn(&State) -> bool) -> bool {
    let before = connected();
    let write = |n: u8, bodies: &[Body]| {
        let mut log = Log::new(id(n));
        let mut heads = vec![log.head];
        let records: Records = bodies
            .iter()
            .map(|body| {
                let record = encode(USER, body);
                let envelope = append(&mut log, &before, &record);
                heads.push(log.head);
                (envelope, record)
            })
            .collect();
        (records, heads)
    };
    let ((theirs, heads), (ours, _)) = (write(2, theirs), write(1, ours));
    let after = removed(&before, *heads.last().unwrap(), heads[end]);
    let late = LEFT + 40 * 24 * HOURS;
    let anew = |chain: &Chain| {
        let mut reader = Reader::new(chain, late);
        reader.read(&theirs, late);
        reader.read(&ours, late);
        assert!(!reader.must_rebuild());
        reader.state
    };
    let right = anew(&after);
    let ends = |mut reader: Reader, chain: &Chain| {
        reader.learn(chain, late);
        let state = if reader.must_rebuild() { anew(chain) } else { reader.state };
        assert!(chain != &after || state == right);
        holds(&state)
    };
    let mut result = holds(&right);
    for hears in [LEFT, LEFT + 12 * HOURS, LEFT + 48 * HOURS, LEFT + 720 * HOURS] {
        let mut reader = Reader::new(&before, LEFT);
        reader.read(&theirs, LEFT);
        // Its own snapshot, from when it was still connected.
        let own = reader.snapshot(2);
        reader.state.advance(hears);
        reader.read(&ours, hears);
        assert_eq!(ends(reader.clone(), &after), result);
        // The snapshot of somebody who has not heard either, opened before and after the opener has.
        let honest = reader.snapshot(3);
        result &= ends(honest.open(&before, hears).unwrap(), &after);
        if let Ok(reader) = honest.open(&after, hears) {
            result &= ends(reader, &after);
        }
        // Its log ends with the announcement, or before it.
        let with_own =
            removed(&before, own.log.head, if end + 1 == heads.len() { own.log.head } else { heads[end] });
        for opened in [own.open(&before, hears), own.open(&with_own, hears)] {
            let Ok(mut reader) = opened else { continue };
            reader.read(&ours, hears);
            reader.learn(&with_own, late);
            let state = if reader.must_rebuild() { anew(&with_own) } else { reader.state };
            result &= holds(&state);
        }
    }
    result
}

/// Messages sent after device 2 has left, their versions, files, marks, and settings changed since.
#[test]
fn it_has_no_say_in_what_comes_later() {
    let ours = || Body::Copy(copy(100, SENT, SAVED, "ours"));
    let shown = |state: &State| {
        state.item(&key(100, SENT)).is_some_and(|item| item.captured == SAVED && item.content.text.text == "ours")
    };
    let listed: Vec<_> = (SENT - 30..SENT + 30).map(|date| (100, date)).collect();
    let with_an_old_one = [&[(5, OLD)], &listed[..]].concat();
    let (day, month) = ((LEFT + 24 * HOURS) as u32, (LEFT + 720 * HOURS) as u32);
    let forged =
        Copy { content: Content { edited: Some(day), ..copy(1, 1, 1, "").content }, ..copy(100, SENT, OLD, "") };
    for theirs in [
        erase(&listed, None),
        erase(&with_an_old_one, None),
        erase(&[], Some(day)),
        erase(&[], Some(month)),
        clear(u32::MAX, SENT + 1800),
        clear(u32::MAX, month),
        Body::Copy(forged),
    ] {
        assert!(in_every_way(slice::from_ref(&theirs), &[ours()], 1, shown), "{theirs:?}");
    }

    // An earlier message as if edited later.
    let mut edited = copy(7, OLD, SAVED, "edited");
    edited.content.edited = Some(day);
    let saved = Body::Copy(copy(7, OLD, SAVED, "ours"));
    let same = |state: &State| state.item(&key(7, OLD)).is_some_and(|item| item.content.text.text == "ours");
    assert!(in_every_way(&[Body::Copy(edited)], &[saved], 1, same));

    for theirs in [seen(u32::MAX, LEFT as u32), seen(u32::MAX, SENT), seen(u32::MAX, month)] {
        let new = |state: &State| state.seen(PEER, None).is_none_or(|last| last < key(100, SENT).within());
        assert!(in_every_way(slice::from_ref(&theirs), &[ours()], 1, new), "{theirs:?}");
    }

    // Of a message sent later, and of one edited later.
    for version in [version(100, SENT, SENT + 60), version(7, OLD, SENT)] {
        let kept = |state: &State| state.versions(version.message).count() == 1;
        let theirs = |keys, until| Body::EraseVersions(EraseVersions { peer: PEER, keys, until });
        for theirs in [theirs(vec![version.key()], None), theirs(vec![], Some(day))] {
            assert!(
                in_every_way(slice::from_ref(&theirs), &[Body::Version(version.clone())], 1, kept),
                "{theirs:?}"
            );
        }
    }

    let ours = [Body::Copy(photo(100, SENT, SAVED)), file(100, SENT, 5, 10)];
    let media =
        |ids, until| Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: vec![MediaKind::Photo], until });
    for theirs in [media(ids(&listed), None), media(vec![], Some(day)), file(100, SENT, 6, 1 << 30)] {
        let same = |state: &State| {
            let file = state.file_of(&Target::Copy(key(100, SENT)));
            file.is_some_and(|(file, stored)| stored && file.blob == [5; 16])
        };
        assert!(in_every_way(slice::from_ref(&theirs), &ours, 1, same), "{theirs:?}");
    }

    let day = LEFT + 23 * HOURS;
    for theirs in [change(0, day, &[]), change(0, day, &[(1, day - 1)]), change(0, LEFT, &[(1, LEFT - 1)])] {
        let ours = |state: &State| state.setting(&ICONS) == Some(&Value::Number(1));
        assert!(in_every_way(slice::from_ref(&theirs), &[change(1, LEFT + HOURS, &[])], 1, ours), "{theirs:?}");
    }
}

/// What it erased while it was connected stays so, also when somebody who was offline saves it again.
#[test]
fn what_it_has_erased_stays_erased() {
    let ours = [Body::Copy(copy(8, OLD, SAVED, "late")), Body::Copy(copy(9, OLD, OLD + 5, "text"))];
    let gone = |state: &State| [8, 9].iter().all(|id| state.item(&key(*id, OLD)).is_none());
    let later: Vec<_> = (SENT..SENT + 9).map(|date| (100, date)).collect();
    for until in [LEFT as u32 - 10, LEFT as u32, (LEFT + 24 * HOURS) as u32] {
        for listed in [&[(8, OLD)][..], &[&[(8, OLD)], &later[..]].concat()] {
            assert!(in_every_way(&[erase(listed, Some(until))], &ours, 1, gone));
        }
    }
    // A clearing, by a clock that was ahead.
    let hidden = |state: &State| state.item(&key(8, OLD)).is_none() && state.item(&key(9, OLD)).is_some();
    assert!(in_every_way(&[clear(9, LEFT as u32 + 60)], &ours, 1, hidden));
    // A setting likewise.
    let set = |state: &State| state.setting(&ICONS) == Some(&Value::Number(0));
    assert!(in_every_way(&[change(0, LEFT + 60, &[(1, OLD.into())])], &[change(1, OLD.into(), &[])], 1, set));
    let photos = [Body::Copy(photo(8, OLD, SAVED)), file(8, OLD, 5, 10)];
    let listed = [ids(&[(8, OLD)]), ids(&later)].concat();
    let theirs = Body::EraseMedia(EraseMedia { peer: PEER, ids: listed, kinds: vec![], until: None });
    assert!(in_every_way(&[theirs], &photos, 1, |state| state.media_erased(&key(8, OLD)).is_some()));
    let version = version(8, OLD, OLD + 60);
    let theirs = EraseVersions { peer: PEER, keys: vec![version.key()], until: None };
    let none = |state: &State| state.versions(version.message).count() == 0;
    assert!(in_every_way(&[Body::EraseVersions(theirs)], &[Body::Version(version.clone())], 1, none));
}

/// No date tells whether an erasure of something that was there is meant. Where the log ends does.
#[test]
fn an_earlier_end_undoes_all_behind_it() {
    let first = Body::Copy(copy(9, OLD, OLD + 10, "before"));
    let version = version(8, OLD, OLD + 60);
    let ours = [
        Body::Copy(photo(8, OLD, SAVED)),
        Body::Version(version.clone()),
        file(8, OLD, 5, 10),
        change(1, OLD.into(), &[]),
    ];
    let all = |state: &State| {
        let photo = state.item(&key(8, OLD)).is_some_and(|item| item.captured == SAVED);
        let file =
            state.file_of(&Target::Copy(key(8, OLD))).is_some_and(|(file, stored)| stored && file.blob == [5; 16]);
        let rest = state.versions(version.message).count() == 1 && state.item(&key(9, OLD)).is_some();
        photo && file && rest && state.setting(&ICONS) == Some(&Value::Number(1))
    };
    let versions = EraseVersions { peer: PEER, keys: vec![version.key()], until: None };
    let media = EraseMedia { peer: PEER, ids: ids(&[(8, OLD)]), kinds: vec![], until: None };
    for theirs in [
        erase(&[(8, OLD)], None),
        erase(&[], Some(LEFT as u32)),
        clear(u32::MAX, LEFT as u32),
        Body::EraseVersions(versions),
        Body::EraseMedia(media),
        Body::Copy(copy(8, OLD, OLD + 1, "forged")),
        file(8, OLD, 6, 1 << 30),
        Body::Evict(Evict { blobs: vec![[5; 16]] }),
        change(0, LEFT, &[(1, OLD.into())]),
    ] {
        assert!(!in_every_way(&[first.clone(), theirs.clone()], &ours, 2, all), "{theirs:?}");
        assert!(in_every_way(&[first.clone(), theirs.clone()], &ours, 1, all), "{theirs:?}");
    }
}

/// A snapshot says of some records who wrote them. That is only the word of whoever wrote the snapshot, also in the
/// snapshots others have made from it.
#[test]
fn a_snapshot_speaks_for_its_writer() {
    let before = connected();
    let ours = || copy(100, SENT, SAVED, "ours");
    // Not known to the writer, or not due yet, or merged.
    let unknown = |state: &mut State, body: &Body| state.keep(id(1), encode(USER, body));
    let merged = |state: &mut State, body: &Body| {
        state.apply(id(1), body.clone(), LEFT);
    };
    type Way<'a> = &'a dyn Fn(&mut State, &Body);
    let far = erase(&[(100, SENT)], None);
    let near = erase(&[(100, LEFT as u32 + 200)], None);
    let cases: [(Way, &Body, u32); 4] = [
        (&unknown, &far, SENT),
        (&merged, &far, SENT),
        (&unknown, &near, LEFT as u32 + 200),
        (&merged, &near, LEFT as u32 + 200),
    ];
    for (way, body, sent) in cases {
        let mut theirs = Reader::new(&before, LEFT);
        way(&mut theirs.state, body);
        let own = theirs.snapshot(2);
        let after = removed(&before, own.log.head, own.log.head);
        let shown = |mut reader: Reader| {
            reader.state.apply(id(1), Body::Copy(Copy { key: key(100, sent), ..ours() }), SAVED.into());
            reader.state.reread(USER, SAVED.into());
            reader.state.advance(SAVED.into());
            reader.learn(&after, SAVED.into());
            reader.must_rebuild() || reader.state.item(&key(100, sent)).is_some()
        };
        let first = own.open(&before, LEFT).unwrap();
        // Another device makes its own from it.
        let second = first.snapshot(3);
        assert!(shown(second.open(&before, LEFT).unwrap()));
        let mut told = first.clone();
        told.learn(&after, LEFT);
        assert!(told.must_rebuild());
        assert!(shown(first));
        // Whoever knows that the writer has left does not wait until it is due.
        for snapshot in [&own, &second] {
            assert_eq!(snapshot.open(&after, LEFT).err(), Some(snapshot::Error::Outdated));
        }
    }

    // What the author itself has said needs nobody's word.
    let mut theirs = Reader::new(&before, LEFT);
    merged(&mut theirs.state, &far);
    let own = theirs.snapshot(2);
    let after = removed(&before, own.log.head, own.log.head);
    let mut reader = own.open(&before, LEFT).unwrap();
    reader.state.apply(id(1), far.clone(), LEFT);
    reader.learn(&after, SAVED.into());
    assert!(!reader.must_rebuild() && reader.state.is_erased(&key(100, SENT)));
}

/// Whoever has started from a snapshot of the device, or from one made from that, begins anew once its log ends before
/// the announcement.
#[test]
fn an_earlier_end_undoes_its_snapshots() {
    let before = connected();
    let own = Reader::new(&before, LEFT).snapshot(2);
    let first = own.open(&before, LEFT).unwrap();
    let second = first.snapshot(3);
    let after = removed(&before, own.log.head, LogHead::default());
    for mut reader in [first, second.open(&before, LEFT).unwrap()] {
        reader.learn(&after, LEFT);
        assert!(reader.must_rebuild());
    }
    assert!(own.open(&after, LEFT).is_err());
    assert_eq!(second.open(&after, LEFT).err(), Some(snapshot::Error::Outdated));
}

/// Where to end the log of a device that is trusted only up to some moment.
#[test]
fn others_know_how_far_a_log_had_come() {
    const DAY: u64 = 24 * HOURS;
    let mut state = State::default();
    let mut report = |by: u8, at: u64, seq: u64| {
        let reached = vec![Reached { device: id(2), seq, hash: [seq as u8; 32] }];
        let report = Report { at: at as u32, understands: 1, reached, held: vec![] };
        state.apply(id(by), Body::Report(report), LEFT + 60 * DAY);
    };
    for day in 0..60 {
        report(1, LEFT + day * DAY, 10 + day);
    }
    report(3, LEFT + 50 * DAY + 5 * HOURS, 61);
    report(2, LEFT + 50 * DAY, 200);
    let now = LEFT + 60 * DAY;
    let find = |moment, witnesses: &[u8]| {
        let witnesses: Vec<_> = witnesses.iter().map(|n| id(*n)).collect();
        state.reached_by(&id(2), moment, &witnesses).map(|head| head.seq)
    };
    assert_eq!(find(LEFT + 50 * DAY + 6 * HOURS, &[1]), Some(60));
    assert_eq!(find(LEFT + 50 * DAY + 6 * HOURS, &[1, 3]), Some(61));
    assert_eq!(find(LEFT + 50 * DAY + 4 * HOURS, &[1, 3]), Some(60));
    assert_eq!(find(now, &[1, 2, 3]), Some(69)); // not its own word
    assert_eq!(find(LEFT + 20 * DAY, &[1, 3]), None); // too long ago
    assert_eq!(state.report(&id(1)).map(|report| u64::from(report.at)), Some(LEFT + 59 * DAY));

    let mut parts = vec![];
    let chain = connected();
    let place = Place { account: ACCOUNT, user: USER, scope: Scope::Main, epoch: 0, blob: [1; 16] };
    snapshot::write(&place, &SECRET, &chain, &[], &state, Terms::default(), &mut |part| parts.push(part)).unwrap();
    let reader = Reader { chain, logs: [1, 2, 3].map(|n| Log::new(id(n))).into(), state: state.clone() };
    let started = reader.snapshot(3).open(&connected(), now).unwrap().state;
    assert_eq!(started.reached_by(&id(2), LEFT + 40 * DAY, &[id(1)]).map(|head| head.seq), Some(50));
}
