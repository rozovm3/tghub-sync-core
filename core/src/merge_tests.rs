use super::*;
use crate::record::{decode, encode, flags};
use alloc::string::String;
use std::boxed::Box;

const NOW: u64 = 1_790_000_000;
const T: u32 = NOW as u32;
const PEER: Peer = Peer { kind: PeerKind::Channel, id: 42 };
const USER: u64 = 1001;

fn id(n: u8) -> Id {
    [n; 16]
}

fn key(id: u32) -> MsgKey {
    MsgKey { peer: PEER, id }
}

fn text(text: &str) -> Text {
    Text::new(text.into(), vec![])
}

fn content(words: &str) -> Content {
    Content {
        from: None,
        date: T - 1000,
        edited: None,
        topic: None,
        group: None,
        author: None,
        via_bot: None,
        text: text(words),
        described: None,
        media: None,
        reply: None,
        forward: None,
        views: None,
        reactions: vec![],
    }
}

fn photo(kind: MediaKind) -> Media {
    Media {
        kind,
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

fn copy(n: u32, captured: u32) -> Body {
    Body::Copy(Copy { key: key(n), captured, flags: flags::DELETED, content: content("text") })
}

fn version(n: u32, date: u32, captured: u32) -> Body {
    Body::Version(Version { message: key(n), date, captured, text: text("old"), media: None })
}

fn file(target: Target, blob: u8, size: u64) -> File {
    File { target, blob: [blob; 16], size, content: [size as u8; 32] }
}

fn report(at: u32, understands: u32) -> Report {
    let reached = vec![Reached { device: id(1), seq: 5, hash: [5; 32] }];
    let held = [None, Some(MediaKind::Photo)].map(|kind| Held { kind, count: 2, bytes: 3 });
    Report { at, understands, reached, held: held.into() }
}

fn erase(ids: &[u32], until: Option<u32>) -> Body {
    Body::EraseMessages(EraseMessages { peer: PEER, ids: ids.to_vec(), until })
}

/// Applies the records in every order and checks that all give the same state.
fn all_orders(records: &[(u8, Body)]) -> State {
    fn permute(records: &mut [(u8, Body)], from: usize, visit: &mut impl FnMut(&[(u8, Body)])) {
        if from == records.len() {
            return visit(records);
        }
        for index in from..records.len() {
            records.swap(from, index);
            permute(records, from + 1, visit);
            records.swap(from, index);
        }
    }
    let mut result: Option<State> = None;
    permute(&mut records.to_vec(), 0, &mut |order| {
        let mut state = State::default();
        for (author, body) in order {
            assert_eq!(state.apply(id(*author), body.clone(), NOW), Outcome::Applied);
        }
        match &result {
            None => result = Some(state),
            Some(first) => assert!(*first == state, "{order:?}"),
        }
    });
    result.unwrap()
}

#[test]
fn copies_join() {
    let rich = Content { views: Some(5), author: Some("A".into()), ..content("text") };
    let protected = flags::DELETED | flags::NO_FORWARDS;
    let state = all_orders(&[
        (1, copy(1, 100)),
        (2, Body::Copy(Copy { key: key(1), captured: 90, flags: protected, content: content("text") })),
        (3, Body::Copy(Copy { key: key(1), captured: 200, flags: flags::DELETED, content: rich.clone() })),
    ]);
    let item = state.item(&key(1)).unwrap();
    assert_eq!((item.captured, item.flags, &item.content), (90, protected, &rich));
}

/// Device 2 was offline when device 1 cleared the chat, and saved the same deletion only afterwards.
#[test]
fn a_late_copy_does_not_bring_back_what_was_cleared() {
    let by_time = all_orders(&[(1, copy(1, 100)), (2, copy(1, 300)), (1, erase(&[], Some(200)))]);
    assert!(by_time.item(&key(1)).is_none() && by_time.is_erased(&key(1)));
    // Even if the copy of device 1 never reaches the others: the list names it.
    let by_list = all_orders(&[(2, copy(1, 300)), (1, erase(&[1], Some(200)))]);
    assert!(by_list.item(&key(1)).is_none());
    // A deletion that nobody had saved by then is a new one.
    let new = all_orders(&[(2, copy(2, 300)), (1, erase(&[1], Some(200)))]);
    assert!(new.item(&key(2)).is_some());
}

#[test]
fn versions_go_with_the_message_or_by_themselves() {
    let state = all_orders(&[(1, version(1, 10, 100)), (2, version(1, 10, 90)), (1, version(1, 20, 110))]);
    let dates: Vec<_> = state.versions(key(1)).map(|version| (version.date, version.captured)).collect();
    assert_eq!(dates, [(10, 90), (20, 110)]);

    let state = all_orders(&[(1, version(1, 10, 100)), (1, copy(1, 120)), (2, erase(&[1], None))]);
    assert_eq!(state.versions(key(1)).count(), 0);

    let Body::Version(first) = version(1, 10, 100) else { unreachable!() };
    let one = Body::EraseVersions(EraseVersions { peer: PEER, keys: vec![first.key()], until: None });
    let state = all_orders(&[(1, version(1, 10, 100)), (1, version(1, 20, 110)), (2, one)]);
    assert_eq!(state.versions(key(1)).count(), 1);
    // A later edit of a message whose history was cleared is saved again.
    let all = Body::EraseVersions(EraseVersions { peer: PEER, keys: vec![], until: Some(105) });
    let state = all_orders(&[(1, version(1, 10, 100)), (1, version(1, 20, 110)), (2, all)]);
    assert_eq!(state.versions(key(1)).count(), 1);
}

#[test]
fn erased_media_leaves_the_message() {
    let with = |captured, kind| {
        let content = Content { media: Some(photo(kind)), ..content("") };
        Body::Copy(Copy { key: key(1), captured, flags: flags::DELETED, content })
    };
    let erase = |kinds| Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![], kinds, until: Some(150) });
    // Clients call a round video differently.
    let records =
        [(1, with(100, MediaKind::Voice)), (2, with(200, MediaKind::Round)), (1, erase(vec![MediaKind::Round]))];
    let state = all_orders(&records);
    assert!(state.item(&key(1)).is_some() && state.is_media_erased(&key(1)));
    let state = all_orders(&[(1, with(100, MediaKind::Photo)), (1, erase(vec![MediaKind::Round]))]);
    assert!(!state.is_media_erased(&key(1)));
}

#[test]
fn files_of_messages() {
    let copied = Target::Copy(key(1));
    let of = |blob, size| Body::File(file(copied.clone(), blob, size));
    let blobs = |state: &State| state.stored_blobs().into_iter().map(|id| id[0]).collect::<Vec<_>>();
    // Two devices that were apart uploaded the same photo, and one of them a poorer one.
    let state = all_orders(&[(1, copy(1, 100)), (1, of(5, 9)), (2, of(4, 9)), (2, of(3, 8))]);
    assert_eq!(state.file_of(&copied), Some((&file(copied.clone(), 4, 9), true)));
    assert_eq!(blobs(&state), [4]);
    assert_eq!(state.stored_content(&[9; 32]).unwrap().blob, [4; 16]);
    assert_eq!(state.stored_content(&[8; 32]), None); // it is going to be deleted
    // The message has not arrived yet, or is gone.
    assert_eq!(all_orders(&[(1, of(5, 9))]).file_of(&copied), None);
    let gone = all_orders(&[(1, copy(1, 100)), (1, of(5, 9)), (2, erase(&[1], None))]);
    assert!(gone.files.is_empty());

    // One file of two messages stays while one of them does.
    let other = Body::File(file(Target::Copy(key(2)), 5, 9));
    let both = [(1, copy(1, 100)), (1, copy(2, 100)), (1, of(5, 9)), (2, other), (1, erase(&[1], None))];
    assert_eq!(blobs(&all_orders(&both)), [5]);

    // Evicted: known, but not on the server; an upload that was asked for brings it back.
    let evict = Body::Evict(Evict { blobs: vec![[5; 16]] });
    let evicted = [(1, copy(1, 100)), (1, of(5, 9)), (2, evict.clone())];
    let state = all_orders(&evicted);
    assert_eq!(state.file_of(&copied), Some((&file(copied.clone(), 5, 9), false)));
    assert!(blobs(&state).is_empty() && state.stored_content(&[9; 32]).is_none());
    let again = all_orders(&[(1, copy(1, 100)), (1, of(5, 9)), (2, evict), (1, of(6, 9))]);
    assert_eq!(blobs(&again), [6]);
}

#[test]
fn files_leave_the_server_when_their_time_is_up() {
    let day = DAY as u32;
    let of = |n, blob| Body::File(file(Target::Copy(key(n)), blob, 9));
    let set = |setting, days| {
        Body::Change(State::default().change(id(1), SettingKey::Server(setting), Value::Number(days), NOW * 1000))
    };
    let records = [
        (1, copy(1, T - 40 * day)),
        (1, copy(2, T - 10 * day)),
        (1, of(1, 1)),
        (1, of(2, 2)),
        (1, of(1, 3)), // of an old message and
        (1, of(2, 3)), // of a newer one
        (1, of(9, 4)), // its message has not come yet
    ];
    let expired = |changes: &[(u8, Body)]| {
        let mut state = State::default();
        for (author, body) in records.iter().chain(changes) {
            state.apply(id(*author), body.clone(), NOW);
        }
        state.expired_blobs(NOW).into_iter().map(|blob| blob[0]).collect::<Vec<_>>()
    };
    assert!(expired(&[]).is_empty());
    assert_eq!(expired(&[(1, set(Server::KeepMedia, 30))]), [1]);
    assert_eq!(expired(&[(1, set(Server::KeepMedia, 5))]), [1, 2, 3]);
    // Media does not outlive the copy it belongs to.
    assert_eq!(expired(&[(1, set(Server::KeepCopies, 30)), (1, set(Server::KeepMedia, 0))]), [1]);
    let evict = Body::Evict(Evict { blobs: vec![[1; 16]] });
    assert!(expired(&[(1, set(Server::KeepMedia, 30)), (2, evict)]).is_empty());
}

#[test]
fn the_last_report_of_every_device() {
    let all =
        [(1, Body::Report(report(T, 1))), (1, Body::Report(report(T + 5, 1))), (2, Body::Report(report(T, 1)))];
    let mut state = all_orders(&all);
    assert_eq!([1, 2, 3].map(|n| state.report(&id(n)).map(|report| report.at)), [Some(T + 5), Some(T), None]);
    // A clock far ahead does not silence the device until then.
    let ahead = Body::Report(report(T + 3 * DAY as u32, 1));
    assert_eq!(state.apply(id(1), ahead, NOW), Outcome::Waits);
    assert_eq!(state.report(&id(1)).unwrap().at, T + 5);
}

#[test]
fn records_that_free_space_have_a_tag() {
    let evict = |blob| Body::Evict(Evict { blobs: vec![[blob; 16]] });
    let tag = |key: u8, body: &Body| crate::record::tag(&[key; 32], body);
    assert!(tag(1, &evict(1)).is_some() && tag(1, &erase(&[1], None)).is_some());
    assert_eq!(tag(1, &evict(1)), tag(1, &evict(1)));
    assert_ne!(tag(1, &evict(1)), tag(1, &evict(2)));
    assert_ne!(tag(1, &evict(1)), tag(2, &evict(1)));
    assert_eq!(tag(1, &copy(1, 1)), None);
    // 170 files or 600 messages fit in what is accepted when there is no room.
    let ids: Vec<u32> = (u32::MAX - 600..u32::MAX).collect();
    let blobs = Body::Evict(Evict { blobs: (0..170).map(|n| [n; 16]).collect() });
    assert!([erase(&ids, None), blobs].iter().all(|body| encode(USER, body).len() <= crate::record::MAX_REMOVAL));
}

#[test]
fn files_of_versions() {
    let media = |date, captured| Version {
        message: key(1),
        date,
        captured,
        text: text("old"),
        media: Some(photo(MediaKind::Photo)),
    };
    let targets = [media(10, 100), media(20, 300)].map(|version| Target::Version(version.key()));
    let mut records = vec![(1, Body::Version(media(10, 100))), (1, Body::Version(media(20, 300)))];
    records.extend((1..).zip(&targets).map(|(blob, target)| (2, Body::File(file(target.clone(), blob, 9)))));
    let shown = |more: Body| {
        let state = all_orders(&[&records[..], &[(1, more)]].concat());
        [&targets[0], &targets[1]].map(|target| state.file_of(target).is_some())
    };
    let media =
        |ids, until| Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: vec![MediaKind::Photo], until });
    assert_eq!(shown(copy(1, 400)), [true, true]);
    assert_eq!(shown(media(vec![], Some(200))), [false, true]);
    assert_eq!(shown(media(vec![1], None)), [false, false]);
    let Target::Version(first) = &targets[0] else { unreachable!() };
    let one = Body::EraseVersions(EraseVersions { peer: PEER, keys: vec![*first], until: None });
    assert_eq!(shown(one), [false, true]);
}

#[test]
fn my_own_clearing_hides_only_what_it_caused() {
    let clear = Body::OwnClear(OwnClear { peer: PEER, max_id: 10, at: 1000 });
    let state = all_orders(&[
        (2, copy(1, 500)),  // saved long before
        (3, copy(1, 1001)), // and once more by a device that learned of it late
        (2, copy(2, 1001)), // vanished because of the clearing
        (2, copy(11, 1001)),
        (1, clear),
    ]);
    let shown = |n| state.item(&key(n)).is_some();
    assert!(shown(1) && !shown(2) && shown(11));
}

#[test]
fn simultaneous_changes_settle_on_the_more_private() {
    let read = || SettingKey::Ghost(Ghost::Read);
    let number = Value::Number;
    let mut base = State::default();
    let on = base.change(id(1), read(), number(1), NOW * 1000);
    base.apply(id(1), Body::Change(on.clone()), NOW);

    // Device 2 turns it off having seen it on: that is a decision, and it holds.
    let off = base.change(id(2), read(), number(0), NOW * 1000 + 5);
    let state = all_orders(&[(1, Body::Change(on.clone())), (2, Body::Change(off.clone()))]);
    assert_eq!(state.setting(&read()), Some(&number(0)));

    // Device 2 turns it off without knowing that device 1 has just turned it on, though by the clock it was later.
    let blind = State::default().change(id(2), read(), number(0), NOW * 1000 + 9000);
    let state = all_orders(&[(1, Body::Change(on.clone())), (2, Body::Change(blind.clone()))]);
    assert_eq!(state.setting(&read()), Some(&number(1)));
    // Any later change that has seen both decides.
    let last = state.change(id(3), read(), number(0), NOW * 1000 + 1);
    assert!(last.stamp > blind.stamp);
    let all = [(1, Body::Change(on)), (2, Body::Change(blind)), (3, Body::Change(last)), (2, Body::Change(off))];
    assert_eq!(all_orders(&all).setting(&read()), Some(&number(0)));

    // Where privacy does not matter the later one wins.
    let icons = || SettingKey::Saving(Saving::Icons);
    let one = State::default().change(id(1), icons(), number(1), NOW * 1000);
    let two = State::default().change(id(2), icons(), number(0), NOW * 1000 + 1);
    let state = all_orders(&[(1, Body::Change(one)), (2, Body::Change(two))]);
    assert_eq!(state.setting(&icons()), Some(&number(0)));
}

#[test]
fn the_more_private_value() {
    let exception = |item| SettingKey::Exception(ChatException { peer: PEER, item });
    let winner = |key: SettingKey, values: &[u32]| {
        let changes = (1..).zip(values).map(|(n, value)| {
            let change = State::default().change(id(n), key.clone(), Value::Number(*value), NOW * 1000);
            (n, Body::Change(change))
        });
        all_orders(&changes.collect::<Vec<_>>()).setting(&key).cloned()
    };
    assert_eq!(winner(SettingKey::Ghost(Ghost::ReadAfterAction), &[0, 1]), Some(Value::Number(0)));
    assert_eq!(winner(exception(Exception::Read), &[0, 1, 2]), Some(Value::Number(1)));
    assert_eq!(winner(exception(Exception::Typing), &[2, 0]), Some(Value::Number(0)));
}

#[test]
fn the_future_waits() {
    let mut state = State::default();
    let day = 24 * 60 * 60;
    let change = state.change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), (NOW + 2 * day) * 1000);
    let change = Body::Change(change);
    let clearing = erase(&[], Some(T + 2 * day as u32));
    state.apply(id(2), copy(1, T), NOW);
    for _ in 0..2 {
        assert_eq!(state.apply(id(1), change.clone(), NOW), Outcome::Waits);
        assert_eq!(state.apply(id(1), clearing.clone(), NOW), Outcome::Waits);
    }
    assert_eq!(state.waiting.len(), 2);
    assert_eq!(state.setting(&SettingKey::Ghost(Ghost::Read)), None);
    // It has not pushed this device's clock forward either.
    let own = state.change(id(2), SettingKey::Ghost(Ghost::Read), Value::Number(0), NOW * 1000);
    assert_eq!(own.stamp.ms, NOW * 1000);
    state.advance(NOW + day);
    assert!(state.waiting.is_empty() && state.item(&key(1)).is_none());
    assert_eq!(state.setting(&SettingKey::Ghost(Ghost::Read)), Some(&Value::Number(1)));
}

struct Dice(u64);

impl Dice {
    fn roll(&mut self, sides: u32) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 33) as u32 % sides
    }

    fn body(&mut self, author: u8, state: &State) -> Body {
        let peer = Peer { id: 40 + u64::from(self.roll(2)), ..PEER };
        let message = MsgKey { peer, id: 1 + self.roll(4) };
        let captured = 1000 + self.roll(400);
        let until = (self.roll(3) == 0).then(|| 1000 + self.roll(300));
        let kinds = MediaKind::ALL;
        let kind = kinds[self.roll(kinds.len() as u32) as usize];
        let words = ["", "one", "two"][self.roll(3) as usize];
        let entity = Entity { offset: 0, length: 1 + self.roll(3), kind: EntityKind::Bold, id: None, text: None };
        let text = Text::new(words.into(), vec![entity]);
        let media = (self.roll(2) == 0).then(|| photo(kind));
        match self.roll(16) {
            0..4 => {
                let views = (self.roll(2) == 0).then(|| self.roll(9));
                let content = Content { text, media, views, ..content("") };
                Body::Copy(Copy { key: message, captured, flags: self.roll(256), content })
            }
            4..6 => Body::Version(Version { message, date: self.roll(3), captured, text, media }),
            6 => Body::EraseMessages(EraseMessages { peer, ids: vec![message.id], until: None }),
            7 => Body::EraseMessages(EraseMessages { peer, ids: vec![], until }),
            8 => {
                let version = Version { message, date: self.roll(3), captured, text, media };
                Body::EraseVersions(EraseVersions { peer, keys: vec![version.key()], until })
            }
            9 => Body::EraseMedia(EraseMedia { peer, ids: vec![message.id], kinds: vec![kind], until }),
            10 if self.roll(2) == 0 => Body::OwnClear(OwnClear { peer, max_id: message.id, at: captured }),
            10 => Body::Seen(Seen { peer, root: None, id: message.id }),
            11..13 => {
                let version = Version { message, date: self.roll(3), captured, text, media };
                let of_version = self.roll(2) == 0;
                let target = if of_version { Target::Version(version.key()) } else { Target::Copy(message) };
                Body::File(file(target, self.roll(6) as u8, 1 + u64::from(self.roll(2))))
            }
            14 => Body::Report(report(T + self.roll(4), self.roll(2))),
            13 => Body::Evict(Evict { blobs: vec![[self.roll(6) as u8; 16]] }),
            _ => {
                let key = match self.roll(3) {
                    0 => SettingKey::Ghost(Ghost::Read),
                    1 => SettingKey::Saving(Saving::Icons),
                    _ => SettingKey::Exception(ChatException { peer, item: Exception::Read }),
                };
                let value = Value::Number(self.roll(2));
                Body::Change(state.change(id(author), key, value, (NOW + u64::from(self.roll(50))) * 1000))
            }
        }
    }
}

/// Three devices write at random, each knowing only part of what the others wrote. Whoever then gets everything, in any
/// order and with repetitions, ends in one state; and every record survives its encoding.
#[test]
fn any_order_gives_one_state() {
    let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
    for _ in 0..1500 {
        let mut devices = [State::default(), State::default(), State::default()];
        let mut records = Vec::new();
        for _ in 0..24 {
            let author = dice.roll(3) as u8;
            let body = dice.body(author, &devices[usize::from(author)]);
            assert_eq!(decode(USER, &encode(USER, &body)).as_ref(), Ok(&body));
            for (n, device) in devices.iter_mut().enumerate() {
                if n == usize::from(author) || dice.roll(3) == 0 {
                    device.apply(id(author), body.clone(), NOW);
                }
            }
            records.push((author, body));
        }
        let mut results = devices.to_vec();
        results.push(State::default());
        for state in &mut results {
            for index in (1..records.len()).rev() {
                records.swap(index, dice.roll(index as u32 + 1) as usize);
            }
            for (author, body) in records.iter().chain(&records[..5]) {
                state.apply(id(*author), body.clone(), NOW);
            }
        }
        assert!(results.windows(2).all(|pair| pair[0] == pair[1]), "{records:#?}");

        // A device that starts from a snapshot of some records and reads the rest, or joins what it has saved itself
        // to a snapshot, ends in the same state as well.
        let (old, new) = records.split_at(dice.roll(records.len() as u32) as usize);
        let of = |records: &[(u8, Body)]| {
            let mut state = State::default();
            for (author, body) in records {
                state.apply(id(*author), body.clone(), NOW);
            }
            state
        };
        let (old, new, all) = (of(old), of(new), of(&records));
        let mut started = copied(&old);
        assert!(started == old && started.clock == old.clock, "{old:#?}");
        started.merge(&new, NOW);
        let mut joined = new;
        joined.merge(&old, NOW);
        assert!(started == all && joined == all && started.clock == all.clock, "{records:#?}");
    }
}

/// The state made anew from its entries, each written and read.
fn copied(state: &State) -> State {
    let mut copy = State::default();
    for entry in state.entries(0) {
        let mut w = Writer::new();
        entry.write(&mut w);
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        let read = Entry::read(&mut r).unwrap();
        assert!(r.finish().is_ok() && read == entry && read.valid(), "{entry:?}");
        copy.join(read, NOW);
    }
    copy
}

#[test]
fn a_snapshot_keeps_what_waits_and_long_lists() {
    let mut state = State::default();
    let ids: Vec<u32> = (1..=2500).collect();
    state.apply(id(1), erase(&ids, None), NOW);
    let later = NOW + 2 * AHEAD;
    let change = state.change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), later * 1000);
    assert_eq!(state.apply(id(1), Body::Change(change), NOW), Outcome::Waits);
    assert_eq!(state.entries(0).count(), 4); // 1024 + 1024 + 452 ids, and what waits
    let mut copy = copied(&state);
    assert!(copy == state && copy.waiting == state.waiting);
    copy.advance(later);
    assert_eq!(copy.setting(&SettingKey::Ghost(Ghost::Read)), Some(&Value::Number(1)));
}

#[test]
fn entries_of_a_snapshot_are_checked() {
    let change = State::default().change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), NOW * 1000);
    let announcement = Body::Snapshot(Announcement { blob: [1; 16], digest: [2; 32] });
    let authored = |body| Entry::Authored(Authored { author: id(1), body });
    let kinds = |kinds| Entry::Kinds(Kinds { key: key(1), kinds });
    assert!(authored(Body::Change(change.clone())).valid());
    assert!(!Entry::Record(Body::Change(change)).valid()); // whose?
    assert!(!Entry::Record(announcement.clone()).valid() && !authored(announcement).valid());
    assert!(!Entry::Record(erase(&[2, 1], None)).valid());
    assert!(!kinds(vec![]).valid() && !kinds(vec![MediaKind::Video, MediaKind::Photo]).valid());
}

#[test]
fn wrong_records_are_refused() {
    let refused = |body: Body| assert!(decode(USER, &encode(USER, &body)).is_err(), "{body:?}");
    let service = Peer { kind: PeerKind::User, id: 777_000 };
    let Body::Copy(good) = copy(1, 100) else { unreachable!() };
    assert!(decode(USER, &encode(USER, &Body::Copy(good.clone()))).is_ok());
    assert!(decode(USER + 1, &encode(USER, &Body::Copy(good.clone()))).is_err()); // another account
    refused(Body::Copy(Copy { key: MsgKey { peer: service, id: 1 }, ..good.clone() }));
    refused(Body::Seen(Seen { peer: service, root: None, id: 1 }));
    refused(Body::Copy(Copy { key: key(0), ..good.clone() }));
    refused(Body::Copy(Copy { flags: 256, ..good.clone() }));
    let bold = |offset, length| Entity { offset, length, kind: EntityKind::Bold, id: None, text: None };
    let broken = [vec![bold(0, 5)], vec![bold(0, 0)], vec![bold(u32::MAX, 1)], vec![bold(1, 1), bold(0, 1)]];
    for entities in broken {
        let text = Text { text: "text".into(), entities };
        refused(Body::Copy(Copy { content: Content { text, ..good.content.clone() }, ..good.clone() }));
    }
    assert_eq!(Text::new("🧹".into(), vec![bold(0, 2), bold(0, 3)]).entities, [bold(0, 2)]); // UTF-16 units
    refused(erase(&[2, 1], None));
    refused(erase(&[0], None));
    refused(Body::File(file(Target::Copy(key(0)), 1, 1)));
    refused(Body::File(file(Target::Copy(key(1)), 1, 0)));
    refused(Body::File(file(Target::Copy(MsgKey { peer: service, id: 1 }), 1, 1)));
    refused(Body::Evict(Evict { blobs: vec![] }));
    let twice = vec![Held { kind: None, count: 1, bytes: 1 }; 2];
    refused(Body::Report(Report { held: twice, ..report(1, 1) }));
    refused(Body::Report(Report {
        reached: vec![Reached { device: id(1), seq: 0, hash: [0; 32] }],
        ..report(1, 1)
    }));
    refused(Body::Evict(Evict { blobs: vec![[2; 16], [1; 16]] }));
    let large = Media { preview: Some(vec![0; 2049]), ..photo(MediaKind::Photo) };
    refused(Body::Copy(Copy { content: Content { media: Some(large), ..good.content.clone() }, ..good.clone() }));

    let change = State::default().change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), NOW * 1000);
    refused(Body::Change(Change { value: Value::Number(2), ..change.clone() }));
    refused(Body::Change(Change { value: Value::Text(String::new()), ..change.clone() }));
    // Claims to have seen what is still to come, to cancel it.
    let seen = vec![SeenChange { device: id(2), stamp: Stamp { ms: change.stamp.ms, counter: 1 } }];
    refused(Body::Change(Change { seen, ..change }));

    let bytes: Box<[u8]> = encode(USER, &Body::Copy(good)).into();
    for index in 0..bytes.len() {
        assert!(decode(USER, &bytes[..index]).is_err());
    }
}
