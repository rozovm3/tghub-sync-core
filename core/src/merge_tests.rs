use super::*;
use crate::chain::tests::{add, device, genesis, revoke, rotation, step};
use crate::chain::{LogHead, RevokeReason};
use crate::keys::Scope;
use crate::record::{UNDERSTANDS, decode, encode, flags};
use alloc::string::String;
use std::boxed::Box;

const NOW: u64 = 1_790_000_000;
const T: u32 = NOW as u32;
const PEER: Peer = Peer { kind: PeerKind::Channel, id: 42 };
const USER: u64 = 1001;

fn id(n: u8) -> Id {
    [n; 16]
}

/// Message `id`, a second later than the one before; those of these tests are older than anything saved in them.
fn message(id: u32) -> MsgId {
    MsgId { date: id % 90, id }
}

fn key(id: u32) -> MsgKey {
    MsgKey::new(PEER, message(id))
}

fn text(text: &str) -> Text {
    Text::new(text.into(), vec![])
}

fn content(words: &str) -> Content {
    Content {
        from: None,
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
    let mut ids: Vec<_> = ids.iter().map(|id| message(*id)).collect();
    ids.sort();
    Body::EraseMessages(EraseMessages { peer: PEER, ids, until })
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
    assert!(state.item(&key(1)).is_some() && state.media_erased(&key(1)) == Some(100));
    let state = all_orders(&[(1, with(100, MediaKind::Photo)), (1, erase(vec![MediaKind::Round]))]);
    assert_eq!(state.media_erased(&key(1)), None);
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
        state.expired_blobs(state.terms(NOW)).into_iter().map(|blob| blob[0]).collect::<Vec<_>>()
    };
    assert!(expired(&[]).is_empty());
    assert_eq!(expired(&[(1, set(Server::KeepMedia, 30))]), [1]);
    assert_eq!(expired(&[(1, set(Server::KeepMedia, 5))]), [1, 2, 3]);
    // Media does not outlive the copy it belongs to.
    assert_eq!(expired(&[(1, set(Server::KeepCopies, 30)), (1, set(Server::KeepMedia, 0))]), [1]);
    let evict = Body::Evict(Evict { blobs: vec![[1; 16]] });
    assert!(expired(&[(1, set(Server::KeepMedia, 30)), (2, evict)]).is_empty());

    // Another scope has no settings of its own.
    let mut other = State::default();
    for (author, body) in records {
        other.apply(id(author), body, NOW);
    }
    assert_eq!(other.terms(NOW), Terms::default());
    assert_eq!(other.expired_blobs(Terms { copies: 0, media: T - 30 * day }), BTreeSet::from([[1; 16]]));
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
    // 170 files or 250 messages fit in what is accepted when there is no room.
    let ids = (u32::MAX - 250..u32::MAX).map(|id| MsgId { date: id, id }).collect();
    let messages = Body::EraseMessages(EraseMessages { peer: PEER, ids, until: Some(u32::MAX) });
    let blobs = Body::Evict(Evict { blobs: (0..170).map(|n| [n; 16]).collect() });
    assert!([messages, blobs].iter().all(|body| encode(USER, body).len() <= crate::record::MAX_REMOVAL));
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
    let media = |ids: Vec<u32>, until| {
        Body::EraseMedia(EraseMedia {
            peer: PEER,
            ids: ids.into_iter().map(message).collect(),
            kinds: vec![MediaKind::Photo],
            until,
        })
    };
    assert_eq!(shown(copy(1, 400)), [true, true]);
    assert_eq!(shown(media(vec![], Some(200))), [false, true]);
    assert_eq!(shown(media(vec![1], None)), [false, false]);
    let Target::Version(first) = &targets[0] else { unreachable!() };
    let one = Body::EraseVersions(EraseVersions { peer: PEER, keys: vec![*first], until: None });
    assert_eq!(shown(one), [false, true]);
}

/// What the media of message 1 that was saved at 100 and at 300, as versions, and at 400, as a copy, comes to.
fn media_left(more: &[Body]) -> [bool; 3] {
    let media = Some(photo(MediaKind::Photo));
    let version =
        |date, captured| Version { message: key(1), date, captured, text: text("old"), media: media.clone() };
    let copied = Content { media: media.clone(), ..content("") };
    let copied = Copy { key: key(1), captured: 400, flags: flags::DELETED, content: copied };
    let targets = [version(10, 100), version(20, 300)].map(|version| Target::Version(version.key()));
    let [first, second] = targets;
    let targets = [first, second, Target::Copy(key(1))];
    let mut state = State::default();
    let mut records =
        vec![Body::Version(version(10, 100)), Body::Version(version(20, 300)), Body::Copy(copied.clone())];
    records.extend((1..).zip(&targets).map(|(blob, target)| Body::File(file(target.clone(), blob, 9))));
    records.extend_from_slice(more);
    records.iter().for_each(|body| assert_eq!(state.apply(id(1), body.clone(), NOW), Outcome::Applied));
    let left = |state: &State| targets.clone().map(|target| state.file_of(&target).is_some());
    let mut dice = Dice(0x5DEE_CE66_D1CE_4E5B);
    for _ in 0..60 {
        for index in (1..records.len()).rev() {
            records.swap(index, dice.roll(index as u32 + 1) as usize);
        }
        let mut other = State::default();
        let half = dice.roll(records.len() as u32) as usize;
        for (step, body) in records.iter().enumerate() {
            if step == half {
                other = copied_at(&other, NOW);
            }
            other.apply(id(2), body.clone(), NOW);
        }
        assert!(other == state && left(&other) == left(&state), "{records:?}");
        assert!(copied_at(&other, NOW) == state);
    }
    left(&state)
}

/// Erased media of a message, up to a moment.
fn erased(until: Option<u32>) -> Body {
    Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![message(1)], kinds: vec![], until })
}

/// It erases what had been saved by then, in whatever order the records come. The latest one counts.
#[test]
fn media_saved_after_its_erasure_stays() {
    assert_eq!(media_left(&[]), [true; 3]);
    assert_eq!(media_left(&[erased(Some(99))]), [true; 3]);
    // In the same second it is erased.
    assert_eq!(media_left(&[erased(Some(100))]), [false, true, true]);
    assert_eq!(media_left(&[erased(Some(300))]), [false, false, true]);
    assert_eq!(media_left(&[erased(Some(200)), erased(Some(300))]), [false, false, true]);
    assert_eq!(media_left(&[erased(Some(400))]), [false; 3]);
    // Without a time it means all, also beside others that have one.
    assert_eq!(media_left(&[erased(None)]), [false; 3]);
    assert_eq!(media_left(&[erased(None), erased(Some(100))]), [false; 3]);
    let kinds = |kinds| Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![], kinds, until: Some(200) });
    // By its kind the copy, saved later, is not included, nor are the versions with it.
    assert_eq!(media_left(&[kinds(vec![MediaKind::Photo])]), [false, true, true]);
    assert_eq!(media_left(&[kinds(vec![])]), [true; 3]);
}

/// The photos of the chat are erased. If the copy turns out to be a film saved before, the later version is not told.
#[test]
fn a_film_in_the_copy() {
    let media = Some(photo(MediaKind::Photo));
    let version = Version { message: key(1), date: 10, captured: 300, text: text("old"), media };
    let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until: Some(400) };
    let copied = |media| Copy {
        key: key(1),
        captured: 100,
        flags: flags::DELETED,
        content: Content { media, ..content("") },
    };
    let film = Body::Copy(copied(Some(photo(MediaKind::Video))));
    // A fuller copy may be known without the film, so its kind comes apart.
    let kinds = Entry::Kinds(Kinds { key: key(1), kinds: vec![MediaKind::Video] });
    for (first, entry) in [(None, Entry::Record(film)), (Some(copied(None)), kinds)] {
        let mut state = State::default();
        for body in [Body::Version(version.clone()), Body::EraseMedia(erase.clone())] {
            state.apply(id(1), body, NOW);
        }
        if let Some(copy) = first {
            state.apply(id(1), Body::Copy(copy), NOW);
        }
        assert_eq!(state.media_erased(&key(1)), Some(300));
        state.take_touched();
        state.join(entry, NOW);
        assert_eq!(state.media_erased(&key(1)), None);
        assert!(state.take_touched().contains(&Slot::DeadMedia(key(1))));
    }
}

/// Only media of the erased kind goes, in a version before the copy, in the copy or in a version after it, in whatever
/// order the records come.
#[test]
fn a_kind_erased_leaves_the_others() {
    for mask in 0..8 {
        let kinds = [1, 2, 4].map(|bit| if mask & bit > 0 { MediaKind::Photo } else { MediaKind::Voice });
        let version = |date, captured, kind| {
            let media = Some(photo(kind));
            Version { message: key(1), date, captured, text: text("old"), media }
        };
        let (first, last) = (version(10, 100, kinds[0]), version(20, 300, kinds[2]));
        let content = Content { media: Some(photo(kinds[1])), ..content("") };
        let copied = Copy { key: key(1), captured: 200, flags: flags::DELETED, content };
        let targets = [Target::Version(first.key()), Target::Copy(key(1)), Target::Version(last.key())];
        let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until: Some(400) };
        let mut records =
            vec![Body::Version(first), Body::Copy(copied), Body::Version(last), Body::EraseMedia(erase)];
        records.extend((1..).zip(&targets).map(|(blob, target)| Body::File(file(target.clone(), blob, 9))));
        let state = all_orders(&records.into_iter().map(|body| (1, body)).collect::<Vec<_>>());
        for state in [&state, &copied_at(&state, NOW)] {
            let left = targets.clone().map(|target| state.file_of(&target).is_some());
            assert_eq!(left, kinds.map(|kind| kind != MediaKind::Photo), "{kinds:?}");
        }
        // As much as can be told without what stays.
        let gone = [100, 200, 300].into_iter().zip(kinds).take_while(|(_, kind)| *kind == MediaKind::Photo);
        assert_eq!(state.media_erased(&key(1)), gone.map(|(captured, _)| captured).last());
    }
}

/// The client is told of all media of the message up to that moment, so what it has no kind for is gone too.
#[test]
fn a_file_of_no_known_kind() {
    let version = |date, captured, media| Version { message: key(1), date, captured, text: text("old"), media };
    let (first, last) = (version(10, 100, None), version(20, 300, Some(photo(MediaKind::Photo))));
    let copied = Copy { key: key(1), captured: 200, flags: flags::DELETED, content: content("") };
    let targets = [Target::Version(first.key()), Target::Copy(key(1)), Target::Version(last.key())];
    let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until: Some(400) };
    let mut records = vec![Body::Version(first), Body::Copy(copied), Body::Version(last), Body::EraseMedia(erase)];
    records.extend((1..).zip(&targets).map(|(blob, target)| Body::File(file(target.clone(), blob, 9))));
    let state = all_orders(&records.into_iter().map(|body| (1, body)).collect::<Vec<_>>());
    assert_eq!(state.media_erased(&key(1)), Some(300));
    assert!(targets.iter().all(|target| state.file_of(target).is_none()));
}

/// A device that was off has saved the same version later than the others, or has only its file.
#[test]
fn erased_media_is_not_brought_back() {
    let media = Some(photo(MediaKind::Photo));
    let late = Version { message: key(1), date: 10, captured: 350, text: text("old"), media };
    let again = Body::File(file(Target::Version(late.key()), 7, 20));
    assert_eq!(media_left(&[erased(Some(200)), Body::Version(late.clone()), again.clone()]), [false, true, true]);
    // The file alone waits for its version: nobody is shown it, and it does not count as on the server.
    let mut state = State::default();
    for body in [erased(Some(200)), again.clone()] {
        state.apply(id(1), body, NOW);
    }
    assert!(state.stored_blobs().is_empty() && !state.is_moot(&again));
    state.apply(id(1), Body::Version(Version { captured: 100, ..late }), NOW);
    assert!(state.files.is_empty() && state.is_moot(&again));
}

/// An erasure dated in the future erases at once what is there, and the rest when its time comes.
#[test]
fn an_erasure_of_media_from_the_future() {
    let day = DAY as u32;
    let saved = |n: u32, captured| {
        let content = Content { media: Some(photo(MediaKind::Photo)), ..content("") };
        Body::Copy(Copy { key: key(n), captured, flags: flags::DELETED, content })
    };
    let (one, both) = (vec![message(1)], vec![message(1), message(2)]);
    let erase = |ids, kinds| EraseMedia { peer: PEER, ids, kinds, until: Some(T + 3 * day) };
    for (ids, kinds) in [(one, vec![MediaKind::Photo]), (both, vec![])] {
        let (mut early, mut late) = (State::default(), State::default());
        // The second one is not named.
        let by_kind = !kinds.is_empty();
        let body = Body::EraseMedia(erase(ids, kinds));
        early.apply(id(1), saved(1, T - 5), NOW);
        assert_eq!(early.apply(id(1), body.clone(), NOW), Outcome::Applied);
        assert_eq!(early.media_erased(&key(1)), Some(T));
        assert_eq!((early.waiting.len(), early.dates[&id(1)]), (1, NOW));
        early.advance(NOW + 3 * DAY - NEAR - 1);
        assert_eq!(early.media_erased(&key(1)), Some(T));
        let end = NOW + 3 * DAY;
        early.apply(id(1), saved(2, T + day), end);
        early.advance(end);
        for record in [body, saved(2, T + day), saved(1, T - 5)] {
            late.apply(id(1), record, end);
        }
        assert!(early.waiting.is_empty() && early == late);
        let second = if by_kind { T + day } else { T + 3 * day };
        assert_eq!([1, 2].map(|n| late.media_erased(&key(n))), [T + 3 * day, second].map(Some));
    }
}

#[test]
fn my_own_clearing_hides_only_what_it_caused() {
    let clear = |id, at| Body::OwnClear(OwnClear { peer: PEER, last: MsgId { date: at, id }, at });
    let of = |id, date| MsgKey { peer: PEER, date, id };
    let copy =
        |n, date, captured| Body::Copy(Copy { key: of(n, date), captured, flags: 1, content: content("text") });
    let state = all_orders(&[
        (2, copy(1, 100, 500)),  // saved long before
        (3, copy(1, 100, 1001)), // and once more by a device that learned of it late
        (2, copy(2, 100, 1001)), // vanished because of the clearing
        (2, copy(11, 100, 1001)),
        (1, clear(10, 1000)),
        (1, clear(9, 1000)),
    ]);
    let shown = |state: &State, n, date| state.item(&of(n, date)).is_some();
    assert!(shown(&state, 1, 100) && !shown(&state, 2, 100) && shown(&state, 11, 100));
    assert_eq!(state.cleared.len(), 2);
    // It concerns only what was in the chat at that moment.
    let state = all_orders(&[
        (1, clear(u32::MAX, 1000)),
        (2, copy(1, 900, 5000)),
        (2, copy(2, 2000, 5000)),
        (2, copy(3, 6000, 5000)), // its clock is wrong
    ]);
    assert!(!shown(&state, 1, 900) && shown(&state, 2, 2000) && shown(&state, 3, 6000));
}

/// Two changes of a device with one stamp are its fault, and no reason for the others to differ.
#[test]
fn equal_stamps_settle_on_one_value() {
    let icons = SettingKey::Saving(Saving::Icons);
    let change = |value| {
        let stamp = Stamp { ms: NOW * 1000, counter: 0 };
        Body::Change(Change { key: icons.clone(), value: Value::Number(value), stamp, seen: vec![] })
    };
    let state = all_orders(&[(1, change(0)), (1, change(1))]);
    assert_eq!(state.setting(&icons), Some(&Value::Number(1)));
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
fn which_media_is_not_saved() {
    let keys = [
        Saving::MediaSkipPrivate,
        Saving::MediaSkipPrivateGroups,
        Saving::MediaSkipPublicGroups,
        Saving::MediaSkipPrivateChannels,
        Saving::MediaSkipPublicChannels,
    ];
    for (code, key) in (24..).zip(keys) {
        assert_eq!(key as u32, code);
        let change = |by, value, later| {
            let change = State::default().change(id(by), SettingKey::Saving(key), value, NOW * 1000 + later);
            Body::Change(change)
        };
        // All six kinds, none, and a kind that is yet to come.
        for value in [63, 0, 64 | 1, u32::MAX] {
            let body = change(1, Value::Number(value), 0);
            assert_eq!(decode(USER, &encode(USER, &body)), Ok(body));
        }
        let text = change(1, Value::Text("63".into()), 0);
        assert_eq!(decode(USER, &encode(USER, &text)), Err(RecordError::Malformed));
        // The later one wins, whether it saves more or less.
        for (first, last) in [(63, 5), (5, 63), (1, 0)] {
            let records = [(1, change(1, Value::Number(first), 0)), (2, change(2, Value::Number(last), 1))];
            assert_eq!(all_orders(&records).setting(&SettingKey::Saving(key)), Some(&Value::Number(last)));
        }
    }
}

/// Whoever adds a setting has to say since when it is understood. Otherwise an older core could not open a snapshot with
/// it.
#[test]
fn since_when_a_setting_is_understood() {
    let since = |key: SettingKey| {
        Body::Change(State::default().change(id(1), key, Value::Number(1), NOW * 1000)).understood_since()
    };
    let mut known = BTreeMap::<u32, usize>::new();
    let exception = |item: &Exception| SettingKey::Exception(ChatException { peer: PEER, item: *item });
    let keys = Saving::ALL.iter().map(|key| SettingKey::Saving(*key));
    let keys = keys.chain(Ghost::ALL.iter().map(|key| SettingKey::Ghost(*key)));
    let keys = keys.chain(Exception::ALL.iter().map(exception));
    for key in keys.chain(Server::ALL.iter().map(|key| SettingKey::Server(*key))) {
        *known.entry(since(key)).or_default() += 1;
    }
    assert_eq!(known, BTreeMap::from([(1, 24 + 14 + 3 + 2), (2, 5)]));
    assert_eq!(known.last_key_value().unwrap().0, &UNDERSTANDS);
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
    state.advance(NOW + 2 * day - NEAR - 1);
    assert_eq!(state.waiting.len(), 2);
    state.advance(NOW + 2 * day - NEAR);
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
        let id_of = 1 + self.roll(4);
        // Mostly one date for one id.
        let since = 990 + id_of * 5 + if self.roll(8) == 0 { self.roll(400) } else { 0 };
        let message = MsgKey { peer, date: since, id: id_of };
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
            6 => Body::EraseMessages(EraseMessages { peer, ids: vec![message.within()], until: None }),
            7 => Body::EraseMessages(EraseMessages { peer, ids: vec![], until }),
            8 => {
                let version = Version { message, date: self.roll(3), captured, text, media };
                Body::EraseVersions(EraseVersions { peer, keys: vec![version.key()], until })
            }
            9 => {
                let kinds = if self.roll(2) == 0 { vec![kind] } else { vec![] };
                Body::EraseMedia(EraseMedia { peer, ids: vec![message.within()], kinds, until })
            }
            10 if self.roll(2) == 0 => {
                Body::OwnClear(OwnClear { peer, last: MsgId { date: captured, id: id_of }, at: captured })
            }
            10 => Body::Seen(Seen { peer, root: None, last: message.within() }),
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
        assert!(started == old && started.clock == old.clock && started.dates == old.dates, "{old:#?}");
        started.merge(&new, NOW);
        let mut joined = new;
        joined.merge(&old, NOW);
        assert!(started == all && joined == all && started.clock == all.clock, "{records:#?}");
    }
}

/// The state made anew from its entries, each written and read.
fn copied(state: &State) -> State {
    copied_at(state, NOW)
}

fn copied_at(state: &State, now: u64) -> State {
    let mut copy = State::default();
    for entry in state.entries(0) {
        let mut w = Writer::new();
        entry.write(&mut w);
        let bytes = w.finish();
        let mut r = Reader::new(&bytes);
        let read = Entry::read(&mut r).unwrap();
        assert!(r.finish().is_ok() && read == entry && read.valid(), "{entry:?}");
        copy.join(read, now);
    }
    copy
}

/// Devices 1 and 2, and the same after device 2 has left at `NOW`, its log ended at the ninth record.
fn before_and_after() -> (Chain, Chain) {
    let mut chain = genesis(false);
    add(&mut chain, NOW * 1000, 2, device(1)).unwrap();
    let before = chain.clone();
    let end = LogHead { seq: 9, hash: [9; 32] };
    let gone = revoke(2, RevokeReason::SessionEnded, end, vec![rotation(Scope::Main, 1, &[device(1)])]);
    step(&mut chain, NOW * 1000, gone, &[device(1)]).unwrap();
    (before, chain)
}

#[test]
fn what_is_dated_after_its_author_has_left_is_void() {
    let (before, after) = before_and_after();
    let later = NOW + 30 * DAY;
    let of = |date| MsgKey { peer: PEER, date, id: 7 };
    let saved = |date, captured| Body::Copy(Copy { key: of(date), captured, flags: 1, content: content("") });
    let ids = |dates: &[u32], until| {
        let ids = dates.iter().map(|date| of(*date).within()).collect();
        Body::EraseMessages(EraseMessages { peer: PEER, ids, until })
    };
    let mut state = State::default();
    state.follow(&before, NOW);
    state.apply(id(1), saved(T, T + 5), NOW);
    state.apply(id(1), saved(T + 1, T + 5), NOW);
    state.apply(id(1), saved(9, T - 1), NOW);
    // What cannot exist yet waits, the rest of the record does not.
    let far = T + NEAR as u32 + 1;
    assert_eq!(state.apply(id(2), ids(&[5, far], Some(far)), NOW), Outcome::Applied);
    assert!(state.is_erased(&of(5)) && !state.is_erased(&of(far)) && state.waiting.len() == 1);
    assert_eq!(state.apply(id(1), ids(&[far + 1], None), NOW), Outcome::Waits);
    state.follow(&after, NOW);
    assert_eq!(state.waiting.len(), 1); // that of the device that is still there
    // The end of the range is the moment it left.
    assert!(state.is_erased(&of(9)) && state.item(&of(T)).is_some());
    assert_eq!(state.apply(id(2), ids(&[T + 1], None), NOW), Outcome::Void);
    assert_eq!(state.apply(id(2), ids(&[T, T + 1], Some(far)), NOW), Outcome::Applied);
    assert!(state.item(&of(T)).is_none() && state.item(&of(T + 1)).is_some());
    // When it saved something matters less: its clock may have been ahead.
    let day = AHEAD as u32;
    assert_eq!(state.apply(id(2), saved(8, T + day), NOW), Outcome::Applied);
    assert_eq!(state.apply(id(2), saved(8, T + day + 1), NOW), Outcome::Void);
    assert!(!state.must_rebuild(&after, &[]));

    // Who has merged it without hearing that the device has left must begin anew.
    let mut unaware = State::default();
    unaware.follow(&before, NOW);
    unaware.apply(id(2), ids(&[T + 1], None), NOW);
    assert!(!unaware.must_rebuild(&before, &[]));
    assert!(unaware.must_rebuild(&after, &[]) && copied(&unaware).must_rebuild(&after, &[]));
    // Unless it has changed nothing.
    let mut state = State::default();
    state.apply(id(1), ids(&[T + 1], None), later);
    state.apply(id(2), ids(&[T + 1], None), later);
    assert!(!state.must_rebuild(&after, &[]));

    // The same for what has been read behind the end of the log.
    let read = |seq, hash| [Log { device: id(2), head: LogHead { seq, hash: [hash; 32] }, chain_seq: 0 }];
    for (seq, hash, rebuild) in [(8, 1, false), (9, 9, false), (9, 1, true), (10, 1, true)] {
        assert_eq!(state.must_rebuild(&after, &read(seq, hash)), rebuild);
        assert!(!state.must_rebuild(&before, &read(seq, hash)));
    }
}

/// A record of an author who dates and orders as it likes.
fn hostile(dice: &mut Dice, author: u8) -> Body {
    let mut body = dice.body(author, &State::default());
    let mut near =
        || [T, T, T + NEAR as u32, T + DAY as u32, T + 2 * DAY as u32][dice.roll(5) as usize] - 2 + dice.roll(5);
    let (since, near) = (near(), near());
    let which = dice.roll(4);
    let (dates, times) = (which & 1 > 0, which & 2 > 0);
    let redate = |ids: &mut Vec<MsgId>| {
        ids.iter_mut().for_each(|message| message.date = since);
        // Beside one that was there.
        ids.insert(0, MsgId { date: 995, id: 1 });
    };
    if times {
        match &mut body {
            Body::Copy(copy) => copy.captured = near,
            Body::Version(version) => version.captured = near,
            Body::EraseMessages(erase) => erase.until = Some(near),
            Body::EraseVersions(erase) => erase.until = Some(near),
            Body::EraseMedia(erase) => erase.until = Some(near),
            Body::OwnClear(clear) => clear.at = near,
            Body::Report(report) => report.at = near,
            Body::Change(change) => {
                change.stamp = Stamp { ms: u64::from(near) * 1000, counter: dice.roll(2) };
                let ms = change.stamp.ms - 1000 * u64::from(dice.roll(4)) - 1;
                let seen = (1..4).filter(|_| dice.roll(2) == 0);
                change.seen =
                    seen.map(|n| SeenChange { device: id(n), stamp: Stamp { ms, counter: 0 } }).collect();
            }
            Body::Seen(_) | Body::Snapshot(_) | Body::File(_) | Body::Evict(_) | Body::Broken(_) => {}
        }
    }
    if dates {
        match &mut body {
            Body::Copy(copy) if dice.roll(4) == 0 => copy.content.edited = Some(since),
            Body::Copy(copy) => copy.key.date = since,
            Body::Version(version) if dice.roll(2) == 0 => version.date = since,
            Body::Version(version) => version.message.date = since,
            Body::EraseMessages(EraseMessages { ids, .. }) | Body::EraseMedia(EraseMedia { ids, .. }) => {
                redate(ids)
            }
            Body::EraseVersions(erase) => erase.keys.iter_mut().for_each(|key| key.message.date = since),
            Body::OwnClear(clear) => clear.last = MsgId { date: since, id: u32::MAX },
            Body::Seen(seen) => seen.last = MsgId { date: since, id: u32::MAX },
            Body::File(File { target: Target::Copy(key), .. }) => key.date = since,
            Body::File(File { target: Target::Version(key), .. }) => key.message.date = since,
            Body::Change(_) | Body::Report(_) | Body::Snapshot(_) | Body::Evict(_) | Body::Broken(_) => {}
        }
    }
    body
}

/// What `state` shows of messages dated after `T`, and settings changed after it, is the same in `other`.
fn same_after_leaving(state: &State, other: &State, records: &[(u8, Body)]) {
    let later = |key: &MsgKey| key.date > T;
    let same = |what: bool| assert!(what, "{records:#?}");
    let keys: BTreeSet<MsgKey> = records
        .iter()
        .flat_map(|(_, body)| match body {
            Body::Copy(copy) => vec![copy.key],
            Body::Version(version) => vec![version.message],
            Body::File(file) => vec![*file.target.message()],
            Body::EraseMessages(EraseMessages { peer, ids, .. })
            | Body::EraseMedia(EraseMedia { peer, ids, .. }) => {
                ids.iter().map(|message| MsgKey::new(*peer, *message)).collect()
            }
            _ => vec![],
        })
        .filter(later)
        .collect();
    for key in keys {
        same(state.item(&key) == other.item(&key) && state.items.get(&key) == other.items.get(&key));
        same(state.versions(key).eq(other.versions(key)));
        same(state.is_erased(&key) == other.is_erased(&key));
        same(state.media_erased(&key) == other.media_erased(&key));
        let seen = |state: &State| state.seen(key.peer, None).is_some_and(|last| last >= key.within());
        same(seen(state) == seen(other));
        same(state.files.get(&Target::Copy(key)) == other.files.get(&Target::Copy(key)));
    }
    // A later version of an earlier message goes with that message only.
    let later = |version: &&Version| version.key().since() > T && !other.is_erased(&version.message);
    same(state.versions.values().filter(later).eq(other.versions.values().filter(later)));
    // Where the last change wins.
    let icons = SettingKey::Saving(Saving::Icons);
    let last =
        state.settings.get(&icons).and_then(|register| register.values.values().map(|(stamp, _)| *stamp).max());
    if last.is_some_and(|stamp| stamp.ms / 1000 > NOW) {
        same(state.setting(&icons) == other.setting(&icons));
    }
}

/// Devices read the same in any order, from the beginning or through a snapshot, while time passes, and learn at any
/// moment that device 2 has left. Afterwards they agree, or know that they must begin anew. Returns how many did what.
fn read_in_many_ways(dice: &mut Dice, chain: &Chain) -> (usize, usize) {
    let (mut agree, mut rebuild) = (0, 0);
    let end = NOW + 9 * DAY;
    let mut records: Vec<_> = (0..4 + dice.roll(16))
        .map(|_| {
            let author = 1 + dice.roll(3) as u8;
            (author, hostile(dice, author))
        })
        .collect();
    let (mut right, mut without) = (State::default(), State::default());
    right.follow(chain, end);
    for (author, body) in &records {
        assert_eq!(decode(USER, &encode(USER, body)).as_ref(), Ok(body));
        right.apply(id(*author), body.clone(), end);
        if *author != 2 {
            without.apply(id(*author), body.clone(), end);
        }
    }
    assert!(!right.must_rebuild(chain, &[]) && right.waiting.is_empty());
    // A blob is named by whoever has uploaded it.
    let evicts = |(author, body): &(u8, Body)| *author == 2 && matches!(body, Body::Evict(_));
    if !records.iter().any(evicts) {
        same_after_leaving(&without, &right, &records);
    }
    for _ in 0..4 {
        for index in (1..records.len()).rev() {
            records.swap(index, dice.roll(index as u32 + 1) as usize);
        }
        let mut at = || dice.roll(records.len() as u32) as usize;
        let (learns, snapshot) = (at(), at());
        let (mut state, mut now) = (State::default(), NOW);
        for (step, (author, body)) in records.iter().enumerate() {
            if step == snapshot {
                let reach = state.entries(0).map(|entry| entry.reach(now)).max().unwrap_or(0);
                state = copied_at(&state, now);
                state.vouched_by(id(1 + dice.roll(3) as u8), reach);
                for (author, body) in &records[..snapshot / 2] {
                    state.apply(id(*author), body.clone(), now);
                }
            }
            if step >= learns {
                state.follow(chain, now);
            }
            if dice.roll(4) == 0 {
                now += u64::from([60, DAY as u32][dice.roll(2) as usize]);
                state.advance(now);
            }
            if dice.roll(8) == 0 {
                state.keep(id(*author), encode(USER, body));
            } else {
                state.apply(id(*author), body.clone(), now);
            }
        }
        state.follow(chain, now);
        state.reread(USER, now);
        state.advance(end);
        if state.must_rebuild(chain, &[]) {
            rebuild += 1;
        } else {
            agree += 1;
            assert!(state == right && state.clock == right.clock, "{records:#?}");
        }
    }
    (agree, rebuild)
}

#[test]
fn who_learns_late_that_a_device_has_left_knows_what_to_do() {
    let mut dice = Dice(0x0123_4567_89AB_CDEF);
    let (_, chain) = before_and_after();
    let all = (0..1500).map(|_| read_in_many_ways(&mut dice, &chain));
    let (agree, rebuild) = all.fold((0, 0), |sum, one| (sum.0 + one.0, sum.1 + one.1));
    assert!(agree > 1000 && rebuild > 500, "{agree} {rebuild}");
}

/// The same for 45 seconds: `SEED=1 cargo test --release -- --ignored --nocapture many_more_ways`.
#[test]
#[ignore = "takes long"]
fn many_more_ways() {
    let seed: u64 = std::env::var("SEED").map_or(1, |seed| seed.parse().unwrap());
    let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let (_, chain) = before_and_after();
    let started = std::time::Instant::now();
    let (mut agree, mut rebuild) = (0, 0);
    while started.elapsed().as_secs() < 45 {
        let one = read_in_many_ways(&mut dice, &chain);
        (agree, rebuild) = (agree + one.0, rebuild + one.1);
    }
    std::println!("seed {seed}: {agree} agree, {rebuild} begin anew");
}

/// Rubbish is nobody's business; what a later version may have written stays until this one is as new.
#[test]
fn unknown_records_are_kept() {
    let known = encode(USER, &copy(1, 100));
    let newer = |version: u64, user: u64, kind: u64| {
        let mut w = Writer::new();
        w.array(3).uint(version).uint(user).array(2).uint(kind).uint(1);
        w.finish()
    };
    for unknown in [newer(1, USER, 99), newer(2, USER, 0), newer(1, USER, 0)] {
        assert_eq!(decode(USER, &unknown), Err(RecordError::Unknown));
        assert_eq!(decode(USER, &unknown[..unknown.len() - 1]), Err(RecordError::Malformed));
        assert_eq!(decode(USER, &[&unknown[..], &[0]].concat()), Err(RecordError::Malformed));
    }
    for rubbish in [&b"rubbish"[..], &[], &newer(1, USER + 1, 99), &encode(USER, &copy(0, 100))] {
        assert_eq!(decode(USER, rubbish), Err(RecordError::Malformed));
    }

    // As if the version before had not known what a copy is.
    let (_, after) = before_and_after();
    let mut state = State::default();
    for (author, record) in [
        (1, known.clone()),
        (1, known),
        (1, newer(1, USER, 99)),
        (2, encode(USER, &copy(2, T + 2 * AHEAD as u32))),
        (2, encode(USER, &copy(0, 100))),
    ] {
        state.keep(id(author), record);
    }
    assert_eq!(state.unknown.len(), 4);
    let mut read = copied(&state);
    assert_eq!(read.unknown, state.unknown);
    read.follow(&after, NOW);
    read.take_touched();
    read.reread(USER, NOW + 3 * AHEAD);
    assert_eq!((read.unknown.len(), read.take_touched().len()), (1, 5)); // three gone, a message, a date
    assert!(read.item(&key(1)).is_some() && read.item(&key(2)).is_none());

    // Who wrote one is known from a snapshot of device 2 only, or also from the log.
    let erased = MsgKey { peer: PEER, date: T + 1, id: 7 };
    let ids = vec![erased.within()];
    let record = encode(USER, &Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None }));
    for (read_in_the_log, told_first) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut state = State::default();
        state.keep(id(1), record.clone());
        state.vouched_by(id(2), 0);
        let mut state = copied(&state);
        if read_in_the_log {
            state.keep(id(1), record.clone());
        }
        if told_first {
            state.follow(&after, NOW);
            assert!(!state.must_rebuild(&after, &[]));
        }
        state.reread(USER, NOW + DAY);
        assert_eq!(state.is_erased(&erased), read_in_the_log || !told_first);
        assert_eq!(state.must_rebuild(&after, &[]), !read_in_the_log);
    }
}

#[test]
fn a_snapshot_keeps_what_waits_and_long_lists() {
    let mut state = State::default();
    let ids: Vec<u32> = (1..=2500).collect();
    state.apply(id(1), erase(&ids, None), NOW);
    let later = NOW + 2 * AHEAD;
    let change = state.change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), later * 1000);
    assert_eq!(state.apply(id(1), Body::Change(change), NOW), Outcome::Waits);
    assert_eq!(state.entries(0).count(), 5); // 1024 + 1024 + 452 ids, what waits, and until when it reaches
    let mut copy = copied(&state);
    assert!(copy == state && copy.waiting == state.waiting);
    copy.advance(later);
    assert_eq!(copy.setting(&SettingKey::Ghost(Ghost::Read)), Some(&Value::Number(1)));
}

#[test]
fn entries_of_a_snapshot_are_checked() {
    let change = State::default().change(id(1), SettingKey::Ghost(Ghost::Read), Value::Number(1), NOW * 1000);
    let announcement = Body::Snapshot(Announcement { blob: [1; 16], digest: [2; 32] });
    let authored = |body| Entry::Authored(Authored { author: id(1), through: vec![], body });
    let kinds = |kinds| Entry::Kinds(Kinds { key: key(1), kinds });
    assert!(authored(Body::Change(change.clone())).valid());
    assert!(!Entry::Record(Body::Change(change)).valid()); // whose?
    assert!(!Entry::Record(announcement.clone()).valid() && !authored(announcement).valid());
    let ids = vec![message(2), message(1)];
    assert!(!Entry::Record(Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None })).valid());
    assert!(!kinds(vec![]).valid() && !kinds(vec![MediaKind::Video, MediaKind::Photo]).valid());
}

#[test]
fn wrong_records_are_refused() {
    let refused = |body: Body| assert!(decode(USER, &encode(USER, &body)).is_err(), "{body:?}");
    let service = Peer { kind: PeerKind::User, id: 777_000 };
    let Body::Copy(good) = copy(1, 100) else { unreachable!() };
    assert!(decode(USER, &encode(USER, &Body::Copy(good.clone()))).is_ok());
    assert!(decode(USER + 1, &encode(USER, &Body::Copy(good.clone()))).is_err()); // another account
    refused(Body::Copy(Copy { key: MsgKey::new(service, message(1)), ..good.clone() }));
    refused(Body::Seen(Seen { peer: service, root: None, last: message(1) }));
    refused(Body::Copy(Copy { key: key(0), ..good.clone() }));
    refused(Body::Copy(Copy { flags: 256, ..good.clone() }));
    let bold = |offset, length| Entity { offset, length, kind: EntityKind::Bold, id: None, text: None };
    let broken = [vec![bold(0, 5)], vec![bold(0, 0)], vec![bold(u32::MAX, 1)], vec![bold(1, 1), bold(0, 1)]];
    for entities in broken {
        let text = Text { text: "text".into(), entities };
        refused(Body::Copy(Copy { content: Content { text, ..good.content.clone() }, ..good.clone() }));
    }
    assert_eq!(Text::new("🧹".into(), vec![bold(0, 2), bold(0, 3)]).entities, [bold(0, 2)]); // UTF-16 units
    let unsorted = |ids| Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None });
    refused(unsorted(vec![message(2), message(1)]));
    refused(erase(&[0], None));
    refused(Body::File(file(Target::Copy(key(0)), 1, 1)));
    refused(Body::File(file(Target::Copy(key(1)), 1, 0)));
    refused(Body::File(file(Target::Copy(key(1)), 1, crate::blob::MAX_SIZE + 1)));
    assert!(crate::blob::sealed_size(crate::blob::MAX_SIZE) > crate::blob::MAX_SIZE);
    refused(Body::File(file(Target::Copy(MsgKey::new(service, message(1))), 1, 1)));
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

/// Saving only what each record has changed is enough to build the state again, at any moment.
#[test]
fn a_state_is_saved_piece_by_piece() {
    let mut dice = Dice(0x1234_5678_9ABC_DEF1);
    for round in 0..600 {
        let mut state = State::default();
        let mut saved: BTreeMap<Slot, Vec<Entry>> = BTreeMap::new();
        for step in 0..40 {
            let before = state.clone();
            let author = dice.roll(3) as u8;
            let body = match dice.roll(12) {
                0 => erase(&[], Some(T + 2 * AHEAD as u32 + dice.roll(3))),
                _ => dice.body(author, &state),
            };
            match dice.roll(16) {
                2 => state.keep(id(author), encode(USER, &body)),
                0 => {
                    let mut other = State::default();
                    other.apply(id(author), body, NOW);
                    state.merge(&other, NOW);
                }
                1 if step == 39 => state.advance(NOW + 3 * AHEAD),
                3 if step > 30 => state.reread(USER, NOW),
                _ => {
                    state.apply(id(author), body, NOW);
                }
            }
            let touched = state.take_touched();
            let same =
                before.waiting == state.waiting && before.unknown == state.unknown && before.dates == state.dates;
            assert_eq!(touched.is_empty(), before == state && same);
            let shown = |state: &State| {
                let shown = state.items.keys().filter(|key| state.item(key).is_some());
                shown.copied().collect::<BTreeSet<_>>()
            };
            let changed = &shown(&before) ^ &shown(&state);
            assert!(changed.into_iter().all(|key| touched.contains(&Slot::Item(key))));
            let versions = before.versions.keys().chain(state.versions.keys()).map(|key| key.message);
            for message in versions.filter(|key| before.media_erased(key) != state.media_erased(key)) {
                assert!(touched.contains(&Slot::DeadMedia(message)));
            }
            for slot in touched {
                let entries = state.stored(&slot);
                if entries.is_empty() {
                    saved.remove(&slot);
                } else {
                    saved.insert(slot, entries);
                }
            }
        }
        let mut restored = State::default();
        for (slot, entries) in saved.iter().rev() {
            restored.restore(slot, entries.clone());
        }
        assert!(restored == state && restored.clock == state.clock, "{round}");
        assert!(restored.waiting == state.waiting && restored.unknown == state.unknown);
        assert_eq!(restored.dates, state.dates);
        let cleared = state.cleared.iter().copied().map(Slot::Cleared);
        let shown = state.slots().chain(cleared).collect::<BTreeSet<_>>();
        let of_the_state = |slot: &&Slot| !matches!(slot, Slot::Waiting(_) | Slot::Dated(_) | Slot::Unknown(_));
        let kept: BTreeSet<Slot> = saved.keys().filter(of_the_state).cloned().collect();
        assert_eq!(shown.symmetric_difference(&kept).collect::<Vec<_>>(), Vec::<&Slot>::new());
    }
}

/// Named again after it has gone, a file is not needed until then.
#[test]
fn which_files_a_record_may_take() {
    let mut state = State::default();
    state.apply(id(1), copy(1, T), NOW);
    for (message, blob) in [(1, 1), (1, 2), (2, 3)] {
        state.apply(id(1), Body::File(file(Target::Copy(key(message)), blob, 10)), NOW);
    }
    let evict = Body::Evict(Evict { blobs: vec![[1; 16]] });
    assert_eq!(state.blobs_at_risk(&evict), [([1; 16], true)]);
    // Of the second message nothing is known yet.
    let all = [erase(&[1, 2], None), erase(&[], Some(T))];
    for body in &all {
        assert_eq!(state.blobs_at_risk(body), [([1; 16], true), ([2; 16], true), ([3; 16], false)]);
    }
    state.apply(id(1), evict.clone(), NOW);
    assert_eq!(state.blobs_at_risk(&evict), [([1; 16], false)]);
    for body in &all {
        assert_eq!(state.blobs_at_risk(body), [([1; 16], false), ([2; 16], true), ([3; 16], false)]);
    }
}

#[test]
fn an_upload_made_twice_is_surplus() {
    let mut state = State::default();
    state.apply(id(1), copy(1, 100), NOW);
    let target = Target::Copy(key(1));
    state.apply(id(1), Body::File(file(target.clone(), 1, 5)), NOW);
    assert!(state.surplus_blobs().is_empty());
    state.apply(id(2), Body::File(file(target, 2, 5)), NOW);
    assert_eq!(state.surplus_blobs(), BTreeSet::from([[2; 16]]));
    state.apply(id(2), Body::Evict(Evict { blobs: vec![[2; 16]] }), NOW);
    assert!(state.surplus_blobs().is_empty());
}
