use super::*;
use crate::chain::RevokeReason;
use crate::chain::tests::*;
use crate::envelope::{Accepted, Envelope};
use crate::keys::Purpose;
use crate::keys::scope_key;
use crate::merge::Terms;
use crate::record::{
    Body, Content, Copy, EraseMessages, MsgId, MsgKey, Peer, PeerKind, Saving, Server, SettingKey, Text, Value,
    decode as read_record, encode, flags,
};
use alloc::string::String;
use std::vec;

const NOW: u64 = 1_790_000_000;
const USER: u64 = 1001;
const SECRET: [u8; 32] = [9; 32];
const PEER: Peer = Peer { kind: PeerKind::Channel, id: 42 };

fn place(chain: &Chain) -> Place {
    Place { account: chain.account, user: USER, scope: Scope::Main, epoch: 0, blob: [7; 16] }
}

fn key(id: u32) -> MsgKey {
    MsgKey { peer: PEER, date: 1, id }
}

fn copy(id: u32, words: String) -> Body {
    let content = Content {
        from: None,
        edited: None,
        topic: None,
        group: None,
        author: None,
        via_bot: None,
        text: Text::new(words, vec![]),
        described: None,
        media: None,
        reply: None,
        forward: None,
        views: None,
        reactions: vec![],
    };
    Body::Copy(Copy { key: key(id), captured: 100, flags: flags::DELETED, content })
}

fn write_all(place: &Place, logs: &[Log], state: &State) -> (Vec<Vec<u8>>, Announcement) {
    let (mut parts, terms) = (Vec::new(), state.terms(NOW));
    let mut out = |part| parts.push(part);
    let announcement = write(place, &SECRET, &genesis(false), logs, state, terms, &mut out).unwrap();
    (parts, announcement)
}

fn read_all(place: Place, parts: &[Vec<u8>]) -> Result<Pending, Error> {
    let mut opening = Opening::new(place, &SECRET, NOW);
    for (n, part) in parts.iter().enumerate() {
        opening.add(part, n + 1 == parts.len())?;
    }
    opening.finish()
}

/// Writes a record to the log and returns its envelope.
fn append(log: &mut Log, chain: &Chain, body: &Body) -> Envelope {
    let header = log.next(chain, Scope::Main).unwrap();
    let seed = seed_of(&crate::chain::Party::Device(log.device));
    let key = scope_key(&SECRET, Scope::Main, 0, Purpose::Record);
    let nonce = [header.log_seq as u8; 24];
    let envelope = Envelope::seal(header, &key, nonce, &seed, &encode(USER, body)).unwrap();
    assert_eq!(log.accept(chain, &envelope), Ok(Accepted::New));
    envelope
}

fn announced(envelope: &Envelope) -> Announcement {
    let key = scope_key(&SECRET, Scope::Main, 0, Purpose::Record);
    match read_record(USER, &envelope.open(&key).unwrap()) {
        Ok(Body::Snapshot(announcement)) => announcement,
        other => panic!("{other:?}"),
    }
}

/// Device 1 writes, the server drops the old records, a new device starts from the snapshot and reads on.
#[test]
fn a_new_device_starts_from_a_snapshot() {
    let chain = genesis(false);
    let (mut log, mut state) = (Log::new(id(1)), State::default());
    let write_one = |log: &mut Log, state: &mut State, body: Body| {
        let envelope = append(log, &chain, &body);
        state.apply(id(1), body, NOW);
        envelope
    };
    for n in 1..=5 {
        write_one(&mut log, &mut state, copy(n, "text".into()));
    }
    let erase = Body::EraseMessages(EraseMessages { peer: PEER, ids: vec![key(2).within()], until: None });
    write_one(&mut log, &mut state, erase);
    let (parts, announcement) = write_all(&place(&chain), core::slice::from_ref(&log), &state);
    let tail = [
        write_one(&mut log, &mut state, copy(6, "new".into())),
        write_one(&mut log, &mut state, Body::Snapshot(announcement)),
        write_one(&mut log, &mut state, copy(2, "late".into())),
    ];

    let pending = read_all(place(&chain), &parts).unwrap();
    let mut logs = start(&[], &[pending.logs()]).unwrap();
    assert_eq!((logs.len(), logs[0].head.seq), (1, 6));
    for envelope in &tail {
        assert_eq!(logs[0].accept(&chain, envelope), Ok(Accepted::New));
    }
    let mut started = pending.confirm(&chain, &logs[0], &tail[1].header, &announced(&tail[1])).unwrap();
    for body in [copy(6, "new".into()), copy(2, "late".into())] {
        started.apply(id(1), body, NOW);
    }
    assert!(started == state && logs[0] == log);
    assert!(started.is_erased(&key(2)));
}

#[test]
fn large_snapshots_have_several_parts() {
    let chain = genesis(false);
    let mut state = State::default();
    for n in 1..=60 {
        state.apply(id(1), copy(n, "x".repeat(50_000)), NOW);
    }
    let (parts, _) = write_all(&place(&chain), &[], &state);
    let sizes: Vec<_> = parts.iter().map(Vec::len).collect();
    assert_eq!(sizes[..2], [PART + blob::TAG; 2]);
    assert_eq!((sizes.len(), (sizes[2] - blob::TAG) % LAST), (3, 0));
    assert!(read_all(place(&chain), &parts).unwrap().state == state);

    let refused = |place, parts: &[Vec<u8>], error| assert_eq!(read_all(place, parts).unwrap_err(), error);
    let here = place(&chain);
    refused(here, &parts[..2], Error::Forged); // cut short
    refused(here, &[parts[1].clone(), parts[0].clone(), parts[2].clone()], Error::Forged);
    refused(here, &[], Error::Incomplete);
    for other in [
        Place { user: USER + 1, ..here },
        Place { account: [0; 16], ..here },
        Place { scope: Scope::Sensitive, ..here },
        Place { epoch: 1, ..here },
        Place { blob: [8; 16], ..here },
    ] {
        refused(other, &parts, Error::Forged);
    }
    let mut opening = Opening::new(here, &SECRET, NOW);
    opening.add(&parts[0], false).unwrap();
    assert_eq!(opening.finish().unwrap_err(), Error::Incomplete);
    // The smallest one tells no more than that it is small.
    let (empty, _) = write_all(&here, &[], &State::default());
    assert_eq!(empty.iter().map(Vec::len).collect::<Vec<_>>(), [LAST + blob::TAG]);
    assert!(read_all(here, &empty).unwrap().state == State::default());
}

/// The device that writes it keeps what a new one no longer gets.
#[test]
fn old_copies_are_left_out() {
    let chain = genesis(false);
    let mut state = State::default();
    state.apply(id(1), copy(1, "text".into()), NOW); // saved long ago
    let erase = Body::EraseMessages(EraseMessages { peer: PEER, ids: vec![key(2).within()], until: None });
    state.apply(id(1), erase, NOW);
    let read = |state: &State| read_all(place(&chain), &write_all(&place(&chain), &[], state).0).unwrap().state;
    let message = |id| key(id);
    assert!(read(&state).item(&message(1)).is_some());
    let key = SettingKey::Server(Server::KeepCopies);
    let change = state.change(id(1), key, Value::Number(30), NOW * 1000);
    state.apply(id(1), Body::Change(change), NOW);
    let started = read(&state);
    assert!(state.item(&message(1)).is_some() && started.item(&message(1)).is_none());
    assert!(started.is_erased(&message(2)));

    // The other scope goes by the same terms, though it does not hold them.
    let (sensitive, mut parts) = (Place { scope: Scope::Sensitive, ..place(&chain) }, Vec::new());
    let mut other = State::default();
    other.apply(id(1), copy(1, "text".into()), NOW);
    write(&sensitive, &SECRET, &chain, &[], &other, state.terms(NOW), &mut |part| parts.push(part)).unwrap();
    assert!(read_all(sensitive, &parts).unwrap().state == State::default());
}

#[test]
fn only_what_the_log_announces_counts() {
    let chain = genesis(false);
    let mut log = Log::new(id(1));
    let (parts, announcement) = write_all(&place(&chain), &[], &State::default());
    let envelope = append(&mut log, &chain, &Body::Snapshot(announcement.clone()));
    let confirm = |log: &Log, header: &Header, announcement: &Announcement| {
        read_all(place(&chain), &parts).unwrap().confirm(&chain, log, header, announcement)
    };
    let header = &envelope.header;
    assert!(confirm(&log, header, &announcement).is_ok());
    let refused = |log: &Log, header: &Header, announcement: &Announcement| {
        assert_eq!(confirm(log, header, announcement).unwrap_err(), Error::NotAnnounced);
    };
    refused(&log, header, &Announcement { digest: [0; 32], ..announcement.clone() });
    refused(&log, header, &Announcement { blob: [0; 16], ..announcement.clone() });
    refused(&log, &Header { scope: Scope::Sensitive, ..header.clone() }, &announcement);
    refused(&Log::new(id(1)), header, &announcement); // that envelope has not been accepted
    assert_eq!(confirm(&Log::new(id(9)), header, &announcement).unwrap_err(), Error::NeedChain);
}

/// A removed device and the server together offer a snapshot that begins shortly before the end of its log, with an
/// announcement signed only now.
#[test]
fn a_removed_device_cannot_add_a_snapshot() {
    let mut chain = genesis(false);
    add(&mut chain, 2 * NOW * 1000, 2, device(1)).unwrap();
    let mut honest = Log::new(id(2));
    for n in 1..=3 {
        append(&mut honest, &chain, &copy(n, "text".into()));
    }
    // It did write one while it was connected.
    let (parts, announcement) = write_all(&place(&chain), core::slice::from_ref(&honest), &State::default());
    let genuine = append(&mut honest, &chain, &Body::Snapshot(announcement.clone()));
    let last = append(&mut honest, &chain, &copy(4, "text".into()));

    let made_up = Log { head: LogHead { seq: 3, hash: [1; 32] }, ..honest.clone() };
    let forged_place = Place { blob: [6; 16], ..place(&chain) };
    let (forged_parts, forged) = write_all(&forged_place, core::slice::from_ref(&made_up), &State::default());
    let mut forged_log = made_up;
    let late = append(&mut forged_log, &chain, &Body::Snapshot(forged.clone()));

    let before = chain.clone();
    let rotations = vec![rotation(Scope::Main, 1, &[device(1)])];
    let gone = revoke(2, RevokeReason::User, honest.head, rotations);
    step(&mut chain, 4 * NOW * 1000, gone, &[device(1)]).unwrap();
    assert!(before != chain);

    // The genuine one still serves, once the log has been read to its end.
    let pending = read_all(place(&chain), &parts).unwrap();
    let mut log = pending.logs()[0].clone();
    log.accept(&chain, &genuine).unwrap();
    let early = pending.confirm(&chain, &log, &genuine.header, &announcement).unwrap_err();
    assert_eq!(early, Error::NotAnnounced);
    log.accept(&chain, &last).unwrap();
    let pending = read_all(place(&chain), &parts).unwrap();
    assert!(pending.confirm(&chain, &log, &genuine.header, &announcement).is_ok());

    // The forged log is accepted at first, but cannot be brought to that end.
    let pending = read_all(forged_place, &forged_parts).unwrap();
    let mut log = pending.logs()[0].clone();
    assert_eq!(log.accept(&chain, &late), Ok(Accepted::New));
    assert!(log.accept(&chain, &last).is_err());
    let refused = pending.confirm(&chain, &log, &late.header, &forged).unwrap_err();
    assert_eq!(refused, Error::NotAnnounced);
}

/// The author, still connected, names an end of a removed device's log that the chain does not.
#[test]
fn heads_must_agree_with_the_chain() {
    let mut chain = genesis(false);
    add(&mut chain, 2 * NOW * 1000, 2, device(1)).unwrap();
    let end = LogHead { seq: 3, hash: [3; 32] };
    let gone = revoke(2, RevokeReason::User, end, vec![rotation(Scope::Main, 1, &[device(1)])]);
    let mut later = chain.clone();
    step(&mut later, 4 * NOW * 1000, gone, &[device(1)]).unwrap();
    let confirm = |covered: Log| {
        let (parts, announcement) = write_all(&place(&chain), &[covered], &State::default());
        let mut log = Log::new(id(1));
        let envelope = append(&mut log, &chain, &Body::Snapshot(announcement.clone()));
        let pending = read_all(place(&chain), &parts).unwrap();
        pending.confirm(&later, &log, &envelope.header, &announcement).map(|_| ())
    };
    let covered =
        |device, seq, hash, chain_seq| Log { device, head: LogHead { seq, hash: [hash; 32] }, chain_seq };
    assert_eq!(confirm(covered(id(2), 3, 3, 1)), Ok(()));
    assert_eq!(confirm(covered(id(2), 2, 8, 1)), Ok(()));
    assert_eq!(confirm(covered(id(2), 3, 4, 1)), Err(Error::Outdated));
    assert_eq!(confirm(covered(id(2), 4, 4, 1)), Err(Error::Outdated));
    assert_eq!(confirm(covered(id(5), 1, 1, 1)), Err(Error::NeedChain));
    assert_eq!(confirm(covered(id(2), 1, 1, 9)), Err(Error::NeedChain));
    // It names more of its author's log than there was when it was announced.
    assert_eq!(confirm(covered(id(1), 1, 1, 0)), Err(Error::NotAnnounced));
}

#[test]
fn a_snapshot_comes_before_its_announcement() {
    let chain = genesis(false);
    let mut log = Log::new(id(1));
    let first = append(&mut log, &chain, &copy(1, "text".into()));
    let covered = Log { head: LogHead { seq: 2, hash: [2; 32] }, ..log.clone() };
    for (covered, expected) in [(log.clone(), None), (covered, Some(Error::NotAnnounced))] {
        let (parts, announcement) = write_all(&place(&chain), &[covered], &State::default());
        let mut log = Log::new(id(1));
        log.accept(&chain, &first).unwrap();
        let envelope = append(&mut log, &chain, &Body::Snapshot(announcement.clone()));
        let pending = read_all(place(&chain), &parts).unwrap();
        let result = pending.confirm(&chain, &log, &envelope.header, &announcement);
        assert_eq!(result.err(), expected);
    }
}

/// Device 2 leaves, and only then others learn where its log has ended.
#[test]
fn what_never_counted_does_not_go_on_in_snapshots() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    let before = chain.clone();
    let mut theirs = Log::new(id(2));
    append(&mut theirs, &chain, &copy(1, "text".into()));
    let end = theirs.head;
    append(&mut theirs, &chain, &copy(2, "text".into()));
    let gone = revoke(2, RevokeReason::SessionEnded, end, vec![rotation(Scope::Main, 1, &[device(1)])]);
    step(&mut chain, START, gone, &[device(1)]).unwrap();
    let ended = [Log { head: end, ..theirs.clone() }];
    let try_write = |logs: &[Log], state: &State| {
        write(&place(&chain), &SECRET, &chain, logs, state, Terms::default(), &mut |_| ()).map(|_| ())
    };
    let bomb = |author: u8| {
        let later = NOW + 30 * AHEAD;
        let mut state = State::default();
        let erase = EraseMessages { peer: PEER, ids: vec![], until: Some(later as u32) };
        state.apply(id(author), Body::EraseMessages(erase), later);
        (state, later)
    };
    let clean = State::default();
    assert_eq!(try_write(&ended, &clean), Ok(()));
    assert_eq!(try_write(&[theirs.clone()], &clean), Err(Error::Rebuild));
    assert_eq!(try_write(&ended, &bomb(2).0), Err(Error::Rebuild));
    assert_eq!(try_write(&ended, &bomb(1).0), Ok(()));

    // Written before that was known, by device `n`.
    let confirm = |n: u8, covered: &[Log], state: &State, now: u64| {
        let (parts, announcement) = write_all(&place(&chain), covered, state);
        let mut log = if n == 2 { ended[0].clone() } else { Log::new(id(n)) };
        let envelope = append(&mut log, &before, &Body::Snapshot(announcement.clone()));
        let mut opening = Opening::new(place(&chain), &SECRET, now);
        opening.add(&parts[0], true)?;
        let mut chain = before.clone();
        let gone = revoke(
            2,
            RevokeReason::SessionEnded,
            if n == 2 { log.head } else { end },
            vec![rotation(Scope::Main, 1, &[device(1)])],
        );
        step(&mut chain, START, gone, &[device(1)]).unwrap();
        opening.finish()?.confirm(&chain, &log, &envelope.header, &announcement).map(|_| ())
    };
    let (late, later) = bomb(2);
    assert_eq!(confirm(1, &ended, &clean, NOW), Ok(()));
    assert_eq!(confirm(1, &[theirs], &clean, NOW), Err(Error::Outdated));
    assert_eq!(confirm(1, &ended, &late, later), Err(Error::Outdated));
    assert_eq!(confirm(1, &ended, &late, NOW), Err(Error::Malformed)); // nobody can have merged it yet
    // Its own snapshot says that the record was of another device.
    assert_eq!(confirm(2, &ended, &bomb(1).0, later), Err(Error::Outdated));
    assert_eq!(confirm(2, &ended, &clean, later), Ok(()));
}

/// The writer has an older version than the reader, or a newer one.
#[test]
fn snapshots_between_versions() {
    let chain = genesis(false);
    let here = place(&chain);
    let mut state = State::default();
    state.keep(id(1), encode(USER, &copy(1, "text".into())));
    let (parts, announcement) = write_all(&here, &[], &state);
    let mut log = Log::new(id(1));
    let envelope = append(&mut log, &chain, &Body::Snapshot(announcement.clone()));
    let pending = read_all(here, &parts).unwrap();
    let read = pending.confirm(&chain, &log, &envelope.header, &announcement).unwrap();
    assert!(read.item(&key(1)).is_some());

    // What the first version did not know goes in as a record, which that version keeps. The rest is as it was.
    let mut state = State::default();
    let (new, old) = (SettingKey::Saving(Saving::MediaSkipPrivate), SettingKey::Saving(Saving::Icons));
    for (key, value) in [(&new, 63), (&old, 1)] {
        let change = state.change(id(1), key.clone(), Value::Number(value), NOW * 1000);
        state.apply(id(1), Body::Change(change), NOW);
    }
    let (parts, announcement) = write_all(&here, &[], &state);
    let mut log = Log::new(id(1));
    let envelope = append(&mut log, &chain, &Body::Snapshot(announcement.clone()));
    let pending = read_all(here, &parts).unwrap();
    assert!(pending.state.has_unknown() && pending.state.setting(&new).is_none());
    assert_eq!(pending.state.setting(&old), Some(&Value::Number(1)));
    let read = pending.confirm(&chain, &log, &envelope.header, &announcement).unwrap();
    assert!(!read.has_unknown() && read.setting(&new) == Some(&Value::Number(63)));

    let mut parts = Vec::new();
    let mut packer = Packer {
        key: snapshot_key(&SECRET, here.scope, here.epoch, &here.blob),
        context: here.context(),
        out: &mut |part| parts.push(part),
        index: 0,
        digest: Digest::default(),
        entries: 0,
        bytes: Vec::new(),
    };
    packer.add(&Vec::<Covered>::new()).unwrap();
    packer.add(&vec![99u32, 1]).unwrap(); // an entry of kind 99
    packer.flush(true).unwrap();
    assert_eq!(read_all(here, &parts).unwrap_err(), Error::Unknown);
}

/// Device 2 has read the log past records of `Sensitive` when it joins that scope.
#[test]
fn a_scope_joined_later_is_read_from_its_snapshot() {
    let chain = genesis(false);
    let sealed = |log: &mut Log, scope: Scope, body: &Body| {
        let header = log.next(&chain, scope).unwrap();
        let key = scope_key(&SECRET, scope, 0, Purpose::Record);
        let nonce = [header.log_seq as u8; 24];
        let envelope = Envelope::seal(header, &key, nonce, &[1; 32], &encode(USER, body)).unwrap();
        log.accept(&chain, &envelope).unwrap();
        envelope
    };
    let (mut log, mut state, mut envelopes) = (Log::new(id(1)), State::default(), Vec::new());
    let sensitive = Place { scope: Scope::Sensitive, ..place(&chain) };
    let mut snapshot = None;
    for n in 1..=8 {
        let scope = if n % 2 == 0 { Scope::Sensitive } else { Scope::Main };
        envelopes.push(sealed(&mut log, scope, &copy(n, "text".into())));
        if scope == Scope::Sensitive {
            state.apply(id(1), copy(n, "text".into()), NOW);
        }
        if n == 4 {
            snapshot = Some(write_all(&sensitive, core::slice::from_ref(&log), &state));
            let announcement = Body::Snapshot(snapshot.as_ref().unwrap().1.clone());
            envelopes.push(sealed(&mut log, Scope::Sensitive, &announcement));
        }
    }
    let (parts, announcement) = snapshot.unwrap();
    let pending = read_all(sensitive, &parts).unwrap();
    // From its own logs it would miss all of them.
    assert_eq!(start(&[log.clone()], &[pending.logs()]).unwrap(), [log.clone()]);
    let mut own = start(&[], &[pending.logs()]).unwrap().remove(0);
    assert_eq!(own.head.seq, 4);
    let mut kept = Vec::new();
    let mut announced = None;
    for envelope in &envelopes {
        if own.accept(&chain, envelope).unwrap() == Accepted::Known || envelope.header.scope != Scope::Sensitive {
            continue;
        }
        let key = scope_key(&SECRET, Scope::Sensitive, 0, Purpose::Record);
        match read_record(USER, &envelope.open(&key).unwrap()).unwrap() {
            Body::Snapshot(_) => announced = Some(envelope.header.clone()),
            body => kept.push(body),
        }
    }
    let mut read = pending.confirm(&chain, &own, &announced.unwrap(), &announcement).unwrap();
    kept.into_iter().for_each(|body| {
        read.apply(id(1), body, NOW);
    });
    assert!(own == log && read == state);
}

#[test]
fn where_to_read_on() {
    let log = |device, seq| Log { device: id(device), head: LogHead { seq, hash: [seq as u8; 32] }, chain_seq: 0 };
    let main = [log(1, 10), log(2, 20), log(3, 30)];
    let sensitive = [log(1, 15), log(2, 5)];
    let seqs = |own: &[Log], snapshots: &[&[Log]]| {
        let logs = start(own, snapshots).unwrap();
        logs.iter().map(|log| (log.device[0], log.head.seq)).collect::<Vec<_>>()
    };
    assert_eq!(seqs(&[], &[&main]), [(1, 10), (2, 20), (3, 30)]);
    // Device 3 is unknown to the second: from the beginning.
    assert_eq!(seqs(&[], &[&main, &sensitive]), [(1, 10), (2, 5)]);
    // Returning after a long absence: nothing is read twice, nor skipped.
    assert_eq!(seqs(&[log(1, 12), log(2, 1), log(3, 2)], &[&main, &sensitive]), [(1, 12), (2, 5), (3, 2)]);
    assert_eq!(seqs(&[log(1, 12)], &[]), [(1, 12)]);
    let other = [Log { head: LogHead { seq: 10, hash: [0; 32] }, ..log(1, 10) }];
    assert_eq!(start(&[], &[&main, &other]), Err(Error::Fork));
    assert_eq!(start(&other, &[&main]), Err(Error::Fork));
}

/// Prints how a large history does: `cargo test --release -- --ignored --nocapture measure`.
#[test]
#[ignore = "a measurement"]
fn measure() {
    let chain = genesis(false);
    let mut state = State::default();
    let started = std::time::Instant::now();
    for n in 1..=200_000 {
        state.apply(id(1), copy(n, "a message of an ordinary length, give or take".repeat(3)), NOW);
    }
    let erase = |ids| Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None });
    let ids = (300_000..1_300_000).map(|id| MsgId { date: 1, id }).collect();
    state.apply(id(1), erase(ids), NOW);
    let applied = started.elapsed();
    let started = std::time::Instant::now();
    let (parts, _) = write_all(&place(&chain), &[], &state);
    let written = started.elapsed();
    let started = std::time::Instant::now();
    let read = read_all(place(&chain), &parts).unwrap();
    let bytes: usize = parts.iter().map(Vec::len).sum();
    std::println!("apply {applied:?}, write {written:?}, read {:?}, {bytes} bytes", started.elapsed());
    assert!(read.state == state);
}
