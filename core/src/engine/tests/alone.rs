//! One device that says what is not so: the others go on, and it can be disconnected.

use super::world::*;
use super::*;
use crate::api::{Position, Snapshot};
use crate::chain::{self, Link, LogHead, Party, RevokeReason};
use crate::crypto::{ed25519_public, open_secret, seal_secret, x25519_public};
use crate::engine::Error;
use crate::envelope::Header;
use crate::record::{self, *};

const KEEP: [SettingKey; 2] =
    [SettingKey::Server(record::Server::KeepCopies), SettingKey::Server(record::Server::KeepMedia)];

fn device(world: &World, who: usize) -> Id {
    world.phones[who].engine.id()
}

fn revoke(world: &World, who: usize, since: Option<u64>) -> Command {
    Command::Revoke(Revoke { device: device(world, who), ended: false, since })
}

fn has_left(world: &World, who: usize) -> bool {
    let chain = world.server.chain.as_ref().unwrap();
    chain.devices().iter().any(|d| d.keys.id == device(world, who) && d.left.is_some())
}

fn copies(world: &World, who: usize) -> Vec<u32> {
    world.phones[who].view.shown.copies.keys().map(|(_, key)| key.id).collect()
}

fn set(world: &mut World, who: usize, key: &SettingKey, days: u32) {
    world.phones[who].view.settings.insert(key.clone(), Value::Number(days));
    world.must(who, Command::Set(Setting { key: key.clone(), value: Value::Number(days) }));
}

fn erase(ids: &[u32], until: Option<u32>) -> Body {
    Body::EraseMessages(EraseMessages { peer: PEER, ids: ids.iter().copied().map(at).collect(), until })
}

/// Three devices, old enough to disconnect others.
fn three(world: &mut World) -> [usize; 3] {
    let a = world.first();
    let all = [a, world.connect(a), world.connect(a)];
    world.pass(25 * HOUR);
    all
}

fn report(world: &mut World, who: usize, at: u64, reached: Vec<Reached>) {
    let report = Report { at: (at / 1000) as u32, understands: UNDERSTANDS, reached, held: vec![] };
    let now = world.now;
    world.phones[who].engine.write(now, Scope::Main, Body::Report(report));
    world.settle();
}

fn random() -> Vec<u8> {
    (0..RANDOM).map(|n| (n % 251) as u8 + 1).collect()
}

fn head(world: &World, who: usize) -> LogHead {
    world.server.logs[&device(world, who)].log.head
}

// ---------------------------------------------------------------- stopping

#[test]
fn a_report_stops_nobody() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let (log, by) = (device(&world, a), device(&world, c));
    let now = world.now;
    let seq = head(&world, a).seq;
    report(&mut world, c, now, vec![Reached { device: log, seq, hash: [1; 32] }]);
    for who in [a, b] {
        assert_eq!(world.phones[who].engine.meta.stop, None);
        assert!(world.warnings(who).contains(&Warning::Contradicts(Contradiction { log, by })));
    }
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    assert!(has_left(&world, c));
    world.check(&[a, b]);
}

/// The server really shows something else. What this device has read is not lost, and whoever is to go goes.
#[test]
fn a_stop_does_not_keep_a_device_connected() {
    for waits in [false, true] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        world.copy(c, 1, "words");
        world.settle();
        if waits {
            world.phones[a].online = false;
            let command = revoke(&world, c, None);
            world.must(a, command);
        }
        world.server.logs.get_mut(&device(&world, c)).unwrap().hashes.last_mut().unwrap()[0] ^= 1;
        let log = device(&world, c);
        world.phones[a].online = true;
        world.must(a, Command::Listen(true));
        world.settle();
        if !waits {
            assert_eq!(world.phones[a].engine.meta.stop, Some(Stop::LogFork(log)));
            assert_eq!(world.command(a, Command::Usage(())), Err(Error::State));
            let command = revoke(&world, c, None);
            world.must(a, command);
            world.settle();
        }
        assert!(has_left(&world, c), "{waits}");
        assert_eq!(world.phones[a].engine.meta.stop, None);
        // The others have seen the same, and go on when they are told to.
        assert_eq!(world.phones[b].engine.meta.stop, (!waits).then_some(Stop::LogFork(log)));
        world.must(b, Command::Resume(()));
        world.copy(b, 2, "words");
        world.settle();
        assert_eq!(world.phones[b].engine.meta.stop, None);
        assert!(copies(&world, a).contains(&2) && !world.phones[b].engine.must_rebuild());
    }
}

/// The server shows more of the log than has been read here, and it is another one. What was made of the first is made
/// anew.
#[test]
fn a_log_that_is_another_one() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(c, 1, "words");
    world.settle();
    world.phones[a].online = false;
    let (log, now) = (device(&world, c), world.now);
    let engine = &mut world.phones[a].engine;
    engine.logs.get_mut(&log).unwrap().log.head.hash[0] ^= 1;
    engine.states[0].apply(log, copy(50, (now / 1000) as u32, "of the other log"), now / 1000);
    world.copy(c, 2, "words");
    world.settle();
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    assert_eq!(world.phones[a].engine.meta.stop, Some(Stop::LogFork(log)));
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    assert!(has_left(&world, c));
    assert_eq!(copies(&world, a), [1, 2]);
    assert!(world.phones[a].engine.meta.forked.is_empty());
    world.check(&[a, b]);
}

/// Only a device itself can leave, also when it cannot read any more.
#[test]
fn leaving_after_a_stop() {
    let mut world = World::new();
    let [a, _, c] = three(&mut world);
    world.server.logs.get_mut(&device(&world, c)).unwrap().hashes.last_mut().unwrap()[0] ^= 1;
    world.must(a, Command::Listen(true));
    world.settle();
    assert!(world.phones[a].engine.meta.stop.is_some());
    world.must(a, Command::Leave(()));
    world.settle();
    assert_eq!(world.phones[a].engine.meta.stop, Some(Stop::Left(())));
    assert!(has_left(&world, a));
}

/// A snapshot that names other logs than there are is no good, whatever it says: also of the log of whoever reads it.
#[test]
fn a_snapshot_names_ends_that_are_none() {
    for (of, hash, more) in [(0, 1, 0), (0, 0, 5), (3, 1, 5), (3, 0, 5)] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        world.copy(a, 1, "words");
        let d = world.connect(a);
        world.copy(d, 2, "words");
        world.settle();
        let of = device(&world, [a, b, c, d][of]);
        world.phones[d].online = false;
        // `c` writes one of what it says it has read.
        let now = world.now;
        let random = random();
        let mut at = Moment { now, random: Random { left: &random, short: false } };
        let engine = &mut world.phones[c].engine;
        let true_logs = engine.logs.clone();
        let log = &mut engine.logs.get_mut(&of).unwrap().log;
        (log.head.hash[0], log.head.seq) = (log.head.hash[0] ^ hash, log.head.seq + more);
        let mut writing = engine.write_snapshot(&mut at, Scope::Main).unwrap();
        engine.logs = true_logs;
        writing.covers = engine.read_so_far();
        engine.writing.push(writing);
        world.must(c, Command::Tick(()));
        world.settle_for(MINUTE);
        let covers = |log: (&Id, &super::server::ServerLog)| Position { device: *log.0, seq: log.1.log.head.seq };
        let covers: Vec<Position> = world.server.logs.iter().map(covers).collect();
        let blob = world.server.blobs.iter().find(|(_, blob)| blob.key.is_none()).map(|(id, _)| *id).unwrap();
        let by = device(&world, c);
        world.server.snapshots = vec![Snapshot { scope: Scope::Main, device: by, blob, covers }];
        // Whoever begins from it, and whoever has been away.
        world.phones[d].online = true;
        world.phones[d].engine.starting = Some(snapshots::Starting::default());
        world.must(d, Command::Listen(true));
        world.settle();
        assert_eq!(world.phones[d].engine.meta.stop, None);
        assert!(world.warnings(d).contains(&Warning::NoSnapshot(Scope::Main)));
        // The next one is good.
        world.server.snapshots.clear();
        world.phones[d].engine.starting = None;
        world.pass(2 * HOUR);
        world.copy(a, 3, "words");
        world.settle();
        assert_eq!(copies(&world, d), [1, 2, 3]);
    }
}

/// A new secret that one device did not get.
#[test]
fn a_device_is_left_out() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let d = world.connect(a);
    // `c` begins an epoch and gives `b` something else.
    let engine = &world.phones[c].engine;
    let (chain, me) = (engine.chain.as_ref().unwrap(), engine.me.as_ref().unwrap());
    let random = random();
    let mut random = Random { left: &random, short: false };
    let mut rotation = engine.new_epoch(&mut random, Scope::Main, None).unwrap();
    let left_out = Party::Device(device(&world, b));
    rotation.sealed.iter_mut().find(|(party, _)| *party == left_out).unwrap().1[40] ^= 1;
    let link = chain.next(world.now, chain::Body::Rotate { rotations: vec![rotation] });
    let link = link.sign(&[(Party::Device(me.device), &me.sign)]);
    world.phones[c].engine.meta.link = Some(link);
    world.must(c, Command::Listen(true));
    world.settle();
    world.copy(a, 1, "words");
    world.copy(b, 2, "words");
    world.settle();
    assert_eq!(world.phones[b].engine.meta.stop, None);
    assert!(world.warnings(b).contains(&Warning::LeftOut(vec![device(&world, c)])));
    assert!(world.phones[b].engine.has_holes());
    assert_eq!((copies(&world, a), copies(&world, b)), (vec![1], vec![2]));
    // It can disconnect whoever has done that, and is there again.
    let command = revoke(&world, c, None);
    world.must(b, command);
    world.settle();
    assert_eq!((copies(&world, a), copies(&world, b)), (vec![1, 2], vec![2]));
    // It writes no snapshots until it has got the rest from one of the others.
    for id in 100..170 {
        world.copy(b, id, "words");
    }
    world.settle();
    assert!(
        !copies(&world, b).contains(&1) || world.server.snapshots.iter().all(|s| s.device != device(&world, b))
    );
    world.pass(2 * DAY);
    assert!(copies(&world, b).contains(&1));
    assert!(!world.phones[b].engine.has_holes());
    world.check(&[a, b, d]);
}

/// Nobody can end a log where it never was, so nobody waits for that.
#[test]
fn a_removal_names_an_end_that_is_none() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(b, 1, "words");
    world.settle();
    let target = device(&world, b);
    let engine = &mut world.phones[c].engine;
    engine.meta.revoke.push(Revoke { device: target, ended: false, since: None });
    let (chain, me) = (engine.chain.as_ref().unwrap(), engine.me.as_ref().unwrap());
    let random = random();
    let mut random = Random { left: &random, short: false };
    let rotations = vec![engine.new_epoch(&mut random, Scope::Main, Some(&target)).unwrap()];
    let log = LogHead { hash: [3; 32], ..world.server.logs[&target].log.head };
    let body = chain::Body::Revoke { target, reason: RevokeReason::User, since: None, log, rotations };
    let link = chain.next(world.now, body).sign(&[(Party::Device(me.device), &me.sign)]);
    assert!(Link::read(&link).is_ok());
    world.phones[c].engine.meta.link = Some(link);
    world.must(c, Command::Listen(true));
    world.settle();
    assert!(has_left(&world, b));
    world.pass(2 * DAY);
    let calls = world.server.calls.get("link").copied();
    world.copy(a, 2, "words");
    world.settle_for(MINUTE);
    assert!(copies(&world, c).contains(&2), "at once, not after a pause");
    assert_eq!((world.phones[a].engine.meta.stop.clone(), calls), (None, world.server.calls.get("link").copied()));
    assert!(!world.warnings(a).iter().any(|warning| matches!(warning, Warning::Withheld(_))));
}

/// Where the log of a stolen device is to end is only taken from others if the log has been there.
#[test]
fn a_position_that_is_none() {
    for known in [true, false] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        for id in 1..6 {
            world.copy(c, id, "words");
            world.pass(10 * MINUTE);
        }
        let (since, right) = (world.now, head(&world, c));
        world.pass(10 * MINUTE);
        for id in 6..9 {
            world.copy(c, id, "made up");
        }
        world.settle();
        let log = device(&world, c);
        report(&mut world, b, since - MINUTE, vec![Reached { device: log, seq: right.seq + 1, hash: [1; 32] }]);
        if !known {
            world.phones[a].engine.marks.clear();
            world.phones[a].engine.states[0].touch(BTreeSet::new());
        }
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.settle();
        assert!(has_left(&world, c));
        let chain = world.server.chain.as_ref().unwrap();
        let end = chain.devices().iter().find(|d| d.keys.id == log).unwrap().left.as_ref().unwrap().log;
        assert!(end.hash != [1; 32]);
        if known {
            assert_eq!(end, right);
            assert_eq!(copies(&world, a), [1, 2, 3, 4, 5]);
        }
        assert_eq!(world.phones[a].engine.meta.stop, None);
        world.check(&[a, b]);
    }
}

/// Of the time before it was connected a device knows nothing.
#[test]
fn a_witness_that_was_not_there() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "words");
    world.pass(HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    let d = world.connect(c);
    world.record(c, Scope::Main, erase(&[1], None));
    world.settle();
    let LogHead { seq, hash } = head(&world, c);
    let log = device(&world, c);
    report(&mut world, d, since - DAY, vec![Reached { device: log, seq, hash }]);
    for who in [c, d] {
        let command = revoke(&world, who, Some(since));
        world.must(a, command);
        world.settle();
    }
    assert!(has_left(&world, c) && has_left(&world, d));
    assert_eq!((copies(&world, a), copies(&world, b)), (vec![1], vec![1]));
    world.check(&[a, b]);
}

// ---------------------------------------------------------------- what cannot be undone

/// A shorter term waits as long as an erasure, a longer one counts at once.
#[test]
fn a_shorter_term_waits() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    for id in 1..4 {
        world.copy(a, id, "photo");
        world.upload(a, Target::Copy(key(id)), vec![id as u8; 50], false);
    }
    world.pass(10 * DAY);
    let since = world.now;
    world.pass(20 * MINUTE);
    KEEP.iter().for_each(|key| set(&mut world, c, key, 1));
    world.pass(6 * DAY);
    let files = |world: &World| world.server.blobs.values().filter(|blob| blob.key.is_some()).count();
    assert_eq!(files(&world), 3);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.pass(9 * DAY);
    assert_eq!(files(&world), 3);
    world.check(&[a, b]);

    // The user means it, on whichever device.
    set(&mut world, b, &KEEP[1], 1);
    world.pass(6 * DAY);
    set(&mut world, a, &KEEP[1], 0);
    world.pass(3 * DAY);
    assert_eq!(files(&world), 3, "taken back in time");
    set(&mut world, b, &KEEP[1], 1);
    world.pass(6 * DAY);
    assert_eq!(files(&world), 3);
    world.pass(3 * DAY);
    assert_eq!(files(&world), 0);
}

/// The change that made a term longer does not count any more: the devices that have seen it make it again, once, and the
/// shorter one from before counts only if somebody sets it.
#[test]
fn a_term_does_not_fall_back() {
    // The terms of the untrusted device before and after it ends the log of the other one.
    let cases: [[&[u32]; 2]; 5] = [[&[], &[]], [&[1], &[]], [&[], &[1]], [&[500], &[1]], [&[0], &[2, 1]]];
    for [first, then] in cases {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let old = world.connect(a);
        set(&mut world, a, &KEEP[1], 30);
        world.pass(HOUR);
        set(&mut world, old, &KEEP[1], 400);
        photo_of(&mut world, a, 1);
        world.pass(60 * DAY);
        let files = |world: &World| world.server.blobs.values().filter(|blob| blob.key.is_some()).count();
        let since = world.now;
        world.pass(20 * MINUTE);
        for days in first {
            set(&mut world, c, &KEEP[1], *days);
            world.pass(HOUR);
        }
        let command = revoke(&world, old, None);
        world.must(c, command);
        world.settle();
        let log = end_log(device(&world, old), LogHead::default());
        sign(&mut world, c, log);
        for days in then {
            // It has made the longer one again as well, and changes that now.
            world.pass(HOUR);
            set(&mut world, c, &KEEP[1], *days);
        }
        world.pass(DAY);
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.pass(HOUR);
        world.restart(b);
        world.pass(40 * DAY);
        assert_eq!(world.phones[b].view.settings[&KEEP[1]], Value::Number(400), "{first:?} {then:?}");
        assert_eq!(files(&world), 1, "{first:?} {then:?}");
        // The user means it.
        set(&mut world, b, &KEEP[1], 30);
        world.pass(6 * DAY);
        assert_eq!(files(&world), 1, "{first:?} {then:?}");
        world.pass(3 * DAY);
        assert_eq!(files(&world), 0, "{first:?} {then:?}");
        world.check(&[a, b]);
    }
}

/// The user has made a term shorter: what is taken back later does not make it longer again.
#[test]
fn a_term_stays_as_short_as_the_user_wants() {
    for goes in [false, true] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let old = world.connect(a);
        let first = if goes { old } else { a };
        set(&mut world, first, &KEEP[1], 400);
        photo_of(&mut world, a, 1);
        world.pass(60 * DAY);
        set(&mut world, a, &KEEP[1], 30);
        world.pass(HOUR);
        let since = world.now;
        world.pass(20 * MINUTE);
        set(&mut world, c, &KEEP[1], 1);
        if goes {
            take_back(&mut world, c, old, LogHead::default());
        }
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.settle();
        for who in [a, b] {
            let terms =
                |world: &World| world.phones[who].engine.meta.allowed.iter().map(|a| a.days).collect::<Vec<_>>();
            assert_eq!(terms(&world), [30], "{goes}");
            world.check_rows(who);
        }
        world.pass(9 * DAY);
        assert!(!fetch(&mut world, a), "{goes}");
        world.check(&[a, b]);
    }
}

/// A longer term that the untrusted device itself has set over a shorter one stays, because nobody can tell whose it was:
/// that keeps too much, and the client shows it. When the user sets the shorter one again it counts.
#[test]
fn a_longer_term_of_an_untrusted_device() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    set(&mut world, a, &KEEP[1], 30);
    photo_of(&mut world, a, 1);
    world.pass(40 * DAY);
    let since = world.now;
    world.pass(20 * MINUTE);
    set(&mut world, c, &KEEP[1], 400);
    world.settle();
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    for who in [a, b] {
        assert_eq!(world.phones[who].view.settings[&KEEP[1]], Value::Number(400));
    }
    set(&mut world, a, &KEEP[1], 30);
    world.pass(9 * DAY);
    for who in [a, b] {
        assert_eq!(world.phones[who].view.settings[&KEEP[1]], Value::Number(30));
    }
    assert!(!fetch(&mut world, a));
    world.check(&[a, b]);
}

/// Nor when it has been made shorter on a device that is off, or while one is off that has seen the longer term.
#[test]
fn a_shorter_term_that_comes_late() {
    for (late, early) in [(0, 1), (1, 0)] {
        let mut world = World::new();
        let phones = three(&mut world);
        let ([late, early], c) = ([phones[late], phones[early]], phones[2]);
        let old = world.connect(phones[0]);
        set(&mut world, late, &KEEP[1], 30);
        world.pass(HOUR);
        set(&mut world, old, &KEEP[1], 400);
        world.pass(HOUR);
        let made = world.state(early, Scope::Main).changed(&KEEP[1]);
        let since = world.now;
        world.pass(20 * MINUTE);
        take_back(&mut world, c, old, LogHead::default());
        world.phones[late].online = false;
        let command = revoke(&world, c, Some(since));
        world.must(early, command);
        world.settle();
        assert_eq!(world.phones[early].view.settings[&KEEP[1]], Value::Number(400));
        assert_eq!(world.state(early, Scope::Main).changed(&KEEP[1]), made);
        set(&mut world, late, &KEEP[1], 20);
        world.pass(HOUR);
        world.phones[late].online = true;
        world.must(late, Command::Listen(true));
        world.pass(DAY);
        for who in [late, early] {
            assert_eq!(world.phones[who].view.settings[&KEEP[1]], Value::Number(20));
        }
        world.check(&[late, early]);
    }
}

/// Two that make the longer term again at once do not go on answering each other.
#[test]
fn a_term_made_again_by_two() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let old = world.connect(a);
    set(&mut world, a, &KEEP[1], 30);
    world.pass(HOUR);
    set(&mut world, old, &KEEP[1], 400);
    world.pass(HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    take_back(&mut world, c, old, LogHead::default());
    // Neither hears of the other before it has made its own.
    let command = revoke(&world, c, Some(since));
    world.phones[b].online = false;
    world.must(a, command);
    world.settle();
    let made = |world: &World, who: usize| {
        let queued = world.phones[who].engine.queue.values().filter(|q| matches!(q.body, Body::Change(_))).count();
        (world.phones[who].engine.logs[&device(world, who)].log.head.seq, queued)
    };
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    let before = [made(&world, a), made(&world, b)];
    world.pass(10 * MINUTE);
    world.settle();
    assert_eq!([made(&world, a), made(&world, b)], before);
    for who in [a, b] {
        assert_eq!(world.phones[who].view.settings[&KEEP[1]], Value::Number(400));
        let stamps: BTreeSet<_> =
            world.state(who, Scope::Main).changes_of(&KEEP[1]).map(|(_, change)| change.0).collect();
        assert_eq!(stamps.len(), 1, "the date it had");
    }
    world.check(&[a, b]);
}

/// To a device that was off, or is connected later, the longer term says how long things are kept, though the change that
/// brought it does not count any more.
#[test]
fn who_has_not_heard_of_the_longer_term() {
    for new in [false, true] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let old = world.connect(a);
        set(&mut world, a, &KEEP[1], 30);
        world.pass(8 * DAY);
        world.phones[b].online = new;
        set(&mut world, old, &KEEP[1], 400);
        photo_of(&mut world, a, 1);
        world.pass(60 * DAY);
        let since = world.now;
        world.pass(20 * MINUTE);
        take_back(&mut world, c, old, LogHead::default());
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.pass(HOUR);
        let who = if new { world.connect(a) } else { b };
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(20 * DAY);
        assert!(fetch(&mut world, who), "{new}");
        world.check(&[a, b]);
    }
}

/// A device that was off when a term became longer hears of it and does what is due that day in one call.
#[test]
fn a_longer_term_counts_at_once() {
    for (key, page) in [(0, 7), (0, 1000), (1, 7), (1, 1000)] {
        let mut world = World::new();
        world.server.page = page;
        let [a, b, _] = three(&mut world);
        set(&mut world, a, &KEEP[key], 30);
        world.pass(10 * DAY);
        photo_of(&mut world, a, 1);
        world.phones[b].online = false;
        world.pass(20 * DAY);
        set(&mut world, a, &KEEP[key], 400);
        world.pass(40 * DAY);
        // A snapshot is due as well.
        let now = world.now;
        world.phones[b].engine.fresh(now, Scope::Main).records = 1000;
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(20 * DAY);
        let d = world.connect(a);
        assert_eq!(copies(&world, d), [1], "{key} {page}");
        assert!(fetch(&mut world, d), "{key} {page}");
        world.check(&[a, b, d]);
    }
}

/// Nor is anything left out of a snapshot before.
#[test]
fn snapshots_before_a_term_counts() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    (1..4).for_each(|id| world.copy(a, id, "words"));
    world.pass(10 * DAY);
    set(&mut world, c, &KEEP[0], 1);
    world.settle();
    (100..170).for_each(|id| world.copy(b, id, "words"));
    world.settle();
    assert!(!world.server.snapshots.is_empty());
    world.server.compact();
    let d = world.connect(a);
    assert!([1, 2, 3].iter().all(|id| copies(&world, d).contains(id)));
    world.check(&[a, b, c, d]);
}

/// The server has deleted what came after the only snapshot that is left.
#[test]
fn a_snapshot_that_leads_nowhere() {
    for anew in [false, true] {
        let mut world = World::new();
        let [a, b, _] = three(&mut world);
        (100..170).for_each(|id| world.copy(b, id, "words"));
        world.settle();
        (1..4).for_each(|id| world.copy(b, id, "words"));
        world.settle();
        assert_eq!(world.server.snapshots.len(), 1);
        for log in world.server.logs.values_mut() {
            let last = log.log.head.seq;
            log.envelopes.retain(|seq, _| *seq >= last);
        }
        let before = world.calls;
        let who = if anew { a } else { world.connect(a) };
        if anew {
            world.restart(a);
            world.phones[a].engine.begin_anew();
            world.must(a, Command::Listen(true));
        }
        world.pass(DAY);
        assert!(world.calls - before < 1500, "{anew} {}", world.calls - before);
        assert!(world.warnings(who).contains(&Warning::NoSnapshot(Scope::Main)));
    }
}

/// Another upload for the same message makes the first one superfluous, if it stays.
#[test]
fn a_superfluous_file_waits() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "photo");
    world.upload(a, Target::Copy(key(1)), vec![1; 50], false);
    world.settle();
    let since = world.now;
    world.pass(10 * MINUTE);
    let first = *world.server.blobs.keys().next().unwrap();
    for blob in [[0; 16], [0xff; 16]] {
        let file = File { target: Target::Copy(key(1)), blob, size: 50, content: [9; 32] };
        let (now, stored) = (world.now, world.server.blobs[&first].clone());
        world.server.blobs.insert(blob, stored);
        world.phones[c].engine.write(now, Scope::Main, Body::File(file));
    }
    world.pass(6 * DAY);
    assert_eq!(world.server.blobs.len(), 3);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    let (file, stored) = world.state(b, Scope::Main).file_of(&Target::Copy(key(1))).unwrap();
    assert_eq!((file.blob, stored), (first, true));
    world.pass(9 * DAY);
    assert!(world.server.blobs.contains_key(&first));
}

/// A record that waits is not erased in the name of this device because another one has erased all until now.
#[test]
fn an_erasure_keeps_its_author() {
    for taken_back in [true, false] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        world.phones[b].online = false;
        let since = world.now;
        world.pass(20 * MINUTE);
        world.restart(b);
        world.copy(b, 1, "words");
        world.copy(b, 2, "words");
        world.record(b, Scope::Main, version(2, 1_700_000_100, (world.now / 1000) as u32));
        world.pass(MINUTE);
        let until = Some((world.now / 1000) as u32);
        world.record(c, Scope::Main, erase(&[], until));
        world.settle();
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.settle();
        assert_eq!(world.phones[b].view.hidden.copies.len(), 2);
        assert_eq!(world.phones[b].engine.unsent(), 0);
        if taken_back {
            let command = revoke(&world, c, Some(since));
            world.must(a, command);
            world.settle();
        } else {
            // A snapshot would tell some of them that it is erased, and others not.
            (100..170).for_each(|id| world.copy(b, id, "words"));
            world.settle();
            let by = device(&world, b);
            assert!(!world.server.snapshots.is_empty() && world.server.snapshots.iter().all(|s| s.device != by));
        }
        world.pass(9 * DAY);
        let expected: &[u32] = if taken_back { &[1, 2] } else { &[] };
        let waited = |who| copies(&world, who).into_iter().filter(|id| *id < 100).collect::<Vec<_>>();
        assert_eq!((&waited(a)[..], &waited(b)[..]), (expected, expected));
        assert_eq!(world.phones[a].view.shown.versions.len(), usize::from(taken_back));
        assert!(world.phones[b].engine.queue.is_empty() && world.phones[b].view.hidden == Saved::default());
        // For whoever meets one of them later the others have to know which they were.
        assert_eq!(world.state(a, Scope::Main).is_erased(&key(1)), !taken_back);
        world.check(&[a, b]);
    }
}

// ---------------------------------------------------------------- half of what was saved

fn half(world: &mut World, of: usize, keys: bool) -> usize {
    let rows = world.phones[of].rows.clone();
    let who = world.phone();
    let is_key = |kind: u8| matches!(kind, b'i' | b's' | b'k');
    world.phones[who].rows = rows.into_iter().filter(|(key, _)| is_key(key[0]) == keys).collect();
    world.restart(who);
    world.settle();
    who
}

#[test]
fn one_of_the_two_stores_is_empty() {
    let mut world = World::new();
    let [a, b, _] = three(&mut world);
    world.phones[b].online = false;
    world.copy(b, 1, "words");
    world.upload(b, Target::Copy(key(1)), vec![1; 50], false);
    world.must(b, Command::Held(vec![]));
    for keys in [true, false] {
        let who = half(&mut world, b, keys);
        let engine = &world.phones[who].engine;
        assert!(engine.me.is_none() && engine.chain.is_none() && engine.secrets.is_empty());
        assert!(world.warnings(who).contains(&Warning::NotConnected(())));
        // Only the new one is left, and it is said once.
        assert!(world.phones[who].rows.keys().all(|key| key[0] == b'm'), "{:?}", world.phones[who].rows.keys());
        world.phones[who].events.clear();
        world.restart(who);
        assert!(world.warnings(who).is_empty());
        assert!(world.pair(a, who, |code| code));
        world.check_rows(who);
        assert!(world.phones[who].engine.meta.pin.is_none() && world.phones[who].engine.chain.is_some());
    }
}

/// The keys of another installation, with rows of this one that are there before it is connected.
#[test]
fn keys_that_are_older_than_the_rest() {
    let mut world = World::new();
    let [_, b, _] = three(&mut world);
    let who = world.phone();
    world.must(who, Command::Held(vec![Held { kind: None, count: 1, bytes: 1 }]));
    let keys = world.phones[b].rows.clone().into_iter().filter(|(key, _)| matches!(key[0], b'i' | b's'));
    world.phones[who].rows.extend(keys);
    world.restart(who);
    assert!(world.phones[who].engine.me.is_none());
    assert_eq!(world.phones[who].engine.meta.held.len(), 1);
    // Or without the identity itself.
    let who = world.phone();
    let secrets = world.phones[b].rows.clone().into_iter().filter(|(key, _)| key[0] == b's');
    world.phones[who].rows.extend(secrets);
    world.restart(who);
    world.settle();
    assert!(world.warnings(who).contains(&Warning::NotConnected(())));
    assert!(world.phones[who].rows.keys().all(|key| key[0] == b'm'));
    // Also of another server.
    let mut loading = Loading::new(USER, [9; 32]);
    let row = &world.phones[b].rows[&vec![b'i']];
    loading.row(b"i", row).unwrap();
    assert!(loading.finish().unwrap().me.is_none());
}

#[test]
fn a_new_space_after_a_loss_of_power() {
    let mut world = World::new();
    world.trouble = Some((Trouble::DiesBetweenStores, 1));
    let a = world.first();
    world.copy(a, 1, "words");
    let b = world.connect(a);
    assert_eq!(copies(&world, b), [1]);
    world.check(&[a, b]);
}

/// Every output of a pairing and an upload.
#[test]
fn the_power_fails_between_the_stores() {
    for at in 1..60 {
        let mut world = World::new();
        let a = world.first();
        world.copy(a, 1, "photo");
        world.trouble = Some((Trouble::DiesBetweenStores, world.outputs + at));
        world.upload(a, Target::Copy(key(1)), vec![1; 50], false);
        let b = world.connect(a);
        world.settle();
        world.pass(2 * HOUR);
        let file = world.state(b, Scope::Main).file_of(&Target::Copy(key(1)));
        assert!(file.is_some_and(|(_, stored)| stored), "{at}");
        world.trouble = None;
        world.check(&[a, b]);
    }
}

#[test]
fn a_key_is_missing() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    // That of the epoch the link began can be opened again.
    world.phones[b].rows.retain(|key, _| key[0] != b's');
    world.restart(b);
    let secret = |who: usize, epoch| world.phones[who].engine.secrets.get(&(Scope::Main, epoch));
    assert!((0..2).all(|epoch| secret(b, epoch).is_some() && secret(b, epoch) == secret(a, epoch)));
    world.settle();
    world.check(&[a, b]);
    // An upload begins anew with another key.
    world.phones[a].uploads = false;
    world.must(a, Command::Uploads(false));
    world.copy(a, 1, "photo");
    world.upload(a, Target::Copy(key(1)), vec![1; 50], false);
    let before: Vec<Id> = world.phones[a].engine.uploads.keys().copied().collect();
    world.phones[a].rows.retain(|key, _| key[0] != b'k');
    world.restart(a);
    let after: Vec<Id> = world.phones[a].engine.uploads.keys().copied().collect();
    assert!(before.len() == 1 && after.len() == 1 && before != after);
    world.must(a, Command::Uploads(true));
    world.settle();
    assert!(world.state(b, Scope::Main).file_of(&Target::Copy(key(1))).is_some());
    world.check(&[a, b]);
}

// ---------------------------------------------------------------- the rest

/// The server gives as many keys at once as it likes.
#[test]
fn many_keys_are_encrypted_anew() {
    let mut world = World::new();
    world.server.keys_page = 500;
    let a = world.first();
    let b = world.connect(a);
    for id in 1..=700u32 {
        world.copy(a, id, "photo");
        world.upload(a, Target::Copy(key(id)), id.to_be_bytes().to_vec(), false);
    }
    world.pass(25 * HOUR);
    let command = revoke(&world, b, None);
    world.must(a, command);
    world.settle();
    world.must(a, Command::Rewrap(()));
    world.settle();
    let keys = || world.server.blobs.values().filter_map(|blob| blob.key);
    assert_eq!((keys().count(), keys().filter(|key| key.epoch == 0).count()), (700, 0));
    assert!(world.phones[a].engine.rewrap.is_none());
}

#[test]
fn it_sends_what_waits_before_it_leaves() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "words");
    world.settle();
    world.phones[b].online = false;
    world.copy(b, 2, "words");
    world.record(b, Scope::Main, erase(&[1], None));
    world.record(b, Scope::Main, Body::Seen(Seen { peer: PEER, root: None, last: at(9) }));
    world.phones[b].online = true;
    world.must(b, Command::Leave(()));
    world.settle_for(MINUTE);
    assert!(has_left(&world, b) && !world.warnings(b).iter().any(|w| matches!(w, Warning::Unsent(_))));
    world.settle();
    assert_eq!(copies(&world, a), [2]);
    assert!(world.phones[a].view.seen.contains_key(&(PEER, None)));

    // Not for ever, if the server takes nothing.
    world.server.space = super::server::Space::Full;
    world.copy(c, 3, "words");
    world.copy(c, 4, "words");
    world.must(c, Command::Leave(()));
    world.settle_for(30 * MINUTE);
    assert!(!has_left(&world, c));
    world.settle_for(2 * HOUR);
    assert!(has_left(&world, c));
    let last = &world.phones[c].events;
    let at = |event: &Event| last.iter().position(|known| known == event);
    assert!(at(&Event::Warning(Warning::Unsent(2))).unwrap() < at(&Event::Stopped(Stop::Left(()))).unwrap());
}

/// Another message has come to use the file before the server was told to delete it.
#[test]
fn a_file_is_needed_again() {
    let mut world = World::new();
    let [a, b, _] = three(&mut world);
    let data = vec![3; 100];
    world.copy(a, 1, "photo");
    world.upload(a, Target::Copy(key(1)), data.clone(), false);
    world.settle();
    world.phones[a].online = false;
    world.record(a, Scope::Main, erase(&[1], None));
    assert_eq!(world.phones[a].engine.deletes.len(), 1);
    world.copy(b, 2, "the same photo");
    world.upload(b, Target::Copy(key(2)), data, false);
    world.settle();
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    let (file, stored) = world.state(a, Scope::Main).file_of(&Target::Copy(key(2))).unwrap();
    assert!(stored && world.server.blobs.contains_key(&file.blob));
    world.check(&[a, b]);
}

#[test]
fn a_file_without_room_lets_others_pass() {
    let mut world = World::new();
    let a = world.first();
    world.server.largest = 100_000;
    for id in 1..=20u32 {
        world.copy(a, id, "media");
        let size = if id % 5 == 0 { 200_000 + id as usize } else { 100 };
        world.upload(a, Target::Copy(key(id)), vec![id as u8; size], false);
    }
    world.settle();
    let there =
        |world: &World| world.server.blobs.values().filter(|blob| blob.stored && blob.key.is_some()).count();
    assert_eq!(there(&world), 16);
    world.server.largest = u64::MAX;
    world.pass(2 * HOUR);
    assert_eq!(there(&world), 20);
}

/// What a device cannot read may speak of files.
#[test]
fn nothing_is_cleaned_up_by_whoever_does_not_see_all() {
    for unknown in [true, false] {
        let mut world = World::new();
        let [a, b, _] = three(&mut world);
        world.copy(b, 1, "photo");
        world.upload(b, Target::Copy(key(1)), vec![4; 50], false);
        world.settle();
        let orphan = world.server.blobs.values().next().unwrap().clone();
        world.server.blobs.insert([0xee; 16], orphan);
        world.must(a, Command::Cleanup(()));
        let by = device(&world, b);
        let engine = &mut world.phones[a].engine;
        match unknown {
            true => engine.states[0].keep(by, vec![0x82, 0x18, 200, 0x80]),
            false => engine.note_hole(Scope::Main, by, 1),
        }
        // The command was given before: the call has not been answered yet.
        engine.meta.tidy = true;
        let ask = engine.next_file_call();
        assert!(ask.is_none() && !engine.meta.tidy);
        assert_eq!(world.command(a, Command::Cleanup(())), Err(Error::Scope));
    }
}

/// Whatever had it deleted may be taken back in a moment.
#[test]
fn no_file_is_deleted_while_something_is_taken_back() {
    let mut world = World::new();
    let [a, _, c] = three(&mut world);
    let end = Reached { device: device(&world, c), seq: 0, hash: [0; 32] };
    let engine = &mut world.phones[a].engine;
    engine.deletes.insert([7; 16]);
    engine.meta.distrust.push(Distrust { since: 1, end, known: true });
    assert!(engine.next_file_call().is_none());
    (engine.meta.tidy, engine.meta.rewrap) = (true, true);
    assert!(engine.next_file_call().is_none());
    engine.meta.distrust.clear();
    assert!(matches!(engine.next_file_call(), Some((Job::DeleteBlobs(_), _))));
}

/// Uploads for a message that is only hidden are passed once more when it returns.
#[test]
fn a_file_of_a_message_that_returns() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(b, 1, "photo");
    world.pass(HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    world.record(c, Scope::Main, erase(&[1], None));
    world.settle();
    world.upload(b, Target::Copy(key(1)), vec![4; 50], false);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    assert_eq!(copies(&world, b), [1]);
    world.upload(b, Target::Copy(key(1)), vec![4; 50], false);
    world.settle();
    assert!(world.state(a, Scope::Main).file_of(&Target::Copy(key(1))).is_some());
}

// ---------------------------------------------------------------- what one device has connected

fn has(world: &World, who: usize, event: &Event) -> bool {
    world.phones[who].events.contains(event)
}

/// What a device has connected since it is not trusted goes with it, also if that comes after the user has said so.
#[test]
fn a_device_goes_with_all_it_has_connected() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let before = world.connect(c);
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(HOUR);
    let d = world.connect(c);
    world.copy(d, 1, "made up");
    world.settle();
    assert_eq!(copies(&world, b), [1]);
    world.pass(24 * HOUR);
    world.phones[a].online = false;
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    assert!(has(&world, a, &Event::Warning(Warning::AlsoRemoved(vec![device(&world, d)]))));
    // While that link waits.
    let e = world.connect(d);
    assert!(!has_left(&world, d));
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    assert!(has(&world, a, &Event::Warning(Warning::AlsoRemoved(vec![device(&world, e)]))));
    for who in [c, d, e] {
        assert!(has_left(&world, who));
        let removed = Removed { device: device(&world, who), by: vec![device(&world, a)], ended: false };
        assert!(has(&world, b, &Event::Removed(removed)));
    }
    assert_eq!(super::trust::end(&world, d), LogHead::default());
    assert!(copies(&world, b).is_empty() && !has_left(&world, before));
    world.check(&[a, b, before]);
    // An honest one is connected again.
    let f = world.connect(a);
    world.check(&[a, b, before, f]);
}

/// Without a moment nothing is said of the others, so they stay.
#[test]
fn a_device_goes_alone() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let d = world.connect(c);
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    assert!(has_left(&world, c) && !has_left(&world, d));
    world.check(&[a, b, d]);
}

#[test]
fn a_new_device_connects_nobody() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    assert_eq!(world.command(b, Command::Invite(false)), Err(Error::TooYoung));
    world.pass(25 * HOUR);
    let c = world.connect(b);
    world.check(&[a, b, c]);
}

/// The user is told when there is nothing to be taken back.
#[test]
fn nothing_since() {
    for wrote in [false, true] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        world.copy(c, 1, "words");
        world.pass(HOUR);
        let since = world.now;
        world.pass(HOUR);
        if wrote {
            world.copy(c, 2, "made up");
            world.settle();
        }
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.settle();
        let nothing = Event::Warning(Warning::NothingSince(device(&world, c)));
        assert_eq!((has_left(&world, c), has(&world, a, &nothing)), (true, !wrote));
        assert_eq!(copies(&world, b), [1]);
        world.check(&[a, b]);
        // An earlier moment has to be known to the others too, though no end changes.
        if !wrote {
            let count = |world: &World| {
                let of = |event: &&Event| matches!(event, Event::Distrusted(_));
                [a, b].map(|who| world.phones[who].events.iter().filter(of).count())
            };
            let (links, before) = (world.server.links.len(), count(&world));
            let command = revoke(&world, c, Some(since - 10 * MINUTE));
            world.must(a, command);
            world.settle();
            let of = device(&world, c);
            let left = |device: &chain::Device| (device.keys.id == of).then(|| device.left.as_ref()?.since)?;
            let known = world.phones[b].engine.chain.as_ref().unwrap().devices().iter().find_map(left);
            assert_eq!((known, world.server.links.len()), (Some(since - 10 * MINUTE), links + 1));
            assert_eq!(count(&world), before);
        }
    }
}

/// A link that has waited for the network is out of date by then, and is signed again.
#[test]
fn a_link_that_waited() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.phones[a].tasks.clear();
    let command = revoke(&world, c, None);
    world.must(a, command);
    while world.phones[a].engine.meta.link.is_none() {
        assert!(world.step(a, 0));
    }
    world.phones[a].online = false;
    world.pass(3 * HOUR);
    assert!(!has_left(&world, c));
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    assert!(has_left(&world, c));
    assert!(!world.warnings(a).contains(&Warning::NotRemoved(device(&world, c))));
    world.check(&[a, b]);
}

/// Whoever says only later that the device was stolen needs no second link for it.
#[test]
fn a_moment_is_named_while_the_link_waits() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.pass(HOUR);
    let (since, links) = (world.now, world.server.links.len());
    world.pass(HOUR);
    world.phones[a].online = false;
    for since in [None, Some(since), None] {
        let command = revoke(&world, c, since);
        world.must(a, command);
        world.settle();
    }
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    let of = device(&world, c);
    let devices = world.server.chain.as_ref().unwrap().devices();
    let left = devices.iter().find(|device| device.keys.id == of).unwrap().left.as_ref();
    assert_eq!((left.unwrap().since, world.server.links.len()), (Some(since), links + 1));
    world.check(&[a, b]);
}

/// Before, it was not known which files are needed, and a device that has not seen everything gives up asking.
#[test]
fn it_is_cleaned_up_once_the_state_is_made_anew() {
    let mut world = World::new();
    let ([a, b, c], _) = with_a_photo(&mut world);
    world.pass(HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    world.copy(c, 2, "made up");
    world.settle();
    world.phones[b].online = false;
    let orphan = world.server.blobs.values().next().unwrap().clone();
    world.server.blobs.insert([0xee; 16], orphan);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    while !world.phones[a].engine.must_rebuild() {
        assert!((0..world.phones[a].tasks.len()).any(|index| world.step(a, index)));
    }
    world.phones[a].engine.meta.tidy = false;
    assert!(world.server.blobs.contains_key(&[0xee; 16]));
    world.settle();
    assert_eq!(copies(&world, a), [1]);
    assert!(!world.server.blobs.contains_key(&[0xee; 16]));
}

/// Signs a link that this device's own engine would not, and has it sent.
fn sign(world: &mut World, who: usize, body: chain::Body) {
    let engine = &mut world.phones[who].engine;
    let (chain, me) = (engine.chain.as_ref().unwrap(), engine.me.as_ref().unwrap());
    let link = chain.next(world.now, body).sign(&[(Party::Device(me.device), &me.sign)]);
    engine.meta.link = Some(link);
    world.must(who, Command::Listen(true));
    world.settle();
}

fn end_log(target: Id, log: LogHead) -> chain::Body {
    chain::Body::Revoke { target, reason: RevokeReason::User, since: None, log, rotations: vec![] }
}

fn gone_of(world: &World, who: usize, id: u32) -> Vec<Vec<Id>> {
    let message = Lost::Message(Target::Copy(key(id)));
    let events = world.phones[who].events.iter().filter_map(|event| match event {
        Event::Gone(Gone { what, by, .. }) if *what == message => Some(by.clone()),
        _ => None,
    });
    events.collect()
}

/// Two devices of a space that a third has left long ago, with what only that one had saved.
fn with_an_old_one(world: &mut World) -> [usize; 4] {
    let [a, b, c] = three(world);
    let old = world.connect(a);
    world.copy(old, 1, "only the old one was there");
    world.settle();
    world.upload(old, Target::Copy(key(1)), vec![1; 50], false);
    world.settle();
    let command = revoke(world, old, None);
    world.must(a, command);
    world.pass(30 * DAY);
    for who in [a, b, c] {
        assert_eq!(copies(world, who), [1]);
        world.phones[who].events.clear();
    }
    [a, b, c, old]
}

fn photo_of(world: &mut World, who: usize, id: u32) {
    world.copy(who, id, "photo");
    world.upload(who, Target::Copy(key(id)), vec![id as u8; 50], false);
    world.settle();
}

/// What an old log had is taken back: every device says so once, and nothing becomes of it by itself.
#[test]
fn gone_is_told_once() {
    let mut world = World::new();
    let [a, b, c, old] = with_an_old_one(&mut world);
    let since = world.now;
    world.pass(20 * MINUTE);
    let log = end_log(device(&world, old), LogHead::default());
    sign(&mut world, c, log);
    world.restart(a);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.pass(20 * DAY);
    for who in [a, b] {
        assert!(copies(&world, who).is_empty());
        assert_eq!(gone_of(&world, who, 1), [[device(&world, old)]]);
        let gone = &world.phones[who].view.gone;
        assert_eq!((gone.copies.len(), gone.files.len()), (1, 1));
    }
    world.check(&[a, b]);
}

/// The user brings it back on one device: then all have it again, with the file, which only the server had.
#[test]
fn gone_and_brought_back() {
    for (fetched, days) in [(false, 5), (true, 5), (false, 20)] {
        let mut world = World::new();
        let [a, b, c, old] = with_an_old_one(&mut world);
        if fetched {
            world.phones[b].media.insert(Target::Copy(key(1)), vec![1; 50]);
        }
        let log = end_log(device(&world, old), LogHead::default());
        sign(&mut world, c, log);
        // It can still be fetched while it is hidden.
        let (file, _) = world.phones[c].view.gone.files[&(Scope::Main, Target::Copy(key(1)))].clone();
        world.must(c, Command::Download(Download { scope: Scope::Main, file }));
        world.settle();
        assert!(world.phones[c].fetched.contains_key(&Target::Copy(key(1))));
        world.pass(days * DAY);
        assert!(copies(&world, a).is_empty());
        world.bring_back(b);
        for who in [a, b, c] {
            assert_eq!(copies(&world, who), [1]);
            assert_eq!(world.phones[who].view.gone, Saved::default());
        }
        world.pass(20 * DAY);
        world.check(&[a, b, c]);
        let d = world.connect(a);
        assert_eq!(copies(&world, d), [1]);
        // It is kept for a week, and then it goes by itself.
        let there = days < 7;
        assert_eq!([fetch(&mut world, d), fetch(&mut world, a)], [there; 2], "{fetched}");
    }
}

/// A theft may be noticed at any time: the device goes, with what it has connected if the moment is named. Only what it
/// has written may stay.
#[test]
fn a_theft_noticed_late() {
    for (days, full) in [(8, false), (29, false), (31, false), (60, true), (400, false)] {
        for named in [true, false] {
            let mut world = World::new();
            world.server.page = 1000;
            let [a, b, c] = three(&mut world);
            world.copy(b, 1, "words");
            world.pass(DAY);
            let since = world.now;
            world.pass(HOUR);
            let d = world.connect(c);
            for day in 0..days {
                if day % (days / 8) == 0 {
                    let id = (day / (days / 8)) as u32;
                    world.copy(c, 50 + id, "made up");
                    world.copy(b, 100 + id, "words");
                }
                world.pass(DAY);
            }
            if full {
                world.server.chain_room = 0;
            }
            let epoch = |world: &World| world.server.chain.as_ref().unwrap().next_epoch(Scope::Main);
            let before = epoch(&world);
            world.phones[a].events.clear();
            let command = revoke(&world, c, named.then_some(since));
            world.must(a, command);
            world.settle();
            let what = std::format!("{days} days, {named}: {:?}", world.warnings(a));
            assert!(has_left(&world, c), "{what}");
            assert_eq!(has_left(&world, d), named, "{what}");
            // Nothing new is for it.
            assert!(epoch(&world) > before);
            let gone = device(&world, c);
            for link in &world.server.links {
                let (chain::Body::Revoke { rotations, .. } | chain::Body::Rotate { rotations }) =
                    Link::read(link).unwrap().0.body
                else {
                    continue;
                };
                let mut to = rotations.iter().filter(|r| r.epoch >= before).flat_map(|r| &r.sealed);
                assert!(to.all(|(party, _)| *party != Party::Device(gone)));
            }
            world.copy(a, 2, "after that");
            world.pass(DAY);
            assert!(copies(&world, b).contains(&2) && !copies(&world, c).contains(&2), "{what}");
            // Nor does it connect anybody.
            let me = world.phones[c].engine.me.as_ref().unwrap();
            let body = chain::Body::AddDevice { device: crate::chain::tests::keys(9) };
            let chain = world.server.chain.as_ref().unwrap();
            let link = chain.next(world.now, body).sign(&[(Party::Device(me.device), &me.sign)]);
            assert_eq!(chain.clone().apply(&link, world.now), Err(chain::Error::Unauthorized));
            // What is honest is there, and the others do their daily work.
            world.pass(9 * DAY);
            let made_up = copies(&world, b).iter().any(|id| (50..99).contains(id));
            assert!(made_up || (named && !full), "{what}");
            let still = Warning::StillCounts(gone);
            assert_eq!(
                world.warnings(a).iter().filter(|w| **w == still).count(),
                usize::from(named && made_up),
                "{what}"
            );
            let nothing = Warning::NothingSince(gone);
            assert!(!world.warnings(a).contains(&nothing), "{what}");
            assert!((100..108).chain([1, 2]).all(|id| copies(&world, b).contains(&id)), "{what}");
            assert!([a, b].iter().all(|who| world.phones[*who].engine.meta.distrust.is_empty()), "{what}");
            world.check(&[a, b]);
        }
    }
}

/// A device that was off while another one was disconnected finds only a snapshot, without what does not count any more. It
/// is told of that all the same. `tried`: it has just tried in vain to make its state anew, and goes on with what it has
/// until the next day.
#[test]
fn off_while_another_is_disconnected() {
    for tried in [false, true] {
        let mut world = World::new();
        world.server.page = 1000;
        let [a, b, c] = three(&mut world);
        world.copy(b, 2, "words");
        let since = world.now;
        world.pass(HOUR);
        world.copy(c, 1, "made up");
        world.settle();
        world.phones[b].online = false;
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.settle();
        for id in 100..200 {
            world.copy(a, id, "later");
            world.settle_for(10 * MINUTE);
        }
        world.pass(9 * HOUR);
        world.server.compact();
        if tried {
            let now = world.now;
            world.phones[b].engine.rebuild_later(now);
        }
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(HOUR);
        assert!(copies(&world, b).contains(&199), "{tried}");
        assert_eq!(world.phones[b].engine.must_rebuild(), tried);
        world.pass(9 * DAY);
        let message = Lost::Message(Target::Copy(key(1)));
        let gone = Event::Gone(Gone { scope: Scope::Main, what: message, by: vec![device(&world, c)] });
        let told = |who: usize| world.phones[who].events.iter().filter(|event| **event == gone).count();
        assert_eq!([told(a), told(b)], [1, 1], "{tried}");
        for who in [a, b] {
            assert!(!copies(&world, who).contains(&1) && copies(&world, who).contains(&2));
        }
        // The vain attempt has warned of it.
        world.phones[b].events.retain(|event| *event != Event::Warning(Warning::NoSnapshot(Scope::Main)));
        world.check(&[a, b]);
    }
}

/// The user disconnects a device whose log this one has not read yet. What it had written before is not lost by that.
#[test]
fn a_theft_before_anything_is_read() {
    for days in [5, 40, 90] {
        let mut world = World::new();
        world.server.page = 1000;
        let [a, b, _] = three(&mut world);
        world.phones[a].online = false;
        let c = world.connect(b);
        for id in 1..6 {
            world.copy(c, id, "words");
        }
        world.pass(2 * DAY);
        let since = world.now;
        world.pass(HOUR);
        for id in 0..5 {
            world.copy(c, 50 + id, "made up");
            world.pass(days / 5 * DAY);
        }
        world.phones[a].online = true;
        world.must(a, Command::Listen(true));
        let id = device(&world, c);
        let knows = |world: &World| world.phones[a].engine.chain.as_ref().unwrap().devices().len() > 3;
        while !knows(&world) {
            if !(0..world.phones[a].tasks.len()).any(|index| world.step(a, index)) {
                world.now += MINUTE;
                world.must(a, Command::Tick(()));
            }
        }
        assert_eq!(world.phones[a].engine.logs.get(&id).map_or(0, |reading| reading.log.head.seq), 0);
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.phones[a].engine.told = Default::default();
        world.settle();
        world.pass(9 * DAY);
        assert!(has_left(&world, c));
        for who in [a, b] {
            assert!((1..6).all(|id| copies(&world, who).contains(&id)), "{days}: {:?}", copies(&world, who));
        }
        // The reports of the last month say what it had written since.
        assert_eq!(copies(&world, a).iter().any(|id| *id > 49), days > 30, "{days}");
        assert!(!world.warnings(a).contains(&Warning::NothingSince(id)));
        world.check(&[a, b]);
    }
}

/// When the client hears of a setting: with every change, also to the value that is already there, on the device that has
/// made it as well; and once more for all of them when a state is made anew. Not after a start.
#[test]
fn when_a_setting_is_told() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let [ghost, other] = [Ghost::Read, Ghost::Typing].map(SettingKey::Ghost);
    let told_of = |world: &mut World, wanted: &SettingKey| {
        let of = |phone: &mut Phone| {
            let events = core::mem::take(&mut phone.events).into_iter();
            let values = events.filter_map(|event| match event {
                Event::Setting(Setting { key, value: Value::Number(value) }) if key == *wanted => Some(value),
                _ => None,
            });
            values.collect::<Vec<u32>>()
        };
        [a, b].map(|who| of(&mut world.phones[who]))
    };
    let told = |world: &mut World| told_of(world, &ghost);
    set(&mut world, a, &other, 1);
    world.settle();
    told(&mut world);
    set(&mut world, a, &ghost, 1);
    world.settle();
    assert_eq!(told(&mut world), [[1], [1]]);
    set(&mut world, a, &ghost, 1);
    world.settle();
    assert_eq!(told(&mut world), [[1], [1]]);
    world.restart(b);
    world.must(b, Command::Listen(true));
    world.pass(3 * DAY);
    assert_eq!(told(&mut world), [vec![], vec![]]);
    // The change of a device that is not trusted is taken back.
    let since = world.now;
    world.pass(20 * MINUTE);
    set(&mut world, c, &ghost, 0);
    world.settle();
    assert_eq!(told(&mut world), [[0], [0]]);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    let events = [a, b].map(|who| world.phones[who].events.clone());
    assert_eq!(told(&mut world), [[1], [1]]);
    // Nobody has changed the other one.
    [a, b].iter().zip(events).for_each(|(who, events)| world.phones[*who].events = events);
    assert_eq!(told_of(&mut world, &other), [[1], [1]]);
    // Of two made without knowing of each other the more private one counts, though it is older.
    world.phones[b].online = false;
    set(&mut world, a, &ghost, 0);
    world.settle();
    set(&mut world, b, &ghost, 1);
    world.pass(HOUR);
    set(&mut world, a, &ghost, 0);
    world.settle();
    told(&mut world);
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    for values in told(&mut world) {
        assert_eq!(values.last(), Some(&1));
    }
    world.check(&[a, b]);
}

/// Also what a device has connected that is not there any more itself, with nothing left of what it had written.
#[test]
fn a_device_connected_by_one_that_has_left() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let since = world.now;
    world.pass(20 * MINUTE);
    let d = world.connect(c);
    world.pass(25 * HOUR);
    let e = world.connect(d);
    world.copy(e, 1, "made up");
    world.settle();
    take_back(&mut world, c, d, LogHead::default());
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    assert!(has(&world, a, &Event::Warning(Warning::AlsoRemoved(vec![device(&world, e)]))));
    assert!(has_left(&world, e) && !has_left(&world, b));
    assert!(copies(&world, b).is_empty());
    world.check(&[a, b]);
}

const KEY: [[u8; 32]; 2] = [[77; 32], [78; 32]];

/// As a later version would do it.
pub fn bring_a_key(world: &mut World, who: usize) {
    let engine = &mut world.phones[who].engine;
    let (chain, me) = (engine.chain.as_ref().unwrap(), engine.me.as_ref().unwrap());
    let (sign, seal) = (ed25519_public(&KEY[0]), x25519_public(&KEY[1]));
    let epoch = chain.epoch(Scope::Main).unwrap();
    let secret = &engine.secrets[&(Scope::Main, epoch)];
    let sealed = seal_secret(&seal, &[5; 32], secret).unwrap();
    let ring = vec![chain::RingEntry { scope: Scope::Main, epoch, sealed }];
    let recovery = Some(chain::RecoveryKeys { sign, seal, locator: [79; 16] });
    let link = chain.next(world.now, chain::Body::SetRecovery { recovery, ring });
    let link = link.sign(&[(Party::Device(me.device), &me.sign), (Party::NewRecovery, &KEY[0])]);
    engine.meta.link = Some(link);
    world.must(who, Command::Listen(true));
    world.settle();
    assert!(world.server.chain.as_ref().unwrap().recovery.is_some());
}

/// Takes the space back with the key.
pub fn reset(world: &mut World) -> Result<chain::Applied, chain::Error> {
    use crate::chain::tests::{keys, rotation};
    let chain = world.server.chain.as_mut().unwrap();
    let there = chain.devices().iter().filter(|device| device.left.is_none()).map(|device| device.keys.id);
    let logs = there.map(|id| (id, world.server.logs.get(&id).map_or(LogHead::default(), |log| log.log.head)));
    let mut logs: Vec<_> = logs.collect();
    logs.sort_by_key(|(id, _)| *id);
    let new = keys(9);
    let to = [Party::Device(new.id), Party::Recovery];
    let rotations = Scope::ALL.map(|scope| rotation(scope, chain.next_epoch(scope), &to)).to_vec();
    let link = chain.next(world.now, chain::Body::Reset { device: new, logs, rotations });
    let link = link.sign(&[(Party::Recovery, &KEY[0])]);
    let applied = chain.apply(&link, world.now)?;
    world.server.links.push(link);
    Ok(applied)
}

/// A later version may set a recovery key: this one goes on, seals new epochs to it, and says what has happened.
#[test]
fn a_space_with_a_recovery_key() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "words");
    bring_a_key(&mut world, a);
    let told = |world: &World, change, by| [a, b].iter().all(|who| has(world, *who, &recovery(change, by)));
    assert!(told(&world, RecoveryChange::Set, device(&world, a)));
    world.copy(b, 2, "words");
    world.pass(HOUR);
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    let (link, _) = Link::read(world.server.links.last().unwrap()).unwrap();
    let chain::Body::Revoke { rotations, .. } = link.body else { panic!("{link:?}") };
    let main = rotations.iter().find(|rotation| rotation.scope == Scope::Main).unwrap();
    let (_, sealed) = main.sealed.iter().find(|(party, _)| *party == Party::Recovery).unwrap();
    let secret = open_secret(&KEY[1], sealed).unwrap();
    assert!(world.server.chain.as_ref().unwrap().is_secret(Scope::Main, main.epoch, &secret));
    world.copy(b, 3, "words");
    world.pass(2 * DAY);
    world.restart(b);
    world.must(b, Command::Listen(true));
    world.settle();
    assert_eq!([copies(&world, a), copies(&world, b)], [[1, 2, 3], [1, 2, 3]]);
    world.check(&[a, b]);
    // Then somebody takes the space back with it: the others stop, with all they have.
    reset(&mut world).unwrap();
    world.pass(HOUR);
    for who in [a, b] {
        assert!(has(&world, who, &Event::Stopped(Stop::Removed(()))));
        assert_eq!(copies(&world, who), [1, 2, 3]);
        world.copy(who, 4, "saved all the same");
        world.check_rows(who);
    }
}

/// The key a stolen device has brought goes with it, and does not open what comes after.
#[test]
fn a_recovery_key_that_does_not_count() {
    // 3: the chain has hardly any room left, but an epoch that is due finds some.
    for how in 0..4 {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let since = world.now;
        world.pass(20 * MINUTE);
        let who = if how == 1 { world.connect(c) } else { c };
        world.pass(25 * HOUR);
        bring_a_key(&mut world, who);
        world.pass(if how == 0 { 60 * DAY } else { 0 });
        world.phones[b].online = how != 2;
        world.server.chain_room = if how == 3 { 0 } else { 2 };
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.copy(a, 1, "words");
        world.settle();
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(HOUR);
        for who in [a, b] {
            assert!(has(&world, who, &recovery(RecoveryChange::Void, device(&world, a))), "{how}");
            assert_eq!(world.phones[who].engine.chain.as_ref().unwrap().recovery, None);
            assert_eq!(copies(&world, who), [1]);
        }
        let chain = world.server.chain.as_ref().unwrap();
        let epoch = chain.epoch(Scope::Main).unwrap();
        let rotations = world.server.links.iter().filter_map(|link| match Link::read(link).unwrap().0.body {
            chain::Body::Revoke { rotations, .. } | chain::Body::Rotate { rotations } => Some(rotations),
            _ => None,
        });
        let last = rotations.flatten().find(|rotation| (rotation.scope, rotation.epoch) == (Scope::Main, epoch));
        assert!(last.unwrap().sealed.iter().all(|(party, _)| *party != Party::Recovery));
        assert_eq!(reset(&mut world), Err(chain::Error::Unauthorized));
        world.check(&[a, b]);
    }
}

fn recovery(change: RecoveryChange, by: Id) -> Event {
    Event::Recovery(Recovery { change, by: vec![by] })
}

/// Two logs end earlier at once: both are named. And a client that has kept the words another device had replaced can
/// bring them back.
#[test]
fn other_words_for_a_message() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let old = world.connect(a);
    world.copy(old, 1, "words");
    world.settle();
    let earlier = world.phones[b].view.shown.copies[&(Scope::Main, key(1))].clone();
    let since = world.now;
    world.pass(20 * MINUTE);
    world.copy(c, 1, "quite other words");
    world.settle();
    let shown =
        |world: &World| world.phones[b].view.shown.copies.values().map(|c| c.content.text.text.clone()).collect();
    let texts: Vec<String> = shown(&world);
    assert_eq!(texts, ["quite other words"]);
    world.phones[b].online = false;
    take_back(&mut world, c, old, LogHead::default());
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    let mut both = [device(&world, old), device(&world, c)];
    let mut named = gone_of(&world, b, 1);
    assert_eq!(named.len(), 1);
    both.sort();
    named[0].sort();
    assert_eq!(named, [both]);
    world.record(b, Scope::Main, Body::Copy(earlier));
    world.settle();
    let texts: Vec<String> = shown(&world);
    assert_eq!(texts, ["words"]);
    world.check(&[a, b]);
}

/// An erasure that does not count any more brings the messages back, whoever had made it.
#[test]
fn an_erasure_is_taken_back() {
    for days in [0, 8] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let d = world.connect(a);
        [1, 2].into_iter().for_each(|id| world.copy(b, id, "words"));
        world.settle();
        world.record(d, Scope::Main, erase(&[1], None));
        set(&mut world, d, &KEEP[1], 400);
        world.pass(days * DAY + HOUR);
        let command = revoke(&world, d, Some(START));
        world.must(c, command);
        world.pass(HOUR);
        for who in [a, b] {
            assert_eq!(copies(&world, who), [1, 2], "{days}");
            assert!(!world.phones[who].view.settings.contains_key(&KEEP[1]));
        }
        world.pass(9 * DAY);
        world.check(&[a, b, c]);
    }
}

/// The end is set before what all snapshots have, and the records are deleted: no device can make its state anew.
#[test]
fn there_is_nothing_to_begin_from() {
    let mut world = World::new();
    let [a, b, c, old] = with_an_old_one(&mut world);
    for id in 100..190 {
        world.copy(a, id, "words");
    }
    world.settle();
    world.pass(DAY);
    world.server.compact();
    let target = device(&world, old);
    sign(&mut world, c, end_log(target, LogHead::default()));
    world.pass(2 * DAY);
    assert!(world.phones[a].engine.must_rebuild());
    let command = revoke(&world, c, None);
    world.must(a, command);
    world.settle();
    assert!(has_left(&world, c));
    world.copy(b, 2, "words");
    world.pass(7 * DAY);
    // One of them goes on with what it has. The other begins from its snapshot.
    let accepted = [a, b].map(|who| world.warnings(who).contains(&Warning::StillCounts(target)));
    assert_eq!(accepted.iter().filter(|accepted| **accepted).count(), 1);
    for who in [a, b] {
        assert!(!world.phones[who].engine.must_rebuild());
        assert_eq!(copies(&world, who).len(), 92);
        world.phones[who].events.clear();
    }
    let d = world.connect(a);
    assert_eq!(copies(&world, d).len(), 92);
    world.check(&[a, b, d]);
}

/// A snapshot nobody can open, by whoever has also begun an epoch for itself: that keeps neither messages nor a removal
/// from the others.
#[test]
fn a_hole_and_a_snapshot_that_is_none() {
    for healing in [true, false] {
        let mut world = World::new();
        let [a, b, c] = three(&mut world);
        let bytes = random();
        let mut random = Random { left: &bytes, short: false };
        let mut rotation = world.phones[c].engine.new_epoch(&mut random, Scope::Main, None).unwrap();
        let itself = Party::Device(device(&world, c));
        rotation.sealed.iter_mut().filter(|(party, _)| *party != itself).for_each(|(_, sealed)| sealed[40] ^= 1);
        sign(&mut world, c, chain::Body::Rotate { rotations: vec![rotation] });
        world.copy(c, 1, "for itself");
        world.settle();
        let covers = world.server.logs.iter().map(|(id, log)| Position { device: *id, seq: log.log.head.seq });
        let covers: Vec<Position> = covers.filter(|position| position.seq > 0).collect();
        let blob = [9; 16];
        world.server.put_junk(blob);
        let snapshot = Snapshot { scope: Scope::Main, blob, device: device(&world, c), covers };
        world.server.snapshots.insert(0, snapshot);
        if healing {
            // Or the server would list none.
            world.server.compact();
            // What it writes later is not covered.
            world.phones[c].online = false;
        } else {
            // This one has not read them, and they are deleted.
            world.phones[b].online = false;
            world.copy(c, 3, "words");
            world.settle();
            let log = device(&world, c);
            world.server.logs.get_mut(&log).unwrap().envelopes.clear();
            world.phones[b].online = true;
            world.must(b, Command::Listen(true));
        }
        world.pass(if healing { 2 * DAY } else { 3 * HOUR });
        // It can go on without.
        assert_eq!(world.phones[b].engine.starting.is_none(), healing);
        assert_eq!(world.warnings(b).contains(&Warning::NoSnapshot(Scope::Main)), !healing);
        let command = revoke(&world, c, None);
        world.must(b, command);
        world.pass(3 * HOUR);
        assert!(has_left(&world, c), "{healing}");
        if healing {
            world.copy(a, 2, "words");
            world.settle();
            assert!(copies(&world, b).contains(&2));
            world.pass(2 * DAY);
            assert_eq!(world.phones[b].engine.meta.stop, None);
        }
    }
}

/// Three devices, of which one has saved a message with a photo.
fn with_a_photo(world: &mut World) -> ([usize; 3], File) {
    let [a, b, c] = three(world);
    world.copy(a, 1, "photo");
    world.upload(a, Target::Copy(key(1)), vec![1; 50], false);
    world.settle();
    let (file, _) = world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].clone();
    ([a, b, c], file)
}

fn is_asked_for(world: &World, who: usize, file: &File) -> bool {
    has(world, who, &Event::Missing(Merged { scope: Scope::Main, body: Body::File(file.clone()) }))
}

fn fetch(world: &mut World, who: usize) -> bool {
    let (file, _) = world.phones[who].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].clone();
    world.phones[who].fetched.clear();
    world.must(who, Command::Download(Download { scope: Scope::Main, file }));
    world.settle();
    world.phones[who].fetched.contains_key(&Target::Copy(key(1)))
}

/// Whoever has the file is asked for it, and it stays what it is until then.
#[test]
fn a_file_nobody_can_open() {
    for broken in [0, 1, 2] {
        let mut world = World::new();
        let ([a, b, c], file) = with_a_photo(&mut world);
        // The client asks for something that no record names: that says nothing of what is there.
        let other = File { content: [1; 32], ..file.clone() };
        world.must(b, Command::Download(Download { scope: Scope::Main, file: other }));
        world.settle();
        assert!(!is_asked_for(&world, a, &file));
        let on_server = world.server.blobs.get_mut(&file.blob).unwrap();
        match broken {
            0 => on_server.key.as_mut().unwrap().wrapped[30] ^= 1,
            1 => on_server.parts.get_mut(&0).unwrap()[30] ^= 1,
            _ => on_server.key.as_mut().unwrap().epoch += 1,
        }
        assert!(!fetch(&mut world, b));
        // The last one could be a secret only this device has not got.
        assert_eq!(is_asked_for(&world, a, &file), broken < 2, "{broken}");
        assert_eq!(is_asked_for(&world, c, &file), broken < 2);
        assert!(world.phones[c].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].1);
        world.upload(a, Target::Copy(key(1)), vec![1; 50], true);
        world.settle();
        assert!(fetch(&mut world, b) && fetch(&mut world, c));
        world.check(&[a, b, c]);
    }
}

/// The client has lost what it was given before a restart: that says nothing of the file.
#[test]
fn what_was_read_back_is_wrong() {
    let mut world = World::new();
    let ([a, b, _], _) = with_a_photo(&mut world);
    let data = vec![7; 2 * crate::blob::PART + 5];
    world.copy(a, 2, "video");
    world.upload(a, Target::Copy(key(2)), data.clone(), false);
    world.settle();
    let (file, _) = world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(2)))].clone();
    world.must(b, Command::Download(Download { scope: Scope::Main, file: file.clone() }));
    while !world.phones[b].events.iter().any(|event| matches!(event, Event::Part(_))) {
        assert!((0..world.phones[b].tasks.len()).any(|index| world.step(b, index)));
    }
    world.phones[b].coming.get_mut(&file.blob).unwrap()[9] ^= 1;
    world.restart(b);
    world.settle();
    assert_eq!(world.phones[b].fetched[&Target::Copy(key(2))], data);
    assert!(!is_asked_for(&world, a, &file));
}

/// Nobody else is there to say that a key opens nothing.
#[test]
fn the_last_device_looks_for_itself() {
    let mut world = World::new();
    let ([a, b, c], file) = with_a_photo(&mut world);
    let command = revoke(&world, b, None);
    world.must(a, command);
    world.settle();
    world.server.blobs.get_mut(&file.blob).unwrap().key.as_mut().unwrap().wrapped[30] ^= 1;
    let command = revoke(&world, c, Some(world.now));
    world.must(a, command);
    world.settle();
    assert!(is_asked_for(&world, a, &file));
}

/// Replaced keys and deleted files come back with the removal. What was lost before is asked for.
#[test]
fn files_after_a_removal() {
    let mut world = World::new();
    let ([a, b, c], file) = with_a_photo(&mut world);
    world.copy(a, 2, "another");
    world.upload(a, Target::Copy(key(2)), vec![2; 50], false);
    world.copy(a, 3, "one more");
    world.upload(a, Target::Copy(key(3)), vec![3; 50], false);
    world.copy(a, 4, "and another");
    world.upload(a, Target::Copy(key(4)), vec![4; 50], false);
    world.settle();
    let file_of =
        |world: &World, id: u32| world.state(a, Scope::Main).file_of(&Target::Copy(key(id))).unwrap().0.clone();
    let (deleted, lost, absent) = (file_of(&world, 2), file_of(&world, 3), file_of(&world, 4));
    let since = world.now;
    world.pass(20 * MINUTE);
    let by = device(&world, c);
    let junk = crate::api::FileKey { epoch: 0, wrapped: [1; 72] };
    // Of an epoch that is the newest after the removal.
    let newest = crate::api::FileKey { epoch: 1, ..junk };
    world.server.replace_key(world.now, by, file.blob, junk);
    world.server.put_aside(world.now, by, deleted.blob);
    world.server.blobs.get_mut(&lost.blob).unwrap().key = Some(newest);
    world.server.blobs.remove(&absent.blob);
    // Nobody needs this one.
    world.server.put_junk([0xee; 16]);
    world.phones[a].events.clear();
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    world.pass(HOUR);
    assert!(has_left(&world, c));
    for who in [a, b] {
        assert!(is_asked_for(&world, who, &lost) && is_asked_for(&world, who, &absent));
        assert!(!is_asked_for(&world, who, &file) && !is_asked_for(&world, who, &deleted));
    }
    // All that can be opened is encrypted with the new secret, and the rest is tidied up.
    let epoch = |blob: &Id| world.server.blobs[blob].key.unwrap().epoch;
    assert_eq!([&file, &deleted].map(|file| epoch(&file.blob)), [1, 1]);
    assert!(!world.server.blobs.contains_key(&[0xee; 16]));
    assert!(fetch(&mut world, b));
    world.check(&[a, b]);
}

/// A client shows what it is told, and after a start it knows nothing of what it showed before.
#[test]
fn what_is_told_again_after_a_start() {
    fn pending(world: &World, who: usize) -> Option<Vec<Id>> {
        let list = world.phones[who].events.iter().rev().find_map(|event| match event {
            Event::Devices(list) => Some(list),
            _ => None,
        })?;
        Some(list.devices.iter().filter(|device| device.pending).map(|device| device.id).collect())
    }
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.phones[a].events.clear();
    world.restart(a);
    world.must(a, Command::Tick(()));
    assert_eq!(pending(&world, a), Some(vec![]));
    let lists = |world: &World, who: usize| {
        world.phones[who].events.iter().filter(|event| matches!(event, Event::Devices(_))).count()
    };
    world.settle();
    assert_eq!(lists(&world, a), 1);

    // Without the server nobody can be disconnected.
    world.phones[a].online = false;
    let command = revoke(&world, c, None);
    world.must(a, command);
    assert_eq!(pending(&world, a), Some(vec![device(&world, c)]));
    world.phones[a].events.clear();
    world.restart(a);
    world.must(a, Command::Tick(()));
    assert_eq!(pending(&world, a), Some(vec![device(&world, c)]));
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    assert_eq!(pending(&world, a), Some(vec![]));

    // Why it has stopped, and what it could not read.
    let of = device(&world, b);
    world.phones[a].engine.note_hole(Scope::Main, of, 1);
    world.phones[a].engine.states[0].keep(of, vec![0x82, 0x18, 200, 0x80]);
    world.must(a, Command::Tick(()));
    for who in [a, c] {
        world.phones[who].events.clear();
        world.restart(who);
        world.must(who, Command::Tick(()));
    }
    assert!(has(&world, c, &Event::Stopped(Stop::Removed(()))));
    assert!(!world.phones[a].events.iter().any(|event| matches!(event, Event::Stopped(_))));
    let warnings = world.warnings(a);
    assert!(warnings.contains(&Warning::Unreadable(of)) && warnings.contains(&Warning::NotUnderstood(of)));
}

/// Whoever has one of the devices can remove all others. They keep what they have, and begin again with it.
#[test]
fn a_new_space_after_all_were_removed() {
    let mut world = World::new();
    let ([a, b, c], _) = with_a_photo(&mut world);
    world.copy(b, 2, "words");
    let captured = seconds(&world);
    world.record(b, Scope::Main, version(2, 1, captured));
    world.settle();
    world.pass(25 * HOUR);
    for who in [a, b] {
        let command = revoke(&world, who, None);
        world.must(c, command);
        world.settle();
        assert_eq!(world.phones[who].engine.meta.stop, Some(Stop::Removed(())));
        // It goes on saving for itself.
        world.copy(who, 10 + who as u32, "saved alone");
        let create = Create { invite: Some(INVITE), member: None, session: session(9) };
        assert_eq!(world.command(who, Command::Create(create)), Err(Error::State));
    }
    let saved = [a, b].map(|who| world.phones[who].view.shown.clone());

    // The rows are deleted, what the clients have saved stays.
    let now = world.now;
    let mut world = World::new();
    world.now = now;
    let a = world.first();
    let b = world.connect(a);
    for (who, saved) in [a, b].into_iter().zip(&saved) {
        for ((scope, _), copy) in &saved.copies {
            world.record(who, *scope, Body::Copy(copy.clone()));
        }
        for ((scope, _), version) in &saved.versions {
            world.record(who, *scope, Body::Version(version.clone()));
        }
    }
    world.upload(a, Target::Copy(key(1)), vec![1; 50], false);
    world.settle();
    let d = world.connect(a);
    world.check(&[a, b, d]);
    assert_eq!(copies(&world, d), [1, 2, 10, 11]);
    assert_eq!(world.phones[d].view.shown.versions, saved[0].versions);
    assert_eq!(world.phones[d].view.shown.versions.len(), 1);
    assert!(fetch(&mut world, d));
}

/// Erased, and then the log that had it is ended: once the erasure does not count any more, it is gone, not erased.
#[test]
fn erased_and_gone() {
    let mut world = World::new();
    let [a, b, c, old] = with_an_old_one(&mut world);
    let since = world.now;
    world.pass(20 * MINUTE);
    world.record(c, Scope::Main, erase(&[1], None));
    world.settle();
    let log = end_log(device(&world, old), LogHead::default());
    sign(&mut world, c, log);
    world.check_rows(a);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    [a, b].into_iter().for_each(|who| world.phones[who].events.clear());
    world.pass(9 * DAY);
    for who in [a, b] {
        assert!(world.phones[who].engine.hidden.is_empty());
        // Nothing more is said of the erasure, a week later or ever.
        let erases = |event: &Event| matches!(event, Event::Merged(merged) if merged.body == erase(&[1], None));
        assert!(!world.phones[who].events.iter().any(erases));
        assert!(copies(&world, who).is_empty());
        assert_eq!(world.phones[who].view.gone.copies.len(), 1);
    }
    world.check(&[a, b]);
    world.bring_back(a);
    assert_eq!(copies(&world, b), [1]);
}

/// A device hears more than a week later, all at once, that an erasure it has hidden something for is taken back.
#[test]
fn taken_back_while_it_was_off() {
    for page in [7, 1000] {
        let mut world = World::new();
        world.server.page = page;
        let [a, b, c, old] = with_an_old_one(&mut world);
        world.copy(a, 2, "words");
        world.settle();
        let since = world.now;
        world.pass(20 * MINUTE);
        let log = end_log(device(&world, old), LogHead::default());
        world.record(c, Scope::Main, erase(&[1, 2], None));
        world.settle();
        sign(&mut world, c, log);
        world.phones[b].online = false;
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.pass(25 * DAY);
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(9 * DAY);
        assert_eq!([a, b].map(|who| copies(&world, who)), [[2], [2]], "{page}");
        assert_eq!([a, b].map(|who| world.phones[who].view.gone.copies.len()), [1, 1], "{page}");
        world.check(&[a, b]);
    }
}

/// An erasure waits for its date: from then on the file is kept for a week, as for any other.
#[test]
fn an_erasure_of_a_later_date() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    photo_of(&mut world, a, 1);
    let blob = world.state(b, Scope::Main).file_of(&Target::Copy(key(1))).unwrap().0.blob;
    let since = world.now;
    world.pass(20 * MINUTE);
    let until = Some(((world.now + 10 * DAY) / 1000) as u32);
    let now = world.now;
    world.phones[c].engine.write(now, Scope::Main, erase(&[], until));
    world.must(c, Command::Tick(()));
    world.pass(12 * DAY);
    assert!(copies(&world, b).is_empty());
    [a, b].iter().for_each(|who| assert!(world.phones[*who].engine.kept.contains_key(&blob)));
    world.must(a, Command::Cleanup(()));
    world.pass(DAY);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.pass(9 * DAY);
    assert_eq!([a, b].map(|who| copies(&world, who)), [[1], [1]]);
    assert!(fetch(&mut world, b));
    world.check(&[a, b]);
}

/// An application that was asleep, still logged in, asks for news before it deletes anything for good.
#[test]
fn news_before_the_daily_work() {
    let mut world = World::new();
    world.server.page = 1000;
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "words");
    world.settle();
    let since = world.now;
    world.pass(20 * MINUTE);
    world.record(c, Scope::Main, erase(&[1], None));
    world.settle();
    world.pass(6 * DAY + 20 * HOUR);
    let hidden = *world.phones[b].engine.hidden.values().next().unwrap();
    let engine = &mut world.phones[b].engine;
    engine.session.as_mut().unwrap().until = u64::MAX;
    engine.meta.reported = world.now - 20 * HOUR;
    // Its call is still open, and nobody looks at it.
    let asleep = core::mem::take(&mut world.phones[b].tasks);
    world.phones[b].wake = None;
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.work();
    world.now = hidden + 7 * DAY + HOUR;
    world.phones[b].tasks = asleep;
    world.phones[b].events.clear();
    world.must(b, Command::Tick(()));
    world.pass(HOUR);
    let erases = |event: &Event| matches!(event, Event::Merged(merged) if merged.body == erase(&[1], None));
    assert!(!world.phones[b].events.iter().any(erases));
    assert_eq!(copies(&world, b), [1]);
}

/// Whatever a device is busy with, and whatever of it fails every time: whoever is to go goes.
#[test]
fn a_removal_from_every_state() {
    let calls: [super::server::Which; 13] = [
        |_| false,
        |call| matches!(call, Call::Wait(_)),
        |call| matches!(call, Call::Append(_)),
        |call| matches!(call, Call::Snapshots(_)),
        |call| matches!(call, Call::PutSnapshot(_)),
        |call| matches!(call, Call::GetPart(_)),
        |call| matches!(call, Call::ConfirmRead(_)),
        |call| matches!(call, Call::Blobs(_)),
        |call| matches!(call, Call::DeleteBlobs(_)),
        |call| matches!(call, Call::Keep(_)),
        |call| matches!(call, Call::OldKeys(_)),
        |call| matches!(call, Call::PutKeys(_)),
        |call| matches!(call, Call::Wait(_) | Call::Append(_) | Call::Snapshots(_) | Call::GetPart(_)),
    ];
    for state in 0..5 {
        for (number, fails) in calls.into_iter().enumerate() {
            let mut world = World::new();
            let [a, b, c, old] = with_an_old_one(&mut world);
            (100..150).for_each(|id| world.copy(b, id, "words"));
            world.settle();
            world.pass(DAY);
            let since = world.now;
            world.pass(20 * MINUTE);
            world.server.compact();
            world.server.fails = Some((device(&world, a), fails));
            let now = world.now;
            let log = device(&world, c);
            match state {
                // Reading, and after a restart.
                0 => world.copy(c, 2, "words"),
                1 => world.restart(a),
                2 => world.phones[a].engine.starting = Some(Default::default()),
                3 => {
                    let engine = &mut world.phones[a].engine;
                    engine.note_hole(Scope::Main, log, 1);
                    engine.heal_at = now;
                }
                // There is nothing to make it anew from.
                _ => {
                    let log = end_log(device(&world, old), LogHead::default());
                    sign(&mut world, c, log);
                }
            }
            world.copy(a, 3, "words");
            world.must(a, Command::Listen(true));
            world.pass(3 * HOUR);
            assert!(!has_left(&world, c));
            let since = (number % 2 == 0).then_some(since);
            let command = revoke(&world, c, since);
            world.must(a, command);
            world.pass(HOUR);
            assert!(has_left(&world, c), "{state} {number}");
        }
    }
}

/// As long as a term is changed again and again nothing leaves the server for its age, and then the last one counts.
#[test]
fn many_changes_of_a_term() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    world.copy(a, 1, "words");
    world.pass(10 * DAY);
    set(&mut world, a, &KEEP[0], 300);
    world.pass(8 * DAY);
    for days in 1..100 {
        set(&mut world, c, &KEEP[0], if days == 5 { 200 } else { 1 + days % 2 });
        world.pass(MINUTE);
    }
    for who in [a, b] {
        let engine = &world.phones[who].engine;
        assert_eq!(engine.meta.allowed.len(), 1);
        assert_eq!(engine.terms(world.now + 6 * DAY).copies, 0);
        let later = world.now + 8 * DAY;
        assert_eq!((later / 1000 - u64::from(engine.terms(later).copies)) / (DAY / 1000), 2);
        world.check_rows(who);
    }
}

/// Longer and shorter again while a device is off: to that one nothing seems to have changed, but the week begins anew.
#[test]
fn a_term_that_seems_unchanged() {
    for key in KEEP {
        let mut world = World::new();
        world.server.page = 1000;
        let [a, b, c] = three(&mut world);
        set(&mut world, a, &key, 30);
        photo_of(&mut world, a, 1);
        world.pass(10 * DAY);
        world.phones[b].online = false;
        set(&mut world, a, &key, 400);
        world.pass(60 * DAY);
        let since = world.now;
        world.pass(20 * MINUTE);
        set(&mut world, c, &key, 30);
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.pass(5 * DAY);
        let command = revoke(&world, c, Some(since));
        world.must(a, command);
        world.pass(20 * DAY);
        assert!(fetch(&mut world, b));
        world.check(&[a, b]);
    }
}

/// The server was restored from a backup that has neither the space nor the person.
#[test]
fn a_new_invitation_for_an_old_space() {
    let mut world = World::new();
    let [a, b, _] = three(&mut world);
    world.copy(a, 1, "words");
    world.settle();
    let mut backup = super::server::Server::new();
    backup.stranger = true;
    let now = world.now;
    world.server.restore(backup, now - DAY);
    world.pass(3 * HOUR);
    assert!(world.server.chain.is_none());
    assert!(world.warnings(a).contains(&Warning::InviteGone(())));
    let create = |who: usize| Create { invite: Some(INVITE), member: None, session: session(who as u8 + 1) };
    assert_eq!(world.command(b, Command::Create(create(b))), Err(Error::State));
    world.must(a, Command::Create(create(a)));
    world.pass(3 * HOUR);
    assert!(world.server.chain.is_some());
    world.check(&[a, b]);
}

/// Another device is quicker with the keys of an epoch than its link is here.
#[test]
fn keys_of_an_epoch_to_come() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let d = world.connect(a);
    world.server.keys_page = 1;
    (1..6).for_each(|id| photo_of(&mut world, a, id));
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    world.phones[b].online = false;
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.settle();
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    until(&mut world, b, |call| matches!(call, Call::OldKeys(api::OldKeys { after: Some(_), .. })));
    world.phones.iter_mut().for_each(|phone| phone.events.clear());
    let command = revoke(&world, d, None);
    world.must(a, command);
    for _ in 0..500 {
        (0..world.phones[a].tasks.len()).any(|index| world.step(a, index));
    }
    assert!(has_left(&world, d));
    // One that no link will ever begin is of no use to anybody.
    let blob = *world.server.blobs.iter().find(|(_, blob)| blob.key.is_some()).unwrap().0;
    world.pass(HOUR);
    let missing = |world: &World, who: usize| {
        world.phones[who].events.iter().filter(|event| matches!(event, Event::Missing(_))).count()
    };
    assert_eq!([missing(&world, a), missing(&world, b)], [0, 0]);
    world.server.blobs.get_mut(&blob).unwrap().key.as_mut().unwrap().epoch = 1000;
    world.phones[b].engine.meta.check_keys = true;
    world.must(b, Command::Tick(()));
    world.pass(HOUR);
    assert!(missing(&world, b) > 0);
}

/// A clock that was two years ahead for some hours leaves nothing behind.
#[test]
fn a_clock_far_ahead() {
    for restarts in [false, true] {
        let mut world = World::new();
        let [a, b, _] = three(&mut world);
        let key = SettingKey::Ghost(Ghost::Read);
        let choose = |world: &mut World, who: usize, value: u32| {
            world.phones[who].view.settings.insert(key.clone(), Value::Number(value));
            world.must(who, Command::Set(Setting { key: key.clone(), value: Value::Number(value) }));
        };
        choose(&mut world, a, 0);
        world.settle();
        world.phones[b].ahead = 2 * 365 * DAY;
        world.must(b, Command::Tick(()));
        choose(&mut world, b, 1);
        choose(&mut world, b, 0);
        choose(&mut world, b, 1);
        world.copy(b, 1, "words");
        world.pass(3 * HOUR);
        assert!(world.warnings(b).contains(&Warning::Clock(())));
        assert_eq!(world.state(a, Scope::Main).setting(&key), Some(&Value::Number(0)));

        world.phones[b].ahead = 0;
        if restarts {
            world.restart(b);
        }
        world.must(b, Command::Tick(()));
        world.pass(2 * HOUR);
        assert_eq!(copies(&world, a), [1]);
        assert_eq!(world.state(a, Scope::Main).setting(&key), Some(&Value::Number(1)));
        world.phones[b].view.settings.insert(key.clone(), Value::Number(0));
        choose(&mut world, a, 0);
        world.record(a, Scope::Main, erase(&[1], None));
        world.pass(HOUR);
        assert_eq!(world.state(b, Scope::Main).setting(&key), Some(&Value::Number(0)));
        assert!(!world.phones[b].engine.hidden.is_empty());
        world.pass(9 * DAY);
        assert!(world.phones[b].engine.hidden.is_empty());
        world.check(&[a, b]);
    }
}

/// The clock jumps while the device is connected, and something is erased just then.
#[test]
fn erased_by_a_clock_far_ahead() {
    for restarts in [false, true] {
        let mut world = World::new();
        let [a, b, _] = three(&mut world);
        photo_of(&mut world, a, 1);
        world.phones[b].ahead = 2 * 365 * DAY;
        world.record(a, Scope::Main, erase(&[1], None));
        world.settle();
        let engine = &world.phones[b].engine;
        assert!(engine.hidden.values().chain(engine.kept.values()).any(|at| *at > world.now + DAY));
        world.phones[b].ahead = 0;
        if restarts {
            world.restart(b);
        }
        world.pass(5 * DAY);
        assert!(!world.phones[b].engine.hidden.is_empty());
        world.pass(4 * DAY);
        let engine = &world.phones[b].engine;
        assert!(engine.hidden.is_empty() && engine.kept.is_empty());
        world.check(&[a, b]);
    }
}

/// `by` disconnects a device and then ends its log earlier.
fn take_back(world: &mut World, by: usize, who: usize, end: LogHead) {
    let command = revoke(world, who, None);
    world.must(by, command);
    world.settle();
    let log = end_log(device(world, who), end);
    sign(world, by, log);
    let chain = world.server.chain.as_ref().unwrap();
    let left = |d: &&crate::chain::Device| d.keys.id == device(world, who) && d.left.is_some();
    assert_eq!(chain.devices().iter().find(left).and_then(|d| d.left.as_ref()).unwrap().log, end);
}

/// Two devices have erased by time. When neither counts any more, all of it is there again, and stays.
#[test]
fn two_erasures_by_time() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let old = world.connect(a);
    world.copy(a, 1, "words");
    world.pass(HOUR);
    let until = Some((world.now / 1000) as u32);
    world.record(old, Scope::Main, erase(&[], until));
    world.pass(HOUR);
    world.copy(a, 2, "words");
    world.copy(b, 3, "words");
    world.pass(DAY + HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    let until = Some((world.now / 1000) as u32);
    world.record(c, Scope::Main, erase(&[], until));
    world.settle();
    assert!(copies(&world, a).is_empty());
    take_back(&mut world, c, old, LogHead::default());
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.pass(HOUR);
    for days in [0, 20] {
        world.pass(days * DAY);
        assert_eq!([a, b].map(|who| copies(&world, who)), [[1, 2, 3], [1, 2, 3]]);
    }
    world.check(&[a, b]);
}

/// A device that has begun with a snapshot tells the same as those that have read the records.
#[test]
fn begun_with_a_snapshot() {
    let mut world = World::new();
    let [a, b, c] = three(&mut world);
    let old = world.connect(a);
    for id in 1..4 {
        world.copy(a, id, "words");
    }
    world.copy(old, 4, "words");
    world.pass(DAY + HOUR);
    let snapshot = |world: &mut World, who: usize| {
        let now = world.now;
        world.phones[who].engine.fresh(now, Scope::Main).records = 1_000_000;
        world.must(who, Command::Tick(()));
        world.settle();
    };
    snapshot(&mut world, b);
    // Nothing can be taken back that every snapshot has.
    let known = world.server.logs[&device(&world, old)].log.head;
    world.copy(old, 5, "words");
    world.settle();
    let since = world.now;
    world.pass(20 * MINUTE);
    world.record(c, Scope::Main, erase(&[1, 2], None));
    world.copy(c, 50, "words");
    world.settle();
    snapshot(&mut world, a);
    world.server.compact();
    let d = world.connect(a);
    world.pass(HOUR);
    world.phones[d].online = false;
    take_back(&mut world, c, old, known);
    let command = revoke(&world, c, Some(since));
    world.must(a, command);
    world.pass(HOUR);
    world.phones[d].online = true;
    world.must(d, Command::Listen(true));
    world.pass(20 * DAY);
    assert_eq!([a, b, d].map(|who| copies(&world, who)), [[1, 2, 3, 4]; 3]);
    let gone = |who: &usize| world.phones[*who].view.gone.copies.keys().map(|(_, key)| key.id).collect::<Vec<_>>();
    assert!([a, b, d].iter().all(|who| gone(who) == [5, 50]));
    world.check(&[a, b, d]);
}

/// Twice the records in one answer take about twice the time, however much has changed before them.
#[test]
fn reading_takes_no_longer_with_all_that_has_changed() {
    let time = |many: u32| {
        let mut world = World::new();
        let a = world.first();
        let now = world.now;
        let engine = &mut world.phones[a].engine;
        let chain = engine.chain.as_ref().unwrap();
        let (account, chain) = (chain.account, chain.head());
        let start = std::time::Instant::now();
        for id in 1..=many {
            let (log_seq, prev) = (u64::from(id), [0; 32]);
            let header = Header { account, scope: Scope::Main, epoch: 0, device: [7; 16], log_seq, prev, chain };
            let contents = logs::Contents::Record(Box::new(copy(id, 1, "words")));
            engine.apply(now, logs::Read { scope: Scope::Main, header, size: 100, contents });
        }
        start.elapsed()
    };
    // The best of some, and more than once: other programs may take the time of one.
    let best = |many| (0..3).map(|_| time(many)).min().unwrap();
    let times: Vec<_> = (0..5).map(|_| (best(4000), best(8000))).collect();
    assert!(times.iter().any(|(once, twice)| *twice < *once * 3), "{times:?}");
}
