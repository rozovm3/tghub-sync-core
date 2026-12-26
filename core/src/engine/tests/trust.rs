//! A stolen device, and what comes of what it has written.

use super::world::*;
use super::*;
use crate::api::{Position, Snapshot};
use crate::chain::{Link, LogHead};
use crate::engine::Error;
use crate::envelope::Envelope;
use crate::keys::{Purpose, scope_key};
use crate::merge::{SeenIn, Slot};
use crate::record::*;

const SPOILER: SettingKey = SettingKey::Server(crate::record::Server::KeepMedia);
const COPIES: SettingKey = SettingKey::Server(crate::record::Server::KeepCopies);

fn device(world: &World, who: usize) -> Id {
    world.phones[who].engine.id()
}

fn set(world: &mut World, who: usize, key: SettingKey, value: u32) {
    world.phones[who].view.settings.insert(key.clone(), Value::Number(value));
    world.must(who, Command::Set(Setting { key, value: Value::Number(value) }));
}

fn revoke(world: &World, who: usize, since: u64) -> Command {
    Command::Revoke(Revoke { device: device(world, who), ended: false, since: Some(since) })
}

/// Where the log of a device ends for all others.
pub fn end(world: &World, who: usize) -> LogHead {
    let chain = world.server.chain.as_ref().unwrap();
    let device = chain.devices().iter().find(|d| d.keys.id == device(world, who)).unwrap();
    device.left.as_ref().unwrap().log
}

fn copies(world: &World, who: usize) -> Vec<u32> {
    world.phones[who].view.shown.copies.keys().map(|(_, key)| key.id).collect()
}

fn gone(world: &World, who: usize) -> Vec<Lost> {
    let gone = |event: &Event| if let Event::Gone(gone) = event { Some(gone.what.clone()) } else { None };
    world.phones[who].events.iter().filter_map(gone).collect()
}

/// Three devices, the third of which is stolen, and the moment of that. It has been used since.
fn theft(world: &mut World) -> ([usize; 3], u64, u64) {
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    for id in 1..5 {
        world.copy(a, id, "words");
    }
    world.copy(c, 5, "from its owner");
    set(world, a, SPOILER, 90);
    world.pass(25 * HOUR);
    let (since, last) = (world.now, world.server.logs[&device(world, c)].log.head.seq);
    world.pass(20 * MINUTE);
    let peer = key(1).peer;
    world.copy(c, 50, "made up");
    world.record(
        c,
        Scope::Main,
        Body::EraseMessages(EraseMessages { peer, ids: vec![at(1), at(2)], until: None }),
    );
    world.record(c, Scope::Main, Body::Seen(Seen { peer, root: None, last: at(1_000_000) }));
    set(world, c, SPOILER, 1);
    world.copy(c, 51, "seen by all");
    // "Seen" marks take their time.
    world.settle();
    // `b` has seen it too, but the other one was quicker.
    world.copy(b, 51, "seen by all");
    world.settle_for(MINUTE);
    assert_eq!(copies(world, a), [3, 4, 5, 50, 51]);
    ([a, b, c], since, last)
}

fn taken_back(world: &mut World, [a, b, c]: [usize; 3], last: u64) {
    world.check(&[a, b]);
    assert_eq!(end(world, c).seq, last);
    for who in [a, b] {
        assert_eq!(copies(world, who), [1, 2, 3, 4, 5, 51]);
        assert_eq!(world.phones[who].view.settings[&SPOILER], Value::Number(90));
        assert!(world.phones[who].view.seen.is_empty());
        assert!(world.phones[who].engine.meta.distrust.is_empty());
    }
}

#[test]
fn what_a_stolen_device_wrote_is_taken_back() {
    let mut world = World::new();
    let (who @ [a, b, c], since, last) = theft(&mut world);
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    taken_back(&mut world, who, last);
    assert_eq!(world.phones[c].engine.meta.stop, Some(Stop::Removed(())));
    for who in [a, b] {
        assert!(gone(&world, who).contains(&Lost::Message(Target::Copy(key(50)))));
        let erased = EraseMessages { peer: PEER, ids: vec![at(1), at(2)], until: None };
        let erased = Merged { scope: Scope::Main, body: Body::EraseMessages(erased) };
        assert!(world.phones[who].events.contains(&Event::Returned(erased)));
        assert!(gone(&world, who).contains(&Lost::Seen(SeenIn { peer: key(1).peer, root: None })));
        let events = world.phones[who].events.iter();
        let events = events.filter(|event| matches!(event, Event::Removed(_) | Event::Distrusted(_)));
        assert!(matches!(events.collect::<Vec<_>>()[..], [Event::Removed(_), Event::Distrusted(_)]));
    }
    // Everything goes on.
    let d = world.connect(b);
    world.pass(3 * DAY);
    world.check(&[a, b, d]);
    assert!(world.warnings(a).is_empty() && world.warnings(b).is_empty(), "{:?}", world.warnings(b));
}

/// Whatever goes wrong at any moment, also between the two links.
#[test]
fn a_crash_while_it_is_taken_back() {
    use Trouble::*;
    let mut struck = 0;
    for trouble in
        [CallLost, AnswerLost, DiesAtOnce, DiesBeforeSaving, DiesBetweenStores, DiesAfterSaving, DiesWaiting]
    {
        for at in 1.. {
            let mut world = World::new();
            let (who @ [a, _, c], since, last) = theft(&mut world);
            let of_output = !matches!(trouble, CallLost | AnswerLost | DiesWaiting);
            let before = if of_output { world.outputs } else { world.calls };
            world.trouble = Some((trouble, before + at));
            let command = revoke(&world, c, since);
            world.must(a, command);
            // Only what matters: the links, and what is read because of them.
            world.settle_for(10 * MINUTE);
            let over = world.trouble.take().is_some() || at > 60;
            world.pass(DAY);
            taken_back(&mut world, who, last);
            assert_eq!(world.server.links.len(), 5, "{trouble:?} {at}");
            if over {
                break;
            }
            struck += 1;
        }
    }
    assert!(struck > 100, "{struck}");
}

/// The application ends exactly between the two links and is not opened for days. Nobody else takes its place.
#[test]
fn a_long_pause_between_the_links() {
    let mut world = World::new();
    let (who @ [a, _, c], since, last) = theft(&mut world);
    let command = revoke(&world, c, since);
    world.must(a, command);
    until(&mut world, a, |call| matches!(call, Call::Snapshots(())));
    assert_eq!(world.server.links.len(), 4);
    world.phones[a].online = false;
    world.restart(a);
    world.pass(10 * DAY);
    assert_eq!(world.server.links.len(), 4);
    assert!(end(&world, c).seq > last);
    world.phones[a].online = true;
    world.restart(a);
    world.settle();
    taken_back(&mut world, who, last);
}

/// It has been removed without a moment, by somebody else even.
#[test]
fn it_is_noticed_later() {
    let mut world = World::new();
    let (who @ [a, b, c], since, last) = theft(&mut world);
    world.must(b, Command::Revoke(Revoke { device: device(&world, c), ended: true, since: None }));
    world.settle();
    let again = Command::Revoke(Revoke { device: device(&world, c), ended: false, since: None });
    assert_eq!(world.command(a, again), Err(Error::Invalid));
    let command = revoke(&world, c, since);
    world.must(a, command.clone());
    world.settle();
    taken_back(&mut world, who, last);
    // Once more changes nothing, nor does a later moment.
    let links = world.server.links.len();
    world.must(a, command);
    let later = revoke(&world, c, world.now - MINUTE);
    world.must(b, later);
    world.settle();
    assert_eq!(world.server.links.len(), links);
    taken_back(&mut world, who, last);
}

/// Only what trusted devices have seen counts, and who has seen it says so in its report.
#[test]
fn another_device_knows_more() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    world.phones[a].online = false;
    let first = world.server.logs[&device(&world, c)].log.head.seq;
    world.copy(c, 1, "from its owner");
    world.pass(DAY);
    let last = world.server.logs[&device(&world, c)].log.head.seq;
    // The report of `b` with all of that.
    world.pass(DAY + HOUR);
    let since = world.now;
    world.copy(c, 2, "made up");
    world.pass(MINUTE);
    // It lies about its own time and its own log.
    let at = (since / 1000 - 60) as u32;
    let seq = world.server.logs[&device(&world, c)].log.head.seq;
    let reached = vec![Reached { device: device(&world, c), seq, hash: [1; 32] }];
    let report = Report { at, understands: UNDERSTANDS, reached, held: vec![] };
    world.phones[c].engine.write(world.now, Scope::Main, Body::Report(report));
    world.copy(c, 3, "made up");
    world.pass(MINUTE);
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    world.check(&[a, b]);
    let end = end(&world, c).seq;
    assert!(first < end && last <= end && end < seq);
    assert_eq!(copies(&world, a), [1]);
}

/// Two are stolen together. What one of them says of the other does not count once it has been disconnected.
#[test]
fn a_stolen_device_vouches_for_another() {
    let mut world = World::new();
    let ([a, b, c], since, last) = theft(&mut world);
    let head = world.server.logs[&device(&world, c)].log.head;
    let reached = vec![Reached { device: device(&world, c), seq: head.seq, hash: head.hash }];
    let at = (since / 1000 - 60) as u32;
    let report = Report { at, understands: UNDERSTANDS, reached, held: vec![] };
    world.phones[b].engine.write(world.now, Scope::Main, Body::Report(report));
    world.settle();
    let by = device(&world, b);
    let told = world.state(a, Scope::Main).reached_by(&device(&world, c), since / 1000, &[by]);
    assert_eq!(told, Some(head));
    world.must(a, Command::Revoke(Revoke { device: by, ended: false, since: None }));
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert_eq!(end(&world, c).seq, last);
    world.check(&[a]);
}

#[test]
fn it_is_not_known_what_it_had_written() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.phones[a].online = false;
    let away = world.now;
    world.copy(b, 1, "words");
    world.pass(25 * HOUR);
    // `c` has just come and knows only how it is now.
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.settle();
    let c = world.connect(a);
    let command = revoke(&world, b, away + HOUR);
    assert_eq!(world.command(c, command), Err(Error::TooYoung));
    world.pass(25 * HOUR);
    let id = device(&world, b);
    // Nothing before `c` came, but `a` had reported that; from a report without `b` nothing follows.
    world.phones[c].engine.marks.retain(|(log, ..), mark| *log != id || mark.at > away + 25 * HOUR);
    let command = revoke(&world, b, away + HOUR);
    let later = revoke(&world, b, world.now + 1);
    assert_eq!(world.command(c, later), Err(Error::Invalid));
    let itself = revoke(&world, c, away);
    assert_eq!(world.command(c, itself), Err(Error::Invalid));
    // It goes, with all it has written: that counts until somebody who knows says the same.
    world.must(c, command.clone());
    world.settle();
    assert_eq!(world.warnings(c), [Warning::StillCounts(id)]);
    assert_eq!((end(&world, b), copies(&world, c)), (world.server.logs[&id].log.head, vec![1]));
    // `a` does know.
    world.must(a, command);
    world.settle();
    world.check(&[a, c]);
    assert!(copies(&world, a).is_empty() && copies(&world, c).is_empty());
}

/// Connected by whoever had the stolen one: nothing of it counts.
#[test]
fn a_device_that_came_later() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(25 * HOUR);
    let since = world.now;
    let c = world.connect(b);
    world.copy(c, 1, "made up");
    world.settle();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert_eq!(end(&world, c), LogHead::default());
    assert!(copies(&world, a).is_empty());
    world.check(&[a, b]);
    // The server has deleted what is behind the end, and a new device does not stumble over that.
    let id = device(&world, c);
    world.server.logs.get_mut(&id).unwrap().envelopes.clear();
    world.copy(a, 2, "words");
    let d = world.connect(a);
    world.restart(b);
    world.settle();
    world.check(&[a, b, d]);
}

/// A snapshot from before the theft is enough, and what the server has deleted behind the end does no harm.
#[test]
fn it_is_made_anew_from_a_snapshot() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    for id in 100..160 {
        world.copy(a, id, "words");
    }
    world.settle();
    let snapshots = world.server.snapshots.len();
    assert!(snapshots > 0);
    let since = world.now;
    world.pass(10 * MINUTE);
    world.copy(c, 1, "made up");
    world.settle();
    // What all have read and a snapshot has.
    let covers: Vec<Position> = world.server.snapshots[0].covers.clone();
    for Position { device, seq } in covers {
        world.server.logs.get_mut(&device).unwrap().envelopes.retain(|number, _| *number > seq);
    }
    let id = device(&world, c);
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    world.check(&[a, b]);
    assert_eq!(world.phones[b].view.shown.copies.len(), 60);
    assert_eq!(gone(&world, b), [Lost::Message(Target::Copy(key(1)))]);
    // Now everything of it is deleted, and more snapshots follow.
    world.server.logs.get_mut(&id).unwrap().envelopes.clear();
    for id in 200..290 {
        world.copy(b, id, "words");
    }
    world.settle();
    assert!(world.server.calls["snapshot"] > snapshots);
    let newest = &world.server.snapshots[0];
    let covered = newest.covers.iter().find(|position| position.device == id).unwrap().seq;
    assert_eq!(covered, world.server.logs[&id].log.head.seq);
    world.restart(a);
    let d = world.connect(b);
    world.check(&[a, b, d]);
}

/// A copy that nobody has sent, because it was erased first: this device still has it.
#[test]
fn a_copy_erased_before_it_was_sent() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(10 * MINUTE);
    world.phones[b].online = false;
    world.copy(b, 7, "words");
    let until = Some((world.now / 1000) as u32);
    world.record(c, Scope::Main, Body::EraseMessages(EraseMessages { peer: PEER, ids: vec![], until }));
    world.settle();
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    assert!(copies(&world, b).is_empty() && world.phones[b].view.hidden.copies.len() == 1);
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert_eq!((copies(&world, a), copies(&world, b)), (vec![7], vec![7]));
    world.check(&[a, b]);
}

/// Made up and erased by the same device: neither the copy nor its version may come back with the erasure.
#[test]
fn what_was_made_up_and_erased() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(10 * MINUTE);
    let captured = (world.now / 1000) as u32;
    for id in [7, 8] {
        world.copy(c, id, "made up");
        world.record(c, Scope::Main, version(id, 1_700_000_100, captured));
    }
    world.settle();
    let messages = EraseMessages { peer: PEER, ids: vec![at(7)], until: None };
    world.record(c, Scope::Main, Body::EraseMessages(messages));
    let versions = EraseVersions { peer: PEER, keys: vec![], until: Some(captured) };
    world.record(c, Scope::Main, Body::EraseVersions(versions));
    world.settle();
    let hidden = &world.phones[a].view.hidden;
    assert_eq!((hidden.copies.len(), hidden.versions.len()), (1, 2));
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    for who in [a, b] {
        let view = &world.phones[who].view;
        assert_eq!((&view.shown, &view.hidden), (&Saved::default(), &Saved::default()));
    }
    world.check(&[a, b]);
}

/// In its own snapshot a stolen device can put any reports into the mouths of the others.
#[test]
fn reports_from_its_own_snapshot() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(10 * MINUTE);
    for who in [a, b] {
        world.phones[who].online = false;
    }
    let (by, id) = (device(&world, b), device(&world, c));
    for number in 1..60 {
        if number == 20 {
            let head = world.server.logs[&id].log.head;
            let reached = vec![Reached { device: id, seq: head.seq, hash: head.hash }];
            let at = (since / 1000 - 20 * 24 * 60 * 60) as u32;
            let report = Report { at, understands: UNDERSTANDS, reached, held: vec![] };
            let now = world.now / 1000;
            world.phones[c].engine.states[0].apply(by, Body::Report(report), now);
        }
        world.copy(c, number, "made up");
        world.settle_for(MINUTE);
    }
    world.settle();
    assert_eq!(world.server.snapshots[0].device, id);
    world.server.compact();
    for who in [a, b] {
        world.phones[who].online = true;
        world.must(who, Command::Listen(true));
    }
    world.settle();
    let d = world.connect(a);
    world.pass(25 * HOUR);
    assert_eq!(world.phones[d].engine.meta.begun, [id]);
    let read = |world: &World, who: usize| world.phones[who].engine.read_before(&id, since).map(|head| head.seq);
    assert_eq!(read(&world, d), None);
    // With another snapshot it would have believed them.
    world.phones[d].engine.meta.begun.clear();
    assert!(read(&world, d).is_some_and(|seq| seq >= 20));
    // Who was there knows better.
    world.phones[a].engine.distrust(id, since);
    assert!(world.phones[a].engine.meta.distrust[0].end.seq < 20);
}

/// A report from before the end was lowered names records that a new device will never get. Nothing is withheld.
#[test]
fn a_report_from_before_it_was_taken_back() {
    let mut world = World::new();
    let ([a, b, c], since, last) = theft(&mut world);
    let head = world.server.logs[&device(&world, c)].log.head;
    let reached = vec![Reached { device: device(&world, c), seq: head.seq, hash: head.hash }];
    let report = Report { at: (world.now / 1000) as u32, understands: UNDERSTANDS, reached, held: vec![] };
    world.phones[b].engine.write(world.now, Scope::Main, Body::Report(report));
    world.settle();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert_eq!(end(&world, c).seq, last);
    let d = world.connect(a);
    let warned = |event: &Event| matches!(event, Event::Warning(_));
    assert!(!world.phones[d].events.iter().any(warned), "{:?}", world.phones[d].events);
    world.check(&[a, b, d]);
}

/// What it has dated in the future waits. When the device has gone it counts as of that moment, and not only after a
/// restart.
#[test]
fn what_waits_is_settled_with_its_device() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let id = device(&world, c);
    let change = world.phones[c].engine.states[0].change(id, SPOILER, Value::Number(1), world.now + 3 * DAY);
    world.phones[c].engine.write(world.now, Scope::Main, Body::Change(change));
    world.settle();
    let waits = |world: &World, who: usize| {
        world.phones[who].engine.states[0].all_slots().any(|slot| matches!(slot, Slot::Waiting(_)))
    };
    assert!(waits(&world, a) && waits(&world, b));
    world.must(a, Command::Revoke(Revoke { device: id, ended: false, since: None }));
    world.settle();
    assert!(!waits(&world, a) && !waits(&world, b));
    world.pass(4 * DAY);
    for who in [a, b] {
        assert_eq!(world.phones[who].view.settings[&SPOILER], Value::Number(1));
    }
    world.check(&[a, b]);
}

/// It has missed the links, the secret since, and all records: the links come first, then the snapshot.
#[test]
fn a_device_comes_back_after_a_removal() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    world.phones[b].online = false;
    world.must(a, Command::Revoke(Revoke { device: device(&world, c), ended: false, since: None }));
    world.settle();
    for id in 1..60 {
        world.copy(a, id, "words");
        world.settle_for(MINUTE);
    }
    world.server.compact();
    let id = device(&world, a);
    let read = world.phones[b].engine.logs[&id].log.head.seq;
    assert!(world.server.logs[&id].deleted() > read);
    world.phones[b].events.clear();
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    let missed = |event: &Event| matches!(event, Event::Warning(_));
    assert!(!world.phones[b].events.iter().any(missed), "{:?}", world.phones[b].events);
    world.check(&[a, b]);
}

/// Both snapshots have it and the records are gone: then nobody could begin from anything.
#[test]
fn it_is_too_late_to_take_it_back() {
    let mut world = World::new();
    let ([a, b, c], since, last) = theft(&mut world);
    let covers: Vec<Position> =
        world.server.logs.iter().map(|(id, log)| Position { device: *id, seq: log.log.head.seq }).collect();
    let snapshot = Snapshot { scope: Scope::Main, device: device(&world, a), blob: [1; 16], covers };
    world.server.snapshots = vec![snapshot];
    world.server.compact();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert!(end(&world, c).seq > last);
    let id = device(&world, c);
    assert!(world.phones[a].events.contains(&Event::Warning(Warning::StillCounts(id))));
    assert!(world.phones[a].engine.meta.distrust.is_empty());
    world.check(&[a, b]);
}

/// The only snapshot is its own, and what it says of it does not count.
#[test]
fn it_has_written_the_only_snapshot() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(10 * MINUTE);
    for who in [a, b] {
        world.phones[who].online = false;
    }
    for id in 1..60 {
        world.copy(c, id, "made up");
    }
    world.settle();
    let id = device(&world, c);
    assert_eq!(world.server.snapshots[0].device, id);
    // It says that it covers nothing of its own.
    world.server.snapshots[0].covers.retain(|position| position.device != id);
    world.server.compact();
    for who in [a, b] {
        world.phones[who].online = true;
        world.must(who, Command::Listen(true));
    }
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    assert!(world.phones[a].events.contains(&Event::Warning(Warning::StillCounts(id))));
    world.check(&[a, b]);
}

/// Two snapshots at once: the later one covers less and is dropped.
#[test]
fn another_snapshot_was_quicker() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..60 {
        world.copy(a, id, "words");
    }
    until(&mut world, a, |call| matches!(call, Call::PutSnapshot(_)));
    let covers =
        world.server.logs.iter().map(|(id, log)| Position { device: *id, seq: log.log.head.seq }).collect();
    let snapshot = Snapshot { scope: Scope::Main, device: device(&world, b), blob: [1; 16], covers };
    world.server.snapshots = vec![snapshot];
    let blobs = world.server.blobs.len();
    world.settle();
    assert!(world.phones[a].engine.meta.written.is_empty());
    assert_eq!(world.server.blobs.len(), blobs - 1);
    world.check(&[a, b]);
}

/// A server that does not know such a link yet.
#[test]
fn the_second_link_is_refused() {
    let mut world = World::new();
    let (who @ [a, _, c], since, last) = theft(&mut world);
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.server.refuses_ends = true;
    world.settle();
    assert_eq!(world.server.links.len(), 4);
    assert!(world.warnings(a).contains(&Warning::StillCounts(device(&world, c))));
    let list = |event: &Event| if let Event::Devices(list) = event { Some(list.devices.clone()) } else { None };
    let list = world.phones[a].events.iter().rev().find_map(list).unwrap();
    assert!(list.iter().any(|known| known.id == device(&world, c) && known.pending && !known.connected));
    // As long as it may still come, nothing is deleted for good here.
    world.pass(9 * DAY);
    assert_eq!(world.phones[a].view.hidden.copies.len(), 2);
    world.server.refuses_ends = false;
    world.pass(2 * HOUR);
    taken_back(&mut world, who, last);
}

/// Copies too old for the server are in no snapshot. A device that has them keeps them.
#[test]
fn old_copies_are_not_lost() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.copy(a, 1, "old");
    world.pass(25 * HOUR);
    set(&mut world, a, COPIES, 10);
    world.pass(20 * DAY);
    for id in 100..160 {
        world.copy(a, id, "words");
    }
    world.settle();
    // It is lifted again, so nothing in the state says any more that something is missing.
    set(&mut world, a, COPIES, 0);
    world.settle();
    let since = world.now;
    // Both remember it, also when a later snapshot covers the record that lifted it.
    let term = ((since - 10 * DAY) / 1000) as u32;
    assert!([a, b].iter().all(|who| world.phones[*who].engine.meta.left_out.abs_diff(term) < 3600));
    world.pass(10 * MINUTE);
    world.copy(c, 2, "made up");
    world.settle();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    for who in [a, b] {
        assert_eq!(gone(&world, who), [Lost::Message(Target::Copy(key(2)))]);
        assert_eq!(world.phones[who].view.shown.copies.len(), 61);
        assert!(world.phones[who].view.shown.copies.contains_key(&(Scope::Main, key(1))));
    }
    assert!(world.state(a, Scope::Main) == world.state(b, Scope::Main));
}

/// Recent positions are known exactly, old ones roughly, and the last one always.
#[test]
fn positions_are_thinned_out() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(DAY);
    let start = world.now;
    for id in 1..30 {
        world.copy(b, id, "words");
        world.pass(10 * MINUTE);
    }
    let count = |world: &World| {
        let marks = world.phones[a].engine.marks.iter();
        marks.filter(|((log, _), mark)| *log == device(world, b) && mark.at >= start).count()
    };
    assert!(count(&world) >= 29);
    world.phones[b].online = false;
    world.pass(3 * DAY);
    assert!((4..=7).contains(&count(&world)), "{}", count(&world));
    world.pass(40 * DAY);
    assert_eq!(count(&world), 1);
    world.check_rows(a);
}

/// Somebody has begun an epoch without having the secret of the one before.
#[test]
fn a_secret_that_nobody_has_passed_on() {
    let mut world = World::new();
    let a = world.first();
    let (b, c, d) = (world.connect(a), world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    for (who, target) in [(b, c), (a, d)] {
        let device = device(&world, target);
        world.must(who, Command::Revoke(Revoke { device, ended: false, since: None }));
        world.settle();
        world.copy(b, target as u32, "words");
        world.settle();
        world.phones[a].engine.secrets.remove(&(Scope::Main, 1));
    }
    let last = Link::read(world.server.links.last().unwrap()).unwrap().0;
    let crate::chain::Body::Revoke { rotations, .. } = last.body else { panic!() };
    assert_eq!(rotations[0].previous.as_ref().unwrap().epoch, 0);
    let e = world.connect(b);
    assert_eq!(world.phones[e].engine.meta.stop, None);
    let secrets = &world.phones[e].engine.secrets;
    assert!(secrets.contains_key(&(Scope::Main, 0)) && !secrets.contains_key(&(Scope::Main, 1)));
    assert!(world.warnings(e).contains(&Warning::Unreadable(device(&world, b))));
    assert_eq!(copies(&world, e), [d as u32]);
}

/// Records of a later version, and what is no record at all.
#[test]
fn records_nobody_knows_yet() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.phones[c].online = false;
    let (engine, id) = (&world.phones[c].engine, device(&world, c));
    let secret = &engine.secrets[&(Scope::Main, 0)];
    let key = scope_key(secret, Scope::Main, 0, Purpose::Record);
    // `[user, [200, []]]` and something else.
    let user = encoded(&USER);
    let later = [&[0x82][..], &user, &[0x82, 0x18, 200, 0x80]].concat();
    for (index, record) in [later, vec![0xff, 1, 2]].iter().enumerate() {
        let log = world.server.logs[&id].log.clone();
        let header = log.next(world.server.chain.as_ref().unwrap(), Scope::Main).unwrap();
        let envelope =
            Envelope::seal(header, &key, [index as u8 + 1; 24], &engine.me.as_ref().unwrap().sign, record);
        let bytes = envelope.unwrap().encode();
        world.server.forge(id, bytes);
    }
    world.copy(a, 1, "after");
    for who in [a, b] {
        world.must(who, Command::Listen(true));
    }
    world.settle();
    for who in [a, b] {
        assert!(world.phones[who].engine.states[0].has_unknown());
        assert_eq!(world.warnings(who), [Warning::NotUnderstood(id)]);
        world.check_rows(who);
    }
    // It is in the snapshots.
    for id in 100..160 {
        world.copy(a, id, "words");
    }
    world.settle();
    // Whoever does not understand them writes snapshots all the same, so the server need not keep the logs for ever.
    assert_ne!(world.server.snapshots[0].device, id);
    let covers: Vec<Position> = world.server.snapshots[0].covers.clone();
    for Position { device, seq } in covers {
        world.server.logs.get_mut(&device).unwrap().envelopes.retain(|number, _| *number > seq);
    }
    let d = world.connect(a);
    assert!(world.phones[d].engine.states[0].has_unknown());
}

/// A setting this version did not know before its update.
#[test]
fn an_update_reads_what_was_kept() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.settle();
    let key = SettingKey::Saving(Saving::MediaSkipPrivate);
    let author = device(&world, a);
    let stamp = world.now;
    let change = State::default().change(author, key.clone(), Value::Number(63), stamp);
    // As the version before had left it.
    let later = [&[0x82][..], &encoded(&USER), &[0x82, 0x18, 200, 0x80]].concat();
    for (record, left) in [(encode(USER, &Body::Change(change)), false), (later, true)] {
        let engine = &mut world.phones[b].engine;
        engine.states[0].keep(author, record);
        engine.meta.understands = UNDERSTANDS;
        world.must(b, Command::Tick(()));
        assert_eq!(world.phones[b].view.settings.contains_key(&key), left);
        world.phones[b].engine.meta.understands = 1;
        let meta = encoded(&world.phones[b].engine.meta);
        world.phones[b].rows.insert(vec![b'm'], meta);
        world.phones[b].events.clear();
        world.restart(b);
        world.settle();
        assert_eq!(world.phones[b].view.settings[&key], Value::Number(63));
        let engine = &world.phones[b].engine;
        assert!(engine.states[0].has_unknown() == left && engine.meta.understands == UNDERSTANDS);
        // Only what the update has not helped with is a reason for another one.
        let warnings: &[_] = if left { &[Warning::NotUnderstood(author)] } else { &[] };
        assert_eq!(world.warnings(b), warnings);
        world.check_rows(b);
    }
}

/// Its snapshot from before is the only one without what does not count: that one is good, whatever it announces later.
#[test]
fn its_old_snapshot_is_good() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.copy(a, 200, "words");
    world.settle();
    for who in [a, b] {
        world.phones[who].online = false;
    }
    for id in 1..60 {
        world.copy(c, id, "words");
    }
    world.settle();
    let id = device(&world, c);
    let old = world.server.snapshots.last().unwrap().clone();
    assert_eq!(old.device, id);
    for who in [a, b] {
        world.phones[who].online = true;
        world.must(who, Command::Listen(true));
    }
    world.pass(25 * HOUR);
    let since = world.now;
    world.pass(20 * MINUTE);
    for number in 0..10 {
        let announcement = Announcement { blob: [number; 16], digest: [0; 32] };
        let now = world.now;
        world.phones[c].engine.write(now, Scope::Main, Body::Snapshot(announcement));
        world.copy(c, 300 + u32::from(number), "made up");
        world.settle();
    }
    assert!(world.server.snapshots.contains(&old));
    world.server.compact();
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.settle();
    world.pass(DAY);
    assert!(!world.warnings(a).contains(&Warning::StillCounts(id)));
    assert_eq!(copies(&world, a), copies(&world, b));
    assert_eq!(copies(&world, a).len(), 60);
    world.check(&[a, b]);
}

/// However much it writes, what there was before stays on the server for a week.
#[test]
fn it_cannot_hurry_the_server() {
    for old in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let (b, c) = (world.connect(a), world.connect(a));
        world.copy(a, 1, "words");
        world.copy(b, 2, "words");
        for week in 1..4 {
            for id in 0..if old { 60 } else { 0 } {
                world.copy(a, week * 100 + id, "words");
            }
            world.pass(8 * DAY);
            world.server.tidy(world.now);
        }
        assert_eq!(world.server.logs[&device(&world, a)].deleted() > 0, old);
        let since = world.now;
        world.pass(20 * MINUTE);
        world.record(
            c,
            Scope::Main,
            Body::EraseMessages(EraseMessages { peer: PEER, ids: vec![at(1), at(2)], until: None }),
        );
        for round in 0..5 {
            for id in 0..60 {
                world.copy(c, 1000 + round * 100 + id, "made up");
            }
            world.settle();
            world.pass(20 * HOUR);
            world.server.tidy(world.now);
        }
        let command = revoke(&world, c, since);
        world.must(a, command);
        world.pass(2 * DAY);
        for who in [a, b] {
            assert_eq!(copies(&world, who).len(), if old { 182 } else { 2 });
            assert!(!world.warnings(who).contains(&Warning::StillCounts(device(&world, c))));
        }
        world.check(&[a, b]);
    }
}

/// Media of one message erased by its owner, and later by a stolen device: only the second one is taken back.
#[test]
fn the_later_erasure_of_media_is_taken_back() {
    // Whether the first one was so long ago that this has been deleted for good, and whether the second one has a time.
    for (long_ago, timed) in [(false, true), (true, true), (false, false), (true, false)] {
        let mut world = World::new();
        let a = world.first();
        let (b, c) = (world.connect(a), world.connect(a));
        let save = |world: &mut World, date| {
            let version = picture(1, date, (world.now / 1000) as u32);
            let target = Target::Version(version.key());
            world.record(a, Scope::Main, Body::Version(version));
            world.upload(a, target.clone(), vec![date as u8; 10], false);
            world.settle();
            target
        };
        let erase = |world: &mut World, who: usize, timed: bool| {
            let until = timed.then_some((world.now / 1000) as u32);
            let body = EraseMedia { peer: PEER, ids: vec![at(1)], kinds: vec![], until };
            world.record(who, Scope::Main, Body::EraseMedia(body));
            world.settle();
        };
        let first = save(&mut world, 1);
        world.pass(HOUR);
        erase(&mut world, b, true);
        world.pass(if long_ago { 9 * DAY } else { 26 * HOUR });
        let second = save(&mut world, 2);
        world.pass(HOUR);
        let since = world.now;
        world.pass(10 * MINUTE);
        erase(&mut world, c, timed);
        let of = |world: &World, target: &Target| {
            let (view, target) = (&world.phones[a].view, (Scope::Main, target.clone()));
            (view.shown.files.contains_key(&target), view.hidden.files.contains_key(&target))
        };
        assert_eq!([&first, &second].map(|target| of(&world, target)), [(false, !long_ago), (false, true)]);
        world.pass(3 * DAY);
        let command = revoke(&world, c, since);
        world.must(b, command);
        world.settle();
        assert_eq!([&first, &second].map(|target| of(&world, target)), [(false, !long_ago), (true, false)]);
        world.check(&[a, b]);
        world.pass(9 * DAY);
        assert_eq!([&first, &second].map(|target| of(&world, target)), [(false, false), (true, false)]);
        assert!(world.phones[a].engine.hidden.is_empty());
        world.check(&[a, b]);
    }
}

/// A stolen device claims to have had a photo before it was erased, that was saved only after. It is not deleted for good
/// at once, neither here nor on the server, and is shown again.
#[test]
fn a_false_time_does_not_erase_for_good() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    let until = (world.now / 1000) as u32;
    let body = EraseMedia { peer: PEER, ids: vec![at(1)], kinds: vec![], until: Some(until) };
    world.record(b, Scope::Main, Body::EraseMedia(body));
    world.pass(9 * DAY);
    let version = picture(1, 1, (world.now / 1000) as u32);
    let target = Target::Version(version.key());
    world.record(a, Scope::Main, Body::Version(version.clone()));
    world.upload(a, target.clone(), vec![7; 10], false);
    world.pass(HOUR);
    let since = world.now;
    world.pass(10 * MINUTE);
    world.record(c, Scope::Main, Body::Version(Version { captured: until - 5, ..version }));
    world.settle();
    let of = |world: &World| {
        let (view, target) = (&world.phones[a].view, (Scope::Main, target.clone()));
        (view.shown.files.contains_key(&target), view.hidden.files.contains_key(&target))
    };
    assert_eq!(of(&world), (false, true));
    world.must(a, Command::Cleanup(()));
    world.pass(4 * DAY);
    assert_eq!(world.server.blobs.values().filter(|blob| blob.key.is_some()).count(), 1);
    let command = revoke(&world, c, since);
    world.must(b, command);
    world.settle();
    assert_eq!(of(&world), (true, false));
    world.check(&[a, b]);
    world.pass(9 * DAY);
    assert_eq!(of(&world), (true, false));
    assert_eq!(world.server.blobs.values().filter(|blob| blob.key.is_some()).count(), 1);
    world.check(&[a, b]);
}

/// The record alone, without what a client does with it: that device touches nothing on the server.
fn write_only(world: &mut World, who: usize, body: Body) {
    let now = world.now;
    world.phones[who].engine.write(now, Scope::Main, body);
    world.must(who, Command::Tick(()));
}

/// Only the server has a file by now, and what another device does to it is taken back two days later.
fn a_file_only_the_server_has(harm: impl Fn(&mut World, [usize; 3], &Version)) {
    let mut world = World::new();
    world.server.page = 1000;
    let a = world.first();
    let (b, c, d) = (world.connect(a), world.connect(a), world.connect(a));
    let version = picture(1, 1, (world.now / 1000) as u32);
    let target = Target::Version(version.key());
    world.record(d, Scope::Main, Body::Version(version.clone()));
    world.upload(d, target.clone(), vec![7; 10], false);
    world.pass(HOUR);
    let blob = world.state(a, Scope::Main).file_of(&target).unwrap().0.blob;
    world.must(d, Command::Leave(()));
    world.pass(26 * HOUR);
    let since = world.now;
    world.pass(HOUR);
    harm(&mut world, [a, b, c], &version);
    world.pass(DAY);
    world.must(a, Command::Cleanup(()));
    world.pass(DAY);
    assert!(world.server.blobs.contains_key(&blob));
    let command = revoke(&world, c, since);
    world.must(a, command);
    world.pass(HOUR);
    assert!(world.server.blobs.contains_key(&blob));
}

fn erase_media(until: Option<u32>) -> Body {
    Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![at(1)], kinds: vec![], until })
}

fn erase_messages(ids: Vec<MsgId>, until: Option<u32>) -> Body {
    Body::EraseMessages(EraseMessages { peer: PEER, ids, until })
}

/// A file stays on the server for a week from when it was erased, whatever was erased nearby before.
#[test]
fn the_week_of_a_file_begins_when_it_is_erased() {
    const EARLY: u32 = (START / 1000) as u32 - 1000;
    type Erasure = fn(&Version) -> Body;
    let ways: [(Body, Erasure); 3] = [
        (erase_media(Some(EARLY)), |version| Body::Version(Version { captured: EARLY - 1000, ..version.clone() })),
        (erase_media(Some(EARLY)), |_| erase_media(None)),
        (erase_messages(vec![], Some(1)), |version| erase_messages(vec![version.message.within()], None)),
    ];
    for (nearby, erasure) in ways {
        a_file_only_the_server_has(|world, [a, _, c], version| {
            write_only(world, c, nearby.clone());
            world.pass(6 * DAY + 20 * HOUR);
            let target = Target::Version(version.key());
            assert!(world.state(a, Scope::Main).file_of(&target).is_some_and(|(_, stored)| stored));
            write_only(world, c, erasure(version));
        });
    }
}

/// The same if this device was off then and learns of it from a snapshot.
#[test]
fn a_file_erased_while_this_device_was_off() {
    let nearby: fn(&mut World, usize, &Version) =
        |world, c, _| write_only(world, c, erase_messages(vec![], Some(1)));
    for before in [nearby, replace] {
        a_file_erased_while_off(before);
    }
}

fn a_file_erased_while_off(before: impl Fn(&mut World, usize, &Version)) {
    a_file_only_the_server_has(|world, [a, b, c], version| {
        before(world, c, version);
        world.pass(4 * DAY);
        world.phones[a].online = false;
        world.pass(HOUR);
        write_only(world, c, erase_media(None));
        for id in 100..200 {
            world.copy(b, id, "later");
            world.settle_for(20 * MINUTE);
        }
        world.pass(9 * HOUR);
        world.server.compact_behind_newest();
        world.phones[a].online = true;
        world.must(a, Command::Listen(true));
        world.settle();
        assert!(!world.phones[a].engine.meta.begun.is_empty());
    });
}

fn replace(world: &mut World, who: usize, version: &Version) {
    let target = Target::Version(version.key());
    let file = File { target, blob: [8; 16], size: 20, content: [8; 32] };
    write_only(world, who, Body::File(file));
}

/// And if another upload has taken its place.
#[test]
fn a_file_that_was_replaced() {
    a_file_only_the_server_has(|world, [.., c], version| replace(world, c, version));
}
