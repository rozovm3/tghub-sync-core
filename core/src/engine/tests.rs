//! Several devices and a server in one place, with everything going wrong that can.

mod alone;
mod erased;
mod replaced;
mod server;
mod trust;
mod world;

use alloc::string::String;
use std::vec;

use super::Error;
use super::*;
use crate::record::*;
use server::*;
use world::*;

fn seconds(world: &World) -> u32 {
    (world.now / 1000) as u32
}

#[test]
fn an_engine_can_move_between_threads() {
    fn send<T: core::marker::Send>() {}
    send::<Engine>();
    send::<Loading>();
}

#[test]
fn two_devices_agree() {
    let mut world = World::new();
    let a = world.first();
    world.copy(a, 1, "before");
    let b = world.connect(a);
    assert_eq!(world.phones[b].view.shown.copies.len(), 1);
    world.copy(b, 2, "from b");
    let captured = seconds(&world);
    world.record(a, Scope::Main, version(2, 5, captured));
    world.record(a, Scope::Main, Body::Seen(Seen { peer: PEER, root: None, last: at(7) }));
    world.record(b, Scope::Main, Body::Seen(Seen { peer: PEER, root: None, last: at(9) }));
    let (key, value) = (SettingKey::Ghost(Ghost::Read), Value::Number(1));
    world.must(b, Command::Set(Setting { key: key.clone(), value: value.clone() }));
    world.settle();
    world.check(&[a, b]);
    let view = &world.phones[a].view;
    assert_eq!((view.shown.copies.len(), view.shown.versions.len()), (2, 1));
    assert_eq!(view.settings.get(&key), Some(&value));
    assert_eq!(view.seen.get(&(PEER, None)), Some(&at(9)));

    let erase = EraseMessages { peer: PEER, ids: vec![at(1), at(2)], until: None };
    world.record(b, Scope::Main, Body::EraseMessages(erase));
    world.settle();
    world.check(&[a, b]);
    assert!(world.phones[a].view.shown.copies.is_empty() && world.phones[a].view.shown.versions.is_empty());
    assert_eq!(world.warnings(a), []);
    assert_eq!(world.warnings(b), []);
}

#[test]
fn what_has_been_said_is_not_said_again() {
    let mut world = World::new();
    let a = world.first();
    assert!(world.phones[a].events.iter().any(|event| matches!(event, Event::Member(_))));
    let b = world.connect(a);
    let captured = seconds(&world);
    world.record(a, Scope::Main, copy(1, captured, "words"));
    world.settle();
    let before = world.server.position;
    // A client passes all it has, whenever it likes.
    world.record(a, Scope::Main, copy(1, captured, "words"));
    world.record(b, Scope::Main, copy(1, captured, "words"));
    // A later copy of the same says nothing new either.
    world.record(b, Scope::Main, copy(1, captured + 5, "words"));
    world.settle();
    assert_eq!(world.server.position, before);
    assert!(!world.phones[b].events.iter().any(|event| matches!(event, Event::Member(_))));
}

/// Everything at once, with one thing going wrong at one place.
fn story(trouble: Option<(Trouble, usize)>) -> World {
    let mut world = World::new();
    world.trouble = trouble;
    let a = world.first();
    world.copy(a, 1, "one");
    world.copy(a, 2, "two");
    let b = world.connect(a);
    for id in 3..12 {
        let who = if id % 2 == 0 { a } else { b };
        world.copy(who, id, "more");
        world.work();
    }
    world.upload(b, Target::Copy(key(3)), vec![3; 1_300_000], false);
    let captured = seconds(&world);
    world.record(b, Scope::Main, version(2, 5, captured));
    world.settle();
    let file = world.phones[a].view.shown.files.get(&(Scope::Main, Target::Copy(key(3)))).cloned();
    let (file, stored) = file.expect("a file");
    assert!(stored);
    world.must(a, Command::Download(Download { scope: Scope::Main, file }));
    world.settle();
    let erase = EraseMessages { peer: PEER, ids: vec![at(4)], until: Some(captured - 100) };
    world.record(a, Scope::Main, Body::EraseMessages(erase));
    world.must(b, Command::Set(Setting { key: SettingKey::Saving(Saving::Media), value: Value::Number(1) }));
    world.settle();
    // The trouble may have been the last thing that happened.
    world.trouble = None;
    world.settle();
    world.check(&[a, b]);
    assert_eq!(world.phones[b].view.shown.copies.len(), 8);
    assert_eq!(world.phones[a].fetched[&Target::Copy(key(3))], vec![3; 1_300_000]);
    world
}

/// Every call and every output of the story, `part` of `parts`.
fn everywhere(trouble: Trouble) {
    let plain = story(None);
    let calls = matches!(trouble, Trouble::CallLost | Trouble::AnswerLost | Trouble::DiesWaiting);
    let places = if calls { plain.calls } else { plain.outputs };
    assert!(places > 40);
    for place in 1..=places {
        let result = std::panic::catch_unwind(|| story(Some((trouble, place))));
        assert!(result.is_ok(), "{trouble:?} at {place}");
    }
}

#[test]
fn a_call_is_lost() {
    everywhere(Trouble::CallLost);
}

#[test]
fn an_answer_is_lost() {
    everywhere(Trouble::AnswerLost);
}

#[test]
fn it_dies_at_once() {
    everywhere(Trouble::DiesAtOnce);
}

#[test]
fn it_dies_before_saving() {
    everywhere(Trouble::DiesBeforeSaving);
}

#[test]
fn it_dies_between_the_stores() {
    everywhere(Trouble::DiesBetweenStores);
}

#[test]
fn it_dies_after_saving() {
    everywhere(Trouble::DiesAfterSaving);
}

#[test]
fn it_dies_waiting() {
    everywhere(Trouble::DiesWaiting);
}

// ---------------------------------------------------------------- devices

#[test]
fn a_removed_device_gets_nothing_more() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.upload(a, Target::Copy(key(1)), vec![1; 10], false);
    world.copy(a, 1, "for all");
    world.settle();
    world.phones[b].online = false;
    world.copy(b, 2, "never sent");
    let device = world.phones[b].engine.id();
    // A day has to pass before a device may remove others.
    world.phones[c].events.clear();
    let revoke = Command::Revoke(Revoke { device, ended: false, since: None });
    assert_eq!(world.command(c, revoke.clone()), Err(Error::TooYoung));
    world.pass(25 * HOUR);
    world.must(c, revoke);
    world.copy(a, 3, "not for b");
    world.settle();
    let removed = Event::Removed(Removed { device, by: vec![world.phones[c].engine.id()], ended: false });
    assert!(world.phones[a].events.contains(&removed));
    world.check(&[a, c]);
    // Even with everything the server has it cannot read what was written after.
    let epoch = world.phones[a].engine.chain.as_ref().unwrap().epoch(Scope::Main);
    assert_eq!(epoch, Some(1));
    assert!(world.phones[c].engine.secrets.contains_key(&(Scope::Main, 1)));
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    assert_eq!(world.phones[b].engine.meta.stop, Some(Stop::Removed(())));
    assert!(!world.phones[b].engine.secrets.contains_key(&(Scope::Main, 1)));
    assert_eq!(world.phones[b].view.shown.copies.len(), 2);
    // It goes on saving for itself and stays silent, whatever happens.
    world.copy(b, 9, "still saved");
    world.restart(b);
    assert!(world.phones[b].tasks.is_empty());
    assert_eq!(world.command(b, Command::Resume(())), Err(Error::State));

    // The keys of the files are encrypted anew.
    world.upload(c, Target::Copy(key(3)), vec![3; 10], false);
    world.settle();
    let epochs =
        |world: &World| -> Vec<u32> { world.server.blobs.values().map(|blob| blob.key.unwrap().epoch).collect() };
    assert_eq!(epochs(&world), [1, 1]);
    let (file, _) = world.phones[c].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].clone();
    world.must(c, Command::Download(Download { scope: Scope::Main, file }));
    world.settle();
    assert_eq!(world.phones[c].fetched[&Target::Copy(key(1))], vec![1; 10]);
}

/// What it wrote before it was removed is no secret, but it was too late.
#[test]
fn records_of_a_removed_device_that_nobody_had_read() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.copy(b, 1, "read by all");
    world.settle();
    world.pass(25 * HOUR);
    // `c` reads one more than `a`, which removes `b` meanwhile.
    world.phones[a].online = false;
    world.copy(b, 2, "read by c only");
    world.settle_for(MINUTE);
    let device = world.phones[b].engine.id();
    let shown = world.server.logs[&device].log.head.seq;
    world.server.hide = Some((device, shown));
    world.phones[a].online = true;
    world.must(a, Command::Revoke(Revoke { device, ended: false, since: None }));
    world.must(a, Command::Listen(true));
    world.work();
    world.server.hide = None;
    world.copy(a, 3, "after");
    world.settle();
    for who in [a, c] {
        assert_eq!(world.phones[who].engine.meta.stop, None);
        assert!(world.phones[who].engine.synced && world.phones[who].engine.queue.is_empty());
    }
}

#[test]
fn it_leaves() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(b, 1, "stays");
    world.must(b, Command::Leave(()));
    world.settle();
    assert!(world.phones[b].events.contains(&Event::Stopped(Stop::Left(()))));
    // A new epoch comes before the next record: the one that left must not read it.
    world.copy(a, 2, "later");
    world.settle();
    world.check(&[a]);
    assert_eq!(world.phones[a].view.shown.copies.len(), 2);
    assert_eq!(world.phones[a].engine.chain.as_ref().unwrap().epoch(Scope::Main), Some(1));
    let last = world.server.logs[&world.phones[a].engine.id()].envelopes.values().next_back().unwrap();
    let header = crate::envelope::Envelope::decode(&last.envelope).unwrap().header;
    assert_eq!(header.epoch, 1);
}

// ---------------------------------------------------------------- pairing

fn wrong(code: String) -> String {
    let last = code.chars().next_back().unwrap();
    let other = if last == '0' { '1' } else { '0' };
    code[..code.len() - 1].chars().chain([other]).collect()
}

fn failures(world: &World, who: usize) -> Vec<PairingFailure> {
    let failure = |event: &Event| if let Event::PairingFailed(failure) = event { Some(*failure) } else { None };
    world.phones[who].events.iter().filter_map(failure).collect()
}

#[test]
fn a_wrong_code() {
    let mut world = World::new();
    let a = world.first();
    let b = world.phone();
    assert!(!world.pair(a, b, wrong));
    assert_eq!(failures(&world, a), [PairingFailure::Code]);
    assert_eq!(failures(&world, b), [PairingFailure::Code]);
    assert!(world.phones[b].engine.me.is_none());
    assert_eq!(world.server.links.len(), 1);
    // The code is of no use any more, though the digits may be known now: the slot is gone.
    let code = world.phones[a].events.iter().find_map(|event| match event {
        Event::Code(shown) => Some(shown.code.clone()),
        _ => None,
    });
    let join = Join { code: code.unwrap(), session: session(2) };
    world.must(b, Command::Join(join));
    world.settle_for(MINUTE);
    assert!(world.phones[b].engine.me.is_none());
    assert!(!world.phones[a].events.iter().any(|event| matches!(event, Event::Asks(_))));

    // Three guesses in an hour, then the user has to insist.
    let c = world.phone();
    assert!(!world.pair(a, c, wrong));
    let d = world.phone();
    let quick = |world: &mut World, who| {
        world.phones[a].events.clear();
        world.must(a, Command::Invite(false));
        world.settle_for(1000);
        let Some(Event::Code(shown)) = world.phones[a].events.last().cloned() else { panic!("no code") };
        world.must(who, Command::Join(Join { code: wrong(shown.code), session: session(4) }));
        world.settle_for(1000);
        failures(world, a)
    };
    assert_eq!(quick(&mut world, d), [PairingFailure::Code]);
    let e = world.phone();
    assert_eq!(quick(&mut world, e), [PairingFailure::Suspicious]);
    world.restart(a);
    assert_eq!(world.command(a, Command::Invite(false)), Err(Error::TooManyAttempts));
    world.pass(61 * MINUTE);
    world.must(a, Command::Invite(false));
    world.must(a, Command::StopPairing(()));
    assert!(world.pair(a, e, |code| code));
    world.check(&[a, e]);
}

#[test]
fn nothing_is_given_out_before_the_user_agrees() {
    let mut world = World::new();
    let a = world.first();
    let b = world.phone();
    world.must(a, Command::Invite(false));
    world.settle_for(1000);
    let Some(Event::Code(shown)) = world.phones[a].events.last().cloned() else { panic!("no code") };
    world.must(b, Command::Join(Join { code: shown.code, session: session(2) }));
    world.settle_for(MINUTE);
    assert_eq!(world.phones[a].events.last(), Some(&Event::Asks(session(2))));
    assert_eq!(world.server.links.len(), 1);
    assert_eq!(world.command(b, Command::Approve(true)), Err(Error::State));
    world.must(a, Command::Approve(false));
    world.settle_for(MINUTE);
    assert_eq!(world.server.links.len(), 1);
    assert_eq!(failures(&world, b), [PairingFailure::Refused]);
    assert!(world.phones[b].engine.me.is_none() && world.phones[b].rows.keys().all(|key| key[0] == b'm'));

    // Nobody answers for ten minutes.
    world.phones[a].events.clear();
    world.must(a, Command::Invite(false));
    world.settle_for(12 * MINUTE);
    assert_eq!(failures(&world, a), [PairingFailure::Timeout]);
    assert_eq!(world.command(a, Command::Approve(true)), Err(Error::State));
}

/// The number may be guessed, or the server may take the other side itself.
#[test]
fn somebody_else_takes_the_slot() {
    let mut world = World::new();
    let a = world.first();
    let (b, thief) = (world.phone(), world.phone());
    world.must(a, Command::Invite(false));
    world.settle_for(1000);
    let Some(Event::Code(shown)) = world.phones[a].events.last().cloned() else { panic!("no code") };
    world.must(thief, Command::Join(Join { code: wrong(shown.code.clone()), session: session(3) }));
    world.settle_for(1000);
    world.must(b, Command::Join(Join { code: shown.code, session: session(2) }));
    world.settle_for(MINUTE);
    assert!(failures(&world, a).contains(&PairingFailure::Code) && world.server.links.len() == 1);
    assert!(world.phones[b].engine.me.is_none() && world.phones[thief].engine.me.is_none());
}

// ---------------------------------------------------------------- the server

#[test]
fn the_server_is_restored() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(a, 1, "in the backup");
    world.settle();
    let (backup, at) = (world.server.clone(), world.now);

    let c = world.connect(a);
    for id in 2..30 {
        let who = [a, b, c][id as usize % 3];
        world.copy(who, id, "after it");
        if id % 4 == 0 {
            world.settle_for(MINUTE);
        }
    }
    world.upload(b, Target::Copy(key(4)), vec![4; 100], false);
    world.settle();
    world.check(&[a, b, c]);
    // Not sent when the server goes away.
    world.phones[c].online = false;
    world.copy(c, 50, "waits");
    world.server.restore(backup, at);
    world.restart(b);
    world.phones[c].online = true;
    world.must(c, Command::Listen(true));
    world.settle();
    // At once, not only when there is something new to send.
    let log = &world.server.logs[&world.phones[a].engine.id()];
    assert_eq!(log.log.head.seq, world.phones[a].engine.own_log().head.seq);
    world.pass(DAY);
    world.check(&[a, b, c]);
    assert_eq!(world.server.links.len(), 3);
    assert_eq!(world.phones[a].view.shown.copies.len(), 30);
    for who in [a, b, c] {
        assert!(world.warnings(who).contains(&Warning::Restored(Some(at))));
        let log = &world.server.logs[&world.phones[who].engine.id()];
        assert_eq!(log.envelopes.len() as u64, log.log.head.seq);
    }
    // The file was lost with it, and is asked for.
    let missing = |event: &&Event| matches!(event, Event::Missing(_));
    assert!(world.phones[b].events.iter().any(|event| missing(&event)));
    world.upload(b, Target::Copy(key(4)), vec![4; 100], true);
    world.settle();
    world.check(&[a, b, c]);
    let (file, stored) = world.phones[c].view.shown.files[&(Scope::Main, Target::Copy(key(4)))].clone();
    assert!(stored);
    world.must(c, Command::Download(Download { scope: Scope::Main, file }));
    world.settle();
    assert_eq!(world.phones[c].fetched[&Target::Copy(key(4))], vec![4; 100]);

    // A new device gets everything as well.
    let d = world.connect(a);
    world.check(&[a, b, c, d]);
}

/// The same with an answer lost or the application dying at any moment of the recovery.
fn restoration(trouble: Option<(Trouble, usize)>) -> World {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let (backup, at) = (world.server.clone(), world.now);
    for id in 1..20 {
        world.copy(if id % 2 == 0 { a } else { b }, id, "after it");
        if id % 3 == 0 {
            world.settle_for(MINUTE);
        }
    }
    world.settle();
    world.server.restore(backup, at);
    (world.calls, world.outputs, world.trouble) = (0, 0, trouble);
    world.copy(a, 30, "new");
    world.settle();
    world.trouble = None;
    world.settle();
    world.check(&[a, b]);
    assert_eq!(world.phones[a].view.shown.copies.len(), 20);
    world
}

#[test]
fn a_restoration_with_trouble() {
    let plain = restoration(None);
    use Trouble::*;
    for trouble in
        [CallLost, AnswerLost, DiesWaiting, DiesAtOnce, DiesBeforeSaving, DiesBetweenStores, DiesAfterSaving]
    {
        let calls = matches!(trouble, CallLost | AnswerLost | DiesWaiting);
        for place in 1..=if calls { plain.calls } else { plain.outputs } {
            let result = std::panic::catch_unwind(|| restoration(Some((trouble, place))));
            assert!(result.is_ok(), "{trouble:?} at {place}");
        }
    }
}

/// The space is younger than the backup.
#[test]
fn the_server_forgets_the_space() {
    let mut world = World::new();
    let empty = world.server.clone();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..20 {
        world.copy(if id % 2 == 0 { a } else { b }, id, "words");
        world.settle_for(MINUTE);
    }
    world.settle();
    world.server.restore(empty, START);
    // The invitation was used before, as far as anybody knows.
    world.server.invited = false;
    world.pass(DAY);
    world.check(&[a, b]);
    assert_eq!(world.server.links.len(), 2);
    let kept: usize = world.server.logs.values().map(|log| log.envelopes.len()).sum();
    assert!(kept >= 19);
}

#[test]
fn what_is_in_a_backup_need_not_be_kept() {
    let mut world = World::new();
    let a = world.first();
    (1..5).for_each(|id| world.copy(a, id, "words"));
    world.settle();
    let kept = |world: &World| world.phones[a].rows.keys().filter(|key| key[0] == b'e').count();
    assert!(kept(&world) >= 5);
    world.server.backed_up = world.server.position;
    world.server.log_out();
    world.must(a, Command::Listen(true));
    world.settle();
    assert_eq!(kept(&world), 0);
    world.check(&[a]);
}

/// Without [`Command::Listen`] it does what there is to do, and rests.
#[test]
fn in_the_background() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.phones[b].listens = false;
    world.restart(b);
    world.settle();
    assert!(world.phones[b].tasks.is_empty());
    world.copy(a, 1, "words");
    world.copy(b, 2, "words");
    world.settle_for(MINUTE);
    assert!(world.phones[a].view.shown.copies.contains_key(&(Scope::Main, key(2))));
    world.must(b, Command::Listen(false));
    world.settle_for(MINUTE);
    assert!(world.phones[b].tasks.is_empty() && world.phones[b].engine.synced);
    world.check(&[a, b]);
}

/// Two links for one place in the chain: one of them is signed anew for the next.
#[test]
fn two_change_the_devices_at_once() {
    let mut world = World::new();
    let a = world.first();
    let (b, c, d) = (world.connect(a), world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    let id = |world: &World, who: usize| world.phones[who].engine.id();
    let (c_id, d_id) = (id(&world, c), id(&world, d));
    world.phones[a].online = false;
    world.phones[b].online = false;
    for (who, device) in [(a, c_id), (b, d_id), (b, c_id)] {
        world.must(who, Command::Revoke(Revoke { device, ended: false, since: None }));
    }
    world.copy(a, 1, "from a");
    world.copy(b, 2, "from b");
    for who in [a, b] {
        world.phones[who].online = true;
        world.must(who, Command::Listen(true));
    }
    world.settle();
    world.check(&[a, b]);
    for who in [c, d] {
        assert_eq!(world.phones[who].engine.meta.stop, Some(Stop::Removed(())));
    }
    // `a` did not know that `b` was about to remove `d`.
    assert!(world.phones[c].view.shown.copies.is_empty() && world.phones[d].view.shown.copies.len() <= 1);
    assert_eq!(world.server.links.len(), 6);
}

/// An older state without a new generation is no accident.
#[test]
fn the_server_goes_back_in_secret() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let backup = world.server.clone();
    world.copy(a, 1, "gone");
    world.settle();
    let state = world.state(b, Scope::Main).clone();
    world.server = backup;
    world.settle();
    for who in [a, b] {
        assert_eq!(world.phones[who].engine.meta.stop, Some(Stop::Rollback(())), "{who}");
        assert!(world.phones[who].tasks.is_empty());
    }
    assert!(*world.state(b, Scope::Main) == state);
    // The user looks at it, but the server has not changed.
    world.phones[b].events.clear();
    world.must(b, Command::Resume(()));
    world.settle();
    assert_eq!(world.phones[b].events.last(), Some(&Event::Stopped(Stop::Rollback(()))));
}

#[test]
fn the_server_keeps_something_back() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    let device = world.phones[a].engine.id();
    let end = world.server.logs.get(&device).map_or(0, |log| log.log.head.seq);
    // It admits that there is more.
    world.server.hide = Some((device, end + 1));
    world.copy(a, 1, "hidden");
    world.settle();
    assert!(world.warnings(b).contains(&Warning::Withheld(device)));
    assert!(!world.phones[b].engine.synced || world.phones[b].view.shown.copies.is_empty());
    world.server.hide = None;
    world.settle();
    world.pass(7 * HOUR);
    world.check(&[a, b, c]);

    // It does not admit it to one of them: the reports of the others do.
    let end = world.server.logs[&device].log.head.seq;
    world.phones[b].online = false;
    world.copy(a, 2, "hidden from b");
    world.pass(26 * HOUR);
    world.phones[c].online = false;
    world.phones[a].online = false;
    world.restart(b);
    world.phones[b].online = true;
    world.server.cut = Some((device, end));
    world.phones[b].events.clear();
    world.must(b, Command::Listen(true));
    world.settle();
    assert!(world.warnings(b).contains(&Warning::Withheld(device)));
}

#[test]
fn the_server_repeats_and_confuses() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..5 {
        world.copy(a, id, "words");
        world.settle_for(MINUTE);
    }
    let device = world.phones[a].engine.id();
    let old: Vec<Vec<u8>> =
        world.server.logs[&device].envelopes.values().rev().map(|stored| stored.envelope.clone()).collect();
    world.server.replay = old;
    world.copy(a, 5, "new");
    world.settle();
    world.pass(DAY);
    world.check(&[a, b]);
    // One that is not from any of us.
    let mut forged = world.server.replay[0].clone();
    *forged.last_mut().unwrap() ^= 1;
    world.server.replay = vec![forged];
    world.copy(a, 6, "new");
    world.pass(DAY);
    assert_eq!(world.phones[b].engine.meta.stop, Some(Stop::Damaged(())));
}

/// Does what `who` has to do until it is about to send such a call.
fn until(world: &mut World, who: usize, wanted: fn(&Call) -> bool) {
    for _ in 0..1000 {
        let sends = |task: &Task| {
            let Action::Send(send) = &task.action else { return false };
            world.server.listen_in(&send.body).is_some_and(|(call, _)| wanted(&call))
        };
        if world.phones[who].tasks.iter().any(sends) {
            return;
        }
        (0..world.phones[who].tasks.len()).any(|index| world.step(who, index));
    }
    panic!("it never does");
}

fn removed_while_it_writes(listens: bool) {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    world.pass(25 * HOUR);
    // In the background no open call brings the news by itself.
    world.must(a, Command::Listen(listens));
    world.settle();
    let device = world.phones[b].engine.id();
    world.must(a, Command::Revoke(Revoke { device, ended: false, since: None }));
    until(&mut world, a, |call| matches!(call, Call::AppendLink(_)));
    let end = world.server.logs[&device].log.head.seq;
    world.copy(b, 1, "at the last moment");
    until(&mut world, b, |call| matches!(call, Call::Append(_)));
    while world.server.logs[&device].log.head.seq == end {
        (0..world.phones[b].tasks.len()).any(|index| world.step(b, index));
    }
    let links = world.server.calls["link"];
    world.settle();
    assert_eq!(world.server.calls["link"] - links, 2);
    assert_eq!(world.phones[b].engine.meta.stop, Some(Stop::Removed(())));
    world.check(&[a, c]);
    assert_eq!(world.phones[c].view.shown.copies.len(), 1);
    assert!(!world.warnings(a).contains(&Warning::NotRemoved(device)));
}

/// What the one who removes it has not read counts for nobody, so the server has it read first.
#[test]
fn a_device_writes_while_it_is_removed() {
    removed_while_it_writes(true);
    removed_while_it_writes(false);
}

/// `b` has merged what `c` erased, but `a` has not seen it when it removes `c`, and the server says nothing.
fn split(world: &mut World) -> (usize, usize) {
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    for id in 1..30 {
        world.copy(a, id, "words");
    }
    world.pass(25 * HOUR);
    world.server.careless = true;
    world.phones[a].online = false;
    let device = world.phones[c].engine.id();
    let end = world.server.logs[&device].log.head.seq;
    let peer = key(1).peer;
    let ids = (1..20).map(at).collect();
    world.record(c, Scope::Main, Body::EraseMessages(EraseMessages { peer, ids, until: None }));
    world.copy(b, 40, "from b");
    world.settle();
    assert_eq!(world.phones[b].view.shown.copies.len(), 11);
    world.phones[b].online = false;
    world.copy(b, 41, "not sent yet");
    world.server.cut = Some((device, end));
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.must(a, Command::Revoke(Revoke { device, ended: false, since: None }));
    world.settle();
    assert_eq!(world.server.chain.as_ref().unwrap().devices().iter().filter(|d| d.left.is_some()).count(), 1);
    world.server.cut = None;
    (a, b)
}

#[test]
fn a_state_is_made_anew() {
    for restart in [false, true] {
        let mut world = World::new();
        let (a, b) = split(&mut world);
        world.phones[b].online = true;
        if restart {
            world.restart(b);
        }
        world.must(b, Command::Listen(true));
        // What is saved meanwhile is in no log and in no snapshot.
        until(&mut world, b, |call| matches!(call, Call::Snapshots(())));
        world.copy(b, 42, "just now");
        world.settle();
        world.pass(DAY);
        assert!(!world.phones[b].engine.must_rebuild());
        world.check(&[a, b]);
        assert_eq!(world.phones[b].view.shown.copies.len(), 32);
        let c = world.connect(a);
        world.check(&[a, b, c]);
    }
}

/// The old records are gone, and the only snapshot is no good either.
#[test]
fn a_state_cannot_be_made_anew() {
    let mut world = World::new();
    let (a, b) = split(&mut world);
    let device = world.phones[a].engine.id();
    world.server.logs.get_mut(&device).unwrap().envelopes.retain(|seq, _| *seq > 5);
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    let engine = &world.phones[b].engine;
    assert!(engine.must_rebuild() && engine.synced && engine.meta.stop.is_none());
    assert!(world.warnings(b).contains(&Warning::NoSnapshot(Scope::Main)));
    // It goes on, but does not write a snapshot of what it has.
    world.phones[a].online = false;
    for id in 100..200 {
        world.copy(b, id, "words");
    }
    world.pass(3 * DAY);
    assert!(world.phones[b].engine.queue.is_empty());
    let device = world.phones[b].engine.id();
    assert!(world.server.snapshots.iter().all(|snapshot| snapshot.device != device));
    // Until there is a good one of another device.
    world.phones[a].online = true;
    world.must(a, Command::Listen(true));
    world.pass(3 * DAY);
    assert!(!world.server.snapshots.is_empty());
    assert!(!world.phones[b].engine.must_rebuild());
    assert!(world.state(a, Scope::Main) == world.state(b, Scope::Main));
}

/// Somebody in between can hold everything up, but nothing is given up because of what he says.
#[test]
fn a_refusal_nobody_has_signed() {
    let failures = [
        Failure::Unauthorized(()),
        Failure::GenerationChanged(()),
        Failure::Denied(api::Denied::Removed),
        Failure::Denied(api::Denied::Unknown),
        Failure::InviteGone(()),
        Failure::NotFound(()),
        Failure::Conflict(()),
        Failure::ChainConflict(0),
        Failure::LogConflict(1),
        Failure::Refused(()),
        Failure::Invalid(()),
        Failure::Resync(()),
        Failure::NoRoom(api::Limit::Space),
        Failure::SlowDown(u32::MAX),
        Failure::Maintenance(u32::MAX),
        Failure::Internal(()),
    ];
    for failure in failures {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        world.phones[a].events.clear();
        world.copy(a, 1, "photo");
        world.upload(a, Target::Copy(key(1)), media(5000), false);
        world.server.between = Some(failure.clone());
        world.settle();
        world.restart(b);
        world.settle();
        assert!(world.warnings(a).is_empty() && world.phones[a].engine.queue.len() == 1, "{failure:?}");
        let c = world.phone();
        world.server.between = None;
        // The network is back.
        world.wake_up(a);
        world.wake_up(b);
        world.settle();
        world.check(&[a, b]);
        assert!(world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].1, "{failure:?}");
        // A new device is told only that it did not work.
        world.server.between = Some(failure.clone());
        world.must(c, Command::Join(Join { code: "123456789".into(), session: session(9) }));
        world.pass(11 * MINUTE);
        assert!(world.phones[c].events.contains(&Event::PairingFailed(PairingFailure::Timeout)), "{failure:?}");
        assert!(world.phones[c].engine.meta.failures.is_empty() && world.warnings(c).is_empty());
    }
}

/// Nor is a code used up by it: whoever is in between could make the user type one after another.
#[test]
fn a_refusal_nobody_has_signed_while_pairing() {
    let mut world = World::new();
    let (a, b) = (world.first(), world.phone());
    world.must(a, Command::Invite(false));
    world.settle_for(MINUTE);
    let code = |event: &Event| if let Event::Code(shown) = event { Some(shown.code.clone()) } else { None };
    let code = world.phones[a].events.iter().find_map(code).unwrap();
    world.must(b, Command::Join(Join { code, session: session(2) }));
    until(&mut world, b, |call| matches!(call, Call::SendSlot(_)));
    world.server.between = Some(Failure::NotFound(()));
    world.settle_for(MINUTE);
    world.server.between = None;
    world.settle_for(5 * MINUTE);
    assert!(world.phones[a].events.contains(&Event::Asks(session(2))));
    world.must(a, Command::Approve(true));
    world.settle_for(5 * MINUTE);
    assert!(world.phones[b].events.contains(&Event::Paired(())));
}

#[test]
fn a_session_ends_after_so_many_requests() {
    let mut world = World::new();
    let a = world.first();
    world.phones[a].engine.session.as_mut().unwrap().left = 2;
    for id in 1..6 {
        world.copy(a, id, "words");
        world.settle_for(MINUTE);
    }
    assert!(world.phones[a].engine.session.as_ref().unwrap().left > 1000);
    world.check(&[a]);
}

/// The device that connects another one tells it where the chain ends.
#[test]
fn the_server_conceals_a_link() {
    let mut world = World::new();
    let a = world.first();
    world.connect(a);
    let c = world.phone();
    world.server.short_chain = true;
    world.pair(a, c, |code| code);
    assert!(world.phones[c].events.contains(&Event::Paired(())));
    assert_eq!(world.phones[c].engine.meta.stop, Some(Stop::Rollback(())));
    assert!(world.phones[c].engine.secrets.contains_key(&(Scope::Main, 0)));
}

#[test]
fn the_server_shows_another_log() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(a, 1, "words");
    world.settle();
    let device = world.phones[a].engine.id();
    world.server.logs.get_mut(&device).unwrap().hashes.last_mut().unwrap()[0] ^= 1;
    world.must(b, Command::Listen(true));
    world.settle();
    assert_eq!(world.phones[b].engine.meta.stop, Some(Stop::LogFork(device)));
}

/// Two phones from one backup of the system, or a phone put back by one.
#[test]
fn a_device_is_put_back() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(b, 1, "words");
    world.settle();
    let rows = world.phones[b].rows.clone();
    for id in 2..6 {
        world.copy(b, id, "words");
        world.settle_for(MINUTE);
    }
    world.settle();
    world.phones[b].rows = rows;
    world.phones[b].view = View::default();
    world.restart(b);
    world.copy(b, 10, "after");
    world.settle();
    assert_eq!(world.phones[b].engine.meta.stop, None);
    assert_eq!(world.state(b, Scope::Main).item(&key(5)), world.state(a, Scope::Main).item(&key(5)));
    assert!(world.phones[a].view.shown.copies.contains_key(&(Scope::Main, key(10))));
}

#[test]
fn another_server_proves_nothing() {
    let mut world = World::new();
    let a = world.first();
    world.settle();
    let mut phone = Engine::empty(USER, [9; 32]);
    core::mem::swap(&mut phone.server, &mut world.phones[a].engine.server);
    world.server.log_out();
    world.copy(a, 1, "words");
    world.settle();
    assert!(world.warnings(a).contains(&Warning::Server(())));
    assert!(world.server.logs.values().all(|log| log.envelopes.len() <= 1));
}

#[test]
fn there_is_no_room() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.upload(a, Target::Copy(key(1)), vec![1; 100], false);
    world.copy(a, 1, "words");
    world.copy(a, 2, "words");
    world.settle();
    world.server.space = Space::OnlyRemovals;
    world.copy(a, 3, "waits");
    world.settle();
    assert!(world.warnings(a).contains(&Warning::NoRoom(api::Limit::Space)));
    assert_eq!(world.phones[b].view.shown.copies.len(), 2);
    // Erasing goes before what waits, and frees the file.
    let erase = EraseMessages { peer: PEER, ids: vec![at(1)], until: None };
    world.record(a, Scope::Main, Body::EraseMessages(erase));
    world.settle_for(MINUTE);
    assert_eq!(world.phones[b].view.shown.copies.len(), 1);
    assert!(world.server.blobs.is_empty());
    // Not every minute.
    let tries = world.server.calls["append"];
    world.pass(5 * HOUR);
    assert!(world.server.calls["append"] - tries < 15);
    world.server.space = Space::Full;
    world.upload(a, Target::Copy(key(2)), vec![2; 100], false);
    world.pass(2 * HOUR);
    world.server.space = Space::Free;
    world.pass(2 * HOUR);
    world.check(&[a, b]);
    assert_eq!(world.phones[b].view.shown.copies.len(), 2);
    assert_eq!(world.phones[b].view.shown.files.len(), 1);
}

// ---------------------------------------------------------------- snapshots

#[test]
fn a_new_device_begins_with_a_snapshot() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..60 {
        world.copy(if id % 2 == 0 { a } else { b }, id, "words");
        if id % 5 == 0 {
            world.settle_for(MINUTE);
        }
    }
    let captured = seconds(&world);
    world.record(a, Scope::Main, version(7, 5, captured));
    let erase = EraseMessages { peer: PEER, ids: vec![at(8)], until: None };
    world.record(b, Scope::Main, Body::EraseMessages(erase));
    world.settle();
    world.check(&[a, b]);
    assert_eq!(world.server.snapshots.len(), 1, "one device is enough");
    world.server.compact();
    for id in 60..70 {
        world.copy(b, id, "after it");
    }
    world.settle();
    let c = world.connect(a);
    world.check(&[a, b, c]);
    assert_eq!(world.phones[c].view.shown.copies.len(), 68);

    // One that was away longer than the records lasted.
    world.phones[a].online = false;
    world.copy(a, 100, "written away from the server");
    for id in 200..300 {
        world.copy(c, id, "words");
        if id % 20 == 0 {
            world.settle_for(MINUTE);
        }
    }
    world.settle();
    world.pass(DAY);
    assert!(world.server.snapshots.len() > 1);
    world.server.compact_behind_newest();
    world.phones[a].online = true;
    world.restart(a);
    world.settle();
    world.pass(DAY);
    world.check(&[a, b, c]);
    assert_eq!(world.phones[a].view.shown.copies.len(), 169);
    assert_eq!(world.warnings(a), []);
}

fn from_a_snapshot(trouble: Option<(Trouble, usize)>) -> World {
    let mut world = World::new();
    let a = world.first();
    for id in 1..45 {
        world.copy(a, id, "words");
    }
    (world.calls, world.outputs, world.trouble) = (0, 0, trouble);
    world.settle();
    world.settle();
    world.trouble = None;
    world.settle();
    assert!(!world.server.snapshots.is_empty());
    world.server.compact();
    world.copy(a, 50, "words");
    let b = world.connect(a);
    world.settle();
    world.check(&[a, b]);
    assert_eq!(world.phones[b].view.shown.copies.len(), 45);
    world
}

#[test]
fn snapshots_with_trouble() {
    let plain = from_a_snapshot(None);
    use Trouble::*;
    for trouble in
        [CallLost, AnswerLost, DiesWaiting, DiesAtOnce, DiesBeforeSaving, DiesBetweenStores, DiesAfterSaving]
    {
        let calls = matches!(trouble, CallLost | AnswerLost | DiesWaiting);
        for place in 1..=if calls { plain.calls } else { plain.outputs } {
            let result = std::panic::catch_unwind(|| from_a_snapshot(Some((trouble, place))));
            assert!(result.is_ok(), "{trouble:?} at {place}");
        }
    }
}

/// The server cannot make one up, change one, or show one that its author has not announced.
#[test]
fn a_false_snapshot() {
    let mut world = World::new();
    let a = world.first();
    for id in 1..45 {
        world.copy(a, id, "words");
    }
    world.settle();
    for id in 45..100 {
        world.copy(a, id, "words");
    }
    world.settle();
    assert_eq!(world.server.snapshots.len(), 2);
    // Room for the older one.
    let older = world.server.snapshots[1].clone();
    let covered = older.covers[0].seq;
    world.server.logs.values_mut().for_each(|log| log.envelopes.retain(|seq, _| *seq > covered));
    let newest = world.server.snapshots[0].blob;
    let part = world.server.blobs.get_mut(&newest).unwrap().parts.get_mut(&0).unwrap();
    part[100] ^= 1;
    let b = world.connect(a);
    world.check(&[a, b]);
    // A good file, but not of the device that is said to have announced it.
    world.server.blobs.get_mut(&newest).unwrap().parts.get_mut(&0).unwrap()[100] ^= 1;
    let author = core::mem::replace(&mut world.server.snapshots[0].device, world.phones[b].engine.id());
    let c = world.connect(a);
    assert!(world.phones[c].engine.meta.announced.iter().all(|announced| announced.author == author));
    let refused = world.server.calls["get"];
    world.check(&[a, b, c]);
    assert!(refused >= 4, "the newest was read, and then the other");
    // And if there is no good one.
    let blobs: Vec<Id> = world.server.snapshots.iter().map(|snapshot| snapshot.blob).collect();
    for blob in blobs {
        world.server.blobs.get_mut(&blob).unwrap().parts.get_mut(&0).unwrap().fill(0);
    }
    let c = world.phone();
    assert!(world.pair(a, c, |code| code));
    assert!(world.warnings(c).contains(&Warning::NoSnapshot(Scope::Main)));
    assert!(world.phones[c].view.shown.copies.is_empty());
}

// ---------------------------------------------------------------- files

fn media(size: usize) -> Vec<u8> {
    (0..size).map(|index| (index * 7 + index / 251) as u8).collect()
}

#[test]
fn a_file_in_parts() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let (target, data) = (Target::Copy(key(1)), media(3 * 1024 * 1024 + 5));
    world.copy(a, 1, "photo");
    // Dies after every part.
    world.upload(a, target.clone(), data.clone(), false);
    let mut rounds = 0;
    while world.phones[a].engine.uploads.len() == 1 {
        let parts = world.server.calls.get("part").copied().unwrap_or(0);
        while world.server.calls.get("part").copied().unwrap_or(0) == parts && !world.phones[a].tasks.is_empty() {
            if world.phones[a].engine.uploads.is_empty() {
                break;
            }
            let tasks = world.phones[a].tasks.len();
            (0..tasks).any(|index| world.step(a, index));
        }
        world.restart(a);
        rounds += 1;
        assert!(rounds < 10);
    }
    world.settle();
    assert_eq!(world.server.calls["part"], 4, "no part goes twice");
    let (file, _) = world.phones[b].view.shown.files[&(Scope::Main, target.clone())].clone();
    world.must(b, Command::Download(Download { scope: Scope::Main, file: file.clone() }));
    while world.server.calls.get("get").is_none_or(|parts| *parts < 2) {
        (0..world.phones[b].tasks.len()).any(|index| world.step(b, index));
    }
    assert!(!world.phones[b].fetched.contains_key(&target));
    world.restart(b);
    world.settle();
    assert_eq!(world.phones[b].fetched[&target], data);
    assert!(world.server.calls["get"] < 8);

    // The same in another chat costs nothing.
    world.copy(b, 2, "photo again");
    world.upload(b, Target::Copy(key(2)), data, false);
    world.settle();
    assert_eq!(world.server.calls["part"], 4);
    world.check(&[a, b]);
    assert_eq!(world.phones[a].view.shown.files[&(Scope::Main, Target::Copy(key(2)))].0.blob, file.blob);
}

#[test]
fn a_file_that_changes_on_the_way() {
    let mut world = World::new();
    let a = world.first();
    let target = Target::Copy(key(1));
    world.copy(a, 1, "photo");
    world.settle();
    world.upload(a, target.clone(), media(2 * 1024 * 1024 + 5), false);
    while !world.server.calls.contains_key("part") {
        (0..world.phones[a].tasks.len()).any(|index| world.step(a, index));
    }
    // The first part is encrypted already: the test of the nonces would notice if it were again.
    world.phones[a].media.get_mut(&target).unwrap()[7] ^= 1;
    world.restart(a);
    world.settle();
    let failed = Event::FileFailed(FileFailed { target: target.clone(), reason: FileFailure::Wrong });
    assert!(world.phones[a].events.contains(&failed));
    assert!(world.phones[a].engine.uploads.is_empty());
    // It can go as what it is now.
    let data = world.phones[a].media[&target].clone();
    world.upload(a, target.clone(), data.clone(), false);
    world.settle();
    assert!(world.phones[a].view.shown.files[&(Scope::Main, target.clone())].1);

    // On the server it cannot change unnoticed either.
    let (file, _) = world.phones[a].view.shown.files[&(Scope::Main, target.clone())].clone();
    world.server.blobs.get_mut(&file.blob).unwrap().parts.get_mut(&1).unwrap()[9] ^= 1;
    world.phones[a].events.clear();
    world.must(a, Command::Download(Download { scope: Scope::Main, file: file.clone() }));
    world.settle();
    assert!(world.phones[a].events.contains(&failed));
    // Nor can the file be another one than the record says, even if whoever put it there has the key.
    world.server.blobs.get_mut(&file.blob).unwrap().parts.get_mut(&1).unwrap()[9] ^= 1;
    world.phones[a].events.clear();
    let other = File { content: [1; 32], ..file.clone() };
    world.must(a, Command::Download(Download { scope: Scope::Main, file: other }));
    world.settle();
    assert!(world.phones[a].events.contains(&failed));
    world.server.blobs.remove(&file.blob);
    world.must(a, Command::Download(Download { scope: Scope::Main, file }));
    world.settle();
    assert!(world.phones[a].events.contains(&Event::FileFailed(FileFailed { target, reason: FileFailure::Gone })));
}

/// A part went out, the server never got it, and the file is another one after the restart.
#[test]
fn a_file_that_changes_after_a_lost_part() {
    let mut world = World::new();
    let a = world.first();
    let target = Target::Copy(key(1));
    world.copy(a, 1, "photo");
    world.settle();
    world.upload(a, target.clone(), media(2 * 1024 * 1024 + 5), false);
    let part = loop {
        let sent = world.phones[a].tasks.iter().find_map(|task| match &task.action {
            Action::Send(send) => match world.server.listen_in(&send.body) {
                Some((Call::PutPart(_), _)) => Some(send.body.clone()),
                _ => None,
            },
            _ => None,
        });
        if let Some(part) = sent {
            break part;
        }
        (0..world.phones[a].tasks.len()).any(|index| world.step(a, index));
    };
    world.witness(&part);
    world.phones[a].media.get_mut(&target).unwrap()[7] ^= 1;
    world.restart(a);
    world.settle();
    let failed = Event::FileFailed(FileFailed { target, reason: FileFailure::Wrong });
    assert!(world.phones[a].events.contains(&failed));
    assert!(!world.server.calls.contains_key("part"));
}

#[test]
fn files_leave_the_server() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..4 {
        world.copy(a, id, "photo");
        world.upload(a, Target::Copy(key(id)), media(100 + id as usize), false);
    }
    world.settle();
    assert_eq!(world.server.blobs.len(), 3);
    // By hand: devices keep theirs and do not upload it by themselves.
    let blob = world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].0.blob;
    world.record(b, Scope::Main, Body::Evict(Evict { blobs: vec![blob] }));
    world.settle();
    assert_eq!(world.server.blobs.len(), 2);
    world.upload(a, Target::Copy(key(1)), media(101), false);
    world.settle();
    assert_eq!(world.server.blobs.len(), 2);
    world.upload(a, Target::Copy(key(1)), media(101), true);
    world.settle();
    assert_eq!(world.server.blobs.len(), 3);
    world.check(&[a, b]);
    assert!(world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(1)))].1);

    // By age.
    let (key_, value) = (SettingKey::Server(crate::record::Server::KeepMedia), Value::Number(3));
    world.must(a, Command::Set(Setting { key: key_, value }));
    world.pass(6 * DAY);
    assert_eq!(world.server.blobs.values().filter(|blob| blob.key.is_some()).count(), 3, "a shorter term waits");
    world.pass(3 * DAY);
    assert!(world.server.blobs.values().all(|blob| blob.key.is_none()), "only snapshots");
    world.check(&[a, b]);
    assert!(world.phones[b].view.shown.files.values().all(|(_, stored)| !stored));
    assert_eq!(world.phones[b].view.shown.copies.len(), 3);

    // Media erased everywhere.
    let erase = EraseMedia { peer: PEER, ids: vec![at(2)], kinds: vec![], until: None };
    world.record(a, Scope::Main, Body::EraseMedia(erase));
    world.settle();
    assert!(!world.phones[b].view.shown.files.contains_key(&(Scope::Main, Target::Copy(key(2)))));
    world.check(&[a, b]);
}

#[test]
fn what_nobody_speaks_of_is_cleaned_up() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(a, 1, "photo");
    world.upload(a, Target::Copy(key(1)), media(10), false);
    world.settle();
    let orphan = world.server.blobs.values().next().unwrap().clone();
    world.server.blobs.insert([9; 16], orphan);
    // `b` does not see the locked chats, so it cannot know.
    assert_eq!(world.command(b, Command::Cleanup(())), Err(Error::Scope));
    world.must(a, Command::Cleanup(()));
    world.must(a, Command::Usage(()));
    world.settle();
    assert_eq!(world.server.blobs.len(), 1);
    assert!(world.phones[a].events.iter().any(|event| matches!(event, Event::Usage(_))));
}

// ---------------------------------------------------------------- the rest

/// Locked chats: what is in them never reaches a device without that scope.
#[test]
fn a_sensitive_chat() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let captured = seconds(&world);
    world.record(a, Scope::Sensitive, copy(1, captured, "secret"));
    world.settle();
    let refused = Command::Record(Merged { scope: Scope::Sensitive, body: copy(2, captured, "secret") });
    assert_eq!(world.command(b, refused), Err(Error::Scope));
    assert!(world.phones[b].view.shown.copies.is_empty());
    assert!(world.phones[b].engine.secrets.keys().all(|(scope, _)| *scope == Scope::Main));
    assert!(world.phones[b].engine.synced);
    // It comes with the snapshots too, but only one of the two can be read there.
    for id in 10..60 {
        world.copy(a, id, "words");
    }
    world.settle();
    for scope in Scope::ALL {
        assert!(world.server.snapshots.iter().any(|snapshot| snapshot.scope == scope));
    }
    world.server.compact();
    let c = world.connect(a);
    world.check(&[a, b, c]);
}

#[test]
fn commands_that_are_refused() {
    let mut world = World::new();
    let a = world.phone();
    let captured = seconds(&world);
    let record = |body| Command::Record(Merged { scope: Scope::Main, body });
    assert_eq!(world.command(a, record(copy(1, captured, "words"))), Err(Error::State));
    assert_eq!(world.command(a, Command::Invite(false)), Err(Error::State));
    let join = Join { code: "12 34".into(), session: session(1) };
    assert_eq!(world.command(a, Command::Join(join)), Err(Error::Invalid));
    let a = world.first();
    // Telegram's service messages are codes for logging in.
    let mut service = copy(1, captured, "login code");
    if let Body::Copy(copy) = &mut service {
        copy.key.peer = Peer { kind: PeerKind::User, id: 777_000 };
    }
    assert_eq!(world.command(a, record(service)), Err(Error::Invalid));
    let long: String = core::iter::repeat_n('x', 200_000).collect();
    assert_eq!(world.command(a, record(copy(1, captured, &long))), Err(Error::TooLong));
    let create = Create { invite: None, member: None, session: session(1) };
    assert_eq!(world.command(a, Command::Create(create)), Err(Error::State));

    let engine = &mut world.phones[a].engine;
    let tick = || Command::Tick(());
    assert_eq!(engine.handle(world.now, &[1; RANDOM - 1], tick()), Err(Error::Random));
    assert_eq!(engine.handle(world.now, &[0; RANDOM], tick()), Err(Error::Random));
    assert!(engine.handle(world.now, &[1; RANDOM], tick()).is_ok());
    assert_eq!(engine.handle(world.now, &[1; RANDOM], tick()), Err(Error::Random));
}

#[test]
fn a_long_list_is_cut() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..20 {
        world.copy(b, id * 100, "words");
    }
    world.settle();
    // While the space is full a removal must still fit.
    world.server.space = Space::OnlyRemovals;
    let ids = (1..=2000).map(at).collect();
    let until = Some(seconds(&world));
    world.record(a, Scope::Main, Body::EraseMessages(EraseMessages { peer: PEER, ids, until }));
    world.settle();
    world.check(&[a, b]);
    assert!(world.phones[b].view.shown.copies.is_empty());
}

#[test]
fn a_silent_device() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(2 * DAY);
    assert_eq!(world.warnings(a), []);
    world.phones[b].online = false;
    world.pass(16 * DAY);
    let device = world.phones[b].engine.id();
    assert_eq!(world.warnings(a), [Warning::Silent(device)]);
}

fn seen(id: u32) -> Body {
    Body::Seen(Seen { peer: PEER, root: None, last: at(id) })
}

fn envelopes(world: &World, who: usize) -> u64 {
    world.server.logs.get(&world.phones[who].engine.id()).map_or(0, |log| log.log.head.seq)
}

/// The first "seen" mark goes at once. Then they go together: at most every 3 seconds, and of a chat only the last one.
#[test]
fn seen_marks_go_at_once() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(DAY);
    // Nothing else is to wake it: no call is held open.
    world.phones[a].listens = false;
    world.must(a, Command::Listen(false));
    world.pass(MINUTE);
    let before = envelopes(&world, a);
    world.record(a, Scope::Main, seen(1));
    world.work();
    assert_eq!((envelopes(&world, a), world.phones[b].view.seen[&(PEER, None)]), (before + 1, at(1)));
    world.record(a, Scope::Main, seen(2));
    world.work();
    assert!(world.phones[a].tasks.is_empty() && envelopes(&world, a) == before + 1);
    assert!(world.phones[a].wake.is_some_and(|wake| wake <= world.now + 3000));
    world.settle_for(3000);
    assert_eq!((envelopes(&world, a), world.phones[b].view.seen[&(PEER, None)]), (before + 2, at(2)));

    // Whoever goes on reading.
    let (start, mut sent) = (world.now, 2);
    for id in 3..200 {
        world.record(a, Scope::Main, seen(id));
        assert_eq!(world.phones[a].engine.queue.len(), 1);
        world.settle_for(1200);
        if world.phones[a].engine.queue.is_empty() {
            sent = id;
        }
        assert!(id - sent < 3, "{id} {sent}");
    }
    let (time, sent) = (world.now - start, envelopes(&world, a) - before - 2);
    assert!((time / 3700..=time / 3000 + 1).contains(&sent), "{sent} in {time}");
    world.settle_for(10_000);
    assert_eq!(world.phones[b].view.seen[&(PEER, None)], at(199));
    assert!(world.phones[a].engine.queue.is_empty());
    world.phones[a].listens = true;
    world.must(a, Command::Listen(true));
    world.pass(HOUR);
    world.check(&[a, b]);
}

/// Whatever else goes takes them along, and the next ones wait from then on.
#[test]
fn seen_marks_go_with_others() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(DAY);
    let there = |world: &World| world.phones[b].view.seen[&(PEER, None)].id;
    world.record(a, Scope::Main, seen(1));
    world.work();
    world.record(a, Scope::Main, seen(2));
    world.work();
    assert_eq!(there(&world), 1);
    world.copy(a, 1, "words");
    world.work();
    assert_eq!(there(&world), 2);
    world.record(a, Scope::Main, seen(3));
    world.settle_for(2500);
    assert_eq!(there(&world), 2);
    world.settle_for(500);
    assert_eq!(there(&world), 3);
    world.pass(HOUR);
    world.check(&[a, b]);
}

/// A record that cannot go does not take them along: they keep their pace, and do not wait for it.
#[test]
fn seen_marks_beside_what_cannot_go() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.pass(DAY);
    world.phones[a].engine.secrets.retain(|(scope, _), _| *scope == Scope::Main);
    let captured = seconds(&world);
    world.record(a, Scope::Sensitive, copy(1, captured, "words"));
    world.pass(MINUTE);
    let before = envelopes(&world, a);
    for id in 1..4 {
        world.record(a, Scope::Main, seen(id));
        world.work();
    }
    assert_eq!((envelopes(&world, a), world.phones[b].view.seen[&(PEER, None)]), (before + 1, at(1)));
    world.settle_for(3000);
    assert_eq!((envelopes(&world, a), world.phones[b].view.seen[&(PEER, None)]), (before + 2, at(3)));
    assert_eq!(world.phones[a].engine.queue.len(), 1);
}

/// The time of the last ones is saved. If the clock was ahead then, the next ones do not wait for it.
#[test]
fn seen_marks_after_the_clock_has_gone_back() {
    for restarts in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        world.pass(DAY);
        // Not so far that the engine would notice.
        world.phones[a].ahead = 4 * MINUTE;
        world.record(a, Scope::Main, seen(1));
        world.work();
        world.record(a, Scope::Main, seen(2));
        world.work();
        assert_eq!(world.phones[b].view.seen[&(PEER, None)], at(1));
        world.phones[a].ahead = 0;
        if restarts {
            world.restart(a);
        }
        world.must(a, Command::Tick(()));
        world.work();
        assert_eq!(world.phones[b].view.seen[&(PEER, None)], at(2), "{restarts}");
        world.pass(HOUR);
        world.check(&[a, b]);
    }
}

/// What has been handed out comes again only if the rows of that output were not saved. A client that has saved them and
/// lost the events, or its own messages, has to ask with `Show`.
#[test]
fn what_a_start_hands_out() {
    use world::Trouble::{DiesAfterSaving, DiesBeforeSaving};
    let came = |events: &[Event]| {
        let copy = |event: &&Event| matches!(event, Event::Merged(Merged { body: Body::Copy(_), .. }));
        events.iter().filter(copy).count()
    };
    for (trouble, most) in [(DiesBeforeSaving, 2), (DiesAfterSaving, 1)] {
        let mut times = BTreeSet::new();
        for place in 1..12 {
            let mut world = World::new();
            let a = world.first();
            let b = world.connect(a);
            world.pass(DAY);
            world.phones[b].online = false;
            world.copy(a, 1, "words");
            world.settle();
            (world.phones[a].online, world.phones[b].online) = (false, true);
            world.phones[b].events.clear();
            world.trouble = Some((trouble, world.outputs + place));
            world.must(b, Command::Listen(true));
            world.pass(HOUR);
            times.insert(came(&world.phones[b].events));
            assert_eq!(world.phones[b].view.shown.copies.len(), 1);

            world.trouble = None;
            world.phones[b].events.clear();
            world.restart(b);
            world.pass(HOUR);
            let telling = |event: &Event| {
                matches!(event, Event::Merged(_) | Event::Erased(_) | Event::Hidden(_) | Event::Gone(_))
            };
            assert!(!world.phones[b].events.iter().any(telling));
            world.must(b, Command::Show(None));
            assert_eq!(came(&world.phones[b].events), 1);
        }
        assert_eq!(times, (1..=most).collect(), "{trouble:?}");
    }
}

/// Versions and copies with a photo or a video of a few messages, and erasures of their media at different times.
fn erase_or_save_media(world: &mut World, others: &[usize], versions: bool) {
    let who = others[world.dice(others.len() as u64) as usize];
    let (id, now) = (world.dice(4) as u32 + 1, seconds(world));
    if world.dice(8) == 0 {
        // Off the server by hand.
        let files: Vec<_> = world.phones[who].view.shown.files.values().map(|(file, _)| file.blob).collect();
        if !files.is_empty() {
            let blobs = vec![files[world.dice(files.len() as u64) as usize]];
            world.record(who, Scope::Main, Body::Evict(Evict { blobs }));
        }
        return;
    }
    if world.dice(6) == 0 {
        // Of odd messages the copy has a video.
        let Body::Copy(mut copied) = copy(id, now, "words") else { unreachable!() };
        copied.content.media = picture(id, 1, now).media;
        copied.content.media.as_mut().unwrap().kind =
            if id % 2 == 0 { MediaKind::Photo } else { MediaKind::Video };
        world.record(who, Scope::Main, Body::Copy(copied));
        let size = 20 + world.dice(3) as usize;
        world.upload(who, Target::Copy(key(id)), vec![id as u8; size], false);
        return;
    }
    if world.dice(2) == 0 {
        let mut version = picture(id, world.dice(4) as u32, now);
        if version.date == 3 {
            version.media.as_mut().unwrap().kind = MediaKind::Video;
        }
        let target = Target::Version(version.key());
        world.record(who, Scope::Main, Body::Version(version));
        let size = 20 + world.dice(3) as usize;
        world.upload(who, target, media(size), false);
        return;
    }
    let until = [None, Some(now - 3600), Some(now + 900), Some(now), Some(now), Some(now)][world.dice(6) as usize];
    let (ids, kinds) = match world.dice(8) {
        0 | 1 => ((1..5).map(at).collect(), vec![]),
        2 if until.is_some() => (vec![], vec![MediaKind::Photo]),
        3 if until.is_some() => (vec![at(id)], vec![MediaKind::Video]),
        _ => (vec![at(id)], vec![]),
    };
    world.record(who, Scope::Main, Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds, until }));
    if versions && world.dice(6) == 0 {
        let versions = EraseVersions { peer: PEER, keys: vec![], until: Some(now - 7200) };
        world.record(who, Scope::Main, Body::EraseVersions(versions));
    }
}

/// Anything, on any of three devices, with trouble all the time. In some stories one of them is stolen, but
/// not where the server is restored as well: nobody could bring back what a removed device had written.
fn chaos(seed: u64, steps: usize, page: usize, media_erased: bool) {
    let mut world = World::new();
    world.server.page = page;
    (0..seed).for_each(|_| {
        world.dice(2);
    });
    let a = world.first();
    let b = world.connect(a);
    let c = world.connect(a);
    let (stolen_at, noticed_at) = match seed % 4 {
        1 => (world.dice(60) as usize, 61 + world.dice(50) as usize),
        _ => (steps, steps),
    };
    if stolen_at < steps {
        world.pass(25 * HOUR);
    }
    world.often = Some(12);
    let (mut backup, mut since, mut others) = (None, 0, vec![a, b, c]);
    for step in 0..steps {
        if step == stolen_at {
            since = world.now;
        }
        if step == noticed_at {
            others.pop();
            let device = world.phones[c].engine.id();
            let revoke = Revoke { device, ended: false, since: Some(since) };
            let who = others[world.dice(2) as usize];
            world.must(who, Command::Revoke(revoke));
        }
        if media_erased && world.dice(3) == 0 {
            erase_or_save_media(&mut world, &others, stolen_at == steps);
        }
        let who = world.dice(others.len() as u64) as usize;
        let id = world.dice(60) as u32 + 1;
        let captured = seconds(&world);
        match world.dice(14) {
            0..5 => world.copy(who, id, if step % 3 == 0 { "words" } else { "longer words" }),
            5 => world.record(who, Scope::Main, version(id, id % 3, captured)),
            6 => {
                let until = (world.dice(9) == 0).then(|| captured.saturating_sub(3600));
                let erase = EraseMessages { peer: PEER, ids: vec![at(id)], until };
                world.record(who, Scope::Main, Body::EraseMessages(erase));
            }
            7 => world.record(who, Scope::Main, Body::Seen(Seen { peer: PEER, root: None, last: at(id) })),
            8 => {
                let value = Value::Number(world.dice(2) as u32);
                let _ = world.command(who, Command::Set(Setting { key: SettingKey::Ghost(Ghost::Read), value }));
            }
            9 => {
                if world.phones[who].view.shown.copies.contains_key(&(Scope::Main, key(id))) {
                    let size = id as usize + world.dice(2) as usize;
                    world.upload(who, Target::Copy(key(id)), media(size), step % 2 == 0);
                }
            }
            10 => world.phones[who].online = !world.phones[who].online,
            11 => world.restart(who),
            12 => {
                let clear = OwnClear { peer: PEER, last: at(id / 4 + 1), at: captured };
                world.record(who, Scope::Main, Body::OwnClear(clear));
            }
            _ => {
                let file = world.phones[who].view.shown.files.values().next().cloned();
                if let Some((file, _)) = file {
                    world.must(who, Command::Download(Download { scope: Scope::Main, file }));
                }
            }
        }
        let pause = world.dice(20) * MINUTE;
        world.settle_for(pause);
        if step % 40 == 39 {
            world.server.compact();
            world.server.log_out();
        }
        match step {
            20 => backup = Some((world.server.clone(), world.now)),
            70 if seed % 2 == 0 => {
                let (backup, at) = backup.take().unwrap();
                world.server.restore(backup, at);
            }
            _ => {}
        }
    }
    world.often = None;
    for who in &others {
        world.phones[*who].online = true;
        world.must(*who, Command::Listen(true));
    }
    world.settle();
    world.pass(8 * HOUR);
    // The calls that came back empty at the end of that may be followed by a pause.
    world.settle_for(MINUTE);
    assert!(others.iter().all(|who| !world.phones[*who].engine.must_rebuild()));
    world.check(&others);
    // What counts as stored is there, whatever was replaced, or somebody was asked for it: the clients here do not
    // answer that.
    let mut lost = world.phones[a].engine.stored_blobs();
    lost.retain(|blob| !world.server.blobs.contains_key(blob));
    for event in others.iter().flat_map(|who| &world.phones[*who].events) {
        if let Event::Missing(Merged { body: Body::File(file), .. }) = event {
            lost.remove(&file.blob);
        }
    }
    assert!(lost.is_empty(), "{lost:?}");
}

fn chaos_of(seeds: core::ops::Range<u64>, page: usize, media_erased: bool) {
    for seed in seeds {
        let result = std::panic::catch_unwind(|| chaos(seed, 120, page, media_erased));
        assert!(result.is_ok(), "seed {seed}, {page} at once, {media_erased}");
    }
}

#[test]
fn anything_may_happen() {
    chaos_of(0..30, server::PAGE, false);
    chaos_of(30..60, 1000, false);
    chaos_of(60..90, 1000, true);
    // A device that was off while another one was removed.
    chaos_of(4105..4106, 1000, false);
}

/// After changes to the engine: `cargo test much_more -- --ignored`.
#[test]
#[ignore = "takes some minutes"]
fn much_more_may_happen() {
    std::thread::scope(|scope| {
        for part in 1..5 {
            for page in [server::PAGE, 1000] {
                scope.spawn(move || {
                    chaos_of(part * 1000..part * 1000 + 125, page, false);
                    chaos_of(part * 1000 + 125..part * 1000 + 250, page, true);
                });
            }
        }
    });
}
