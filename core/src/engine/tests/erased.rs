//! What another device has erased: hidden at once, deleted for good a week later.

use super::world::*;
use super::*;
use crate::record::*;

fn erase(id: u32) -> Body {
    Body::EraseMessages(EraseMessages { peer: PEER, ids: vec![at(id)], until: None })
}

/// Whether a client shows a message, and whether it still keeps one it does not show.
fn there(world: &World, who: usize, id: u32) -> (bool, bool) {
    let (view, key) = (&world.phones[who].view, (Scope::Main, key(id)));
    (view.shown.copies.contains_key(&key), view.hidden.copies.contains_key(&key))
}

#[test]
fn others_keep_it_for_a_week() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..4 {
        world.copy(a, id, "words");
    }
    world.record(a, Scope::Main, version(3, 1_700_000_100, (world.now / 1000) as u32));
    world.settle();
    world.phones[a].events.clear();
    world.record(b, Scope::Main, erase(1));
    let versions = EraseVersions { peer: PEER, keys: vec![], until: Some((world.now / 1000) as u32) };
    world.record(b, Scope::Main, Body::EraseVersions(versions));
    world.settle();
    let told = |world: &World, body: Body, kept: bool| {
        let merged = Merged { scope: Scope::Main, body };
        let event = if kept { Event::Erased(merged) } else { Event::Merged(merged) };
        world.phones[a].events.contains(&event)
    };
    // Where the user has erased it, it is deleted at once.
    assert_eq!((there(&world, a, 1), there(&world, b, 1)), ((false, true), (false, false)));
    assert!(world.phones[b].engine.hidden.is_empty());
    assert!(told(&world, erase(1), true) && !told(&world, erase(1), false));
    assert_eq!(world.phones[a].view.hidden.versions.len(), 1);
    world.restart(a);
    world.pass(6 * DAY);
    assert_eq!(there(&world, a, 1), (false, true));
    world.check(&[a, b]);
    world.pass(2 * DAY + HOUR);
    assert!(told(&world, erase(1), false));
    assert_eq!(world.phones[a].view.hidden, Saved::default());
    assert!(world.phones[a].engine.hidden.is_empty());
    assert_eq!(there(&world, a, 2), (true, false));
    world.check(&[a, b]);
}

/// What the user erases here goes at once, also if another device was quicker.
#[test]
fn the_user_erases_it_here_as_well() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..6 {
        world.copy(a, id, "words");
    }
    world.settle();
    world.record(b, Scope::Main, erase(1));
    world.record(b, Scope::Main, erase(2));
    world.record(
        b,
        Scope::Main,
        Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![at(3)], kinds: vec![], until: None }),
    );
    world.settle();
    assert_eq!(world.phones[a].engine.hidden.len(), 3);
    world.phones[a].events.clear();
    world.must(a, Command::Record(Merged { scope: Scope::Main, body: erase(1) }));
    assert_eq!((there(&world, a, 1), there(&world, a, 2)), ((false, false), (false, true)));
    // The whole chat.
    let all = EraseMessages { peer: PEER, ids: vec![at(4)], until: Some((world.now / 1000) as u32) };
    world.must(a, Command::Record(Merged { scope: Scope::Main, body: Body::EraseMessages(all) }));
    assert_eq!((there(&world, a, 2), there(&world, a, 4)), ((false, false), (false, false)));
    assert!(world.phones[a].engine.hidden.is_empty());
    world.settle();
    world.check(&[a, b]);
}

/// The server is not told that a file is garbage while its erasure can be taken back.
#[test]
fn the_server_keeps_its_file() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    for id in 1..3 {
        world.copy(a, id, "photo");
        world.upload(a, Target::Copy(key(id)), vec![id as u8; 10], false);
    }
    world.settle();
    let clean = |world: &mut World| {
        world.must(a, Command::Cleanup(()));
        world.settle();
        world.server.blobs.len()
    };
    assert_eq!(clean(&mut world), 2);
    // Only the records: a client of this kind would delete the files itself.
    let now = world.now;
    world.phones[b].engine.write(now, Scope::Main, erase(1));
    world.settle();
    let until = Some((world.now / 1000) as u32);
    let all = Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until });
    world.phones[b].engine.write(now, Scope::Main, all);
    world.settle();
    assert!(world.phones[a].view.shown.files.is_empty());
    assert_eq!(world.phones[a].view.hidden.files.len(), 2);
    world.restart(a);
    assert_eq!(clean(&mut world), 2);
    world.pass(8 * DAY + HOUR);
    assert_eq!(clean(&mut world), 0);
    assert!(world.phones[a].engine.kept.is_empty());
    world.check(&[a, b]);
}
