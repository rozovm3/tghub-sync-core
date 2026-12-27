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

fn seconds(world: &World) -> u32 {
    (world.now / 1000) as u32
}

fn erase_media(id: u32, until: Option<u32>) -> Body {
    Body::EraseMedia(EraseMedia { peer: PEER, ids: vec![at(id)], kinds: vec![], until })
}

/// Saves a version with its photo. A client does both.
fn save(world: &mut World, who: usize, date: u32, captured: u32) -> Target {
    let version = picture(1, date, captured);
    let target = Target::Version(version.key());
    world.record(who, Scope::Main, Body::Version(version));
    world.upload(who, target.clone(), vec![date as u8; 10], false);
    target
}

fn save_copy(world: &mut World, who: usize) -> Target {
    world.copy(who, 1, "deleted");
    world.upload(who, Target::Copy(key(1)), vec![99; 10], false);
    Target::Copy(key(1))
}

/// Whether a client shows the media, and whether it still keeps it hidden.
fn media(world: &World, who: usize, target: &Target) -> (bool, bool) {
    let (view, target) = (&world.phones[who].view, (Scope::Main, target.clone()));
    (view.shown.files.contains_key(&target), view.hidden.files.contains_key(&target))
}

const SHOWN: (bool, bool) = (true, false);
const KEPT: (bool, bool) = (false, true);
const GONE: (bool, bool) = (false, false);

/// Of a message whose media was erased a newer version and its copy keep theirs, now and when all is shown again.
#[test]
fn media_saved_after_an_erasure() {
    for without_a_time in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        let now = seconds(&world);
        let old = save(&mut world, a, 1, now);
        world.settle();
        world.pass(HOUR);
        let until = (!without_a_time).then(|| seconds(&world));
        world.record(a, Scope::Main, erase_media(1, until));
        world.settle();
        assert_eq!((media(&world, a, &old), media(&world, b, &old)), (GONE, KEPT));
        world.pass(HOUR);
        let now = seconds(&world);
        let new = save(&mut world, a, 2, now);
        world.pass(HOUR);
        let copied = save_copy(&mut world, b);
        world.settle();
        let left = if without_a_time { GONE } else { SHOWN };
        for days in [0, 8] {
            world.pass(days * DAY);
            for who in [a, b] {
                world.restart(who);
                world.must(who, Command::Show(None));
                assert_eq!([&new, &copied].map(|target| media(&world, who, target)), [left; 2], "{who}");
                assert!(!media(&world, who, &old).0);
            }
            world.settle();
            world.check(&[a, b]);
        }
        assert_eq!(media(&world, b, &old), GONE);
        let c = world.connect(b);
        assert_eq!([&old, &new, &copied].map(|target| media(&world, c, target)), [GONE, left, left]);
    }
}

/// This device was off. What it has saved meanwhile it keeps, and the others get it.
#[test]
fn an_erasure_of_media_that_comes_late() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let now = seconds(&world);
    let old = save(&mut world, a, 1, now);
    world.settle();
    world.phones[b].online = false;
    world.pass(HOUR);
    let until = Some(seconds(&world));
    world.record(a, Scope::Main, erase_media(1, until));
    world.pass(HOUR);
    let now = seconds(&world);
    let new = save(&mut world, b, 2, now);
    let copied = save_copy(&mut world, b);
    world.phones[b].online = true;
    world.must(b, Command::Listen(true));
    world.settle();
    for who in [a, b] {
        assert_eq!([&new, &copied].map(|target| media(&world, who, target)), [SHOWN; 2]);
    }
    assert_eq!((media(&world, a, &old), media(&world, b, &old)), (GONE, KEPT));
    world.check(&[a, b]);
}

/// The device was off and has saved the same version, by its own clock after the erasure. The others had it before, so its
/// photo is what was erased. It is told that after the version, whose time has changed, and keeps the photo for a week.
#[test]
fn what_was_erased_is_not_brought_back() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.phones[b].online = false;
    let now = seconds(&world);
    let old = save(&mut world, a, 1, now);
    world.pass(HOUR);
    let until = Some(seconds(&world));
    world.record(a, Scope::Main, erase_media(1, until));
    world.pass(10 * DAY);
    let now = seconds(&world);
    assert_eq!(save(&mut world, b, 1, now), old);
    // The client has the photo, though not from the server.
    let photo = File { target: old.clone(), blob: [0; 16], size: 10, content: [0; 32] };
    world.phones[b].view.shown.files.insert((Scope::Main, old.clone()), (photo, false));
    world.phones[b].online = true;
    world.phones[b].events.clear();
    world.must(b, Command::Listen(true));
    world.settle();
    assert_eq!((media(&world, a, &old), media(&world, b, &old)), (GONE, KEPT));
    let place = |wanted: &dyn Fn(&Event) -> bool| world.phones[b].events.iter().rposition(wanted).unwrap();
    let version = place(&|event| matches!(event, Event::Merged(Merged { body: Body::Version(_), .. })));
    assert!(version < place(&|event| matches!(event, Event::Erased(_))));
    world.check(&[a, b]);
    // Nor by saving it once more.
    let now = seconds(&world);
    save(&mut world, b, 1, now);
    world.settle();
    assert!(!media(&world, b, &old).0);
    world.pass(6 * DAY);
    assert_eq!(world.phones[b].engine.hidden.len(), 1);
    world.pass(2 * DAY + HOUR);
    assert!(world.phones[b].engine.hidden.is_empty());
    assert_eq!(media(&world, b, &old), GONE);
    world.must(a, Command::Cleanup(()));
    world.settle();
    assert!(world.server.blobs.values().all(|blob| blob.key.is_none()), "only snapshots");
    world.check(&[a, b]);
}

/// Each erasure of the same media is kept for its own week, and the user's own is not.
#[test]
fn two_erasures_of_media() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let now = seconds(&world);
    let first = save(&mut world, a, 1, now);
    world.pass(HOUR);
    let early = Some(seconds(&world));
    world.record(b, Scope::Main, erase_media(1, early));
    world.pass(4 * DAY);
    let now = seconds(&world);
    let second = save(&mut world, a, 2, now);
    world.settle();
    assert_eq!([&first, &second].map(|target| media(&world, a, target)), [KEPT, SHOWN]);
    let late = Some(seconds(&world));
    world.record(b, Scope::Main, erase_media(1, late));
    // One that says less than what is known.
    world.record(b, Scope::Main, erase_media(1, early));
    world.settle();
    assert_eq!([&first, &second].map(|target| media(&world, a, target)), [KEPT; 2]);
    assert_eq!(world.phones[a].engine.hidden.len(), 2);
    world.check(&[a, b]);
    world.restart(a);
    world.pass(4 * DAY + HOUR);
    assert_eq!([&first, &second].map(|target| media(&world, a, target)), [GONE, KEPT]);
    world.phones[a].events.clear();
    world.record(a, Scope::Main, erase_media(1, late));
    world.settle();
    let merged = Event::Merged(Merged { scope: Scope::Main, body: erase_media(1, late) });
    assert!(world.phones[a].events.contains(&merged) && world.phones[a].engine.hidden.is_empty());
    assert_eq!(media(&world, a, &second), GONE);
    world.check(&[a, b]);
}

/// Another device has erased all media of a message, without a time. What the user erases here goes at once all the same.
#[test]
fn erased_here_and_elsewhere_for_ever() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let now = seconds(&world);
    let photo = save(&mut world, a, 1, now);
    world.settle();
    world.record(b, Scope::Main, erase_media(1, None));
    world.settle();
    assert_eq!(media(&world, a, &photo), KEPT);
    let now = Some(seconds(&world));
    world.phones[a].events.clear();
    world.must(a, Command::Record(Merged { scope: Scope::Main, body: erase_media(1, now) }));
    assert_eq!(media(&world, a, &photo), GONE);
    // The other one may still be taken back.
    assert_eq!(world.phones[a].engine.hidden.len(), 1);
    world.settle();
    world.check(&[a, b]);
}

/// By a clock that was ahead the photo has been saved later than now. The user erases what is there all the same.
#[test]
fn media_saved_by_a_clock_that_was_ahead() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let ahead = seconds(&world) + 3600;
    let photo = save(&mut world, a, 1, ahead);
    world.settle();
    let now = Some(seconds(&world));
    let both = EraseMedia { peer: PEER, ids: vec![at(1), at(2)], kinds: vec![MediaKind::Photo], until: now };
    world.record(b, Scope::Main, Body::EraseMedia(both));
    world.settle();
    assert_eq!((media(&world, a, &photo), media(&world, b, &photo)), (KEPT, GONE));
    let times = [1, 2].map(|id| world.state(a, Scope::Main).media_erased(&key(id)));
    assert_eq!(times, [Some(u32::MAX), now]);
    world.check(&[a, b]);
}

/// The clock of the client is far ahead, and the engine knows better: what the user erases is what is there now.
/// Whoever hears of it later says the same.
#[test]
fn media_erased_by_a_clock_that_was_ahead() {
    for kinds in [vec![], vec![MediaKind::Photo]] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        let now = seconds(&world);
        let old = save(&mut world, a, 1, now);
        world.settle();
        world.phones[b].online = false;
        let (now, ahead) = (seconds(&world), seconds(&world) + 40 * 86_400);
        let erase = EraseMedia { peer: PEER, ids: vec![at(1)], kinds: kinds.clone(), until: Some(ahead) };
        world.must(a, Command::Record(Merged { scope: Scope::Main, body: Body::EraseMedia(erase) }));
        world.pass(HOUR);
        let later = seconds(&world);
        let new = save(&mut world, a, 2, later);
        world.pass(HOUR);
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.settle();
        for who in [a, b] {
            assert_eq!(world.state(who, Scope::Main).media_erased(&key(1)), Some(now));
            assert_eq!([&old, &new].map(|target| media(&world, who, target).0), [false, true]);
        }
        // In the whole chat the kind is erased when its time has come.
        world.pass(41 * DAY);
        for who in [a, b] {
            assert_eq!(world.state(who, Scope::Main).file_of(&new).is_some(), kinds.is_empty());
        }
    }
}

/// All media of a kind in a chat, also of versions. What was saved later stays, and so does media of another kind.
#[test]
fn a_kind_of_media_erased_in_the_whole_chat() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let now = seconds(&world);
    let old = save(&mut world, a, 1, now);
    let mut video = picture(2, 1, now);
    video.media.as_mut().unwrap().kind = MediaKind::Video;
    let other = Target::Version(video.key());
    world.record(a, Scope::Main, Body::Version(video));
    world.upload(a, other.clone(), vec![5; 10], false);
    world.settle();
    world.pass(HOUR);
    let until = Some(seconds(&world));
    let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until };
    world.must(a, Command::Record(Merged { scope: Scope::Main, body: Body::EraseMedia(erase) }));
    world.pass(HOUR);
    let later = seconds(&world);
    let new = save(&mut world, a, 2, later);
    world.settle();
    let all = |world: &World, who| [&old, &other, &new].map(|target| media(world, who, target));
    assert_eq!(all(&world, a), [GONE, SHOWN, SHOWN]);
    assert_eq!(all(&world, b), [KEPT, SHOWN, SHOWN]);
    assert_eq!(world.phones[b].view.shown.versions.len(), 3);
    world.check(&[a, b]);
    for who in [a, b] {
        world.restart(who);
    }
    world.pass(8 * DAY);
    assert_eq!(all(&world, b), [GONE, SHOWN, SHOWN]);
    world.check(&[a, b]);
}

/// Media of this kind in a version of message 1.
fn save_kind(world: &mut World, who: usize, date: u32, captured: u32, kind: MediaKind) -> Target {
    let mut version = picture(1, date, captured);
    version.media.as_mut().unwrap().kind = kind;
    let target = Target::Version(version.key());
    world.record(who, Scope::Main, Body::Version(version));
    world.upload(who, target.clone(), vec![date as u8; 12], false);
    target
}

fn save_film(world: &mut World, who: usize, date: u32, captured: u32) -> Target {
    save_kind(world, who, date, captured, MediaKind::Video)
}

/// The same in its copy.
fn save_copy_of(world: &mut World, who: usize, captured: u32, kind: MediaKind) -> Target {
    let Body::Copy(mut copied) = copy(1, captured, "words") else { unreachable!() };
    copied.content.media = picture(1, 1, captured).media;
    copied.content.media.as_mut().unwrap().kind = kind;
    world.record(who, Scope::Main, Body::Copy(copied));
    world.upload(who, Target::Copy(key(1)), vec![7; 12], false);
    Target::Copy(key(1))
}

fn erase_photos(world: &mut World, who: usize) {
    let until = Some(seconds(world));
    let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until };
    world.record(who, Scope::Main, Body::EraseMedia(erase));
}

fn is_on_the_server(world: &World, target: &Target) -> bool {
    let file = world.phones[0].engine.states[0].file_of(target).map(|(file, _)| file.blob);
    file.is_some_and(|blob| world.server.blobs.contains_key(&blob))
}

/// Whoever erases the photos of a chat keeps the films, also those of a message that has both.
#[test]
fn media_of_another_kind_stays() {
    for in_the_copy in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        let now = seconds(&world);
        let first = save(&mut world, a, 1, now);
        let film = if in_the_copy {
            save_copy_of(&mut world, a, now + 60, MediaKind::Video)
        } else {
            save_film(&mut world, a, 2, now + 60)
        };
        let last = save(&mut world, a, 3, now + 120);
        world.settle();
        world.pass(HOUR);
        erase_photos(&mut world, a);
        world.settle();
        // Only what was saved before the film can be told without it.
        assert_eq!([&first, &film].map(|target| media(&world, b, target)), [KEPT, SHOWN]);
        world.pass(9 * DAY);
        assert_eq!([&first, &film].map(|target| media(&world, b, target)), [GONE, SHOWN]);
        for who in [a, b] {
            assert!(world.phones[who].engine.states[0].file_of(&last).is_none());
        }
        assert!(is_on_the_server(&world, &film));
        world.check(&[a, b]);
    }
}

/// The same if it is the copy that has media of the erased kind.
#[test]
fn the_copy_has_media_of_another_kind() {
    for (erased, kept) in [(MediaKind::Photo, MediaKind::Video), (MediaKind::Video, MediaKind::Photo)] {
        for wait in [HOUR, 9 * DAY] {
            let mut world = World::new();
            let a = world.first();
            let b = world.connect(a);
            let now = seconds(&world);
            let other = save_kind(&mut world, b, 1, now, kept);
            let copied = save_copy_of(&mut world, a, now + 60, erased);
            let later = save_kind(&mut world, a, 2, now + 120, kept);
            world.settle();
            world.pass(HOUR);
            let until = Some(seconds(&world));
            let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![erased], until };
            world.record(a, Scope::Main, Body::EraseMedia(erase));
            world.pass(wait);
            // A new one, and one that starts again.
            let c = world.connect(a);
            world.restart(b);
            world.pass(9 * DAY);
            for who in [a, b, c] {
                let there = [&other, &copied, &later]
                    .map(|target| world.state(who, Scope::Main).file_of(target).is_some());
                assert_eq!(there, [true, false, true]);
                assert!(who == c || media(&world, who, &other) == SHOWN && media(&world, who, &later) == SHOWN);
            }
            assert!(is_on_the_server(&world, &other) && is_on_the_server(&world, &later));
            world.check(&[a, b, c]);
        }
    }
}

/// Nothing of another kind was saved before the copy: all devices are told, and it is the same after a week.
#[test]
fn a_copy_erased_by_its_kind() {
    let mut world = World::new();
    let a = world.first();
    let (b, c) = (world.connect(a), world.connect(a));
    let now = seconds(&world);
    let first = save(&mut world, a, 1, now);
    let copied = save_copy_of(&mut world, a, now + 60, MediaKind::Photo);
    world.settle();
    world.pass(HOUR);
    world.phones[c].online = false;
    erase_photos(&mut world, a);
    // It was off, and its film was saved after them.
    let film = save_film(&mut world, c, 3, now + 90);
    world.pass(HOUR);
    assert_eq!([&first, &copied].map(|target| media(&world, b, target)), [KEPT, KEPT]);
    // Whoever has the file as well does not upload it any more.
    let files = world.server.blobs.len();
    world.upload(b, copied.clone(), vec![8; 30], true);
    world.settle();
    assert_eq!(world.server.blobs.len(), files);
    world.phones[c].online = true;
    world.must(c, Command::Listen(true));
    world.pass(HOUR);
    for who in [b, c] {
        assert_eq!([&first, &copied, &film].map(|target| media(&world, who, target)), [KEPT, KEPT, SHOWN]);
    }
    world.pass(9 * DAY);
    for who in [a, b, c] {
        assert_eq!([&first, &copied, &film].map(|target| media(&world, who, target)), [GONE, GONE, SHOWN]);
    }
    assert!(is_on_the_server(&world, &film));
    world.check(&[a, b, c]);
}

/// No device is told of a photo behind a film, so a client may pass it again. It is not uploaded, or it would come back
/// to the server each time.
#[test]
fn a_photo_behind_a_film_is_not_uploaded_again() {
    for in_the_copy in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        let now = seconds(&world);
        save_film(&mut world, a, 1, now);
        let photo = match in_the_copy {
            true => save_copy_of(&mut world, a, now + 60, MediaKind::Photo),
            false => save(&mut world, a, 2, now + 60),
        };
        world.settle();
        world.pass(HOUR);
        erase_photos(&mut world, a);
        world.pass(9 * DAY);
        let files = world.server.blobs.len();
        for again in [false, true] {
            world.upload(b, photo.clone(), vec![8; 30], again);
            world.settle();
            assert_eq!(world.server.blobs.len(), files);
        }
        world.check(&[a, b]);
    }
}

/// Once the film is erased as well, nothing keeps the devices from being told of the photo behind it.
#[test]
fn a_photo_behind_a_film_that_is_erased() {
    for whole_version in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        let now = seconds(&world);
        let film = save_film(&mut world, a, 1, now);
        let photo = save(&mut world, a, 2, now + 60);
        world.settle();
        world.pass(HOUR);
        erase_photos(&mut world, a);
        world.settle();
        assert_eq!([&film, &photo].map(|target| media(&world, b, target)), [SHOWN, SHOWN]);
        let body = if whole_version {
            let keys = vec![picture(1, 1, now).key()];
            Body::EraseVersions(EraseVersions { peer: PEER, keys, until: None })
        } else {
            erase_media(1, Some(now))
        };
        world.record(a, Scope::Main, body);
        world.settle();
        assert_eq!(media(&world, b, &photo), KEPT);
        world.pass(9 * DAY);
        assert_eq!([&film, &photo].map(|target| media(&world, b, target)), [GONE, GONE]);
        world.check(&[a, b]);
    }
}

/// By its kind media is erased because of a version. If that version is erased too, or was saved earlier than was known,
/// or if there was a film before it, less is erased, and every device hears of it.
#[test]
fn less_is_erased_than_was_told() {
    for case in 0..3 {
        let mut world = World::new();
        let a = world.first();
        let (b, c) = (world.connect(a), world.connect(a));
        let now = seconds(&world);
        if case > 0 {
            // It is off until later.
            world.phones[c].online = false;
        }
        match case {
            1 => world.record(c, Scope::Main, Body::Version(picture(1, 2, now + 30))),
            2 => drop(save_film(&mut world, c, 3, now + 30)),
            _ => {}
        }
        let first = save(&mut world, a, 1, now);
        let last = save(&mut world, a, 2, now + 60);
        world.settle();
        world.pass(HOUR);
        erase_photos(&mut world, a);
        world.settle();
        assert_eq!([&first, &last].map(|target| media(&world, b, target)), [KEPT, KEPT]);
        if case > 0 {
            world.phones[c].online = true;
            world.must(c, Command::Listen(true));
        } else {
            let keys = vec![picture(1, 2, now).key()];
            world.record(c, Scope::Main, Body::EraseVersions(EraseVersions { peer: PEER, keys, until: None }));
        }
        world.settle();
        assert!(world.phones[b].events.iter().any(|event| matches!(event, Event::Returned(_))));
        let film = Target::Version(picture(1, 3, now).key());
        assert_eq!([a, b, c].map(|who| media(&world, who, &film).0), [case == 2; 3]);
        assert!([a, b, c].iter().all(|who| !media(&world, *who, &first).0));
        world.pass(9 * DAY);
        assert_eq!([a, b, c].map(|who| media(&world, who, &first)), [GONE; 3]);
        assert_eq!([a, b, c].map(|who| media(&world, who, &film).0), [case == 2; 3]);
        assert!(case != 2 || is_on_the_server(&world, &film));
        world.check(&[a, b, c]);
    }
}

/// The device that has erased a kind of media is disconnected, as of before that.
#[test]
fn a_kind_erased_by_a_device_that_is_removed() {
    for off in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let (b, c) = (world.connect(a), world.connect(a));
        world.pass(26 * HOUR);
        let now = seconds(&world);
        let photo = save(&mut world, a, 1, now);
        world.settle();
        world.pass(HOUR);
        let since = Some(world.now);
        world.pass(HOUR);
        if off {
            world.phones[b].online = false;
        }
        let until = Some(seconds(&world));
        let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until };
        world.record(c, Scope::Main, Body::EraseMedia(erase));
        world.settle();
        assert_eq!(media(&world, a, &photo), KEPT);
        world.pass(DAY);
        let device = world.phones[c].engine.id();
        world.must(a, Command::Revoke(Revoke { device, ended: false, since }));
        world.phones[b].online = true;
        world.must(b, Command::Listen(true));
        world.settle();
        assert_eq!([a, b].map(|who| media(&world, who, &photo)), [SHOWN; 2]);
        let returned = |event: &&Event| matches!(event, Event::Returned(_));
        assert_eq!(world.phones[a].events.iter().filter(returned).count(), 1);
        world.pass(8 * DAY);
        world.check(&[a, b]);
    }
}

/// What has been deleted for good is not kept for another week when a state is made anew.
#[test]
fn a_kind_deleted_for_good_long_ago() {
    for copied in [false, true] {
        let mut world = World::new();
        let a = world.first();
        let (b, c) = (world.connect(a), world.connect(a));
        let now = seconds(&world);
        let photo = match copied {
            true => save_copy_of(&mut world, a, now, MediaKind::Photo),
            false => save(&mut world, a, 1, now),
        };
        world.settle();
        world.pass(HOUR);
        let until = Some(seconds(&world));
        let erase = EraseMedia { peer: PEER, ids: vec![], kinds: vec![MediaKind::Photo], until };
        world.record(a, Scope::Main, Body::EraseMedia(erase));
        world.settle();
        assert_eq!(media(&world, b, &photo), KEPT);
        world.pass(8 * DAY);
        assert_eq!(media(&world, b, &photo), GONE);
        let since = Some(world.now);
        world.pass(HOUR);
        world.copy(c, 7, "words");
        world.settle();
        world.pass(HOUR);
        let device = world.phones[c].engine.id();
        world.must(a, Command::Revoke(Revoke { device, ended: false, since }));
        world.settle();
        for who in [a, b] {
            assert!(!world.phones[who].view.shown.copies.contains_key(&(Scope::Main, key(7))));
            assert!(world.phones[who].engine.hidden.is_empty());
        }
        world.check(&[a, b]);
    }
}

/// A long list goes in pieces, each with the time.
#[test]
fn media_of_many_messages() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    let until = Some(seconds(&world));
    let ids: Vec<_> = (1..600).map(at).collect();
    world.record(
        a,
        Scope::Main,
        Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: MediaKind::ALL.into(), until }),
    );
    world.settle();
    let state = world.state(b, Scope::Main);
    assert!((1..600).all(|id| state.media_erased(&key(id)) == until));
    world.check(&[a, b]);
}
