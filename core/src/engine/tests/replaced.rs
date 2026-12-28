//! A file that takes the place of another one on the server.

use super::world::*;
use super::*;
use crate::blob::PART as PART_SIZE;
use crate::record::*;

fn target() -> Target {
    Target::Copy(key(1))
}

/// Two devices that know of the file one of them has uploaded.
fn with_a_file() -> (World, usize, usize, File) {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.copy(a, 1, "photo");
    world.upload(a, target(), vec![1; 100], false);
    world.settle();
    let first = file_at(&world, b);
    (world, a, b, first)
}

/// What the client is shown as the file on the server.
fn file_at(world: &World, who: usize) -> File {
    let (file, stored) = world.phones[who].view.shown.files[&(Scope::Main, target())].clone();
    assert!(stored);
    file
}

fn on_the_server(world: &World, file: &File) -> bool {
    world.server.blobs.contains_key(&file.blob)
}

/// How many there are, without snapshots.
fn files(world: &World) -> usize {
    world.server.blobs.values().filter(|blob| blob.key.is_some()).count()
}

fn can_be_had(world: &mut World, file: &File, data: &[u8]) {
    let c = world.connect(0);
    assert_eq!(file_at(world, c), *file);
    world.must(c, Command::Download(Download { scope: Scope::Main, file: file.clone() }));
    world.settle();
    assert_eq!(world.phones[c].fetched.get(&target()).map(Vec::as_slice), Some(data));
}

/// Until the new file is there the old one can be had, and for good if the new one never comes.
#[test]
fn it_stays_until_the_new_one_is_there() {
    for size in [100, 200] {
        for trouble in 0..5 {
            let (mut world, a, b, first) = with_a_file();
            match trouble {
                0 => world.must(b, Command::Uploads(false)),
                1 => world.server.largest = 0,
                _ => {}
            }
            world.upload(b, target(), vec![2; size], true);
            match trouble {
                // It has changed, or cannot be read.
                2 => world.phones[b].media.get_mut(&target()).unwrap()[7] ^= 1,
                3 => drop(world.phones[b].media.remove(&target())),
                4 => world.must(b, Command::Cancel(target())),
                _ => {}
            }
            world.pass(9 * DAY);
            assert_eq!(file_at(&world, a), first, "{size} {trouble}");
            can_be_had(&mut world, &first, &[1; 100]);
            if trouble < 2 {
                world.server.largest = u64::MAX;
                world.must(b, Command::Uploads(true));
                world.pass(2 * HOUR);
                let second = file_at(&world, a);
                assert!(second != first && file_at(&world, b) == second);
                can_be_had(&mut world, &second, &vec![2; size]);
            }
            world.pass(9 * DAY);
            assert_eq!(files(&world), 1, "{size} {trouble}");
            world.check(&[a, b]);
        }
    }
}

/// Whatever each device takes for the file is on the server, at any moment.
fn step_by_step(world: &mut World, devices: &[usize]) {
    for round in 0.. {
        assert!(round < 1000);
        for who in devices {
            assert!(on_the_server(world, &file_at(world, *who)), "{round} {who}");
        }
        let mut each =
            devices.iter().flat_map(|who| (0..world.phones[*who].tasks.len()).map(|index| (*who, index)));
        let Some((who, index)) = each.nth(round % 3).or_else(|| each.next()) else { return };
        drop(each);
        if !world.step(who, index) {
            return;
        }
    }
}

/// Both had a better one: one of the two is left, and at no moment is there none.
#[test]
fn two_replace_it_at_once() {
    for (one, other) in [(200, 150), (150, 200), (200, 200), (100, 100), (100, 200)] {
        for first_offline in [false, true] {
            let (mut world, a, b, first) = with_a_file();
            world.phones[a].online = !first_offline;
            world.upload(a, target(), vec![2; one], true);
            world.upload(b, target(), vec![3; other], true);
            step_by_step(&mut world, &[a, b]);
            world.settle();
            world.phones[a].online = true;
            world.must(a, Command::Listen(true));
            world.pass(HOUR);
            let file = file_at(&world, a);
            assert!(file != first && file_at(&world, b) == file && file.size == one.max(other) as u64);
            let data = if file.content == crate::crypto::sha256(&vec![2; one]) { 2 } else { 3 };
            can_be_had(&mut world, &file, &vec![data; one.max(other)]);
            world.pass(9 * DAY);
            assert_eq!(files(&world), 1);
            world.check(&[a, b]);
        }
    }
}

/// The application dies after any number of steps, once with the store of the keys.
#[test]
fn a_start_in_between() {
    for size in [100, 200] {
        for steps in 0..12 {
            for keys_lost in [false, true] {
                let (mut world, a, b, first) = with_a_file();
                world.upload(b, target(), vec![2; size], true);
                for _ in 0..steps {
                    let _ = (0..world.phones[b].tasks.len()).any(|index| world.step(b, index));
                }
                if keys_lost {
                    world.phones[b].rows.retain(|key, _| key[0] != b'k');
                }
                world.restart(b);
                step_by_step(&mut world, &[a, b]);
                world.settle();
                let second = file_at(&world, a);
                assert!(second != first && second.size == size as u64, "{size} {steps} {keys_lost}");
                can_be_had(&mut world, &second, &vec![2; size]);
                world.pass(9 * DAY);
                assert_eq!(files(&world), 1);
                world.check(&[a, b]);
            }
        }
    }
}

/// The message is erased while the new file is under way: neither is left.
#[test]
fn erased_in_between() {
    for size in [100, 200] {
        for media_only in [false, true] {
            let (mut world, a, b, _) = with_a_file();
            world.must(b, Command::Uploads(false));
            world.upload(b, target(), vec![2; size], true);
            let (ids, until) = (vec![at(1)], Some(seconds(&world)));
            let body = match media_only {
                true => Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: vec![], until }),
                false => Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None }),
            };
            world.record(a, Scope::Main, body);
            world.pass(HOUR);
            world.must(b, Command::Uploads(true));
            world.pass(9 * DAY);
            world.must(a, Command::Cleanup(()));
            world.pass(9 * DAY);
            assert_eq!(files(&world), 0, "{size} {media_only}");
            world.check(&[a, b]);
        }
    }
}

/// Another message has the same file: it keeps it.
#[test]
fn another_message_keeps_it() {
    let (mut world, a, b, first) = with_a_file();
    world.copy(a, 2, "the same photo");
    world.upload(a, Target::Copy(key(2)), vec![1; 100], false);
    world.settle();
    world.upload(b, target(), vec![2; 200], true);
    world.pass(20 * DAY);
    assert_eq!(file_at(&world, a).size, 200);
    let (other, stored) = world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(2)))].clone();
    assert!(stored && other.blob == first.blob && on_the_server(&world, &first));
    world.check(&[a, b]);
}

/// The server has lost it: what is uploaded for that takes its place, though it is the same file.
#[test]
fn it_was_lost() {
    for others in [false, true] {
        let (mut world, a, b, first) = with_a_file();
        if others {
            world.copy(a, 2, "the same photo");
            world.upload(a, Target::Copy(key(2)), vec![1; 100], false);
            world.settle();
        }
        world.server.blobs.remove(&first.blob);
        for id in 1..=1 + u32::from(others) {
            world.upload(b, Target::Copy(key(id)), vec![1; 100], true);
            // The client may say it twice.
            world.upload(b, Target::Copy(key(id)), vec![1; 100], true);
            world.settle();
            let missing = world.phones[a].view.shown.files.values().filter(|file| !on_the_server(&world, &file.0));
            assert_eq!(missing.count() as u32, u32::from(others) + 1 - id);
        }
        let second = file_at(&world, a);
        assert!(second.blob != first.blob && second.content == first.content);
        can_be_had(&mut world, &second, &[1; 100]);
        world.pass(9 * DAY);
        assert!(!on_the_server(&world, &first) && files(&world) <= 1 + usize::from(others));
        assert!(world.phones[a].view.shown.files.values().all(|file| file.1 && on_the_server(&world, &file.0)));
        world.check(&[a, b]);
    }
}

/// Again and again the same one: the numbers do not run out.
#[test]
fn many_times() {
    let (mut world, a, b, first) = with_a_file();
    let mut seen = BTreeSet::from([first.blob]);
    for _ in 0..200 {
        world.upload(b, target(), vec![1; 100], true);
        world.settle();
        let file = file_at(&world, a);
        assert!(seen.insert(file.blob) && on_the_server(&world, &file));
    }
    world.pass(9 * DAY);
    assert_eq!(files(&world), 1);
    world.check(&[a, b]);
}

/// Another message has got the same file as it is to be, whichever of the two would count.
#[test]
fn the_same_as_another_one() {
    for size in [100, 200] {
        let (mut world, a, b, first) = with_a_file();
        world.copy(a, 2, "another photo");
        world.upload(a, Target::Copy(key(2)), vec![2; size], false);
        world.settle();
        world.upload(b, target(), vec![2; size], true);
        step_by_step(&mut world, &[a, b]);
        world.pass(9 * DAY);
        let second = file_at(&world, a);
        assert!(second.blob != first.blob && !on_the_server(&world, &first));
        can_be_had(&mut world, &second, &vec![2; size]);
        assert!(world.phones[a].view.shown.files.values().all(|file| file.1 && on_the_server(&world, &file.0)));
        world.check(&[a, b]);
    }
}

/// The device that has replaced it is disconnected, and what it did does not count: the old one is still there.
#[test]
fn taken_back() {
    for size in [100, 200] {
        let (mut world, a, b, first) = with_a_file();
        world.pass(HOUR);
        let since = Some(world.now);
        world.pass(HOUR);
        world.upload(b, target(), vec![2; size], true);
        world.pass(5 * DAY);
        assert!(file_at(&world, a) != first);
        let device = world.phones[b].engine.id();
        world.must(a, Command::Revoke(Revoke { device, ended: false, since }));
        world.pass(9 * DAY);
        assert_eq!(file_at(&world, a), first);
        can_be_had(&mut world, &first, &[1; 100]);
        world.check(&[a]);
    }
}

/// There is no room for both, and the user makes some.
#[test]
fn room_for_one() {
    let (mut world, a, b, first) = with_a_file();
    world.server.largest = 0;
    world.upload(b, target(), vec![2; 200], true);
    world.settle_for(MINUTE);
    assert!(world.warnings(b).contains(&Warning::NoRoom(api::Limit::Space)) && file_at(&world, a) == first);
    world.server.largest = u64::MAX;
    world.record(b, Scope::Main, Body::Evict(Evict { blobs: vec![first.blob] }));
    // At once, not in an hour.
    world.settle_for(MINUTE);
    assert!(file_at(&world, a).size == 200 && files(&world) == 1);
    world.check(&[a, b]);
}

fn uploads(world: &World, who: usize) -> Vec<Id> {
    world.phones[who].engine.uploads.keys().copied().collect()
}

/// Said twice, an upload goes on. If another device has uploaded a file since, it begins again only if it would not
/// count beside that one.
#[test]
fn said_twice() {
    for dice in 0..8 {
        let mut world = World::new();
        (0..dice).for_each(|_| {
            world.dice(2);
        });
        let a = world.first();
        let b = world.connect(a);
        world.copy(a, 1, "photo");
        world.settle();
        world.must(b, Command::Uploads(false));
        world.upload(b, target(), vec![2; 100], false);
        world.upload(a, target(), vec![1; 100], false);
        world.settle();
        world.upload(b, target(), vec![2; 100], true);
        let begun = uploads(&world, b);
        world.upload(b, target(), vec![2; 100], true);
        assert!(begun.len() == 1 && uploads(&world, b) == begun);
        world.must(b, Command::Uploads(true));
        world.settle();
        assert_eq!(file_at(&world, a).blob, begun[0]);
        world.check(&[a, b]);
    }
    // One that has been evicted is no measure.
    let (mut world, a, b, first) = with_a_file();
    world.record(a, Scope::Main, Body::Evict(Evict { blobs: vec![first.blob] }));
    world.settle();
    world.must(b, Command::Uploads(false));
    world.upload(b, target(), vec![2; 50], true);
    let begun = uploads(&world, b);
    world.upload(b, target(), vec![2; 50], true);
    assert_eq!(uploads(&world, b), begun);
}

/// A larger one has come before the smaller one could be uploaded, whose key is lost.
#[test]
fn a_larger_one_since() {
    let (mut world, a, b, _) = with_a_file();
    world.must(b, Command::Uploads(false));
    world.phones[b].uploads = false;
    world.upload(b, target(), vec![2; 150], true);
    world.upload(a, target(), vec![3; 200], true);
    world.settle();
    let largest = file_at(&world, b);
    world.phones[b].rows.retain(|key, _| key[0] != b'k');
    world.restart(b);
    world.must(b, Command::Uploads(true));
    world.pass(9 * DAY);
    assert!(largest.size == 200 && file_at(&world, a) == largest && on_the_server(&world, &largest));
    world.check(&[a, b]);
}

/// What takes a file off the server takes along those it has replaced, but not from another message.
#[test]
fn removed_within_the_week() {
    for removal in 0..4 {
        for shared in [false, true] {
            let (mut world, a, b, first) = with_a_file();
            if shared {
                world.copy(a, 2, "the same photo");
                world.upload(a, Target::Copy(key(2)), vec![1; 100], false);
                world.settle();
            }
            world.upload(b, target(), vec![2; 200], true);
            world.settle();
            let (ids, now) = (vec![at(1)], seconds(&world));
            let body = match removal {
                0 => Body::Evict(Evict { blobs: vec![file_at(&world, a).blob] }),
                1 => Body::EraseMessages(EraseMessages { peer: PEER, ids, until: None }),
                2 => Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: vec![], until: Some(now) }),
                _ => Body::EraseMedia(EraseMedia { peer: PEER, ids, kinds: vec![], until: None }),
            };
            world.record(a, Scope::Main, body);
            world.settle();
            assert_eq!(files(&world), usize::from(shared), "{removal}");
            assert_eq!(on_the_server(&world, &first), shared);
            world.pass(9 * DAY);
            assert_eq!(files(&world), usize::from(shared), "{removal}");
            world.check(&[a, b]);
        }
    }
}

/// A file has been evicted, and the one uploaded after it does not count any more: neither is there.
#[test]
fn the_evicted_one_comes_back() {
    let (mut world, a, b, first) = with_a_file();
    let c = world.connect(a);
    world.record(a, Scope::Main, Body::Evict(Evict { blobs: vec![first.blob] }));
    world.pass(26 * HOUR);
    let since = Some(world.now);
    world.pass(HOUR);
    world.upload(c, target(), vec![2; 100], true);
    world.pass(HOUR);
    assert!(file_at(&world, a) == file_at(&world, b) && file_at(&world, b) != first);
    let device = world.phones[c].engine.id();
    world.must(a, Command::Revoke(Revoke { device, ended: false, since }));
    world.pass(HOUR);
    for who in [a, b] {
        assert!(!world.phones[who].view.shown.files[&(Scope::Main, target())].1);
    }
    world.pass(9 * DAY);
    assert_eq!(files(&world), 0);
    world.check(&[a, b]);
}

/// A file is evicted before the others have heard of it: they know all the same that there was one, and do not upload
/// it again by themselves.
#[test]
fn evicted_before_it_was_told() {
    // Another record is under way at different moments, so that this one has to wait.
    for busy in 0..8 {
        let mut world = World::new();
        let a = world.first();
        let b = world.connect(a);
        world.copy(a, 1, "photo");
        world.settle();
        world.upload(b, target(), vec![1; 100], false);
        let told = |world: &World| {
            let mut queue = world.phones[b].engine.queue.values();
            queue.find_map(|queued| if let Body::File(file) = &queued.body { Some(file.clone()) } else { None })
        };
        let mut steps = 0..;
        let file = loop {
            if let Some(file) = told(&world) {
                break file;
            }
            if steps.next() == Some(busy) {
                world.copy(b, 2, "words");
            }
            assert!((0..world.phones[b].tasks.len()).any(|index| world.step(b, index)));
        };
        assert!(on_the_server(&world, &file) && world.state(a, Scope::Main).file_of(&target()).is_none());
        world.record(b, Scope::Main, Body::Evict(Evict { blobs: vec![file.blob] }));
        world.settle();
        world.upload(a, target(), vec![1; 100], false);
        world.pass(DAY);
        assert_eq!(files(&world), 0, "{busy}");
        for who in [a, b] {
            assert!(matches!(world.state(who, Scope::Main).file_of(&target()), Some((_, false))));
            assert!(!world.phones[who].events.iter().any(|event| matches!(event, Event::Missing(_))));
        }
        world.check(&[a, b]);
    }
}

/// Nor does it take along what a file of another message has replaced: that one keeps its week.
#[test]
fn another_one_is_removed() {
    let (mut world, a, b, first) = with_a_file();
    world.copy(a, 2, "another photo");
    let other = Target::Copy(key(2));
    world.upload(a, other.clone(), vec![3; 100], false);
    world.upload(b, target(), vec![2; 200], true);
    world.settle();
    let blob = world.state(a, Scope::Main).file_of(&other).unwrap().0.blob;
    world.record(a, Scope::Main, Body::Evict(Evict { blobs: vec![blob] }));
    world.settle();
    assert!(files(&world) == 2 && on_the_server(&world, &first));
    world.pass(9 * DAY);
    assert!(files(&world) == 1 && on_the_server(&world, &file_at(&world, b)));
    world.check(&[a, b]);
}

/// Replaced more than once within the week: the last one counts, whatever the sizes are.
#[test]
fn replaced_twice() {
    for sizes in [[200, 50], [200, 150], [100, 50], [50, 40], [50, 200], [200, 100], [200, 200]] {
        let (mut world, a, b, _) = with_a_file();
        for (index, size) in sizes.into_iter().enumerate() {
            world.upload([a, b][index], target(), vec![index as u8 + 2; size], true);
            world.settle();
        }
        let last = file_at(&world, a);
        can_be_had(&mut world, &last, &vec![3; sizes[1]]);
        world.pass(9 * DAY);
        assert!(file_at(&world, b) == last && on_the_server(&world, &last) && files(&world) == 1, "{sizes:?}");
        world.check(&[a, b]);
    }
}

/// The server has lost the file, and perhaps also the one it had replaced. Whoever is asked has only the first, which
/// is smaller. Another message may have that as well.
#[test]
fn lost_after_it_was_replaced() {
    for dice in 0..12 {
        for (shared, both) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut world = World::new();
            (0..dice).for_each(|_| {
                world.dice(2);
            });
            let a = world.first();
            let b = world.connect(a);
            for id in 1..=1 + u32::from(shared) {
                world.copy(a, id, "photo");
                world.upload(a, Target::Copy(key(id)), vec![1; 100], false);
                world.settle();
            }
            let first = file_at(&world, a);
            world.upload(b, target(), vec![2; 200], true);
            world.settle();
            let second = file_at(&world, a);
            world.server.blobs.retain(|blob, _| *blob != second.blob && !(both && *blob == first.blob));
            // As long as it cannot be uploaded, the one before is better than none.
            world.must(a, Command::Uploads(false));
            world.upload(a, target(), vec![1; 100], true);
            world.settle();
            assert!(file_at(&world, b) == first && on_the_server(&world, &first) != both);
            world.must(a, Command::Uploads(true));
            world.settle();
            let last = file_at(&world, b);
            assert!(last != first && on_the_server(&world, &last), "{dice} {shared} {both}");
            world.pass(9 * DAY);
            assert!(file_at(&world, a) == last && on_the_server(&world, &last));
            assert_eq!(files(&world), 1 + usize::from(shared && !both));
            world.check(&[a, b]);
        }
    }
}

/// Replaced by a larger one and then by a smaller one, but another message uses the first: it is not taken from that.
#[test]
fn replaced_twice_and_used_elsewhere() {
    let (mut world, a, b, first) = with_a_file();
    let other = Target::Copy(key(2));
    world.copy(a, 2, "the same photo");
    world.upload(a, other.clone(), vec![1; 100], false);
    world.settle();
    world.upload(b, target(), vec![2; 200], true);
    world.settle();
    world.upload(a, target(), vec![3; 50], true);
    world.pass(9 * DAY);
    assert!(file_at(&world, b) == first && on_the_server(&world, &first) && files(&world) == 1);
    assert_eq!(world.state(b, Scope::Main).file_of(&other).unwrap().0.blob, first.blob);
    world.check(&[a, b]);
}

/// Of a message that is not there itself nothing is evicted.
#[test]
fn only_the_file_is_known() {
    let mut world = World::new();
    let a = world.first();
    let b = world.connect(a);
    world.upload(a, target(), vec![1; 200], false);
    world.settle();
    world.upload(b, target(), vec![2; 100], true);
    world.settle();
    world.copy(a, 1, "photo");
    world.pass(9 * DAY);
    let file = file_at(&world, b);
    assert!(file.size == 200 && on_the_server(&world, &file) && files(&world) == 1);
    world.check(&[a, b]);
}

/// Looks once which files are missing, as each device does now and then, and answers with what it has.
fn answers(world: &mut World, devices: &[usize]) {
    let mut known: Vec<usize> = devices.iter().map(|who| world.phones[*who].events.len()).collect();
    for who in devices {
        world.phones[*who].online = true;
        world.phones[*who].engine.meta.check_files = true;
        world.must(*who, Command::Listen(true));
    }
    for _ in 0..4 {
        world.settle();
        for (who, known) in devices.iter().zip(&mut known) {
            let events = world.phones[*who].events.split_off(*known);
            let missing = |event: &Event| matches!(event, Event::Missing(_));
            if events.iter().any(missing) {
                let data = world.phones[*who].media[&target()].clone();
                world.upload(*who, target(), data, true);
            }
            world.phones[*who].events.extend(events);
            *known = world.phones[*who].events.len();
        }
    }
}

/// A file was replaced, and the server loses one of the two or both, within the week or after it. Whoever answers,
/// first or later: what counts is there in the end, for a third device as well.
fn lost(starts: u64) {
    let mut start = 0;
    for sizes in [[100, 200], [100, 100]] {
        for lost in [[true, false], [false, true], [true, true]] {
            for days in [1, 9] {
                for order in [&[&[0][..]][..], &[&[1]], &[&[0], &[1]], &[&[1], &[0]], &[&[0, 1]]] {
                    for _ in 0..starts {
                        start += 1;
                        let mut world = World::new();
                        (0..start).for_each(|_| {
                            world.dice(2);
                        });
                        let a = world.first();
                        let b = world.connect(a);
                        let c = world.connect(a);
                        world.copy(a, 1, "photo");
                        world.upload(a, target(), vec![1; sizes[0]], false);
                        world.settle();
                        let first = file_at(&world, a);
                        world.upload(b, target(), vec![2; sizes[1]], true);
                        world.settle();
                        let second = file_at(&world, a);
                        world.pass(days * DAY);
                        for (file, _) in [first, second].iter().zip(lost).filter(|(_, lost)| *lost) {
                            world.server.blobs.remove(&file.blob);
                        }
                        (world.phones[a].online, world.phones[b].online) = (false, false);
                        for devices in order {
                            answers(&mut world, devices);
                            world.pass(9 * DAY);
                            let file = file_at(&world, c);
                            let about = std::format!("{sizes:?} {lost:?} {days} {order:?} {start}");
                            assert!(on_the_server(&world, &file) && files(&world) == 1, "{about}");
                            // The larger one, unless only the smaller one was offered at first.
                            let larger = !lost[1] || order[0].contains(&1);
                            assert_eq!(file.size == 200, larger && sizes[1] == 200, "{about}");
                        }
                        (world.phones[a].online, world.phones[b].online) = (true, true);
                        world.pass(DAY);
                        world.check(&[a, b, c]);
                    }
                }
            }
        }
    }
}

#[test]
fn one_or_both_are_lost() {
    lost(1);
}

/// After changes to this: `cargo test lost_many_times -- --ignored`.
#[test]
#[ignore = "takes some minutes"]
fn lost_many_times() {
    lost(16);
}

/// What has come of the answers for these files: the messages, and whether it failed.
fn answered(world: &World, who: usize, since: usize) -> Vec<(MsgId, Option<FileFailure>)> {
    let events = world.phones[who].events[since..].iter();
    let told = events.filter_map(|event| match event {
        Event::Downloaded(file) => Some((file.target.message().within(), None)),
        Event::FileFailed(failed) => Some((failed.target.message().within(), Some(failed.reason))),
        _ => None,
    });
    told.collect()
}

/// Several messages with the same file, asked for at the same time: each is answered, or was cancelled.
#[test]
fn asked_for_together() {
    for lost in [false, true] {
        for cancelled in [None, Some(1), Some(2), Some(3)] {
            for steps in 0..8 {
                let mut world = World::new();
                let a = world.first();
                let b = world.connect(a);
                let data = vec![7; 2 * PART_SIZE + 5];
                for id in 1..4 {
                    world.copy(a, id, "the same video");
                    world.upload(a, Target::Copy(key(id)), data.clone(), false);
                    world.settle();
                }
                if lost {
                    world.server.blobs.retain(|_, blob| blob.key.is_none());
                }
                let since = world.phones[b].events.len();
                for id in [1, 2, 3, 2] {
                    let (file, _) =
                        world.phones[b].view.shown.files[&(Scope::Main, Target::Copy(key(id)))].clone();
                    world.must(b, Command::Download(Download { scope: Scope::Main, file }));
                }
                for _ in 0..steps {
                    (0..world.phones[b].tasks.len()).any(|index| world.step(b, index));
                }
                let early = answered(&world, b, since);
                if let Some(id) = cancelled {
                    world.must(b, Command::Cancel(Target::Copy(key(id))));
                }
                world.settle();
                let told = answered(&world, b, since);
                let failure = lost.then_some(FileFailure::Gone);
                let gone = |id: &u32| cancelled == Some(*id) && !early.contains(&(at(*id), failure));
                let expected: Vec<_> = (1..4).filter(|id| !gone(id)).map(|id| (at(id), failure)).collect();
                assert_eq!(told, expected, "{lost} {cancelled:?} {steps}");
                assert!(world.phones[b].engine.downloads.is_empty());
                world.check(&[a, b]);
            }
        }
    }
}

/// Cancelled and asked for again while an answer is on its way: that one does not count for the new download.
/// Also if that cannot begin at once, because the session has run out or the server has asked for a pause.
#[test]
fn an_answer_to_the_download_before() {
    for (restarted, held_up) in (0..6).map(|case| (case > 2, case % 3)) {
        for steps in 0..12 {
            let mut world = World::new();
            let a = world.first();
            let b = world.connect(a);
            let data: Vec<u8> = (0..3 * PART_SIZE + 5).map(|n| (n / 1000) as u8).collect();
            world.copy(a, 1, "video");
            world.upload(a, target(), data, false);
            world.settle();
            let (file, _) = world.phones[b].view.shown.files[&(Scope::Main, target())].clone();
            let download = Command::Download(Download { scope: Scope::Main, file: file.clone() });
            let since = world.phones[b].events.len();
            world.must(b, download.clone());
            for step in 0..steps {
                if restarted && step == 4 {
                    world.restart(b);
                    world.must(b, Command::Listen(true));
                }
                (0..world.phones[b].tasks.len()).any(|index| world.step(b, index));
            }
            // Every task it has now is answered at once, but the answers come later.
            let mut late = Vec::new();
            for Task { id, action, .. } in world.phones[b].tasks.clone() {
                let result = match action {
                    Action::Send(Send { body, .. }) => world.server.handle(world.now, &body, true),
                    Action::Read(ReadPart { blob, offset, length, .. }) => {
                        let file = &world.phones[b].coming[&blob];
                        file.get(offset as usize..(offset + u64::from(length)) as usize).map(Vec::from)
                    }
                    Action::Load(_) => continue,
                };
                late.push(Answered { task: id, result });
            }
            let done = !answered(&world, b, since).is_empty();
            let engine = &mut world.phones[b].engine;
            match (held_up, &mut engine.session) {
                (1, Some(session)) => session.until = world.now,
                (2, _) => engine.lanes[FILES].retry_at = world.now + MINUTE,
                _ => {}
            }
            world.must(b, Command::Cancel(target()));
            world.phones[b].coming.clear();
            world.must(b, download);
            for answer in late {
                world.phones[b].tasks.retain(|task| task.id != answer.task);
                world.must(b, Command::Answer(answer));
            }
            world.settle();
            let told = answered(&world, b, since);
            assert_eq!(told, vec![(at(1), None); 1 + usize::from(done)], "{restarted} {held_up} {steps}");
            assert!(!world.phones[a].events.iter().any(|event| matches!(event, Event::Missing(_))));
            assert_eq!(files(&world), 1);
            world.check(&[a, b]);
        }
    }
}
