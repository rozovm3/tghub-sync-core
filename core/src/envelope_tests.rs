use super::*;
use crate::chain::tests::*;
use crate::chain::{Body, RevokeReason};

const KEY: [u8; 32] = [0x11; 32];

fn write(log: &mut Log, chain: &Chain, scope: Scope, record: &[u8]) -> Envelope {
    let header = log.next(chain, scope).unwrap();
    let envelope = seal(header, record);
    assert_eq!(log.accept(chain, &envelope), Ok(Accepted::New));
    envelope
}

fn seal(header: Header, record: &[u8]) -> Envelope {
    let nonce = [header.log_seq as u8; 24];
    let seed = seed_of(&crate::chain::Party::Device(header.device));
    let envelope = Envelope::seal(header, &KEY, nonce, &seed, record).unwrap();
    assert_eq!(Envelope::decode(&envelope.encode()).as_ref(), Ok(&envelope));
    envelope
}

#[test]
fn round_trip_and_padding() {
    let chain = genesis(false);
    let (mut mine, mut theirs) = (Log::new(id(1)), Log::new(id(1)));
    for len in [0, 1, 254, 255, 256, 257, MAX_RECORD] {
        let record: Vec<u8> = (0..len).map(|i| i as u8).collect();
        let envelope = write(&mut mine, &chain, Scope::Main, &record);
        assert_eq!(envelope.sealed.len(), (len / 256 + 1) * 256 + 16);
        assert_eq!(theirs.accept(&chain, &envelope), Ok(Accepted::New));
        assert_eq!(theirs.accept(&chain, &envelope), Ok(Accepted::Known));
        assert_eq!(envelope.open(&KEY), Ok(record));
        assert_eq!(envelope.open(&[0; 32]), Err(Error::Forged));
    }
    assert_eq!(mine, theirs);
    let header = mine.next(&chain, Scope::Main).unwrap();
    let long = Envelope::seal(header, &KEY, [0; 24], &seed(1), &vec![0; MAX_RECORD + 1]);
    assert_eq!(long, Err(Error::TooLong));
}

#[test]
fn bad_padding_is_refused() {
    for padded in [vec![0; 256], vec![1; 256], [vec![0x80], vec![0; 511]].concat(), vec![0x80]] {
        assert_eq!(unpad(padded, PAD), Err(Malformed));
    }
}

#[test]
fn what_others_have_read_is_compared() {
    let chain = genesis(false);
    let mut log = Log::new(id(1));
    write(&mut log, &chain, Scope::Main, b"1");
    let reached = |seq, hash| log.compare(&Reached { device: id(1), seq, hash });
    assert_eq!(reached(1, log.head.hash), Comparison::Same);
    assert_eq!(reached(1, [0; 32]), Comparison::Fork);
    assert_eq!(reached(2, [0; 32]), Comparison::Ahead);
    let further = Log { head: LogHead { seq: 3, hash: [3; 32] }, ..log.clone() };
    assert_eq!(further.compare(&Reached { device: id(1), seq: 1, hash: log.head.hash }), Comparison::Behind);
}

#[test]
fn order_is_enforced() {
    let chain = genesis(false);
    let mut mine = Log::new(id(1));
    let envelopes: Vec<_> = (0..3u8).map(|n| write(&mut mine, &chain, Scope::Main, &[n])).collect();
    let mut log = Log::new(id(1));
    assert_eq!(log.accept(&chain, &envelopes[1]), Err(Error::Gap));
    log.accept(&chain, &envelopes[0]).unwrap();
    // The author signed two different second envelopes.
    let header = Header { log_seq: 2, prev: log.head.hash, ..envelopes[1].header.clone() };
    let other = seal(header, b"other");
    log.accept(&chain, &envelopes[1]).unwrap();
    assert_eq!(log.accept(&chain, &other), Err(Error::Fork));
    // The third does not continue what this device has seen.
    let header = Header { prev: [5; 32], ..envelopes[2].header.clone() };
    assert_eq!(log.accept(&chain, &seal(header, b"")), Err(Error::Fork));
    log.accept(&chain, &envelopes[2]).unwrap();
}

/// Whatever the server changes in the header or the body, the signature notices before anything else happens, and
/// even the author cannot make a ciphertext mean something in another place.
#[test]
fn nothing_can_be_changed_or_moved() {
    let chain = genesis(false);
    let envelope = write(&mut Log::new(id(1)), &chain, Scope::Main, b"record");
    let bytes = envelope.encode();
    for index in 0..bytes.len() {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        if let Ok(changed) = Envelope::decode(&changed) {
            assert!(Log::new(id(1)).accept(&chain, &changed).is_err(), "byte {index}");
        }
        assert_eq!(Envelope::decode(&bytes[..index]), Err(Error::Malformed));
    }
    let header = &envelope.header;
    for moved in [
        Header { account: [1; 16], ..header.clone() },
        Header { scope: Scope::Sensitive, ..header.clone() },
        Header { epoch: 1, ..header.clone() },
        Header { device: id(2), ..header.clone() },
        Header { log_seq: 2, ..header.clone() },
        Header { prev: [1; 32], ..header.clone() },
        Header { chain: (1, header.chain.1), ..header.clone() },
    ] {
        assert_eq!(Envelope { header: moved, ..envelope.clone() }.open(&KEY), Err(Error::Forged));
    }
}

#[test]
fn only_members_write_and_only_in_the_current_epoch() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    let log = Log::new(id(2));
    assert!(log.next(&chain, Scope::Sensitive).is_err());
    let header = log.next(&chain, Scope::Main).unwrap();
    let refused = Err(Error::Author(chain::Error::State));
    let sensitive = seal(Header { scope: Scope::Sensitive, ..header.clone() }, b"");
    assert_eq!(log.clone().accept(&chain, &sensitive), refused);
    let future = seal(Header { epoch: 1, ..header.clone() }, b"");
    assert_eq!(log.clone().accept(&chain, &future), refused);
    let account = seal(Header { account: [1; 16], ..header }, b"");
    assert_eq!(log.clone().accept(&chain, &account), Err(Error::Account));
    // Before it was connected.
    let first = sha256(&genesis_link(false));
    let early = seal(Header { chain: (0, first), ..log.next(&chain, Scope::Main).unwrap() }, b"");
    assert_eq!(log.clone().accept(&chain, &early), refused);
}

/// The freeze attack: a removed device, helped by the server, goes on writing as if it had not seen its removal.
#[test]
fn a_removed_device_cannot_write_behind_its_removal() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    let mut log = Log::new(id(2));
    let old = chain.clone();
    write(&mut log, &old, Scope::Main, b"before");
    let cut = log.head;
    let hidden = write(&mut log.clone(), &old, Scope::Main, b"after");

    let rotations = vec![rotation(Scope::Main, 1, &[device(1)])];
    let body = crate::chain::tests::revoke(2, RevokeReason::User, cut, rotations);
    step(&mut chain, START + 30 * HOUR, body, &[device(1)]).unwrap();
    assert_eq!(log.clone().accept(&chain, &hidden), Err(Error::Author(chain::Error::Unauthorized)));
    assert!(log.next(&chain, Scope::Main).is_err());
    // What it wrote before stays valid for a device that reads the log from the start.
    let mut fresh = Log::new(id(2));
    let mut again = Log::new(id(2));
    let first = write(&mut again, &old, Scope::Main, b"before");
    assert_eq!(fresh.accept(&chain, &first), Ok(Accepted::New));
}

#[test]
fn an_author_cannot_unsee_the_chain_nor_hide_that_it_saw_more() {
    let mut chain = genesis(false);
    let old = chain.clone();
    add(&mut chain, START, 2, device(1)).unwrap();
    let mut log = Log::new(id(1));
    let first = write(&mut log, &chain, Scope::Main, b"");
    assert_eq!(Log::new(id(1)).accept(&old, &first), Err(Error::NeedChain));
    let header = Header { chain: old.head(), ..log.next(&chain, Scope::Main).unwrap() };
    assert_eq!(log.clone().accept(&chain, &seal(header, b"")), Err(Error::Fork));
    let header = Header { chain: (1, [3; 32]), ..log.next(&chain, Scope::Main).unwrap() };
    assert_eq!(log.clone().accept(&chain, &seal(header, b"")), Err(Error::Fork));
    // An author this device has not heard of: the chain is behind.
    let other = write(&mut Log::new(id(2)), &chain, Scope::Main, b"");
    assert_eq!(Log::new(id(2)).accept(&old, &other), Err(Error::NeedChain));
}

#[test]
fn nobody_writes_while_an_epoch_is_due() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    step(&mut chain, START, Body::SelfRemove { log: LogHead::default() }, &[device(2)]).unwrap();
    let log = Log::new(id(1));
    assert!(log.next(&chain, Scope::Main).is_err());
    let header = Header { epoch: 0, ..Log::new(id(1)).next(&genesis(false), Scope::Main).unwrap() };
    let forced = seal(Header { chain: chain.head(), ..header }, b"");
    assert_eq!(log.clone().accept(&chain, &forced), Err(Error::Author(chain::Error::State)));
}
