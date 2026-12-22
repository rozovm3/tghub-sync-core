use super::*;

const SEED: [u8; 32] = [7; 32];
const SERVER: [u8; 32] = [9; 32];

fn statement() -> Statement {
    Statement {
        version: VERSION,
        nonce: [1; 32],
        challenge: [2; 32],
        at: 1_800_000_000_000,
        generation: [3; 16],
        restored_from: None,
        base_position: 0,
        backed_up: 5,
        deleted_after: Some(37),
        moved_to: None,
    }
}

#[test]
fn the_server_proves_its_key() {
    let hello = Hello::sign(&SEED, &statement());
    let server = ed25519_public(&SEED);
    assert_eq!(hello.verify(&server, &[1; 32]), Some(statement()));
    assert_eq!(hello.verify(&SERVER, &[1; 32]), None);
    assert_eq!(hello.verify(&server, &[0; 32]), None); // recorded earlier
    let other = Hello::sign(&SEED, &Statement { version: 2, ..statement() });
    assert_eq!(other.verify(&server, &[1; 32]), None);
    let mut changed = hello.clone();
    changed.statement = Statement { moved_to: Some("evil".into()), ..statement() }.encode();
    assert_eq!(changed.verify(&server, &[1; 32]), None);
}

#[test]
fn logins_are_for_one_server_challenge_and_device() {
    let who = Who::Device(DeviceOf { space: [1; 16], device: [2; 16] });
    let key = ed25519_public(&SEED);
    let login = Login::sign(&SERVER, [3; 32], who, &SEED);
    assert!(login.verify(&SERVER, &key));
    assert!(!login.verify(&[0; 32], &key));
    assert!(!login.verify(&SERVER, &ed25519_public(&[8; 32])));
    for changed in [
        Login { challenge: [0; 32], ..login.clone() },
        Login { who: Who::Device(DeviceOf { space: [0; 16], device: [2; 16] }), ..login.clone() },
        Login { who: Who::Recovery([1; 16]), ..login.clone() },
    ] {
        assert!(!changed.verify(&SERVER, &key));
    }
}

#[test]
fn a_new_space_is_signed_whole() {
    let new = NewSpace::sign(&SERVER, [3; 32], Some([4; 16]), vec![5; 300], &SEED);
    assert!(new.verify(&SERVER) && !new.verify(&[0; 32]));
    for changed in [
        NewSpace { challenge: [0; 32], ..new.clone() },
        NewSpace { invite: None, ..new.clone() },
        NewSpace { member: ed25519_public(&[8; 32]), ..new.clone() },
        NewSpace { genesis: vec![5; 299], ..new.clone() },
    ] {
        assert!(!changed.verify(&SERVER));
    }
}

fn round_trip(call: Call) {
    let request = Request { token: Some([1; 32]), call };
    let bytes = request.encode();
    assert_eq!(Request::decode(&bytes).as_ref(), Ok(&request));
    // Cut anywhere or followed by anything it is refused, without a panic.
    for len in 0..bytes.len().min(400) {
        assert!(Request::decode(&bytes[..len]).is_err());
    }
    assert!(Request::decode(&[&bytes[..], &[0]].concat()).is_err());
}

#[test]
fn requests() {
    let at = Position { device: [1; 16], seq: 5 };
    let key = FileKey { epoch: 1, wrapped: [2; WRAPPED] };
    let login = Login::sign(&SERVER, [3; 32], Who::Recovery([1; 16]), &SEED);
    for call in [
        Call::Hello([1; 32]),
        Call::Login(login),
        Call::NewSpace(NewSpace::sign(&SERVER, [3; 32], None, vec![5; 30], &SEED)),
        Call::SendSlot(SendSlot { ticket: [1; 32], index: 0, message: vec![1; 40] }),
        Call::Usage(()),
        Call::Append(Append {
            author: [1; 16],
            prev: [0; 32],
            base: vec![at],
            envelopes: vec![Outgoing { envelope: vec![1; 50], tag: Some([1; 16]) }],
            pin: vec![[1; 16]],
        }),
        Call::Wait(Wait { since: vec![at, at], chain: 3, wait: 50 }),
        Call::PutSnapshot(PutSnapshot { scope: Scope::Main, blob: [1; 16], covers: vec![at] }),
        Call::CommitBlob(CommitBlob { blob: [1; 16], sha256: [2; 32], key: Some(key) }),
        Call::PutKeys(vec![BlobKey { blob: [1; 16], key }]),
        Call::Blobs(ListBlobs { after: None, lost: true }),
    ] {
        round_trip(call);
    }
    // A call of a later version.
    assert_eq!(Request::decode(&[0x82, 0xf6, 0x82, 0x18, 0x63, 0x80]), Err(Malformed));
}

/// The largest calls fit into a request.
#[test]
fn limits() {
    let part = PutPart { blob: [1; 16], index: 0, part: vec![0; crate::blob::PART + 16] };
    let live = Keep { read: vec![Position { device: [1; 16], seq: u64::MAX }; 64], blobs: vec![[1; 16]; 100_000] };
    let count = MAX_ENVELOPES;
    let envelope = vec![0; MAX_ENVELOPE_BYTES / count];
    let append = Append {
        author: [1; 16],
        prev: [0; 32],
        base: vec![Position { device: [1; 16], seq: u64::MAX }; 64],
        envelopes: vec![Outgoing { envelope, tag: Some([1; 16]) }; count],
        pin: vec![[1; 16]; MAX_IDS],
    };
    for call in [Call::PutPart(part), Call::Keep(live), Call::Append(append)] {
        assert!(Request { token: Some([1; 32]), call }.encode().len() <= MAX_REQUEST);
    }
}
