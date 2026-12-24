use super::*;
use crate::crypto::ed25519_public;
use crate::keys::{open_previous, wrap_previous};

pub(crate) const HOUR: u64 = 3_600_000;
pub(crate) const START: u64 = 1_790_000_000_000;
pub(crate) const ACCOUNT: Id = [0xAC; 16];

pub(crate) fn seed(n: u8) -> [u8; 32] {
    [n; 32]
}

pub(crate) fn id(n: u8) -> Id {
    [n; 16]
}

pub(crate) fn keys(n: u8) -> DeviceKeys {
    DeviceKeys {
        id: id(n),
        sign: ed25519_public(&seed(n)),
        seal: [n ^ 0x80; 32],
        session: Session {
            hash: u64::MAX - u64::from(n),
            date_created: START / 1000,
            api_id: 1,
            platform: "Android".into(),
            device_model: "Pixel 8".into(),
        },
    }
}

const RECOVERY: u8 = 200;

fn recovery(n: u8) -> RecoveryKeys {
    RecoveryKeys { sign: ed25519_public(&seed(n)), seal: [n; 32], locator: [n; 16] }
}

fn secret(epoch: u32) -> [u8; 32] {
    [(epoch as u8).wrapping_add(100); 32]
}

pub(crate) fn rotation(scope: Scope, epoch: u32, to: &[Party]) -> Rotation {
    Rotation {
        scope,
        epoch,
        commitment: commitment(&secret(epoch), scope, epoch),
        previous: epoch.checked_sub(1).map(|epoch| Previous { epoch, wrapped: [7; WRAPPED] }),
        sealed: to.iter().map(|party| (*party, [9; SEALED])).collect(),
    }
}

pub(crate) fn device(n: u8) -> Party {
    Party::Device(id(n))
}

fn ring(scope: Scope, epoch: u32) -> Vec<RingEntry> {
    vec![RingEntry { scope, epoch, sealed: [8; SEALED] }]
}

pub(crate) fn genesis_link(with_recovery: bool) -> Vec<u8> {
    let mut to = vec![device(1)];
    if with_recovery {
        to.push(Party::Recovery);
    }
    let body = Body::Genesis {
        account: ACCOUNT,
        device: keys(1),
        recovery: with_recovery.then(|| recovery(RECOVERY)),
        rotations: vec![rotation(Scope::Main, 0, &to), rotation(Scope::Sensitive, 0, &to)],
    };
    let signers = [(device(1), &seed(1)), (Party::NewRecovery, &seed(RECOVERY))];
    Link { seq: 0, prev: [0; 32], at: START, body }.sign(&signers[..1 + usize::from(with_recovery)])
}

pub(crate) fn genesis(with_recovery: bool) -> Chain {
    Chain::genesis(&genesis_link(with_recovery), START).unwrap()
}

pub(crate) fn seed_of(party: &Party) -> [u8; 32] {
    match party {
        Party::Device(id) => seed(id[0]),
        Party::Recovery | Party::NewRecovery => seed(RECOVERY),
    }
}

pub(crate) fn link(chain: &Chain, now: u64, body: Body, signers: &[Party]) -> Vec<u8> {
    let seeds: Vec<_> = signers.iter().map(|party| (*party, seed_of(party))).collect();
    let signers: Vec<_> = seeds.iter().map(|(party, seed)| (*party, seed)).collect();
    chain.next(now, body).sign(&signers)
}

/// Signs and applies; a refused link must leave the chain untouched.
pub(crate) fn step(chain: &mut Chain, now: u64, body: Body, signers: &[Party]) -> Result<(), Error> {
    let bytes = link(chain, now, body, signers);
    let before = chain.clone();
    let result = chain.apply(&bytes, now);
    if result.is_err() {
        assert_eq!(*chain, before);
    } else {
        assert_eq!(result, Ok(Applied::New));
        assert_eq!(chain.apply(&bytes, now), Ok(Applied::Known));
    }
    result.map(|_| ())
}

pub(crate) fn add(chain: &mut Chain, now: u64, n: u8, by: Party) -> Result<(), Error> {
    step(chain, now, Body::AddDevice { device: keys(n) }, &[by])
}

pub(crate) fn revoke(n: u8, reason: RevokeReason, log: LogHead, rotations: Vec<Rotation>) -> Body {
    Body::Revoke { target: id(n), reason, log, rotations }
}

fn main_to(epoch: u32, to: &[Party]) -> Vec<Rotation> {
    vec![rotation(Scope::Main, epoch, to)]
}

/// Devices 1 (genesis), 2 and 3, all older than a day at the returned time.
fn three(with_recovery: bool) -> (Chain, u64) {
    let mut chain = genesis(with_recovery);
    add(&mut chain, START + HOUR, 2, device(1)).unwrap();
    add(&mut chain, START + HOUR, 3, device(2)).unwrap();
    (chain, START + 30 * HOUR)
}

const NO_LOG: LogHead = LogHead { seq: 0, hash: [0; 32] };

#[test]
fn genesis_is_checked() {
    let chain = genesis(true);
    assert_eq!(signers(&genesis_link(true)), Ok(vec![device(1), Party::NewRecovery]));
    assert_eq!(signers(&genesis_link(true)[1..]), Err(Malformed));
    assert_eq!((chain.epoch(Scope::Main), chain.epoch(Scope::Sensitive)), (Some(0), Some(0)));
    assert!(chain.is_member(&id(1), Scope::Sensitive));
    assert!(chain.is_secret(Scope::Main, 0, &secret(0)));
    assert!(!chain.is_secret(Scope::Main, 0, &secret(1)) && !chain.is_secret(Scope::Main, 1, &secret(1)));

    assert_eq!(Chain::genesis(&genesis_link(false), START - CLOCK_SKEW_MS - 1), Err(Error::Time));
    let make = |rotations, signer: u8, with_recovery: bool| {
        let recovery = with_recovery.then(|| recovery(RECOVERY));
        let body = Body::Genesis { account: ACCOUNT, device: keys(1), recovery, rotations };
        let link = Link { seq: 0, prev: [0; 32], at: START, body };
        let signers = [(device(1), &seed(signer)), (Party::NewRecovery, &seed(RECOVERY))];
        Chain::genesis(&link.sign(&signers[..1 + usize::from(with_recovery)]), START)
    };
    let both = |to: &[Party]| vec![rotation(Scope::Main, 0, to), rotation(Scope::Sensitive, 0, to)];
    assert!(make(both(&[device(1)]), 1, false).is_ok());
    assert_eq!(make(both(&[device(1)]), 2, false), Err(Error::Unauthorized)); // another key signed
    assert_eq!(make(both(&[device(1)]), 1, true), Err(Error::State)); // recovery key left out
    assert_eq!(make(both(&[device(1), device(2)]), 1, false), Err(Error::State)); // sealed to a stranger
    assert_eq!(make(both(&[]), 1, false), Err(Error::State));
    assert_eq!(make(main_to(0, &[device(1)]), 1, false), Err(Error::State)); // a scope without a secret
    assert_eq!(make(main_to(1, &[device(1)]), 1, false), Err(Error::State)); // must start from 0
}

#[test]
fn young_devices_add_but_do_not_disconnect() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    add(&mut chain, START, 3, device(2)).unwrap();
    let body = || revoke(3, RevokeReason::User, NO_LOG, main_to(1, &[device(1), device(2)]));
    let day = START + MATURITY_MS;
    assert_eq!(step(&mut chain, day - 1, body(), &[device(2)]), Err(Error::TooYoung));
    step(&mut chain, day, body(), &[device(2)]).unwrap();
    assert_eq!(chain.epoch(Scope::Main), Some(1));
    assert!(!chain.is_member(&id(3), Scope::Main));
}

#[test]
fn a_young_device_cannot_date_its_way_past_the_day() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    let body = revoke(1, RevokeReason::User, NO_LOG, main_to(1, &[device(2)]));
    let bytes = link(&chain, START + MATURITY_MS, body, &[device(2)]);
    assert_eq!(chain.apply(&bytes, START + HOUR), Err(Error::Time));
    // Nor may time run backwards.
    add(&mut chain, START + HOUR, 3, device(1)).unwrap();
    let (seq, prev) = chain.head();
    let early = Link { seq: seq + 1, prev, at: START, body: Body::AddDevice { device: keys(4) } };
    assert_eq!(chain.apply(&early.sign(&[(device(1), &seed(1))]), START + HOUR), Err(Error::Time));
}

#[test]
fn session_end_lets_any_connected_device_revoke() {
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    // Device 1 held `Sensitive` and device 2 does not: only `Main` moves on, `Sensitive` waits for its members.
    let body = revoke(1, RevokeReason::SessionEnded, NO_LOG, main_to(1, &[device(2)]));
    step(&mut chain, START + HOUR, body, &[device(2)]).unwrap();
    assert_eq!((chain.epoch(Scope::Main), chain.epoch(Scope::Sensitive)), (Some(1), None));
    // With nobody left in it, a device may start `Sensitive` anew.
    let join = |rotations| Body::ScopeJoin { target: id(2), ring: vec![], rotations };
    assert_eq!(step(&mut chain, START + HOUR, join(vec![]), &[device(2)]), Err(Error::State));
    let linked = vec![rotation(Scope::Sensitive, 1, &[device(2)])];
    assert_eq!(step(&mut chain, START + HOUR, join(linked.clone()), &[device(2)]), Err(Error::State)); // it has no old one
    let rotations = vec![Rotation { previous: None, ..linked[0].clone() }];
    step(&mut chain, START + HOUR, join(rotations), &[device(2)]).unwrap();
    assert_eq!(chain.epoch(Scope::Sensitive), Some(1));
}

#[test]
fn revocation_is_final_and_brings_a_new_epoch() {
    let (chain, now) = three(false);
    let try_revoke = |rotations| {
        let mut chain = chain.clone();
        step(&mut chain, now, revoke(3, RevokeReason::User, NO_LOG, rotations), &[device(2)])
    };
    assert_eq!(try_revoke(vec![]), Err(Error::State)); // no new epoch
    let cut = vec![Rotation { previous: None, ..rotation(Scope::Main, 1, &[device(1)]) }];
    assert_eq!(try_revoke(cut), Err(Error::State)); // the earlier secrets would be out of reach
    assert_eq!(try_revoke(main_to(0, &[device(1)])), Err(Error::State)); // the old one again
    assert_eq!(try_revoke(main_to(2, &[device(1)])), Err(Error::State)); // one skipped
    assert_eq!(try_revoke(main_to(1, &[device(1), device(3)])), Err(Error::State)); // sealed to the target
    assert_eq!(try_revoke(main_to(1, &[device(1), device(1)])), Err(Error::State));
    let outsider = [main_to(1, &[device(1)]), vec![rotation(Scope::Sensitive, 1, &[device(1)])]].concat();
    assert_eq!(try_revoke(outsider), Err(Error::State)); // device 2 is not a member of `Sensitive`

    let mut chain = chain.clone();
    let body = revoke(3, RevokeReason::User, NO_LOG, main_to(1, &[device(1), device(2)]));
    step(&mut chain, now, body, &[device(2)]).unwrap();
    // Device 3 can sign nothing any more, and neither its id nor its keys come back.
    let body = revoke(1, RevokeReason::User, NO_LOG, main_to(2, &[device(2)]));
    assert_eq!(step(&mut chain, now, body, &[device(3)]), Err(Error::Unauthorized));
    assert_eq!(add(&mut chain, now, 4, device(3)), Err(Error::Unauthorized));
    assert_eq!(add(&mut chain, now, 3, device(1)), Err(Error::State));
    let same_key = DeviceKeys { id: id(4), ..keys(3) };
    let body = Body::AddDevice { device: same_key };
    assert_eq!(step(&mut chain, now, body, &[device(1)]), Err(Error::State));
}

#[test]
fn nobody_revokes_itself_as_another() {
    let (mut chain, now) = three(false);
    let body = revoke(2, RevokeReason::User, NO_LOG, main_to(1, &[device(1)]));
    assert_eq!(step(&mut chain, now, body, &[device(2)]), Err(Error::Unauthorized));
    step(&mut chain, now, Body::SelfRemove { log: NO_LOG }, &[device(2)]).unwrap();
    // Nobody writes until a remaining device gives a new epoch.
    assert_eq!((chain.epoch(Scope::Main), chain.epoch(Scope::Sensitive)), (None, Some(0)));
    step(&mut chain, now, Body::Rotate { rotations: main_to(1, &[device(3), device(1)]) }, &[device(3)]).unwrap();
    assert_eq!(chain.epoch(Scope::Main), Some(1));
}

#[test]
fn rotation_belongs_to_members() {
    let (mut chain, now) = three(false);
    let sensitive = || vec![rotation(Scope::Sensitive, 1, &[device(1)])];
    assert_eq!(step(&mut chain, now, Body::Rotate { rotations: sensitive() }, &[device(2)]), Err(Error::State));
    assert_eq!(step(&mut chain, now, Body::Rotate { rotations: vec![] }, &[device(1)]), Err(Error::State));
    let twice = vec![rotation(Scope::Main, 1, &[device(1)]), rotation(Scope::Main, 2, &[device(1)])];
    assert_eq!(step(&mut chain, now, Body::Rotate { rotations: twice }, &[device(1)]), Err(Error::State));
    step(&mut chain, now, Body::Rotate { rotations: sensitive() }, &[device(1)]).unwrap();
}

#[test]
fn sensitive_is_joined_by_two_and_left_with_a_new_epoch() {
    let (mut chain, now) = three(false);
    let join = |entries| Body::ScopeJoin { target: id(2), ring: entries, rotations: vec![] };
    let full = || ring(Scope::Sensitive, 0);
    assert_eq!(step(&mut chain, now, join(full()), &[device(2)]), Err(Error::Unauthorized)); // alone
    assert_eq!(step(&mut chain, now, join(full()), &[device(1)]), Err(Error::Unauthorized)); // without consent
    assert_eq!(step(&mut chain, now, join(full()), &[device(3), device(2)]), Err(Error::Unauthorized));
    assert_eq!(step(&mut chain, now, join(ring(Scope::Main, 0)), &[device(1), device(2)]), Err(Error::State));
    assert_eq!(step(&mut chain, now, join(ring(Scope::Sensitive, 1)), &[device(1), device(2)]), Err(Error::State));
    step(&mut chain, now, join(full()), &[device(1), device(2)]).unwrap();
    assert!(chain.is_member(&id(2), Scope::Sensitive));

    let leave = |rotations| Body::ScopeLeave { target: id(2), rotations };
    let next = |to: &[Party]| vec![rotation(Scope::Sensitive, 1, to)];
    assert_eq!(step(&mut chain, now, leave(next(&[device(1)])), &[device(3)]), Err(Error::Unauthorized));
    assert_eq!(step(&mut chain, now, leave(vec![]), &[device(1)]), Err(Error::State));
    assert_eq!(step(&mut chain, now, leave(next(&[device(2)])), &[device(1)]), Err(Error::State));
    assert_eq!(step(&mut chain, now, leave(next(&[device(1)])), &[device(2)]), Err(Error::State)); // own choice
    let mut by_itself = chain.clone();
    step(&mut by_itself, now, leave(vec![]), &[device(2)]).unwrap();
    assert_eq!(by_itself.epoch(Scope::Sensitive), None);
    step(&mut chain, now, leave(next(&[device(1)])), &[device(1)]).unwrap();
    assert_eq!(chain.epoch(Scope::Sensitive), Some(1));
    assert!(!chain.is_member(&id(2), Scope::Sensitive) && chain.is_member(&id(2), Scope::Main));
}

#[test]
fn recovery_key_takes_the_space_back() {
    let (mut chain, now) = three(true);
    // A thief with device 3 disconnects the owner's devices.
    for (n, epoch, left) in [(1, 1, &[device(2), device(3)][..]), (2, 2, &[device(3)])] {
        let to = [left, &[Party::Recovery]].concat();
        let body = revoke(n, RevokeReason::User, NO_LOG, main_to(epoch, &to));
        step(&mut chain, now, body, &[device(3)]).unwrap();
    }
    let reset = |logs| {
        let to = [device(5), Party::Recovery];
        let rotations = vec![rotation(Scope::Main, 3, &to), rotation(Scope::Sensitive, 1, &to)];
        Body::Reset { device: keys(5), logs, rotations }
    };
    // It connects a device by taking the space back, not otherwise.
    assert_eq!(add(&mut chain, now, 5, Party::Recovery), Err(Error::Unauthorized));
    let logs = || vec![(id(3), NO_LOG)];
    assert_eq!(step(&mut chain, now, reset(logs()), &[device(3)]), Err(Error::Unauthorized));
    assert_eq!(step(&mut chain, now, reset(vec![]), &[Party::Recovery]), Err(Error::State)); // a device forgotten
    step(&mut chain, now, reset(logs()), &[Party::Recovery]).unwrap();
    assert_eq!(chain.devices().iter().filter(|device| device.left.is_none()).count(), 1);
    assert!(chain.is_member(&id(5), Scope::Sensitive));
    assert_eq!((chain.epoch(Scope::Main), chain.epoch(Scope::Sensitive)), (Some(3), Some(1)));
}

#[test]
fn the_number_of_devices_is_limited_but_a_reset_still_works() {
    let mut chain = genesis(true);
    for n in 2..=MAX_DEVICES as u8 {
        add(&mut chain, START, n, device(1)).unwrap();
    }
    assert_eq!(add(&mut chain, START, 100, device(1)), Err(Error::State));
    let to = [device(100), Party::Recovery];
    let body = Body::Reset {
        device: keys(100),
        logs: (1..=MAX_DEVICES as u8).map(|n| (id(n), NO_LOG)).collect(),
        rotations: vec![rotation(Scope::Main, 1, &to), rotation(Scope::Sensitive, 1, &to)],
    };
    step(&mut chain, START, body, &[Party::Recovery]).unwrap();
    add(&mut chain, START, 101, device(100)).unwrap();
}

#[test]
fn the_largest_link_fits() {
    let to: Vec<_> = (0..MAX_DEVICES as u8).map(device).chain([Party::Recovery]).collect();
    let rotations = Scope::ALL.map(|scope| rotation(scope, u32::MAX, &to)).to_vec();
    let mut keys = keys(1);
    keys.session.device_model = "x".repeat(MAX_TEXT);
    keys.session.platform = "x".repeat(MAX_TEXT);
    let log = LogHead { seq: u64::MAX, hash: [1; 32] };
    let logs = (0..MAX_DEVICES as u8).map(|n| (id(n), log)).collect();
    let body = Body::Reset { device: keys, logs, rotations };
    let link = Link { seq: u64::MAX, prev: [1; 32], at: u64::MAX, body };
    let bytes = link.sign(&[(Party::Recovery, &seed(RECOVERY))]);
    assert!(bytes.len() <= MAX_LINK, "{}", bytes.len());
    assert!(Signed::read(&bytes).is_ok_and(|signed| signed.link == link));
}

/// Whoever brings a recovery key has it.
#[test]
fn a_recovery_key_signs_the_link_that_brings_it() {
    let to = [device(9), Party::Recovery];
    let rotations = Scope::ALL.map(|scope| rotation(scope, 0, &to)).to_vec();
    let public = genesis(true).recovery;
    let body = Body::Genesis { account: ACCOUNT, device: keys(9), recovery: public.clone(), rotations };
    let link = Link { seq: 0, prev: [0; 32], at: START, body };
    let refused = |signers: &[(Party, &[u8; 32])]| {
        assert_eq!(Chain::genesis(&link.sign(signers), START), Err(Error::Unauthorized));
    };
    refused(&[(device(9), &seed(9))]);
    refused(&[(device(9), &seed(9)), (Party::NewRecovery, &seed(9))]);
    refused(&[(device(9), &seed(9)), (Party::Recovery, &seed(RECOVERY))]);
    refused(&[(Party::NewRecovery, &seed(RECOVERY)), (device(9), &seed(9))]);
    assert!(Chain::genesis(&genesis_link(true), START).is_ok());

    let mut chain = genesis(false);
    let set = |recovery| Body::SetRecovery { recovery, ring: ring(Scope::Main, 0) };
    assert_eq!(step(&mut chain, START, set(public.clone()), &[device(1)]), Err(Error::Unauthorized));
    assert_eq!(step(&mut chain, START, set(public.clone()), &[Party::NewRecovery]), Err(Error::Unauthorized));
    // In no other link does it exist.
    let add = Body::AddDevice { device: keys(2) };
    assert_eq!(step(&mut chain, START, add.clone(), &[Party::NewRecovery]), Err(Error::Unauthorized));
    assert_eq!(step(&mut chain, START, add, &[device(1), Party::NewRecovery]), Err(Error::Unauthorized));
    let sealed = Body::Rotate { rotations: main_to(1, &[device(1), Party::NewRecovery]) };
    assert_eq!(step(&mut chain, START, sealed, &[device(1)]), Err(Error::State));
    step(&mut chain, START, set(public), &[device(1), Party::NewRecovery]).unwrap();
}

#[test]
fn only_the_recovery_key_replaces_itself() {
    let (mut chain, now) = three(true);
    let new = |chain: &Chain, by: &[(Party, &[u8; 32])]| {
        let body = Body::SetRecovery { recovery: Some(recovery(201)), ring: ring(Scope::Main, 0) };
        chain.next(now, body).sign(&[by, &[(Party::NewRecovery, &seed(201))]].concat())
    };
    let none = || Body::SetRecovery { recovery: None, ring: vec![] };
    let by_two = new(&chain, &[(device(1), &seed(1)), (device(2), &seed(2))]);
    assert_eq!(chain.apply(&by_two, now), Err(Error::Unauthorized));
    for signers in [&[device(1)][..], &[device(1), device(2)]] {
        assert_eq!(step(&mut chain, now, none(), signers), Err(Error::Unauthorized));
    }
    // The old key opens the epochs in use, so nobody writes until there are new ones.
    let mut without = chain.clone();
    step(&mut without, now, none(), &[Party::Recovery]).unwrap();
    assert_eq!(Scope::ALL.map(|scope| without.epoch(scope)), [None, None]);
    let by_key = new(&chain, &[(Party::Recovery, &seed(RECOVERY))]);
    assert_eq!(chain.apply(&by_key, now), Ok(Applied::New));
    assert_eq!(Scope::ALL.map(|scope| chain.epoch(scope)), [None, None]);
    let rotations = main_to(1, &[device(1), Party::Recovery]);
    step(&mut chain, now, Body::Rotate { rotations }, &[device(1)]).unwrap();
    assert_eq!(chain.epoch(Scope::Main), Some(1));
    // The old key is worth nothing now.
    let body = Body::Rotate { rotations: main_to(2, &[device(1), Party::Recovery]) };
    assert_eq!(step(&mut chain, now, body, &[Party::Recovery]), Err(Error::Unauthorized));
}

#[test]
fn the_first_recovery_key() {
    let set = || Body::SetRecovery { recovery: Some(recovery(RECOVERY)), ring: ring(Scope::Main, 0) };
    let by = |n| [device(n), Party::NewRecovery];
    let mut alone = genesis(false);
    step(&mut alone, START, set(), &by(1)).unwrap(); // right after enabling
    assert_eq!(alone.epoch(Scope::Main), Some(0));
    let mut chain = genesis(false);
    add(&mut chain, START, 2, device(1)).unwrap();
    assert_eq!(step(&mut chain, START + HOUR, set(), &by(2)), Err(Error::TooYoung));
    let no_secrets = Body::SetRecovery { recovery: Some(recovery(RECOVERY)), ring: vec![] };
    assert_eq!(step(&mut chain, START + 30 * HOUR, no_secrets, &by(1)), Err(Error::State));
    let foreign = [ring(Scope::Main, 0), ring(Scope::Sensitive, 0)].concat();
    let foreign = Body::SetRecovery { recovery: Some(recovery(RECOVERY)), ring: foreign };
    assert_eq!(step(&mut chain, START + 30 * HOUR, foreign, &by(2)), Err(Error::State)); // it has only `Main`
    // The last one left is not the only one there has been.
    let mut taken = chain.clone();
    let body = revoke(1, RevokeReason::SessionEnded, NO_LOG, main_to(1, &[device(2)]));
    step(&mut taken, START + HOUR, body, &[device(2)]).unwrap();
    let body = Body::SetRecovery { recovery: Some(recovery(RECOVERY)), ring: ring(Scope::Main, 1) };
    assert_eq!(step(&mut taken, START + HOUR, body, &by(2)), Err(Error::TooYoung));
    step(&mut chain, START + 30 * HOUR, set(), &by(2)).unwrap();
}

/// A device that leaves names the end of its log itself.
#[test]
fn the_log_of_a_device_that_left_can_be_ended_earlier() {
    let (mut chain, now) = three(true);
    let end = |seq, hash| LogHead { seq, hash: [hash; 32] };
    step(&mut chain, now, Body::SelfRemove { log: end(u64::MAX, 1) }, &[device(3)]).unwrap();
    let left = chain.device(&id(3)).unwrap().left.clone().unwrap();
    assert_eq!((left.seq, left.at), (3, now));
    let lower = |log| revoke(3, RevokeReason::SessionEnded, log, vec![]);
    let to = [device(1), device(2), Party::Recovery];
    let with_epoch = revoke(3, RevokeReason::User, end(9, 9), main_to(1, &to));
    assert_eq!(step(&mut chain, now, with_epoch, &[device(1)]), Err(Error::State));
    add(&mut chain, now, 4, device(1)).unwrap();
    assert_eq!(step(&mut chain, now, lower(end(9, 9)), &[device(4)]), Err(Error::TooYoung));
    step(&mut chain, now, lower(end(9, 9)), &[device(1)]).unwrap();
    for log in [end(9, 9), end(9, 8), end(10, 9)] {
        assert_eq!(step(&mut chain, now, lower(log), &[Party::Recovery]), Err(Error::State));
    }
    step(&mut chain, now, lower(end(5, 5)), &[Party::Recovery]).unwrap();
    // Still the moment it left, and still no epoch to write in.
    assert_eq!(chain.device(&id(3)).unwrap().left, Some(Left { log: end(5, 5), ..left }));
    assert_eq!(chain.epoch(Scope::Main), None);
    let old = chain.author(&id(3), 2, Scope::Main, 0, end(6, 6));
    assert_eq!(old, Err(Error::Unauthorized));

    // A reset names all logs again. What it does not name is void.
    let to = [device(5), Party::Recovery];
    let rotations = || Scope::ALL.map(|scope| rotation(scope, 1, &to)).to_vec();
    let reset = |logs: &[(u8, LogHead)]| {
        let logs = logs.iter().map(|(n, log)| (id(*n), *log)).collect();
        Body::Reset { device: keys(5), logs, rotations: rotations() }
    };
    let connected = [(1, NO_LOG), (2, NO_LOG), (4, NO_LOG)];
    for refused in [
        &[(1, NO_LOG), (2, NO_LOG), (3, end(6, 6)), (4, NO_LOG)][..], // later than it was
        &[(1, NO_LOG), (2, NO_LOG), (3, end(5, 6)), (4, NO_LOG)],
        &[(2, NO_LOG), (1, NO_LOG), (4, NO_LOG)],
        &[(1, NO_LOG), (2, NO_LOG), (2, NO_LOG), (4, NO_LOG)],
        &[(1, NO_LOG), (2, NO_LOG), (4, NO_LOG), (8, NO_LOG)], // no such device
        &connected[..2],
    ] {
        assert_eq!(step(&mut chain, now, reset(refused), &[Party::Recovery]), Err(Error::State), "{refused:?}");
    }
    for (three, log) in [(&[][..], NO_LOG), (&[(3, end(4, 4))], end(4, 4)), (&[(3, end(5, 5))], end(5, 5))] {
        let mut logs = [&connected[..], three].concat();
        logs.sort_by_key(|(n, _)| *n);
        let mut chain = chain.clone();
        step(&mut chain, now, reset(&logs), &[Party::Recovery]).unwrap();
        assert_eq!(chain.device(&id(3)).unwrap().left.as_ref().unwrap().log, log);
        assert!(chain.devices()[..4].iter().all(|device| device.left.is_some()));
    }
}

/// A device may start an epoch and leave the others out. They go on from the last one they know.
#[test]
fn a_new_epoch_leads_to_any_earlier_one() {
    let mut chain = genesis(false);
    let now = START + 30 * HOUR;
    add(&mut chain, now, 2, device(1)).unwrap();
    step(&mut chain, now, Body::Rotate { rotations: main_to(1, &[device(2)]) }, &[device(2)]).unwrap();
    let to = |epoch| {
        let wrapped = wrap_previous(&secret(2), Scope::Main, 2, epoch, &secret(epoch)).unwrap();
        let rotation =
            Rotation { previous: Some(Previous { epoch, wrapped }), ..rotation(Scope::Main, 2, &[device(1)]) };
        revoke(2, RevokeReason::User, NO_LOG, vec![rotation])
    };
    assert_eq!(step(&mut chain, now, to(2), &[device(1)]), Err(Error::State));
    let bytes = link(&chain, now, to(0), &[device(1)]);
    chain.apply(&bytes, now).unwrap();
    let Body::Revoke { rotations, .. } = Link::read(&bytes).unwrap().0.body else { unreachable!() };
    let Previous { epoch, wrapped } = rotations[0].previous.unwrap();
    let found = open_previous(&secret(2), Scope::Main, 2, epoch, &wrapped).unwrap();
    assert!(chain.is_secret(Scope::Main, 0, &found) && !chain.is_secret(Scope::Main, 1, &found));
}

#[test]
fn dropping_a_signature_makes_the_link_invalid() {
    let (mut chain, now) = three(true);
    let set = Body::SetRecovery { recovery: None, ring: vec![] };
    let bytes = link(&chain, now, set, &[device(1), device(2)]);
    let signed = Signed::read(&bytes).unwrap();
    let mut w = Writer::new();
    w.array(2).bytes(&signed.message[LINK_DOMAIN.len()..]).array(1).bytes(&signed.signers[0].1);
    assert_eq!(chain.apply(&w.finish(), now), Err(Error::Malformed));
}

#[test]
fn rollback_fork_and_gap_are_noticed() {
    let (chain, now) = three(false);
    let (seq, hash) = chain.head();
    assert_eq!(chain.compare(seq, &hash), Comparison::Same);
    assert_eq!(chain.compare(seq + 1, &hash), Comparison::Ahead);
    assert_eq!(chain.compare(0, &sha256(&genesis_link(false))), Comparison::Behind);
    assert_eq!(chain.compare(1, &hash), Comparison::Fork);

    let (mut left, mut right) = (chain.clone(), chain.clone());
    let one = link(&chain, now, Body::AddDevice { device: keys(4) }, &[device(1)]);
    let other = link(&chain, now, Body::AddDevice { device: keys(5) }, &[device(1)]);
    left.apply(&one, now).unwrap();
    right.apply(&other, now).unwrap();
    assert_eq!(left.apply(&other, now), Err(Error::Fork));
    let after = link(&right, now, Body::AddDevice { device: keys(6) }, &[device(1)]);
    assert_eq!(left.apply(&after, now), Err(Error::Fork)); // continues the other branch
    assert_eq!(chain.clone().apply(&after, now), Err(Error::Gap));
}

/// No single changed byte and no truncation of a valid link is accepted.
#[test]
fn corrupted_links_are_refused() {
    let (chain, now) = three(true);
    let to = [device(1), Party::Recovery];
    let bytes = link(&chain, now, revoke(3, RevokeReason::User, NO_LOG, main_to(1, &to)), &[device(1)]);
    assert!(chain.clone().apply(&bytes, now).is_ok());
    for index in 0..bytes.len() {
        assert!(chain.clone().apply(&bytes[..index], now).is_err());
        for bit in [1, 0x80] {
            let mut changed = bytes.clone();
            changed[index] ^= bit;
            assert!(chain.clone().apply(&changed, now).is_err(), "byte {index}");
        }
    }
    let long = [&bytes[..], &[0]].concat();
    assert_eq!(chain.clone().apply(&long, now), Err(Error::Malformed));
}
