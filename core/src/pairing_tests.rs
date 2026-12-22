use super::*;
use crate::chain::tests::{ACCOUNT, add, device, genesis, keys};

const SERVER: [u8; 32] = [0x5E; 32];

fn code(text: &str) -> Code {
    Code::parse(text).unwrap()
}

fn entropy(n: u8) -> [u8; 64] {
    core::array::from_fn(|i| n.wrapping_mul(31).wrapping_add(i as u8))
}

type Sides = (Result<(Channel, Vec<u8>), Error>, Joiner);

/// The run up to the inviter's verdict.
fn run(shown: &Code, typed: &Code, servers: [&[u8; 32]; 2]) -> Sides {
    let (inviter, first) = Inviter::start(shown, servers[0], &entropy(1));
    let (joiner, second) = Joiner::start(typed, servers[1], &entropy(2), &first).unwrap();
    (inviter.finish(&second), joiner)
}

fn connected() -> (Channel, Channel) {
    let code = code("482 193 071");
    let (inviter, joiner) = run(&code, &code, [&SERVER; 2]);
    let (channel, third) = inviter.unwrap();
    (channel, joiner.finish(&third).unwrap())
}

#[test]
fn codes() {
    let shown = Code::generate(7, &1_000_042u128.to_le_bytes()).unwrap();
    assert_eq!(*shown.show(), "007 000 042");
    assert_eq!(Code::parse(&shown.show()), Some(shown.clone()));
    assert_eq!(Code::parse(" 007-000-042 "), Some(shown.clone()));
    assert_eq!(std::format!("{shown:?}"), "Code(007 ...)"); // no secret in logs
    for wrong in ["", "00700004", "0070000421", "00700004x", "٠٠٧000042"] {
        assert_eq!(Code::parse(wrong), None);
    }
    assert_eq!(Code::generate(1000, &[0; 16]), None);
}

#[test]
fn both_sides_connect_and_talk() {
    let (mut inviter, mut joiner) = connected();
    let request = Request { device: keys(2) };
    let sealed = joiner.seal(&request.encode()).unwrap();
    assert_eq!(Request::decode(&inviter.open(&sealed).unwrap()), Ok(request.clone()));

    let mut chain = genesis(false);
    add(&mut chain, crate::chain::tests::START, 2, device(1)).unwrap();
    let secrets = vec![(Scope::Main, 0, Zeroizing::new([100; 32]))];
    let welcome = Welcome { account: ACCOUNT, head: chain.head(), secrets };
    let sealed = inviter.seal(&welcome.encode()).unwrap();
    let got = Welcome::decode(&joiner.open(&sealed).unwrap()).unwrap();
    assert!(got == welcome);
    assert!(got.secrets.iter().all(|(scope, epoch, secret)| chain.is_secret(*scope, *epoch, secret)));
}

#[test]
fn a_wrong_code_or_server_fails() {
    let right = code("482 193 071");
    // Another secret, another slot, another server.
    for (typed, server) in [("482 193 072", SERVER), ("483 193 071", SERVER), ("482 193 071", [0; 32])] {
        let (inviter, joiner) = run(&right, &code(typed), [&SERVER, &server]);
        assert_eq!(inviter.err(), Some(Error::Failed));
        assert_eq!(joiner.finish(&[0; TAG]).err(), Some(Error::Failed));
    }
}

/// The server answers each side itself with a guess of its own.
#[test]
fn the_server_in_the_middle_gets_nothing_from_a_wrong_guess() {
    let (right, guess) = (code("482 193 071"), code("482 000 000"));
    let (inviter, first) = Inviter::start(&right, &SERVER, &entropy(1));
    let (_, forged) = Joiner::start(&guess, &SERVER, &entropy(3), &first).unwrap();
    assert_eq!(inviter.finish(&forged).err(), Some(Error::Failed));

    let (fake, first) = Inviter::start(&guess, &SERVER, &entropy(4));
    let (joiner, second) = Joiner::start(&right, &SERVER, &entropy(2), &first).unwrap();
    assert_eq!(fake.finish(&second).err(), Some(Error::Failed));
    // The joiner's own tag sent back to it does not pass for the inviter's.
    assert_eq!(joiner.finish(&second[ELEMENT..]).err(), Some(Error::Failed));
}

#[test]
fn changed_messages_fail() {
    let code = code("482 193 071");
    let start = || Inviter::start(&code, &SERVER, &entropy(1));
    let (_, first) = start();
    let (_, second) = Joiner::start(&code, &SERVER, &entropy(2), &first).unwrap();
    for index in 0..second.len() {
        let mut changed = second.clone();
        changed[index] ^= 1;
        assert_eq!(start().0.finish(&changed).err(), Some(Error::Failed), "byte {index}");
        assert_eq!(start().0.finish(&second[..index]).err(), Some(Error::Failed));
    }
    assert_eq!(start().0.finish(&[&second[..], &[0]].concat()).err(), Some(Error::Failed));
    // Its own first message reflected back, and points of small order.
    assert_eq!(start().0.finish(&[&first[..], &[0; TAG]].concat()).err(), Some(Error::Failed));
    let identity: Vec<u8> = [0x42, 1].into_iter().chain([0; 31 + TAG]).collect();
    assert_eq!(start().0.finish(&identity).err(), Some(Error::Failed));

    for index in 0..first.len() {
        let mut changed = first.clone();
        changed[index] ^= 1;
        // Either refused at once or the inviter refuses the answer.
        if let Ok((_, second)) = Joiner::start(&code, &SERVER, &entropy(2), &changed) {
            assert_eq!(start().0.finish(&second).err(), Some(Error::Failed), "byte {index}");
        }
    }
}

#[test]
fn the_channel_keeps_order_and_direction() {
    let (mut inviter, mut joiner) = connected();
    let (one, two) = (inviter.seal(b"one").unwrap(), inviter.seal(b"two").unwrap());
    assert_eq!(joiner.open(&two).err(), Some(Error::Failed));
    assert_eq!(inviter.open(&one).err(), Some(Error::Failed)); // returned to the sender
    assert_eq!(**joiner.open(&one).unwrap(), *b"one");
    assert_eq!(joiner.open(&one).err(), Some(Error::Failed)); // repeated
    assert_eq!(**joiner.open(&two).unwrap(), *b"two");
}

#[test]
fn malformed_messages_are_refused() {
    let request = Request { device: keys(2) }.encode();
    let secrets = vec![(Scope::Main, 0, Zeroizing::new([1; 32]))];
    let welcome = Welcome { account: ACCOUNT, head: (1, [2; 32]), secrets }.encode();
    for index in 0..request.len() {
        assert_eq!(Request::decode(&request[..index]), Err(Error::Malformed));
    }
    for index in 0..welcome.len() {
        assert!(Welcome::decode(&welcome[..index]).is_err());
    }
    assert!(Welcome::decode(&[&welcome[..], &[0]].concat()).is_err());
}
