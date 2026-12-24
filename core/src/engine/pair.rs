//! Connecting a device by a code (specification, 4.2). A code is good for one exchange on either side, whatever comes of
//! it, and so for one guess: every step below consumes the state of the one before. Nothing of it is saved: after a
//! restart the user takes a new code.

use alloc::vec::Vec;

use super::devices::keys;
use super::*;
use crate::api::{Answer, Call, Failure, ReceiveSlot, Response, SendSlot, Ticket};
use crate::chain::{DeviceKeys, MATURITY_MS};
use crate::pairing::{Channel, Code, Inviter, Joiner, Request, Welcome};

/// A slot lives so long.
const LIFE: u64 = 10 * MINUTE;
/// So many failures within the time make the next code wait.
const ATTEMPTS: usize = 3;
const INVITER_TIME: u64 = HOUR;
const JOINER_TIME: u64 = 10 * MINUTE;

pub(super) struct Pairing {
    pub until: u64,
    ticket: Option<Ticket>,
    step: Step,
}

enum Step {
    // The connected device.
    Open,
    SendFirst(Inviter, Vec<u8>),
    AwaitSecond(Inviter),
    SendThird(Channel, Vec<u8>),
    AwaitRequest(Channel),
    /// The user, then the chain.
    Decide(Channel, DeviceKeys),
    SendWelcome(Vec<u8>),

    // The new one.
    Claim(Code),
    AwaitFirst(Code),
    SendSecond(Joiner, Vec<u8>),
    AwaitThird(Joiner),
    SendRequest(Channel, Identity, Vec<u8>),
    AwaitWelcome(Channel, Identity),
}

impl Step {
    fn is_joining(&self) -> bool {
        use Step::*;
        matches!(
            self,
            Claim(_) | AwaitFirst(_) | SendSecond(..) | AwaitThird(_) | SendRequest(..) | AwaitWelcome(..)
        )
    }

    /// Whether the other side, whoever it was, may have made its guess and we do not know yet that it was right.
    fn is_guess(&self) -> bool {
        matches!(self, Step::AwaitSecond(_) | Step::SendSecond(..) | Step::AwaitThird(_))
    }
}

impl Engine {
    // ------------------------------------------------------------ commands

    fn recent_failures(&self, now: u64, time: u64) -> usize {
        self.meta.failures.iter().filter(|at| at.saturating_add(time) > now).count()
    }

    pub(super) fn invite(&mut self, now: u64, insist: bool) -> Result<(), Error> {
        let id = self.id();
        let me = self.started()?.devices().iter().find(|device| device.keys.id == id).ok_or(Error::State)?;
        if me.by.is_some() && now.saturating_sub(me.joined_at) < MATURITY_MS {
            return Err(Error::TooYoung);
        }
        if self.pairing.is_some() {
            return Err(Error::State);
        }
        if insist {
            self.meta.failures.clear();
        }
        if self.recent_failures(now, INVITER_TIME) >= ATTEMPTS {
            return Err(Error::TooManyAttempts);
        }
        self.begin_pairing(now, Step::Open);
        Ok(())
    }

    pub(super) fn join(&mut self, at: &mut Moment, join: Join) -> Result<(), Error> {
        if self.me.is_some() || self.pairing.is_some() || self.meta.stop.is_some() {
            return Err(Error::State);
        }
        let code = Code::parse(&join.code).ok_or(Error::Invalid)?;
        if self.recent_failures(at.now, JOINER_TIME) >= ATTEMPTS {
            return Err(Error::TooManyAttempts);
        }
        self.joining = Some(join.session);
        self.begin_pairing(at.now, Step::Claim(code));
        Ok(())
    }

    fn begin_pairing(&mut self, now: u64, step: Step) {
        self.pairing = Some(Pairing { until: now.saturating_add(LIFE), ticket: None, step });
        self.lanes[PAIRING] = Lane::default();
    }

    pub(super) fn approve(&mut self, approved: bool) -> Result<(), Error> {
        let Some(Pairing { step: Step::Decide(_, device), .. }) = &self.pairing else { return Err(Error::State) };
        if approved {
            self.adding = Some(device.clone());
        } else {
            self.end_pairing();
            self.event(Event::PairingFailed(PairingFailure::Refused));
        }
        Ok(())
    }

    pub(super) fn stop_pairing(&mut self) {
        if self.pairing.is_some() {
            self.end_pairing();
        }
    }

    fn end_pairing(&mut self) {
        self.closing = self.pairing.take().and_then(|pairing| pairing.ticket);
        self.adding = None;
        self.joining = None;
        self.lanes[PAIRING] = Lane::default();
    }

    pub(super) fn pairing_failed(&mut self, now: u64, mut failure: PairingFailure) {
        let Some(pairing) = &self.pairing else { return };
        let joining = pairing.step.is_joining();
        if pairing.step.is_guess() {
            self.meta.failures.retain(|at| at.saturating_add(INVITER_TIME) > now);
            self.meta.failures.push(now);
            if !joining && self.recent_failures(now, INVITER_TIME) >= ATTEMPTS {
                failure = PairingFailure::Suspicious;
            }
        }
        self.end_pairing();
        self.event(Event::PairingFailed(failure));
    }

    /// Also while the lane pauses: the user is looking at the code.
    pub(super) fn expire_pairing(&mut self, now: u64) {
        if self.pairing.as_ref().is_some_and(|pairing| pairing.until <= now) {
            self.pairing_failed(now, PairingFailure::Timeout);
        }
    }

    // ------------------------------------------------------------ calls

    pub(super) fn next_for_pairing(&mut self, at: &mut Moment) -> Option<(Job, Ask)> {
        if self.server_seal.is_none() && (self.pairing.is_some() || self.closing.is_some()) {
            let nonce = at.random.take();
            return Some((Job::Knock(nonce), Ask::Hello(nonce)));
        }
        let Some(Pairing { until, ticket, step }) = &self.pairing else {
            let ticket = self.closing.take()?;
            return Some((Job::CloseSlot, Ask::Call(Call::CloseSlot(ticket))));
        };
        let left = u32::try_from((until - at.now) / 1000).unwrap_or(u32::MAX);
        let send = |index: u32, message: &[u8]| {
            Some(Call::SendSlot(SendSlot { ticket: (*ticket)?, index, message: message.into() }))
        };
        let receive = |index: u32| {
            Some(Call::ReceiveSlot(ReceiveSlot { ticket: (*ticket)?, index, wait: left.min(api::MAX_WAIT) }))
        };
        let call = match step {
            Step::Open if !self.session.as_ref()?.confirmed => return None,
            Step::Open => Call::OpenSlot(()),
            Step::SendFirst(_, message) => send(0, message)?,
            Step::AwaitSecond(_) => receive(0)?,
            Step::SendThird(_, message) => send(1, message)?,
            Step::AwaitRequest(_) => receive(1)?,
            Step::Decide(..) => return None,
            Step::SendWelcome(message) => send(2, message)?,
            Step::Claim(code) => Call::ClaimSlot(code.slot.into()),
            Step::AwaitFirst(_) => receive(0)?,
            Step::SendSecond(_, message) => send(0, message)?,
            Step::AwaitThird(_) => receive(1)?,
            Step::SendRequest(_, _, message) => send(1, message)?,
            Step::AwaitWelcome(..) => receive(2)?,
        };
        Some((Job::Slot, Ask::Call(call)))
    }

    /// `response`: `None` if there was none.
    pub(super) fn slot_answered(&mut self, at: &mut Moment, job: Job, response: Option<Response>) {
        let now = at.now;
        if matches!(job, Job::CloseSlot) {
            return;
        }
        let Some(pairing) = &self.pairing else { return };
        // Not to be repeated.
        let once = matches!(pairing.step, Step::Open | Step::Claim(_));
        match response {
            Some(Response::Done(answer)) => {
                self.lanes[PAIRING].failures = 0;
                self.advance_pairing(at, answer);
            }
            Some(Response::Failed(failure)) => match failure {
                Failure::SlowDown(seconds) | Failure::Maintenance(seconds) => {
                    self.lanes[PAIRING].pause(now, u64::from(seconds) * 1000, true);
                }
                Failure::Internal(()) if !once => self.lanes[PAIRING].fail(now),
                // The slot is gone: the other side has closed it, or there never was one.
                _ => {
                    let refused = matches!(pairing.step, Step::AwaitWelcome(..) | Step::SendRequest(..));
                    let code = pairing.step.is_guess() || matches!(pairing.step, Step::Claim(_));
                    self.pairing_failed(
                        now,
                        match (refused, code) {
                            (true, _) => PairingFailure::Refused,
                            (_, true) => PairingFailure::Code,
                            _ => PairingFailure::Timeout,
                        },
                    );
                }
            },
            None if once => self.pairing_failed(now, PairingFailure::Timeout),
            None => self.lanes[PAIRING].fail(now),
        }
    }

    fn advance_pairing(&mut self, at: &mut Moment, answer: Answer) {
        let now = at.now;
        // Taken out: whatever goes wrong below, the secret of the code is gone.
        let Some(Pairing { until, mut ticket, step }) = self.pairing.take() else { return };
        let guess = step.is_guess();
        let mut code_shown = None;
        let next = match (step, answer) {
            (Step::Open, Answer::Slot(slot)) => {
                ticket = Some(slot.ticket);
                let code = u16::try_from(slot.slot).ok().and_then(|slot| Code::generate(slot, &at.random.take()));
                code.map(|code| {
                    let (inviter, first) = Inviter::start(&code, &self.server, &at.random.take());
                    code_shown = Some(Event::Code(ShownCode { code: code.show().as_str().into(), until }));
                    Step::SendFirst(inviter, first)
                })
            }
            (Step::SendFirst(inviter, _), Answer::Done(())) => Some(Step::AwaitSecond(inviter)),
            (Step::AwaitSecond(inviter), Answer::Message(Some(second))) => {
                inviter.finish(&second).ok().map(|(channel, third)| Step::SendThird(channel, third))
            }
            (Step::SendThird(channel, _), Answer::Done(())) => Some(Step::AwaitRequest(channel)),
            (Step::AwaitRequest(mut channel), Answer::Message(Some(sealed))) => {
                let request = channel.open(&sealed).and_then(|bytes| Request::decode(&bytes)).ok();
                request.map(|Request { device }| {
                    code_shown = Some(Event::Asks(device.session.clone()));
                    Step::Decide(channel, device)
                })
            }
            (Step::SendWelcome(_), Answer::Done(())) => {
                // The new device closes the slot once it has read this.
                self.meta.failures.clear();
                self.event(Event::Paired(()));
                return;
            }

            (Step::Claim(code), Answer::Slot(slot)) => {
                ticket = Some(slot.ticket);
                Some(Step::AwaitFirst(code))
            }
            (Step::AwaitFirst(code), Answer::Message(Some(first))) => {
                let started = Joiner::start(&code, &self.server, &at.random.take(), &first).ok();
                started.map(|(joiner, second)| Step::SendSecond(joiner, second))
            }
            (Step::SendSecond(joiner, _), Answer::Done(())) => Some(Step::AwaitThird(joiner)),
            (Step::AwaitThird(joiner), Answer::Message(Some(third))) => {
                let session = self.joining.take();
                joiner.finish(&third).ok().zip(session).and_then(|(mut channel, session)| {
                    let me = self.new_identity(&mut at.random, session);
                    let request = channel.seal(&Request { device: keys(&me) }.encode()).ok()?;
                    Some(Step::SendRequest(channel, me, request))
                })
            }
            (Step::SendRequest(channel, me, _), Answer::Done(())) => Some(Step::AwaitWelcome(channel, me)),
            (Step::AwaitWelcome(mut channel, me), Answer::Message(Some(sealed))) => {
                let welcome = channel.open(&sealed).and_then(|bytes| Welcome::decode(&bytes)).ok();
                if let Some(welcome) = welcome {
                    self.closing = ticket;
                    return self.welcomed(me, welcome);
                }
                None
            }
            // Nothing has come yet.
            (step, Answer::Message(None)) => Some(step),
            _ => None,
        };
        match next {
            Some(step) => {
                self.pairing = Some(Pairing { until, ticket, step });
                self.out.events.extend(code_shown);
            }
            None => {
                if guess {
                    self.meta.failures.push(now);
                }
                self.closing = ticket;
                let suspicious = guess && self.me.is_some() && self.recent_failures(now, INVITER_TIME) >= ATTEMPTS;
                let failure = if suspicious { PairingFailure::Suspicious } else { PairingFailure::Code };
                self.event(Event::PairingFailed(failure));
            }
        }
    }

    /// The new device is in the chain: gives it what it needs to begin.
    pub(super) fn added(&mut self) {
        self.adding = None;
        let (Some(Pairing { until, ticket, step }), Some(chain)) = (self.pairing.take(), &self.chain) else {
            return;
        };
        let Step::Decide(mut channel, _) = step else { return };
        // The secrets of earlier epochs follow from the newest.
        let epoch = chain.next_epoch(Scope::Main).saturating_sub(1);
        let secret = self.secrets.get(&(Scope::Main, epoch)).cloned();
        let secrets = secret.map(|secret| (Scope::Main, epoch, secret)).into_iter().collect();
        let welcome = Welcome { account: chain.account, head: chain.head(), secrets };
        if let Ok(sealed) = channel.seal(&welcome.encode()) {
            self.pairing = Some(Pairing { until, ticket, step: Step::SendWelcome(sealed) });
        }
    }

    fn welcomed(&mut self, mut me: Identity, welcome: Welcome) {
        me.space = welcome.account;
        self.save_identity(me);
        self.meta.failures.clear();
        self.meta.pin = Some(api::Head { seq: welcome.head.0, hash: welcome.head.1 });
        for (scope, epoch, secret) in welcome.secrets {
            self.keep_secret(scope, epoch, secret);
        }
        self.event(Event::Paired(()));
    }
}
