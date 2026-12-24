//! How calls travel: the only place that knows of the channel to the server. The rest of the engine asks a [`Call`] and
//! hears a [`Response`].

use alloc::vec::Vec;

use super::*;
use crate::api::{Channel, Hello, Message, ReceiveSlot, Reply, Wait};

/// Requests in one session. The server ends it a little later.
const REQUESTS: u32 = 45_000;
/// Longest pause asked for by somebody who has not proved to be the server.
const UNSIGNED_PAUSE: u64 = HOUR;

/// What a lane wants done.
pub(super) enum Ask {
    /// In the clear; the answer is signed.
    Hello([u8; 32]),
    Call(Call),
    Load(Vec<Vec<u8>>),
    Read(ReadPart),
}

/// What it takes to open the answer to a request.
pub(super) struct Asked {
    channel: Channel,
    nonce: [u8; 24],
}

/// What has come back.
pub(super) enum Heard {
    /// Not verified yet.
    Hello(Hello),
    /// By the server, in answer to this very request.
    Said(Response),
    /// By anybody on the way: nothing may be given up because of it.
    Unsigned(Failure),
    Nothing,
}

pub(super) struct Session {
    channel: Channel,
    pub left: u32,
    pub until: u64,
    pub confirmed: bool,
}

impl Session {
    pub fn new(mut channel: Channel, until: u64, confirmed: bool) -> Self {
        channel.logged_in();
        Self { channel, left: REQUESTS, until, confirmed }
    }
}

/// Those that need no session. Each goes on a channel of its own, so that nothing connects them.
fn is_open(call: &Call) -> bool {
    use Call::*;
    matches!(call, Login(_) | NewSpace(_) | ClaimSlot(_) | SendSlot(_) | ReceiveSlot(_) | CloseSlot(_))
}

impl Engine {
    /// A channel to the server; `None` before it has said its key.
    pub(super) fn new_channel(&self, random: &mut Random) -> Option<Channel> {
        Channel::new(self.server_seal.as_ref()?, &random.take(), &random.take()).ok()
    }

    /// `None`: there is no channel for it.
    pub(super) fn send(&mut self, at: &mut Moment, ask: Ask) -> Option<(Action, Option<Asked>)> {
        let call = match ask {
            Ask::Hello(nonce) => {
                let body = Message::Hello(nonce).encode();
                return Some((Action::Send(Send { body, timeout: TIMEOUT }), None));
            }
            Ask::Load(keys) => return Some((Action::Load(keys), None)),
            Ask::Read(part) => return Some((Action::Read(part), None)),
            Ask::Call(call) => call,
        };
        let channel = match &call {
            // It becomes the session, so it is kept until the answer.
            Call::Login(_) => self.entering.clone()?,
            call if is_open(call) => self.new_channel(&mut at.random)?,
            _ => {
                let session = self.session.as_mut()?;
                session.left = session.left.saturating_sub(1);
                if session.left == 0 {
                    session.until = at.now;
                }
                session.channel.clone()
            }
        };
        let timeout = match &call {
            Call::Wait(Wait { wait, .. }) | Call::ReceiveSlot(ReceiveSlot { wait, .. }) if *wait > 0 => {
                TIMEOUT + wait
            }
            Call::PutPart(_) | Call::GetPart(_) | Call::Append(_) => LONG_TIMEOUT,
            _ => TIMEOUT,
        };
        // A new one for every repetition too: the server takes none twice.
        let nonce = at.random.take();
        let body = channel.seal(nonce, &call).ok()?;
        Some((Action::Send(Send { body, timeout }), Some(Asked { channel, nonce })))
    }

    pub(super) fn hear(asked: Option<&Asked>, result: Option<Vec<u8>>) -> Heard {
        match (result.and_then(|bytes| Reply::decode(&bytes).ok()), asked) {
            (Some(Reply::Hello(hello)), None) => Heard::Hello(hello),
            (Some(Reply::Sealed(sealed)), Some(Asked { channel, nonce })) => {
                channel.open_reply(nonce, &sealed).map_or(Heard::Nothing, Heard::Said)
            }
            (Some(Reply::Failed(failure)), _) => Heard::Unsigned(failure),
            _ => Heard::Nothing,
        }
    }

    /// The request was not opened, or somebody says so. At most this device logs in again, or waits.
    pub(super) fn turned_away(&mut self, now: u64, lane: usize, asked: Option<&Asked>, failure: Failure) {
        self.lanes[lane].fail(now);
        match failure {
            Failure::Unauthorized(()) | Failure::GenerationChanged(()) => {
                // The other lanes may have a newer session by now.
                let same = |session: &Session| asked.is_some_and(|a| a.channel.id() == session.channel.id());
                if self.session.as_ref().is_some_and(same) {
                    self.session = None;
                }
                (self.challenge, self.server_seal) = (None, None);
            }
            Failure::SlowDown(seconds) | Failure::Maintenance(seconds) => {
                let pause = (u64::from(seconds) * 1000).min(UNSIGNED_PAUSE);
                self.lanes[lane].pause(now, pause, false);
            }
            _ => {}
        }
    }
}
