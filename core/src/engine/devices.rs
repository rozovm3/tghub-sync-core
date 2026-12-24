//! The chain on this device: applying links, epoch secrets, and signing links of our own.

use alloc::vec::Vec;

use super::*;
use crate::api::{Failure, Head, Limit, Links};
use crate::chain::{
    self, Applied, Body, CLOCK_SKEW_MS, Comparison, DeviceKeys, Link, MATURITY_MS, Party, Previous, RevokeReason,
    Rotation,
};
use crate::crypto::{ed25519_public, open_secret, seal_secret, x25519_public};
use crate::keys::{commitment, open_previous, wrap_previous};

/// No report of a device for so long: say so.
const SILENCE: u64 = 14 * DAY;
/// Between attempts to add a link the server has no room for.
const LINK_PAUSE: u64 = HOUR;
/// How long this device tries to send what waits before it leaves, if the server takes nothing.
pub(super) const LAST_WORDS: u64 = HOUR;
/// Random bytes that signing a link again leaves for the other lanes.
const SPARE_RANDOM: usize = 4 * 1024;
/// So many times the log of a device was longer than it had shown us before the user is told.
const TOO_OFTEN: u32 = 5;

/// Whom a new epoch is for.
struct Recipient {
    party: Party,
    seal: [u8; 32],
}

/// A new secret for `scope`, sealed to everyone given. `previous`: an earlier epoch and its secret.
fn rotation(
    random: &mut Random,
    scope: Scope,
    epoch: u32,
    previous: Option<(u32, &Secret)>,
    to: &[Recipient],
) -> Option<Rotation> {
    let secret = Secret::new(random.take());
    let previous = match previous {
        Some((earlier, previous)) => {
            let wrapped = wrap_previous(&secret, scope, epoch, earlier, previous).ok()?;
            Some(Previous { epoch: earlier, wrapped })
        }
        None => None,
    };
    let seal = |to: &Recipient| Some((to.party, seal_secret(&to.seal, &random.take(), &secret).ok()?));
    let sealed = to.iter().map(seal).collect::<Option<_>>()?;
    Some(Rotation { scope, epoch, commitment: commitment(&secret, scope, epoch), previous, sealed })
}

impl Engine {
    pub(super) fn new_identity(&self, random: &mut Random, session: chain::Session) -> Identity {
        Identity {
            user: self.user,
            server: self.server,
            space: [0; 16],
            device: random.take(),
            sign: random.take(),
            seal: random.take(),
            member: None,
            session,
        }
    }

    pub(super) fn save_identity(&mut self, me: Identity) {
        self.put_secret(row(IDENTITY, &[]), &encoded(&me));
        self.meta.device = Some(me.device);
        self.me = Some(me);
    }

    pub(super) fn create(&mut self, at: &mut Moment, create: Create) -> Result<(), Error> {
        if self.me.is_some() {
            let creating = self.meta.create.as_mut().ok_or(Error::State)?;
            creating.invite = create.invite;
            self.lanes[SPACE].retry_at = 0;
            self.told.warnings.remove(&Warning::InviteGone(()));
            return Ok(());
        }
        if self.pairing.is_some() || self.meta.stop.is_some() {
            return Err(Error::State);
        }
        let mut me = self.new_identity(&mut at.random, create.session);
        me.space = at.random.take();
        let member = create.member.unwrap_or_else(|| at.random.take());
        me.member = Some(member);
        let to = [Recipient { party: Party::Device(me.device), seal: x25519_public(&me.seal) }];
        let rotations = Scope::ALL.iter().map(|scope| rotation(&mut at.random, *scope, 0, None, &to));
        let rotations = rotations.collect::<Option<_>>().ok_or(Error::Invalid)?;
        let body = Body::Genesis { account: me.space, device: keys(&me), recovery: None, rotations };
        let genesis = Link { seq: 0, prev: [0; 32], at: at.now, body };
        let genesis = genesis.sign(&[(Party::Device(me.device), &me.sign)]);
        // Too long a name of the device, for example.
        Chain::genesis(&genesis, at.now).map_err(|_| Error::Invalid)?;
        self.save_identity(me);
        self.meta.create = Some(Creating { invite: create.invite });
        self.event(Event::Member(member));
        self.add_link(at.now, genesis);
        self.find_secrets();
        Ok(())
    }

    // ------------------------------------------------------------ links that come

    /// Verifies a link and moves the chain past it. `false`: go no further.
    pub(super) fn add_link(&mut self, now: u64, bytes: Vec<u8>) -> bool {
        let before = self.chain.clone();
        let applied = match &mut self.chain {
            Some(chain) => chain.apply(&bytes, now),
            None => Chain::genesis(&bytes, now).map(|chain| {
                self.chain = Some(chain);
                Applied::New
            }),
        };
        match applied {
            Ok(Applied::Known) => return true,
            Ok(Applied::New) => {}
            Err(chain::Error::Fork) => {
                let seq = Link::read(&bytes).map_or(0, |(link, _)| link.seq);
                self.forked(seq, Some(&bytes));
                return false;
            }
            Err(chain::Error::Time) => {
                self.warn(Warning::Clock(()));
                return false;
            }
            Err(chain::Error::Gap) => return false,
            Err(_) => {
                self.stop(Stop::Damaged(()));
                return false;
            }
        }
        let Ok((link, signers)) = Link::read(&bytes) else { return false };
        self.put(row(LINK, &[&link.seq.to_be_bytes()]), bytes.clone());
        self.links.push(bytes);
        self.devices_changed = true;
        self.closed.clear();
        self.follow_chain(now / 1000);
        self.take_sealed(&link.body);
        let id = self.id();
        let device = |party: &Party| if let Party::Device(id) = party { Some(*id) } else { None };
        let by: Vec<Id> = signers.iter().filter_map(device).collect();
        match &link.body {
            Body::AddDevice { device } => {
                if self.adding.as_ref() == Some(device) {
                    self.added();
                }
                self.distrust_connected();
            }
            Body::Revoke { target, reason, since, .. } => {
                let left = |chain: &Chain| {
                    let device = chain.devices().iter().find(|device| device.keys.id == *target);
                    device.and_then(|device| device.left.as_ref()).map(|left| left.log.seq)
                };
                let (device, ended) = (*target, *reason == RevokeReason::SessionEnded);
                match before.as_ref().and_then(left) {
                    None => self.event(Event::Removed(Removed { device, by: by.clone(), ended })),
                    Some(before) if self.end_of(&device) < before => {
                        let end = self.end_of(&device);
                        self.meta.distrust.retain(|d| d.end.device != device || d.end.seq < end);
                        self.event(Event::Distrusted(Distrusted { device, by: by.clone() }));
                    }
                    Some(_) => {}
                }
                // The server has brought back what the device had deleted or replaced last, until it hears what is needed.
                self.meta.tidy = true;
                self.meta.rewrap |= self.meta.device.is_some_and(|me| by.contains(&me));
                if since.is_some() {
                    (self.meta.check_files, self.meta.check_keys) = (true, true);
                }
                // One that is under way does not know the last epoch.
                self.rewrap = None;
            }
            _ => {}
        }
        let key = |chain: Option<&Chain>| chain.and_then(|chain| chain.recovery.clone());
        let change = match (key(before.as_ref()), key(self.chain.as_ref())) {
            (None, Some(_)) => Some(RecoveryChange::Set),
            (Some(old), Some(new)) if old != new => Some(RecoveryChange::Replaced),
            (Some(_), None) if matches!(link.body, Body::SetRecovery { .. }) => Some(RecoveryChange::Dropped),
            (Some(_), None) => Some(RecoveryChange::Void),
            _ => None,
        };
        if let Some(change) = change {
            self.event(Event::Recovery(Recovery { change, by }));
        }
        let gone = |chain: &Chain| chain.devices().iter().any(|d| d.keys.id == id && d.left.is_some());
        if self.chain.as_ref().is_some_and(gone) {
            let itself = matches!(link.body, Body::SelfRemove { .. });
            let unsent = self.unsent();
            if itself && unsent > 0 {
                self.warn(Warning::Unsent(u32::try_from(unsent).unwrap_or(u32::MAX)));
            }
            self.stop(if itself { Stop::Left(()) } else { Stop::Removed(()) });
            return false;
        }
        true
    }

    /// The states follow the chain: after every link, and when they have been loaded. `now` in seconds.
    pub(super) fn follow_chain(&mut self, now: u64) {
        if let Some(chain) = &self.chain {
            self.states.iter_mut().for_each(|state| state.follow(chain, now));
        }
    }

    /// Opens what a link has sealed to this device.
    pub(super) fn take_sealed(&mut self, body: &Body) {
        let Some(me) = &self.me else { return };
        let mine = Party::Device(me.device);
        let mut opened = Vec::new();
        let (rotations, ring): (&[Rotation], &[chain::RingEntry]) = match body {
            Body::Genesis { rotations, .. }
            | Body::Revoke { rotations, .. }
            | Body::Reset { rotations, .. }
            | Body::Rotate { rotations }
            | Body::ScopeLeave { rotations, .. } => (rotations, &[]),
            Body::ScopeJoin { target, ring, rotations } if *target == me.device => (rotations, ring),
            _ => return,
        };
        for rotation in rotations {
            let sealed = rotation.sealed.iter().find(|(party, _)| *party == mine);
            opened
                .extend(sealed.map(|(_, sealed)| (rotation.scope, rotation.epoch, open_secret(&me.seal, sealed))));
        }
        opened.extend(ring.iter().map(|entry| (entry.scope, entry.epoch, open_secret(&me.seal, &entry.sealed))));
        for (scope, epoch, secret) in opened {
            if let Ok(secret) = secret {
                self.add_secret(scope, epoch, secret);
            }
        }
    }

    /// Keeps a secret if it is the one everybody else has.
    fn add_secret(&mut self, scope: Scope, epoch: u32, secret: Secret) -> bool {
        let right = self.chain.as_ref().is_some_and(|chain| chain.is_secret(scope, epoch, &secret));
        if right && !self.secrets.contains_key(&(scope, epoch)) {
            self.keep_secret(scope, epoch, secret);
        }
        right
    }

    pub(super) fn keep_secret(&mut self, scope: Scope, epoch: u32, secret: Secret) {
        self.put_secret(row(SECRET, &[&[scope as u8], &epoch.to_be_bytes()]), &secret[..]);
        self.secrets.insert((scope, epoch), secret);
    }

    /// Derives the secrets of earlier epochs from the later ones.
    pub(super) fn find_secrets(&mut self) {
        let missing =
            |(scope, epoch): &(Scope, u32)| *epoch > 0 && !self.secrets.contains_key(&(*scope, epoch - 1));
        if !self.secrets.keys().any(missing) {
            return;
        }
        let mut wrapped = BTreeMap::new();
        for link in &self.links {
            let Ok((Link { body, .. }, _)) = Link::read(link) else { continue };
            let rotations = rotations_of(body);
            wrapped.extend(rotations.into_iter().filter_map(|r| Some(((r.scope, r.epoch), r.previous?))));
        }
        // An epoch between the two that nobody has passed on stays closed.
        for ((scope, epoch), Previous { epoch: earlier, wrapped }) in wrapped.iter().rev() {
            if self.secrets.contains_key(&(*scope, *earlier)) {
                continue;
            }
            let Some(secret) = self.secrets.get(&(*scope, *epoch)) else { continue };
            if let Ok(opened) = open_previous(secret, *scope, *epoch, *earlier, wrapped) {
                self.add_secret(*scope, *earlier, opened);
            }
        }
    }

    pub(super) fn take_links(&mut self, now: u64, Links { links, head }: Links) -> bool {
        let before = self.links.len();
        for link in links {
            if !self.add_link(now, link) {
                return self.meta.stop.is_some();
            }
        }
        self.find_secrets();
        let Some(chain) = &self.chain else { return false };
        if self.me.as_ref().is_some_and(|me| me.space != chain.account) {
            self.stop(Stop::Damaged(()));
            return true;
        }
        let grown = self.links.len() > before;
        if let Some(pin) = self.meta.pin {
            match chain.compare(pin.seq, &pin.hash) {
                Comparison::Ahead if grown => {
                    // Our own link may be among those still to come.
                    self.behind = true;
                    return true;
                }
                Comparison::Ahead => self.stop(Stop::Rollback(())),
                Comparison::Fork => self.forked(pin.seq, None),
                Comparison::Same | Comparison::Behind => self.reach_pin(),
            }
            if self.meta.stop.is_some() {
                return true;
            }
        }
        // What has been read before was read without these links.
        self.synced = false;
        // A server that speaks of links and does not show them would be asked again and again.
        let shown = grown || !self.behind;
        self.compare_head(head, grown) && shown
    }

    /// Compares the server's chain with ours.
    pub(super) fn compare_head(&mut self, head: Head, grown: bool) -> bool {
        let Some(chain) = &self.chain else { return false };
        match chain.compare(head.seq, &head.hash) {
            Comparison::Same => self.behind = false,
            Comparison::Ahead => {
                self.behind = true;
                return grown;
            }
            Comparison::Fork => self.forked(head.seq, None),
            Comparison::Behind => self.stop(Stop::Rollback(())),
        }
        true
    }

    /// The chain has reached what the device that connected us had named: everything it said must be true.
    fn reach_pin(&mut self) {
        self.meta.pin = None;
        let (Some(chain), Some(me)) = (&self.chain, &self.me) else { return };
        let mine = keys(me);
        let member = chain.devices().iter().any(|device| device.keys == mine && device.left.is_none());
        let wrong = |((scope, epoch), secret): (&(Scope, u32), &Secret)| !chain.is_secret(*scope, *epoch, secret);
        if !member || self.secrets.iter().any(wrong) {
            self.stop(Stop::Damaged(()));
        }
    }

    // ------------------------------------------------------------ links of our own

    pub(super) fn revoke(&mut self, now: u64, revoke: Revoke) -> Result<(), Error> {
        let id = self.id();
        let chain = self.linking()?;
        let find = |id: &Id| chain.devices().iter().find(|d| d.keys.id == *id);
        let connected = find(&revoke.device).ok_or(Error::Invalid)?.left.is_none();
        let later = revoke.since.is_some_and(|since| since > now);
        if revoke.device == id || later || (!connected && revoke.since.is_none()) {
            return Err(Error::Invalid);
        }
        let joined = find(&id).ok_or(Error::State)?.joined_at;
        // The end of a session is no reason to take anything back.
        if (!revoke.ended || revoke.since.is_some()) && now.saturating_sub(joined) < MATURITY_MS {
            return Err(Error::TooYoung);
        }
        if let Some(since) = revoke.since {
            self.distrust(revoke.device, since);
        }
        if self.meta.stop.is_some() {
            self.resume();
        }
        if revoke.since.is_some() {
            // Others may have read more of it by then.
            self.synced = false;
        }
        if connected {
            match self.meta.revoke.iter_mut().find(|known| known.device == revoke.device) {
                Some(known) => known.since = revoke.since.or(known.since),
                None => self.meta.revoke.push(revoke),
            }
            // Its log is closed at what has been read of it, so read all of it first.
            self.synced = false;
        }
        self.distrust_connected();
        // The user waits for it.
        if !self.lanes[SPACE].told {
            self.lanes[SPACE].retry_at = 0;
        }
        Ok(())
    }

    /// The next link this device has to add, signed.
    pub(super) fn next_link(&mut self, at: &mut Moment) -> Option<Vec<u8>> {
        if at.now < self.link_pause {
            return None;
        }
        loop {
            let body = self.next_body(at.now, &mut at.random)?;
            let (chain, me) = (self.chain.as_ref()?, self.me.as_ref()?);
            let link = chain.next(at.now, body).sign(&[(Party::Device(me.device), &me.sign)]);
            match chain.clone().apply(&link, at.now) {
                Ok(_) => return Some(link),
                Err(_) => self.give_up_link(at.now, &link, false),
            }
            if self.link_pause > at.now || self.meta.stop.is_some() {
                return None;
            }
            // Many of them may be impossible, each with secrets for everybody.
            if at.random.left.len() < SPARE_RANDOM {
                self.link_pause = at.now + PAUSE;
                return None;
            }
        }
    }

    fn next_body(&mut self, now: u64, random: &mut Random) -> Option<Body> {
        let chain = self.chain.as_ref()?;
        let id = self.id();
        if self
            .meta
            .leave
            .is_some_and(|since| self.links_first || since.saturating_add(LAST_WORDS) <= now || self.unsent() == 0)
        {
            return Some(Body::SelfRemove { log: self.end_to_name(&id) });
        }
        if let Some(device) = &self.adding {
            return Some(Body::AddDevice { device: device.clone() });
        }
        // Somebody else may have done it already.
        let connected = |id: &Id| chain.devices().iter().any(|d| d.keys.id == *id && d.left.is_none());
        self.meta.revoke.retain(|revoke| connected(&revoke.device));
        if let Some(Revoke { device, ended, since }) = self.meta.revoke.first().cloned() {
            let log = self.end_to_name(&device);
            let held = Scope::ALL.into_iter().filter(|s| chain.is_member(&device, *s) && chain.is_member(&id, *s));
            let rotations = held.map(|scope| self.new_epoch(random, scope, Some(&device)));
            let rotations = rotations.collect::<Option<_>>()?;
            let reason = if ended { RevokeReason::SessionEnded } else { RevokeReason::User };
            return Some(Body::Revoke { target: device, reason, since, log, rotations });
        }
        if let Some(body) = self.next_lower_end() {
            return Some(body);
        }
        // Somebody has left without a new epoch: nobody may write until one of those who remain begins it.
        let chain = self.chain.as_ref()?;
        let due = Scope::ALL.into_iter().filter(|s| chain.epoch(*s).is_none() && chain.is_member(&id, *s));
        let rotations: Vec<_> = due.map(|scope| self.new_epoch(random, scope, None)).collect::<Option<_>>()?;
        (!rotations.is_empty()).then_some(Body::Rotate { rotations })
    }

    /// The next epoch of a scope, for all members but the one the same link removes.
    pub(super) fn new_epoch(&self, random: &mut Random, scope: Scope, removed: Option<&Id>) -> Option<Rotation> {
        let chain = self.chain.as_ref()?;
        let members = chain.devices().iter().map(|device| &device.keys);
        let members = members.filter(|keys| chain.is_member(&keys.id, scope) && Some(&keys.id) != removed);
        let mut to: Vec<_> =
            members.map(|keys| Recipient { party: Party::Device(keys.id), seal: keys.seal }).collect();
        to.extend(chain.recovery.as_ref().map(|keys| Recipient { party: Party::Recovery, seal: keys.seal }));
        let epoch = chain.next_epoch(scope);
        let ((_, earlier), previous) = self.secrets.range((scope, 0)..(scope, epoch)).next_back()?;
        rotation(random, scope, epoch, Some((*earlier, previous)), &to)
    }

    pub(super) fn link_appended(&mut self, now: u64, head: Head) -> bool {
        let Some(link) = self.meta.link.take() else { return true };
        self.longer = 0;
        self.listed_snapshots = None;
        self.links_early = false;
        if core::mem::take(&mut self.links_first) {
            self.synced = false;
        }
        // After a lost answer others may have added theirs behind it.
        if self.add_link(now, link) {
            self.find_secrets();
            return self.compare_head(head, true);
        }
        self.meta.stop.is_some()
    }

    /// The server has said that it has not taken the link, so another one may be signed for its place.
    pub(super) fn link_refused(&mut self, now: u64, failure: Failure) {
        let Some(link) = self.meta.link.take() else { return };
        match failure {
            Failure::ChainConflict(_) | Failure::Conflict(()) => {
                self.behind = true;
                self.lanes[SPACE].fail(now);
            }
            // What we have not read of the log of the device would count for nobody. The server holds the device back
            // for a minute, so there is time to read it to its end.
            Failure::LogConflict(_) => {
                self.synced = false;
                if self.links_first {
                    self.ends = None;
                }
                self.link_pause = now.saturating_add((PAUSE << self.longer.min(20)).min(LINK_PAUSE));
                self.longer += 1;
                let target = self.meta.revoke.first().map(|revoke| revoke.device);
                if let Some(target) = target.filter(|_| self.longer >= TOO_OFTEN) {
                    self.warn(Warning::NotRemoved(target));
                }
            }
            failure => {
                if let Failure::NoRoom(limit) = failure {
                    self.warn(Warning::NoRoom(limit));
                }
                self.behind = true;
                // One that has waited too long is out of date: the next one is signed now.
                let at = Link::read(&link).map_or(0, |(link, _)| link.at);
                if at.saturating_add(CLOCK_SKEW_MS / 2) > now || matches!(failure, Failure::NoRoom(_)) {
                    self.give_up_link(now, &link, matches!(failure, Failure::NoRoom(Limit::Chain)));
                }
            }
        }
    }

    /// The link is not possible: drops what asked for it.
    /// `full`: there will never be room for it.
    fn give_up_link(&mut self, now: u64, link: &[u8], full: bool) {
        match Link::read(link).map(|(link, _)| link.body) {
            Ok(Body::AddDevice { .. }) => {
                self.adding = None;
                self.pairing_failed(now, PairingFailure::Full);
            }
            Ok(Body::Revoke { target, .. }) if self.end_of(&target) != u64::MAX => {
                if full {
                    self.meta.distrust.retain(|distrust| distrust.end.device != target);
                }
                self.link_pause = now.saturating_add(LINK_PAUSE);
                self.warn(Warning::StillCounts(target));
            }
            Ok(Body::Revoke { target, .. }) => {
                self.meta.distrust.retain(|distrust| distrust.end.device != target);
                self.meta.revoke.retain(|revoke| revoke.device != target);
                self.event(Event::Warning(Warning::NotRemoved(target)));
            }
            _ => self.link_pause = now.saturating_add(LINK_PAUSE),
        }
    }

    // ------------------------------------------------------------ telling

    pub(super) fn tell_devices(&mut self) {
        let distrusted = self.meta.distrust.iter().map(|distrust| distrust.end.device);
        let pending = self.meta.revoke.iter().map(|revoke| revoke.device).chain(distrusted);
        let pending = pending.chain(self.meta.leave.and(self.meta.device)).collect();
        if !core::mem::take(&mut self.devices_changed) && self.told.pending == pending {
            return;
        }
        self.told.pending = pending;
        let Some(chain) = &self.chain else { return };
        let (seq, hash) = chain.head();
        let id = self.id();
        let device = |device: &chain::Device| Device {
            id: device.keys.id,
            session: device.keys.session.clone(),
            joined: device.joined_at,
            connected: device.left.is_none(),
            this: device.keys.id == id,
            pending: self.told.pending.contains(&device.keys.id),
        };
        let devices = chain.devices().iter().map(device).collect();
        self.event(Event::Devices(Devices { head: Head { seq, hash }, devices }));
    }

    /// Every device in use reports once a day.
    pub(super) fn check_silence(&mut self, now: u64) {
        if !self.synced || self.told_silence.saturating_add(HOUR) > now {
            return;
        }
        self.told_silence = now;
        let (Some(chain), id) = (&self.chain, self.id()) else { return };
        let others = chain.devices().iter().filter(|device| device.left.is_none() && device.keys.id != id);
        let silent: Vec<Id> = others
            .filter(|device| {
                let report =
                    self.states[0].report(&device.keys.id).map_or(0, |report| u64::from(report.at) * 1000);
                now.saturating_sub(report.max(device.joined_at)) > SILENCE
            })
            .map(|device| device.keys.id)
            .collect();
        silent.into_iter().for_each(|id| self.warn(Warning::Silent(id)));
    }
}

/// The epochs a link begins, except the first link.
pub(super) fn rotations_of(body: Body) -> Vec<Rotation> {
    match body {
        Body::Revoke { rotations, .. }
        | Body::Reset { rotations, .. }
        | Body::Rotate { rotations }
        | Body::ScopeJoin { rotations, .. }
        | Body::ScopeLeave { rotations, .. } => rotations,
        _ => Vec::new(),
    }
}

/// What the chain says of this device.
pub(super) fn keys(me: &Identity) -> DeviceKeys {
    DeviceKeys {
        id: me.device,
        sign: ed25519_public(&me.sign),
        seal: x25519_public(&me.seal),
        session: me.session.clone(),
    }
}
