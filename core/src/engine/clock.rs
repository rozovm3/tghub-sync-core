//! A client has Telegram's time only once it has reached Telegram. Until then it may give the engine a clock that is far
//! ahead, and what was dated by that must not count until then.

use super::*;
use crate::chain::CLOCK_SKEW_MS;
use crate::record::{Body, SettingKey, Value};

const MINUTE: u64 = 60_000;

impl Engine {
    /// Whether the time given is far ahead of the server's. Then this device does not log in: nothing it does by a wrong
    /// time gets out, and nothing is deleted for good.
    pub(super) fn is_ahead(&mut self, now: u64, server: u64) -> bool {
        let ahead = now > server.saturating_add(CLOCK_SKEW_MS);
        if ahead {
            self.warn(Warning::Clock(()));
        }
        ahead
    }

    /// If the time has gone back, or may have since the rows were saved: a moment that is still to come counts as now.
    pub(super) fn turn_back(&mut self, now: u64) {
        let before = core::mem::replace(&mut self.latest, now);
        if before <= now.saturating_add(MINUTE) {
            return;
        }
        let meta = &mut self.meta;
        let moments = [&mut meta.reported]
            .into_iter()
            .chain(&mut meta.restored)
            .chain(&mut meta.stuck)
            .chain(&mut meta.leave)
            .chain(&mut meta.failures)
            .chain(meta.allowed.iter_mut().map(|allowed| &mut allowed.at))
            .chain(meta.surplus.iter_mut().map(|surplus| &mut surplus.at))
            .chain([&mut self.listening_since, &mut self.told_silence]);
        moments.for_each(|at| *at = (*at).min(now));

        let soon = now.saturating_add(HOUR);
        let pauses = [&mut self.link_pause, &mut self.rebuild_at, &mut self.snapshot_pause, &mut self.heal_at];
        let pauses = pauses.into_iter().chain(self.lanes.iter_mut().map(|lane| &mut lane.retry_at));
        let pauses = pauses.chain(&mut self.seen_due).chain(self.no_room.iter_mut().map(|(_, until)| until));
        pauses.for_each(|at| *at = (*at).min(soon));
        if self.room.until().is_some_and(|until| until > soon) {
            self.room = logs::Room::Free;
        }
        self.date_hidden(now);
        self.date_anew(now);
    }

    /// Settings that were changed meanwhile and that nobody else has seen.
    fn date_anew(&mut self, now: u64) {
        let Some(device) = self.me.as_ref().map(|me| me.device) else { return };
        let limit = now.saturating_add(CLOCK_SKEW_MS);
        let sealed = self.meta.batch.as_ref().map(|batch| batch.records.clone()).unwrap_or_default();
        let ahead = self.queue.iter().filter_map(|(key, queued)| match &queued.body {
            Body::Change(change) if change.stamp.ms > limit && !sealed.contains(&key.1) => {
                Some((*key, change.clone()))
            }
            _ => None,
        });
        let ahead: Vec<_> = ahead.collect();
        let mut last: BTreeMap<SettingKey, Value> = BTreeMap::new();
        for (key, change) in ahead {
            self.drop_queued(key);
            self.states[0].forget_change(device, &change, now / 1000);
            last.insert(change.key, change.value);
        }
        for (key, value) in last {
            // It was valid before.
            let _ = self.set(now, Setting { key, value });
        }
    }
}
