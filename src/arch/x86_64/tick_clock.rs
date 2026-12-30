//! Up to when a CPU's time is charged, and whether its kernel tick is paused.
//!
//! An idle CPU needs no tick, and each one costs a VM exit under the kernel lock. Its first tick
//! without a thread pauses the timer; the idle time is charged when the CPU dispatches again, and
//! read by the counter until then. Written under the kernel lock.

/// Limit of one tick's charge, so that a stopped machine cannot charge minutes of budget at once.
const MAX_TICK_MS: u64 = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickClock {
    charged_to: u64,
    paused: bool,
}

impl TickClock {
    pub const fn new() -> Self {
        Self { charged_to: 0, paused: false }
    }

    /// Start to count at `now`. A CPU that has not dispatched a thread yet begins paused.
    pub fn start(&mut self, now: u64, paused: bool) {
        *self = Self { charged_to: now, paused };
    }

    fn elapsed(&self, now: u64, per_ms: u64) -> u64 {
        now.saturating_sub(self.charged_to) / per_ms.max(1)
    }

    fn charge(&mut self, ms: u64, per_ms: u64) -> u64 {
        // The remainder of a millisecond stays for the next charge.
        self.charged_to = self.charged_to.wrapping_add(ms * per_ms.max(1));
        ms
    }

    /// The milliseconds a tick charges.
    pub fn tick(&mut self, now: u64, per_ms: u64) -> u64 {
        self.charge(self.elapsed(now, per_ms).min(MAX_TICK_MS), per_ms)
    }

    pub fn pause(&mut self) {
        self.paused = true;
    }

    /// The idle milliseconds to charge when a paused CPU dispatches. `None`: its tick runs.
    pub fn resume(&mut self, now: u64, per_ms: u64) -> Option<u64> {
        core::mem::take(&mut self.paused).then(|| self.charge(self.elapsed(now, per_ms), per_ms))
    }

    /// The idle milliseconds of a paused CPU that nobody charged yet.
    pub fn uncharged_idle(&self, now: u64, per_ms: u64) -> u64 {
        if self.paused { self.elapsed(now, per_ms) } else { 0 }
    }
}

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;

    pub fn test_tick_clock() {
        let mut clock = TickClock::new();
        clock.start(1000, false);
        assert_eq!(clock.tick(1250, 100), 2);
        assert_eq!(clock.tick(1300, 100), 1, "the remainder is kept");
        assert_eq!(clock.resume(5000, 100), None);
        assert_eq!(clock.uncharged_idle(5000, 100), 0);

        clock.pause();
        assert_eq!(clock.uncharged_idle(201_350, 100), 2000);
        assert_eq!(clock.resume(201_350, 100), Some(2000), "idle time has no limit");
        assert_eq!(clock.uncharged_idle(300_000, 100), 0);
        assert_eq!(clock.tick(300_000, 100), 986);
        assert_eq!(clock.tick(500_000, 100), MAX_TICK_MS);
        // Another CPU's counter may be a little behind.
        assert_eq!(clock.tick(0, 100), 0);
        crate::arch::log("  ✓ a paused CPU's idle time is charged once\n");
    }
}
