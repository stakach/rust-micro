//! Priority scheduler.
//!
//! Mirrors `seL4/src/kernel/thread.c` (the parts of `chooseThread` /
//! `scheduleChooseNewThread` that live outside the MCS feature flag).
//! Single domain only, single CPU only — adding domains and SMP are
//! deferred to later phases.
//!
//! Data structures:
//!   - A 256-bit priority bitmap tells us in O(1) which priorities
//!     have any runnable threads enqueued.
//!   - Per-priority queues are intrusive doubly-linked lists, with
//!     the next/prev links living inside `Tcb`. The list is keyed
//!     by `TcbId` (an index into the `TcbSlab`) so we never need
//!     raw pointers — every traversal is plain field access.
//!
//! The scheduler does NOT perform the actual register save/restore
//! today; that's the arch-side context switch that lands with the
//! syscall path in Phase 5. `choose_thread` returns a `TcbId` and
//! the caller is expected to switch to it.

use crate::tcb::{Tcb, TcbId, TcbSlab, ThreadStateType, MAX_PRIORITY, MAX_TCBS, NUM_PRIORITIES};
use core::sync::atomic::{AtomicU64, Ordering};

// Temporary #589 diagnostic. A physical TCB debug query with a Reply cap arms one exact
// provider; the next actual no-thread idle entry reports its state without changing selection.
static IDLE_WATCH_TCB: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_CPU: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_REPLY: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_SELECTED: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_ENTERED: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_BLOCKED: AtomicU64 = AtomicU64::new(0);
static IDLE_WATCH_LAST_BLOCK: AtomicU64 = AtomicU64::new(u64::MAX);
static IDLE_WATCH_REPORTS: AtomicU64 = AtomicU64::new(0);

pub(crate) struct IdleWatchSnapshot {
    pub target: TcbId,
    pub reply: u64,
    pub selected: u64,
    pub entered: u64,
    pub blocked: u64,
    pub last_block: u64,
    pub state: ThreadStateType,
    pub schedulable: bool,
    pub enqueued: bool,
    pub priority: u8,
    pub sc: Option<u16>,
    pub active_sc: Option<u16>,
    pub execution_hold: u64,
    pub affinity: u32,
    pub domain: u8,
    pub cpu: u32,
    pub current: Option<TcbId>,
    pub current_domain: u8,
    pub queue_top: Option<u8>,
}

// ---------------------------------------------------------------------------
// Priority bitmap. 256 priorities packed into four u64s, indexed
// from priority 0 = bit 0 of word 0 up to priority 255 = bit 63 of
// word 3. Highest-set-bit lookup uses `leading_zeros` on the most-
// significant non-zero word.
// ---------------------------------------------------------------------------

const BITMAP_WORDS: usize = NUM_PRIORITIES / 64;

#[derive(Copy, Clone, Debug, Default)]
pub struct PrioBitmap {
    words: [u64; BITMAP_WORDS],
}

impl PrioBitmap {
    pub const fn new() -> Self {
        Self {
            words: [0; BITMAP_WORDS],
        }
    }
    pub const fn is_empty(&self) -> bool {
        let mut i = 0;
        while i < BITMAP_WORDS {
            if self.words[i] != 0 {
                return false;
            }
            i += 1;
        }
        true
    }
    pub fn set(&mut self, prio: u8) {
        let p = prio as usize;
        self.words[p / 64] |= 1u64 << (p % 64);
    }
    pub fn clear(&mut self, prio: u8) {
        let p = prio as usize;
        self.words[p / 64] &= !(1u64 << (p % 64));
    }
    pub fn bit_set(&self, prio: u8) -> bool {
        let p = prio as usize;
        (self.words[p / 64] & (1u64 << (p % 64))) != 0
    }
    pub fn highest(&self) -> Option<u8> {
        // Walk from the high word down so we find the topmost set bit.
        for i in (0..BITMAP_WORDS).rev() {
            let w = self.words[i];
            if w != 0 {
                // 63 - leading_zeros gives the index of the MSB.
                let bit = 63 - w.leading_zeros() as usize;
                return Some((i * 64 + bit) as u8);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// Per-priority queue heads/tails. The actual sched_next / sched_prev
// links live in each `Tcb` so a thread occupies its queue node
// in-place — no separate allocations.
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug)]
pub struct ReadyQueues {
    bitmap: PrioBitmap,
    heads: [Option<TcbId>; NUM_PRIORITIES],
    tails: [Option<TcbId>; NUM_PRIORITIES],
}

impl ReadyQueues {
    /// Diagnostic: walk a priority's queue, calling `f` per entry.
    pub fn walk_prio<F: FnMut(TcbId)>(&self, slab: &TcbSlab, prio: u8, mut f: F) {
        let mut cur = self.heads[prio as usize];
        let mut guard = 0;
        while let Some(c) = cur {
            f(c);
            guard += 1;
            if guard > 16 {
                break;
            }
            cur = slab.try_get(c).and_then(|t| t.sched_next);
        }
    }

    /// Remove `target` from this queue set if it appears anywhere in it.
    ///
    /// This is stronger than `dequeue`: destruction and slab-slot reuse must
    /// scrub stale IDs even if an earlier bug left the TCB linked under a
    /// priority different from its current `priority` field, or left the
    /// `enqueued` bit out of sync with the intrusive list.
    pub fn remove_id(&mut self, slab: &mut TcbSlab, target: TcbId) -> bool {
        let mut removed = false;
        for prio in 0..NUM_PRIORITIES {
            let mut prev = None;
            let mut cur = self.heads[prio];
            let mut guard = 0usize;
            while let Some(id) = cur {
                guard += 1;
                if guard > MAX_TCBS {
                    break;
                }
                let next = slab.try_get(id).and_then(|t| t.sched_next);
                if id != target {
                    prev = cur;
                    cur = next;
                    continue;
                }

                match prev {
                    Some(prev_id) => {
                        if let Some(prev_tcb) = slab.entries[prev_id.0 as usize].as_mut() {
                            prev_tcb.sched_next = next;
                        } else {
                            self.heads[prio] = next;
                        }
                    }
                    None => self.heads[prio] = next,
                }
                match next {
                    Some(next_id) => {
                        if let Some(next_tcb) = slab.entries[next_id.0 as usize].as_mut() {
                            next_tcb.sched_prev = prev;
                        } else {
                            self.tails[prio] = prev;
                        }
                    }
                    None => self.tails[prio] = prev,
                }
                if let Some(tcb) = slab.entries[target.0 as usize].as_mut() {
                    tcb.sched_prev = None;
                    tcb.sched_next = None;
                    tcb.enqueued = false;
                }
                if self.heads[prio].is_none() {
                    self.bitmap.clear(prio as u8);
                }
                removed = true;
                cur = next;
            }
        }
        removed
    }

    /// Insert `tcb` at the HEAD of its priority's queue. Mirrors
    /// upstream `tcbSchedEnqueue` (SCHED_ENQUEUE): threads woken by
    /// IPC / signal / refill-maturity resume BEFORE round-robin
    /// peers at the same priority. Tail-append (`enqueue`) is
    /// upstream's SCHED_APPEND, reserved for end-of-timeslice
    /// rotation. Without the distinction, an IPC-woken thread lands
    /// behind an equal-priority spinner and waits a full budget per
    /// RPC (SCHED0011 measured 2 extra 100 ms burns per loop
    /// iteration).
    pub fn enqueue_front(&mut self, slab: &mut TcbSlab, tcb: TcbId) {
        if slab.get(tcb).execution_held() { return; }
        let prio = slab.get(tcb).priority;
        debug_assert!(prio <= MAX_PRIORITY);
        let p = prio as usize;
        let old_head = self.heads[p];
        {
            let t = slab.get_mut(tcb);
            t.sched_prev = None;
            t.sched_next = old_head;
        }
        match old_head {
            Some(h) => slab.get_mut(h).sched_prev = Some(tcb),
            None => self.tails[p] = Some(tcb),
        }
        self.heads[p] = Some(tcb);
        slab.get_mut(tcb).enqueued = true;
        self.bitmap.set(prio);
    }
}

impl Default for ReadyQueues {
    fn default() -> Self {
        Self::new()
    }
}

impl ReadyQueues {
    pub const fn new() -> Self {
        Self {
            bitmap: PrioBitmap::new(),
            heads: [None; NUM_PRIORITIES],
            tails: [None; NUM_PRIORITIES],
        }
    }

    /// Append `tcb` to the tail of its priority's queue.
    pub fn enqueue(&mut self, slab: &mut TcbSlab, tcb: TcbId) {
        if slab.get(tcb).execution_held() { return; }
        let prio = slab.get(tcb).priority;
        debug_assert!(prio <= MAX_PRIORITY);
        let p = prio as usize;
        let prev_tail = self.tails[p];
        // Update the new TCB's links.
        {
            let t = slab.get_mut(tcb);
            t.sched_prev = prev_tail;
            t.sched_next = None;
        }
        // Splice into the queue.
        match prev_tail {
            Some(prev) => slab.get_mut(prev).sched_next = Some(tcb),
            None => self.heads[p] = Some(tcb),
        }
        self.tails[p] = Some(tcb);
        slab.get_mut(tcb).enqueued = true;
        self.bitmap.set(prio);
    }

    /// Remove `tcb` from its priority's queue. The thread must
    /// currently be enqueued at that priority — debug_assert fires
    /// otherwise.
    pub fn dequeue(&mut self, slab: &mut TcbSlab, tcb: TcbId) {
        // No-op if not actually linked — keeps blocking/freeing a
        // not-enqueued thread from corrupting the list.
        if !slab.get(tcb).enqueued {
            return;
        }
        let prio = slab.get(tcb).priority;
        let p = prio as usize;
        let (prev, next) = {
            let t = slab.get(tcb);
            (t.sched_prev, t.sched_next)
        };
        match prev {
            Some(prev) => slab.get_mut(prev).sched_next = next,
            None => self.heads[p] = next,
        }
        match next {
            Some(next) => slab.get_mut(next).sched_prev = prev,
            None => self.tails[p] = prev,
        }
        // Clear the dequeued thread's own links so re-enqueue is
        // safe and visiting old links surfaces obviously.
        let t = slab.get_mut(tcb);
        t.sched_prev = None;
        t.sched_next = None;
        t.enqueued = false;

        // If that was the last thread at this priority, drop the
        // bitmap bit.
        if self.heads[p].is_none() {
            self.bitmap.clear(prio);
        }
    }

    /// Pop the head of the highest-priority non-empty queue.
    /// Returns `None` if every queue is empty.
    pub fn pop_highest(&mut self, slab: &mut TcbSlab) -> Option<TcbId> {
        let prio = self.bitmap.highest()?;
        let head = self.heads[prio as usize].expect("bitmap claims non-empty");
        self.dequeue(slab, head);
        Some(head)
    }

    /// Peek at the highest-priority queued thread without removing
    /// it. Used by `should_preempt` to decide whether the current
    /// thread can keep running.
    pub fn peek_highest(&self) -> Option<u8> {
        self.bitmap.highest()
    }

    /// Return true when this ready queue contains a schedulable peer
    /// distinct from `current` at `min_prio` or above.
    pub fn has_schedulable_peer_at_or_above(
        &self,
        slab: &TcbSlab,
        current: TcbId,
        min_prio: u8,
    ) -> bool {
        let Some(mut prio) = self.bitmap.highest() else {
            return false;
        };
        loop {
            if prio < min_prio {
                return false;
            }

            let mut cur = self.heads[prio as usize];
            let mut guard = 0;
            while let Some(id) = cur {
                guard += 1;
                if guard > MAX_TCBS {
                    break;
                }
                let Some(tcb) = slab.try_get(id) else {
                    break;
                };
                if id != current && tcb.is_schedulable() {
                    return true;
                }
                cur = tcb.sched_next;
            }

            if prio == 0 {
                return false;
            }
            let mut next = prio - 1;
            loop {
                if self.bitmap.bit_set(next) {
                    prio = next;
                    break;
                }
                if next == 0 {
                    return false;
                }
                next -= 1;
            }
        }
    }

    /// Walk this queue from highest priority down looking for the
    /// first thread whose `affinity == want_affinity`. Returns its
    /// `TcbId` (without removing it from the queue) so the caller
    /// can dequeue + re-enqueue elsewhere. Used by cross-CPU
    /// migration in `Scheduler::choose_thread`.
    pub fn peek_top_with_affinity(&self, slab: &TcbSlab, want_affinity: u32) -> Option<TcbId> {
        let mut prio_opt = self.bitmap.highest();
        while let Some(prio) = prio_opt {
            let mut cur = self.heads[prio as usize];
            while let Some(id) = cur {
                // Spec teardown can leave stale TCB IDs in the
                // queue (the spec admits a TCB, runs, doesn't
                // dequeue before the next test resets the slab);
                // skip them so the walk doesn't panic.
                let Some(tcb) = slab.try_get(id) else {
                    break;
                };
                if tcb.affinity == want_affinity {
                    return Some(id);
                }
                cur = tcb.sched_next;
            }
            if prio == 0 {
                return None;
            }
            let mut p = prio - 1;
            loop {
                if self.bitmap.bit_set(p) {
                    prio_opt = Some(p);
                    break;
                }
                if p == 0 {
                    return None;
                }
                p -= 1;
            }
        }
        None
    }

    /// Test helper: count how many threads sit in `prio`'s queue.
    /// Linear in queue length — only used by specs.
    #[cfg(feature = "spec")]
    pub fn len_at(&self, slab: &TcbSlab, prio: u8) -> usize {
        let mut n = 0;
        let mut cur = self.heads[prio as usize];
        while let Some(id) = cur {
            n += 1;
            cur = slab.get(id).sched_next;
        }
        n
    }
}

// ---------------------------------------------------------------------------
// Per-CPU scheduling state. Mirrors seL4's `nodeState` per-CPU struct.
// Each CPU owns its own ready queues + current/idle pointers; the slab
// is shared since TCBs aren't pinned to a CPU at allocation time
// (affinity decides which queue they land in via `admit`).
// ---------------------------------------------------------------------------

/// Number of scheduling domains. Matches `CONFIG_NUM_DOMAINS` in the
/// sel4test build (4 when built with `DOMAINS=ON`, otherwise threads
/// just stay in domain 0 and nothing below ever switches). seL4
/// time-partitions the CPU between domains: only threads in the
/// current domain are eligible to run.
pub const NUM_DOMAINS: usize = 4;
/// Length of the domain-schedule table. Matches
/// `CONFIG_NUM_DOMAIN_SCHEDULES`. The last entry is reserved as an
/// end marker and cannot be reconfigured.
pub const NUM_DOM_SCHEDULES: usize = 100;
/// Largest domain-slice duration — 56 bits (seL4 `DSCHED_MAX_DURATION`).
pub const DSCHED_MAX_DURATION: u64 = 0x00ff_ffff_ffff_ffff;
/// Domain-schedule durations are in CONFIG_TIMER_FREQUENCY ticks
/// (PC99 = 1 GHz → nanoseconds). One scheduler tick is a millisecond,
/// so a millisecond is this many duration units.
pub const NS_PER_MS: u64 = 1_000_000;

/// One entry of the domain schedule: run `domain` for `duration`
/// ticks. `duration == 0` marks the end of the active schedule
/// (`dschedule_is_end_marker`).
#[derive(Copy, Clone, Debug, Default)]
pub struct DomScheduleEntry {
    pub domain: u8,
    pub duration: u64,
}

#[derive(Copy, Clone, Debug)]
pub struct SchedulerNode {
    /// One ready-queue set per domain — a thread is only eligible to
    /// run while its domain is current (`Scheduler::cur_domain`).
    pub queues: [ReadyQueues; NUM_DOMAINS],
    pub current: Option<TcbId>,
    /// The thread whose user context this CPU most recently entered.
    ///
    /// `current` is scheduler policy state and may be cleared or redirected by
    /// reply handoffs, notifications, and remote wakeups while the CPU is still
    /// executing the old user context. Trap/syscall entry needs the concrete
    /// user TCB that reached the kernel, so return-to-user tails publish it
    /// here and entry paths consume it before falling back to policy state.
    pub active_user: Option<TcbId>,
    pub direct_handoff: Option<TcbId>,
    pub idle: Option<TcbId>,
}

impl Default for SchedulerNode {
    fn default() -> Self {
        Self {
            queues: [ReadyQueues::new(); NUM_DOMAINS],
            current: None,
            active_user: None,
            direct_handoff: None,
            idle: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Scheduler facade. Bundles the (shared) TCB slab and the per-CPU
// scheduling nodes.
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub struct Scheduler {
    pub slab: TcbSlab,
    pub nodes: [SchedulerNode; crate::smp::MAX_CPUS],
    /// Domain currently scheduled (`ksCurDomain`).
    pub cur_domain: u8,
    /// Ticks remaining in the current domain slice (`ksDomainTime`).
    pub domain_time: u64,
    /// The domain schedule (`ksDomSchedule`). Configured at runtime
    /// via DomainSet_ScheduleConfigure; boot default is a single
    /// domain-0 slice that never expires.
    pub dom_sched: [DomScheduleEntry; NUM_DOM_SCHEDULES],
    /// Cursor into `dom_sched` (`ksDomScheduleIdx`).
    pub dom_sched_idx: usize,
    /// Index the schedule restarts from on wrap (`ksDomScheduleStart`).
    pub dom_sched_start: usize,
}

impl Default for Scheduler {
    fn default() -> Self {
        Self::new()
    }
}

impl Scheduler {
    pub const fn new() -> Self {
        const NODE: SchedulerNode = SchedulerNode {
            queues: [ReadyQueues::new(); NUM_DOMAINS],
            current: None,
            active_user: None,
            direct_handoff: None,
            idle: None,
        };
        // Boot default domain schedule: entry 0 runs domain 0 for the
        // maximum duration, entry 1 is the end marker. With a single
        // never-expiring slice the kernel behaves as single-domain
        // until userspace reconfigures the schedule (DOMAINS0000).
        let mut dom_sched = [DomScheduleEntry {
            domain: 0,
            duration: 0,
        }; NUM_DOM_SCHEDULES];
        dom_sched[0] = DomScheduleEntry {
            domain: 0,
            duration: DSCHED_MAX_DURATION,
        };
        Self {
            slab: TcbSlab::new(),
            nodes: [NODE; crate::smp::MAX_CPUS],
            cur_domain: 0,
            domain_time: DSCHED_MAX_DURATION,
            dom_sched,
            dom_sched_idx: 0,
            dom_sched_start: 0,
        }
    }

    // -- domain scheduling ---------------------------------------------------

    /// Advance to the next domain-schedule entry, wrapping back to the
    /// start index on an end marker. Loads the new current domain and
    /// its slice duration. Mirrors seL4 `nextDomain`.
    pub fn next_domain(&mut self) {
        if NUM_DOMAINS <= 1 {
            return;
        }
        let mut idx = self.dom_sched_idx + 1;
        if idx >= NUM_DOM_SCHEDULES || self.dom_sched[idx].duration == 0 {
            idx = self.dom_sched_start;
        }
        self.dom_sched_idx = idx;
        self.cur_domain = self.dom_sched[idx].domain;
        self.domain_time = self.dom_sched[idx].duration;
    }

    /// Charge `delta` ticks against the current domain slice. Returns
    /// true when the slice is exhausted, so the caller forces a
    /// reschedule into the next domain (seL4 `ksDomainTime--` +
    /// rescheduleRequired in the timer tick).
    pub fn domain_tick(&mut self, delta_ms: u64) -> bool {
        if NUM_DOMAINS <= 1 {
            return false;
        }
        // Domain-schedule durations are expressed in
        // CONFIG_TIMER_FREQUENCY ticks (1 GHz on PC99, i.e.
        // nanoseconds), but our scheduler tick `delta_ms` is in
        // milliseconds. Convert before charging so a 10 ms slice
        // (10_000_000 ns) lasts ~10 ms instead of effectively never
        // expiring.
        let consumed = delta_ms.saturating_mul(NS_PER_MS);
        self.domain_time = self.domain_time.saturating_sub(consumed);
        self.domain_time == 0
    }

    /// Move a thread to a different domain, keeping its ready-queue
    /// placement consistent (dequeue from the old domain queue, set
    /// the field, re-enqueue under the new one if runnable). Mirrors
    /// seL4 `setDomain`.
    pub fn set_domain(&mut self, id: TcbId, domain: u8) {
        let cpu = self.slab.get(id).affinity as usize;
        let old = self.slab.get(id).domain as usize;
        let was_enqueued = self.slab.get(id).enqueued;
        if was_enqueued {
            self.nodes[cpu].queues[old].dequeue(&mut self.slab, id);
        }
        self.slab.get_mut(id).domain = domain;
        if was_enqueued && self.slab.get(id).is_schedulable() {
            self.nodes[cpu].queues[domain as usize].enqueue(&mut self.slab, id);
        }
        // If we just moved the running thread out of the current
        // domain, surrender the CPU so a same-domain thread is picked.
        if self.nodes[cpu].current == Some(id) && domain != self.cur_domain {
            self.nodes[cpu].current = None;
        }
    }

    /// Move a thread to a different CPU (affinity), keeping ready-queue
    /// placement consistent. Mirrors seL4 `migrateTCB` +
    /// `invokeTCB_SetAffinity`. Under MCS the destination is named by
    /// the per-core `SchedControl` cap used in `SchedControl_Configure`
    /// — MULTICORE0002/0003/0005 need the bound helper to actually run
    /// on `new_core`. If the thread was running on the old core (which
    /// may be a remote CPU), surrender that core + kick it so it stops
    /// running a thread that now belongs elsewhere; kick the new core
    /// if it's idle so it picks the thread up.
    pub fn migrate_tcb(&mut self, id: TcbId, new_core: u32) {
        let new_core = new_core as usize;
        let old = self.slab.get(id).affinity as usize;
        if old == new_core {
            return;
        }
        let dom = self.slab.get(id).domain as usize;
        let was_enqueued = self.slab.get(id).enqueued;
        if was_enqueued {
            self.nodes[old].queues[dom].dequeue(&mut self.slab, id);
        }
        let was_current = self.nodes[old].current == Some(id);
        if was_current {
            self.nodes[old].current = None;
        }
        self.slab.get_mut(id).affinity = new_core as u32;
        if was_enqueued && self.slab.get(id).is_schedulable() {
            self.nodes[new_core].queues[dom].enqueue(&mut self.slab, id);
        }
        let my = crate::arch::get_cpu_id() as usize;
        if was_current && old != my {
            crate::smp::kick_cpu(old as u32);
        }
        if new_core != my && self.nodes[new_core].current.is_none() {
            crate::smp::kick_cpu(new_core as u32);
        }
    }

    // -- per-CPU accessors ---------------------------------------------------

    /// Arm one read-only observation from an authenticated TCB debug query. Zero means no
    /// watch; TCB ids are stored plus one so the first slab entry remains representable.
    pub(crate) fn arm_idle_watch(&self, target: TcbId, reply: u64) {
        IDLE_WATCH_SELECTED.store(0, Ordering::Relaxed);
        IDLE_WATCH_ENTERED.store(0, Ordering::Relaxed);
        IDLE_WATCH_BLOCKED.store(0, Ordering::Relaxed);
        IDLE_WATCH_LAST_BLOCK.store(u64::MAX, Ordering::Relaxed);
        IDLE_WATCH_CPU.store(u64::from(crate::arch::get_cpu_id()), Ordering::Relaxed);
        IDLE_WATCH_REPLY.store(reply, Ordering::Relaxed);
        IDLE_WATCH_TCB.store(u64::from(target.0) + 1, Ordering::Relaxed);
    }

    /// Consume the latest watch only when the syscall dispatcher actually found no thread.
    /// This inspects the slab and queue under the caller's scheduler lock; it never chooses.
    pub(crate) fn take_idle_watch_snapshot(&self) -> Option<IdleWatchSnapshot> {
        let cpu = crate::arch::get_cpu_id() as usize;
        if IDLE_WATCH_CPU.load(Ordering::Relaxed) != cpu as u64 { return None; }
        let encoded = IDLE_WATCH_TCB.swap(0, Ordering::Relaxed);
        if encoded == 0 { return None; }
        let report = IDLE_WATCH_REPORTS.fetch_add(1, Ordering::Relaxed) + 1;
        if report > 16 && !report.is_power_of_two() { return None; }
        let target = TcbId((encoded - 1) as u16);
        let t = self.slab.try_get(target)?;
        Some(IdleWatchSnapshot {
            target,
            reply: IDLE_WATCH_REPLY.load(Ordering::Relaxed),
            selected: IDLE_WATCH_SELECTED.load(Ordering::Relaxed),
            entered: IDLE_WATCH_ENTERED.load(Ordering::Relaxed),
            blocked: IDLE_WATCH_BLOCKED.load(Ordering::Relaxed),
            last_block: IDLE_WATCH_LAST_BLOCK.load(Ordering::Relaxed),
            state: t.state,
            schedulable: t.is_schedulable(),
            enqueued: t.enqueued,
            priority: t.priority,
            sc: t.sc,
            active_sc: t.active_sc,
            execution_hold: t.execution_hold,
            affinity: t.affinity,
            domain: t.domain,
            cpu: cpu as u32,
            current: self.nodes[cpu].current,
            current_domain: self.cur_domain,
            queue_top: self.nodes[cpu].queues[self.cur_domain as usize].peek_highest(),
        })
    }

    /// Read this CPU's `current` thread. Convenience for the common
    /// case where callers run on the BKL holder.
    #[inline]
    pub fn current(&self) -> Option<TcbId> {
        self.nodes[crate::arch::get_cpu_id() as usize].current
    }

    /// Set this CPU's `current` thread.
    #[inline]
    pub fn set_current(&mut self, val: Option<TcbId>) {
        let cpu = crate::arch::get_cpu_id() as usize;
        if val.is_some_and(|id| IDLE_WATCH_TCB.load(Ordering::Relaxed) == u64::from(id.0) + 1) {
            IDLE_WATCH_SELECTED.fetch_add(1, Ordering::Relaxed);
        }
        self.nodes[cpu].current = val;
    }

    /// Read this CPU's last entered user thread.
    #[inline]
    pub fn active_user(&self) -> Option<TcbId> {
        self.nodes[crate::arch::get_cpu_id() as usize].active_user
    }

    /// Publish the thread this CPU is about to enter in user mode.
    #[inline]
    pub fn set_active_user(&mut self, val: Option<TcbId>) {
        assert!(val.is_none_or(|id| !self.slab.get(id).execution_held()),
            "held TCB cannot enter user mode");
        if val.is_some_and(|id| IDLE_WATCH_TCB.load(Ordering::Relaxed) == u64::from(id.0) + 1) {
            IDLE_WATCH_ENTERED.fetch_add(1, Ordering::Relaxed);
        }
        let cpu = crate::arch::get_cpu_id() as usize;
        self.nodes[cpu].active_user = val;
    }

    /// TCB to charge a user-mode trap/IRQ/syscall entry to on this CPU.
    #[inline]
    pub fn user_entry_thread(&self) -> Option<TcbId> {
        let cpu = crate::arch::get_cpu_id() as usize;
        self.nodes[cpu].active_user.or(self.nodes[cpu].current)
    }

    /// Consume a one-shot direct handoff target for this CPU.
    ///
    /// Composite reply/receive syscalls can legally return a bound
    /// notification to the receiver while also waking the thread that
    /// consumed the reply. The reply target must get one dispatch
    /// opportunity before the receiver continues pumping notifications,
    /// even when the receiver has a higher priority. The target still
    /// has to be runnable, schedulable, same-affinity, and in the
    /// current scheduling domain.
    pub fn take_direct_handoff(&mut self) -> Option<TcbId> {
        let cpu = crate::arch::get_cpu_id() as usize;
        let target = self.nodes[cpu].direct_handoff.take()?;
        let Some(tcb) = self.slab.try_get(target) else {
            return None;
        };
        if !tcb.is_runnable()
            || !tcb.is_schedulable()
            || !tcb.enqueued
            || tcb.affinity as usize != cpu
            || tcb.domain != self.cur_domain
        {
            return None;
        }
        Some(target)
    }

    /// Grant one dispatch to an exact, already authorized TCB. Invocation decoding must
    /// authenticate the target capability before calling this scheduler-only operation.
    /// Neither thread's priority or scheduling context changes, and the normal priority
    /// order resumes after the target's next kernel entry.
    pub fn request_one_shot_handoff(&mut self, invoker: TcbId, target: TcbId) -> bool {
        let cpu = crate::arch::get_cpu_id() as usize;
        if invoker == target || self.nodes[cpu].current != Some(invoker)
            || self.nodes[cpu].direct_handoff.is_some()
        {
            return false;
        }
        let Some(source) = self.slab.try_get(invoker) else {
            return false;
        };
        if source.affinity as usize != cpu || source.domain != self.cur_domain
            || !source.is_runnable() || !source.is_schedulable()
        {
            return false;
        }
        let Some(destination) = self.slab.try_get(target) else {
            return false;
        };
        if destination.affinity as usize != cpu || destination.domain != self.cur_domain
            || !destination.is_runnable() || !destination.is_schedulable()
            || !destination.enqueued
        {
            return false;
        }
        self.nodes[cpu].direct_handoff = Some(target);
        true
    }

    /// Read another CPU's `current` thread (used by IPI handlers
    /// once Phase 28d lands).
    #[inline]
    pub fn current_for_cpu(&self, cpu: u32) -> Option<TcbId> {
        self.nodes[cpu as usize].current
    }

    #[inline]
    pub fn active_user_for_cpu(&self, cpu: u32) -> Option<TcbId> {
        self.nodes[cpu as usize].active_user
    }

    #[inline]
    pub fn set_current_for_cpu(&mut self, cpu: u32, val: Option<TcbId>) {
        self.nodes[cpu as usize].current = val;
    }

    /// Borrow this CPU's current-domain ready queues (read-only).
    #[inline]
    pub fn queues(&self) -> &ReadyQueues {
        let cpu = crate::arch::get_cpu_id() as usize;
        &self.nodes[cpu].queues[self.cur_domain as usize]
    }

    /// Borrow this CPU's current-domain ready queues mutably.
    #[inline]
    pub fn queues_mut(&mut self) -> &mut ReadyQueues {
        let cpu = crate::arch::get_cpu_id() as usize;
        &mut self.nodes[cpu].queues[self.cur_domain as usize]
    }

    /// Reset every CPU's queues — used by spec teardowns to scrub
    /// state between tests since we don't yet have a TCB destructor
    /// that dequeues on free.
    pub fn reset_queues(&mut self) {
        for node in self.nodes.iter_mut() {
            node.queues = [ReadyQueues::new(); NUM_DOMAINS];
            node.active_user = None;
            node.direct_handoff = None;
        }
        // Clear the per-TCB `enqueued` flags too, otherwise a thread
        // that was enqueued before the wipe would later refuse re-
        // enqueue or attempt to unlink from the now-empty queue.
        for e in self.slab.entries.iter_mut() {
            if let Some(t) = e.as_mut() {
                t.enqueued = false;
                t.sched_next = None;
                t.sched_prev = None;
            }
        }
    }

    /// Read this CPU's idle thread.
    #[inline]
    pub fn idle(&self) -> Option<TcbId> {
        self.nodes[crate::arch::get_cpu_id() as usize].idle
    }

    /// Set this CPU's idle thread.
    #[inline]
    pub fn set_idle(&mut self, val: Option<TcbId>) {
        self.nodes[crate::arch::get_cpu_id() as usize].idle = val;
    }

    // -- thread admission / lifecycle ----------------------------------------

    /// Allocate a TCB and (if it's runnable) enqueue it on its
    /// affinity CPU's queue.
    pub fn admit(&mut self, tcb: Tcb) -> TcbId {
        // Enqueue if runnable. (We deliberately do NOT gate on
        // is_schedulable here: the rootserver is admitted runnable
        // before its SC is bound, and the `enqueued` flag keeps the
        // queue consistent regardless. The is_schedulable gating that
        // matters for passive servers lives in `make_runnable` — a
        // passive thread is created Inactive and only made runnable
        // via IPC, where make_runnable correctly declines to enqueue
        // it.)
        let runnable = tcb.is_runnable();
        let cpu = tcb.affinity as usize;
        let dom = tcb.domain as usize;
        let id = self.slab.alloc(tcb).expect("TcbSlab full");
        if runnable {
            self.nodes[cpu].queues[dom].enqueue(&mut self.slab, id);
        }
        id
    }

    /// Fallible admission for TCBs created by Untyped Retype. The separate slab entry point excludes
    /// bootstrap identity zero, which cannot be represented by the non-null pointer in a Thread cap.
    pub fn try_admit_cap(&mut self, tcb: Tcb) -> Option<TcbId> {
        let runnable = tcb.is_runnable();
        let cpu = tcb.affinity as usize;
        let dom = tcb.domain as usize;
        let id = self.slab.alloc_cap_tcb(tcb)?;
        if runnable {
            self.nodes[cpu].queues[dom].enqueue(&mut self.slab, id);
        }
        Some(id)
    }

    pub fn available_cap_tcbs(&self) -> usize {
        self.slab.available_cap_slots()
    }

    /// Mark a thread as runnable and (re-)add it to its affinity
    /// CPU's queue.
    pub fn make_runnable(&mut self, id: TcbId) {
        let cpu = self.slab.get(id).affinity as usize;
        let dom = self.slab.get(id).domain as usize;
        let prio = self.slab.get(id).priority;
        let my_cpu = crate::arch::get_cpu_id() as usize;
        self.slab.get_mut(id).state = ThreadStateType::Running;
        // Passive threads (no SC) become runnable so they can pair in
        // IPC, but are NOT enqueued and cannot preempt — they run only
        // on a donated SC. Mirrors upstream `isSchedulable`. The
        // `enqueued` flag prevents a double-enqueue if already queued.
        let schedulable = self.slab.get(id).is_schedulable();
        let already = self.slab.get(id).enqueued;
        if schedulable && !already {
            // Upstream SCHED_ENQUEUE: woken threads insert at the
            // HEAD of their priority class, ahead of round-robin
            // peers (see enqueue_front).
            self.nodes[cpu].queues[dom].enqueue_front(&mut self.slab, id);
            // Phase 42 — if the woken thread's affinity is a peer
            // CPU and that CPU is currently idle (current = None),
            // send a Reschedule IPI so it picks up the work
            // instead of staying parked in HLT. Without this,
            // sel4test deadlocks the moment a per-CPU timer
            // notification wakes a thread on AP1 while AP1 is
            // sleeping.
            if cpu != my_cpu && self.nodes[cpu].current.is_none() {
                crate::smp::kick_cpu(cpu as u32);
            }
        }
        // Phase 43 — possibleSwitchTo: if the woken thread is higher
        // priority than the CPU's current thread, force a reschedule
        // by clearing `current`. The dispatcher's next loop will call
        // choose_thread and pick the higher-priority thread.
        // sel4test's BIND0001 relies on this — sender_async runs at
        // priority N-1 and signals the bound TCB at N; without
        // preemption sender keeps the CPU and merges 10 signals into
        // one Active state, so the receiver only sees one badge.
        // Only a schedulable (SC-backed) thread can preempt.
        if schedulable {
            if let Some(cur) = self.nodes[cpu].current {
                if cur != id {
                    let cur_prio = self.slab.get(cur).priority;
                    if prio > cur_prio {
                        self.nodes[cpu].current = None;
                        if cpu != my_cpu {
                            crate::smp::kick_cpu(cpu as u32);
                        }
                    }
                }
            }
        }
    }

    /// Force `cpu` to re-run its scheduling decision. Caller holds the BKL.
    pub fn request_reschedule_on(&mut self, cpu: usize) {
        self.nodes[cpu].current = None;
        let my_cpu = crate::arch::get_cpu_id() as usize;
        if cpu != my_cpu {
            crate::smp::kick_cpu(cpu as u32);
        }
    }

    /// Call after a thread GAINS a scheduling context (SchedContext
    /// bind, donation, or rootserver init) while already runnable but
    /// not yet enqueued — enqueues it and runs possibleSwitchTo.
    /// No-op if not schedulable or already enqueued.
    pub fn on_sc_gained(&mut self, id: TcbId) {
        if !self.slab.get(id).is_schedulable() || self.slab.get(id).enqueued {
            return;
        }
        let cpu = self.slab.get(id).affinity as usize;
        let dom = self.slab.get(id).domain as usize;
        let prio = self.slab.get(id).priority;
        self.nodes[cpu].queues[dom].enqueue_front(&mut self.slab, id);
        let my_cpu = crate::arch::get_cpu_id() as usize;
        if cpu != my_cpu && self.nodes[cpu].current.is_none() {
            crate::smp::kick_cpu(cpu as u32);
        }
        if let Some(cur) = self.nodes[cpu].current {
            if cur != id && prio > self.slab.get(cur).priority {
                self.nodes[cpu].current = None;
                if cpu != my_cpu {
                    crate::smp::kick_cpu(cpu as u32);
                }
            }
        }
    }

    /// Consume a composite reply/receive handoff marker for `receiver`.
    ///
    /// A `SysNBSendRecv` reply half can wake a thread and then have its
    /// receive half interrupted by a bound notification. In that case the
    /// receiver is runnable again, but the replied thread has not had a
    /// chance to consume the reply. When the current CPU would otherwise
    /// continue running `receiver`, hand the CPU to that replied thread
    /// first. Endpoint IPC completion clears the marker before this point,
    /// so a real receive-side message is never deferred behind it.
    pub fn handoff_composite_reply_wake(&mut self, receiver: TcbId) {
        let Some(target) = self
            .slab
            .try_get(receiver)
            .and_then(|t| t.composite_reply_handoff)
        else {
            return;
        };
        self.slab.get_mut(receiver).composite_reply_handoff = None;

        let Some(receiver_tcb) = self.slab.try_get(receiver) else {
            return;
        };
        let Some(target_tcb) = self.slab.try_get(target) else {
            return;
        };
        let receiver_affinity = receiver_tcb.affinity;
        let receiver_enqueued = receiver_tcb.enqueued;
        let target_affinity = target_tcb.affinity;
        let target_domain = target_tcb.domain;
        let target_runnable = target_tcb.is_runnable();
        let target_schedulable = target_tcb.is_schedulable();
        let target_enqueued = target_tcb.enqueued;
        if !target_runnable
            || !target_schedulable
            || !target_enqueued
            || target_affinity != receiver_affinity
            || target_domain != self.cur_domain
        {
            return;
        }

        let cpu = receiver_affinity as usize;
        let dom = target_domain as usize;
        if receiver != target && receiver_enqueued {
            self.nodes[cpu].queues[dom].dequeue(&mut self.slab, receiver);
            self.nodes[cpu].queues[dom].enqueue(&mut self.slab, receiver);
        }
        self.nodes[cpu].queues[dom].dequeue(&mut self.slab, target);
        self.nodes[cpu].queues[dom].enqueue_front(&mut self.slab, target);
        self.nodes[cpu].direct_handoff = Some(target);

        match self.nodes[cpu].current {
            Some(cur) if cur == receiver || cur == target => {
                self.nodes[cpu].current = Some(target);
            }
            None => {
                self.nodes[cpu].current = Some(target);
            }
            _ => {}
        }
    }

    /// Consume a composite reply marker after an external notification
    /// signal wakes `receiver`.
    ///
    /// If the reply target was already the interrupted current thread,
    /// the reply-consumption guarantee has been satisfied. In that case
    /// only consume the marker; forcing another direct handoff would undo
    /// the notification wake and can starve a higher-priority server that
    /// owns the bound timer/IRQ.
    pub fn handoff_composite_reply_wake_after_signal(
        &mut self,
        receiver: TcbId,
        interrupted_current: Option<TcbId>,
    ) {
        let Some(target) = self
            .slab
            .try_get(receiver)
            .and_then(|t| t.composite_reply_handoff)
        else {
            return;
        };

        if interrupted_current == Some(target) {
            self.slab.get_mut(receiver).composite_reply_handoff = None;
            if let Some(target_tcb) = self.slab.try_get(target) {
                let cpu = target_tcb.affinity as usize;
                if self.nodes[cpu].direct_handoff == Some(target) {
                    self.nodes[cpu].direct_handoff = None;
                }
            }
            return;
        }

        self.handoff_composite_reply_wake(receiver);
    }

    /// Rotate `current` behind an already-ready peer of equal or
    /// higher priority. Used when a receive completes from a bound
    /// notification: the receiver's return registers already contain
    /// the badge, but endpoint/component work that was ready before
    /// the notification should get a chance to run before the receiver
    /// immediately re-enters its pump.
    pub fn rotate_current_after_bound_notification(&mut self, current: TcbId) -> bool {
        let Some(current_tcb) = self.slab.try_get(current) else {
            return false;
        };
        if !current_tcb.is_schedulable() {
            return false;
        }
        let cpu = current_tcb.affinity as usize;
        let dom = current_tcb.domain as usize;
        if dom != self.cur_domain as usize {
            return false;
        }
        let prio = current_tcb.priority;
        if !self.nodes[cpu].queues[dom].has_schedulable_peer_at_or_above(&self.slab, current, prio)
        {
            return false;
        }

        if self.slab.get(current).enqueued {
            self.nodes[cpu].queues[dom].dequeue(&mut self.slab, current);
        }
        self.nodes[cpu].queues[dom].enqueue(&mut self.slab, current);
        if self.nodes[cpu].current == Some(current) {
            self.nodes[cpu].current = None;
        }
        true
    }

    /// Call before a thread LOSES its scheduling context (SchedContext
    /// unbind / SC free / donation away) so it is removed from its
    /// ready queue (dequeue self-guards) and surrenders the CPU.
    pub fn on_sc_lost(&mut self, id: TcbId) {
        let cpu = self.slab.get(id).affinity as usize;
        let dom = self.slab.get(id).domain as usize;
        self.nodes[cpu].queues[dom].dequeue(&mut self.slab, id);
        for node in self.nodes.iter_mut() {
            if node.current == Some(id) {
                node.current = None;
            }
            if node.active_user == Some(id) {
                node.active_user = None;
            }
            if node.direct_handoff == Some(id) {
                node.direct_handoff = None;
            }
        }
    }

    /// Remove every ready-queue/current/handoff reference to a TCB ID.
    ///
    /// TCB destruction must be stronger than normal blocking: a stale ready
    /// queue entry on any CPU/domain is enough for a later scheduler walk to
    /// dereference a freed slab slot.
    pub fn scrub_tcb(&mut self, id: TcbId) {
        for node in self.nodes.iter_mut() {
            for domain in 0..NUM_DOMAINS {
                node.queues[domain].remove_id(&mut self.slab, id);
            }
            if node.current == Some(id) {
                node.current = None;
            }
            if node.active_user == Some(id) {
                node.active_user = None;
            }
            if node.direct_handoff == Some(id) {
                node.direct_handoff = None;
            }
        }
    }

    /// Block a thread. Removes from its affinity CPU's queue (if
    /// runnable), updates state, and surrenders the CPU if it was
    /// current on any node.
    pub fn block(&mut self, id: TcbId, new_state: ThreadStateType) {
        debug_assert!(!new_state.is_runnable());
        // `dequeue` self-guards on the `enqueued` flag, so this is safe
        // whether or not the thread was actually in a ready queue
        // (a passive thread never is).
        let cpu = self.slab.get(id).affinity as usize;
        let dom = self.slab.get(id).domain as usize;
        self.nodes[cpu].queues[dom].dequeue(&mut self.slab, id);
        self.slab.get_mut(id).state = new_state;
        if IDLE_WATCH_TCB.load(Ordering::Relaxed) == u64::from(id.0) + 1 {
            IDLE_WATCH_BLOCKED.fetch_add(1, Ordering::Relaxed);
            IDLE_WATCH_LAST_BLOCK.store(new_state as u64, Ordering::Relaxed);
        }
        // If the blocked thread was current on any CPU, clear it
        // there. Today only the affinity CPU could have it as
        // current, but loop over all to be safe against migrations.
        for node in self.nodes.iter_mut() {
            if node.current == Some(id) {
                node.current = None;
            }
            if node.active_user == Some(id) {
                node.active_user = None;
            }
            if node.direct_handoff == Some(id) {
                node.direct_handoff = None;
            }
        }
    }

    /// Pick the thread that should run next on the calling CPU.
    /// Mirrors seL4's `scheduleChooseNewThread` for the single-domain
    /// non-MCS case but per-CPU. If the local queue is empty, peek
    /// at peer CPUs and only steal a thread whose explicit affinity
    /// matches this CPU — i.e. a thread that "belongs here" but
    /// was racily enqueued elsewhere by some wakeup path. Threads
    /// with intentional affinity to a different CPU stay where the
    /// user pinned them so e.g. sel4test's per-CPU timer threads
    /// don't migrate mid-test.
    pub fn choose_thread(&mut self) -> Option<TcbId> {
        let cpu = crate::arch::get_cpu_id() as usize;
        // seL4 scheduleChooseNewThread: if the current domain slice is
        // spent, advance to the next domain before picking.
        if NUM_DOMAINS > 1 && self.domain_time == 0 {
            self.next_domain();
        }
        let dom = self.cur_domain as usize;
        while let Some(id) = self.nodes[cpu].queues[dom].pop_highest(&mut self.slab) {
            if self.slab.get(id).execution_held() { continue; }
            self.nodes[cpu].queues[dom].enqueue(&mut self.slab, id);
            return Some(id);
        }

        // Local queue empty — look for an affinity-mismatched
        // thread on a peer queue (i.e. a thread pinned to *us* that
        // somehow ended up over there). We do NOT migrate threads
        // whose affinity already matches their queue's CPU. Only the
        // current domain is eligible.
        for i in 0..self.nodes.len() {
            if i == cpu {
                continue;
            }
            while let Some(id) =
                self.nodes[i].queues[dom].peek_top_with_affinity(&self.slab, cpu as u32)
            {
                self.nodes[i].queues[dom].dequeue(&mut self.slab, id);
                if self.slab.get(id).execution_held() { continue; }
                self.nodes[cpu].queues[dom].enqueue(&mut self.slab, id);
                return Some(id);
            }
        }

        self.nodes[cpu].idle.filter(|&id| !self.slab.get(id).execution_held())
    }

    /// Decide whether the current thread on this CPU should yield.
    pub fn should_preempt(&self) -> Option<u8> {
        let cpu = crate::arch::get_cpu_id() as usize;
        let node = &self.nodes[cpu];
        match (
            node.current,
            node.queues[self.cur_domain as usize].peek_highest(),
        ) {
            (Some(cur), Some(top)) => {
                let cur_prio = self.slab.get(cur).priority;
                if top > cur_prio {
                    Some(top)
                } else {
                    None
                }
            }
            (None, Some(top)) => Some(top),
            _ => None,
        }
    }

    /// One scheduler tick on the calling CPU. Decrement the current
    /// thread's timeslice; return `true` if it ran out.
    pub fn tick(&mut self) -> bool {
        let cur = match self.current() {
            Some(c) => c,
            None => return false,
        };
        let t = self.slab.get_mut(cur);
        if t.execution_held() { return false; }
        if t.time_slice == 0 {
            return true;
        }
        t.time_slice -= 1;
        t.time_slice == 0
    }
}

// ---------------------------------------------------------------------------
// Specs
// ---------------------------------------------------------------------------

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_scheduler() {
        arch::log("Running scheduler tests...\n");
        bitmap_basics();
        chooses_highest_priority();
        round_robin_within_priority();
        block_then_unblock();
        empty_falls_back_to_idle();
        preempt_only_strictly_higher();
        tick_decrements_timeslice();
        tick_with_no_current_is_noop();
        per_cpu_queues_are_isolated();
        migrate_inactive_tcb_stays_off_ready_queue();
        active_user_tracks_entry_independently_of_current();
        block_and_sc_loss_clear_active_user();
        scrub_tcb_removes_stale_ready_queue_entries();
        direct_handoff_beats_higher_priority_current();
        targeted_handoff_is_one_shot_and_rejects_ineligible_threads();
        arch::log("Scheduler tests completed\n");
    }

    /// Phase 28c — admitting threads with different `affinity` values
    /// places them on the matching CPU's queue; each CPU's queue is
    /// independent. Verifies the per-CPU `nodes` array isn't a
    /// thinly-disguised single shared queue.
    #[inline(never)]
    fn per_cpu_queues_are_isolated() {
        let mut s = Scheduler::new();
        let mut a = runnable(60);
        a.affinity = 0;
        let mut b = runnable(60);
        b.affinity = 1;
        let mut c = runnable(60);
        c.affinity = 1;
        let _ = s.admit(a);
        let _ = s.admit(b);
        let _ = s.admit(c);
        // CPU 0's queue holds 1 thread at prio 60.
        assert_eq!(s.nodes[0].queues[0].len_at(&s.slab, 60), 1);
        // CPU 1's queue holds 2 threads at prio 60.
        assert_eq!(s.nodes[1].queues[0].len_at(&s.slab, 60), 2);
        // Setting current per-CPU is independent.
        s.set_current_for_cpu(0, Some(crate::tcb::TcbId(0)));
        s.set_current_for_cpu(1, Some(crate::tcb::TcbId(1)));
        assert_eq!(s.current_for_cpu(0), Some(crate::tcb::TcbId(0)));
        assert_eq!(s.current_for_cpu(1), Some(crate::tcb::TcbId(1)));
        arch::log("  ✓ per-CPU queues + current are independent\n");
    }

    #[inline(never)]
    fn migrate_inactive_tcb_stays_off_ready_queue() {
        let mut s = Scheduler::new();
        let mut inactive = Tcb::default();
        inactive.priority = 100;
        inactive.state = ThreadStateType::Inactive;
        inactive.sc = Some(0);
        inactive.affinity = 0;
        let target = s.admit(inactive);

        // Keep the destination CPU non-idle so the spec does not emit
        // a real IPI while exercising queue membership.
        let mut peer = runnable(1);
        peer.affinity = 1;
        let peer = s.admit(peer);
        s.nodes[1].current = Some(peer);

        s.migrate_tcb(target, 1);

        assert_eq!(s.slab.get(target).affinity, 1);
        assert!(!s.slab.get(target).enqueued);
        assert_eq!(s.nodes[0].queues[0].len_at(&s.slab, 100), 0);
        assert_eq!(s.nodes[1].queues[0].len_at(&s.slab, 100), 0);
        arch::log("  ✓ migrating inactive TCBs preserves non-ready state\n");
    }

    #[inline(never)]
    fn active_user_tracks_entry_independently_of_current() {
        let mut s = Scheduler::new();
        let actual = s.admit(runnable(70));
        let stale_current = s.admit(runnable(40));

        s.set_current(Some(stale_current));
        s.set_active_user(Some(actual));
        assert_eq!(s.current(), Some(stale_current));
        assert_eq!(s.active_user(), Some(actual));
        assert_eq!(s.user_entry_thread(), Some(actual));

        s.set_active_user(None);
        assert_eq!(s.user_entry_thread(), Some(stale_current));
        s.set_active_user(Some(actual));
        s.reset_queues();
        assert_eq!(s.active_user(), None);
        arch::log("  ✓ active user tracks trap ownership apart from current\n");
    }

    #[inline(never)]
    fn block_and_sc_loss_clear_active_user() {
        let mut s = Scheduler::new();
        let victim = s.admit(runnable(70));

        s.set_current(Some(victim));
        s.set_active_user(Some(victim));
        s.nodes[0].direct_handoff = Some(victim);
        s.block(victim, ThreadStateType::BlockedOnReceive);
        assert_eq!(s.current(), None);
        assert_eq!(s.active_user(), None);
        assert_eq!(s.nodes[0].direct_handoff, None);

        s.slab.get_mut(victim).state = ThreadStateType::Running;
        s.nodes[0].queues[0].enqueue(&mut s.slab, victim);
        s.set_current(Some(victim));
        s.set_active_user(Some(victim));
        s.nodes[0].direct_handoff = Some(victim);
        s.on_sc_lost(victim);
        assert_eq!(s.current(), None);
        assert_eq!(s.active_user(), None);
        assert_eq!(s.nodes[0].direct_handoff, None);
        arch::log("  ✓ blocking and SC loss clear trap ownership\n");
    }

    #[inline(never)]
    fn scrub_tcb_removes_stale_ready_queue_entries() {
        let mut s = Scheduler::new();
        let victim = s.admit(runnable(70));

        // Simulate a lifecycle bug where metadata changed after enqueue:
        // normal `block` would consult priority 10 and miss the old prio-70
        // queue, leaving a freed TCB ID behind.
        s.slab.get_mut(victim).priority = 10;
        s.scrub_tcb(victim);
        assert_eq!(s.nodes[0].queues[0].len_at(&s.slab, 70), 0);
        assert!(!s.slab.get(victim).enqueued);
        s.slab.free(victim);
        assert_ne!(s.choose_thread(), Some(victim));
        arch::log("  ✓ TCB scrub removes stale ready-queue IDs before free\n");
    }

    #[inline(never)]
    fn direct_handoff_beats_higher_priority_current() {
        let mut s = Scheduler::new();
        let executive = s.admit(runnable(255));
        let component = s.admit(runnable(100));
        s.set_current(Some(executive));
        s.nodes[0].direct_handoff = Some(component);

        assert_eq!(s.take_direct_handoff(), Some(component));
        assert_eq!(s.current(), Some(executive));
        assert_eq!(s.take_direct_handoff(), None);
        arch::log("  ✓ direct handoff beats a higher-priority current thread once\n");
    }

    /// A privileged caller has already resolved an exact TCB capability before requesting this
    /// scheduler effect. A timer notification can keep the executive runnable at priority 255;
    /// an ordinary yield cannot let a priority-100 worker publish its first Call in that case.
    /// The handoff grants one dispatch opportunity without changing anyone's priority.
    #[inline(never)]
    fn targeted_handoff_is_one_shot_and_rejects_ineligible_threads() {
        let mut s = Scheduler::new();
        let executive = s.admit(runnable(255));
        let service = s.admit(runnable(200));
        let user = s.admit(runnable(118));
        let exact_worker = s.admit(runnable(100));
        let unrelated_worker = s.admit(runnable(100));
        s.set_current(Some(executive));

        // Model repeated timer-notification returns: absent an explicit handoff, the executive
        // remains the highest-priority runnable thread and the worker cannot enter user mode.
        for _ in 0..3 {
            assert_eq!(s.choose_thread(), Some(executive));
        }
        assert!(s.request_one_shot_handoff(executive, exact_worker));
        assert_eq!(s.take_direct_handoff(), Some(exact_worker));
        assert_eq!(s.take_direct_handoff(), None);
        s.set_current(Some(exact_worker));
        s.set_current(None);
        assert_eq!(s.choose_thread(), Some(executive));
        assert_eq!(s.slab.get(executive).priority, 255);
        assert_eq!(s.slab.get(service).priority, 200);
        assert_eq!(s.slab.get(user).priority, 118);
        assert_eq!(s.slab.get(exact_worker).priority, 100);
        assert_eq!(s.slab.get(unrelated_worker).priority, 100);

        s.set_current(Some(executive));
        let stale = s.admit(runnable(100));
        s.scrub_tcb(stale);
        s.slab.free(stale);
        assert!(!s.request_one_shot_handoff(executive, stale));
        assert!(!s.request_one_shot_handoff(executive, TcbId(MAX_TCBS as u16)));
        let mut blocked = runnable(100);
        blocked.state = ThreadStateType::BlockedOnReply;
        let blocked = s.admit(blocked);
        assert!(!s.request_one_shot_handoff(executive, blocked));
        let mut no_sc = runnable(100);
        no_sc.sc = None;
        let no_sc = s.admit(no_sc);
        assert!(!s.request_one_shot_handoff(executive, no_sc));
        let mut other_domain = runnable(100);
        other_domain.domain = 1;
        let other_domain = s.admit(other_domain);
        assert!(!s.request_one_shot_handoff(executive, other_domain));
        assert_eq!(s.take_direct_handoff(), None);
        assert_eq!(s.choose_thread(), Some(executive));
        arch::log("  ✓ exact targeted handoff is one shot and rejects ineligible threads\n");
    }

    fn runnable(prio: u8) -> Tcb {
        let mut t = Tcb::default();
        t.priority = prio;
        t.state = ThreadStateType::Running;
        // Schedulable under the MCS model needs an SC. These
        // queue-mechanics specs predate SC modelling; give them a
        // placeholder SC index (never dereferenced) so admit/
        // make_runnable/block treat them as enqueued.
        t.sc = Some(0);
        t
    }

    #[inline(never)]
    fn bitmap_basics() {
        let mut bm = PrioBitmap::new();
        assert!(bm.is_empty());
        assert_eq!(bm.highest(), None);
        bm.set(0);
        bm.set(127);
        bm.set(255);
        assert_eq!(bm.highest(), Some(255));
        bm.clear(255);
        assert_eq!(bm.highest(), Some(127));
        bm.clear(127);
        assert_eq!(bm.highest(), Some(0));
        bm.clear(0);
        assert!(bm.is_empty());
        arch::log("  ✓ priority bitmap highest/set/clear\n");
    }

    #[inline(never)]
    fn chooses_highest_priority() {
        let mut s = Scheduler::new();
        let _low = s.admit(runnable(10));
        let high = s.admit(runnable(200));
        let _mid = s.admit(runnable(100));
        let chosen = s.choose_thread().expect("should pick a thread");
        assert_eq!(chosen, high);
        arch::log("  ✓ choose_thread picks the highest-priority runnable\n");
    }

    #[inline(never)]
    fn round_robin_within_priority() {
        // Three threads at the same priority — choose_thread cycles
        // through them in admission order, then back to the first.
        let mut s = Scheduler::new();
        let a = s.admit(runnable(50));
        let b = s.admit(runnable(50));
        let c = s.admit(runnable(50));
        assert_eq!(s.queues().len_at(&s.slab, 50), 3);
        assert_eq!(s.choose_thread(), Some(a));
        assert_eq!(s.choose_thread(), Some(b));
        assert_eq!(s.choose_thread(), Some(c));
        assert_eq!(s.choose_thread(), Some(a));
        arch::log("  ✓ round-robin within a priority class\n");
    }

    #[inline(never)]
    fn block_then_unblock() {
        let mut s = Scheduler::new();
        let a = s.admit(runnable(50));
        let b = s.admit(runnable(50));
        s.set_current(Some(a));

        // Block `a` waiting on a notification.
        s.block(a, ThreadStateType::BlockedOnNotification);
        // Queue at priority 50 now has just `b`.
        assert_eq!(s.queues().len_at(&s.slab, 50), 1);
        assert_eq!(s.current(), None);
        // choose_thread picks `b`.
        assert_eq!(s.choose_thread(), Some(b));

        // Unblock `a` — it goes back into the queue at the tail.
        s.make_runnable(a);
        assert_eq!(s.queues().len_at(&s.slab, 50), 2);
        arch::log("  ✓ block / make_runnable updates queue and current\n");
    }

    #[inline(never)]
    fn empty_falls_back_to_idle() {
        let mut s = Scheduler::new();
        // Idle thread (priority 0, runnable but never enqueued by us).
        let mut idle_tcb = Tcb::default();
        idle_tcb.state = ThreadStateType::Idle;
        let idle = s.slab.alloc(idle_tcb).unwrap();
        s.set_idle(Some(idle));
        assert_eq!(s.choose_thread(), Some(idle));
        arch::log("  ✓ empty queues fall through to the idle thread\n");
    }

    #[inline(never)]
    fn tick_decrements_timeslice() {
        let mut s = Scheduler::new();
        let mut t = runnable(50);
        t.time_slice = 3;
        let id = s.admit(t);
        s.set_current(Some(id));
        // Three ticks bring it to zero; the third returns true.
        assert_eq!(s.tick(), false);
        assert_eq!(s.slab.get(id).time_slice, 2);
        assert_eq!(s.tick(), false);
        assert_eq!(s.slab.get(id).time_slice, 1);
        assert_eq!(s.tick(), true);
        assert_eq!(s.slab.get(id).time_slice, 0);
        // Subsequent ticks stay true (already exhausted).
        assert_eq!(s.tick(), true);
        arch::log("  ✓ tick decrements timeslice; signals exhaustion\n");
    }

    #[inline(never)]
    fn tick_with_no_current_is_noop() {
        let mut s = Scheduler::new();
        // No `current` set.
        assert_eq!(s.tick(), false);
        arch::log("  ✓ tick with no current is a no-op\n");
    }

    #[inline(never)]
    fn preempt_only_strictly_higher() {
        let mut s = Scheduler::new();
        let a = s.admit(runnable(100));
        let _b = s.admit(runnable(50));
        s.set_current(Some(a));

        // Same-priority sibling does NOT preempt.
        assert_eq!(s.should_preempt(), None);

        // Higher-priority arrival DOES preempt.
        let _hi = s.admit(runnable(200));
        assert_eq!(s.should_preempt(), Some(200));
        arch::log("  ✓ should_preempt fires only on a strictly-higher priority\n");
    }
}
