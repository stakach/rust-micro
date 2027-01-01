//! Which roots' translations a CPU keeps while it runs another root.
//!
//! With CR4.PCIDE each TLB entry carries the process context (the low CR3 bits) under which it
//! was made, and a CR3 write can leave them all in place. A CPU gives each of the roots that it
//! loaded last a context of its own, so that a switch back finds the translations still there.
//!
//! What was withdrawn meanwhile is not removed from contexts that are not loaded. Instead every
//! retirement raises the generation of its root, and a root whose generation is no longer the
//! one of its context starts with an empty context again.
use core::sync::atomic::{AtomicU64, Ordering};

/// Contexts 1 to this. A CPU alternates between few roots: a client, the executive, a component
/// and the kernel's own.
const CONTEXTS: usize = 7;
const ROOT_COUNTERS: usize = 1024;

/// How often translations of each root were withdrawn.
pub(super) struct WithdrawalGenerations {
    any_root: AtomicU64,
    /// Roots may share a counter; the one then only loses its translations needlessly.
    roots: [AtomicU64; ROOT_COUNTERS],
}

impl WithdrawalGenerations {
    pub(super) const fn new() -> Self {
        Self {
            any_root: AtomicU64::new(0),
            roots: [const { AtomicU64::new(0) }; ROOT_COUNTERS],
        }
    }

    fn counter(&self, root: u64) -> &AtomicU64 {
        &self.roots[(root >> 12) as usize % ROOT_COUNTERS]
    }

    /// Both counters only grow, so that the sum is the same only if neither did.
    pub(super) fn of(&self, root: u64) -> u64 {
        self.any_root.load(Ordering::SeqCst) + self.counter(root).load(Ordering::SeqCst)
    }

    pub(super) fn withdraw(&self, root: u64) {
        self.counter(root).fetch_add(1, Ordering::SeqCst);
    }

    pub(super) fn withdraw_from_any(&self) {
        self.any_root.fetch_add(1, Ordering::SeqCst);
    }
}

#[derive(Clone, Copy)]
struct Context {
    /// 0: not in use.
    root: u64,
    generation: u64,
}

/// The contexts of one CPU, which alone uses them, with interrupts disabled.
pub(super) struct ProcessContexts {
    enabled: bool,
    contexts: [Context; CONTEXTS],
    replace_next: usize,
}

/// How to load a root.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Selection {
    /// The low bits of CR3.
    pub(super) context: u64,
    /// Whether what the context holds is still true.
    pub(super) keep: bool,
}

impl ProcessContexts {
    pub(super) const fn new() -> Self {
        Self {
            enabled: false,
            contexts: [Context { root: 0, generation: 0 }; CONTEXTS],
            replace_next: 0,
        }
    }

    /// The CPU now has CR4.PCIDE set.
    pub(super) fn enable(&mut self) {
        self.enabled = true;
    }

    /// Choose the context for `root`, of which `generation` was read after this CPU published
    /// that it may hold any root.
    pub(super) fn select(&mut self, root: u64, generation: u64) -> Selection {
        if !self.enabled {
            return Selection { context: 0, keep: false };
        }
        let index = match self.contexts.iter().position(|held| held.root == root) {
            Some(index) => index,
            None => {
                let index = self.replace_next;
                self.replace_next = (index + 1) % CONTEXTS;
                index
            }
        };
        let wanted = Context { root, generation };
        let held = core::mem::replace(&mut self.contexts[index], wanted);
        Selection {
            context: index as u64 + 1,
            keep: held.root == root && held.generation == generation,
        }
    }

    /// This CPU, which has `root` loaded, has itself removed the translations whose withdrawal
    /// moved the generation from `before` to `after`.
    pub(super) fn caught_up(&mut self, root: u64, before: u64, after: u64) {
        for held in &mut self.contexts {
            if held.root == root && held.generation == before {
                held.generation = after;
            }
        }
    }
}
