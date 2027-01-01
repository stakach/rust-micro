//! A CPU may keep a root's translations while it runs another root, but must never use one that
//! was withdrawn meanwhile (userspace-ntos#1535). Random switches, accesses and withdrawals on
//! several CPUs run against a model of their TLBs.

#[path = "../src/smp/process_contexts.rs"]
mod process_contexts;

use process_contexts::*;
use std::collections::HashMap;

const CPUS: usize = 3;
const PAGES: u64 = 3;

struct Cpu {
    contexts: ProcessContexts,
    root: u64,
    context: u64,
    /// (context, page) to the version of the mapping that was current when it was cached.
    tlb: HashMap<(u64, u64), u64>,
}

struct Machine {
    generations: WithdrawalGenerations,
    cpus: [Cpu; CPUS],
    versions: HashMap<(u64, u64), u64>,
    kept: usize,
}

impl Machine {
    fn new(enabled: bool) -> Self {
        let cpu = || {
            let mut contexts = ProcessContexts::new();
            if enabled {
                contexts.enable();
            }
            Cpu { contexts, root: 0, context: 0, tlb: HashMap::new() }
        };
        Self {
            generations: WithdrawalGenerations::new(),
            cpus: [cpu(), cpu(), cpu()],
            versions: HashMap::new(),
            kept: 0,
        }
    }

    fn load(&mut self, cpu: usize, root: u64) {
        let generation = self.generations.of(root);
        let cpu = &mut self.cpus[cpu];
        let chosen = cpu.contexts.select(root, generation);
        if chosen.keep {
            self.kept += 1;
        } else {
            cpu.tlb.retain(|(context, _), _| *context != chosen.context);
        }
        (cpu.root, cpu.context) = (root, chosen.context);
    }

    fn access(&mut self, cpu: usize, page: u64) {
        let cpu = &mut self.cpus[cpu];
        let current = *self.versions.entry((cpu.root, page)).or_default();
        let used = *cpu.tlb.entry((cpu.context, page)).or_insert(current);
        assert_eq!(used, current, "a withdrawn translation of root {:#x} was used", cpu.root);
    }

    /// As `smp::retire_translations`: the caller flushes the page if it runs the root; another
    /// CPU that runs the root flushes everything; nobody else is told.
    fn withdraw_page(&mut self, caller: usize, root: u64, page: u64) {
        *self.versions.entry((root, page)).or_default() += 1;
        let before = self.generations.of(root);
        self.generations.withdraw(root);
        let after = self.generations.of(root);
        for (index, cpu) in self.cpus.iter_mut().enumerate().filter(|(_, cpu)| cpu.root == root) {
            if index == caller {
                cpu.tlb.remove(&(cpu.context, page));
                cpu.contexts.caught_up(root, before, after);
            } else {
                cpu.tlb.clear();
            }
        }
    }

    fn withdraw_from_any(&mut self, page: u64) {
        for ((_, at), version) in &mut self.versions {
            if *at == page {
                *version += 1;
            }
        }
        self.generations.withdraw_from_any();
        for cpu in &mut self.cpus {
            let context = cpu.context;
            cpu.tlb.retain(|(held, _), _| *held != context);
        }
    }
}

/// More roots than contexts, and two that share a counter.
fn root(number: u64) -> u64 {
    if number == 9 { (1 + 1024) << 12 } else { (number + 1) << 12 }
}

#[test]
fn a_withdrawn_translation_is_never_used() {
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % below
    };
    for enabled in [true, false] {
        let mut machine = Machine::new(enabled);
        for cpu in 0..CPUS {
            machine.load(cpu, root(0));
        }
        for _ in 0..400_000 {
            let cpu = random(CPUS as u64) as usize;
            match random(100) {
                0..=39 => machine.load(cpu, root(if random(4) == 0 { random(10) } else { random(3) })),
                40..=93 => machine.access(cpu, random(PAGES)),
                94..=98 => machine.withdraw_page(cpu, root(random(10)), random(PAGES)),
                _ => machine.withdraw_from_any(random(PAGES)),
            }
        }
        assert_eq!(machine.kept > 50_000, enabled, "{} switches kept translations", machine.kept);
    }
}

#[test]
fn a_switch_back_keeps_the_context_until_something_is_withdrawn() {
    let generations = WithdrawalGenerations::new();
    let mut cpu = ProcessContexts::new();
    assert_eq!(cpu.select(root(1), 0), Selection { context: 0, keep: false }, "not supported");
    cpu.enable();
    let first = cpu.select(root(1), generations.of(root(1)));
    let second = cpu.select(root(2), generations.of(root(2)));
    assert!(!first.keep && !second.keep && first.context != second.context && first.context != 0);
    assert_eq!(cpu.select(root(1), generations.of(root(1))), Selection { keep: true, ..first });
    generations.withdraw(root(2));
    assert_eq!(cpu.select(root(2), generations.of(root(2))), second, "its translations may be stale");
    assert_eq!(cpu.select(root(1), generations.of(root(1))), Selection { keep: true, ..first });

    let before = generations.of(root(1));
    generations.withdraw(root(1));
    cpu.caught_up(root(1), before, generations.of(root(1)));
    assert_eq!(cpu.select(root(1), generations.of(root(1))), Selection { keep: true, ..first });
    generations.withdraw(root(1));
    let before = generations.of(root(1));
    generations.withdraw(root(1));
    cpu.caught_up(root(1), before, generations.of(root(1)));
    assert!(!cpu.select(root(1), generations.of(root(1))).keep, "it missed an earlier one");
}
