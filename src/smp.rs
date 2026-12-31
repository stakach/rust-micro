//! Phase 10b / 28 — multi-CPU support.
//!
//! Mirrors seL4's `NODE_STATE` / `ksSMP[]` machinery and the IPI
//! plumbing in `src/smp/ipi.c`. The actual APIC programming +
//! cross-CPU IPI vector lives in arch/x86_64; this module owns the
//! pure data-structure side plus the BSP/AP barrier counters.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::tcb::TcbId;

// ---------------------------------------------------------------------------
// AP bring-up barrier (Phase 28a).
//
// Simpleboot lands every CPU at `_start` in long mode. The BSP path
// runs full kernel init; AP paths perform per-CPU init then bump
// `APS_ALIVE`. The BSP busy-waits for the count to match the
// reported `numcores - 1` before running the spec runner / demo,
// so per-CPU MSRs and TSS are fully programmed when threads start
// migrating.
// ---------------------------------------------------------------------------

/// Set by the BSP once shared global structures (GDT contents,
/// IDT contents) are fully populated. APs spin on this before
/// loading the GDT/IDT so they don't lgdt-into-zeros and triple-fault.
pub static BSP_READY: AtomicBool = AtomicBool::new(false);

/// Mark all shared init done. BSP calls this after its own
/// init_gdt / init_interrupts / init_exceptions complete.
pub fn signal_bsp_ready() {
    BSP_READY.store(true, Ordering::Release);
}

/// Spin until BSP has populated the shared GDT and IDT.
pub fn wait_for_bsp_ready() {
    while !BSP_READY.load(Ordering::Acquire) {
        core::hint::spin_loop();
    }
}

/// Number of APs that have completed `ap_init` and are now idle in
/// HLT. Bumped once per AP; the BSP reads it as the barrier
/// condition.
pub static APS_ALIVE: AtomicU32 = AtomicU32::new(0);

// Logical CPU zero is the BSP. AP bits are published only after their interrupt and control
// register setup. There is no CPU hot-unplug path.
static ONLINE_CPUS: AtomicU32 = AtomicU32::new(1);

/// Mark the calling CPU as alive — bumps `APS_ALIVE`. Called by
/// each AP after it finishes per-CPU init.
pub fn mark_ap_alive() {
    let cpu = crate::arch::get_cpu_id();
    assert!(cpu != 0 && cpu < MAX_CPUS as u32);
    let old = ONLINE_CPUS.fetch_or(1 << cpu, Ordering::Release);
    assert_eq!(old & (1 << cpu), 0, "AP must publish online exactly once");
    APS_ALIVE.fetch_add(1, Ordering::SeqCst);
}

/// Spin until at least `n_aps` APs have called `mark_ap_alive`.
/// Called by the BSP after its own init completes.
pub fn wait_for_aps(n_aps: u32) {
    while APS_ALIVE.load(Ordering::SeqCst) < n_aps {
        core::hint::spin_loop();
    }
}

/// Read-only accessor for specs.
pub fn aps_alive() -> u32 {
    APS_ALIVE.load(Ordering::SeqCst)
}

/// The x86 scheduler and IPI path currently use APIC IDs directly as logical indices.
/// Publish that identity only after every started CPU has appeared exactly once in the
/// dense prefix described by Simpleboot. The online bits are set after per-CPU setup.
#[cfg(target_arch = "x86_64")]
pub(crate) fn started_boot_apic_ids() -> Option<[u32; MAX_CPUS]> {
    let count = usize::from(crate::simpleboot::get_num_cores());
    if !(1..=MAX_CPUS).contains(&count)
        || APS_ALIVE.load(Ordering::SeqCst) != (count - 1) as u32
    {
        return None;
    }
    validated_boot_apic_ids(count, ONLINE_CPUS.load(Ordering::Acquire))
}

#[cfg(target_arch = "x86_64")]
fn validated_boot_apic_ids(count: usize, online_mask: u32) -> Option<[u32; MAX_CPUS]> {
    if !(1..=MAX_CPUS).contains(&count) {
        return None;
    }
    let expected = (1u32 << count) - 1;
    if online_mask != expected {
        return None;
    }
    let mut ids = [0; MAX_CPUS];
    for (index, id) in ids[..count].iter_mut().enumerate() {
        *id = index as u32;
    }
    Some(ids)
}

// ---------------------------------------------------------------------------
// Big Kernel Lock (Phase 28b).
//
// The kernel runs with IF=0 (SYSCALL FMASK clears IF; IRQ entry has
// IF=0; exception entries cleared via the gate type), so within a
// single CPU it cannot re-enter itself. Across CPUs, however, two
// kernel paths could land in `KERNEL.get()` simultaneously — every
// kernel mutation (scheduler queues, cap pools, TCB user_context
// writes) is protected by this single lock.
//
// Granularity: one lock for the whole kernel. Real seL4 uses
// per-subsystem locking; we'll get there in a later phase. For now,
// correctness > scaling.
//
// `BKL` holds 0 when free, or `cpu_id + 1` of the holding CPU. The
// "+1 to encode unlocked" trick lets acquisition reject nested
// ownership and release atomically verify the releasing CPU.
// ---------------------------------------------------------------------------

mod bkl;
use bkl::AcquisitionCpu;
static BKL: bkl::BigKernelLock = bkl::BigKernelLock::new();
#[cfg(all(target_arch = "x86_64", feature = "spec"))]
pub(crate) static SYSCALL_IDLE_BACKEDGES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

#[cfg(all(target_arch = "x86_64", feature = "spec"))]
pub(crate) fn print_syscall_idle_backedges() {
    let mut value = SYSCALL_IDLE_BACKEDGES.load(Ordering::Relaxed);
    let mut digits = [b'0'; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    crate::arch::log("[spec-bkl] syscall_idle_backedges=");
    crate::arch::log(core::str::from_utf8(&digits[start..]).expect("decimal ASCII"));
    crate::arch::log("\n");
}

#[cfg(all(target_arch = "x86_64", feature = "spec"))]
static BKL_WAITERS: AtomicU32 = AtomicU32::new(0);

/// Acquire the BKL. Spins until granted. Caller must be in kernel
/// mode with IF=0 (so the same CPU can't re-enter via interrupt).
pub fn bkl_acquire() {
    let _ = bkl_acquire_for_user_entry(None);
}

/// Acquire BKL with the exact architectural entry snapshot available to a remote quiescence
/// request. A true result means the controller adopted this entry; do not execute it again.
pub(crate) fn bkl_acquire_for_user_entry(mut entry: Option<UserEntrySnapshot>) -> bool {
    // IF remains clear throughout admission and mailbox waits. Quiescence may adopt
    // a user TCB, but never migrates this kernel continuation or returns to user mode.
    let cpu = AcquisitionCpu::sample(crate::arch::get_cpu_id, MAX_CPUS);
    let mut adopted = false;
    #[cfg(all(target_arch = "x86_64", feature = "spec"))]
    observe_waiting_entry(cpu, &entry);
    #[cfg(target_arch = "x86_64")]
    service_retirement_shootdown_for_cpu(cpu);
    adopted |= service_quiescence(cpu, &mut entry);
    let me = cpu.owner();
    // A nested acquire cannot mint a second exclusive KernelState borrower.
    assert_ne!(BKL.holder(), me, "nested BKL ownership");
    loop {
        match BKL.try_acquire(me) {
            true => {
                #[cfg(all(target_arch = "x86_64", feature = "spec"))]
                {
                    BKL_WAITERS.fetch_and(!(1 << cpu.id()), Ordering::Release);
                    WAITING_ENTRY_KIND[cpu.index()].store(0, Ordering::Release);
                }
                return adopted;
            }
            false => {
                #[cfg(all(target_arch = "x86_64", feature = "spec"))]
                BKL_WAITERS.fetch_or(1 << cpu.id(), Ordering::Release);
                while BKL.holder() != 0 {
                    // IF is clear here, so a retirement IPI cannot run its ISR. Service its
                    // independent mailbox without borrowing scheduler state or acquiring BKL.
                    #[cfg(target_arch = "x86_64")]
                    service_retirement_shootdown_for_cpu(cpu);
                    adopted |= service_quiescence(cpu, &mut entry);
                    core::hint::spin_loop();
                }
            }
        }
    }
}

/// Release the BKL only if the calling CPU owns it. A failed ownership
/// check preserves the current holder and fails before another CPU can
/// acquire a lock whose protected state is still being used.
pub fn bkl_release() {
    BKL.release(crate::arch::get_cpu_id() + 1).expect("BKL release ownership");
}

/// Read-only accessor for specs. Returns 0 if free, otherwise
/// `cpu_id + 1` of the holder.
pub fn bkl_holder() -> u32 {
    BKL.holder()
}

// ---------------------------------------------------------------------------
// Per-CPU NodeState storage (Phase 28d).
//
// `signal_ipi` / `handle_ipis` (above) operate on `&mut PerCpu<NodeState>`.
// We need a single instance the kernel can borrow under BKL. Wrapped in
// `UnsafeCell` like `KERNEL` because Rust's borrow rules don't model
// "BKL-serialized exclusive access" — the BKL takes the role of `&mut`.
// ---------------------------------------------------------------------------

/// A `PerCpu<NodeState>` where every entry is initialised to
/// `NodeState::default()`. Read/written under BKL.
struct IpiNodes(core::cell::UnsafeCell<PerCpu<NodeState>>);

/// SAFETY: BKL serializes all access — the `UnsafeCell` rule of "no
/// other reference exists when you have `&mut`" is enforced by the
/// kernel structure (every entry into `nodes_mut()` happens with BKL
/// held).
unsafe impl Sync for IpiNodes {}

const NODE_INIT: NodeState = NodeState {
    current: None,
    idle: None,
    pending_ipis: 0,
    ipi_cause: [None; MAX_CPUS],
};

static IPI_NODES: IpiNodes = IpiNodes(core::cell::UnsafeCell::new(PerCpu {
    entries: [NODE_INIT; MAX_CPUS],
}));

/// Borrow the per-CPU node array mutably. Caller must hold the BKL.
pub fn nodes_mut() -> &'static mut PerCpu<NodeState> {
    unsafe { &mut *IPI_NODES.0.get() }
}

/// Read-only accessor used by atomic counters (e.g. spec polls).
pub fn node(cpu: u32) -> &'static NodeState {
    unsafe { &(*IPI_NODES.0.get()).entries[cpu as usize] }
}

// ---------------------------------------------------------------------------
// Send + observe an IPI by CPU id.
//
// `send_ipi(target_cpu, kind)`:
//   1. registers the cause in `IPI_NODES[target_cpu]` under the
//      caller's CPU bit,
//   2. writes the LAPIC ICR to fan vector `IPI_VECTOR` to the target.
// ---------------------------------------------------------------------------

/// IDT vector reserved for cross-CPU reschedule + IPI dispatch.
/// Must not collide with PIC vectors (0x20..0x2F), LAPIC timer
/// (0xEF), or spurious (0xFF).
pub const IPI_VECTOR: u8 = 0x40;

/// Send an IPI from the current CPU to `target_cpu`. Caller must
/// hold the BKL — we mutate the target's NodeState under the
/// assumption that no other CPU's send/handle is racing.
pub fn send_ipi(target_cpu: u32, kind: IpiKind) {
    let from = crate::arch::get_cpu_id();
    if from == target_cpu {
        return; // self-IPI is a no-op (matches signal_ipi semantics).
    }
    signal_ipi(nodes_mut(), from, target_cpu, kind);
    // Each boot path assigns dense logical CPU IDs matching the target IDs
    // used by its interrupt controller.
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::lapic::send_ipi(target_cpu as u8, IPI_VECTOR);
    #[cfg(target_arch = "aarch64")]
    crate::arch::aarch64::gic::send_sgi(target_cpu, crate::arch::aarch64::interrupts::IPI_IRQ);
}

/// Counter bumped by the IPI ISR for spec observability. Each ISR
/// invocation increments by 1 so the BSP can spin on this from
/// outside the BKL to confirm the AP processed the IPI.
pub static IPI_HANDLED_COUNT: AtomicU32 = AtomicU32::new(0);

/// Phase 28h — per-CPU SYSCALL count. Bumped by the dispatcher
/// after BKL acquire, indexed by `arch::get_cpu_id()`. The SMP
/// demo polls AP1's slot to confirm a thread is actually running
/// + syscalling there. Hand-listed because `AtomicU32` isn't `Copy`
/// (so `[AtomicU32::new(0); MAX_CPUS]` won't compile).
pub static SYSCALL_COUNT_PER_CPU: [AtomicU32; MAX_CPUS] = [
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
    AtomicU32::new(0),
];
const _: () = assert!(
    MAX_CPUS == 4,
    "SYSCALL_COUNT_PER_CPU is hand-listed for MAX_CPUS=4; bump it if you raise the cap",
);

/// Send a `Reschedule` IPI to `target_cpu`. Convenience wrapper
/// around `send_ipi` for the common case. Caller holds BKL.
pub fn kick_cpu(target_cpu: u32) {
    send_ipi(target_cpu, IpiKind::Reschedule);
}

// ---------------------------------------------------------------------------
// Remote execution quiescence is implemented below without releasing BKL.
// ---------------------------------------------------------------------------

/// Per-core "went idle since last dispatch" flag. Set just before a
/// core HLTs in an idle loop; checked + cleared when it next dispatches
/// a thread. While a core is idle, `shootdown_tlb` skips it (current ==
/// None), so its TLB can hold stale translations once another core
/// mutates the shared page tables. The idle core therefore must reload
/// CR3 (full TLB flush) on its NEXT dispatch — but ONLY then, not on
/// every dispatch: flushing on every context switch makes the yield-
/// stress test (MULTICORE0004) crawl under TCG (a full TLB flush per
/// re-dispatch on every core). This flag scopes the flush to exactly
/// the idle→running transition that needs it (MULTICORE0002). Hand-
/// listed because `AtomicBool` isn't `Copy`.
pub static WENT_IDLE: [AtomicBool; MAX_CPUS] = [
    AtomicBool::new(true),
    AtomicBool::new(true),
    AtomicBool::new(true),
    AtomicBool::new(true),
];

/// Mark the calling core as having gone idle (call right before HLT in
/// an idle loop).
#[inline]
pub fn mark_went_idle() {
    WENT_IDLE[crate::arch::get_cpu_id() as usize].store(true, Ordering::Release);
}

/// Check-and-clear the calling core's went-idle flag. Returns true if
/// the core had gone idle since its last dispatch (so the caller should
/// flush the TLB by reloading CR3).
#[inline]
pub fn take_went_idle() -> bool {
    WENT_IDLE[crate::arch::get_cpu_id() as usize].swap(false, Ordering::AcqRel)
}

include!("smp/quiescence.rs");

/// Fan a TLB-shootdown for `vaddr` to every CPU other than the
/// caller. Used by vspace ops (Frame::Unmap, etc.) after they
/// clear a PTE locally; remote CPUs need to invalidate their
/// cached translations. Caller holds BKL.
#[cfg(target_arch = "x86_64")]
pub fn shootdown_tlb(vaddr: u64) {
    let me = crate::arch::get_cpu_id();
    let n_cores = crate::simpleboot::get_num_cores() as u32;
    for cpu in 0..n_cores.min(MAX_CPUS as u32) {
        if cpu == me {
            continue;
        }
        // Only a CPU actively running a user thread can hold the stale
        // mapping in its TLB. An idle CPU (current == None) reloads CR3
        // — which flushes the TLB — when it's next handed a thread, so
        // a shootdown IPI to it is pure waste. Skipping idle cores
        // matters a lot under single-threaded TCG: a single-CPU
        // workload that unmaps frequently (DOMAINS' per-test helper
        // teardown) would otherwise wake the 3 idle APs on every unmap,
        // and they burn emulator cycles spinning on the BKL.
        let running = unsafe {
            let scheduler = &crate::kernel::KERNEL.get().scheduler;
            scheduler.current_for_cpu(cpu).is_some() || scheduler.active_user_for_cpu(cpu).is_some()
        };
        if !running {
            continue;
        }
        send_ipi(cpu, IpiKind::InvalidateTlb { vaddr });
    }
}

/// Flush every cached translation belonging to one vspace after an
/// intermediate paging structure is detached. Invalidating a single address
/// is insufficient because one PT/PD/PDPT covers an entire range.
#[cfg(target_arch = "x86_64")]
pub fn shootdown_vspace(pml4_paddr: u64) {
    let target = pml4_paddr & 0x000F_FFFF_FFFF_F000;
    let live = crate::arch::x86_64::paging::read_cr3() & 0x000F_FFFF_FFFF_F000;
    if live == target {
        unsafe {
            crate::smp::load_root(live);
        }
    }

    let me = crate::arch::get_cpu_id();
    let n_cores = crate::simpleboot::get_num_cores() as u32;
    for cpu in 0..n_cores.min(MAX_CPUS as u32) {
        if cpu == me {
            continue;
        }
        let running = unsafe {
            let scheduler = &crate::kernel::KERNEL.get().scheduler;
            scheduler.current_for_cpu(cpu).is_some() || scheduler.active_user_for_cpu(cpu).is_some()
        };
        if running {
            send_ipi(cpu, IpiKind::InvalidateVspace { pml4_paddr: target });
        }
    }
}

#[cfg(target_arch = "x86_64")]
struct RetirementMailbox {
    requested: AtomicBool,
    acknowledged: AtomicBool,
}

#[cfg(target_arch = "x86_64")]
impl RetirementMailbox {
    const EMPTY: Self = Self {
        requested: AtomicBool::new(false),
        acknowledged: AtomicBool::new(false),
    };

    fn publish(&self) {
        assert!(!self.requested.load(Ordering::Acquire));
        self.acknowledged.store(false, Ordering::Relaxed);
        self.requested.store(true, Ordering::Release);
    }

    fn claim(&self) -> bool {
        self.requested.swap(false, Ordering::Acquire)
    }

    fn acknowledge(&self) {
        self.acknowledged.store(true, Ordering::Release);
    }

    fn completed(&self) -> bool {
        self.acknowledged.load(Ordering::Acquire)
    }
}

#[cfg(target_arch = "x86_64")]
static RETIREMENT_MAILBOXES: [RetirementMailbox; MAX_CPUS] =
    [const { RetirementMailbox::EMPTY }; MAX_CPUS];
#[cfg(target_arch = "x86_64")]
static RETIREMENT_ACTIVE: AtomicBool = AtomicBool::new(false);
#[cfg(all(target_arch = "x86_64", feature = "spec"))]
static RETIREMENT_FLUSHES: [AtomicU32; MAX_CPUS] =
    [const { AtomicU32::new(0) }; MAX_CPUS];

#[cfg(all(target_arch = "x86_64", feature = "spec"))]
pub(crate) fn retirement_spec_snapshot() -> (u32, [u32; MAX_CPUS], bool) {
    (
        ONLINE_CPUS.load(Ordering::Acquire),
        core::array::from_fn(|cpu| RETIREMENT_FLUSHES[cpu].load(Ordering::Acquire)),
        RETIREMENT_ACTIVE.load(Ordering::Acquire),
    )
}

#[cfg(target_arch = "x86_64")]
fn flush_local_translations(cpu: AcquisitionCpu, flush: LocalFlush) {
    match flush {
        LocalFlush::Nothing => return,
        // Covers every size of page, and all paging-structure caches of the loaded root.
        LocalFlush::Page(vaddr) => unsafe {
            core::arch::asm!("invlpg [{}]", in(reg) vaddr, options(nostack, preserves_flags));
        },
        // The same root again, so the residency record stays exact.
        LocalFlush::User => unsafe {
            core::arch::asm!("mov {cr3}, cr3", "mov cr3, {cr3}", cr3 = out(reg) _,
                options(nostack, preserves_flags));
        },
        LocalFlush::Everything => return flush_retired_translations(cpu),
    }
    #[cfg(feature = "spec")]
    RETIREMENT_FLUSHES[cpu.index()].fetch_add(1, Ordering::Relaxed);
}

#[cfg(target_arch = "x86_64")]
fn flush_retired_translations(cpu: AcquisitionCpu) {
    #[cfg(not(feature = "spec"))]
    let _ = cpu;
    // Changing CR4.PGE invalidates translations for all PCIDs, including global entries. Both
    // writes preserve every other control bit, and work whether PGE was initially set or clear.
    unsafe {
        let cr4: u64;
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nostack, preserves_flags));
        core::arch::asm!(
            "mov cr4, {changed}",
            "mov cr4, {original}",
            changed = in(reg) cr4 ^ (1 << 7),
            original = in(reg) cr4,
            options(nostack, preserves_flags),
        );
    }
    #[cfg(feature = "spec")]
    RETIREMENT_FLUSHES[cpu.index()].fetch_add(1, Ordering::Relaxed);
}

/// Lock-independent retirement service. Called before an IPI tries BKL and while a kernel
/// entrant spins for BKL with IF clear. It never touches a TCB, scheduler, or shared IPI queue.
#[cfg(target_arch = "x86_64")]
pub(crate) fn service_retirement_shootdown() {
    let cpu = AcquisitionCpu::sample(crate::arch::get_cpu_id, MAX_CPUS);
    service_retirement_shootdown_for_cpu(cpu);
}

#[cfg(target_arch = "x86_64")]
fn service_retirement_shootdown_for_cpu(cpu: AcquisitionCpu) {
    let mailbox = &RETIREMENT_MAILBOXES[cpu.index()];
    if mailbox.claim() {
        flush_retired_translations(cpu);
        mailbox.acknowledge();
    }
}

#[cfg(target_arch = "x86_64")]
mod translation_residency;
#[cfg(target_arch = "x86_64")]
pub use translation_residency::load_root;
#[cfg(all(target_arch = "x86_64", feature = "spec"))]
pub use translation_residency::AssumeUserTranslations;
#[cfg(target_arch = "x86_64")]
use translation_residency::{LocalFlush, RetirementScope};

/// Synchronous translation retirement for root withdrawal, unmap, or mapping replacement. The caller
/// holds BKL, or is in the pre-user quiescent bootstrap/spec phase. It may hold a mutable TCB
/// borrow: no scheduler access occurs here. One batch must finish before another can begin.
#[cfg(target_arch = "x86_64")]
pub fn retire_vspace_translations(pml4_paddr: u64) {
    retire_translations(vspace_scope(pml4_paddr), None);
}

/// Retire the translation of one frame, of any size, that was mapped at `vaddr`. The paging
/// structures above it are unchanged. Otherwise as [`retire_vspace_translations`].
#[cfg(target_arch = "x86_64")]
pub fn retire_page_translation(pml4_paddr: u64, vaddr: u64) {
    retire_translations(vspace_scope(pml4_paddr), Some(vaddr));
}

#[cfg(target_arch = "x86_64")]
fn vspace_scope(pml4_paddr: u64) -> RetirementScope {
    assert!(pml4_paddr != 0 && pml4_paddr & 0xfff == 0);
    RetirementScope::for_root(pml4_paddr, crate::arch::x86_64::paging::kernel_root_cr3())
}

/// Retire all contexts after physical paging-table withdrawal, including when the recorded
/// root is no longer available. The same BKL/bootstrap and synchronous ACK contract applies.
#[cfg(target_arch = "x86_64")]
pub fn retire_all_translations() {
    retire_translations(RetirementScope::AnyUserRoot, None);
}

/// Flush locally what this CPU may hold, then wait for every other CPU that may cache a covered
/// user translation.
/// A CPU parked on the kernel root caches none and is not interrupted. Returns the targets.
#[cfg(target_arch = "x86_64")]
fn retire_translations(scope: RetirementScope, page: Option<u64>) -> u32 {
    assert!(!RETIREMENT_ACTIVE.swap(true, Ordering::AcqRel),
        "reentrant or concurrent translation retirement shootdown");
    let me = AcquisitionCpu::sample(crate::arch::get_cpu_id, MAX_CPUS);
    // The snapshot fences the caller's page-table stores before sampling residency.
    let resident = translation_residency::snapshot_after_unmap();
    let targets = translation_residency::retirement_targets(
        ONLINE_CPUS.load(Ordering::Acquire), me.id(), &resident, scope);
    for cpu in 0..MAX_CPUS as u32 {
        if targets & (1 << cpu) != 0 {
            RETIREMENT_MAILBOXES[cpu as usize].publish();
            // Do not use send_ipi: its one pending cause per sender can overwrite another
            // request, and its NodeState storage belongs to the BKL-protected dispatcher.
            crate::arch::x86_64::lapic::send_ipi(cpu as u8, IPI_VECTOR);
        }
    }
    flush_local_translations(me, translation_residency::local_flush(
        resident[me.index()], scope, page));
    for cpu in 0..MAX_CPUS as u32 {
        if targets & (1 << cpu) != 0 {
            while !RETIREMENT_MAILBOXES[cpu as usize].completed() {
                core::hint::spin_loop();
            }
        }
    }
    // An AP published after the target snapshot has never executed user code. Its first
    // dispatch must acquire BKL, after this retirement and the catalog withdrawal complete.
    RETIREMENT_ACTIVE.store(false, Ordering::Release);
    targets
}

#[cfg(target_arch = "aarch64")]
pub fn shootdown_tlb(vaddr: u64) {
    let me = crate::arch::get_cpu_id();
    let n_cores = crate::simpleboot::get_num_cores() as u32;
    for cpu in 0..n_cores.min(MAX_CPUS as u32) {
        if cpu == me {
            continue;
        }
        let running = unsafe {
            let scheduler = &crate::kernel::KERNEL.get().scheduler;
            scheduler.current_for_cpu(cpu).is_some() || scheduler.active_user_for_cpu(cpu).is_some()
        };
        if running {
            send_ipi(cpu, IpiKind::InvalidateTlb { vaddr });
        }
    }
}

#[cfg(target_arch = "aarch64")]
pub fn shootdown_vspace(root_paddr: u64) {
    let me = crate::arch::get_cpu_id();
    let n_cores = crate::simpleboot::get_num_cores() as u32;
    for cpu in 0..n_cores.min(MAX_CPUS as u32) {
        if cpu == me {
            continue;
        }
        let running = unsafe {
            let scheduler = &crate::kernel::KERNEL.get().scheduler;
            scheduler.current_for_cpu(cpu).is_some() || scheduler.active_user_for_cpu(cpu).is_some()
        };
        if running {
            send_ipi(
                cpu,
                IpiKind::InvalidateVspace {
                    pml4_paddr: root_paddr,
                },
            );
        }
    }
}

/// Maximum CPUs we'll ever run on. Picked small so the per-CPU
/// arrays fit on the stack inside specs and on the BSS in the
/// production kernel without alloc().
pub const MAX_CPUS: usize = 4;

/// Per-CPU container. `T` is the per-CPU state type; `N` defaults to
/// `MAX_CPUS`. Indexed by 0-based CPU number.
#[derive(Copy, Clone, Debug)]
pub struct PerCpu<T, const N: usize = MAX_CPUS> {
    pub entries: [T; N],
}

impl<T: Copy + Default, const N: usize> Default for PerCpu<T, N> {
    fn default() -> Self {
        Self {
            entries: [T::default(); N],
        }
    }
}

impl<T, const N: usize> PerCpu<T, N> {
    pub const fn new(initial: [T; N]) -> Self {
        Self { entries: initial }
    }

    pub fn get(&self, cpu: u32) -> Option<&T> {
        self.entries.get(cpu as usize)
    }
    pub fn get_mut(&mut self, cpu: u32) -> Option<&mut T> {
        self.entries.get_mut(cpu as usize)
    }
}

// ---------------------------------------------------------------------------
// Per-CPU node state. Mirrors seL4's `nodeState` struct (the parts
// we already represent — current thread, idle thread, ready queues).
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug, Default)]
pub struct NodeState {
    /// The TCB currently running on this CPU.
    pub current: Option<TcbId>,
    /// The idle TCB (set once at boot).
    pub idle: Option<TcbId>,
    /// Pending IPI work — bitmap of CPUs that signalled us. Cleared
    /// on IPI handling.
    pub pending_ipis: u32,
    /// Per-CPU IPI cause table. Set by the remote CPU before
    /// signalling and cleared by us when handling.
    pub ipi_cause: [Option<IpiKind>; MAX_CPUS],
}

/// IPI variants. Mirrors seL4's `IpiRemoteCall_*` enum.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum IpiKind {
    /// Reschedule the target CPU (it should re-run choose_thread).
    Reschedule,
    /// Invalidate a TLB entry. The vaddr fits in a u64 — simplification
    /// for the spec; production carries an asid+range pair.
    InvalidateTlb { vaddr: u64 },
    /// Reload CR3 when the target CPU is running this address space.
    InvalidateVspace { pml4_paddr: u64 },
    /// Stop the target CPU (used during shutdown).
    Stop,
}

// ---------------------------------------------------------------------------
// IPI dispatch.
// ---------------------------------------------------------------------------

/// Mark that `from_cpu` wants `to_cpu` to handle `kind`. The actual
/// hardware send (writing the LAPIC ICR register) is the arch
/// driver's job; this routine handles the in-kernel bookkeeping.
pub fn signal_ipi(nodes: &mut PerCpu<NodeState>, from_cpu: u32, to_cpu: u32, kind: IpiKind) {
    if from_cpu == to_cpu {
        // self-IPI is meaningless; let the caller catch this.
        return;
    }
    if let Some(target) = nodes.get_mut(to_cpu) {
        target.pending_ipis |= 1u32 << from_cpu;
        target.ipi_cause[from_cpu as usize] = Some(kind);
    }
}

/// Drain pending IPIs on `cpu` and apply them via `apply`. Returns
/// the number of IPIs dispatched.
pub fn handle_ipis<F: FnMut(u32, IpiKind)>(
    nodes: &mut PerCpu<NodeState>,
    cpu: u32,
    mut apply: F,
) -> u32 {
    let node = match nodes.get_mut(cpu) {
        Some(n) => n,
        None => return 0,
    };
    let pending = node.pending_ipis;
    node.pending_ipis = 0;
    let mut count = 0;
    for from in 0..MAX_CPUS as u32 {
        if (pending & (1u32 << from)) == 0 {
            continue;
        }
        if let Some(kind) = node.ipi_cause[from as usize].take() {
            apply(from, kind);
            count += 1;
        }
    }
    count
}

// ---------------------------------------------------------------------------
// Specs
// ---------------------------------------------------------------------------

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_smp() {
        arch::log("Running SMP tests...\n");
        #[cfg(target_arch = "x86_64")]
        boot_processor_apic_ids_require_started_dense_topology();
        #[cfg(target_arch = "x86_64")]
        every_cpu_enables_no_execute_before_kernel_mappings();
        per_cpu_indexes_correctly();
        signal_then_handle_round_trip();
        multiple_signals_coalesce_into_pending_mask();
        self_ipi_is_a_no_op();
        all_aps_came_up();
        bkl_acquire_release_round_trip();
        cross_cpu_ipi_delivers_and_runs_isr();
        ap_picks_thread_off_its_queue_via_reschedule();
        #[cfg(target_arch = "x86_64")]
        {
            translation_residency::spec::run();
            retirement_mailbox_acknowledges_real_flushes();
            shootdown_fans_invalidate_tlb_to_aps();
            ap_dispatches_user_thread_end_to_end();
            if crate::simpleboot::get_num_cores() >= 2 {
                crate::arch::x86_64::usermode::code32_threads_keep_mode_and_teb();
            }
        }
        arch::log("SMP tests completed\n");
    }

    /// The BSP's linear map uses NX leaves; an AP that reads it with EFER.NXE clear takes a
    /// reserved-bit fault on the loader IDT (userspace-ntos#287).
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn every_cpu_enables_no_execute_before_kernel_mappings() {
        let started = (1u32 << crate::simpleboot::get_num_cores()) - 1;
        assert_eq!(crate::arch::x86_64::cpu::entry_no_execute_mask(), started,
            "every started CPU must set EFER.NXE at entry");
        arch::log("  every CPU sets EFER.NXE before touching NX kernel mappings\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn boot_processor_apic_ids_require_started_dense_topology() {
        assert_eq!(validated_boot_apic_ids(4, 0b1111), Some([0, 1, 2, 3]));
        assert_eq!(validated_boot_apic_ids(1, 0b0001), Some([0, 0, 0, 0]));
        assert_eq!(validated_boot_apic_ids(4, 0b1011), None, "sparse started APIC IDs cannot index the current scheduler");
        assert_eq!(validated_boot_apic_ids(3, 0b1111), None, "Simpleboot count must match started CPUs");
        assert_eq!(validated_boot_apic_ids(0, 0), None);
        assert_eq!(validated_boot_apic_ids(5, 0b1111), None);
        arch::log("  validated started APIC IDs match dense scheduler indices\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn retirement_mailbox_acknowledges_real_flushes() {
        let mailbox = RetirementMailbox::EMPTY;
        assert!(!mailbox.claim());
        mailbox.publish();
        assert!(!mailbox.completed());
        assert!(mailbox.claim());
        assert!(!mailbox.claim());
        assert!(!mailbox.completed(), "claiming work is not completing it");
        mailbox.acknowledge();
        assert!(mailbox.completed());
        mailbox.publish();
        assert!(!mailbox.completed(), "a previous ACK cannot complete a new request");
        assert!(mailbox.claim());
        mailbox.acknowledge();

        let guard = crate::spec::KernelGuard::acquire();
        let online = ONLINE_CPUS.load(Ordering::Acquire);
        let me = crate::arch::get_cpu_id();
        let targets = online & !(1 << me);
        let flushes = || -> [u32; MAX_CPUS] {
            core::array::from_fn(|cpu| RETIREMENT_FLUSHES[cpu].load(Ordering::Acquire))
        };
        // The physical values are only identities: retirement invalidates all translations and
        // never dereferences these addresses.
        let (vspace, other) = (0x1000, 0x2000);
        for cpu in 0..MAX_CPUS {
            if targets & (1 << cpu) != 0 {
                assert_eq!(translation_residency::resident(cpu), translation_residency::NO_USER_ROOT,
                    "a halted AP is parked on the kernel root");
            }
        }
        let before = flushes();
        assert_eq!(retire_translations(RetirementScope::AnyUserRoot, None), 0,
            "CPUs halted on the kernel root are not interrupted");
        for cpu in 0..MAX_CPUS {
            if targets & (1 << cpu) != 0 {
                assert_eq!(flushes()[cpu], before[cpu]);
                // As if each AP had just run this VSpace and still has it in CR3.
                translation_residency::set_resident_for_spec(cpu, vspace);
            }
        }
        // Both requests must receive real remote flush ACKs.
        assert_eq!(retire_translations(RetirementScope::Root(vspace), None), targets);
        while BKL_WAITERS.load(Ordering::Acquire) & targets != targets {
            core::hint::spin_loop();
        }
        // APs are now waiting for our BKL with IF clear. This second request can complete only
        // through the lock-independent service in their acquisition loop, not their IPI ISR.
        retire_vspace_translations(vspace);
        assert_eq!(retire_translations(RetirementScope::Root(other), None), 0,
            "another VSpace's retirement skips CPUs that hold only this one");
        for cpu in 0..MAX_CPUS {
            if online & (1 << cpu) != 0 {
                // This CPU runs on the kernel root and holds nothing of either VSpace.
                let local = if cpu as u32 == me { 0 } else { 2 };
                assert_eq!(flushes()[cpu], before[cpu] + local);
            }
            if targets & (1 << cpu) != 0 {
                // Their CR3 remains the kernel root; the residency was synthetic.
                translation_residency::set_resident_for_spec(cpu, translation_residency::NO_USER_ROOT);
            }
        }
        assert!(!RETIREMENT_ACTIVE.load(Ordering::Acquire));
        drop(guard);
        arch::log("  retirement shootdown awaits local/remote flushes including IF-clear BKL waiters\n");
    }

    /// Phase 28h — the SMP capstone. BSP launches a ping thread pinned
    /// to CPU 1, kicks AP1, and polls `SYSCALL_COUNT_PER_CPU[1]` to
    /// confirm the thread actually ran (each `SysYield` iteration
    /// bumps the counter from inside `rust_syscall_dispatch` on AP1).
    /// The assigned root is explicitly withdrawn after the thread is stopped.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn ap_dispatches_user_thread_end_to_end() {
        if crate::simpleboot::get_num_cores() < 2 {
            arch::log("  ✓ AP-dispatch test skipped (single CPU)\n");
            return;
        }

        let before = SYSCALL_COUNT_PER_CPU[1].load(Ordering::SeqCst);

        let (id, owners) = unsafe {
            bkl_acquire();
            let id = crate::arch::x86_64::usermode::launch_smp_ping_thread();
            bkl_release();
            id
        };

        // Wait for AP1 to dispatch + the ping thread to syscall a
        // healthy number of times. ~64 syscalls is plenty to prove
        // the cycle works without flaking on slow hosts.
        let target = before + 64;
        let mut spins = 0u64;
        loop {
            let now = SYSCALL_COUNT_PER_CPU[1].load(Ordering::SeqCst);
            if now >= target {
                arch::log("  ✓ AP1 dispatched user thread; ");
                arch::log("AP1 SYSCALL count climbed past 64\n");
                unsafe { retirement_reaches_cpu_running_vspace(id); }
                // Phase 43 — block the ping thread so it stops
                // chewing AP1 cycles once the spec is satisfied.
                // Otherwise it stays in a SysYield loop forever and
                // throttles the rest of the kernel via the BKL.
                unsafe {
                    quiescence_captures_waiting_syscall(id);
                    bkl_acquire();
                    let state = crate::kernel::KERNEL.get();
                    remote_tcb_stall(state, id);
                    state.scheduler.block(id, crate::tcb::ThreadStateType::Inactive);
                    crate::invocation::retire_tcb(state, id);
                    drop(owners);
                    bkl_release();
                }
                return;
            }
            spins += 1;
            if spins > 1_000_000_000 {
                panic!(
                    "AP1 syscall counter never advanced (got {}, want {})",
                    now - before,
                    64,
                );
            }
            core::hint::spin_loop();
        }
    }

    /// AP1 is executing the ping thread, so its CR3 holds the ping VSpace. Retiring that root
    /// must interrupt and flush AP1, and every other online CPU exactly when targeted.
    #[cfg(target_arch = "x86_64")]
    unsafe fn retirement_reaches_cpu_running_vspace(id: TcbId) {
        bkl_acquire();
        let state = crate::kernel::KERNEL.get();
        let root = state.scheduler.slab.get(id).vm_root_cr3();
        assert_eq!(state.scheduler.active_user_for_cpu(1), Some(id));
        assert_eq!(translation_residency::resident(1), root, "AP1 records the root it loaded");
        let me = crate::arch::get_cpu_id();
        let online = ONLINE_CPUS.load(Ordering::Acquire);
        let before: [u32; MAX_CPUS] =
            core::array::from_fn(|cpu| RETIREMENT_FLUSHES[cpu].load(Ordering::Acquire));
        let targets = retire_translations(RetirementScope::for_root(
            root, crate::arch::x86_64::paging::kernel_root_cr3()), None);
        assert_ne!(targets & 0b10, 0, "the CPU running the VSpace must be flushed");
        for cpu in 0..MAX_CPUS as u32 {
            if online & (1 << cpu) == 0 {
                continue;
            }
            let flushed = RETIREMENT_FLUSHES[cpu as usize].load(Ordering::Acquire)
                - before[cpu as usize];
            let expected = if cpu == me {
                (translation_residency::resident(me as usize) == root) as u32
            } else {
                (targets & (1 << cpu) != 0) as u32
            };
            assert_eq!(flushed, expected, "a CPU flushes exactly when it may hold the root");
        }
        bkl_release();
        arch::log("  retirement of a running VSpace flushes its CPU and skips the others\n");
    }

    #[cfg(target_arch = "x86_64")]
    unsafe fn quiescence_captures_waiting_syscall(id: TcbId) {
        // An IRQ may reach the lock first. Let that real event finish before
        // selecting an actual SYSCALL waiting with IF clear.
        for _ in 0..256 {
            bkl_acquire();
            let mut spins = 0;
            while BKL_WAITERS.load(Ordering::Acquire) & 2 == 0 && spins < 10_000_000 {
                spins += 1;
                core::hint::spin_loop();
            }
            if WAITING_ENTRY_KIND[1].load(Ordering::Acquire) != 1 {
                bkl_release();
                continue;
            }
            let state = crate::kernel::KERNEL.get();
            assert_eq!(state.scheduler.active_user_for_cpu(1), Some(id));
            let before = SYSCALL_COUNT_PER_CPU[1].load(Ordering::Acquire);
            let holder = bkl_holder();
            assert!(remote_tcb_stall(state, id));
            assert_eq!(bkl_holder(), holder, "quiescence must retain exclusive BKL ownership");
            assert_eq!(SYSCALL_COUNT_PER_CPU[1].load(Ordering::Acquire), before);
            let saved = state.scheduler.slab.get(id).user_context;
            assert_eq!(saved.r12, crate::arch::x86_64::usermode::PING_REGISTER_SENTINEL);
            assert_eq!(saved.rip, crate::arch::x86_64::usermode::PING_SYSCALL_PC);
            assert_eq!(saved.rcx, saved.rip + 2);
            assert!(state.scheduler.slab.get(id).use_iretq_resume);
            {
                let bytes = &state.scheduler.slab.get(id).fpu_state.0[160..168];
                assert_eq!(bytes, &crate::arch::x86_64::usermode::PING_REGISTER_SENTINEL.to_le_bytes());
                assert!(!crate::arch::x86_64::fpu_ctx::owner_is(1, id));
            }
            assert_eq!(state.scheduler.current_for_cpu(1), None);
            assert_eq!(state.scheduler.active_user_for_cpu(1), None);
            assert!(state.scheduler.slab.get(id).enqueued, "withdrawal retains runnable queue membership");
            assert!(!remote_tcb_stall(state, id));
            assert_eq!(state.scheduler.slab.get(id).user_context.rip, saved.rip);
            retire_vspace_translations(state.scheduler.slab.get(id).vm_root_cr3());
            kick_cpu(1);
            bkl_release();
            for _ in 0..100_000_000 {
                if SYSCALL_COUNT_PER_CPU[1].load(Ordering::Acquire) > before {
                    arch::log("  remote quiescence retained BKL and captured/replayed real IF-clear syscall + FPU\n");
                    return;
                }
                core::hint::spin_loop();
            }
            panic!("adopted syscall did not resume");
        }
        panic!("AP1 never reached an observable pre-BKL syscall entry");
    }

    /// Phase 28g — `shootdown_tlb(vaddr)` must fan an
    /// `InvalidateTlb` IPI to every CPU other than the caller. We
    /// fire one from BSP and watch each AP's IPI counter advance.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn shootdown_fans_invalidate_tlb_to_aps() {
        let n_cores = crate::simpleboot::get_num_cores() as u32;
        if n_cores < 2 {
            arch::log("  ✓ TLB-shootdown test skipped (single CPU)\n");
            return;
        }

        let before = IPI_HANDLED_COUNT.load(Ordering::SeqCst);
        let n_aps = n_cores - 1;

        bkl_acquire();
        // `shootdown_tlb` skips idle cores (current == None) since they
        // flush via CR3 reload when next scheduled. To exercise the
        // fan-out we mark every AP as "running" with a placeholder TCB
        // id (the InvalidateTlb handler only `invlpg`s the vaddr — it
        // never dereferences `current`), fire the shootdown, then
        // restore them to idle.
        {
            let s = unsafe { crate::kernel::KERNEL.get() };
            for ap in 1..n_cores.min(MAX_CPUS as u32) {
                s.scheduler
                    .set_current_for_cpu(ap, Some(crate::tcb::TcbId(0)));
            }
        }
        // Pick a vaddr that Simpleboot does NOT map (kernel half,
        // unused) so each AP's `invlpg` is a harmless no-op rather
        // than perturbing a live mapping.
        shootdown_tlb(0xFFFF_8000_DEAD_F000);
        {
            let s = unsafe { crate::kernel::KERNEL.get() };
            for ap in 1..n_cores.min(MAX_CPUS as u32) {
                s.scheduler.set_current_for_cpu(ap, None);
            }
        }
        bkl_release();

        // Each AP's ISR bumps the counter once per IPI it handles.
        // Wait for at least n_aps increments.
        let mut spins = 0u64;
        loop {
            let now = IPI_HANDLED_COUNT.load(Ordering::SeqCst);
            if now.saturating_sub(before) >= n_aps {
                break;
            }
            spins += 1;
            if spins > 100_000_000 {
                panic!(
                    "shootdown didn't reach all APs (got {} of {})",
                    now - before,
                    n_aps,
                );
            }
            core::hint::spin_loop();
        }
        arch::log("  ✓ shootdown_tlb fans InvalidateTlb to every other CPU\n");
    }

    /// Phase 28e — admit a TCB with `affinity = 1` (so it lands on
    /// AP1's queue), fire a Reschedule IPI to AP1, and poll until
    /// AP1's IPI handler runs `choose_thread` and assigns it as
    /// `nodes[1].current`. Verifies the per-CPU scheduler can be
    /// driven from another CPU end-to-end.
    #[inline(never)]
    fn ap_picks_thread_off_its_queue_via_reschedule() {
        if crate::simpleboot::get_num_cores() < 2 {
            arch::log("  ✓ AP-pick test skipped (single-CPU launch)\n");
            return;
        }

        // Admit a runnable TCB pinned to CPU 1.
        let admitted_id = unsafe {
            bkl_acquire();
            let s = crate::kernel::KERNEL.get();
            let mut t = crate::tcb::Tcb::default();
            t.priority = 200;
            t.state = crate::tcb::ThreadStateType::Running;
            t.affinity = 1;
            // MCS is_schedulable needs an SC for admit to enqueue;
            // placeholder index (never dereferenced) so AP1's
            // choose_thread picks it.
            t.sc = Some(0);
            let id = s.scheduler.admit(t);
            bkl_release();
            id
        };

        // Kick AP1.
        bkl_acquire();
        kick_cpu(1);
        bkl_release();

        // Poll AP1's `current` pointer. choose_thread re-enqueues
        // its pick at the tail, so the value remains visible.
        let mut spins = 0u64;
        loop {
            let cur = {
                let _guard = crate::spec::KernelGuard::acquire();
                unsafe { crate::kernel::KERNEL.get().scheduler.current_for_cpu(1) }
            };
            if cur == Some(admitted_id) {
                break;
            }
            spins += 1;
            if spins > 100_000_000 {
                panic!("AP1's choose_thread never produced the admitted TCB");
            }
            core::hint::spin_loop();
        }

        // Cleanup so subsequent specs aren't poisoned.
        unsafe {
            bkl_acquire();
            let s = crate::kernel::KERNEL.get();
            s.scheduler.set_current_for_cpu(1, None);
            // The thread is still enqueued on nodes[1].queues; reset
            // those queues fully to avoid dangling sched_next/_prev
            // links into the now-freed slot.
            s.scheduler.reset_queues();
            s.scheduler.slab.free(admitted_id);
            bkl_release();
        }

        arch::log("  ✓ AP picks thread off its queue via Reschedule IPI\n");
    }

    /// Phase 28d — fire an IPI from BSP (running this spec) to AP1
    /// and confirm AP1's ISR ran. AP1 is parked in its architectural idle
    /// instruction; the IPI
    /// wakes it, the ISR drains pending IPIs and bumps
    /// `IPI_HANDLED_COUNT`, then `iretq` back to `hlt`. We poll
    /// the counter from BSP outside the BKL.
    #[inline(never)]
    fn cross_cpu_ipi_delivers_and_runs_isr() {
        // Skip if running with -smp 1.
        if crate::simpleboot::get_num_cores() < 2 {
            arch::log("  ✓ IPI test skipped (single-CPU launch)\n");
            return;
        }

        let before = IPI_HANDLED_COUNT.load(Ordering::SeqCst);

        // Send Reschedule IPI to CPU 1 under BKL.
        bkl_acquire();
        send_ipi(1, IpiKind::Reschedule);
        bkl_release();

        // Wait for AP1's ISR to bump the counter. Tight bound;
        // typical QEMU IPI latency is < 100k spin iterations.
        let mut spins = 0u64;
        loop {
            if IPI_HANDLED_COUNT.load(Ordering::SeqCst) > before {
                break;
            }
            spins += 1;
            if spins > 100_000_000 {
                panic!("IPI_HANDLED_COUNT never advanced — AP1 ISR didn't run");
            }
            core::hint::spin_loop();
        }

        // After the ISR drains, AP1's pending bitmap is empty and
        // its cause slot for BSP (CPU 0) is cleared.
        let n = node(1);
        assert_eq!(
            n.pending_ipis & 1,
            0,
            "AP1's pending bit for BSP should be cleared"
        );
        assert!(
            n.ipi_cause[0].is_none(),
            "AP1's cause slot for BSP should be cleared"
        );
        arch::log("  ✓ BSP→AP1 Reschedule IPI delivered + handled\n");
    }

    /// Phase 28b — BKL primitive.
    /// Both acquisitions must establish this CPU's ownership. APs may acquire
    /// the lock whenever this CPU releases it.
    #[inline(never)]
    fn bkl_acquire_release_round_trip() {
        let me = crate::arch::get_cpu_id() + 1;
        let guard = crate::spec::KernelGuard::acquire();
        assert_eq!(bkl_holder(), me, "BKL should record this CPU's id+1");
        drop(guard);

        // A second cycle proves release actually frees the lock
        // (not just that we crashed and restarted).
        let guard = crate::spec::KernelGuard::acquire();
        assert_eq!(bkl_holder(), me, "BKL reacquisition must restore this CPU's ownership");
        drop(guard);
        arch::log("  ✓ BKL acquire/release round-trip\n");
    }

    /// Phase 28a — by the time the spec runner executes, the BSP has
    /// already barriered on `wait_for_aps`, so `APS_ALIVE` must equal
    /// `numcores - 1`. Confirms each AP completed its per-CPU init
    /// path and is parked in HLT.
    #[inline(never)]
    fn all_aps_came_up() {
        let total = crate::simpleboot::get_num_cores() as u32;
        let expected_aps = total.saturating_sub(1);
        assert_eq!(
            aps_alive(),
            expected_aps,
            "APS_ALIVE should equal numcores-1 once BSP is past barrier"
        );
        arch::log("  ✓ all APs reached the barrier\n");
    }

    #[inline(never)]
    fn per_cpu_indexes_correctly() {
        let mut nodes: PerCpu<NodeState> = PerCpu::default();
        nodes.get_mut(2).unwrap().current = Some(TcbId(7));
        assert_eq!(nodes.get(2).unwrap().current, Some(TcbId(7)));
        assert_eq!(nodes.get(0).unwrap().current, None);
        // Out-of-range CPU returns None.
        assert!(nodes.get(99).is_none());
        arch::log("  ✓ PerCpu indexes by CPU id\n");
    }

    #[inline(never)]
    fn signal_then_handle_round_trip() {
        let mut nodes: PerCpu<NodeState> = PerCpu::default();
        signal_ipi(&mut nodes, 0, 1, IpiKind::Reschedule);
        // CPU 1 sees a pending bit for CPU 0 and the cause set.
        let n = nodes.get(1).unwrap();
        assert_eq!(n.pending_ipis, 1u32 << 0);
        assert_eq!(n.ipi_cause[0], Some(IpiKind::Reschedule));

        // Drain on CPU 1.
        let mut seen: Option<(u32, IpiKind)> = None;
        let dispatched = handle_ipis(&mut nodes, 1, |from, kind| {
            seen = Some((from, kind));
        });
        assert_eq!(dispatched, 1);
        assert_eq!(seen, Some((0, IpiKind::Reschedule)));
        // After draining, the queue is clear.
        assert_eq!(nodes.get(1).unwrap().pending_ipis, 0);
        assert!(nodes.get(1).unwrap().ipi_cause[0].is_none());
        arch::log("  ✓ signal_ipi → handle_ipis round-trip\n");
    }

    #[inline(never)]
    fn multiple_signals_coalesce_into_pending_mask() {
        let mut nodes: PerCpu<NodeState> = PerCpu::default();
        signal_ipi(&mut nodes, 0, 3, IpiKind::Reschedule);
        signal_ipi(&mut nodes, 1, 3, IpiKind::InvalidateTlb { vaddr: 0x1000 });
        signal_ipi(&mut nodes, 2, 3, IpiKind::Stop);

        let n = nodes.get(3).unwrap();
        // Three sources set bits 0, 1, 2.
        assert_eq!(n.pending_ipis, 0b0111);

        let mut count = 0;
        handle_ipis(&mut nodes, 3, |_from, _kind| {
            count += 1;
        });
        assert_eq!(count, 3);
        arch::log("  ✓ pending mask coalesces multiple senders\n");
    }

    #[inline(never)]
    fn self_ipi_is_a_no_op() {
        let mut nodes: PerCpu<NodeState> = PerCpu::default();
        signal_ipi(&mut nodes, 1, 1, IpiKind::Reschedule);
        assert_eq!(nodes.get(1).unwrap().pending_ipis, 0);
        arch::log("  ✓ self-IPI ignored\n");
    }
}
