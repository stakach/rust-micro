//! Phase 11b — SYSCALL/SYSRET trap path.
//!
//! Sets up the four MSRs the SYSCALL instruction consults, plus a
//! `naked_asm` entry stub that saves the user register state, calls
//! the Rust dispatcher, and SYSRETs back. Triggering a SYSCALL from
//! kernel mode would force a ring-0 → ring-0 reload that doesn't
//! match the SYSRET semantics; real exercise of this path lands in
//! Phase 11c when we have a ring-3 thread to run.
//!
//! ABI for the stub (matches upstream seL4's x86_64 user-mode SYSCALL
//! convention — see seL4/src/arch/x86/64/traps.S `handle_fastsyscall`):
//!   rdx = syscall number
//!   rdi = capRegister (cap_ptr) / first arg
//!   rsi = msgInfoRegister
//!   r10, r8, r9, r15 = msg_regs[0..3]
//!   rcx (clobbered by SYSCALL) = saved user RIP
//!   r11 (clobbered by SYSCALL) = saved user RFLAGS
//!   rax = preserved across SYSCALL (Phase 38c-followup). Upstream
//!         libsel4 stubs don't list rax as a clobber; we honour that
//!         so optimized libsel4-built code can keep live values in
//!         rax across the syscall. Errors are signalled out of band
//!         via msginfo labels and faults, not via a rax sentinel.

use crate::arch::x86_64::gdt::KERNEL_CS;
use super::user_selectors::{USER32_CS, USER_CS, USER_DS};
pub(crate) use super::user_selectors::sanitize_user_rflags;
use crate::arch::x86_64::msr::*;

/// RAII guard that releases the BKL when dropped. Keeps every
/// kernel-entry function tidy: `let _bkl = BklGuard;` after the
/// `bkl_acquire()` call and the lock comes back automatically on
/// any return path (including panics that we'd want to abort
/// anyway).
struct BklGuard;

// Temporary, exact-record boot diagnostic. Remove after the Hook return is explained.
const HOOK_REDRIVE_EXIT_RECORD: &[u8] =
    b"[hook-redrive] stage/index/owner/entered/published/key/unowned=7/";
const HOOK_USER_RETURN_RECORD: &[u8] = b"[hook-user-return] print-record resumed";
static HOOK_DEBUG_TAIL_PROBE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);
static HOOK_DEBUG_USER_RIP: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static HOOK_DEBUG_SAME_RIP_COUNT: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static HOOK_DEBUG_RIP_CHANGES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

extern "C" fn trace_hook_syscall_tail() {
    if HOOK_DEBUG_TAIL_PROBE.swap(false, core::sync::atomic::Ordering::Relaxed) {
        crate::arch::log("[hook-debug-return] after-dispatch\n");
    }
}

fn hook_debug_number(mut value: u64) {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        digits[start] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 { break; }
    }
    if let Ok(number) = core::str::from_utf8(&digits[start..]) {
        crate::arch::log(number);
    }
}

fn trace_idle_watch(s: &crate::kernel::KernelState, snapshot: crate::scheduler::IdleWatchSnapshot) {
    crate::arch::log("[idle-watch] target/reply/selected/entered/blocked/last-block/state/sched/enq/prio/sc/active-sc/hold/aff/dom/cpu/current/curdom/qtop=");
    for (index, value) in [
        u64::from(snapshot.target.0), snapshot.reply, snapshot.selected, snapshot.entered,
        snapshot.blocked,
        snapshot.last_block, snapshot.state as u64, u64::from(snapshot.schedulable),
        u64::from(snapshot.enqueued), u64::from(snapshot.priority),
        snapshot.sc.map_or(u64::MAX, u64::from),
        snapshot.active_sc.map_or(u64::MAX, u64::from), snapshot.execution_hold,
        u64::from(snapshot.affinity), u64::from(snapshot.domain), u64::from(snapshot.cpu),
        snapshot.current.map_or(u64::MAX, |id| u64::from(id.0)),
        u64::from(snapshot.current_domain), snapshot.queue_top.map_or(u64::MAX, u64::from),
    ].into_iter().enumerate() {
        if index != 0 { crate::arch::log("/"); }
        hook_debug_number(value);
    }
    crate::arch::log("\n");
    if snapshot.state == crate::tcb::ThreadStateType::BlockedOnReply {
        // An admitted Call blocked this exact provider after the root's pre-idle
        // snapshot. Observe its reciprocal receiver without changing selection.
        let call = crate::invocation::debug_call_reply(s, snapshot.target);
        let receiver = if call[2] <= u16::MAX as u64 {
            s.scheduler.slab.try_get(crate::tcb::TcbId(call[2] as u16))
        } else {
            None
        };
        let receiver_state = receiver.map_or([u64::MAX; 4], |tcb| [
            u64::from(tcb.is_schedulable()), u64::from(tcb.enqueued),
            tcb.sc.map_or(u64::MAX, u64::from),
            tcb.active_sc.map_or(u64::MAX, u64::from),
        ]);
        crate::arch::log("[idle-watch-reply] target/reply/kind/index/receiver/cspace/state/sched/enq/sc/active-sc=");
        for (index, value) in [
            u64::from(snapshot.target.0), snapshot.reply,
            call[0], call[1], call[2], call[3], call[4],
            receiver_state[0], receiver_state[1], receiver_state[2], receiver_state[3],
        ].into_iter().enumerate() {
            if index != 0 { crate::arch::log("/"); }
            hook_debug_number(value);
        }
        crate::arch::log("\n");
    }
}

fn trace_hook_debug_return(stage: &'static str, invoker: Option<crate::tcb::TcbId>) {
    use crate::kernel::KERNEL;
    let s = unsafe { KERNEL.get() };
    crate::arch::log("[hook-debug-return] ");
    crate::arch::log(stage);
    crate::arch::log(" invoker=");
    hook_debug_number(invoker.map_or(u64::MAX, |id| u64::from(id.0)));
    crate::arch::log(" current=");
    hook_debug_number(s.scheduler.current().map_or(u64::MAX, |id| u64::from(id.0)));
    if let Some(id) = invoker.and_then(|id| s.scheduler.slab.try_get(id).map(|_| id)) {
        let tcb = s.scheduler.slab.get(id);
        crate::arch::log(" hold/sc/active/donated/state/sched=");
        hook_debug_number(tcb.execution_hold);
        crate::arch::log("/");
        hook_debug_number(tcb.sc.map_or(u64::MAX, u64::from));
        crate::arch::log("/");
        hook_debug_number(tcb.active_sc.map_or(u64::MAX, u64::from));
        crate::arch::log("/");
        hook_debug_number(tcb.donated_sc.map_or(u64::MAX, u64::from));
        crate::arch::log("/");
        hook_debug_number(tcb.state as u64);
        crate::arch::log("/");
        hook_debug_number(u64::from(tcb.is_schedulable()));
        crate::arch::log(" enqueued/affinity/domain/qtop=");
        hook_debug_number(u64::from(tcb.enqueued));
        crate::arch::log("/");
        hook_debug_number(u64::from(tcb.affinity));
        crate::arch::log("/");
        hook_debug_number(u64::from(tcb.domain));
        crate::arch::log("/");
        let cpu = crate::arch::get_cpu_id() as usize;
        hook_debug_number(s.scheduler.nodes[cpu].queues[s.scheduler.cur_domain as usize]
            .peek_highest().map_or(u64::MAX, u64::from));
    }
    crate::arch::log("\n");
}

fn trace_hook_user_return_slot(invoker: crate::tcb::TcbId, rsp: u64) {
    let values = (|| {
        let s = unsafe { crate::kernel::KERNEL.get() };
        let tcb = s.scheduler.slab.try_get(invoker)?;
        let root = match tcb.vspace_root() {
            crate::cap::Cap::PML4 { ptr, .. } => ptr.addr(),
            _ => return None,
        };
        let read_word = |offset: u64| {
            let address = rsp.checked_add(offset)?;
            let read_entry = |table: u64, index: usize| unsafe {
                Some(core::ptr::read_volatile(
                    (crate::arch::phys_to_virt(table) as *const u64).add(index),
                ))
            };
            let (physical, available) =
                crate::debug_record::translate_x86_user(root, address, read_entry)?;
            if available < core::mem::size_of::<u64>() as u64 { return None; }
            Some(unsafe {
                core::ptr::read_unaligned(crate::arch::phys_to_virt(physical) as *const u64)
            })
        };
        // This exact image's nested input runner pushes three registers and
        // its enclosing File runner pushes five words. Their caller returns
        // follow the redrive return at offsets 248 and 296 respectively.
        // The shared receiver's exact image frame allocates 0x4b98 bytes
        // after six pushes. The later slots unwind its ordinary pump loop and
        // the three possible callers of that loop in this exact artifact.
        Some((read_word(24), read_word(88), read_word(216), read_word(248),
            read_word(296), read_word(0x4cf8), read_word(0x4d60),
            read_word(0x4d78), read_word(0x9638), read_word(0xdc08),
            read_word(0xf698), read_word(0xfa88), read_word(0xfaf8),
            read_word(0xfb18), read_word(0x12828), read_word(0x154a8)))
    })();
    crate::arch::log("[hook-user-stack] rsp/record-return/line-return/redrive-return/parent-return/file-runner-return/receive-return/seh-parent/ordinary-parent/loop-parent/autonomous-parent/continue-parent/enter-parent/inner-parent/pump-parent/scheduler-parent/callback-parent=");
    hook_debug_number(rsp);
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.0).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.1).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.2).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.3).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.4).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.5).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.6).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.7).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.8).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.9).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.10).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.11).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.12).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.13).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.14).unwrap_or(u64::MAX));
    crate::arch::log("/");
    hook_debug_number(values.and_then(|pair| pair.15).unwrap_or(u64::MAX));
    crate::arch::log("\n");
}

pub(crate) fn trace_hook_user_timer(
    from_user: bool, interrupted: Option<crate::tcb::TcbId>, rip: u64,
) {
    use core::sync::atomic::Ordering::Relaxed;
    if crate::arch::get_cpu_id() != 0 || !from_user
        || interrupted != Some(crate::tcb::TcbId(1))
    {
        return;
    }
    let previous = HOOK_DEBUG_USER_RIP.load(Relaxed);
    if previous == 0 { return; }
    if previous == rip {
        let count = HOOK_DEBUG_SAME_RIP_COUNT.fetch_add(1, Relaxed) + 1;
        if matches!(count, 1 | 10 | 100 | 1_000 | 10_000) {
            crate::arch::log("[hook-user-rip] same/rip=");
            hook_debug_number(count);
            crate::arch::log("/");
            hook_debug_number(rip);
            crate::arch::log("\n");
        }
    } else {
        let changes = HOOK_DEBUG_RIP_CHANGES.fetch_add(1, Relaxed) + 1;
        if changes > 12 {
            HOOK_DEBUG_USER_RIP.store(0, Relaxed);
            return;
        }
        crate::arch::log("[hook-user-rip] change/old/new=");
        hook_debug_number(changes);
        crate::arch::log("/");
        hook_debug_number(previous);
        crate::arch::log("/");
        hook_debug_number(rip);
        crate::arch::log("\n");
        HOOK_DEBUG_SAME_RIP_COUNT.store(0, Relaxed);
        HOOK_DEBUG_USER_RIP.store(rip, Relaxed);
    }
}

impl Drop for BklGuard {
    fn drop(&mut self) {
        crate::smp::bkl_release();
    }
}

/// Bits to clear in RFLAGS on SYSCALL entry. The kernel always
/// wants IF=0 (interrupts off), DF=0 (string-op direction), and
/// the trap/AC flags zero. We OR all of them into one mask:
///   IF=bit 9, DF=bit 10, TF=bit 8, AC=bit 18.
const FMASK_VALUE: u64 = (1 << 9) | (1 << 10) | (1 << 8) | (1 << 18);

/// userspace-ntos hybrid transport: hosted Windows threads normally
/// turn every raw `syscall` into an UnknownSyscall NT fault, but our
/// replacement ntdll issues one explicit seL4 `Call` envelope for
/// Nt/Zw: cap slot CT_FAULT (6), msginfo label "NT" (0x4E54), and a
/// complete bounded argument vector.
const HOSTED_NT_NATIVE_CALL_CAP: u64 = 6;
const HOSTED_NT_NATIVE_CALL_LABEL: u64 = 0x4E54;
const HOSTED_NT_NATIVE_CALL_MIN_WORDS: u64 = 2;
const MSGINFO_LENGTH_MASK: u64 = 0x7f;
const MSGINFO_CAP_FIELDS_MASK: u64 = 0xf80;
#[inline]
const fn is_hosted_nt_native_call_msginfo(msginfo: u64) -> bool {
    let length = msginfo & MSGINFO_LENGTH_MASK;
    msginfo >> 12 == HOSTED_NT_NATIVE_CALL_LABEL
        && msginfo & MSGINFO_CAP_FIELDS_MASK == 0
        && length >= HOSTED_NT_NATIVE_CALL_MIN_WORDS
        && length <= crate::types::seL4_MsgMaxLength as u64
}

fn syscall_may_consume_direct_handoff(
    syscall: crate::syscalls::Syscall,
    reply_register: u64,
    msginfo: u64,
) -> bool {
    use crate::syscalls::Syscall;

    matches!(
        syscall,
        Syscall::SysReplyRecv | Syscall::SysNBSendRecv | Syscall::SysNBSendWait
    ) || (matches!(syscall, Syscall::SysCall)
        && (reply_register == crate::invocation::REPLY_HANDOFF_MAGIC
            || msginfo == (crate::syscalls::InvocationLabel::TCBYieldTo as u64) << 12))
}

fn syscall_prefers_entry_invoker_return(
    syscall: crate::syscalls::Syscall,
    reply_register: u64,
) -> bool {
    use crate::syscalls::Syscall;

    if matches!(syscall, Syscall::SysCall)
        && reply_register == crate::invocation::REPLY_HANDOFF_MAGIC
    {
        return false;
    }

    matches!(
        syscall,
        Syscall::SysCall
            | Syscall::SysDebugPutChar
            | Syscall::SysDebugWrite
            | Syscall::SysDebugDumpScheduler
            | Syscall::SysDebugHalt
            | Syscall::SysDebugCapIdentify
            | Syscall::SysDebugSnapshot
            | Syscall::SysDebugNameThread
            | Syscall::SysDebugSendIPI
            | Syscall::SysX86DangerousWRMSR
            | Syscall::SysX86DangerousRDMSR
            | Syscall::SysSetTLSBase
    )
}

fn syscall_debug_return_is_transparent(syscall: crate::syscalls::Syscall) -> bool {
    use crate::syscalls::Syscall;

    matches!(
        syscall,
        Syscall::SysDebugPutChar
            | Syscall::SysDebugWrite
            | Syscall::SysDebugDumpScheduler
            | Syscall::SysDebugHalt
            | Syscall::SysDebugCapIdentify
            | Syscall::SysDebugSnapshot
            | Syscall::SysDebugNameThread
            | Syscall::SysDebugSendIPI
    )
}

fn completed_receive_for_invoker(
    syscall: crate::syscalls::Syscall,
    next: crate::tcb::TcbId,
    current: Option<crate::tcb::TcbId>,
    invoker: Option<crate::tcb::TcbId>,
    syscall_succeeded: bool,
) -> bool {
    use crate::syscalls::Syscall;

    syscall_succeeded
        && matches!(
            syscall,
            Syscall::SysRecv
                | Syscall::SysNBRecv
                | Syscall::SysReplyRecv
                | Syscall::SysNBSendRecv
                | Syscall::SysNBSendWait
                | Syscall::SysWait
                | Syscall::SysNBWait,
        )
        && Some(next) == current
        && Some(next) == invoker
}

const CR3_PADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

#[derive(Copy, Clone)]
struct LiveUserThreadIdentity {
    cr3: u64,
    fs_base: u64,
    gs_base: u64,
    cpu: u32,
}

fn live_user_thread_identity() -> LiveUserThreadIdentity {
    LiveUserThreadIdentity {
        cr3: super::paging::read_cr3() & CR3_PADDR_MASK,
        fs_base: unsafe { rdmsr(IA32_FS_BASE) },
        // After SYSCALL entry's swapgs, IA32_KERNEL_GS_BASE holds the
        // userspace GS base that the exit path installed for this thread.
        gs_base: unsafe { rdmsr(IA32_KERNEL_GS_BASE) },
        cpu: crate::arch::get_cpu_id(),
    }
}

fn tcb_matches_live_user_thread(tcb: &crate::tcb::Tcb, identity: LiveUserThreadIdentity) -> bool {
    tcb.has_current_vspace()
        && tcb.vm_root_cr3() == identity.cr3
        && tcb.cpu_context.fs_base == identity.fs_base
        && tcb.cpu_context.gs_base == identity.gs_base
        && tcb.affinity == identity.cpu
        && !matches!(
            tcb.state,
            crate::tcb::ThreadStateType::Inactive | crate::tcb::ThreadStateType::Idle
        )
}

fn resolve_live_user_thread_in(
    scheduler: &crate::scheduler::Scheduler,
    identity: LiveUserThreadIdentity,
) -> Option<crate::tcb::TcbId> {
    let matches = |id| {
        scheduler
            .slab
            .try_get(id)
            .is_some_and(|tcb| tcb_matches_live_user_thread(tcb, identity))
    };

    if let Some(active) = scheduler.active_user().filter(|&id| matches(id)) {
        return Some(active);
    }
    if let Some(current) = scheduler.current().filter(|&id| matches(id)) {
        return Some(current);
    }

    let mut resolved = None;
    for (index, slot) in scheduler.slab.entries.iter().enumerate() {
        let Some(tcb) = slot.as_ref() else {
            continue;
        };
        if !tcb_matches_live_user_thread(tcb, identity) {
            continue;
        }
        if resolved.is_some() {
            return None;
        }
        resolved = Some(crate::tcb::TcbId(index as u16));
    }
    resolved
}

/// Resolve the TCB that entered the kernel from the CPU's live user context.
///
/// User exception stubs have already executed `swapgs`, so CR3 plus the saved
/// user FS/GS bases are architectural facts even when remote lifecycle work has
/// cleared the scheduler's advisory `active_user` marker. Never fall back to an
/// unrelated `current` TCB, and never guess when two TCBs have the same identity.
pub(crate) fn resolve_live_user_thread() -> Option<crate::tcb::TcbId> {
    let identity = live_user_thread_identity();
    unsafe { resolve_live_user_thread_in(&crate::kernel::KERNEL.get().scheduler, identity) }
}

/// Initialise the MSRs. Must run after the GDT is loaded (so the
/// CS / SS selectors in IA32_STAR refer to a real GDT entry).
pub fn init_syscall_msrs() {
    unsafe {
        // Enable SYSCALL/SYSRET via IA32_EFER.SCE. EFER.NXE was already set at entry
        // (`cpu::prepare_entry`), before this CPU could walk an NX kernel mapping.
        let efer = rdmsr(IA32_EFER);
        wrmsr(IA32_EFER, efer | EFER_SCE);

        // IA32_STAR layout:
        //   bits 31..0  = legacy SYSCALL target EIP (32-bit; unused
        //                 in long mode)
        //   bits 47..32 = CS selector for SYSCALL: kernel CS at
        //                 entry; SS = entry+8.
        //   bits 63..48 = user base including RPL 3: SYSRET SS =
        //                 base+8 (0x2b), CS = base+16 (0x33).
        let star = super::user_selectors::star_value(KERNEL_CS, USER32_CS);
        wrmsr(IA32_STAR, star);

        // SYSCALL entry RIP.
        wrmsr(IA32_LSTAR, syscall_entry as u64);
        // On AMD processors SYSCALL works in 32-bit code too, and comes here in ring 0.
        wrmsr(IA32_CSTAR, code32_syscall_entry as u64);
        // SYSENTER faults while its code selector is null. No firmware value may stay.
        wrmsr(IA32_SYSENTER_CS, 0);

        // RFLAGS mask.
        wrmsr(IA32_FMASK, FMASK_VALUE);
    }

    // Phase 28f — per-CPU `IA32_KERNEL_GS_BASE` so the SYSCALL
    // stub's `swapgs` lands GS at the calling CPU's slot of
    // `PER_CPU_SYSCALL`. Done here so every CPU's init path
    // (BSP and AP) wires it up automatically.
    init_per_cpu_gs();
}

/// Read-back accessors used by the spec.
pub fn lstar() -> u64 {
    unsafe { rdmsr(IA32_LSTAR) }
}
pub fn star() -> u64 {
    unsafe { rdmsr(IA32_STAR) }
}
pub fn fmask() -> u64 {
    unsafe { rdmsr(IA32_FMASK) }
}
pub fn efer() -> u64 {
    unsafe { rdmsr(IA32_EFER) }
}

// ---------------------------------------------------------------------------
// Naked SYSCALL entry stub.
//
// On entry from user mode:
//   * CS  = kernel CS (CPU set it from STAR[47:32])
//   * SS  = kernel SS
//   * RSP = the value the user had — we still need to switch to the
//           kernel stack ourselves
//   * RCX = saved user RIP
//   * R11 = saved user RFLAGS
//
// We save the full register snapshot into a per-thread context
// region that scheduler.rs hands us via GS_BASE (set up by the
// per-CPU bootstrap). For Phase 11b that region is a single static
// `SyscallSaveArea` since we don't yet have a current-thread
// pointer. Phase 11c+ swap this for the TCB's tcbContext.
// ---------------------------------------------------------------------------

/// Snapshot of user-mode general-purpose registers a SYSCALL
/// captured. Memory layout matches the order the entry stub writes,
/// so a debugger that reads this struct sees registers in the order
/// they appear in the manual (rax first because it's the syscall
/// number).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default)]
pub struct UserContext {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64, // doubles as RIP slot for sysretq path (SYSCALL
    // destroys RCX so we save the return RIP here)
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64, // doubles as RFLAGS slot for sysretq path
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rsp: u64, // user RSP
    // Anything past here is OUTSIDE the gs:[16+0..120] save window the
    // syscall asm stub uses, so it's safe to grow the struct.
    /// Independent RIP slot used by the iretq resume path
    /// (`enter_user_via_iretq`). WriteRegisters writes here so the
    /// resumed thread's RIP and RCX can differ — sysretq's path
    /// can't preserve that distinction.
    pub rip: u64,
    /// Independent RFLAGS slot for the iretq resume path. Same
    /// reasoning as `rip`.
    pub rflags: u64,
    /// Code selector for the iretq resume path: 64-bit code, or 32-bit code of a WOW64 thread.
    /// SYSCALL comes from 64-bit code only, and SYSRETQ returns there.
    pub cs: u64,
}

impl UserContext {
    pub const fn new_zero() -> Self {
        Self {
            rax: 0,
            rbx: 0,
            rcx: 0,
            rdx: 0,
            rsi: 0,
            rdi: 0,
            rbp: 0,
            r8: 0,
            r9: 0,
            r10: 0,
            r11: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rsp: 0,
            rip: 0,
            rflags: 0,
            cs: USER_CS as u64,
        }
    }

    /// Build a fresh user context that, when entered, will start
    /// executing at `entry` with `rsp` and arg-0 = `arg0`.
    pub const fn for_entry(entry: u64, rsp: u64, arg0: u64) -> Self {
        let mut c = Self::new_zero();
        c.rcx = entry; // sysretq reloads RIP from rcx
        c.r11 = 0x202; // RFLAGS: bit 1 reserved=1, IF=1
        c.rip = entry; // iretq path reads from .rip directly
        c.rflags = 0x202;
        c.rsp = rsp;
        c.rdi = arg0;
        c
    }
}

/// Per-CPU SYSCALL bookkeeping. Each CPU owns one of these slots
/// and reaches it through `IA32_KERNEL_GS_BASE` after a `swapgs`.
///
/// Field layout matters — the naked syscall stub addresses fields
/// by hard-coded offsets relative to `gs:[0]`, not by name:
///   * offset  0 — `kernel_rsp`     (SYSCALL kernel stack pointer)
///   * offset  8 — padding to keep `user_ctx` 16-byte aligned
///   * offset 16 — `user_ctx`       (UserContext save area)
///
/// `self_ptr` is **not** stored here; the Rust dispatcher recovers
/// the slot via `arch::get_cpu_id()`, and the asm stub addresses
/// fields with constant offsets only.
#[repr(C, align(16))]
pub struct PerCpuSyscallArea {
    pub kernel_rsp: u64,
    _pad: u64,
    pub user_ctx: UserContext,
}

const PER_CPU_INIT: PerCpuSyscallArea = PerCpuSyscallArea {
    kernel_rsp: 0,
    _pad: 0,
    user_ctx: UserContext {
        rax: 0,
        rbx: 0,
        rcx: 0,
        rdx: 0,
        rsi: 0,
        rdi: 0,
        rbp: 0,
        r8: 0,
        r9: 0,
        r10: 0,
        r11: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
        rsp: 0,
        rip: 0,
        rflags: 0,
        cs: USER_CS as u64,
    },
};

/// Per-CPU syscall save areas. One slot per CPU; each CPU's
/// `IA32_KERNEL_GS_BASE` MSR points at its own slot. The asm stub
/// then uses GS-relative addressing to read/write its own slot,
/// avoiding the cross-CPU race a single shared `SYSCALL_SAVE`
/// would have under SMP.
#[no_mangle]
pub static mut PER_CPU_SYSCALL: [PerCpuSyscallArea; crate::smp::MAX_CPUS] =
    [PER_CPU_INIT; crate::smp::MAX_CPUS];

/// Set the kernel rsp the SYSCALL entry will switch to. Targets
/// the calling CPU's per-CPU slot.
pub fn set_syscall_kernel_rsp(rsp: u64) {
    assert_ne!(rsp, 0, "SYSCALL requires a real kernel stack");
    assert_eq!(rsp & 0xf, 0, "SYSCALL kernel stack must have SysV call-site alignment");
    unsafe {
        let cpu = crate::arch::get_cpu_id() as usize;
        PER_CPU_SYSCALL[cpu].kernel_rsp = rsp;
    }
}

/// Get a pointer to the calling CPU's UserContext save area —
/// used by the Rust dispatcher (the asm stub addresses it via
/// gs-relative writes, not via this helper).
pub fn current_cpu_user_ctx_mut() -> &'static mut UserContext {
    unsafe {
        let cpu = crate::arch::get_cpu_id() as usize;
        &mut PER_CPU_SYSCALL[cpu].user_ctx
    }
}

/// CR0 task-switched bit. Setting it makes the CPU raise #NM (vector
/// 7) on any FPU instruction; mirrors upstream `disableFpu()`. The
/// FPU0004 sel4test sequence relies on this to trap a thread that
/// just had `seL4_TCBFlag_fpuDisabled` set.
const CR0_TS: u64 = 1 << 3;

/// Read CR0.
#[inline]
unsafe fn read_cr0() -> u64 {
    let mut cr0: u64;
    core::arch::asm!("mov {}, cr0", out(reg) cr0,
        options(nomem, nostack, preserves_flags));
    cr0
}

/// Either set or clear CR0.TS to match `set`. Call at every
/// user-mode resume so the next instruction in the resumed thread
/// either traps (if `set`) or runs through (if cleared). Mirrors
/// upstream `lazyFPURestore`'s disable / enable branches.
#[inline]
pub unsafe fn set_cr0_ts(set: bool) {
    let cr0 = read_cr0();
    let want = if set { cr0 | CR0_TS } else { cr0 & !CR0_TS };
    if want != cr0 {
        if set {
            core::arch::asm!("mov cr0, {}", in(reg) want,
                options(nostack, preserves_flags));
        } else {
            // `clts` is the canonical way to clear TS — slightly
            // cheaper than a CR0 write because it doesn't serialise.
            core::arch::asm!("clts", options(nomem, nostack, preserves_flags));
        }
    }
}

/// Apply the FPU-disabled gate for `tcb` before resuming user mode.
/// Reads `tcb.flags` for `seL4_TCBFlag_fpuDisabled` (bit 0).
#[inline]
pub unsafe fn apply_fpu_gate_for(tcb: &crate::tcb::Tcb) {
    const FPU_DISABLED: u64 = 0x1;
    set_cr0_ts((tcb.flags & FPU_DISABLED) != 0);
}

/// Load `tcb`'s hardware-debug state (DR0-3/DR6/DR7) into the live
/// registers before returning to it. Call from every return-to-user
/// dispatch tail (mirrors seL4's `restore_user_debug_context`). When the
/// thread uses no breakpoints this just clears the DR7 enable bits. TF
/// (single-step) is carried on the thread's saved RFLAGS, set by the
/// ConfigureSingleStepping invocation and preserved across #DB.
pub unsafe fn apply_debug_state_for(tcb: &crate::tcb::Tcb) {
    use crate::arch::x86_64::debug;
    if tcb.debug.any_breakpoint_used() {
        debug::load_breakpoint_state(&tcb.debug);
    } else {
        debug::load_all_disabled(&tcb.debug);
    }
}

// ---------------------------------------------------------------------------
// Field offsets the naked stub references. Keep these in sync with
// `PerCpuSyscallArea` — `static_assertions` would catch drift but
// we keep deps minimal.
// ---------------------------------------------------------------------------

/// Offset of `kernel_rsp` within `PerCpuSyscallArea` (gs-relative).
const OFF_KSP: usize = 0;
/// Offset of `user_ctx` within `PerCpuSyscallArea` (gs-relative).
const OFF_CTX: usize = 16;

/// Set the calling CPU's `IA32_KERNEL_GS_BASE` AND active GS_BASE to
/// its per-CPU slot. The kernel relies on the invariant that
/// "kernel-mode active GS_BASE = per-CPU slot": SYSCALL entry's
/// `swapgs` swaps active and KERNEL, so as long as both start equal
/// to the per-CPU slot, every entry/exit pair leaves them unchanged.
/// All exit paths (the SYSCALL stub's tail and `enter_user_via_sysret`)
/// likewise `swapgs` so the round-trip preserves the invariant.
///
/// Setting both at init also covers the very first user dispatch:
/// the rootserver-launch path calls an `enter_user` helper from
/// fresh kernel mode (no prior SYSCALL entry), so without seeding
/// the active register the post-swapgs value would be the boot
/// default of 0 and the next SYSCALL would land in the kernel with
/// gs pointing at virtual address 0.
pub fn init_per_cpu_gs() {
    unsafe {
        let cpu = crate::arch::get_cpu_id() as usize;
        let base = (&raw mut PER_CPU_SYSCALL[cpu]) as u64;
        wrmsr(IA32_KERNEL_GS_BASE, base);
        wrmsr(IA32_GS_BASE, base);
    }
}

/// Enter a user thread via iretq with full GPR restoration —
/// independent of RIP and RFLAGS, unlike sysretq which clobbers
/// both via RCX and R11. Used after `seL4_TCB_WriteRegisters`
/// (REGRESSIONS0001 verifies all 16 GPRs round-trip), and any
/// other path that needs to restore an arbitrary register set.
///
/// `ctx.rip` and `ctx.rflags` source the iretq frame. `ctx.rcx`
/// and `ctx.r11` are restored to the actual RCX/R11 registers.
///
/// The code segment is the thread's (`ctx.cs`): 64-bit, or 32-bit for a WOW64
/// thread that runs 32-bit code. The stack segment is the same for both.
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn enter_user_via_iretq(ctx: *const UserContext) -> ! {
    core::arch::naked_asm!(
        // Build the iretq frame on the kernel stack:
        //   [rsp+32] = SS    = USER_DS
        //   [rsp+24] = RSP   = ctx.rsp              (offset 120)
        //   [rsp+16] = RFLAGS = ctx.rflags          (offset 136)
        //   [rsp+8]  = CS    = ctx.cs               (offset 144)
        //   [rsp+0]  = RIP   = ctx.rip              (offset 128)
        // We push in reverse order (top-of-stack last in mem terms).
        "push {user_ds}",
        "mov rax, [rdi + 120]", // RSP
        "push rax",
        "mov rax, [rdi + 136]", // RFLAGS
        // seL4 invariant: user threads ALWAYS run with IF=1. The swap
        // path sanitizes the same way (interrupts.rs). Without this, a
        // thread whose saved RFLAGS has IF=0 (e.g. a reused TCB slot
        // carrying stale flags) resumes with interrupts disabled — the
        // timer IRQ never fires, the kernel clock freezes, and any
        // timing-dependent test wedges (DOMAINS0004's busy-sleep).
        "and rax, 0xDD5", // keep user-controllable flags only
        "or rax, 0x202",  // force IF=1 (+ reserved bit 1)
        "push rax",
        "push qword ptr [rdi + 144]", // CS
        "mov rax, [rdi + 128]", // RIP
        "push rax",
        // Restore GPRs from ctx (but skip RDI — we still need it).
        "mov rax, [rdi + 0]",
        "mov rbx, [rdi + 8]",
        "mov rcx, [rdi + 16]", // user-set RCX (independent of RIP)
        "mov rdx, [rdi + 24]",
        "mov rsi, [rdi + 32]",
        "mov rbp, [rdi + 48]",
        "mov r8,  [rdi + 56]",
        "mov r9,  [rdi + 64]",
        "mov r10, [rdi + 72]",
        "mov r11, [rdi + 80]", // user-set R11
        "mov r12, [rdi + 88]",
        "mov r13, [rdi + 96]",
        "mov r14, [rdi + 104]",
        "mov r15, [rdi + 112]",
        "mov rdi, [rdi + 40]", // restore RDI last (we just used it)
        // Mirror the swapgs round-trip the sysretq path does so
        // the active/KERNEL gs invariant stays balanced.
        "swapgs",
        "iretq",
        user_ds = const USER_DS as u64,
    );
}

/// First-launch a user thread. Loads `ctx`'s GPRs and uses sysretq
/// to enter user mode. Mirrors what the SYSCALL entry stub's tail
/// does after dispatcher returns. Use this to enter a thread that
/// has never run before — its `user_context.rcx` holds the entry
/// RIP, `r11` the initial RFLAGS, `rsp` the user stack top.
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn enter_user_via_sysret(ctx: *const UserContext) -> ! {
    core::arch::naked_asm!(
        // rdi = ctx pointer. Restore GPRs in roughly the same order
        // as the SYSCALL entry stub's restore tail.
        "mov rax, [rdi + 0]",
        "mov rbx, [rdi + 8]",
        "mov rcx, [rdi + 16]", // user RIP — sysretq reads this
        "mov rdx, [rdi + 24]",
        "mov rsi, [rdi + 32]",
        "mov rbp, [rdi + 48]",
        "mov r8,  [rdi + 56]",
        "mov r9,  [rdi + 64]",
        "mov r10, [rdi + 72]",
        "mov r11, [rdi + 80]", // user RFLAGS — sysretq reads this
        // seL4 invariant: user always resumes with IF=1 (see the iretq
        // path + the swap). Guards against a stale/garbage saved RFLAGS
        // freezing the kernel clock by leaving interrupts disabled.
        "and r11, 0xDD5",
        "or r11, 0x202",
        "mov r12, [rdi + 88]",
        "mov r13, [rdi + 96]",
        "mov r14, [rdi + 104]",
        "mov r15, [rdi + 112]",
        "mov rsp, [rdi + 120]", // user RSP (sysretq doesn't restore)
        // rdi was the ctx pointer we needed; restore its user value
        // last, after we've used it for everything else.
        "mov rdi, [rdi + 40]",
        // Mirror the syscall-entry's swapgs round-trip so the
        // active/KERNEL_GS_BASE pair stays balanced. Without this,
        // every dispatch through this path rotates KERNEL_GS_BASE
        // by one (active and KERNEL drift apart), and after a few
        // round-trips KERNEL_GS_BASE = 0 → the next SYSCALL entry's
        // swapgs makes the kernel access gs:[0x10] = address 0x10,
        // crashing the kernel before any GPR is saved. init_per_cpu_gs
        // seeds active=KERNEL=per-CPU at boot so the initial dispatch
        // (no prior SYSCALL entry) starts the invariant correctly.
        "swapgs",
        "sysretq",
    );
}

/// SYSCALL trap entry. Naked so we control every instruction —
/// the compiler can't be allowed to add a prologue that would
/// clobber rcx / r11 before we save them.
///
/// Phase 28f makes this SMP-safe: instead of a single global
/// `SYSCALL_SAVE` static, every CPU has its own slot reachable
/// via `gs:` after `swapgs` (which swaps the active `IA32_GS_BASE`
/// with `IA32_KERNEL_GS_BASE`, the latter set per-CPU at init).
/// All saves/restores below use `gs:[OFF_CTX + reg_offset]`.
///
/// Bytes: PerCpuSyscallArea layout is
///   `kernel_rsp:8 | _pad:8 | user_ctx{rax..rsp}:16*8`,
/// so OFF_KSP=0 and OFF_CTX=16. Field offsets within UserContext
/// are the same as in the previous flat-static layout.
#[unsafe(naked)]
#[no_mangle]
pub unsafe extern "C" fn syscall_entry() {
    core::arch::naked_asm!(
        // Switch to the kernel's per-CPU GS_BASE.
        "swapgs",

        // Save the user GPRs into the calling CPU's user_ctx
        // (gs:[16 + reg_offset]).
        "mov gs:[16 + 0],   rax",
        "mov gs:[16 + 8],   rbx",
        "mov gs:[16 + 16],  rcx",
        "mov gs:[16 + 24],  rdx",
        "mov gs:[16 + 32],  rsi",
        "mov gs:[16 + 40],  rdi",
        "mov gs:[16 + 48],  rbp",
        "mov gs:[16 + 56],  r8",
        "mov gs:[16 + 64],  r9",
        "mov gs:[16 + 72],  r10",
        "mov gs:[16 + 80],  r11",
        "mov gs:[16 + 88],  r12",
        "mov gs:[16 + 96],  r13",
        "mov gs:[16 + 104], r14",
        "mov gs:[16 + 112], r15",
        "mov gs:[16 + 120], rsp",
        "mov qword ptr gs:[16 + 144], {user_cs}",

        // Switch to the kernel stack (gs:[0] = kernel_rsp).
        "mov rsp, gs:[0]",

        // Call the Rust dispatcher. ABI:
        //   rdi = syscall number (upstream seL4 ABI puts it in rdx;
        //         our save area at offset 24 holds the saved rdx)
        //   rsi = from_user marker (1 — the no-runnable-thread tail
        //         enters HLT instead of sysret'ing back to a blocked
        //         caller; specs that invoke the dispatcher directly
        //         pass 0 to keep their drive-by call returning).
        // The dispatcher recovers its UserContext via
        // `arch::get_cpu_id()` indexing into `PER_CPU_SYSCALL`.
        "mov rdi, gs:[16 + 24]",
        "mov rsi, 1",
        "call {handler}",
        "call {tail_probe}",

        // Restore user GPRs (rcx and r11 carry the SYSRET targets).
        "mov rax, gs:[16 + 0]",
        "mov rbx, gs:[16 + 8]",
        "mov rcx, gs:[16 + 16]",
        "mov rdx, gs:[16 + 24]",
        "mov rsi, gs:[16 + 32]",
        "mov rdi, gs:[16 + 40]",
        "mov rbp, gs:[16 + 48]",
        "mov r8,  gs:[16 + 56]",
        "mov r9,  gs:[16 + 64]",
        "mov r10, gs:[16 + 72]",
        "mov r11, gs:[16 + 80]",
        // This hot syscall-return tail is the path used by Reply/Recv after
        // servicing a hosted fault or native NT syscall. Keep the same
        // invariant as the explicit enter_user helpers: userspace must always
        // run with maskable interrupts enabled, or a tight user loop can
        // starve scheduler/deadman timer delivery.
        "and r11, 0xDD5",
        "or r11, 0x202",
        "mov r12, gs:[16 + 88]",
        "mov r13, gs:[16 + 96]",
        "mov r14, gs:[16 + 104]",
        "mov r15, gs:[16 + 112]",
        "mov rsp, gs:[16 + 120]",

        // Swap GS_BASE back to the user value before sysretq.
        "swapgs",
        "sysretq",
        handler = sym rust_syscall_dispatch,
        tail_probe = sym trace_hook_syscall_tail,
        user_cs = const USER_CS as u64,
    );
}

/// SYSCALL from 32-bit code, on processors that allow it there. NT has no such call: the thread
/// gets the invalid-opcode exception that other processors raise for it.
///
/// The instruction left the address after it in RCX and the flags in R11, and changed neither
/// stack nor GS. Build the frame of a real exception and go on as one.
#[unsafe(naked)]
unsafe extern "C" fn code32_syscall_entry() {
    core::arch::naked_asm!(
        "swapgs",
        "mov gs:[16 + 120], rsp",
        "mov rsp, gs:[0]",
        "push {user_ds}",
        "push qword ptr gs:[16 + 120]",
        "push r11",
        "push {user32_cs}",
        "sub ecx, 2",
        "push rcx",
        "swapgs",
        "jmp {invalid_opcode}",
        user_ds = const USER_DS as u64,
        user32_cs = const USER32_CS as u64,
        invalid_opcode = sym super::exceptions::invalid_opcode_entry,
    );
}

/// Rust-side dispatcher invoked by the asm stub. Translates the
/// raw syscall number + UserContext into a `Syscall` and delegates
/// to the existing `syscall_handler::handle_syscall`. The serial
/// driver doubles as the DebugSink for now.
///
/// Public so specs (and a future user-mode integration test) can
/// invoke the same path the trap entry calls.
#[no_mangle]
pub extern "C" fn rust_syscall_dispatch(number: u64, from_user: u64) {
    use crate::arch;
    use crate::syscall_handler::{handle_syscall, DebugSink, SyscallArgs};
    use crate::syscalls::Syscall;

    // Phase 28b — Big Kernel Lock. Hold across all kernel-state
    // mutations + the next-thread pick. Released after we've
    // committed the next thread's user_context back to the per-CPU
    // save area; the asm stub's sysretq tail only reads from that
    // save area after that, and the read is single-CPU since each
    // CPU has its own slot indexed via gs:.
    let entry = (from_user != 0).then(|| crate::smp::UserEntrySnapshot {
        context: *current_cpu_user_ctx_mut(),
        kind: crate::smp::UserEntryKind::Syscall,
    });
    if crate::smp::bkl_acquire_for_user_entry(entry) {
        unsafe { super::exceptions::dispatch_next_or_idle(""); }
    }
    let _bkl = BklGuard;

    // Phase 28h — bump the per-CPU syscall counter so the SMP
    // ping demo (running on AP1) is observable from BSP.
    crate::smp::SYSCALL_COUNT_PER_CPU[arch::get_cpu_id() as usize]
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);

    // Phase 28f — recover the calling CPU's UserContext from the
    // per-CPU array. The asm stub wrote it via `gs:[16 + ...]`;
    // we look it up by APIC ID here.
    let ctx: &mut UserContext = current_cpu_user_ctx_mut();

    struct SerialSink {
        invoker: Option<crate::tcb::TcbId>,
        hook_redrive_exit: bool,
        hook_user_marker: bool,
    }
    impl DebugSink for SerialSink {
        fn put_byte(&mut self, b: u8) {
            // Tiny wrapper: arch::log takes a &str; we route through
            // a 1-byte buffer. Avoids changing the existing log API.
            let buf = [b];
            if let Ok(s) = core::str::from_utf8(&buf) {
                arch::log(s);
            }
        }

        fn put_record(&mut self, bytes: &[u8]) {
            let started = super::debug_output_cost::start();
            for &byte in bytes { self.put_byte(byte); }
            super::debug_output_cost::finish(
                super::debug_output_cost::Channel::Record,
                started,
                bytes.len(),
            );
            if bytes.starts_with(HOOK_REDRIVE_EXIT_RECORD)
                || bytes.starts_with(HOOK_USER_RETURN_RECORD)
            {
                self.hook_redrive_exit = true;
                self.hook_user_marker = bytes.starts_with(HOOK_USER_RETURN_RECORD);
                trace_hook_debug_return("emitted", self.invoker);
            }
        }
    }

    // Phase 14d: parent the in-flight SYSCALL_SAVE into the current
    // TCB, so the per-thread user_context survives schedule()
    // returning a different current thread.
    use crate::kernel::KERNEL;
    let live_entry_invoker = (from_user != 0).then(resolve_live_user_thread).flatten();
    let entry_invoker = unsafe {
        let s = KERNEL.get();
        let entry = if from_user != 0 {
            live_entry_invoker
        } else {
            s.scheduler.current()
        };

        if let Some(prev) = entry {
            s.scheduler.set_current(Some(prev));
            let tcb = s.scheduler.slab.get_mut(prev);
            tcb.user_context = *ctx;
            // This thread entered via SYSCALL, so its resume RIP lives in
            // rcx (sysret convention) — clear use_iretq_resume so a later
            // dispatch sysrets rather than iretq'ing to a stale
            // user_context.rip. The swap path sets this true on IRQ
            // preemption; this is the matching clear that keeps the
            // "resume mode = last user exit" invariant correct (without
            // it, a thread preempted then making a syscall would resume
            // via iretq to the wrong RIP — boot rootserver → RIP=0).
            tcb.use_iretq_resume = false;
            tcb.reply_resumes_only = false;
            if from_user != 0 && !tcb.execution_held() && !tcb.state.is_runnable() {
                // The CPU reached the kernel from this thread's user context, so
                // stale blocked bookkeeping must be reconciled before syscall
                // handling. This is state repair, not a wakeup policy decision.
                tcb.state = crate::tcb::ThreadStateType::Running;
            }
            Some(prev)
        } else {
            None
        }
    };

    // Upstream seL4 x86_64 SYSCALL ABI: rdi = capRegister (a0),
    // rsi = msgInfoRegister (a1), r10/r8/r9/r15 = msg_regs[0..3]
    // (= a2..a5). rdx is the syscall number (consumed in the asm stub).
    let args = SyscallArgs {
        a0: ctx.rdi,
        a1: ctx.rsi,
        a2: ctx.r10,
        a3: ctx.r8,
        a4: ctx.r9,
        a5: ctx.r15,
    };
    // Hosted-syscall mode (per-thread opt-in): a hosted Windows thread
    // routes raw Windows `syscall` instructions to its fault handler as
    // UnknownSyscall, because rax holds an NT SSN and rdx is just arg2.
    // Arg2 can otherwise collide with the seL4 syscall-number range
    // (`GWLP_WNDPROC == -4 == SysNBSendWait`, `NtCurrentProcess() == -1
    // == SysCall`, ...). Native-transport ntdll is the one exception:
    // it deliberately uses a real seL4 Call to the thread's CT_FAULT cap
    // with the "NT" request label, so let that envelope dispatch.
    //
    // Use the recovered entry invoker, not `scheduler.current()`: debug
    // prints and rootserver calls can arrive while bookkeeping still names
    // a parked hosted thread as current. Letting that stale TCB force the
    // rootserver's seL4 syscall into the hosted-unknown path can strand the
    // caller halfway through serial output.
    let hosted_syscalls = unsafe {
        entry_invoker
            .map(|invoker| KERNEL.get().scheduler.slab.get(invoker).hosted_syscalls)
            .unwrap_or(false)
    };
    let is_nt_native_call = (number as i32) == Syscall::SysCall as i32
        && args.a0 == HOSTED_NT_NATIVE_CALL_CAP
        && is_hosted_nt_native_call_msginfo(args.a1);
    let force_unknown = hosted_syscalls && !is_nt_native_call;
    let syscall = match (force_unknown, Syscall::from_i32(number as i32)) {
        (false, Some(s)) => s,
        _ => {
            // Phase 38c-followup — rax is preserved across SYSCALL
            // (matches upstream seL4); errors are signalled out of
            // band (faults / IPC label), not via a rax sentinel.
            //
            // An unknown syscall number is the NORMAL path for a hosted Windows
            // process (every ntdll Nt* stub uses a Windows SSN, not a seL4 one)
            // — its fault handler services it. That makes this a HIGH-FREQUENCY
            // event, so the per-syscall log is throttled: emit the first few for
            // visibility, then go quiet so the serial console (the QEMU/TCG
            // bottleneck) doesn't dominate wall-clock during a long user run.
            use core::sync::atomic::{AtomicU32, Ordering as O};
            static UNKNOWN_SEEN: AtomicU32 = AtomicU32::new(0);
            let seen = UNKNOWN_SEEN.fetch_add(1, O::Relaxed);
            if seen < 16 {
                arch::log("[unknown syscall nr=");
                let signed = number as i64;
                let abs = if signed < 0 {
                    (-signed) as u64
                } else {
                    signed as u64
                };
                if signed < 0 {
                    arch::log("-");
                }
                let mut buf = [0u8; 20];
                let mut i = buf.len();
                let mut n = abs;
                if n == 0 {
                    arch::log("0");
                } else {
                    while n > 0 {
                        i -= 1;
                        buf[i] = b'0' + (n % 10) as u8;
                        n /= 10;
                    }
                    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
                        arch::log(s);
                    }
                }
                arch::log("]\n");
            } // end throttled log (seen < 16)
              // PAGEFAULT0004 — out-of-range numbers become a
              // seL4_Fault_UnknownSyscall to the thread's fault
              // handler (upstream handleUnknownSyscall). The faulter
              // blocks; enter the next runnable thread. With no
              // handler, suspend it (upstream prints + suspends).
            unsafe {
                let s = KERNEL.get();
                if let Some(cur) = s.scheduler.current() {
                    if crate::fault::deliver_fault(
                        cur,
                        crate::fault::FaultMessage::UnknownSyscall {
                            number: number as u64,
                        },
                    )
                    .is_err()
                    {
                        arch::log("[unknown syscall: no fault handler — suspending]\n");
                        s.scheduler
                            .block(cur, crate::tcb::ThreadStateType::Inactive);
                    }
                    // Never returns; releases the BKL itself (the
                    // BklGuard's Drop won't run, same as the other
                    // enter_user_* paths below).
                    crate::arch::x86_64::exceptions::dispatch_next_or_idle(
                        "[unknown syscall: no next thread, idling CPU]\n",
                    );
                }
            }
            if from_user != 0 {
                assert_ne!(super::paging::kernel_root_cr3(), 0);
                super::paging::park_on_kernel_root();
            }
            return;
        }
    };
    let may_consume_direct_handoff = syscall_may_consume_direct_handoff(syscall, ctx.r13, args.a1);
    let prefer_entry_invoker_return = syscall_prefers_entry_invoker_return(syscall, ctx.r13)
        && args.a1 != (crate::syscalls::InvocationLabel::TCBYieldTo as u64) << 12;
    let transparent_debug_return = syscall_debug_return_is_transparent(syscall);
    let mut sink = SerialSink {
        invoker: entry_invoker,
        hook_redrive_exit: false,
        hook_user_marker: false,
    };
    let result = if matches!(syscall, Syscall::SysDebugWrite) {
        crate::syscall_handler::handle_debug_write(&args, entry_invoker, &mut sink)
    } else {
        handle_syscall(syscall, &args, &mut sink)
    };
    if matches!(syscall, Syscall::SysDebugCapIdentify) {
        ctx.rdi = unsafe {
            entry_invoker
                .or_else(|| KERNEL.get().scheduler.current())
                .map(|cur| KERNEL.get().scheduler.slab.get(cur).user_context.rdi)
                .unwrap_or(0)
        };
    }

    use core::sync::atomic::Ordering;
    // Phase 29e/g/h + 32g — exit logic for the rootserver demo.
    //   * The 29h IPC sequence prints three newlines (alive banner,
    //     retype-Endpoint, IPC-result). On the third newline we
    //     activate `MCS_DEMO_ACTIVE` and the rootserver continues
    //     into Phase 32g (spawn two SC-bound children that print
    //     'H' / 'B').
    //   * In MCS phase, count 'H' and 'B' bytes; once we've seen
    //     enough of each to verify the budget split, log a summary
    //     and qemu_exit.
    // Phase 34a — microtest sentinel watch. Built whether or not
    // the rootserver is in microtest mode; the matcher is a noop
    // outside that mode (the sentinel never appears in normal
    // output).
    if matches!(syscall, Syscall::SysDebugPutChar) {
        let b = args.a0 as u8;
        if crate::rootserver::microtest_check_byte(b) {
            #[cfg(feature = "spec")]
            crate::smp::print_syscall_idle_backedges();
            arch::log("[microtest sentinel matched -- exiting QEMU]\n");
            crate::arch::qemu_exit(0);
        }
        #[cfg(any(feature = "spec", feature = "extern-rootserver"))]
        if let Some(success) = crate::rootserver::sel4test_check_byte(b) {
            if success {
                crate::arch::qemu_exit(0);
            } else {
                crate::arch::qemu_exit(255);
            }
        }
    }

    #[cfg(not(feature = "extern-rootserver"))]
    if crate::rootserver::ROOTSERVER_DEMO_ACTIVE.load(Ordering::Relaxed)
        && matches!(syscall, Syscall::SysDebugPutChar)
    {
        let b = args.a0 as u8;
        if b == b'\n' {
            let prev = crate::rootserver::ROOTSERVER_PRINTED.fetch_add(1, Ordering::Relaxed);
            if prev + 1 >= 3 && !crate::rootserver::MCS_DEMO_ACTIVE.load(Ordering::Relaxed) {
                crate::rootserver::MCS_DEMO_ACTIVE.store(true, Ordering::Relaxed);
            }
        } else if crate::rootserver::MCS_DEMO_ACTIVE.load(Ordering::Relaxed) {
            if b == b'H' {
                crate::rootserver::MCS_H_COUNT.fetch_add(1, Ordering::Relaxed);
            } else if b == b'B' {
                crate::rootserver::MCS_B_COUNT.fetch_add(1, Ordering::Relaxed);
            }
            // Exit when we've seen enough chars from both children
            // to verify the budget split. Threshold is generous so
            // we land deep into the MCS scheduler rather than just
            // catching the first dispatch.
            let h = crate::rootserver::MCS_H_COUNT.load(Ordering::Relaxed);
            let bc = crate::rootserver::MCS_B_COUNT.load(Ordering::Relaxed);
            // Threshold sized so MCS spans several refill periods
            // and the H:B ratio settles toward the budget split.
            // Each char ≈ 1 µs in qemu; 20 000 chars ≈ 20 ms which
            // is two full 10-ms refill periods at 1000 Hz PIT.
            if h + bc >= 20000 && h > 0 && bc > 0 {
                arch::log("\n[MCS demo: ");
                let mut tmp = [0u8; 20];
                fn print_decimal(n: usize) {
                    let mut buf = [0u8; 20];
                    let mut i = buf.len();
                    let mut n = n;
                    if n == 0 {
                        crate::arch::log("0");
                        return;
                    }
                    while n > 0 {
                        i -= 1;
                        buf[i] = b'0' + (n % 10) as u8;
                        n /= 10;
                    }
                    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
                        crate::arch::log(s);
                    }
                }
                let _ = tmp;
                print_decimal(h);
                arch::log("H ");
                print_decimal(bc);
                arch::log("B] [rootserver bootstrap complete — exiting QEMU]\n");
                crate::arch::qemu_exit(0);
            }
        }
    }

    if sink.hook_redrive_exit {
        trace_hook_debug_return("decision", entry_invoker);
    }
    if transparent_debug_return && !entry_invoker.is_some_and(|id| unsafe {
        KERNEL.get().scheduler.slab.get(id).execution_held()
    }) {
        if let Some(invoker) = entry_invoker {
            if sink.hook_redrive_exit {
                trace_hook_debug_return("direct", entry_invoker);
                crate::arch::log("[hook-debug-return] sysret-rip/rsp=");
                hook_debug_number(ctx.rcx);
                crate::arch::log("/");
                hook_debug_number(ctx.rsp);
                crate::arch::log("\n");
                HOOK_DEBUG_TAIL_PROBE.store(true, core::sync::atomic::Ordering::Relaxed);
                if sink.hook_user_marker {
                    trace_hook_user_return_slot(invoker, ctx.rsp);
                    HOOK_DEBUG_USER_RIP.store(ctx.rcx, core::sync::atomic::Ordering::Relaxed);
                    HOOK_DEBUG_SAME_RIP_COUNT.store(0, core::sync::atomic::Ordering::Relaxed);
                    HOOK_DEBUG_RIP_CHANGES.store(0, core::sync::atomic::Ordering::Relaxed);
                }
            }
            unsafe {
                let s = KERNEL.get();
                let cpu = arch::get_cpu_id() as usize;
                s.scheduler.nodes[cpu].direct_handoff = None;
                {
                    let tcb = s.scheduler.slab.get_mut(invoker);
                    tcb.user_context = *ctx;
                    if !tcb.state.is_runnable() {
                        // Debug syscalls are observation only. If the entry thread reached the
                        // kernel while bookkeeping still says it is blocked, the CPU reality wins:
                        // return directly to that thread and repair the state instead of letting
                        // serial output become a scheduler decision.
                        tcb.state = crate::tcb::ThreadStateType::Running;
                    }
                }
                s.scheduler.set_current(Some(invoker));
                s.scheduler.set_active_user(Some(invoker));
                let root = s.scheduler.slab.get(invoker).vm_root_cr3();
                crate::smp::load_root(root);
            }
            return;
        }
        if from_user != 0 {
            // A saved register frame is not VSpace authority. Without an exact
            // owner the return must not retain whichever user CR3 happened to enter.
            unsafe {
                KERNEL.get().scheduler.nodes[arch::get_cpu_id() as usize].direct_handoff = None;
                assert_ne!(super::paging::kernel_root_cr3(), 0);
                super::paging::park_on_kernel_root();
            }
            return;
        }
    }

    if sink.hook_redrive_exit {
        trace_hook_debug_return("scheduler", entry_invoker);
    }

    // If the current thread blocked on a Send/Recv, scheduler.current
    // is None; pick the next runnable. If none is runnable we fall
    // through with the original ctx, which is fine for the tests
    // that don't end up parking the caller.
    unsafe {
        let s = KERNEL.get();
        if !may_consume_direct_handoff {
            s.scheduler.nodes[arch::get_cpu_id() as usize].direct_handoff = None;
        }
        let resumable_entry_invoker = entry_invoker.filter(|&candidate| {
            let Some(tcb) = s.scheduler.slab.try_get(candidate) else {
                return false;
            };
            let has_execution_context = tcb.sc.is_some() || tcb.active_sc.is_some();
            tcb.is_runnable()
                && has_execution_context
                && tcb.affinity as usize == arch::get_cpu_id() as usize
                && tcb.domain == s.scheduler.cur_domain
        });
        let mut transparent_entry_invoker = if transparent_debug_return {
            resumable_entry_invoker
        } else {
            None
        };
        // Debug syscalls are observation only. They must not turn a long kernel
        // diagnostic line into a sequence of scheduling decisions that can
        // strand the caller halfway through publishing state.
        let mut preferred_entry_invoker =
            if prefer_entry_invoker_return && !transparent_debug_return {
                resumable_entry_invoker
                    .filter(|&candidate| s.scheduler.current() == Some(candidate))
                    .filter(|&candidate| s.scheduler.slab.get(candidate).is_schedulable())
            } else {
                None
            };
        let mut next;
        loop {
            next = match if may_consume_direct_handoff {
                s.scheduler.take_direct_handoff()
            } else {
                None
            } {
                Some(t) => Some(t),
                None => transparent_entry_invoker
                    .take()
                    .or_else(|| preferred_entry_invoker.take())
                    .or_else(|| match s.scheduler.current() {
                        Some(t) => Some(t),
                        None => s.scheduler.choose_thread(),
                    }),
            };
            match next {
                Some(t) if super::exceptions::deliver_deferred_debug(s, t) => continue,
                Some(t) if transparent_debug_return && Some(t) == resumable_entry_invoker => break,
                Some(t) if !crate::sched_context::dispatch_budget_check(t) => continue,
                _ => break,
            }
        }
        if let Some(next) = next {
            s.scheduler.set_current(Some(next));
            s.scheduler.set_active_user(Some(next));
            // Phase 24: if next thread runs in a different vspace,
            // swap CR3. Kernel half is identical across user
            // PML4s so the swap is safe — the next instruction
            // (and SYSCALL_SAVE / SYSCALL_KERNEL_RSP, which we
            // touch below via the naked stub's restore tail) all
            // live in the kernel half.
            let next_cr3 = s.scheduler.slab.get(next).vm_root_cr3();
            let next_fs_base = s.scheduler.slab.get(next).cpu_context.fs_base;
            let next_gs_base = s.scheduler.slab.get(next).cpu_context.gs_base;
            {
                let cur_cr3: u64;
                core::arch::asm!("mov {}, cr3", out(reg) cur_cr3,
                    options(nomem, nostack, preserves_flags));
                if next_cr3 != cur_cr3 {
                    crate::smp::load_root(next_cr3);
                }
            }
            // Restore per-thread FS_BASE so userspace TLS (`%fs:0`)
            // sees this thread's TLS after a context-switch syscall
            // tail. Same-thread case is a no-op write.
            crate::arch::x86_64::user_segments::install(next_fs_base);
            // Restore the per-thread user %gs base into the swapped-out
            // MSR so the tail `swapgs` lands the next thread's TEB in
            // %gs (Windows `%gs:0x30`). Threads with no gs base carry 0.
            crate::arch::x86_64::msr::wrmsr(
                crate::arch::x86_64::msr::IA32_KERNEL_GS_BASE,
                next_gs_base,
            );
            // Phase 15a: fan IPC delivery state from the receiving
            // TCB into its user-visible registers. Mirrors upstream
            // seL4's IPC return ABI (`x64_sys_recv`):
            //   rax = 0                   (success — our extension)
            //   rsi = MessageInfo (label + length packed)
            //   rdi = badge of sender's cap
            //   r10, r8, r9, r15 = msg_regs[0..3]
            // For non-IPC syscalls (or for the sender after its
            // SysSend completes), rax = result and the rest of
            // the user_context is left as the sender stored it.
            // Upstream activateThread — if the resumed thread has a
            // pending YieldTo, write its consumed-report syscall
            // return BEFORE we snapshot user_context below.
            crate::sched_context::complete_yield_if_pending(next);
            let tcb = s.scheduler.slab.get(next);
            let mut new_ctx = tcb.user_context;
            // The helper guards against the sender side and against a composite whose send half
            // failed before receive: neither may overwrite its registers with stale receive state.
            let invoker = entry_invoker;
            if completed_receive_for_invoker(
                syscall,
                next,
                s.scheduler.current(),
                invoker,
                result.is_ok(),
            ) {
                // Pack MessageInfo back into rsi: bits 0..6 length,
                // bits 7..8 extraCaps (caps transferred into the recv
                // slots — SERSERV's connect handler asserts on this),
                // top bits label.
                let mi = (tcb.ipc_label << 12)
                    | (((tcb.received_caps_unwrapped as u64) & 0x7) << 9)
                    | (((tcb.received_extra_caps as u64) & 0x3) << 7)
                    | (tcb.ipc_length as u64 & 0x7F);
                new_ctx.rsi = mi;
                new_ctx.rdi = tcb.ipc_badge;
                new_ctx.r10 = tcb.msg_regs[0];
                new_ctx.r8 = tcb.msg_regs[1];
                new_ctx.r9 = tcb.msg_regs[2];
                new_ctx.r15 = tcb.msg_regs[3];
                // Fan words 4..length out to the receiver's IPC buffer page (mirrors the
                // receiver-blocked-first path in endpoint::transfer_msg) so a handler dispatched via
                // the syscall tail — e.g. a syscall-servicing fault loop — sees the full message
                // (all saved registers of an UnknownSyscall fault), not just the 4 register words.
                let recv_buf_paddr = tcb.ipc_buffer_receive_paddr();
                let length = tcb.ipc_length as usize;
                if length > 4 && recv_buf_paddr != 0 {
                    let buf = (crate::arch::x86_64::paging::phys_to_lin(recv_buf_paddr)
                        as *mut u64)
                        .wrapping_add(1); // skip the tag word
                    let n = length.min(tcb.msg_regs.len());
                    for i in 4..n {
                        core::ptr::write_volatile(buf.add(i), tcb.msg_regs[i]);
                    }
                }
            }
            // Phase 38c-followup — rax is preserved across SYSCALL
            // (matches upstream seL4: their `handle_fastsyscall`
            // saves and restores rax around `c_handle_syscall`).
            // Errors are signalled out of band — invocations that
            // produce return data write it to the IPC buffer + msg
            // regs and pack the status into msginfo's label, faults
            // go via the parent's fault EP. Keeping `rax` clobber-
            // free is required so libsel4-built code (whose stubs
            // don't list rax as a clobber) doesn't lose loop
            // counters across the syscall.
            let _ = &result;
            // Persist the user-visible regs back into the TCB so
            // the next entry sees them too (idempotent).
            s.scheduler.slab.get_mut(next).user_context = new_ctx;
            *ctx = new_ctx;
            // FPU0004: gate CR0.TS based on the resumed thread's
            // flags. The asm tail is about to sysretq into the
            // thread; if `fpuDisabled` is set, the next FPU op
            // there must trap into our #NM handler.
            // SMP: make the resumed thread's FPU state resident on this
            // core (fxsave outgoing owner, fxrstor `next`) BEFORE the TS
            // gate — fpu_switch_to clears TS to fxrstor, so the gate must
            // run after it to set the final CR0.TS for `next`.
            crate::arch::x86_64::fpu_ctx::fpu_switch_to(&mut s.scheduler.slab, next);
            apply_fpu_gate_for(s.scheduler.slab.get(next));
            apply_debug_state_for(s.scheduler.slab.get(next));
            // REGRESSIONS0001 — if `next` was set up via
            // seL4_TCB_WriteRegisters and the user expects RCX/R11
            // to round-trip as register values (not RIP/RFLAGS),
            // bypass the sysretq tail and iretq directly. Clear
            // the flag so subsequent syscall returns use sysretq
            // again.
            if s.scheduler.slab.get(next).use_iretq_resume {
                let pcc = current_cpu_user_ctx_mut();
                *pcc = new_ctx;
                crate::smp::bkl_release();
                enter_user_via_iretq(pcc as *const _);
                // unreachable
            }
        } else if from_user != 0 {
            // No runnable thread on this CPU. The asm restore tail
            // would otherwise sysretq back to the original caller's
            // context (PER_CPU_SYSCALL[cpu].user_ctx, which the
            // entry stub populated with caller's GPRs). But the
            // caller is the one we just blocked — sysret'ing to it
            // would have it run user code as if the syscall returned
            // normally, retry the operation, eventually corrupt its
            // own stack and #PF at RIP=0. Halt this CPU in kernel
            // mode until an IRQ arrives instead. Release the BKL
            // first so peer CPUs can keep making progress.
            //
            // sti+hlt is the canonical "enable interrupts and wait
            // for one" sequence on x86; the next IRQ pops us out
            // and we re-enter the dispatcher to look for runnable
            // work.
            //
            // The `from_user` gate keeps spec tests that invoke
            // the dispatcher directly from kernel context falling
            // through and returning, since they have no scheduler
            // state and shouldn't sit in a wait-for-IRQ loop.
            let _ = result;
            if let Some(snapshot) = s.scheduler.take_idle_watch_snapshot() {
                trace_idle_watch(s, snapshot);
            }
            // SMP: flush this core's live FPU state to its owner TCB
            // before idling. The just-blocked thread owns the FPU here;
            // if it is later migrated off this (now idle) core,
            // `remote_tcb_stall` won't stall/flush it, so its state must
            // already be in its TCB (FPU0002 flakiness fix).
            crate::arch::x86_64::fpu_ctx::flush_local_fpu(&mut s.scheduler.slab);
            s.scheduler.set_active_user(None);
            loop {
                // SMP: this core is about to go idle (no runnable
                // thread). `shootdown_tlb` SKIPS idle cores, so any
                // page-table mutation that happens while we're HLT'd
                // won't IPI us — we must reload CR3 (full TLB flush) on
                // our next dispatch instead. Mark went-idle so the
                // redispatch below honors that, exactly like the AP
                // scheduler loop (src/main.rs) and dispatch_next_or_idle.
                // Park on the kernel root first: the blocked caller's
                // user vspace can be freed by another core's teardown,
                // and our next interrupt would then read an unmapped IDT
                // and triple-fault (MULTICORE0003). SMP-only concern.
                crate::arch::x86_64::paging::park_on_kernel_root();
                crate::smp::mark_went_idle();
                // Every iteration starts with this CPU holding the BKL.
                // Release once before HLT, then reacquire after waking.
                // A no-thread wake keeps that ownership across the backedge.
                // The `cli` after `hlt` restores IF=0 before reacquisition
                // so a timer cannot re-enter while this CPU holds the lock.
                crate::smp::bkl_release();
                core::arch::asm!("sti", "hlt", "cli", options(nostack, preserves_flags));
                // After waking, re-evaluate. If something is now
                // runnable, dispatch it via enter_user_via_sysret.
                crate::smp::bkl_acquire();
                let s = KERNEL.get();
                let next = match s.scheduler.current() {
                    Some(t) => Some(t),
                    None => s.scheduler.choose_thread(),
                };
                let next = super::exceptions::debug_ready_thread(s, next);
                if let Some(next_id) = next {
                    s.scheduler.set_current(Some(next_id));
                    s.scheduler.set_active_user(Some(next_id));
                    crate::sched_context::complete_yield_if_pending(next_id);
                    let tcb = s.scheduler.slab.get(next_id);
                    let next_cr3 = tcb.vm_root_cr3();
                    let next_fs_base = tcb.cpu_context.fs_base;
                    let next_gs_base = tcb.cpu_context.gs_base;
                    let next_ctx = tcb.user_context;
                    // Reload CR3 if we went idle since the last dispatch
                    // (missed shootdowns — MULTICORE0003) OR the vspace
                    // changed. CPU availability is a runtime boot property.
                    super::lapic::resume_tick();
                    let was_idle = crate::smp::take_went_idle();
                    {
                        let cur_cr3: u64;
                        core::arch::asm!("mov {}, cr3", out(reg) cur_cr3,
                            options(nomem, nostack, preserves_flags));
                        if was_idle || next_cr3 != cur_cr3 {
                            crate::smp::load_root(next_cr3);
                        }
                    }
                    crate::arch::x86_64::user_segments::install(next_fs_base);
                    // This path entered the kernel through SYSCALL, so the active
                    // GS base is the per-CPU area and KERNEL_GS_BASE holds the
                    // outgoing user's value. Replace that shadow value before the
                    // enter-user helper swaps back to the newly selected thread.
                    crate::arch::x86_64::msr::wrmsr(
                        crate::arch::x86_64::msr::IA32_KERNEL_GS_BASE,
                        next_gs_base,
                    );
                    crate::arch::x86_64::fpu_ctx::fpu_switch_to(&mut s.scheduler.slab, next_id);
                    apply_fpu_gate_for(s.scheduler.slab.get(next_id));
                    apply_debug_state_for(s.scheduler.slab.get(next_id));
                    let pcc = current_cpu_user_ctx_mut();
                    *pcc = next_ctx;
                    if s.scheduler.slab.get(next_id).use_iretq_resume {
                        crate::smp::bkl_release();
                        enter_user_via_iretq(pcc as *const _);
                    }
                    crate::smp::bkl_release();
                    enter_user_via_sysret(pcc as *const _);
                    // unreachable
                }
                #[cfg(feature = "spec")]
                {
                    assert_eq!(crate::smp::bkl_holder(), crate::arch::get_cpu_id() + 1,
                        "syscall idle backedge must retain BKL ownership");
                    crate::smp::SYSCALL_IDLE_BACKEDGES.fetch_add(
                        1, core::sync::atomic::Ordering::Relaxed,
                    );
                }
                // Spurious wake: retain the BKL for the next iteration's
                // kernel-root park and single release before HLT.
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Specs
// ---------------------------------------------------------------------------

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_syscall_msrs() {
        arch::log("Running SYSCALL MSR setup tests...\n");
        efer_sce_set();
        star_kernel_user_pair();
        lstar_points_at_entry();
        fmask_clears_interrupt_flag();
        user_rflags_sanitizer_forces_interrupts();
        hosted_nt_native_call_accepts_complete_vectors();
        per_cpu_kernel_gs_base_set();
        dispatcher_emits_byte_for_sys_debug_put_char();
        debug_put_char_does_not_consume_stale_direct_handoff();
        debug_write_preserves_invoker_and_ipc_on_rejected_capture();
        repeated_debug_put_char_keeps_entry_invoker_running();
        debug_put_char_returns_to_budget_ready_invoker();
        debug_put_char_budget_miss_still_returns_to_invoker();
        debug_put_char_repairs_stale_blocked_invoker_state();
        debug_put_char_resolves_invoker_from_live_cpu_identity();
        live_identity_resolution_rejects_stale_and_ambiguous_owners();
        debug_put_char_prefers_active_user_over_same_identity_current();
        debug_put_char_prefers_active_user_after_domain_slice_expiry();
        debug_put_char_from_live_user_returns_without_scheduler_identity();
        debug_put_char_ignores_stale_hosted_current_without_entry_identity();
        debug_put_char_no_identity_clears_stale_direct_handoff();
        preferred_invoker_budget_failure_falls_back_to_ready_thread();
        tcb_resume_syscall_returns_to_invoker();
        marked_reply_cap_syscall_hands_off_to_caller();
        failed_composite_send_does_not_enter_receive_fanout();
        dispatcher_signals_unknown_via_max_rax();
        arch::log("SYSCALL MSR tests completed\n");
    }

    #[inline(never)]
    fn live_identity_resolution_rejects_stale_and_ambiguous_owners() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let _guard = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let physical = super::super::paging::read_cr3() & super::CR3_PADDR_MASK;
        let actual_root = owners.root_source(physical);
        let stale_root = owners.root_source(physical.checked_add(0x1000).unwrap());
        let (actual, duplicate, stale, identity) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let identity = super::LiveUserThreadIdentity {
                cr3: super::super::paging::read_cr3() & super::CR3_PADDR_MASK,
                fs_base: super::rdmsr(super::IA32_FS_BASE),
                gs_base: super::rdmsr(super::IA32_KERNEL_GS_BASE),
                cpu: crate::arch::get_cpu_id(),
            };

            let mut actual_tcb = Tcb::default();
            actual_tcb.state = ThreadStateType::Running;
            actual_tcb.sc = Some(0);
            actual_tcb.affinity = identity.cpu;
            actual_tcb.cpu_context.fs_base = identity.fs_base;
            actual_tcb.cpu_context.gs_base = identity.gs_base;
            let actual = s.scheduler.admit(actual_tcb);
            crate::invocation::derive_tcb_cap(s, actual, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            let mut duplicate_tcb = Tcb::default();
            duplicate_tcb.state = ThreadStateType::Running;
            duplicate_tcb.sc = Some(1);
            duplicate_tcb.affinity = identity.cpu;
            duplicate_tcb.cpu_context.fs_base = identity.fs_base;
            duplicate_tcb.cpu_context.gs_base = identity.gs_base;
            let duplicate = s.scheduler.admit(duplicate_tcb);
            crate::invocation::derive_tcb_cap(s, duplicate, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            let mut stale_tcb = Tcb::default();
            stale_tcb.state = ThreadStateType::Running;
            stale_tcb.sc = Some(2);
            stale_tcb.affinity = identity.cpu;
            stale_tcb.user_context.rax = 0xfeed_face;
            let stale = s.scheduler.admit(stale_tcb);
            crate::invocation::derive_tcb_cap(s, stale, crate::cte::TcbSlot::VSpace,
                Some(stale_root), 0).unwrap();

            s.scheduler.set_current(Some(stale));
            s.scheduler.set_active_user(None);
            (actual, duplicate, stale, identity)
        };

        unsafe {
            let s = KERNEL.get();
            assert_eq!(
                super::resolve_live_user_thread_in(&s.scheduler, identity),
                None,
                "an ambiguous architectural identity must never fall back to current"
            );
            s.scheduler.set_active_user(Some(actual));
            assert_eq!(
                super::resolve_live_user_thread_in(&s.scheduler, identity),
                Some(actual),
                "the exact active owner disambiguates same-address-space threads"
            );
            s.scheduler.set_active_user(None);
            s.scheduler.block(duplicate, ThreadStateType::Inactive);
            assert_eq!(
                super::resolve_live_user_thread_in(&s.scheduler, identity),
                Some(actual),
                "one exact architectural match must beat an unrelated current"
            );

            s.scheduler.block(actual, ThreadStateType::Inactive);
            assert_eq!(
                super::resolve_live_user_thread_in(&s.scheduler, identity),
                None,
                "no architectural match must not select the unrelated current"
            );
            assert_eq!(s.scheduler.slab.get(stale).state, ThreadStateType::Running);
            assert_eq!(s.scheduler.slab.get(stale).user_context.rax, 0xfeed_face);
            s.scheduler.block(stale, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, actual);
            crate::invocation::retire_tcb(s, duplicate);
            crate::invocation::retire_tcb(s, stale);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ live user identity rejects stale and ambiguous owners\n");
    }

    /// Phase 28f — `IA32_KERNEL_GS_BASE` on this CPU should point
    /// at this CPU's slot in `PER_CPU_SYSCALL`. After SYSCALL+swapgs
    /// the kernel addresses its slot via `gs:[...]`.
    #[inline(never)]
    fn per_cpu_kernel_gs_base_set() {
        let cpu = crate::arch::get_cpu_id() as usize;
        let expected = unsafe { (&raw const super::PER_CPU_SYSCALL[cpu]) as u64 };
        let actual = unsafe { super::rdmsr(super::IA32_KERNEL_GS_BASE) };
        assert_eq!(
            actual, expected,
            "BSP's IA32_KERNEL_GS_BASE should point at its PER_CPU_SYSCALL slot"
        );
        arch::log("  ✓ IA32_KERNEL_GS_BASE points at this CPU's slot\n");
    }

    #[inline(never)]
    fn efer_sce_set() {
        let efer = efer();
        assert!(efer & EFER_SCE != 0, "EFER.SCE must be set");
        arch::log("  ✓ EFER.SCE enables SYSCALL\n");
    }

    #[inline(never)]
    fn star_kernel_user_pair() {
        let star = star();
        let kcs = ((star >> 32) & 0xFFFF) as u16;
        let ucb = ((star >> 48) & 0xFFFF) as u16;
        assert_eq!(kcs, KERNEL_CS);
        assert_eq!(ucb, USER32_CS | 3);
        assert_eq!(ucb + 8, USER_DS);
        assert_eq!(ucb + 16, USER_CS);
        arch::log("  ✓ STAR produces ring-3 SYSRET SS + CS selectors\n");
    }

    #[inline(never)]
    fn lstar_points_at_entry() {
        let lstar = lstar();
        let entry = syscall_entry as u64;
        assert_eq!(lstar, entry, "LSTAR should point at the entry stub");
        arch::log("  ✓ LSTAR points to the SYSCALL entry stub\n");
    }

    #[inline(never)]
    fn fmask_clears_interrupt_flag() {
        let mask = fmask();
        assert!(mask & (1 << 9) != 0, "FMASK must clear IF on entry");
        assert!(mask & (1 << 10) != 0, "FMASK must clear DF on entry");
        arch::log("  ✓ FMASK clears IF and DF on entry\n");
    }

    #[inline(never)]
    fn user_rflags_sanitizer_forces_interrupts() {
        assert_eq!(sanitize_user_rflags(0), 0x202);
        assert_eq!(sanitize_user_rflags(1 << 9) & (1 << 9), 1 << 9);
        assert_eq!(sanitize_user_rflags(1 << 10) & (1 << 10), 1 << 10);
        assert_eq!(
            sanitize_user_rflags(1 << 8) & (1 << 8),
            1 << 8,
            "single-step remains debugger-controlled"
        );
        assert_eq!(sanitize_user_rflags(1 << 18) & (1 << 18), 0);
        arch::log("  ✓ user RFLAGS sanitizer keeps interrupts enabled\n");
    }

    #[inline(never)]
    fn hosted_nt_native_call_accepts_complete_vectors() {
        for length in HOSTED_NT_NATIVE_CALL_MIN_WORDS..=16 {
            let msginfo = (HOSTED_NT_NATIVE_CALL_LABEL << 12) | length;
            assert!(is_hosted_nt_native_call_msginfo(msginfo));
        }
        assert!(!is_hosted_nt_native_call_msginfo(
            HOSTED_NT_NATIVE_CALL_LABEL << 12
        ));
        assert!(!is_hosted_nt_native_call_msginfo(
            (HOSTED_NT_NATIVE_CALL_LABEL << 12) | 1
        ));
        assert!(!is_hosted_nt_native_call_msginfo(
            (HOSTED_NT_NATIVE_CALL_LABEL << 12) | 121
        ));
        assert!(!is_hosted_nt_native_call_msginfo(
            (HOSTED_NT_NATIVE_CALL_LABEL << 12) | (1 << 9) | 6
        ));
        assert!(!is_hosted_nt_native_call_msginfo((0x4e55 << 12) | 6));
        arch::log("  ✓ hosted NT native calls accept bounded complete vectors\n");
    }

    /// Phase 11d — integration test of the dispatcher. Builds a
    /// UserContext as the trap stub would and calls
    /// rust_syscall_dispatch directly. We can't trigger an actual
    /// SYSCALL from kernel mode and survive the sysretq (it'd land
    /// in ring 3 at a kernel RIP), so we exercise the same code
    /// path one frame higher up. Identical to what the entry stub
    /// does after register save.
    ///
    /// Phase 38c-followup — rax is preserved across SYSCALL
    /// (upstream ABI), so this spec asserts the dispatcher leaves
    /// the user's rax untouched rather than stamping a result.
    #[inline(never)]
    pub fn dispatcher_emits_byte_for_sys_debug_put_char() {
        // SysDebugPutChar = -12 (MCS layout). ABI: rdi = arg0 (byte).
        let ctx = super::current_cpu_user_ctx_mut();
        *ctx = UserContext::default();
        ctx.rdi = b'!' as u64;
        ctx.rax = 0xDEAD_BEEF;

        super::rust_syscall_dispatch(-12i64 as u64, 0);

        let ctx = super::current_cpu_user_ctx_mut();
        assert_eq!(
            ctx.rax, 0xDEAD_BEEF,
            "dispatcher must preserve user's rax (upstream ABI)"
        );
        arch::log("  ✓ rust_syscall_dispatch handles SysDebugPutChar\n");
    }

    #[inline(never)]
    fn debug_put_char_does_not_consume_stale_direct_handoff() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let (executive, target) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut executive_tcb = Tcb::default();
            executive_tcb.priority = 100;
            executive_tcb.state = ThreadStateType::Running;
            executive_tcb.sc = Some(0);
            executive_tcb.user_context.rax = 0x1111;
            let executive = s.scheduler.admit(executive_tcb);

            let mut target_tcb = Tcb::default();
            target_tcb.priority = 100;
            target_tcb.state = ThreadStateType::Running;
            target_tcb.sc = Some(1);
            target_tcb.user_context.rax = 0x2222;
            let target = s.scheduler.admit(target_tcb);

            s.scheduler.set_current(Some(executive));
            s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff = Some(target);

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(executive).user_context;
            ctx.rdi = b'?' as u64;
            (executive, target)
        };

        super::rust_syscall_dispatch(-12i64 as u64, 0);

        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(executive));
            assert_eq!(
                s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff,
                None
            );
            s.scheduler.block(target, ThreadStateType::Inactive);
            s.scheduler.block(executive, ThreadStateType::Inactive);
            s.scheduler.slab.free(target);
            s.scheduler.slab.free(executive);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ SysDebugPutChar ignores stale direct handoff\n");
    }

    fn debug_write_preserves_invoker_and_ipc_on_rejected_capture() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};
        let (invoker, peer) = unsafe {
            let state = KERNEL.get();
            state.scheduler.reset_queues();
            let mut tcb = Tcb::default();
            tcb.state = ThreadStateType::Running;
            tcb.priority = 100;
            tcb.sc = Some(0);
            tcb.msg_regs.fill(77);
            tcb.msg_regs[..4].copy_from_slice(&[11, 22, 33, 44]);
            tcb.user_context.rax = 0xdead_beef;
            let invoker = state.scheduler.admit(tcb);
            let mut tcb = Tcb::default();
            tcb.state = ThreadStateType::Running;
            tcb.priority = 100;
            tcb.sc = Some(1);
            let peer = state.scheduler.admit(tcb);
            state.scheduler.set_current(Some(invoker));
            state.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff = Some(peer);
            let context = super::current_cpu_user_ctx_mut();
            *context = state.scheduler.slab.get(invoker).user_context;
            context.rdi = 0x400000;
            context.rsi = 8;
            context.r13 = crate::invocation::REPLY_HANDOFF_MAGIC;
            (invoker, peer)
        };
        super::rust_syscall_dispatch(crate::syscalls::Syscall::SysDebugWrite as i32 as i64 as u64, 0);
        unsafe {
            let state = KERNEL.get();
            assert_eq!(state.scheduler.current(), Some(invoker));
            assert_eq!(state.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff, None);
            assert_eq!(&state.scheduler.slab.get(invoker).msg_regs[..4], &[11, 22, 33, 44]);
            assert!(state.scheduler.slab.get(invoker).msg_regs[4..].iter().all(|word| *word == 77));
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0xdead_beef);
            assert_eq!(state.scheduler.slab.get(peer).state, ThreadStateType::Running);
            state.scheduler.block(peer, ThreadStateType::Inactive);
            state.scheduler.block(invoker, ThreadStateType::Inactive);
            state.scheduler.slab.free(peer);
            state.scheduler.slab.free(invoker);
            state.scheduler.reset_queues();
        }
        arch::log("  SysDebugWrite preserves invoker and IPC on rejected capture\n");
    }

    #[inline(never)]
    fn repeated_debug_put_char_keeps_entry_invoker_running() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let (executive, peer) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut executive_tcb = Tcb::default();
            executive_tcb.priority = 100;
            executive_tcb.state = ThreadStateType::Running;
            executive_tcb.sc = Some(0);
            executive_tcb.user_context.rax = 0x1111;
            let executive = s.scheduler.admit(executive_tcb);

            let mut peer_tcb = Tcb::default();
            peer_tcb.priority = 100;
            peer_tcb.state = ThreadStateType::Running;
            peer_tcb.sc = Some(1);
            peer_tcb.user_context.rax = 0x2222;
            let peer = s.scheduler.admit(peer_tcb);

            s.scheduler.set_current(Some(executive));
            (executive, peer)
        };

        for &byte in b"serial-pressure" {
            unsafe {
                let s = KERNEL.get();
                s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff = Some(peer);
                let ctx = super::current_cpu_user_ctx_mut();
                *ctx = s.scheduler.slab.get(executive).user_context;
                ctx.rdi = byte as u64;
                ctx.r13 = crate::invocation::REPLY_HANDOFF_MAGIC;
            }

            super::rust_syscall_dispatch(-12i64 as u64, 0);

            unsafe {
                let s = KERNEL.get();
                assert_eq!(s.scheduler.current(), Some(executive));
                assert_eq!(
                    s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff,
                    None
                );
                assert_eq!(s.scheduler.slab.get(peer).state, ThreadStateType::Running);
            }
        }

        unsafe {
            let s = KERNEL.get();
            s.scheduler.block(peer, ThreadStateType::Inactive);
            s.scheduler.block(executive, ThreadStateType::Inactive);
            s.scheduler.slab.free(peer);
            s.scheduler.slab.free(executive);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ repeated SysDebugPutChar returns to the entry invoker\n");
    }

    #[inline(never)]
    fn debug_put_char_returns_to_budget_ready_invoker() {
        use crate::kernel::KERNEL;
        use crate::sched_context::SchedContext;
        use crate::tcb::{Tcb, ThreadStateType};

        let (executive, peer) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut executive_tcb = Tcb::default();
            executive_tcb.priority = 100;
            executive_tcb.state = ThreadStateType::Running;
            executive_tcb.sc = Some(0);
            executive_tcb.user_context.rax = 0x1111;
            let executive = s.scheduler.admit(executive_tcb);
            s.sched_contexts[0] = SchedContext::new(10, 10);
            s.sched_contexts[0].bound_tcb = Some(executive);

            let mut peer_tcb = Tcb::default();
            peer_tcb.priority = 100;
            peer_tcb.state = ThreadStateType::Running;
            peer_tcb.sc = Some(1);
            peer_tcb.user_context.rax = 0x2222;
            let peer = s.scheduler.admit(peer_tcb);
            s.sched_contexts[1] = SchedContext::new(10, 10);
            s.sched_contexts[1].bound_tcb = Some(peer);

            s.scheduler.set_current(Some(executive));
            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(executive).user_context;
            ctx.rdi = b'#' as u64;
            (executive, peer)
        };

        super::rust_syscall_dispatch(-12i64 as u64, 0);

        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(executive));
            assert_eq!(
                s.scheduler.slab.get(executive).state,
                ThreadStateType::Running
            );
            assert_eq!(s.scheduler.slab.get(peer).state, ThreadStateType::Running);
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x1111);
            s.sched_contexts[0] = SchedContext::new(0, 0);
            s.sched_contexts[1] = SchedContext::new(0, 0);
            s.scheduler.block(peer, ThreadStateType::Inactive);
            s.scheduler.block(executive, ThreadStateType::Inactive);
            s.scheduler.slab.free(peer);
            s.scheduler.slab.free(executive);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ SysDebugPutChar returns to budget-ready invoker\n");
    }

    #[inline(never)]
    fn debug_put_char_budget_miss_still_returns_to_invoker() {
        use crate::kernel::KERNEL;
        use crate::sched_context::SchedContext;
        use crate::tcb::{Tcb, ThreadStateType};

        let (executive, peer) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut executive_tcb = Tcb::default();
            executive_tcb.priority = 100;
            executive_tcb.state = ThreadStateType::Running;
            executive_tcb.sc = Some(0);
            executive_tcb.user_context.rax = 0x1111;
            let executive = s.scheduler.admit(executive_tcb);
            s.sched_contexts[0] = SchedContext::new(100, 1);
            s.sched_contexts[0].bound_tcb = Some(executive);

            let mut peer_tcb = Tcb::default();
            peer_tcb.priority = 90;
            peer_tcb.state = ThreadStateType::Running;
            peer_tcb.sc = Some(1);
            peer_tcb.user_context.rax = 0x2222;
            let peer = s.scheduler.admit(peer_tcb);
            s.sched_contexts[1] = SchedContext::new(10, 10);
            s.sched_contexts[1].bound_tcb = Some(peer);

            s.scheduler.set_current(Some(executive));
            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(executive).user_context;
            ctx.rdi = b'%' as u64;
            (executive, peer)
        };

        super::rust_syscall_dispatch(-12i64 as u64, 0);

        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(executive));
            assert_eq!(
                s.scheduler.slab.get(executive).state,
                ThreadStateType::Running
            );
            assert_eq!(s.scheduler.slab.get(peer).state, ThreadStateType::Running);
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x1111);
            s.sched_contexts[0] = SchedContext::new(0, 0);
            s.sched_contexts[1] = SchedContext::new(0, 0);
            s.scheduler.block(peer, ThreadStateType::Inactive);
            s.scheduler.block(executive, ThreadStateType::Inactive);
            s.scheduler.slab.free(peer);
            s.scheduler.slab.free(executive);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ SysDebugPutChar ignores caller budget miss\n");
    }

    #[inline(never)]
    fn debug_put_char_repairs_stale_blocked_invoker_state() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let executive = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut executive_tcb = Tcb::default();
            executive_tcb.priority = 100;
            executive_tcb.state = ThreadStateType::Running;
            executive_tcb.sc = Some(0);
            executive_tcb.user_context.rax = 0x3333;
            let executive = s.scheduler.admit(executive_tcb);
            s.scheduler.reset_queues();
            s.scheduler.slab.get_mut(executive).state = ThreadStateType::BlockedOnReceive;
            s.scheduler.set_current(Some(executive));

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(executive).user_context;
            ctx.rdi = b'&' as u64;
            executive
        };

        super::rust_syscall_dispatch(-12i64 as u64, 0);

        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(executive));
            assert_eq!(
                s.scheduler.slab.get(executive).state,
                ThreadStateType::Running
            );
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x3333);
            s.scheduler.block(executive, ThreadStateType::Inactive);
            s.scheduler.slab.free(executive);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ SysDebugPutChar repairs stale blocked invoker state\n");
    }

    #[inline(never)]
    fn debug_put_char_resolves_invoker_from_live_cpu_identity() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let physical = super::super::paging::read_cr3() & super::CR3_PADDR_MASK;
        let actual_root = owners.root_source(physical);
        let stale_root = owners.root_source(physical.checked_add(0x1000).unwrap());
        let (actual, stale) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let live_fs = super::rdmsr(super::IA32_FS_BASE);
            let live_gs = super::rdmsr(super::IA32_KERNEL_GS_BASE);

            let mut actual_tcb = Tcb::default();
            actual_tcb.priority = 100;
            actual_tcb.state = ThreadStateType::Running;
            actual_tcb.sc = Some(0);
            actual_tcb.cpu_context.fs_base = live_fs;
            actual_tcb.cpu_context.gs_base = live_gs;
            actual_tcb.user_context.rax = 0x4444;
            let actual = s.scheduler.admit(actual_tcb);
            crate::invocation::derive_tcb_cap(s, actual, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            let mut stale_tcb = Tcb::default();
            stale_tcb.priority = 90;
            stale_tcb.state = ThreadStateType::BlockedOnReceive;
            stale_tcb.sc = Some(1);
            stale_tcb.user_context.rax = 0x5555;
            let stale = s.scheduler.admit(stale_tcb);
            crate::invocation::derive_tcb_cap(s, stale, crate::cte::TcbSlot::VSpace,
                Some(stale_root), 0).unwrap();

            s.scheduler.set_current(Some(stale));
            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(actual).user_context;
            ctx.rdi = b'@' as u64;
            (actual, stale)
        };

        drop(preparation);

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(actual));
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x4444);
            assert_eq!(
                s.scheduler.slab.get(stale).state,
                ThreadStateType::BlockedOnReceive
            );
            s.scheduler.block(actual, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, actual);
            crate::invocation::retire_tcb(s, stale);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ SysDebugPutChar resolves invoker from live CPU identity\n");
    }

    #[inline(never)]
    fn debug_put_char_prefers_active_user_over_same_identity_current() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let actual_root = owners.root_source(super::super::paging::read_cr3() & super::CR3_PADDR_MASK);
        let (actual, stale) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let live_fs = super::rdmsr(super::IA32_FS_BASE);
            let live_gs = super::rdmsr(super::IA32_KERNEL_GS_BASE);

            let mut stale_tcb = Tcb::default();
            stale_tcb.priority = 90;
            stale_tcb.state = ThreadStateType::Running;
            stale_tcb.sc = Some(1);
            stale_tcb.cpu_context.fs_base = live_fs;
            stale_tcb.cpu_context.gs_base = live_gs;
            stale_tcb.user_context.rax = 0x5555;
            let stale = s.scheduler.admit(stale_tcb);
            crate::invocation::derive_tcb_cap(s, stale, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            let mut actual_tcb = Tcb::default();
            actual_tcb.priority = 100;
            actual_tcb.state = ThreadStateType::Running;
            actual_tcb.sc = Some(0);
            actual_tcb.cpu_context.fs_base = live_fs;
            actual_tcb.cpu_context.gs_base = live_gs;
            actual_tcb.user_context.rax = 0x6666;
            let actual = s.scheduler.admit(actual_tcb);
            crate::invocation::derive_tcb_cap(s, actual, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            s.scheduler.set_current(Some(stale));
            s.scheduler.set_active_user(Some(actual));
            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(actual).user_context;
            ctx.rdi = b'^' as u64;
            (actual, stale)
        };

        drop(preparation);

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(actual));
            assert_eq!(s.scheduler.active_user(), Some(actual));
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x6666);
            assert_eq!(
                s.scheduler.slab.get(stale).user_context.rax,
                0x5555,
                "stale current must not receive the active user's syscall frame"
            );
            s.scheduler.block(actual, ThreadStateType::Inactive);
            s.scheduler.block(stale, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, actual);
            crate::invocation::retire_tcb(s, stale);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ SysDebugPutChar prefers active user over same-vspace current\n");
    }

    #[inline(never)]
    fn debug_put_char_prefers_active_user_after_domain_slice_expiry() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let actual_root = owners.root_source(super::super::paging::read_cr3() & super::CR3_PADDR_MASK);
        let actual = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let live_fs = super::rdmsr(super::IA32_FS_BASE);
            let live_gs = super::rdmsr(super::IA32_KERNEL_GS_BASE);

            let mut actual_tcb = Tcb::default();
            actual_tcb.priority = 100;
            actual_tcb.state = ThreadStateType::Running;
            actual_tcb.sc = Some(0);
            actual_tcb.domain = 3;
            actual_tcb.cpu_context.fs_base = live_fs;
            actual_tcb.cpu_context.gs_base = live_gs;
            actual_tcb.user_context.rax = 0x7777;
            let actual = s.scheduler.admit(actual_tcb);
            crate::invocation::derive_tcb_cap(s, actual, crate::cte::TcbSlot::VSpace,
                Some(actual_root), 0).unwrap();

            s.scheduler.cur_domain = 0;
            s.scheduler.set_current(None);
            s.scheduler.set_active_user(Some(actual));
            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(actual).user_context;
            ctx.rdi = b'~' as u64;
            actual
        };

        drop(preparation);

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(actual));
            assert_eq!(s.scheduler.active_user(), Some(actual));
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x7777);
            s.scheduler.block(actual, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, actual);
            s.scheduler.cur_domain = 0;
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ SysDebugPutChar ignores current-domain drift for active user\n");
    }

    #[inline(never)]
    fn debug_put_char_from_live_user_returns_without_scheduler_identity() {
        use crate::kernel::KERNEL;

        unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();
            s.scheduler.set_current(None);
            s.scheduler.set_active_user(None);

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = UserContext::new_zero();
            ctx.rax = 0x8888;
            ctx.rdi = b'?' as u64;
        }

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), None);
            assert_eq!(s.scheduler.active_user(), None);
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x8888);
            s.scheduler.reset_queues();
        }
        arch::log("  ✓ SysDebugPutChar returns without scheduler identity\n");
    }

    #[inline(never)]
    fn debug_put_char_ignores_stale_hosted_current_without_entry_identity() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let physical = super::super::paging::read_cr3() & super::CR3_PADDR_MASK;
        let stale_root = owners.root_source(physical.checked_add(0x1000).unwrap());
        let stale = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut stale_tcb = Tcb::default();
            stale_tcb.priority = 100;
            stale_tcb.state = ThreadStateType::Running;
            stale_tcb.sc = Some(0);
            stale_tcb.hosted_syscalls = true;
            let stale = s.scheduler.admit(stale_tcb);
            crate::invocation::derive_tcb_cap(s, stale, crate::cte::TcbSlot::VSpace,
                Some(stale_root), 0).unwrap();
            s.scheduler.set_current(Some(stale));
            s.scheduler.set_active_user(None);

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = UserContext::new_zero();
            ctx.rax = 0x9999;
            ctx.rdi = b'+' as u64;
            stale
        };

        drop(preparation);

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(stale));
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0x9999);
            s.scheduler.block(stale, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, stale);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ SysDebugPutChar ignores stale hosted current\n");
    }

    #[inline(never)]
    fn debug_put_char_no_identity_clears_stale_direct_handoff() {
        use crate::kernel::KERNEL;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let physical = super::super::paging::read_cr3() & super::CR3_PADDR_MASK;
        let stale_root = owners.root_source(physical.checked_add(0x1000).unwrap());
        let (stale, peer) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut stale_tcb = Tcb::default();
            stale_tcb.priority = 100;
            stale_tcb.state = ThreadStateType::Running;
            stale_tcb.sc = Some(0);
            stale_tcb.hosted_syscalls = true;
            let stale = s.scheduler.admit(stale_tcb);
            crate::invocation::derive_tcb_cap(s, stale, crate::cte::TcbSlot::VSpace,
                Some(stale_root), 0).unwrap();

            let mut peer_tcb = Tcb::default();
            peer_tcb.priority = 90;
            peer_tcb.state = ThreadStateType::Running;
            peer_tcb.sc = Some(1);
            peer_tcb.user_context.rax = 0xaaaa;
            let peer = s.scheduler.admit(peer_tcb);

            s.scheduler.set_current(Some(stale));
            s.scheduler.set_active_user(None);
            s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff = Some(peer);

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = UserContext::new_zero();
            ctx.rax = 0xbbbb;
            ctx.rdi = b'-' as u64;
            (stale, peer)
        };

        drop(preparation);

        super::rust_syscall_dispatch(-12i64 as u64, 1);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(stale));
            assert_eq!(
                s.scheduler.nodes[crate::arch::get_cpu_id() as usize].direct_handoff,
                None
            );
            assert_eq!(super::current_cpu_user_ctx_mut().rax, 0xbbbb);
            assert_eq!(s.scheduler.slab.get(peer).user_context.rax, 0xaaaa);
            s.scheduler.block(peer, ThreadStateType::Inactive);
            s.scheduler.block(stale, ThreadStateType::Inactive);
            s.scheduler.slab.free(peer);
            crate::invocation::retire_tcb(s, stale);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ SysDebugPutChar clears stale handoff without identity\n");
    }

    #[inline(never)]
    fn preferred_invoker_budget_failure_falls_back_to_ready_thread() {
        use crate::cap::{Cap, PPtr};
        use crate::cte::{MdbId, TcbSlot};
        use crate::kernel::{KernelState, KERNEL};
        use crate::sched_context::SchedContext;
        use crate::syscalls::InvocationLabel;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let (invoker, target, peer, cnode_idx) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let cnode_idx = s.alloc_cnode().expect("invoker CSpace backing");
            let target_slot = 3;

            let mut invoker_tcb = Tcb::default();
            invoker_tcb.priority = 50;
            invoker_tcb.state = ThreadStateType::Running;
            invoker_tcb.sc = Some(0);
            let invoker = s.scheduler.try_admit_cap(invoker_tcb).expect("invoker TCB");
            s.sched_contexts[0] = SchedContext::new(100, 1);
            s.sched_contexts[0].bound_tcb = Some(invoker);

            let mut target_tcb = Tcb::default();
            target_tcb.priority = 40;
            target_tcb.state = ThreadStateType::Inactive;
            target_tcb.sc = Some(1);
            let target = s.scheduler.try_admit_cap(target_tcb).expect("target TCB");
            s.sched_contexts[1] = SchedContext::new(10, 10);
            s.sched_contexts[1].bound_tcb = Some(target);

            let mut peer_tcb = Tcb::default();
            peer_tcb.priority = 100;
            peer_tcb.state = ThreadStateType::Running;
            peer_tcb.sc = Some(2);
            let peer = s.scheduler.try_admit_cap(peer_tcb).expect("peer TCB");
            s.sched_contexts[2] = SchedContext::new(10, 10);
            s.sched_contexts[2].bound_tcb = Some(peer);

            let cnode_cap = Cap::CNode {
                ptr: KernelState::cnode_ptr(cnode_idx),
                radix: 5,
                guard_size: 59,
                guard: 0,
            };
            s.cnodes[cnode_idx].0[target_slot].set_cap(&Cap::Thread {
                tcb: PPtr::<crate::cap::Tcb>::new(target.0 as u64).expect("nonzero tcb id"),
            });
            let source = owners.cap_source_in(s, cnode_cap);
            crate::invocation::derive_tcb_cap(s, invoker, TcbSlot::CSpace, Some(source), 0).unwrap();
            s.scheduler.set_current(Some(invoker));

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(invoker).user_context;
            ctx.rdi = target_slot as u64;
            ctx.rsi = (InvocationLabel::TCBResume as u64) << 12;
            (invoker, target, peer, cnode_idx)
        };

        drop(preparation);
        super::rust_syscall_dispatch(-1i64 as u64, 0);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_ne!(s.scheduler.current(), Some(invoker));
            assert_eq!(
                s.scheduler.slab.get(invoker).state,
                ThreadStateType::BlockedOnBudget
            );
            assert_eq!(s.scheduler.slab.get(target).state, ThreadStateType::Running);
            assert_eq!(s.scheduler.slab.get(peer).state, ThreadStateType::Running);
            s.sched_contexts[0] = SchedContext::new(0, 0);
            s.sched_contexts[1] = SchedContext::new(0, 0);
            s.sched_contexts[2] = SchedContext::new(0, 0);
            s.scheduler.block(peer, ThreadStateType::Inactive);
            s.scheduler.block(target, ThreadStateType::Inactive);
            s.scheduler.block(invoker, ThreadStateType::Inactive);
            s.scheduler.slab.free(peer);
            crate::invocation::delete_cap_slot(s, MdbId::pack(cnode_idx as u32, 3)).unwrap();
            assert!(s.scheduler.slab.try_get(target).is_none());
            crate::invocation::retire_tcb(s, invoker);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ preferred invoker budget miss falls back once\n");
    }

    #[inline(never)]
    fn tcb_resume_syscall_returns_to_invoker() {
        use crate::cap::{Cap, PPtr};
        use crate::cte::{MdbId, TcbSlot};
        use crate::kernel::{KernelState, KERNEL};
        use crate::syscalls::InvocationLabel;
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let (invoker, target, cnode_idx) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let mut invoker_tcb = Tcb::default();
            invoker_tcb.priority = 50;
            invoker_tcb.state = ThreadStateType::Running;
            invoker_tcb.sc = Some(0);
            let invoker = s.scheduler.try_admit_cap(invoker_tcb).expect("invoker TCB");

            let mut target_tcb = Tcb::default();
            target_tcb.priority = 40;
            target_tcb.state = ThreadStateType::Inactive;
            target_tcb.sc = Some(1);
            let target = s.scheduler.try_admit_cap(target_tcb).expect("target TCB");

            let cnode_idx = s.alloc_cnode().expect("invoker CSpace backing");
            let cnode_cap = Cap::CNode {
                ptr: KernelState::cnode_ptr(cnode_idx),
                radix: 5,
                guard_size: 59,
                guard: 0,
            };
            s.cnodes[cnode_idx].0[1].set_cap(&Cap::Thread {
                tcb: PPtr::<crate::cap::Tcb>::new(target.0 as u64).expect("nonzero tcb id"),
            });
            let source = owners.cap_source_in(s, cnode_cap);
            crate::invocation::derive_tcb_cap(s, invoker, TcbSlot::CSpace, Some(source), 0).unwrap();
            s.scheduler.set_current(Some(invoker));

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(invoker).user_context;
            ctx.rdi = 1;
            ctx.rsi = (InvocationLabel::TCBResume as u64) << 12;
            (invoker, target, cnode_idx)
        };

        drop(preparation);
        super::rust_syscall_dispatch(-1i64 as u64, 0);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(invoker));
            assert_eq!(s.scheduler.slab.get(target).state, ThreadStateType::Running);
            s.scheduler.block(target, ThreadStateType::Inactive);
            s.scheduler.block(invoker, ThreadStateType::Inactive);
            crate::invocation::delete_cap_slot(s, MdbId::pack(cnode_idx as u32, 1)).unwrap();
            assert!(s.scheduler.slab.try_get(target).is_none());
            crate::invocation::retire_tcb(s, invoker);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ TCBResume syscall return keeps the invoker\n");
    }

    #[inline(never)]
    fn marked_reply_cap_syscall_hands_off_to_caller() {
        use crate::cap::Cap;
        use crate::cte::{MdbId, TcbSlot};
        use crate::kernel::{KernelState, KERNEL};
        use crate::tcb::{Tcb, ThreadStateType};

        let preparation = crate::spec::KernelGuard::acquire();
        let mut owners = crate::asid::spec::RootOwners::new();
        let (server, caller, reply_idx, cnode_idx) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();

            let cnode_idx = s.alloc_cnode().expect("server CSpace backing");
            let reply_idx = s.alloc_reply().expect("reply object");
            s.cnodes[cnode_idx].0[2].set_cap(&Cap::Reply {
                ptr: KernelState::reply_ptr(reply_idx),
                can_grant: true,
            });

            let mut caller_tcb = Tcb::default();
            caller_tcb.priority = 40;
            caller_tcb.state = ThreadStateType::BlockedOnReply;
            caller_tcb.sc = Some(1);
            let caller = s.scheduler.try_admit_cap(caller_tcb).expect("caller TCB");
            s.sched_contexts[1].bound_tcb = Some(caller);
            assert!(s.sched_contexts[1].reply_head.is_none());

            let mut server_tcb = Tcb::default();
            server_tcb.priority = 255;
            server_tcb.state = ThreadStateType::Running;
            server_tcb.sc = None;
            server_tcb.active_sc = Some(1);
            let cnode_cap = Cap::CNode {
                ptr: KernelState::cnode_ptr(cnode_idx),
                radix: 5,
                guard_size: 59,
                guard: 0,
            };
            let server = s.scheduler.try_admit_cap(server_tcb).expect("server TCB");
            let source = owners.cap_source_in(s, cnode_cap);
            crate::invocation::derive_tcb_cap(s, server, TcbSlot::CSpace, Some(source), 0).unwrap();

            crate::reply::offer(s, server, reply_idx as u16);
            crate::reply::bind_call(s, caller, server, Some(reply_idx as u16));
            s.scheduler.on_sc_gained(server);
            assert_eq!(s.scheduler.slab.get(caller).donated_sc, Some(1));
            assert_eq!(s.scheduler.slab.get(server).sc, Some(1));
            s.scheduler.set_current(Some(server));

            let ctx = super::current_cpu_user_ctx_mut();
            *ctx = s.scheduler.slab.get(server).user_context;
            ctx.rdi = 2;
            ctx.rsi = 1;
            ctx.r10 = 0x5250;
            ctx.r13 = crate::invocation::REPLY_HANDOFF_MAGIC;
            (server, caller, reply_idx, cnode_idx)
        };

        drop(preparation);
        super::rust_syscall_dispatch(-1i64 as u64, 0);

        unsafe {
            let _guard = crate::spec::KernelGuard::acquire();
            let s = KERNEL.get();
            assert_eq!(s.scheduler.current(), Some(caller));
            assert_eq!(s.scheduler.slab.get(caller).state, ThreadStateType::Running);
            assert_eq!(s.scheduler.slab.get(caller).msg_regs[0], 0x5250);
            assert_eq!(s.scheduler.slab.get(server).active_sc, None);
            assert_eq!(s.scheduler.slab.get(server).sc, None);
            assert_eq!(s.scheduler.slab.get(caller).sc, Some(1));
            assert_eq!(s.sched_contexts[1].reply_head, None);
            assert_eq!(s.replies[reply_idx].bound_tcb, None);
            s.scheduler.block(caller, ThreadStateType::Inactive);
            s.scheduler.block(server, ThreadStateType::Inactive);
            crate::invocation::retire_tcb(s, caller);
            crate::invocation::delete_cap_slot(s, MdbId::pack(cnode_idx as u32, 2)).unwrap();
            crate::invocation::retire_tcb(s, server);
            s.scheduler.reset_queues();
            drop(owners);
        }
        arch::log("  ✓ marked Reply-cap SysCall dispatch hands off to the caller\n");
    }

    fn failed_composite_send_does_not_enter_receive_fanout() {
        let thread = crate::tcb::TcbId(7);
        assert!(!super::completed_receive_for_invoker(
            crate::syscalls::Syscall::SysNBSendRecv,
            thread,
            Some(thread),
            Some(thread),
            false,
        ));
        assert!(super::completed_receive_for_invoker(
            crate::syscalls::Syscall::SysNBSendRecv,
            thread,
            Some(thread),
            Some(thread),
            true,
        ));
        arch::log("  ✓ failed composite send bypasses receive-result fanout\n");
    }

    /// Phase 38c-followup — unknown syscalls are still rejected,
    /// but `rax` is preserved (no longer stamped with u64::MAX).
    /// The dispatcher just logs `[unknown syscall]` and returns;
    /// userspace would normally see this via a fault delivery to
    /// the parent's fault EP.
    #[inline(never)]
    pub fn dispatcher_signals_unknown_via_max_rax() {
        let ctx = super::current_cpu_user_ctx_mut();
        *ctx = UserContext::default();
        ctx.rax = 0xFEED_CAFE;
        super::rust_syscall_dispatch(99u64, 0);
        let ctx = super::current_cpu_user_ctx_mut();
        assert_eq!(
            ctx.rax, 0xFEED_CAFE,
            "kernel preserves rax even on unknown-syscall exit"
        );
        arch::log("  ✓ rust_syscall_dispatch flags unknown syscalls\n");
    }
}
