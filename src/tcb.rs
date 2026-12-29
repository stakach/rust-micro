//! Thread Control Block — kernel-side state of a single thread.
//!
//! Mirrors `seL4/include/object/structures.h::tcb_t` (the
//! arch-independent fields). This phase keeps the struct simple
//! enough that the scheduler can act on it; arch register state,
//! IPC buffer pointer, and the bound-notification linkage land in
//! later phases as those features come online.
//!
//! TCBs live in a fixed-size slab (`TcbSlab` below). Every reference
//! into the slab is by `TcbId` rather than raw pointer — that lets
//! us implement intrusive scheduler links without `unsafe` and
//! without lifetime gymnastics. In the production kernel a TCB
//! lives at a fixed kernel-half address and is reachable via a
//! `PPtr<Tcb>`; bridging the two representations is the job of a
//! tiny `unsafe` accessor in a later phase.

use crate::region::align_up;
use crate::types::seL4_Word as Word;

// ---------------------------------------------------------------------------
// Discriminants must match `enum _thread_state` in
// seL4/include/object/structures.h byte-for-byte so the values we
// store in the `ThreadState` bitfield match what userspace
// introspection expects.
// ---------------------------------------------------------------------------

#[repr(u64)]
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default)]
pub enum ThreadStateType {
    #[default]
    Inactive = 0,
    Running = 1,
    Restart = 2,
    BlockedOnReceive = 3,
    BlockedOnSend = 4,
    BlockedOnReply = 5,
    BlockedOnNotification = 6,
    /// VTX-only — kept here so the discriminant matches seL4 even
    /// though we never enter this state without VT-x support.
    RunningVM = 7,
    Idle = 8,
    /// Budget-exhausted, waiting for the next refill to mature.
    /// Models upstream MCS's release queue. Distinct from
    /// `Inactive` (= suspended): `mcs_tick`'s maturity scan revives
    /// ONLY this state — a deliberately suspended thread must stay
    /// down until an explicit Resume (SCHED0000 asserts exactly
    /// that while the suspended spinner's SC keeps maturing).
    BlockedOnBudget = 9,
}

impl ThreadStateType {
    /// True if this thread is eligible to run on the CPU. The
    /// scheduler only enqueues threads whose state is runnable.
    pub const fn is_runnable(self) -> bool {
        matches!(self, ThreadStateType::Running | ThreadStateType::Restart)
    }

    pub const fn from_u64(v: u64) -> Option<Self> {
        match v {
            0 => Some(Self::Inactive),
            1 => Some(Self::Running),
            2 => Some(Self::Restart),
            3 => Some(Self::BlockedOnReceive),
            4 => Some(Self::BlockedOnSend),
            5 => Some(Self::BlockedOnReply),
            6 => Some(Self::BlockedOnNotification),
            7 => Some(Self::RunningVM),
            8 => Some(Self::Idle),
            9 => Some(Self::BlockedOnBudget),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// TcbId — slab index. Deliberately small (u16) so `Option<TcbId>` is
// 4 bytes via niche optimisation only when wrapped manually; we keep
// the explicit `Option<TcbId>` form for clarity.
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
#[repr(transparent)]
pub struct TcbId(pub u16);

impl TcbId {
    pub const fn raw(self) -> u16 {
        self.0
    }
}

// ---------------------------------------------------------------------------
// The TCB itself. Fields are public so the scheduler / IPC paths can
// mutate them directly; we don't hide behind setters because every
// kernel module is part of the same trust boundary.
// ---------------------------------------------------------------------------

pub const NUM_PRIORITIES: usize = 256;
pub const MAX_PRIORITY: u8 = (NUM_PRIORITIES - 1) as u8;

/// Maximum number of message-register words we stage on the TCB.
/// Sized to bound TCB size — `seL4_MsgMaxLength` is 120 words
/// (960 B), but only the first 4 ride in registers; the rest live
/// in the per-TCB IPC buffer page already. Long-IPC paths copy
/// words past the scratch area directly from sender's IPC buffer
/// to receiver's at handoff time so we don't need 120 words on
/// every TCB. See `endpoint::transfer_long_msg`.
///
/// 34 (was 20) so architecture fault replies fit entirely in the
/// staging area. AArch64's `TIMEOUT_REPLY_MESSAGE` contains 34
/// registers and must be available while the kernel restores a
/// checkpointed passive server.
pub const SCRATCH_MSG_LEN: usize = 34;

/// Per-TCB kernel stack size. seL4 uses 4 KiB; we match that.
pub const KERNEL_STACK_BYTES: usize = 4096;

/// Architecture-private CPU context. Mirrors `tcbContext` in seL4.
/// On x86_64 we store the kernel stack pointer (used by the
/// switch_context primitive in `arch::x86_64::context`) and the
/// CR3 the thread runs against.
#[derive(Copy, Clone, Debug, Default)]
#[repr(C)]
pub struct CpuContext {
    /// Kernel-stack pointer at the moment this thread was last
    /// switched out. The switch primitive saves callee-saved
    /// registers onto the stack first; reading the regs back is
    /// implicit in `pop` after the swap.
    pub ksp: u64,
    /// Page-table root the CPU loads when this thread is scheduled
    /// (CR3 on x86_64). Zero means "no per-thread vspace, keep
    /// whatever's loaded".
    pub cr3: u64,
    /// IA32_FS_BASE — userspace TLS anchor. Set by SysSetTLSBase or
    /// the TCBSetTLSBase invocation. Restored on dispatch so each
    /// thread sees its own `%fs:0` reads.
    pub fs_base: u64,
    /// The user `%gs` base — the Windows TEB anchor (`%gs:[0x30]` = TEB self,
    /// `%gs:[0x60]` = PEB). Set by the `TCBSetTLSBase` invocation with a non-zero
    /// selector (`a3`). Restored on dispatch into `IA32_KERNEL_GS_BASE`, so the
    /// `swapgs` on the return-to-user makes `%gs` the thread's TEB while the
    /// kernel keeps its per-CPU `%gs`.
    pub gs_base: u64,
}

/// 512-byte, 16-byte-aligned x86 FXSAVE region carried on each TCB.
/// Ownership follows the thread across context switches and CPU migration.
#[cfg(target_arch = "x86_64")]
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct FxArea(pub [u8; 512]);

#[cfg(target_arch = "x86_64")]
impl FxArea {
    /// A valid FINIT FXSAVE image: FCW=0x037F (offset 0) and
    /// MXCSR=0x1F80 (offset 24); everything else zero (abridged FTW =
    /// all-empty). `fxrstor` of this never #GPs — unlike a zeroed area,
    /// no reserved MXCSR bit is set. Used as the default until the boot
    /// template (identical content) stamps in at allocation.
    pub const FINIT: FxArea = {
        let mut b = [0u8; 512];
        b[0] = 0x7F; // FCW low  \ = 0x037F
        b[1] = 0x03; // FCW high /
        b[24] = 0x80; // MXCSR low  \ = 0x1F80
        b[25] = 0x1F; // MXCSR high /
        FxArea(b)
    };
}

/// AArch64 SIMD/FP state stored beside each TCB. The exception frame uses the
/// same FPCR/FPSR followed by Q0..Q31 layout, so switches are bounded copies.
#[cfg(target_arch = "aarch64")]
#[repr(C, align(16))]
#[derive(Copy, Clone, Debug)]
pub struct Aarch64FpuState {
    pub fpcr: u64,
    pub fpsr: u64,
    pub q: [u128; 32],
}

#[cfg(target_arch = "aarch64")]
impl Aarch64FpuState {
    pub const ZERO: Self = Self {
        fpcr: 0,
        fpsr: 0,
        q: [0; 32],
    };
}

#[derive(Debug)]
pub struct Tcb {
    pub state: ThreadStateType,
    /// Priority used for scheduling decisions. 0..255.
    pub priority: u8,
    /// Maximum-controllable-priority — caps what one thread can
    /// raise another's priority to via `TCB::SetPriority`. Mirrors
    /// `tcbMCP` in seL4.
    pub mcp: u8,
    /// Single domain only for now. `tcbDomain` in seL4.
    pub domain: u8,
    /// Remaining timeslice in scheduler ticks (non-MCS).
    pub time_slice: u32,
    /// User-mode IPC-buffer virtual address.
    pub ipc_buffer: Word,
    /// Where CR8 accesses of this thread go: an address in its VSpace, or 0 to fault on them.
    #[cfg(target_arch = "x86_64")]
    pub task_priority: Word,
    /// Intrusive scheduler-list links. `None` for a thread that
    /// isn't currently enqueued.
    pub sched_next: Option<TcbId>,
    pub sched_prev: Option<TcbId>,
    /// Intrusive endpoint-queue links. Used while the thread is
    /// blocked on an Endpoint or Notification. `None` when not
    /// queued. Mirrors `tcbEPNext` / `tcbEPPrev` in seL4.
    pub ep_next: Option<TcbId>,
    pub ep_prev: Option<TcbId>,
    /// Message info for the in-flight IPC (label / length / extra
    /// caps). Set on send-side, read on receive-side.
    pub ipc_label: Word,
    pub ipc_length: u32,
    /// Tiny in-kernel message register buffer. Long messages use the
    /// per-thread IPC buffer page (mapped at `ipc_buffer`); the
    /// short fast-path uses just these registers. Staged here so
    /// specs can verify the byte-by-byte transfer without setting up
    /// real virtual memory.
    pub msg_regs: [Word; SCRATCH_MSG_LEN],
    /// IPC badge stamped onto the message during a badged-send. The
    /// receiver reads it as the seL4 `badge` syscall return.
    pub ipc_badge: Word,
    /// Architecture context for context-switching.
    pub cpu_context: CpuContext,
    /// Actual MDB-participating references, installed only after slab admission.
    cap_slots: [crate::cte::Cte; 5],
    /// Saved user-mode register state for SYSCALL/SYSRET. The
    /// arch-specific syscall dispatcher copies the in-flight
    /// SYSCALL_SAVE area into here on entry and back out before
    /// sysretq, so each thread's user state survives across
    /// schedule() calls.
    pub user_context: crate::arch::UserContext,
    /// Phase 15b — non-MCS reply tracking. When this thread is on
    /// the receive side of a Call, `reply_to` holds the TCB of the
    /// caller that's waiting for SysReply. seL4 calls this
    /// `tcbCaller` and stores it in a dedicated CSpace slot;
    /// we keep it as a direct TcbId to skip the cap-derivation
    /// dance (added later in Phase 17).
    pub reply_to: Option<TcbId>,
    /// Phase 20 — bound notification slot index (within the
    /// kernel notification pool). `None` if not bound.
    pub bound_notification: Option<u16>,
    /// Phase 28c — CPU affinity (0..MAX_CPUS). The thread is enqueued
    /// onto this CPU's per-CPU runqueue; only that CPU runs it. seL4
    /// calls this `tcbAffinity`. Migration is a later phase.
    pub affinity: u32,
    /// Phase 32c — bound SchedContext (kernel-pool index, +1
    /// matching the `Cap::SchedContext` PPtr encoding so 0 = "no
    /// SC bound"). seL4 calls this `tcbSchedContext`. Once the PIT
    /// MCS integration lands (Phase 32d/e), the per-tick refill
    /// charge debits this SC instead of `time_slice`.
    pub sc: Option<u16>,
    /// Phase 33c — currently-charged SchedContext. While set, the
    /// thread runs on this SC's budget instead of `sc` (donation
    /// across `seL4_Call`). seL4 calls this `tcbActiveSchedContext`.
    /// Cleared on `seL4_Reply` so the donated SC reverts to its
    /// owner.
    pub active_sc: Option<u16>,
    /// SC pool index this thread has an outstanding
    /// `SchedContext_YieldTo` against. seL4's `tcbYieldTo`. The
    /// consumed-report syscall return is written lazily when this
    /// thread is next dispatched (upstream activateThread →
    /// schedContext_completeYieldTo).
    pub yield_to: Option<u16>,
    /// Phase 34d — caps staged for transfer on the next IPC. Set
    /// by `handle_send` when `msginfo.extraCaps > 0`: the kernel
    /// reads `caps_or_badges[]` out of the sender's IPC buffer,
    /// looks each cptr up in the sender's CSpace, and stores the
    /// resulting cap here. Cleared by the IPC transfer step,
    /// which copies them into the receiver's CNode at the slots
    /// the receiver named in `receiveIndex`.
    pub pending_extra_caps: [crate::cap::Cap; 3],
    /// The sender CTE each staged cap was read from. IPC transfer derives the receiver's copy
    /// from this exact slot (seL4 `cteInsert`), so revoking the source reaches the copy.
    pub pending_extra_cap_sources: [Option<crate::cte::MdbId>; 3],
    pub pending_extra_caps_count: u8,
    /// Number of extra caps the kernel transferred INTO this thread's
    /// receive slots on its last successful Recv. Surfaced in the
    /// `extraCaps` field of the message-info the Recv returns so
    /// userspace (e.g. the serial server's connect handler) can verify
    /// it received the frame caps it expects.
    pub received_extra_caps: u8,
    /// seL4 `capsUnwrapped`: bit `i` is set when extra cap `i` named the endpoint the message
    /// arrived on, so only its badge was delivered (in `caps_or_badges[i]`).
    pub received_caps_unwrapped: u8,
    /// Phase 36d — reply slot the thread offered when it issued
    /// `Recv` (or `Wait`) and is happy to receive Call IPCs. The
    /// pool index points at a `Reply` object that the kernel will
    /// bind to the caller when a Call lands on this thread. The
    /// caller then wakes via Send-on-Cap::Reply, which uses the
    /// bound TCB to find them. `None` means "I'm a passive
    /// receiver — no Reply available; fall back to the legacy
    /// `reply_to` stash". Cleared once a Call binds the Reply.
    pub pending_reply: Option<u16>,
    /// TCB woken by the send half of a composite reply+receive syscall.
    /// If the receive half is later satisfied by a bound notification
    /// instead of endpoint IPC, the scheduler should let this replied
    /// thread consume the reply before the receiver continues.
    pub composite_reply_handoff: Option<TcbId>,
    /// Phase 43 — set on the sender side when the queued IPC is a
    /// Call (vs plain Send). When a receiver later pops this sender
    /// off the endpoint queue, it must transition the sender into
    /// `BlockedOnReply` and bind the receiver's reply slot, instead
    /// of just making the sender runnable. Without this flag the
    /// sender resumes from `seL4_Call` reading stale `user_context`
    /// registers — manifests as "GetMR(0) != ~msg" in
    /// CANCEL_BADGED_SENDS_0001 etc.
    pub blocked_is_call: bool,
    /// Carries the `can_grant` bit from the sender's cap into the
    /// queued state, so a late-arriving receiver knows whether to
    /// transfer extra caps. Without this, IPCRIGHTS0003's queued
    /// no-grant Send would still smuggle a cap to the receiver.
    pub blocked_can_grant: bool,
    /// Set by `seL4_TCB_WriteRegisters(resume=true)` to flag the
    /// thread for the iretq-based resume path. Sysretq clobbers
    /// RCX (with RIP) and R11 (with RFLAGS), so a written context
    /// where those registers have meaningful user-set values needs
    /// iretq instead. Cleared at next syscall entry.
    pub use_iretq_resume: bool,
    /// Phase 43 — `seL4_TCBFlag_*` bitset (e.g. `fpuDisabled`).
    /// Only stored / round-tripped today; the kernel doesn't enforce
    /// any flag yet. FPU0003 / FPU0004 in sel4test verify the
    /// SetFlags round-trip.
    pub flags: u64,
    /// Whether this thread is currently linked into a ready queue.
    /// The single source of truth for queue membership — maintained
    /// ONLY by `ReadyQueues::enqueue*`/`dequeue`. `dequeue` is a
    /// no-op when false, so blocking or freeing a thread that isn't
    /// enqueued can't corrupt the intrusive list. (SC-donation
    /// rework step 1 — pure plumbing, no scheduling-policy change.)
    pub enqueued: bool,
    /// Diagnostic projection of the outgoing Call's donation. This is not execution
    /// or return authority: only the reciprocal Reply chain and SC head own that.
    pub donated_sc: Option<u16>,
    /// Orthogonal execution exclusion. Zero means no hold; generations never repeat.
    pub(crate) execution_hold: u64,
    /// Exact outstanding Call, independent of the receiver's latest legacy reply stash.
    pub call_reply: Option<crate::reply::ReplyNode>,
    /// Allocation-free node for the explicit legacy no-Reply-cap IPC ABI.
    pub legacy_reply: crate::reply::Reply,
    /// Per-thread hardware-debug state (CONFIG_HARDWARE_DEBUG_API).
    /// Mirrors seL4's `user_breakpoint_state_t`.
    pub debug: crate::arch::DebugState,
    #[cfg(target_arch = "x86_64")]
    pub deferred_debug: Option<crate::arch::x86_64::exceptions::DeferredDebugTrap>,
    #[cfg(target_arch = "aarch64")]
    pub deferred_debug: Option<crate::arch::aarch64::exceptions::DeferredDebugTrap>,
    /// Fault-type of the in-flight fault this thread is blocked on
    /// (0 = none; otherwise a `seL4_Fault_*` discriminant: 2 =
    /// UnknownSyscall, 3 = UserException, 6 = VMFault). Replying to
    /// a faulter follows upstream `handleFaultReply` semantics —
    /// per-type register writeback + restart-vs-Inactive — instead
    /// of the normal IPC message fan-out (which would stomp the
    /// faulter's registers). Cleared on fault reply and on
    /// `WriteRegisters(resume=true)` (upstream `restart()` cancels
    /// the fault).
    pub pending_fault: u8,
    /// The reply to the call or fault this thread waits in only resumes it: its registers were
    /// replaced meanwhile (`TCBWriteLegacyContext`). The reply consumes it; a new system call or
    /// fault clears it, for a wait that ended in another way.
    pub reply_resumes_only: bool,
    /// Hosted-syscall mode (opt-in, per-thread). When `true`, raw
    /// Windows `syscall` instructions are delivered as
    /// `seL4_Fault_UnknownSyscall` to the thread's fault handler
    /// instead of being dispatched as native seL4 syscalls. Needed for
    /// hosted Windows (NT) processes, whose stubs put a Windows SSN in
    /// rax and arbitrary args in rdx that can collide with the seL4
    /// syscall-number range (e.g. GWLP_WNDPROC = -4 ==
    /// SysNBSendWait). The userspace-ntos native ntdll envelope is
    /// allowed through as a real seL4 Call by syscall_entry.rs. Set
    /// once via `seL4_TCB_SetHostedSyscalls`; never cleared. Threads
    /// that make ordinary seL4 syscalls (the executive, sel4test)
    /// leave this `false` and are completely unaffected.
    pub hosted_syscalls: bool,
    /// Saved x86 FPU (x87/SSE) register file. Live state is held
    /// in the hardware while this thread owns a core's FPU; it is
    /// `fxsave`d here on a switch-away / cross-core migration and
    /// `fxrstor`d on switch-to. Initialised to a valid FINIT image.
    #[cfg(target_arch = "x86_64")]
    pub fpu_state: FxArea,
    #[cfg(target_arch = "aarch64")]
    pub aarch64_fpu_state: Aarch64FpuState,
}

impl Default for Tcb {
    fn default() -> Self {
        Self {
            state: ThreadStateType::Inactive,
            priority: 0,
            mcp: 0,
            domain: 0,
            time_slice: 0,
            ipc_buffer: 0,
            #[cfg(target_arch = "x86_64")]
            task_priority: 0,
            sched_next: None,
            sched_prev: None,
            ep_next: None,
            ep_prev: None,
            ipc_label: 0,
            ipc_length: 0,
            msg_regs: [0; SCRATCH_MSG_LEN],
            ipc_badge: 0,
            cpu_context: CpuContext {
                ksp: 0,
                cr3: 0,
                fs_base: 0,
                gs_base: 0,
            },
            cap_slots: [crate::cte::Cte::null(); 5],
            user_context: crate::arch::UserContext::new_zero(),
            reply_to: None,
            bound_notification: None,
            affinity: 0,
            sc: None,
            active_sc: None,
            yield_to: None,
            pending_extra_caps: [crate::cap::Cap::Null; 3],
            pending_extra_cap_sources: [None; 3],
            pending_extra_caps_count: 0,
            received_extra_caps: 0,
            received_caps_unwrapped: 0,
            pending_reply: None,
            composite_reply_handoff: None,
            blocked_is_call: false,
            blocked_can_grant: false,
            use_iretq_resume: false,
            flags: 0,
            enqueued: false,
            donated_sc: None,
            execution_hold: 0,
            call_reply: None,
            legacy_reply: crate::reply::Reply::new(),
            debug: crate::arch::DebugState::new(),
            #[cfg(target_arch = "x86_64")]
            deferred_debug: None,
            #[cfg(target_arch = "aarch64")]
            deferred_debug: None,
            pending_fault: 0,
            reply_resumes_only: false,
            hosted_syscalls: false,
            #[cfg(target_arch = "x86_64")]
            fpu_state: FxArea::FINIT,
            #[cfg(target_arch = "aarch64")]
            aarch64_fpu_state: Aarch64FpuState::ZERO,
        }
    }
}

impl Tcb {
    /// Empty polls and notifications carry no message. Keep the saved IPC metadata and the
    /// architectural return image coherent, including paths reprojected by the syscall tail.
    pub(crate) fn set_empty_ipc_result(&mut self, badge: Word) {
        self.ipc_label = 0;
        self.ipc_length = 0;
        self.received_extra_caps = 0;
        self.received_caps_unwrapped = 0;
        self.ipc_badge = badge;
        self.msg_regs.fill(0);
        crate::arch::set_ipc_return(&mut self.user_context, badge, 0, &[]);
    }

    pub fn cspace_root(&self) -> crate::cap::Cap {
        self.cap_slot(crate::cte::TcbSlot::CSpace).cap()
    }

    pub fn vspace_root(&self) -> crate::cap::Cap {
        self.cap_slot(crate::cte::TcbSlot::VSpace).cap()
    }

    pub fn ipc_buffer_cap(&self) -> crate::cap::Cap {
        self.cap_slot(crate::cte::TcbSlot::IpcBuffer).cap()
    }

    pub fn ipc_buffer_send_paddr(&self) -> Word {
        self.ipc_buffer_paddr_for(false)
    }

    pub fn ipc_buffer_receive_paddr(&self) -> Word {
        self.ipc_buffer_paddr_for(true)
    }

    fn ipc_buffer_paddr_for(&self, receive: bool) -> Word {
        use crate::cap::{Cap, FrameRights};
        let Cap::Frame { ptr, size, rights, is_device: false, .. } = self.ipc_buffer_cap() else {
            return 0;
        };
        let buffer_bytes = crate::ipc_buffer::SIZE_BYTES as u64;
        if self.ipc_buffer == 0 || self.ipc_buffer & (buffer_bytes - 1) != 0
            || matches!(rights, FrameRights::KernelOnly)
            || (receive && !matches!(rights, FrameRights::ReadWrite))
        {
            return 0;
        }
        let frame_bytes = 1u64 << size.bits();
        let offset = self.ipc_buffer & (frame_bytes - 1);
        if offset + buffer_bytes > frame_bytes {
            return 0;
        }
        ptr.addr().checked_add(offset).unwrap_or(0)
    }

    pub fn fault_handler_cap(&self) -> crate::cap::Cap {
        self.cap_slot(crate::cte::TcbSlot::FaultHandler).cap()
    }

    pub fn timeout_endpoint_cap(&self) -> crate::cap::Cap {
        self.cap_slot(crate::cte::TcbSlot::Timeout).cap()
    }

    pub(crate) fn cap_slot(&self, slot: crate::cte::TcbSlot) -> &crate::cte::Cte {
        &self.cap_slots[slot as usize]
    }

    pub(crate) fn cap_slot_mut(&mut self, slot: crate::cte::TcbSlot) -> &mut crate::cte::Cte {
        &mut self.cap_slots[slot as usize]
    }

    pub fn internal_caps_are_empty(&self) -> bool {
        self.cap_slots.iter().all(|slot| {
            matches!(slot.cap(), crate::cap::Cap::Null) && slot.parent().is_none()
                && slot.child_count() == 0
        })
    }

    pub fn has_current_vspace(&self) -> bool {
        crate::asid::root_is_current(&self.vspace_root())
    }

    pub(crate) fn update_cap_cache(&mut self, slot: crate::cte::TcbSlot, cap: crate::cap::Cap) {
        use crate::cap::Cap;
        use crate::cte::TcbSlot;
        match slot {
            TcbSlot::VSpace => {
                self.cpu_context.cr3 = match cap {
                    Cap::PML4 { ptr, .. } => ptr.addr(),
                    _ => {
                        #[cfg(target_arch = "x86_64")]
                        { crate::arch::x86_64::paging::kernel_root_cr3() }
                        #[cfg(not(target_arch = "x86_64"))]
                        { 0 }
                    }
                };
                // The address names nothing in another VSpace.
                #[cfg(target_arch = "x86_64")]
                {
                    self.task_priority = 0;
                }
            }
            TcbSlot::IpcBuffer => {
                self.ipc_buffer = 0;
            }
            _ => {}
        }
    }

    /// ASID-pool retirement invalidates a held root even while the TCB retains its capability.
    /// Never select a stale cached user root, nor use zero (which means keep the current CR3).
    #[cfg(target_arch = "x86_64")]
    pub fn vm_root_cr3(&self) -> u64 {
        if let crate::cap::Cap::PML4 { ptr, .. } = self.vspace_root() {
            if self.has_current_vspace() {
                return ptr.addr();
            }
        }
        let root = crate::arch::x86_64::paging::kernel_root_cr3();
        assert_ne!(root, 0, "invalid user root requires the boot-captured kernel root");
        root
    }

    pub const fn is_runnable(&self) -> bool {
        self.state.is_runnable() && !self.execution_held()
    }

    pub const fn execution_held(&self) -> bool {
        self.execution_hold != 0
    }

    /// Upstream MCS `isSchedulable`: eligible to be picked by the
    /// scheduler only if runnable AND holding a scheduling context.
    /// A *passive* thread (no SC — a server whose SC was unbound, or
    /// one that donated its SC away on a reply) stays runnable so it
    /// can pair in IPC, but is never enqueued or chosen — it runs
    /// only on a donated SC received via a Call. Mirrors
    /// `seL4/include/kernel/thread.h::isSchedulable` (budget
    /// exhaustion already parks threads as BlockedOnBudget, which is
    /// not runnable, so we don't model release-queue membership here).
    pub const fn is_schedulable(&self) -> bool {
        self.is_runnable() && self.sc.is_some()
    }
}

// ---------------------------------------------------------------------------
// Slab — fixed-size pool of TCBs addressed by `TcbId`.
// ---------------------------------------------------------------------------

/// Maximum live TCBs in the kernel. Picks a small bound so the slab
/// is BSS-allocatable without alloc() and a `Scheduler` value fits on
/// the kernel stack with margin. Production seL4 uses real Untyped
/// retypes for TCBs and there is no upper bound; raising this here
/// costs ~128 bytes per TCB in BSS plus stack when a Scheduler is
/// constructed in a spec, so we keep it modest until phases that
/// actually need more.
pub const MAX_TCBS: usize = 320;

impl Drop for Tcb {
    fn drop(&mut self) {
        assert!(self.internal_caps_are_empty(), "TCB internal CTEs must be drained before drop");
    }
}

#[derive(Debug)]
pub struct TcbSlab {
    pub entries: [Option<Tcb>; MAX_TCBS],
}

impl TcbSlab {
    pub const fn new() -> Self {
        Self {
            entries: [const { None }; MAX_TCBS],
        }
    }

    /// Insert a TCB at the next free slot. Returns the assigned id,
    /// or `None` if the slab is full.
    pub fn alloc(&mut self, tcb: Tcb) -> Option<TcbId> {
        self.alloc_from(tcb, 0)
    }

    /// Allocate a TCB identity that can be encoded in a non-null `Cap::Thread` pointer. Slot zero
    /// represents the bootstrap kernel context and is never a capability-backed object.
    pub fn alloc_cap_tcb(&mut self, tcb: Tcb) -> Option<TcbId> {
        self.alloc_from(tcb, 1)
    }

    pub fn available_cap_slots(&self) -> usize {
        self.entries[1..]
            .iter()
            .filter(|slot| slot.is_none())
            .count()
    }

    fn alloc_from(&mut self, tcb: Tcb, first: usize) -> Option<TcbId> {
        assert!(tcb.internal_caps_are_empty(), "TCB references are installed after admission");
        for (i, slot) in self.entries.iter_mut().enumerate().skip(first) {
            if slot.is_none() {
                *slot = Some(tcb);
                // Stamp the boot-captured FINIT FPU template so the
                // first `fxrstor` of this thread restores valid state
                // (SMP FPU save/restore). The `Default` is already a
                // valid FINIT image; this just adopts the canonical
                // boot-captured one for fidelity.
                #[cfg(target_arch = "x86_64")]
                crate::arch::x86_64::fpu_ctx::stamp_template(&mut slot.as_mut().unwrap().fpu_state);
                return Some(TcbId(i as u16));
            }
        }
        None
    }

    #[track_caller]
    pub fn get(&self, id: TcbId) -> &Tcb {
        self.entries[id.0 as usize]
            .as_ref()
            .expect("TcbSlab::get on empty slot")
    }

    /// Defensive read for paths that may walk stale TCB IDs left
    /// behind in scheduler queues by spec teardown (or in production
    /// by a path that frees a TCB without dequeueing it first). Used
    /// by queue traversal helpers like `peek_top_with_affinity`.
    pub fn try_get(&self, id: TcbId) -> Option<&Tcb> {
        self.entries.get(id.0 as usize).and_then(|e| e.as_ref())
    }

    #[track_caller]
    pub fn get_mut(&mut self, id: TcbId) -> &mut Tcb {
        self.entries[id.0 as usize]
            .as_mut()
            .expect("TcbSlab::get_mut on empty slot")
    }

    pub fn free(&mut self, id: TcbId) {
        assert!(self.get(id).internal_caps_are_empty(), "TCB internal CTEs must be drained before free");
        self.entries[id.0 as usize] = None;
    }
}

// ---------------------------------------------------------------------------
// Helpers shared with the scheduler.
// ---------------------------------------------------------------------------

/// Round a virtual address up to the natural alignment of a TCB
/// block (`1 << TCB_SIZE_BITS` bytes). Used by the boot/rootserver
/// placement code in a later phase.
pub fn tcb_align_up(addr: Word) -> Word {
    align_up(addr, crate::object_type::TCB_SIZE_BITS)
}

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_tcb() {
        let _guard = crate::spec::KernelGuard::acquire();
        arch::log("Running TCB tests...\n");
        thread_state_runnable();
        slab_alloc_get_free();
        super::vspace_spec::run();
        super::ipc_buffer_spec::run();
        arch::log("TCB tests completed\n");
    }

    fn thread_state_runnable() {
        assert!(ThreadStateType::Running.is_runnable());
        assert!(ThreadStateType::Restart.is_runnable());
        assert!(!ThreadStateType::Inactive.is_runnable());
        assert!(!ThreadStateType::BlockedOnReceive.is_runnable());
        assert!(!ThreadStateType::BlockedOnNotification.is_runnable());
        assert!(!ThreadStateType::Idle.is_runnable());
        // from_u64 rejects out-of-range.
        assert_eq!(ThreadStateType::from_u64(99), None);
        // and accepts every valid discriminant.
        for v in 0u64..=8 {
            assert!(ThreadStateType::from_u64(v).is_some());
        }
        arch::log("  ✓ thread state runnability matches seL4 convention\n");
    }

    fn slab_alloc_get_free() {
        let mut slab = TcbSlab::new();
        let mut tcb = Tcb::default();
        tcb.priority = 42;
        tcb.state = ThreadStateType::Running;
        let id = slab.alloc(tcb).unwrap();
        assert_eq!(id, TcbId(0));
        assert_eq!(slab.get(id).priority, 42);
        slab.get_mut(id).priority = 99;
        assert_eq!(slab.get(id).priority, 99);
        slab.free(id);
        // After free, the slot is empty and re-allocation reuses it.
        let id2 = slab.alloc(Tcb::default()).unwrap();
        assert_eq!(id2, TcbId(0));
        arch::log("  ✓ TcbSlab alloc / get_mut / free\n");
    }
}

#[cfg(feature = "spec")]
#[path = "tcb_vspace_spec.rs"]
mod vspace_spec;

#[cfg(feature = "spec")]
#[path = "tcb_ipc_buffer_spec.rs"]
mod ipc_buffer_spec;
