//! Phase 16 — invocation dispatcher.
//!
//! Mirrors `seL4/src/object/objecttype.c::decodeInvocation`. When
//! a `SysSend` / `SysCall` lands on a non-Endpoint cap, this is
//! where we go to dispatch on the cap type + invocation label.
//!
//! Each cap type owns the decoding of its own invocation methods.
//! For now we wire up:
//!   * `Cap::Untyped`   → UntypedRetype (the allocator)
//!   * `Cap::CNode`     → Copy / Mint / Move / Mutate / Delete
//!   * `Cap::Thread`    → Suspend / Resume / SetPriority
//!
//! Invocation label decoding follows seL4's convention: the first
//! word of the IPC MessageInfo carries the label in its high bits.
//! We expose helpers on the generated `InvocationLabel` enum.

use crate::cap::{Cap, PAddr, PPtr};
use crate::cspace::lookup_cap;
use crate::cte::{Cte, MdbId, TcbSlot};
use crate::error::{KException, KResult, SyscallError};
use crate::kernel::{CteCursor, KernelState, KERNEL};
use crate::object_type::ObjectType;
use crate::syscall_handler::SyscallArgs;
use crate::syscalls::InvocationLabel;
use crate::tcb::TcbId;
use crate::types::{seL4_Error, seL4_Word as Word};

#[path = "../crates/sel4-rt/src/legacy_context.rs"]
pub(crate) mod legacy_context_protocol;
#[path = "invocation/legacy_context.rs"]
mod legacy_context;
#[path = "invocation/execution_hold.rs"]
mod execution_hold;
#[path = "invocation/reply_binding.rs"]
mod reply_binding;
#[path = "invocation/vspace_binding.rs"]
mod vspace_binding;
#[cfg(target_arch = "x86_64")]
#[path = "invocation/task_priority.rs"]
mod task_priority;
#[cfg(all(feature = "spec", target_arch = "x86_64"))]
pub(crate) use task_priority::invoke_for_spec as invoke_task_priority_for_spec;
#[path = "invocation/passive_worker_unbind.rs"]
mod passive_worker_unbind;

/// Single-letter tag for the cap kind — used by `inv_log` so the
/// trace fits on one line and is easy to grep for. Keep in sync
/// with the `decode_invocation` match arms.
fn inv_cap_tag(c: &Cap) -> &'static str {
    match c {
        Cap::Untyped { .. } => "Ut",
        Cap::CNode { .. } => "Cn",
        Cap::Thread { .. } => "Tcb",
        Cap::IrqControl => "IrC",
        Cap::IrqHandler { .. } => "IrH",
        Cap::Frame { .. } => "Fr",
        Cap::PageTable { .. } => "PT",
        Cap::PageDirectory { .. } => "PD",
        Cap::Pdpt { .. } => "PDPT",
        Cap::PML4 { .. } => "PML4",
        Cap::AsidControl => "AsC",
        Cap::AsidPool { .. } => "AsP",
        Cap::SchedContext { .. } => "SC",
        Cap::SchedControl { .. } => "SCtl",
        Cap::Reply { .. } => "Rep",
        Cap::Endpoint { .. } => "Ep",
        Cap::Notification { .. } => "Ntfn",
        Cap::IOPort { .. } => "IoP",
        Cap::IOPortControl => "IoPC",
        Cap::IoSpace { .. } => "IoS",
        Cap::IoPageTable { .. } => "IoPT",
        Cap::Null => "Null",
        _ => "??",
    }
}

/// Print a small u64 in decimal via `crate::arch::log`. Avoids
/// pulling in `format!` in #[no_std].
fn log_dec(mut v: u64) {
    if v == 0 {
        crate::arch::log("0");
        return;
    }
    let mut buf = [b'0'; 8];
    let mut i = 8;
    while v > 0 && i > 0 {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        crate::arch::log(s);
    }
}

/// One-line trace for an invocation entry — emits e.g.
/// `<inv cap=Ut label=1 xc=0>`. Disabled by default; flip the const
/// to true to enable while diagnosing sel4test failures.
const INV_TRACE: bool = false;

fn inv_log_entry(target: &Cap, label_n: u64, xc: u8) {
    if !INV_TRACE {
        return;
    }
    crate::arch::log("<inv cap=");
    crate::arch::log(inv_cap_tag(target));
    crate::arch::log(" label=");
    log_dec(label_n);
    crate::arch::log(" xc=");
    log_dec(xc as u64);
    crate::arch::log(">\n");
}

fn inv_log_exit(result: &KResult<()>) {
    if !INV_TRACE {
        return;
    }
    match result {
        Ok(()) => crate::arch::log("<inv ok>\n"),
        Err(KException::SyscallError(SyscallError { code })) => {
            crate::arch::log("<inv ERR=");
            log_dec(*code as u64);
            crate::arch::log(">\n");
        }
        Err(_) => crate::arch::log("<inv ERR=?>\n"),
    }
}

/// Hook called from `handle_send` so SysSend/SysCall entries are
/// visible even when target lookup fails (which short-circuits
/// `decode_invocation`'s own tracing).
pub fn handle_send_log_entry(cptr: u64, mi_word: u64, call: bool) {
    if !INV_TRACE {
        return;
    }
    crate::arch::log(if call {
        "<send call cptr="
    } else {
        "<send cptr="
    });
    log_hex(cptr);
    let info = crate::types::seL4_MessageInfo_t { words: [mi_word] };
    crate::arch::log(" label=");
    log_dec(info.label());
    crate::arch::log(" len=");
    log_dec(info.length() as u64);
    crate::arch::log(" xc=");
    log_dec(info.extra_caps() as u64);
    crate::arch::log(">\n");
}

pub fn handle_send_log_lookup_err(e: &KException) {
    if !INV_TRACE {
        return;
    }
    match e {
        KException::SyscallError(SyscallError { code }) => {
            crate::arch::log("<send-lookup-ERR=");
            log_dec(*code as u64);
            crate::arch::log(">\n");
        }
        _ => crate::arch::log("<send-lookup-ERR=?>\n"),
    }
}

fn log_hex(mut v: u64) {
    crate::arch::log("0x");
    if v == 0 {
        crate::arch::log("0");
        return;
    }
    let mut buf = [b'0'; 16];
    let mut i = 16;
    while v > 0 && i > 0 {
        i -= 1;
        let nib = (v & 0xF) as u8;
        buf[i] = if nib < 10 {
            b'0' + nib
        } else {
            b'a' + (nib - 10)
        };
        v >>= 4;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        crate::arch::log(s);
    }
}

/// Like `log_hex` but without the `0x` prefix — for inline use.
pub fn log_hex_u64(mut v: u64) {
    if v == 0 {
        crate::arch::log("0");
        return;
    }
    let mut buf = [b'0'; 16];
    let mut i = 16;
    while v > 0 && i > 0 {
        i -= 1;
        let nib = (v & 0xF) as u8;
        buf[i] = if nib < 10 {
            b'0' + nib
        } else {
            b'a' + (nib - 10)
        };
        v >>= 4;
    }
    if let Ok(s) = core::str::from_utf8(&buf[i..]) {
        crate::arch::log(s);
    }
}

/// Decode an invocation against a non-Endpoint cap. Called from
/// the IPC dispatcher when SysSend/SysCall targets a non-IPC cap.
pub fn decode_invocation(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    // Decode the invocation label from MessageInfo.
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let label_n = info.label();
    let xc_count = unsafe {
        KERNEL
            .get()
            .scheduler
            .slab
            .get(invoker)
            .pending_extra_caps_count
    };
    inv_log_entry(&target, label_n, xc_count);

    // Reply MessageInfo labels belong to the blocked caller's protocol, not the kernel's
    // invocation opcode space. Decode a Reply before interpreting any invocation label.
    if matches!(target, Cap::Reply { .. }) {
        let result = decode_reply(target, args, invoker);
        inv_log_exit(&result);
        return result;
    }

    let label = match InvocationLabel::from_u64(label_n) {
        Some(l) => l,
        None => {
            let r = Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidArgument,
            )));
            inv_log_exit(&r);
            return r;
        }
    };
    let result = match target {
        Cap::Untyped { .. } => decode_untyped(target, label, args, invoker),
        Cap::CNode { .. } => decode_cnode(target, label, args, invoker),
        Cap::Thread { .. } => decode_tcb(target, label, args, invoker),
        Cap::IrqControl => decode_irq_control(label, args, invoker),
        Cap::IrqHandler { irq } => decode_irq_handler(irq, label, args, invoker),
        Cap::Frame { .. } => decode_frame(target, label, args, invoker),
        Cap::PageTable { .. } => decode_page_table(target, label, args, invoker),
        #[cfg(target_arch = "aarch64")]
        Cap::PML4 { .. } => decode_aarch64_vspace(target, label, args),
        #[cfg(target_arch = "x86_64")]
        Cap::PML4 { .. } => decode_x86_vspace(target, label, args, invoker),
        #[cfg(target_arch = "x86_64")]
        Cap::PageDirectory { .. } => decode_page_directory(target, label, args, invoker),
        #[cfg(target_arch = "x86_64")]
        Cap::Pdpt { .. } => decode_pdpt(target, label, args, invoker),
        Cap::AsidControl => decode_asid_control(label, args, invoker),
        Cap::AsidPool { .. } => decode_asid_pool(target, label, args, invoker),
        Cap::SchedContext { .. } => decode_sched_context(target, label, args, invoker),
        Cap::SchedControl { core } => decode_sched_control(core, label, args, invoker),
        Cap::Reply { .. } => unreachable!("Reply was dispatched before invocation labels"),
        Cap::Domain => decode_domain(label, args, invoker),
        #[cfg(target_arch = "x86_64")]
        Cap::IOPort {
            first_port,
            last_port,
        } => decode_io_port(first_port, last_port, label, args, invoker),
        #[cfg(target_arch = "x86_64")]
        Cap::IOPortControl => decode_io_port_control(label, args, invoker),
        // Phase 44 — VT-d. IoPageTable caps take Map/Unmap; IoSpace
        // caps have no invocations of their own.
        #[cfg(target_arch = "x86_64")]
        Cap::IoPageTable { .. } => decode_x86_iopt(target, label, args, invoker),
        #[cfg(target_arch = "x86_64")]
        Cap::IoSpace { .. } => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
        Cap::Null => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        ))),
        // Other cap types not yet wired — surface InvalidCapability
        // so user code spots the gap rather than silently no-op.
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    };
    inv_log_exit(&result);
    result
}

#[cfg(target_arch = "x86_64")]
fn decode_x86_vspace(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::X86VSpaceQueryPage => decode_x86_vspace_query_page(target, args, invoker),
        InvocationLabel::X86VSpaceSynchronizeProcessors => {
            decode_x86_vspace_synchronize_processors(target, args, invoker)
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

/// The physical root a VSpace capability names, while its ASID still belongs to that root.
#[cfg(target_arch = "x86_64")]
fn live_x86_vspace_root(target: Cap) -> KResult<u64> {
    match target {
        Cap::PML4 { ptr, mapped: true, asid }
            if asid != 0 && pml4_paddr_for_asid(asid) == ptr.addr() =>
        {
            Ok(ptr.addr())
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        ))),
    }
}

/// Reply only once every processor that may run this VSpace has executed a serializing
/// instruction, so earlier stores on each of them are visible to all. No mapping changes.
/// A processor that does not hold the VSpace must load CR3 to run it, which serializes too.
#[cfg(target_arch = "x86_64")]
fn decode_x86_vspace_synchronize_processors(
    target: Cap,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    if info.length() != 0 || info.extra_caps() != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }
    let root = live_x86_vspace_root(target)?;
    crate::smp::retire_vspace_translations(root);
    unsafe {
        KERNEL.get().scheduler.slab.get_mut(invoker).ipc_length = 0;
    }
    Ok(())
}

#[cfg(target_arch = "x86_64")]
fn decode_x86_vspace_query_page(
    target: Cap,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    if info.length() < 1 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_TruncatedMessage,
        )));
    }
    let root = live_x86_vspace_root(target)?;

    // Only the public user half and its explicitly admitted KUSER leaf may
    // be inspected through this invocation. A caller cannot probe the kernel
    // half merely by holding a VSpace root capability.
    let address = args.a2;
    let page = address & !0xfff;
    let admitted = crate::arch::x86_64::vspace::user_mapping_range(page, 12)
        || page == crate::arch::x86_64::vspace::KUSER_SHARED_DATA_VADDR;
    if !admitted {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }

    let present = unsafe { crate::arch::x86_64::usermode::page_present_in_pml4(root, address) };
    unsafe {
        let tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
        tcb.msg_regs[0] = present as u64;
        tcb.ipc_length = 1;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Frame invocations (Phase 19).
// ---------------------------------------------------------------------------

fn decode_frame(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageMap => decode_frame_map(target, args, invoker),
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageUnmap => decode_frame_unmap(target, args, invoker),
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageMapIO => decode_x86_iomap(target, args, invoker),
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageGetAddress => decode_frame_get_address(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageMap => decode_frame_map(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageUnmap => decode_frame_unmap(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageGetAddress => decode_frame_get_address(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageClean_Data
        | InvocationLabel::ARMPageInvalidate_Data
        | InvocationLabel::ARMPageCleanInvalidate_Data
        | InvocationLabel::ARMPageUnify_Instruction => {
            decode_aarch64_frame_flush(target, label, args)
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

#[cfg(target_arch = "aarch64")]
fn aarch64_cache_operation(
    label: InvocationLabel,
) -> Option<crate::arch::aarch64::vspace::CacheOperation> {
    use crate::arch::aarch64::vspace::CacheOperation;
    match label {
        InvocationLabel::ARMPageClean_Data | InvocationLabel::ARMVSpaceClean_Data => {
            Some(CacheOperation::CleanData)
        }
        InvocationLabel::ARMPageInvalidate_Data | InvocationLabel::ARMVSpaceInvalidate_Data => {
            Some(CacheOperation::InvalidateData)
        }
        InvocationLabel::ARMPageCleanInvalidate_Data
        | InvocationLabel::ARMVSpaceCleanInvalidate_Data => {
            Some(CacheOperation::CleanInvalidateData)
        }
        InvocationLabel::ARMPageUnify_Instruction | InvocationLabel::ARMVSpaceUnify_Instruction => {
            Some(CacheOperation::UnifyInstruction)
        }
        _ => None,
    }
}

#[cfg(target_arch = "aarch64")]
fn decode_aarch64_frame_flush(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    if info.length() < 2 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_TruncatedMessage,
        )));
    }
    let operation = aarch64_cache_operation(label).unwrap();
    let (paddr, size_bits, mapped, asid) = match target {
        Cap::Frame {
            ptr,
            size,
            mapped,
            asid,
            ..
        } => {
            let size_bits = match size {
                crate::cap::FrameSize::Small => 12,
                crate::cap::FrameSize::Large => 21,
                crate::cap::FrameSize::Huge => 30,
            };
            (ptr.addr(), size_bits, mapped, asid)
        }
        _ => unreachable!(),
    };
    let Some(vaddr) = mapped else {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    };
    if asid == 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }

    let start = args.a2;
    let end = args.a3;
    let page_size = 1u64 << size_bits;
    if end <= start || start >= page_size || end > page_size {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }
    let root = pml4_paddr_for_asid(asid);
    if root == 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_FailedLookup,
        )));
    }
    let mapping = unsafe { crate::arch::aarch64::vspace::lookup_frame(root, vaddr) };
    let Some(mapping) = mapping else {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    };
    if mapping.size_bits != size_bits || mapping.paddr != paddr {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    if operation == crate::arch::aarch64::vspace::CacheOperation::InvalidateData
        && !mapping.writable
    {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }

    unsafe {
        crate::arch::aarch64::vspace::cache_maintain_vspace(
            root,
            asid,
            vaddr + start,
            vaddr + end,
            operation,
        );
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn decode_aarch64_vspace(target: Cap, label: InvocationLabel, args: &SyscallArgs) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    if info.length() < 2 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_TruncatedMessage,
        )));
    }
    let Some(operation) = aarch64_cache_operation(label) else {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    };
    let (root, asid) = match target {
        Cap::PML4 {
            ptr,
            mapped: true,
            asid,
        } if asid != 0 => (ptr.addr(), asid),
        _ => {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )))
        }
    };
    if pml4_paddr_for_asid(asid) != root {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }

    let start = args.a2;
    let end = args.a3;
    if end <= start {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }
    if end > (1u64 << 47) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }
    let Some(mapping) = (unsafe { crate::arch::aarch64::vspace::lookup_frame(root, start) }) else {
        // seL4 deliberately treats maintenance on an unmapped range as a no-op.
        return Ok(());
    };
    if (start >> mapping.size_bits) != ((end - 1) >> mapping.size_bits) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_RangeError,
        )));
    }
    if operation == crate::arch::aarch64::vspace::CacheOperation::InvalidateData
        && !mapping.writable
    {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }
    unsafe {
        crate::arch::aarch64::vspace::cache_maintain_vspace(root, asid, start, end, operation);
    }
    Ok(())
}

unsafe fn update_invoked_frame_slot(
    args: &SyscallArgs,
    invoker: TcbId,
    paddr: u64,
    new_cap: Cap,
) -> KResult<()> {
    let s = KERNEL.get();
    let cspace_root = s.scheduler.slab.get(invoker).cspace_root();
    let Ok(res) =
        crate::cspace::resolve_address_bits(s, &cspace_root, args.a0, crate::cspace::WORD_BITS)
    else {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    };
    if res.bits_remaining != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    let cnode_idx = KernelState::cnode_index(res.slot_ptr);
    let Some(slot) = s.cnode_slot_mut(cnode_idx, res.slot_index) else {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    };
    match slot.cap() {
        Cap::Frame { ptr, .. } if ptr.addr() == paddr => {
            slot.set_cap(&new_cap);
            Ok(())
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        ))),
    }
}

#[cfg(target_arch = "x86_64")]
unsafe fn preflight_invoked_mapping_slot(
    target: Cap,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<(usize, usize)> {
    let s = KERNEL.get();
    let cspace = s.scheduler.slab.get(invoker).cspace_root();
    let resolved = crate::cspace::resolve_address_bits(
        s, &cspace, args.a0, crate::cspace::WORD_BITS,
    ).map_err(|_| KException::SyscallError(SyscallError::new(
        seL4_Error::seL4_InvalidCapability,
    )))?;
    let cnode = KernelState::cnode_index(resolved.slot_ptr);
    if resolved.bits_remaining != 0
        || s.cnode_slot(cnode, resolved.slot_index).map(|slot| slot.cap()) != Some(target)
    {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    Ok((cnode, resolved.slot_index))
}

#[cfg(target_arch = "x86_64")]
fn resolve_x86_mapping_root(
    invoker: TcbId,
    upstream: bool,
    compressed_cptr: u64,
) -> KResult<(u64, u16)> {
    let root_cap = unsafe {
        if upstream {
            let tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
            let cap = if tcb.pending_extra_caps_count > 0 {
                tcb.pending_extra_caps[0]
            } else {
                Cap::Null
            };
            tcb.pending_extra_caps_count = 0;
            Some(cap)
        } else if compressed_cptr != 0 {
            let s = KERNEL.get();
            let cspace = s.scheduler.slab.get(invoker).cspace_root();
            Some(crate::cspace::lookup_cap(s, &cspace, compressed_cptr)?)
        } else {
            None
        }
    };
    let (root, asid) = match root_cap {
        Some(Cap::PML4 { ptr, mapped: true, asid }) if asid != 0 => (ptr.addr(), asid),
        None => {
            let root = crate::arch::x86_64::usermode::current_pml4_paddr();
            let Some(asid) = crate::asid::asid_for_pml4(root) else {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )));
            };
            (root, asid)
        }
        _ => return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        ))),
    };
    if asid == 0 || root == 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    let registered_root = crate::asid::pml4_paddr(asid);
    if registered_root == 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_FailedLookup,
        )));
    }
    if registered_root != root {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    Ok((root, asid))
}

/// Install or replace a frame leaf. The upstream ABI carries VSpace as an extra cap and
/// cache attributes in a4; the compressed ABI carries VSpace in a4 and NX in rights bit 2.
#[cfg(target_arch = "x86_64")]
fn decode_frame_map(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    use crate::arch::x86_64::{usermode, vspace};
    use crate::cap::{FrameMapType, FrameSize};
    let (ptr, size, rights, mapped, frame_asid, is_device, map_type) = match target {
        Cap::Frame { ptr, size, rights, mapped, asid, is_device, map_type } =>
            (ptr, size, rights, mapped, asid, is_device, map_type),
        _ => unreachable!(),
    };
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() > 0;
    if upstream {
        let tcb = unsafe { KERNEL.get().scheduler.slab.get_mut(invoker) };
        if info.length() < 3 || tcb.pending_extra_caps_count == 0 {
            tcb.pending_extra_caps_count = 0;
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_TruncatedMessage,
            )));
        }
    }
    let bits = match size {
        FrameSize::Small => 12,
        FrameSize::Large => 21,
        FrameSize::Huge => 30,
    };
    let vaddr = args.a2;
    if vaddr & ((1u64 << bits) - 1) != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_AlignmentError,
        )));
    }
    let attributes = if upstream {
        vspace::FrameMappingAttributes::upstream(args.a4)
    } else {
        vspace::FrameMappingAttributes::compressed(args.a3)
    };
    let effective_rights = rights.masked(args.a3);
    let kuser = vspace::kuser_frame_mapping(vaddr, bits, effective_rights, attributes);
    if !vspace::user_frame_mapping_range(vaddr, bits) && !kuser {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }
    let (root, asid) = resolve_x86_mapping_root(invoker, upstream, args.a4)?;
    if kuser && !crate::arch::x86_64::paging::kuser_slot_is_unshared(root) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_DeleteFirst,
        )));
    }
    if let Some(previous) = mapped {
        if frame_asid == 0 || frame_asid != asid {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        if map_type != FrameMapType::VSpace {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            )));
        }
        if previous != vaddr {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidArgument,
            )));
        }
    } else if frame_asid != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    let location = unsafe { preflight_invoked_mapping_slot(target, args, invoker)? };
    let result = unsafe {
        usermode::map_user_frame_in_pml4(root, vaddr, ptr.addr(), size,
            effective_rights, attributes)
    };
    if let Err(missing) = result {
        if missing == 4 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        let level = match missing { 1 => 39, 2 => 30, _ => 21 };
        let tcb = unsafe { KERNEL.get().scheduler.slab.get_mut(invoker) };
        tcb.msg_regs[2] = level;
        tcb.ipc_length = 3;
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_FailedLookup,
        )));
    }
    // The BKL keeps this exact CTE stable between preflight and commit. No fallible work remains.
    unsafe {
        KERNEL.get().cnode_slot_mut(location.0, location.1)
            .expect("prevalidated frame CTE remains live under BKL")
            .set_cap(&Cap::Frame {
                ptr, size, rights, mapped: Some(vaddr), asid, is_device,
                map_type: FrameMapType::VSpace,
            });
    }
    // Intel SDM 4.10.4.3 permits absent-to-present insertion without invalidation only because
    // prior present-to-absent withdrawals complete translation retirement before returning.
    if result == Ok(usermode::FrameMappingMutation::ReplacedPresent) {
        crate::smp::retire_page_translation(root, vaddr);
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn decode_frame_map(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let (frame_ptr, size, is_device, mapped, frame_asid) = match target {
        Cap::Frame {
            ptr,
            size,
            is_device,
            mapped,
            asid,
            ..
        } => (ptr, size, is_device, mapped, asid),
        _ => unreachable!(),
    };
    if let Some(previous) = mapped {
        if previous != args.a2 {
            Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidArgument,
            )))?;
        }
    }
    let size_bits = match size {
        crate::cap::FrameSize::Small => 12,
        crate::cap::FrameSize::Large => 21,
        crate::cap::FrameSize::Huge => 30,
    };
    if args.a2 & ((1u64 << size_bits) - 1) != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_AlignmentError,
        )));
    }
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let (root, asid) = unsafe {
        let tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
        if info.length() < 3 || info.extra_caps() == 0 || tcb.pending_extra_caps_count == 0 {
            tcb.pending_extra_caps_count = 0;
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_TruncatedMessage,
            )));
        }
        let cap = tcb.pending_extra_caps[0];
        tcb.pending_extra_caps_count = 0;
        match cap {
            Cap::PML4 {
                ptr,
                asid,
                mapped: true,
            } if asid != 0 && (frame_asid == 0 || frame_asid == asid) => (ptr.addr(), asid),
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        }
    };
    let rights = crate::cap::FrameRights::from_word(args.a3);
    let writable = matches!(rights, crate::cap::FrameRights::ReadWrite);
    let attributes = args.a4;
    let result = unsafe {
        crate::arch::aarch64::vspace::map_frame(
            root,
            args.a2,
            frame_ptr.addr(),
            size_bits,
            writable,
            attributes & 0b100 == 0,
            attributes & 1 != 0,
        )
    };
    if let Err(bits_left) = result {
        if bits_left == 0 && INV_TRACE {
            let existing =
                unsafe { crate::arch::aarch64::vspace::frame_paddr(root, args.a2, size_bits) }
                    .unwrap_or(0);
            crate::arch::log("[arm map busy va=0x");
            log_hex_u64(args.a2);
            crate::arch::log(" root=0x");
            log_hex_u64(root);
            crate::arch::log(" want=0x");
            log_hex_u64(frame_ptr.addr());
            crate::arch::log(" have=0x");
            log_hex_u64(existing);
            crate::arch::log("]\n");
        }
        if INV_TRACE {
            crate::arch::log("[arm.frame va=0x");
            log_hex_u64(args.a2);
            crate::arch::log(" missing=");
            log_dec(bits_left as u64);
            crate::arch::log("]\n");
        }
        if bits_left == 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        unsafe {
            let tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
            tcb.msg_regs[2] = bits_left as u64;
            tcb.ipc_length = 3;
        }
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_FailedLookup,
        )));
    }
    unsafe {
        update_invoked_frame_slot(
            args,
            invoker,
            frame_ptr.addr(),
            Cap::Frame {
                ptr: frame_ptr,
                size,
                rights,
                mapped: Some(args.a2),
                asid,
                is_device,
                map_type: crate::cap::FrameMapType::VSpace,
            },
        )?;
    }
    Ok(())
}

/// Phase 44 — indexed ASID-pool lookup. Returns 0 if the ASID is
/// unassigned; callers treat that as an idempotent unmap/delete.
fn pml4_paddr_for_asid(asid: u16) -> u64 {
    crate::asid::pml4_paddr(asid)
}

fn decode_frame_unmap(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    #[cfg(target_arch = "x86_64")]
    let _ = unsafe { preflight_invoked_mapping_slot(target, args, invoker)? };
    let (frame_ptr, paddr, size, rights, mapped_vaddr, asid, is_device, map_type) = match target {
        Cap::Frame {
            ptr,
            size,
            rights,
            mapped,
            asid,
            is_device,
            map_type,
        } => (
            ptr,
            ptr.addr(),
            size,
            rights,
            mapped,
            asid,
            is_device,
            map_type,
        ),
        _ => unreachable!(),
    };

    // Phase 44 — a frame mapped into a VT-d IO space is torn down via
    // unmapIOPage (clear the leaf VT-d PTE), NOT the vspace path. The
    // IO mapping's "asid" field is the PCI request-id.
    #[cfg(target_arch = "x86_64")]
    if map_type == crate::cap::FrameMapType::IoSpace {
        if let Some(io_address) = mapped_vaddr {
            unsafe {
                unmap_io_page(asid, io_address, paddr).map_err(|_| {
                    KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
                })?;
            }
        }
    } else if let Some(vaddr) = mapped_vaddr {
        unsafe {
            let pml4_paddr = pml4_paddr_for_asid(asid);
            if pml4_paddr != 0 {
                let unmapped = match size {
                    crate::cap::FrameSize::Small => {
                        crate::arch::x86_64::usermode::unmap_user_4k_in_pml4(
                            pml4_paddr, vaddr, paddr,
                        )
                    }
                    crate::cap::FrameSize::Large => {
                        crate::arch::x86_64::usermode::unmap_user_2m_in_pml4(
                            pml4_paddr, vaddr, paddr,
                        )
                    }
                    crate::cap::FrameSize::Huge => {
                        crate::arch::x86_64::usermode::unmap_user_1g_in_pml4(
                            pml4_paddr, vaddr, paddr,
                        )
                    }
                };
                if unmapped {
                    crate::smp::retire_page_translation(pml4_paddr, vaddr);
                }
            }
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        if let Some(vaddr) = mapped_vaddr {
            let root = pml4_paddr_for_asid(asid);
            if root != 0 {
                let size_bits = match size {
                    crate::cap::FrameSize::Small => 12,
                    crate::cap::FrameSize::Large => 21,
                    crate::cap::FrameSize::Huge => 30,
                };
                let removed = unsafe {
                    crate::arch::aarch64::vspace::unmap_frame(root, vaddr, paddr, size_bits)
                };
                if !removed && INV_TRACE {
                    crate::arch::log("[arm unmap missed va=0x");
                    log_hex_u64(vaddr);
                    crate::arch::log(" root=0x");
                    log_hex_u64(root);
                    crate::arch::log(" frame=0x");
                    log_hex_u64(paddr);
                    crate::arch::log("]\n");
                }
            } else if INV_TRACE {
                crate::arch::log("[arm unmap missing ASID root]\n");
            }
        }
    }

    // Clear the mapping state in the invoked cap. Falling back to a paddr scan here would have the
    // same sibling-cap hazard as PageMap when the executive keeps separate mapped/client/source caps.
    let unmapped = Cap::Frame {
        ptr: frame_ptr,
        size,
        rights,
        mapped: None,
        asid: 0,
        is_device,
        map_type: crate::cap::FrameMapType::None,
    };
    unsafe {
        update_invoked_frame_slot(args, invoker, paddr, unmapped)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 44 — VT-d IO page-table / IO-frame invocations. Mirrors
// seL4 src/arch/x86/object/iospace.c.
// ---------------------------------------------------------------------------

/// Fetch the invoker's single pending extra cap (the IO-space cap),
/// consuming the pending list. Returns `Cap::Null` if none.
fn take_single_extra_cap(invoker: TcbId) -> Cap {
    unsafe {
        let inv_tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
        let cap = if inv_tcb.pending_extra_caps_count > 0 {
            inv_tcb.pending_extra_caps[0]
        } else {
            Cap::Null
        };
        inv_tcb.pending_extra_caps_count = 0;
        cap
    }
}

/// `X86IOPageTable::{Map,Unmap}` — decodeX86IOPTInvocation (iospace.c:169).
fn decode_x86_iopt(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::iommu;
        let _ = unsafe { preflight_invoked_mapping_slot(target, args, invoker)? };

        let (base_paddr, is_mapped, level, mapped_address, ioasid) = match target {
            Cap::IoPageTable {
                ptr,
                is_mapped,
                level,
                mapped_address,
                ioasid,
            } => (ptr.addr(), is_mapped, level, mapped_address, ioasid),
            _ => unreachable!(),
        };

        if label == InvocationLabel::X86IOPageTableUnmap {
            if is_mapped && unsafe { iopt_mapping_alias_count(base_paddr, ioasid) != 1 } {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_DeleteFirst,
                )));
            }
            // deleteIOPageTable (iospace.c:397) then clear isMapped.
            unsafe {
                delete_io_page_table(base_paddr, is_mapped, level, mapped_address, ioasid)?;
            }
            let new_cap = Cap::IoPageTable {
                ptr: crate::cap::PPtr::new(base_paddr).unwrap(),
                is_mapped: false,
                level: 0,
                mapped_address: 0,
                ioasid: 0,
            };
            update_invoked_iopt_slot(args, invoker, base_paddr, new_cap)?;
            return Ok(());
        }

        if label != InvocationLabel::X86IOPageTableMap {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            )));
        }

        // X86IOPageTableMap. extraCaps[0] = io_space, arg0 = io_address.
        let io_space = take_single_extra_cap(invoker);
        let io_address = args.a2 & !((1u64 << (iommu::VTD_PT_INDEX_BITS + iommu::PAGE_BITS)) - 1);

        if is_mapped {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        if unsafe { iopt_has_any_live_mapping(base_paddr) } {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        let (pci_request_id, domain_id) = match io_space {
            Cap::IoSpace {
                pci_device,
                domain_id,
            } => (pci_device, domain_id),
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        };
        // asidInvalid == 0.
        if pci_request_id == 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }

        let domain_error = |error| {
            let status = match error {
                iommu::VtdError::Unavailable => seL4_Error::seL4_FailedLookup,
                iommu::VtdError::OwnershipConflict => seL4_Error::seL4_DeleteFirst,
                _ => seL4_Error::seL4_InvalidCapability,
            };
            KException::SyscallError(SyscallError::new(status))
        };
        unsafe { iommu::check_context_domain(pci_request_id, domain_id) }
            .map_err(domain_error)?;

        let ctx = unsafe { iommu::lookup_vtd_context_slot(pci_request_id, true) };
        let Some(ctx) = ctx else {
            // No IOMMU / pool exhausted.
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        };

        if !unsafe { ctx.present() } {
            // Install this PT as the context (1st-level) root.
            unsafe { ctx.install_root(domain_id, base_paddr) }.map_err(domain_error)?;
            // A device now has an IO-space context — turn on VT-d translation. Until now
            // DMA was identity (TE off); from here it's confined to mapped IOVAs.
            unsafe {
                iommu::enable_translation().unwrap_or_else(|error| iommu::fail_stop(error));
            }
            let new_cap = Cap::IoPageTable {
                ptr: crate::cap::PPtr::new(base_paddr).unwrap(),
                is_mapped: true,
                level: 0,
                mapped_address: 0,
                ioasid: pci_request_id,
            };
            update_invoked_iopt_slot(args, invoker, base_paddr, new_cap)?;
            return Ok(());
        }

        if !unsafe { ctx.matches_domain(domain_id) } {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }

        // Context present — install this PT as an intermediate table.
        let top = unsafe { ctx.asr() };
        let lu = unsafe { iommu::lookup_iopt_slot(top, io_address) };
        if !lu.ok {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let new_level = iommu::num_iopt_levels() - lu.level;
        if unsafe { iommu::slot_addr(lu.slot) } != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        unsafe {
            iommu::slot_install_table(lu.slot, base_paddr);
        }
        let new_cap = Cap::IoPageTable {
            ptr: crate::cap::PPtr::new(base_paddr).unwrap(),
            is_mapped: true,
            level: new_level as u8,
            mapped_address: io_address,
            ioasid: pci_request_id,
        };
        update_invoked_iopt_slot(args, invoker, base_paddr, new_cap)?;
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (target, label, args, invoker);
        Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )))
    }
}

/// deleteIOPageTable (iospace.c:397). Clears whatever VT-d entry this
/// PT is installed at, if it still owns it.
#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::iommu::iopt_contains_address;

/// Count aliases carrying the same live IO page-table mapping. A copied
/// page-table cap must not retire hardware until its last alias goes away.
#[cfg(target_arch = "x86_64")]
unsafe fn iopt_mapping_alias_count(base_paddr: u64, ioasid: u16) -> usize {
    let s = KERNEL.get();
    let mut cursor = CteCursor::new();
    let mut count = 0;
    while let Some(id) = cursor.next(s) {
        if let Some(Cap::IoPageTable { ptr, is_mapped: true, ioasid: rid, .. }) =
            s.cte(id).map(|slot| slot.cap())
        {
            if ptr.addr() == base_paddr && rid == ioasid {
                count += 1;
            }
        }
    }
    count
}

#[cfg(target_arch = "x86_64")]
unsafe fn iopt_has_mapped_alias_outside_cnode(
    base_paddr: u64,
    ioasid: u16,
    owner_cnode: usize,
) -> bool {
    let s = KERNEL.get();
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        if id.tcb_slot().is_none() && id.cnode_idx() as usize == owner_cnode {
            continue;
        }
        if let Some(Cap::IoPageTable { ptr, is_mapped: true, ioasid: rid, .. }) =
            s.cte(id).map(|slot| slot.cap())
        {
            if ptr.addr() == base_paddr && rid == ioasid {
                return true;
            }
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
unsafe fn iopt_has_any_live_mapping(base_paddr: u64) -> bool {
    let s = KERNEL.get();
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        if let Some(Cap::IoPageTable { ptr, is_mapped: true, .. }) =
            s.cte(id).map(|slot| slot.cap())
        {
            if ptr.addr() == base_paddr {
                return true;
            }
        }
    }
    false
}

/// Retiring a table while a descendant cap still names a DMA mapping could
/// let a later owner reuse the RID and IOVA while an old cap is still live.
#[cfg(target_arch = "x86_64")]
unsafe fn iopt_has_live_descendants(
    base_paddr: u64,
    ioasid: u16,
    level: u8,
    mapped_address: u64,
) -> bool {
    let s = KERNEL.get();
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        let Some(cap) = s.cte(id).map(|slot| slot.cap()) else { continue };
        match cap {
            Cap::Frame { mapped: Some(address), asid, map_type: crate::cap::FrameMapType::IoSpace, .. }
                if asid == ioasid && iopt_contains_address(level, mapped_address, address) =>
            {
                return true;
            }
            Cap::IoPageTable { ptr, is_mapped: true, level: child_level,
                mapped_address: child_address, ioasid: rid }
                if rid == ioasid && ptr.addr() != base_paddr && child_level > level
                    && iopt_contains_address(level, mapped_address, child_address) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

#[cfg(target_arch = "x86_64")]
unsafe fn delete_io_page_table(
    base_paddr: u64,
    is_mapped: bool,
    level: u8,
    mapped_address: u64,
    ioasid: u16,
) -> KResult<()> {
    use crate::arch::x86_64::iommu;
    if !is_mapped {
        return Ok(());
    }
    if iopt_has_live_descendants(base_paddr, ioasid, level, mapped_address) {
        return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_DeleteFirst)));
    }
    let invalid = KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability));
    let ctx = iommu::lookup_vtd_context_slot(ioasid, false)
        .filter(|ctx| ctx.present())
        .ok_or(invalid)?;
    let top = ctx.asr();
    let retired = if level == 0 {
        if top != base_paddr {
            return Err(invalid);
        }
        ctx.clear()
    } else {
        let lu = iommu::lookup_iopt_slot_levels(
            top,
            mapped_address >> iommu::PAGE_BITS,
            (level - 1) as u64,
            (level - 1) as u64,
        );
        if !lu.ok || lu.level != 0 || iommu::slot_addr(lu.slot) != base_paddr {
            return Err(invalid);
        }
        iommu::slot_clear(lu.slot)
    };
    retired.map_err(|_| invalid)
}

/// unmapIOPage (iospace.c:453). Clears the leaf VT-d PTE for an
/// IO-mapped frame, if the frame still owns it.
#[cfg(target_arch = "x86_64")]
unsafe fn unmap_io_page(
    pci_request_id: u16,
    io_address: u64,
    frame_paddr: u64,
) -> Result<(), crate::arch::x86_64::iommu::VtdError> {
    use crate::arch::x86_64::iommu;
    let Some(ctx) = iommu::lookup_vtd_context_slot(pci_request_id, false) else {
        return Err(iommu::VtdError::OwnershipConflict);
    };
    if !ctx.present() {
        return Err(iommu::VtdError::OwnershipConflict);
    }
    let top = ctx.asr();
    let lu = iommu::lookup_iopt_slot(top, io_address);
    if !lu.ok || lu.level != 0 {
        return Err(iommu::VtdError::OwnershipConflict);
    }
    if iommu::slot_addr(lu.slot) != frame_paddr {
        return Err(iommu::VtdError::OwnershipConflict);
    }
    iommu::slot_clear(lu.slot)
}

/// `X86Page::MapIO` — decodeX86IOMapInvocation (iospace.c:296). Maps a
/// 4 KiB frame into an IO space's leaf VT-d PTE.
fn decode_x86_iomap(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    #[cfg(target_arch = "x86_64")]
    {
        use crate::arch::x86_64::iommu;
        let _ = unsafe { preflight_invoked_mapping_slot(target, args, invoker)? };

        let (frame_paddr, size, frame_rights, frame_mapped, frame_device) = match target {
            Cap::Frame {
                ptr,
                size,
                rights,
                mapped,
                is_device,
                ..
            } => (ptr.addr(), size, rights, mapped, is_device),
            _ => unreachable!(),
        };

        // Must be a 4 KiB page, currently unmapped.
        if !matches!(size, crate::cap::FrameSize::Small) {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        if frame_mapped.is_some() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }

        // arg0 = rights mask, arg1 = io_address.
        let rights_mask = args.a2;
        let io_address = args.a3 & !((1u64 << iommu::PAGE_BITS) - 1);

        let io_space = take_single_extra_cap(invoker);
        let (pci_request_id, domain_id) = match io_space {
            Cap::IoSpace {
                pci_device,
                domain_id,
            } => (pci_device, domain_id),
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        };
        if pci_request_id == 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }

        let ctx = unsafe { iommu::lookup_vtd_context_slot(pci_request_id, false) };
        let Some(ctx) = ctx else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        };
        if !unsafe { ctx.present() } {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        if !unsafe { ctx.matches_domain(domain_id) } {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }

        let top = unsafe { ctx.asr() };
        let lu = unsafe { iommu::lookup_iopt_slot(top, io_address) };
        if !lu.ok || lu.level != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        if unsafe { iommu::slot_addr(lu.slot) } != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }

        // write/read = (rights mask) AND (frame rights).
        const ALLOW_WRITE: u64 = 1 << 0;
        const ALLOW_READ: u64 = 1 << 1;
        let write = (rights_mask & ALLOW_WRITE != 0)
            && matches!(frame_rights, crate::cap::FrameRights::ReadWrite);
        let read = (rights_mask & ALLOW_READ != 0)
            && !matches!(frame_rights, crate::cap::FrameRights::KernelOnly);
        if !write && !read {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidArgument,
            )));
        }
        unsafe {
            iommu::slot_install(lu.slot, frame_paddr, write, read);
        }

        // Record the IO mapping on the frame cap.
        let new_cap = Cap::Frame {
            ptr: crate::cap::PAddr::new(frame_paddr),
            size,
            rights: frame_rights,
            mapped: Some(io_address),
            asid: pci_request_id,
            is_device: frame_device,
            map_type: crate::cap::FrameMapType::IoSpace,
        };
        unsafe {
            update_invoked_frame_slot(args, invoker, frame_paddr, new_cap)?;
        }
        Ok(())
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (target, args, invoker);
        Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )))
    }
}

/// Overwrite the invoked IO page-table cap. The cptr in `args.a0` is the source of truth; scanning
/// by physical address can mutate an alias and scales poorly for the NT root CSpace.
#[cfg(target_arch = "x86_64")]
fn update_invoked_iopt_slot(
    args: &SyscallArgs,
    invoker: TcbId,
    base_paddr: u64,
    new_cap: Cap,
) -> KResult<()> {
    unsafe {
        let s = KERNEL.get();
        let cspace_root = s.scheduler.slab.get(invoker).cspace_root();
        let Ok(res) =
            crate::cspace::resolve_address_bits(s, &cspace_root, args.a0, crate::cspace::WORD_BITS)
        else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        if res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        let cnode_idx = KernelState::cnode_index(res.slot_ptr);
        let Some(slot) = s.cnode_slot_mut(cnode_idx, res.slot_index) else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        match slot.cap() {
            Cap::IoPageTable { ptr, .. } if ptr.addr() == base_paddr => {
                slot.set_cap(&new_cap);
                Ok(())
            }
            _ => Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            ))),
        }
    }
}

/// `X86Page::GetAddress` — return the frame's physical address in
/// the caller's `msg_regs[0]`. The syscall return path fans this
/// out to user-mode `rdx` (Phase 15a).
fn decode_frame_get_address(target: Cap, _args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let paddr = match target {
        Cap::Frame { ptr, .. } => ptr.addr(),
        _ => unreachable!(),
    };
    unsafe {
        let s = KERNEL.get();
        let tcb = s.scheduler.slab.get_mut(invoker);
        tcb.msg_regs[0] = paddr;
        tcb.ipc_length = 1;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Phase 26 — PT / PD / PDPT invocations.
//
// Each Map(vaddr) installs the cap into the parent paging structure
// at the matching index and records both virtual address and ASID.
// Unmap verifies the parent entry still names this physical paging
// structure before detaching it and flushing the affected vspace.
//
// Layering reminder:
//   Cap::Pdpt        Map → installs at PML4[idx]   level=3
//   Cap::PageDirectory Map → installs at PDPT[idx] level=2
//   Cap::PageTable   Map → installs at PD[idx]     level=1
// ---------------------------------------------------------------------------

fn decode_page_table(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageTableMap => decode_pt_map(target, args, invoker),
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86PageTableUnmap => decode_pt_unmap(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageTableMap => decode_pt_map(target, args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMPageTableUnmap => decode_pt_unmap(target, args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

#[cfg(target_arch = "x86_64")]
fn decode_page_directory(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::X86PageDirectoryMap => decode_pd_map(target, args, invoker),
        InvocationLabel::X86PageDirectoryUnmap => decode_pd_unmap(target, args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

#[cfg(target_arch = "x86_64")]
fn decode_pdpt(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::X86PDPTMap => decode_pdpt_map(target, args, invoker),
        InvocationLabel::X86PDPTUnmap => decode_pdpt_unmap(target, args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

/// Common shape: write a paging-structure cap into the parent table
/// at the appropriate level, then update the source slot's cap to
/// record the mapped vaddr.
///
/// ABI: a2 = vaddr, a3 = vspace cap_ptr (0 = current CR3 —
/// backward-compatible default; non-zero = invoker-owned PML4 cap
/// added by Phase 33d for multi-vspace setup).
#[cfg(target_arch = "x86_64")]
fn map_paging_struct(target: Cap, args: &SyscallArgs, invoker: TcbId, level: u32) -> KResult<()> {
    use crate::arch::x86_64::usermode;
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() > 0;
    if upstream && (info.length() < 2
        || unsafe { KERNEL.get().scheduler.slab.get(invoker).pending_extra_caps_count } == 0)
    {
        unsafe { KERNEL.get().scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0; }
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_TruncatedMessage,
        )));
    }
    let (paddr, current_mapped) = paging_struct_state(&target);
    if current_mapped.is_some() {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    let vaddr = args.a2;
    if !upstream && vaddr & 0xFFF != 0 {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_AlignmentError,
        )));
    }
    let span_bits = match level {
        1 => 21,
        2 => 30,
        3 => 39,
        _ => {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidArgument,
            )))
        }
    };
    let span_base = vaddr & !((1u64 << span_bits) - 1);
    let kuser = crate::arch::x86_64::vspace::kuser_container_range(span_base, span_bits);
    if !crate::arch::x86_64::vspace::user_mapping_range(span_base, span_bits) && !kuser {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }

    let (root, mapped_asid) = resolve_x86_mapping_root(invoker, upstream, args.a3)?;
    if kuser && !crate::arch::x86_64::paging::kuser_slot_is_unshared(root) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_DeleteFirst,
        )));
    }
    let (cnode, slot) = unsafe { preflight_invoked_mapping_slot(target, args, invoker)? };
    let updated = paging_cap_with_mapping(target, paddr, Some(span_base), mapped_asid)
        .ok_or(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)))?;
    let installed = unsafe {
        usermode::install_user_table_in_paddr(
            root, level, span_base, paddr, if upstream { args.a3 } else { 0 },
        )
    };
    if let Err(missing_level) = installed {
        if missing_level == 0 {
            // Either the level is bogus or the target slot is
            // already populated.
            if INV_TRACE {
                crate::arch::log("[map.lvl=");
                log_dec(level as u64);
                crate::arch::log(" pd-slot-busy vaddr=0x");
                log_hex_u64(vaddr);
                crate::arch::log("]\n");
            }
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        // Stage missing-level for seL4_MappingFailedLookupLevel.
        unsafe {
            let inv_tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
            inv_tcb.msg_regs[2] = missing_level as u64;
            inv_tcb.ipc_length = 3;
        }
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_FailedLookup,
        )));
    }

    // The BKL keeps the exact preflighted CTE stable through the table write and metadata commit.
    unsafe {
        KERNEL.get().cnode_slot_mut(cnode, slot)
            .expect("preflighted paging capability remains present").set_cap(&updated);
    }
    crate::smp::retire_vspace_translations(root);
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn map_paging_struct(target: Cap, args: &SyscallArgs, invoker: TcbId, _level: u32) -> KResult<()> {
    let (table_paddr, mapped) = paging_struct_state(&target);
    if mapped.is_some() {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidCapability,
        )));
    }
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let (root, asid) = unsafe {
        let tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
        if info.length() < 2 || info.extra_caps() == 0 || tcb.pending_extra_caps_count == 0 {
            tcb.pending_extra_caps_count = 0;
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_TruncatedMessage,
            )));
        }
        let cap = tcb.pending_extra_caps[0];
        tcb.pending_extra_caps_count = 0;
        match cap {
            Cap::PML4 {
                ptr,
                asid,
                mapped: true,
            } if asid != 0 => (ptr.addr(), asid),
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        }
    };
    let map_result =
        unsafe { crate::arch::aarch64::vspace::map_page_table(root, args.a2, table_paddr) };
    if INV_TRACE {
        crate::arch::log("[arm.pt va=0x");
        log_hex_u64(args.a2);
        crate::arch::log(" result=");
        log_dec(map_result.map(|bits| bits as u64).unwrap_or(0));
        crate::arch::log("]\n");
    }
    let bits_left = map_result
        .map_err(|_| KException::SyscallError(SyscallError::new(seL4_Error::seL4_DeleteFirst)))?;
    let mapped_vaddr = args.a2 & !((1u64 << bits_left) - 1);
    update_invoked_paging_slot(args, invoker, &target, Some(mapped_vaddr), asid)
}

fn unmap_paging_struct(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    unsafe {
        let s = KERNEL.get();
        let id = invoked_cte(s, args, invoker)?;
        if !paging_cap_is_final(s, id, &target) {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RevokeFirst,
            )));
        }
    }
    if paging_structure_mapping(&target).is_some() {
        // seL4's explicit paging-structure Unmap clears the table after a best-effort detach.
        // Deletion finalization deliberately does not clear it: the source Untyped owns reuse.
        detach_paging_structure(&target);
        unsafe {
            let table = crate::arch::phys_to_virt(paging_struct_state(&target).0) as *mut u8;
            core::ptr::write_bytes(table, 0, 4096);
        }
        // The physical table may remain reachable through another root after the recorded
        // parent disappeared. Retire after clearing regardless of best-effort detach outcome.
        #[cfg(target_arch = "x86_64")]
        crate::smp::retire_all_translations();
    }
    update_invoked_paging_slot(args, invoker, &target, None, 0)?;
    Ok(())
}

fn same_paging_object(a: &Cap, b: &Cap) -> bool {
    match (a, b) {
        (Cap::PageTable { ptr: a, .. }, Cap::PageTable { ptr: b, .. }) => a.addr() == b.addr(),
        (Cap::PageDirectory { ptr: a, .. }, Cap::PageDirectory { ptr: b, .. }) => {
            a.addr() == b.addr()
        }
        (Cap::Pdpt { ptr: a, .. }, Cap::Pdpt { ptr: b, .. }) => a.addr() == b.addr(),
        _ => false,
    }
}

/// Whether the cap in `id` is the only one for its paging structure. seL4 keeps same-object caps
/// adjacent in its MDB. The compact parent-only MDB here has no sibling link, but a slot knows
/// whether its cap was ever copied. Hardly any paging cap is, and only for those every slot has to
/// be looked at.
unsafe fn paging_cap_is_final(
    s: &crate::kernel::KernelState,
    id: crate::cte::MdbId,
    cap: &Cap,
) -> bool {
    if !matches!(
        cap,
        Cap::PageTable { .. } | Cap::PageDirectory { .. } | Cap::Pdpt { .. }
    ) {
        return false;
    }
    if !s.cte(id).is_some_and(|slot| slot.is_derived()) {
        return true;
    }
    let mut references = 0u32;
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        if same_paging_object(&s.cte(id).unwrap().cap(), cap) {
            references += 1;
            if references > 1 {
                return false;
            }
        }
    }
    references == 1
}

unsafe fn finalise_cap_mapping(
    s: &crate::kernel::KernelState,
    id: crate::cte::MdbId,
    cap: &Cap,
) {
    if matches!(
        cap,
        Cap::PageTable { .. } | Cap::PageDirectory { .. } | Cap::Pdpt { .. }
    ) {
        if paging_structure_mapping(cap).is_some() && paging_cap_is_final(s, id, cap) {
            // `unmapPageTable`/`unmapPageDirectory`/`unmapPDPT` are best-effort in seL4. A parent
            // table or ASID may already be gone; final capability deletion still succeeds.
            detach_paging_structure(cap);
        }
    } else {
        detach_frame_mapping(cap);
    }
}

/// seL4 `deriveCap` as CNode Copy/Mint and IPC transfer apply it to the cap held in `source`:
/// an Untyped with children cannot be derived (`ensureNoChildren`: seL4_RevokeFirst), paging
/// structures derive only while mapped, and a derived Frame starts unmapped.
pub(crate) fn derive_cap(source: &crate::cte::Cte) -> KResult<Cap> {
    let mut cap = source.cap();
    if matches!(cap, Cap::Untyped { .. }) && source.child_count() != 0 {
        return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_RevokeFirst)));
    }
    derive_paging_structure(&cap)?;
    if let Cap::Frame { mapped, asid, map_type, .. } = &mut cap {
        *mapped = None;
        *asid = 0;
        *map_type = crate::cap::FrameMapType::None;
    }
    Ok(cap)
}

fn derive_paging_structure(cap: &Cap) -> KResult<()> {
    if matches!(
        cap,
        Cap::PageTable { mapped: None, .. }
            | Cap::PageDirectory { mapped: None, .. }
            | Cap::Pdpt { mapped: None, .. }
            | Cap::PML4 { mapped: false, .. }
            | Cap::PML4 { asid: 0, .. }
    ) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }
    Ok(())
}

fn paging_struct_state(cap: &Cap) -> (u64, Option<u64>) {
    match *cap {
        Cap::PageTable { ptr, mapped, .. } => (ptr.addr(), mapped),
        Cap::PageDirectory { ptr, mapped, .. } => (ptr.addr(), mapped),
        Cap::Pdpt { ptr, mapped, .. } => (ptr.addr(), mapped),
        _ => unreachable!(),
    }
}

fn paging_structure_mapping(cap: &Cap) -> Option<(u64, u64, u16, u32)> {
    match *cap {
        Cap::PageTable {
            ptr,
            mapped: Some(vaddr),
            asid,
        } => Some((ptr.addr(), vaddr, asid, 1)),
        Cap::PageDirectory {
            ptr,
            mapped: Some(vaddr),
            asid,
        } => Some((ptr.addr(), vaddr, asid, 2)),
        Cap::Pdpt {
            ptr,
            mapped: Some(vaddr),
            asid,
        } => Some((ptr.addr(), vaddr, asid, 3)),
        _ => None,
    }
}

#[cfg(target_arch = "x86_64")]
fn detach_paging_structure(cap: &Cap) -> bool {
    let Some((paddr, vaddr, asid, level)) = paging_structure_mapping(cap) else {
        return false;
    };
    let pml4_paddr = pml4_paddr_for_asid(asid);
    if pml4_paddr == 0 {
        return false;
    }
    let detached = unsafe {
        crate::arch::x86_64::usermode::unmap_user_table_in_paddr(pml4_paddr, level, vaddr, paddr)
    };
    if detached {
        crate::smp::retire_vspace_translations(pml4_paddr);
    }
    detached
}

#[cfg(target_arch = "x86_64")]
fn detach_frame_mapping(cap: &Cap) {
    if let Cap::Frame {
        ptr,
        size,
        mapped: Some(vaddr),
        asid,
        map_type: crate::cap::FrameMapType::VSpace,
        ..
    } = *cap
    {
        unsafe {
            let pml4_paddr = pml4_paddr_for_asid(asid);
            if pml4_paddr != 0 {
                let unmapped = match size {
                    crate::cap::FrameSize::Small => {
                        crate::arch::x86_64::usermode::unmap_user_4k_in_pml4(
                            pml4_paddr,
                            vaddr,
                            ptr.addr(),
                        )
                    }
                    crate::cap::FrameSize::Large => {
                        crate::arch::x86_64::usermode::unmap_user_2m_in_pml4(
                            pml4_paddr,
                            vaddr,
                            ptr.addr(),
                        )
                    }
                    crate::cap::FrameSize::Huge => {
                        crate::arch::x86_64::usermode::unmap_user_1g_in_pml4(
                            pml4_paddr,
                            vaddr,
                            ptr.addr(),
                        )
                    }
                };
                if unmapped {
                    crate::smp::retire_page_translation(pml4_paddr, vaddr);
                }
            }
        }
    }
}

#[cfg(target_arch = "aarch64")]
fn detach_paging_structure(cap: &Cap) -> bool {
    let Some((paddr, vaddr, asid, _)) = paging_structure_mapping(cap) else {
        return false;
    };
    let root = pml4_paddr_for_asid(asid);
    root != 0 && unsafe { crate::arch::aarch64::vspace::unmap_page_table(root, vaddr, paddr) }
}

#[cfg(target_arch = "aarch64")]
fn detach_frame_mapping(cap: &Cap) {
    if let Cap::Frame {
        ptr,
        size,
        mapped: Some(vaddr),
        asid,
        map_type: crate::cap::FrameMapType::VSpace,
        ..
    } = *cap
    {
        let root = pml4_paddr_for_asid(asid);
        let size_bits = match size {
            crate::cap::FrameSize::Small => 12,
            crate::cap::FrameSize::Large => 21,
            crate::cap::FrameSize::Huge => 30,
        };
        if root != 0 {
            unsafe {
                crate::arch::aarch64::vspace::unmap_frame(root, vaddr, ptr.addr(), size_bits);
            }
        }
    }
}

const CNODE_WORK_CAPACITY: usize = KernelState::cnode_pool_count();
const CNODE_WORK_WORDS: usize = (CNODE_WORK_CAPACITY + 63) / 64;
const _: () = assert!(CNODE_WORK_CAPACITY <= u16::MAX as usize);

/// Bounded by the complete CNode identity registry rather than by nesting depth.
struct CNodeWorkList {
    entries: [u16; CNODE_WORK_CAPACITY],
    seen: [u64; CNODE_WORK_WORDS],
    head: usize,
    tail: usize,
}

impl CNodeWorkList {
    const fn new() -> Self {
        Self {
            entries: [0; CNODE_WORK_CAPACITY],
            seen: [0; CNODE_WORK_WORDS],
            head: 0,
            tail: 0,
        }
    }

    fn reset(&mut self) {
        self.seen.fill(0);
        self.head = 0;
        self.tail = 0;
    }

    fn push(&mut self, vi: usize) -> bool {
        if vi >= CNODE_WORK_CAPACITY {
            return false;
        }
        let bit = 1u64 << (vi % 64);
        if self.seen[vi / 64] & bit != 0 {
            return true;
        }
        if self.tail == self.entries.len() {
            return false;
        }
        self.seen[vi / 64] |= bit;
        self.entries[self.tail] = vi as u16;
        self.tail += 1;
        true
    }

    fn pop(&mut self) -> Option<usize> {
        if self.head == self.tail {
            return None;
        }
        let vi = self.entries[self.head] as usize;
        self.head += 1;
        Some(vi)
    }
}

struct CNodeWorkCell(core::cell::UnsafeCell<CNodeWorkList>);

unsafe impl Sync for CNodeWorkCell {}

static CNODE_WORK: CNodeWorkCell = CNodeWorkCell(core::cell::UnsafeCell::new(CNodeWorkList::new()));

/// Invocation and finalization run under the kernel BKL. Reuse one static queue so a traversal over
/// the complete CNode registry does not consume most of a 4 KiB per-TCB kernel stack.
unsafe fn cnode_worklist() -> &'static mut CNodeWorkList {
    let work = &mut *CNODE_WORK.0.get();
    work.reset();
    work
}

unsafe fn cnode_tree_registered(s: &crate::kernel::KernelState, cap: &Cap) -> bool {
    let Cap::CNode { ptr, .. } = cap else {
        return true;
    };

    let work = cnode_worklist();
    if !work.push(KernelState::cnode_index(*ptr)) {
        return false;
    }
    while let Some(vi) = work.pop() {
        let Some(slots) = s.cnode_slots_at(vi) else {
            return false;
        };
        for slot in slots {
            let inner = slot.cap();
            if inner.is_null() {
                continue;
            }
            if let Cap::CNode { ptr: inner_ptr, .. } = inner {
                if !work.push(KernelState::cnode_index(inner_ptr)) {
                    return false;
                }
            }
        }
    }
    true
}

unsafe fn cnode_release_mappings_valid(
    s: &crate::kernel::KernelState,
    cap: &Cap,
    cleared_refs: u32,
    cleared_self_refs: u32,
) -> bool {
    let Cap::CNode { ptr, .. } = cap else {
        return true;
    };
    let vi = KernelState::cnode_index(*ptr);
    let Some(slots) = s.cnode_slots_at(vi) else {
        return false;
    };
    let self_refs = slots
        .iter()
        .filter(|slot| {
            matches!(slot.cap(), Cap::CNode { ptr: inner, .. } if inner.addr() == ptr.addr())
        })
        .count() as u32;
    let Some(remaining_refs) = crate::kernel::cap_refcount(cap).checked_sub(cleared_refs) else {
        return false;
    };
    let Some(remaining_self_refs) = self_refs.checked_sub(cleared_self_refs) else {
        return false;
    };
    if remaining_refs != remaining_self_refs {
        return true;
    }
    cnode_tree_registered(s, cap) && cnode_dma_release_valid(s, vi)
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn cnode_dma_release_valid(_: &KernelState, _: usize) -> bool {
    true
}

/// The CNode finalizer can order mappings within this CNode. Descendants
/// stored in another CNode need explicit unmap before this object is retired.
#[cfg(target_arch = "x86_64")]
unsafe fn cnode_dma_release_valid(s: &KernelState, cnode_index: usize) -> bool {
    let Some(slots) = s.cnode_slots_at(cnode_index) else { return false };
    for slot in slots {
        let Cap::IoPageTable { ptr, is_mapped: true, level,
            mapped_address, ioasid } = slot.cap() else { continue };
        if iopt_has_mapped_alias_outside_cnode(ptr.addr(), ioasid, cnode_index) {
            continue;
        }
        let mut cursor = CteCursor::new();
        while let Some(id) = cursor.next(s) {
            let descendant_cnode = if id.tcb_slot().is_some() {
                usize::MAX
            } else {
                id.cnode_idx() as usize
            };
            let Some(cap) = s.cte(id).map(|entry| entry.cap()) else { continue };
            let external_descendant = match cap {
                Cap::Frame { mapped: Some(address), asid,
                    map_type: crate::cap::FrameMapType::IoSpace, .. } =>
                    asid == ioasid && crate::arch::x86_64::iommu::external_descendant_needs_explicit_unmap(
                        cnode_index, descendant_cnode, level, mapped_address, address),
                Cap::IoPageTable { ptr: child, is_mapped: true, level: child_level,
                    mapped_address: child_address, ioasid: rid } =>
                    rid == ioasid && child.addr() != ptr.addr() && child_level > level
                        && crate::arch::x86_64::iommu::external_descendant_needs_explicit_unmap(
                            cnode_index, descendant_cnode, level, mapped_address, child_address),
                _ => false,
            };
            if external_descendant {
                return false;
            }
        }
    }
    true
}

unsafe fn revoke_cnode_clear_counts(
    s: &KernelState,
    object_vi: usize,
    revoke_epoch: u32,
    source: MdbId,
    source_removed: bool,
) -> (u32, u32) {
    let mut references = 0u32;
    let mut self_references = 0u32;
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        if (id == source && !source_removed) || !cte_revoke_marked(s, id, revoke_epoch) {
            continue;
        }
        let Cap::CNode { ptr, .. } = s.cte(id).unwrap().cap() else { continue; };
        if KernelState::cnode_index(ptr) != object_vi {
            continue;
        }
        references = references.checked_add(1).expect("CNode clear count overflow");
        if id.tcb_slot().is_none() && id.cnode_idx() as usize == object_vi {
            self_references = self_references.checked_add(1).expect("CNode self count overflow");
        }
    }
    (references, self_references)
}

fn paging_cap_with_mapping(
    cap: Cap,
    target_paddr: u64,
    new_mapped: Option<u64>,
    new_asid: u16,
) -> Option<Cap> {
    match cap {
        Cap::PageTable { ptr, .. } if ptr.addr() == target_paddr => Some(Cap::PageTable {
            ptr,
            mapped: new_mapped,
            asid: new_asid,
        }),
        Cap::PageDirectory { ptr, .. } if ptr.addr() == target_paddr => Some(Cap::PageDirectory {
            ptr,
            mapped: new_mapped,
            asid: new_asid,
        }),
        Cap::Pdpt { ptr, .. } if ptr.addr() == target_paddr => Some(Cap::Pdpt {
            ptr,
            mapped: new_mapped,
            asid: new_asid,
        }),
        _ => None,
    }
}

/// The slot of the invoked capability.
unsafe fn invoked_cte(
    s: &KernelState,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<crate::cte::MdbId> {
    let cspace_root = s.scheduler.slab.get(invoker).cspace_root();
    match crate::cspace::resolve_address_bits(s, &cspace_root, args.a0, crate::cspace::WORD_BITS) {
        Ok(res) if res.bits_remaining == 0 => Ok(crate::cte::MdbId::pack(
            KernelState::cnode_index(res.slot_ptr) as u32,
            res.slot_index as u32,
        )),
        _ => Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))),
    }
}

fn update_invoked_paging_slot(
    args: &SyscallArgs,
    invoker: TcbId,
    cap: &Cap,
    new_mapped: Option<u64>,
    new_asid: u16,
) -> KResult<()> {
    let target_paddr = paging_struct_state(cap).0;
    unsafe {
        let s = KERNEL.get();
        let id = invoked_cte(s, args, invoker)?;
        let Some(slot) = s.cte_mut(id) else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        if let Some(updated) =
            paging_cap_with_mapping(slot.cap(), target_paddr, new_mapped, new_asid)
        {
            slot.set_cap(&updated);
            Ok(())
        } else {
            Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )))
        }
    }
}

fn decode_pt_map(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    map_paging_struct(target, args, invoker, 1)
}
fn decode_pd_map(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    map_paging_struct(target, args, invoker, 2)
}
fn decode_pdpt_map(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    map_paging_struct(target, args, invoker, 3)
}
fn decode_pt_unmap(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    unmap_paging_struct(target, args, invoker)
}
fn decode_pd_unmap(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    unmap_paging_struct(target, args, invoker)
}
fn decode_pdpt_unmap(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    unmap_paging_struct(target, args, invoker)
}

// ---------------------------------------------------------------------------
// ASID pool and root authority is published only through the canonical catalog.
// ---------------------------------------------------------------------------

fn asid_catalog_error(error: crate::asid::CatalogError) -> KException {
    use crate::asid::CatalogError;
    let code = match error {
        CatalogError::MissingPool => seL4_Error::seL4_FailedLookup,
        CatalogError::Occupied | CatalogError::Exhausted => seL4_Error::seL4_DeleteFirst,
        _ => seL4_Error::seL4_InvalidCapability,
    };
    KException::SyscallError(SyscallError::new(code))
}

fn asid_cap_slot(
    state: &KernelState,
    cspace: &Cap,
    cptr: u64,
    expected: Option<Cap>,
) -> KResult<(usize, usize, Cap)> {
    let resolved = crate::cspace::resolve_address_bits(state, cspace, cptr, 64)?;
    if resolved.bits_remaining != 0 {
        return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_FailedLookup)));
    }
    let ci = KernelState::cnode_index(resolved.slot_ptr);
    let si = resolved.slot_index;
    let cap = state.cnode_slot(ci, si).ok_or_else(|| {
        KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
    })?.cap();
    if expected.is_some_and(|expected| expected != cap) {
        return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
    }
    Ok((ci, si, cap))
}

fn decode_asid_control(label: InvocationLabel, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    match label {
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86ASIDControlMakePool => decode_asid_control_make_pool(args, invoker),
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMASIDControlMakePool => decode_asid_control_make_pool(args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

fn decode_asid_control_make_pool(args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() != 0;
    unsafe {
        let s = KERNEL.get();
        let cspace = s.scheduler.slab.get(invoker).cspace_root();
        let (source_ci, source_si, untyped, destination, index, depth) = if upstream {
            let tcb = s.scheduler.slab.get(invoker);
            if info.length() < 2 || info.extra_caps() < 2 || tcb.pending_extra_caps_count < 2 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_TruncatedMessage)));
            }
            let staged_source = tcb.pending_extra_caps[0];
            let staged_destination = tcb.pending_extra_caps[1];
            let buffer = tcb.ipc_buffer_send_paddr();
            if buffer == 0 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
            }
            let words = crate::arch::phys_to_virt(buffer) as *const u64;
            let source_cptr = words.add(crate::ipc_buffer::CAPS_OR_BADGES_OFFSET).read_volatile();
            let destination_cptr = words.add(crate::ipc_buffer::CAPS_OR_BADGES_OFFSET + 1).read_volatile();
            s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;
            let (ci, si, source) = asid_cap_slot(s, &cspace, source_cptr, Some(staged_source))?;
            let (_, _, destination) = asid_cap_slot(s, &cspace, destination_cptr, Some(staged_destination))?;
            if args.a3 == 0 || args.a3 > 64 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError)));
            }
            (ci, si, source, destination, args.a2, args.a3 as u32)
        } else {
            // The compressed ABI uses cptrs and a direct destination slot.
            let (ci, si, source) = asid_cap_slot(s, &cspace, args.a2, None)?;
            let destination = if args.a3 == 0 {
                cspace
            } else {
                asid_cap_slot(s, &cspace, args.a3, None)?.2
            };
            (ci, si, source, destination, args.a4, 0)
        };
        let mut source = crate::untyped::UntypedState::from_cap(&untyped).ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
        })?;
        if source.block_bits != 12 || source.is_device || source.base == 0 || source.base & 0xfff != 0 {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
        }
        if s.cnode_slot(source_ci, source_si).unwrap().child_count() != 0 {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_RevokeFirst)));
        }
        let (dest_ci, dest_si) = if upstream {
            let resolved = crate::cspace::resolve_address_bits(s, &destination, index, depth)?;
            if resolved.bits_remaining != 0 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_FailedLookup)));
            }
            (KernelState::cnode_index(resolved.slot_ptr), resolved.slot_index)
        } else {
            let Cap::CNode { ptr, .. } = destination else {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
            };
            (KernelState::cnode_index(ptr), index as usize)
        };
        let destination_slot = s.cnode_slot(dest_ci, dest_si).ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError))
        })?;
        if !destination_slot.cap().is_null() {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_DeleteFirst)));
        }
        let base = crate::asid::first_free_pool_base().ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_DeleteFirst))
        })?;
        let ptr = PPtr::<crate::cap::AsidPoolStorage>::new(source.base).ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
        })?;
        crate::asid::install_pool(base, source.base).map_err(asid_catalog_error)?;
        // All fallible validation is complete. Publish the exact source's derivation under the BKL.
        core::ptr::write_bytes(crate::arch::phys_to_virt(source.base) as *mut u8, 0, 4096);
        source.free_index_bytes = 4096;
        let parent = crate::cte::MdbId::pack(source_ci as u32, source_si as u32);
        let slot = s.cnode_slot_mut(dest_ci, dest_si).unwrap();
        slot.set_cap(&Cap::AsidPool { ptr, asid_base: base });
        slot.set_parent(Some(parent));
        slot.set_child_count(0);
        let source_slot = s.cnode_slot_mut(source_ci, source_si).unwrap();
        source_slot.set_cap(&source.to_cap());
        source_slot.set_child_count(1);
        Ok(())
    }
}
fn decode_asid_pool(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let (asid_base, pool_paddr) = match target {
        Cap::AsidPool { asid_base, ptr } => (asid_base, ptr.addr()),
        _ => unreachable!(),
    };
    match label {
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86ASIDPoolAssign => {
            decode_asid_pool_assign(asid_base, pool_paddr, args, invoker)
        }
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMASIDPoolAssign => {
            decode_asid_pool_assign(asid_base, pool_paddr, args, invoker)
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

fn decode_asid_pool_assign(
    asid_base: u16,
    pool_paddr: u64,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() != 0;
    unsafe {
        let s = KERNEL.get();
        let cspace = s.scheduler.slab.get(invoker).cspace_root();
        let pool = Cap::AsidPool {
            ptr: PPtr::<crate::cap::AsidPoolStorage>::new(pool_paddr).ok_or_else(|| {
                KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
            })?,
            asid_base,
        };
        asid_cap_slot(s, &cspace, args.a0, Some(pool))?;
        let (ci, si, root) = if upstream {
            let tcb = s.scheduler.slab.get(invoker);
            if tcb.pending_extra_caps_count == 0 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_TruncatedMessage)));
            }
            let expected = tcb.pending_extra_caps[0];
            let buffer = tcb.ipc_buffer_send_paddr();
            if buffer == 0 {
                return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
            }
            let words = crate::arch::phys_to_virt(buffer) as *const u64;
            let cptr = words.add(crate::ipc_buffer::CAPS_OR_BADGES_OFFSET).read_volatile();
            s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;
            asid_cap_slot(s, &cspace, cptr, Some(expected))?
        } else {
            asid_cap_slot(s, &cspace, args.a2, None)?
        };
        let Cap::PML4 { ptr, mapped: false, asid: 0 } = root else {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability)));
        };
        let assigned = crate::asid::first_free_asid(asid_base, pool_paddr).map_err(asid_catalog_error)?;
        crate::asid::install_root(asid_base, pool_paddr, assigned, ptr.addr()).map_err(asid_catalog_error)?;
        // The exact CTE was validated before catalog publication and cannot change under the BKL.
        s.cnode_slot_mut(ci, si).unwrap().set_cap(&Cap::PML4 {
            ptr,
            mapped: true,
            asid: assigned,
        });
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Phase 36d — Reply cap invocations. Send on a Cap::Reply wakes
// the TCB the kernel bound to it during the originating Call. The
// reply message rides in args.a2..a5 (and the IPC buffer for
// length > 4). Mirrors seL4 MCS's `seL4_Send(replyCap, msginfo)`.
// ---------------------------------------------------------------------------

pub(crate) const REPLY_HANDOFF_MAGIC: Word = 0x4e54_4f53_5245_5431;

fn reply_handoff_requested(s: &KernelState, invoker: TcbId) -> bool {
    crate::arch::composite_send_destination(&s.scheduler.slab.get(invoker).user_context, false)
        == REPLY_HANDOFF_MAGIC
}

fn handoff_marked_reply_to_caller(
    s: &mut KernelState,
    invoker: TcbId,
    caller: TcbId,
    handoff_authorized: bool,
    returning_invoker_sc: Option<u16>,
) {
    if !handoff_authorized {
        return;
    }
    let Some(invoker_tcb) = s.scheduler.slab.try_get(invoker) else {
        return;
    };
    let Some(caller_tcb) = s.scheduler.slab.try_get(caller) else {
        return;
    };
    match s.scheduler.current() {
        Some(current) if current == invoker => {}
        None if returning_invoker_sc.is_some_and(|sc| {
            invoker_tcb.sc.is_none()
                && caller_tcb.sc == Some(sc)
                && s.sched_contexts[sc as usize].bound_tcb == Some(caller)
        }) => {}
        _ => return,
    }
    if !caller_tcb.is_runnable()
        || !caller_tcb.is_schedulable()
        || !caller_tcb.enqueued
        || caller_tcb.affinity != invoker_tcb.affinity
        || caller_tcb.domain != s.scheduler.cur_domain
    {
        return;
    }
    s.scheduler.set_current(Some(caller));
}

fn cancel_reply_wait_for_caller(s: &mut KernelState, caller: TcbId) {
    if let Some(node) = s.scheduler.slab.get(caller).call_reply {
        crate::reply::unlink(s, node);
    }
}

fn decode_reply(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let reply_ptr = match target {
        Cap::Reply { ptr, .. } => ptr,
        _ => unreachable!(),
    };
    unsafe {
        let s = KERNEL.get();
        let idx = KernelState::reply_index(reply_ptr);
        let node = crate::reply::ReplyNode::Object(idx as u16);
        let caller = match crate::reply::caller(s, node) {
            Some(c) => c,
            None => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        };
        let handoff_requested = reply_handoff_requested(s, invoker);
        let handoff_authorized = handoff_requested && s.scheduler.current() == Some(invoker);
        let returning_invoker_sc = s.scheduler.slab.get(invoker).sc.filter(|&sc| {
            handoff_authorized
                && s.scheduler.slab.get(caller).sc.is_none()
                && s.replies[idx].next == Some(crate::reply::Next::Head(sc))
                && s.sched_contexts[sc as usize].reply_head == Some(node)
                && s.sched_contexts[sc as usize].bound_tcb == Some(invoker)
        });
        crate::reply::remove(s, node);
        #[cfg(target_arch = "x86_64")]
        if handoff_requested {
            s.scheduler.slab.get_mut(invoker).user_context.r13 = 0;
        }
        // Stage the reply message on the invoker so the existing
        // transfer machinery (used by handle_reply too) sees the
        // right msg_regs. Then route through `do_reply_transfer`.
        let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
        {
            let me = s.scheduler.slab.get_mut(invoker);
            me.ipc_label = info.label();
            me.ipc_length = info.length() as u32;
            me.msg_regs[0] = args.a2;
            me.msg_regs[1] = args.a3;
            me.msg_regs[2] = args.a4;
            me.msg_regs[3] = args.a5;
        }
        // Read words 4..length from the invoker's IPC buffer if
        // the message is longer than the register fast-path.
        {
            let me = s.scheduler.slab.get_mut(invoker);
            let length = me.ipc_length as usize;
            if length > 4 && me.ipc_buffer_send_paddr() != 0 {
                let buf =
                    (crate::arch::phys_to_virt(me.ipc_buffer_send_paddr()) as *const u64).wrapping_add(1);
                let max = length.min(me.msg_regs.len());
                for i in 4..max {
                    me.msg_regs[i] = core::ptr::read_volatile(buf.add(i));
                }
            }
        }
        // Transfer payload caller-ward and wake them.
        let (label, length, regs) = {
            let me = s.scheduler.slab.get(invoker);
            (me.ipc_label, me.ipc_length, me.msg_regs)
        };
        // Fault replies bypass the normal message transfer: the
        // caller is blocked on a FAULT (not a syscall), so the IPC
        // fan-out below would stomp its live registers. Apply
        // upstream handleFaultReply semantics instead.
        if s.scheduler.slab.get(caller).pending_fault != 0 {
            let restart = crate::fault::apply_fault_reply(s, caller, label, length as usize, &regs);
            if restart {
                s.scheduler.make_runnable(caller);
                handoff_marked_reply_to_caller(
                    s, invoker, caller, handoff_authorized, returning_invoker_sc,
                );
            } else {
                s.scheduler
                    .block(caller, crate::tcb::ThreadStateType::Inactive);
            }
            return Ok(());
        }
        let _ = (label, length, regs);
        // Full message transfer (register range + long tail) +
        // IPC-return fan-in, shared with endpoint IPC so long
        // replies (IPC0002/0003, up to seL4_MsgMaxLength) work.
        crate::endpoint::deliver_message(&mut s.scheduler, invoker, caller, 0);
        s.scheduler.make_runnable(caller);
        handoff_marked_reply_to_caller(
            s, invoker, caller, handoff_authorized, returning_invoker_sc,
        );
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Phase 32c — SchedContext invocations.
//
// `SchedContextBind(target_tcb_or_ntfn)` ties the SC to a thread
// (TCB cap arg) so its refill schedule controls that thread's CPU
// allocation. `SchedContextUnbind` reverses the link.
//
// `SchedControl::Configure` (for setting period + budget) lives on
// the seL4_SchedControl cap, not the SC cap, and is Phase 32d. The
// kernel-side SchedControl singleton isn't typed yet.
// ---------------------------------------------------------------------------

fn decode_sched_context(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let sc_id = match target {
        Cap::SchedContext { ptr, .. } => KernelState::sched_context_index(ptr) as u16,
        _ => unreachable!(),
    };
    match label {
        InvocationLabel::SchedContextBind => {
            // Two ABI shapes:
            //   * Upstream (libsel4 stub): TCB cap via extraCaps[0].
            //   * Legacy: a2 = TCB cap_ptr in invoker's CSpace.
            let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
            let upstream = info.extra_caps() > 0;
            unsafe {
                let s = KERNEL.get();
                let tcb_cap = if upstream {
                    let inv_tcb = s.scheduler.slab.get_mut(invoker);
                    if inv_tcb.pending_extra_caps_count == 0 {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )));
                    }
                    let c = inv_tcb.pending_extra_caps[0];
                    inv_tcb.pending_extra_caps_count = 0;
                    c
                } else {
                    let invoker_cspace = s.scheduler.slab.get(invoker).cspace_root();
                    crate::cspace::lookup_cap(s, &invoker_cspace, args.a2)?
                };
                // Phase 43 — also accept Notification cap (passive
                // server pattern). Binding an SC to a notification
                // means: when the notification is signalled, the SC
                // donates its budget to the bound TCB so it can run.
                // BIND005 / BIND006 exercise this. We model it by
                // recording the SC on the notification, and on signal
                // we ensure the bound TCB has the SC.
                match tcb_cap {
                    Cap::Thread { tcb } => {
                        let tcb_id = crate::tcb::TcbId(tcb.addr() as u16);
                        // Upstream decodeSchedContext_Bind: binding a
                        // TCB when the TCB already has an SC, or this SC
                        // already has a bound TCB, is IllegalOperation
                        // (SCHED_CONTEXT_0003), not DeleteFirst.
                        if s.scheduler.slab.get(tcb_id).sc.is_some() {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                        if s.sched_contexts[sc_id as usize].bound_tcb.is_some() {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                        // Quiescence must find execution/FPU ownership on the old affinity.
                        crate::smp::remote_tcb_stall(s, tcb_id);
                        let was_runnable = s.scheduler.slab.get(tcb_id).is_runnable();
                        s.scheduler.slab.get_mut(tcb_id).sc = Some(sc_id);
                        s.sched_contexts[sc_id as usize].bound_tcb = Some(tcb_id);
                        // The SC carries the core it was configured for
                        // (per-core SchedControl). The bound thread follows
                        // it there so a later Resume runs it on that core —
                        // this is the configure-then-bind order used by
                        // sel4utils (SCHED_CONTEXT_0014), where Configure saw
                        // no bound TCB to migrate. Pull an already-queued
                        // thread off its old core first; the make_runnable /
                        // on_sc_gained paths below re-enqueue on the new
                        // affinity. The actual SchedControl core is authoritative
                        // regardless of how many CPUs this boot brought online.
                        {
                            let target = s.sched_contexts[sc_id as usize].core as u32;
                            let old = s.scheduler.slab.get(tcb_id).affinity;
                            if old != target && was_runnable {
                                let dom = s.scheduler.slab.get(tcb_id).domain as usize;
                                s.scheduler.nodes[old as usize].queues[dom]
                                    .dequeue(&mut s.scheduler.slab, tcb_id);
                            }
                            s.scheduler.slab.get_mut(tcb_id).affinity = target;
                        }
                        // Phase 43 — BIND005 deferred wake. If a
                        // notification was signalled while this TCB
                        // had no SC, the badge is parked in the
                        // notification's Active state. Now that the
                        // TCB has an SC again, drain the pending
                        // badge into the TCB and wake it.
                        let bn = s.scheduler.slab.get(tcb_id).bound_notification;
                        let mut woke_for_badge = false;
                        if let Some(bn_idx) = bn {
                            let ntfn = &mut s.notifications[bn_idx as usize];
                            if matches!(ntfn.state, crate::notification::NtfnState::Active) {
                                let badge = ntfn.pending_badge;
                                ntfn.pending_badge = 0;
                                ntfn.state = crate::notification::NtfnState::Idle;
                                let was_blocked_recv = matches!(
                                    s.scheduler.slab.get(tcb_id).state,
                                    crate::tcb::ThreadStateType::BlockedOnReceive
                                );
                                if was_blocked_recv {
                                    crate::endpoint::cancel_ipc_anywhere(&mut s.scheduler, tcb_id);
                                }
                                let tcb_t = s.scheduler.slab.get_mut(tcb_id);
                                tcb_t.ipc_badge = badge;
                                #[cfg(target_arch = "x86_64")]
                                {
                                    tcb_t.user_context.rdi = badge;
                                    tcb_t.user_context.rsi = 0;
                                }
                                s.scheduler.make_runnable(tcb_id);
                                woke_for_badge = true;
                            }
                        }
                        // IPC0017 — binding an SC to a server that was
                        // already runnable but passive (it popped a
                        // message while SC-less and is now Running but
                        // unscheduled) makes it schedulable: enqueue it.
                        // Skip if the badge path already (re)enqueued it.
                        if was_runnable && !woke_for_badge {
                            s.scheduler.on_sc_gained(tcb_id);
                        }
                    }
                    Cap::Notification { ptr, .. } => {
                        let ntfn_idx = KernelState::ntfn_index(ptr);
                        // Upstream: binding when this SC already has a
                        // notification bound is IllegalOperation
                        // (SCHED_CONTEXT_0003). We track the SC->ntfn
                        // link on the notification (bound_sc), so scan
                        // for an existing binding of this SC.
                        if s.notifications
                            .iter()
                            .enumerate()
                            .any(|(i, n)| i != ntfn_idx && n.bound_sc == Some(sc_id))
                            || s.notifications[ntfn_idx].bound_sc == Some(sc_id)
                        {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                        let ntfn = &mut s.notifications[ntfn_idx];
                        // Bind SC to this notification so future
                        // signal()s donate budget to the bound TCB.
                        // Record the SC on the notification AND on the
                        // bound TCB so signal() can find both.
                        if let Some(bt) = ntfn.bound_tcb {
                            let tcb = s.scheduler.slab.get_mut(bt);
                            if tcb.sc.is_none() {
                                tcb.sc = Some(sc_id);
                                s.sched_contexts[sc_id as usize].bound_tcb = Some(bt);
                            }
                        }
                        // Mark the SC as bound to the notification so
                        // unbind can find it.
                        ntfn.bound_sc = Some(sc_id);
                    }
                    _ => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                }
            }
            Ok(())
        }
        InvocationLabel::SchedContextUnbind => {
            unsafe {
                let s = KERNEL.get();
                crate::reply::detach_sc(s, sc_id as usize);
                if let Some(tcb_id) = s.sched_contexts[sc_id as usize].bound_tcb {
                    crate::smp::remote_tcb_stall(s, tcb_id);
                    // Remove from the ready queue / surrender the CPU
                    // before clearing the SC so a runnable thread that
                    // loses its SC can't keep being scheduled. IPC0017
                    // unbinds a server's SC so it can't run while
                    // clients block waiting for it.
                    s.scheduler.on_sc_lost(tcb_id);
                    s.scheduler.slab.get_mut(tcb_id).sc = None;
                    s.sched_contexts[sc_id as usize].bound_tcb = None;
                }
                // Phase 43 — also clear notification binding if any
                // notification holds this SC for passive-server use.
                for ntfn in s.notifications.iter_mut() {
                    if ntfn.bound_sc == Some(sc_id) {
                        ntfn.bound_sc = None;
                    }
                }
            }
            Ok(())
        }
        InvocationLabel::SchedContextUnbindPassiveWorker => unsafe {
            let Cap::SchedContext { ptr, .. } = target else { unreachable!() };
            passive_worker_unbind::invoke(
                KERNEL.get(), KernelState::sched_context_index(ptr), args, invoker,
            )
        },
        // SchedContext_UnbindObject — unbind ONE specific object (a
        // TCB or a notification) from this SC (SCHED_CONTEXT_0003).
        // Object via extraCaps[0] (upstream) or a2 (legacy). Non
        // TCB/ntfn → InvalidCapability; an object not currently bound
        // to this SC → IllegalOperation.
        InvocationLabel::SchedContextUnbindObject => {
            let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
            let upstream = info.extra_caps() > 0;
            unsafe {
                let s = KERNEL.get();
                let obj_cap = if upstream {
                    let inv = s.scheduler.slab.get_mut(invoker);
                    if inv.pending_extra_caps_count == 0 {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )));
                    }
                    let c = inv.pending_extra_caps[0];
                    inv.pending_extra_caps_count = 0;
                    c
                } else {
                    let cspace = s.scheduler.slab.get(invoker).cspace_root();
                    crate::cspace::lookup_cap(s, &cspace, args.a2)?
                };
                match obj_cap {
                    Cap::Thread { tcb } => {
                        let tcb_id = crate::tcb::TcbId(tcb.addr() as u16);
                        if s.sched_contexts[sc_id as usize].bound_tcb != Some(tcb_id) {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                        crate::smp::remote_tcb_stall(s, tcb_id);
                        s.scheduler.on_sc_lost(tcb_id);
                        s.scheduler.slab.get_mut(tcb_id).sc = None;
                        s.sched_contexts[sc_id as usize].bound_tcb = None;
                    }
                    Cap::Notification { ptr, .. } => {
                        let ntfn_idx = KernelState::ntfn_index(ptr);
                        if s.notifications[ntfn_idx].bound_sc != Some(sc_id) {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                        s.notifications[ntfn_idx].bound_sc = None;
                    }
                    _ => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                }
            }
            Ok(())
        }
        // Upstream seL4_MCS `SchedContext_Consumed`: return the total
        // execution charged since the previous consumed report and reset
        // that report counter. Cumulative bound/donated accounting is a
        // separate rust-micro extension below and is deliberately untouched.
        InvocationLabel::SchedContextConsumed => {
            unsafe {
                let s = KERNEL.get();
                let sc = &mut s.sched_contexts[sc_id as usize];
                let consumed_us = sc.consumed.saturating_mul(1000);
                sc.consumed = 0;
                let inv = s.scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = consumed_us;
                inv.ipc_length = 1;
            }
            Ok(())
        }
        // rust-micro capability-scoped extension. Return cumulative time
        // spent by the SC's bound TCB and time spent while the same SC was
        // donated over IPC. The counters are monotonic for the lifetime of
        // the SC and use seL4_Time microseconds on the wire.
        InvocationLabel::SchedContextReadRuntime => {
            unsafe {
                let s = KERNEL.get();
                let sc = &s.sched_contexts[sc_id as usize];
                let bound_us = sc.bound_consumed.saturating_mul(1000);
                let donated_us = sc.donated_consumed.saturating_mul(1000);
                let inv = s.scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = bound_us;
                inv.msg_regs[1] = donated_us;
                inv.ipc_length = 2;
            }
            Ok(())
        }
        // SCHED0017 — SchedContext_YieldTo. Mirrors upstream
        // decodeSchedContext_YieldTo error paths:
        //   * unbound SC                          → IllegalOperation
        //   * target tcb == invoker (self-yield)  → IllegalOperation
        //   * target.priority > invoker.mcp       → IllegalOperation
        //   * target unrunnable                   → NoError, consumed=0
        // The "actually yield budget" path needs timer infrastructure
        // (charge consumption, swap SCs, reschedule); SCHED0019 is
        // gated on that and not in the regex yet.
        InvocationLabel::SchedContextYieldTo => {
            unsafe {
                let s = KERNEL.get();
                let bound = s.sched_contexts[sc_id as usize].bound_tcb;
                let target_id = match bound {
                    Some(t) => t,
                    None => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_IllegalOperation,
                        )))
                    }
                };
                if target_id == invoker {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_IllegalOperation,
                    )));
                }
                let target_prio = s.scheduler.slab.get(target_id).priority;
                let inv_mcp = s.scheduler.slab.get(invoker).mcp;
                if target_prio > inv_mcp {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_IllegalOperation,
                    )));
                }
                // Upstream: a prior yielder against this SC gets its
                // consumed-report completed before the new yield.
                if let Some(prev) = s.sched_contexts[sc_id as usize].yield_from {
                    crate::sched_context::complete_yield_to(s, prev, sc_id as usize);
                }
                // schedContext_resume-ish: a budget-parked target
                // with a mature refill becomes runnable again.
                let now = crate::sched_context::current_time();
                if s.scheduler.slab.get(target_id).state
                    == crate::tcb::ThreadStateType::BlockedOnBudget
                    && crate::sched_context::refill_ready(&s.sched_contexts[sc_id as usize], now)
                    && s.sched_contexts[sc_id as usize].count > 0
                {
                    s.scheduler.make_runnable(target_id);
                }
                let runnable = s.scheduler.slab.get(target_id).is_runnable();
                let inv_prio = s.scheduler.slab.get(invoker).priority;
                if runnable && target_prio >= inv_prio {
                    // True yield (upstream invokeSchedContext_YieldTo
                    // return_now = false): link yielder ↔ SC, force a
                    // reschedule so the target gets the CPU, and DO
                    // NOT write the consumed-report yet — it's
                    // written by complete_yield_if_pending when the
                    // yielder is next dispatched (activateThread
                    // equivalent), capturing time the target consumed
                    // in between.
                    s.sched_contexts[sc_id as usize].yield_from = Some(invoker);
                    s.scheduler.slab.get_mut(invoker).yield_to = Some(sc_id);
                    let cpu = s.scheduler.slab.get(invoker).affinity as usize;
                    let invoker_domain = s.scheduler.slab.get(invoker).domain as usize;
                    let target_cpu = s.scheduler.slab.get(target_id).affinity as usize;
                    let target_domain = s.scheduler.slab.get(target_id).domain as usize;
                    // seL4 dequeues both parties, then SCHED_ENQUEUEs the
                    // yielder followed by the target. SCHED_ENQUEUE inserts
                    // at the head, making the target the next runnable TCB.
                    s.scheduler.nodes[target_cpu].queues[target_domain]
                        .dequeue(&mut s.scheduler.slab, target_id);
                    s.scheduler.nodes[cpu].queues[invoker_domain]
                        .dequeue(&mut s.scheduler.slab, invoker);
                    s.scheduler.nodes[cpu].queues[invoker_domain]
                        .enqueue_front(&mut s.scheduler.slab, invoker);
                    s.scheduler.nodes[target_cpu].queues[target_domain]
                        .enqueue_front(&mut s.scheduler.slab, target_id);
                    if s.scheduler.nodes[cpu].current == Some(invoker) {
                        s.scheduler.nodes[cpu].current = None;
                    }
                    return Ok(());
                }
                // Immediate-return paths (target unrunnable, or
                // lower priority than us — it can't preempt, so the
                // yield is a no-op): report consumed now.
                let consumed_us = s.sched_contexts[sc_id as usize]
                    .consumed
                    .saturating_mul(1000);
                s.sched_contexts[sc_id as usize].consumed = 0;
                let inv = s.scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = consumed_us;
                inv.ipc_length = 1;
            }
            Ok(())
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

// ---------------------------------------------------------------------------
// Phase 32d — SchedControl invocations.
//
// `SchedControlConfigureFlags(target_sc, budget, period, extra_refills, badge, flags)`
// programs the named SchedContext's refill schedule. The SysSend
// ABI puts the SchedControl cap itself in `a0` (the cap whose
// invocation we're decoding), so the target SC cptr has to ride
// along in a different slot:
//   a0 = invoking SchedControl cap_ptr (consumed by handle_send)
//   a2 = target SC cap_ptr
//   a3 = budget    (ticks)
//   a4 = period    (ticks)
// Real seL4 hands the SC over via the message's extra-caps area,
// but we don't model extra caps yet — this in-line layout is the
// minimum needed for the rootserver demo.
//
// The kernel resets the SC's refill schedule to a single
// pending-refill record (release_time=0, amount=budget); seL4's
// real implementation builds a queue of replenishments. Our
// simple version is sufficient for Phase 32e's mixed-criticality
// demo.
// ---------------------------------------------------------------------------

fn decode_sched_control(
    sched_control_core: u32,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::SchedControlConfigureFlags => {
            // Two ABI shapes coexist:
            //   * Upstream (libsel4 stub `seL4_SchedControl_ConfigureFlags`):
            //       mr0=budget, mr1=period, mr2=extra_refills,
            //       mr3=badge, mr4=flags, extraCaps[0]=SchedContext.
            //   * Legacy (microtest):
            //       a2 = SC cap_ptr, a3 = budget, a4 = period.
            let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
            let upstream = info.extra_caps() > 0;
            // The upstream ABI carries budget/period in MICROSECONDS
            // (decodeSchedControl_ConfigureFlags runs usToTicks); the
            // legacy/spec ABI passes raw ticks. Keep the raw values
            // for branch-appropriate validation and convert µs->ticks
            // (our tick = 1 ms) only for the upstream path.
            let (sc_cap_opt, raw_budget, raw_period) = if upstream {
                unsafe {
                    let inv_tcb = KERNEL.get().scheduler.slab.get_mut(invoker);
                    let cap = if inv_tcb.pending_extra_caps_count > 0 {
                        Some(inv_tcb.pending_extra_caps[0])
                    } else {
                        None
                    };
                    inv_tcb.pending_extra_caps_count = 0;
                    (cap, args.a2, args.a3)
                }
            } else {
                unsafe {
                    let s = KERNEL.get();
                    let invoker_cspace = s.scheduler.slab.get(invoker).cspace_root();
                    let cap = crate::cspace::lookup_cap(s, &invoker_cspace, args.a2)?;
                    (Some(cap), args.a3, args.a4)
                }
            };
            unsafe {
                let s = KERNEL.get();
                // Cap-type check first (matches upstream order):
                // SCHED_CONTEXT_0001 expects InvalidCapability before
                // any RangeError.
                let sc_idx = match sc_cap_opt {
                    Some(Cap::SchedContext { ptr, .. }) => KernelState::sched_context_index(ptr),
                    _ => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                };
                // Validate budget/period (SCHED_CONTEXT_0001). Upstream
                // checks the raw µs against MIN_BUDGET_US (= 2*10 on
                // x86/non-TK1); the legacy/spec ABI is already in ticks.
                let bad = if upstream {
                    const MIN_BUDGET_US: u64 = 2 * 10;
                    raw_budget < MIN_BUDGET_US || raw_period == 0 || raw_budget > raw_period
                } else {
                    raw_budget == 0 || raw_period == 0 || raw_budget > raw_period
                };
                if bad {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_RangeError,
                    )));
                }
                let (budget, period) = if upstream {
                    let to_ticks = |us: u64| (us / 1000).max(1);
                    (to_ticks(raw_budget), to_ticks(raw_period))
                } else {
                    (raw_budget, raw_period)
                };
                let sc = &mut s.sched_contexts[sc_idx];
                // Upstream invokeSchedControl_ConfigureFlags only
                // rebuilds the refill ring (refill_new /
                // refill_update) — scTcb survives a reconfigure.
                // Wiping the whole struct here detached the bound
                // TCB: SCHED0018/19 call set_helper_sched_params on
                // an already-bound helper, and the subsequent
                // YieldTo saw an "unbound" SC.
                let keep_bound = sc.bound_tcb;
                let keep_reply_head = sc.reply_head;
                let keep_yield = sc.yield_from;
                let keep_consumed = sc.consumed;
                let keep_bound_consumed = sc.bound_consumed;
                let keep_donated_consumed = sc.donated_consumed;
                *sc = crate::sched_context::SchedContext::new(period, budget);
                sc.bound_tcb = keep_bound;
                sc.reply_head = keep_reply_head;
                sc.yield_from = keep_yield;
                sc.consumed = keep_consumed;
                sc.bound_consumed = keep_bound_consumed;
                sc.donated_consumed = keep_donated_consumed;
                // scBadge — mr3 (= a5) in ConfigureFlags; surfaced as
                // seL4_Timeout_Data in a timeout fault (TIMEOUTFAULT).
                // Legacy/spec callers leave a5 = 0.
                sc.badge = args.a5;
                // Seed one ready refill so a freshly-configured SC
                // can be charged immediately.
                sc.refills[0] = crate::sched_context::Refill {
                    release_time: 0,
                    amount: budget,
                };
                sc.head = 0;
                sc.count = 1;
                // Record the core this SC is configured for (seL4 scCore).
                // A TCB bound to this SC afterwards follows it onto this
                // core — needed when Configure runs before Bind
                // (SCHED_CONTEXT_0014's configure-then-bind order), where
                // the migrate below sees no bound TCB yet.
                sc.core = sched_control_core as u8;
                // SMP: the per-core SchedControl cap names the core this
                // SC (and its bound thread) should run on. Migrate the
                // bound thread there. seL4 binds the core to the SC; we
                // drive the bound TCB's affinity directly. MULTICORE0002
                // /0003/0005 need the helper to actually run on `core`.
                if let Some(tcb) = keep_bound {
                    // seL4 `remoteTCBStall` precedes `migrateTCB`: if the
                    // bound thread is currently running on another core,
                    // stall that core off it before moving it, so it can't
                    // run on two cores at once (MULTICORE0002/0003).
                    crate::smp::remote_tcb_stall(s, tcb);
                    s.scheduler.migrate_tcb(tcb, sched_control_core);
                }
            }
            Ok(())
        }
        // rust-micro extension: how this cap's CPU spent its time since it started. Both
        // counters are monotonic and in seL4_Time microseconds on the wire.
        InvocationLabel::SchedControlReadProcessorTime => {
            #[cfg(target_arch = "x86_64")]
            const _: () = assert!(InvocationLabel::SchedControlReadProcessorTime as u64 == 80);
            let Some((idle, total)) = crate::sched_context::cpu_ticks(sched_control_core as usize)
            else {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_RangeError,
                )));
            };
            unsafe {
                let inv = KERNEL.get().scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = idle.saturating_mul(1000);
                inv.msg_regs[1] = total.saturating_mul(1000);
                inv.ipc_length = 2;
            }
            Ok(())
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

// ---------------------------------------------------------------------------
// IRQ invocations.
// ---------------------------------------------------------------------------

fn decode_irq_control(label: InvocationLabel, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    match label {
        InvocationLabel::IRQIssueIRQHandler => {
            // Upstream ABI: a2 = IRQ, a3 = destination CPtr, a4 = depth,
            // extraCaps[0] = destination CNode. Legacy kernel specs omit the
            // extra cap and address a slot in the invoker's root CNode.
            if args.a2 >= crate::interrupt::MAX_IRQ as u64 {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_RangeError,
                )));
            }
            let irq = args.a2 as u16;
            unsafe {
                let s = KERNEL.get();
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                let (cnode_idx, dest_index) = if info.extra_caps() > 0 {
                    let inv_tcb = s.scheduler.slab.get_mut(invoker);
                    if info.length() < 3 || inv_tcb.pending_extra_caps_count == 0 {
                        inv_tcb.pending_extra_caps_count = 0;
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_TruncatedMessage,
                        )));
                    }
                    let root = inv_tcb.pending_extra_caps[0];
                    inv_tcb.pending_extra_caps_count = 0;
                    if !matches!(root, Cap::CNode { .. }) {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )));
                    }
                    let resolved =
                        crate::cspace::resolve_address_bits(s, &root, args.a3, args.a4 as u32)?;
                    if resolved.bits_remaining != 0 {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_FailedLookup,
                        )));
                    }
                    (
                        KernelState::cnode_index(resolved.slot_ptr),
                        resolved.slot_index,
                    )
                } else {
                    let cspace_root = s.scheduler.slab.get(invoker).cspace_root();
                    let cnode_ptr = match cspace_root {
                        Cap::CNode { ptr, .. } => ptr,
                        _ => {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidCapability,
                            )))
                        }
                    };
                    (KernelState::cnode_index(cnode_ptr), args.a3 as usize)
                };
                let slots = match s.cnode_slots_at(cnode_idx) {
                    Some(s) => s,
                    None => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                };
                if dest_index >= slots.len() {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_RangeError,
                    )));
                }
                if !slots[dest_index].cap().is_null() {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_DeleteFirst,
                    )));
                }
                if crate::kernel::cap_refcount(&Cap::IrqHandler { irq }) != 0 {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_RevokeFirst,
                    )));
                }
                crate::interrupt::reserve_source(
                    &mut s.irqs,
                    irq,
                    crate::interrupt::IrqSource::Generic,
                )
                .map_err(|_| {
                    KException::SyscallError(SyscallError::new(seL4_Error::seL4_RevokeFirst))
                })?;
                #[cfg(target_arch = "aarch64")]
                crate::arch::aarch64::gic::mask(u32::from(irq));
                s.cnode_slot_mut(cnode_idx, dest_index)
                    .expect("validated IRQ destination slot")
                    .set_cap(&Cap::IrqHandler { irq });
            }
            Ok(())
        }
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMIRQIssueIRQHandlerTrigger => {
            if args.a3 > 1 {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidArgument,
                )));
            }
            let translated = SyscallArgs {
                a0: args.a0,
                a1: args.a1,
                a2: args.a2,
                a3: args.a4,
                a4: args.a5,
                a5: 0,
            };
            decode_irq_control(InvocationLabel::IRQIssueIRQHandler, &translated, invoker)
        }
        #[cfg(target_arch = "aarch64")]
        InvocationLabel::ARMIRQIssueIRQHandlerTriggerCore => {
            let target = unsafe { KERNEL.get().scheduler.slab.get(invoker).msg_regs[4] };
            if args.a3 > 1 || target != 0 {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidArgument,
                )));
            }
            let translated = SyscallArgs {
                a0: args.a0,
                a1: args.a1,
                a2: args.a2,
                a3: args.a4,
                a4: args.a5,
                a5: 0,
            };
            decode_irq_control(InvocationLabel::IRQIssueIRQHandler, &translated, invoker)
        }
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86IRQIssueIRQHandlerIOAPIC => issue_x86_ioapic_irq_handler(args, invoker),
        #[cfg(target_arch = "x86_64")]
        InvocationLabel::X86IRQIssueIRQHandlerMSI => {
            // MSI needs an interrupt-remapping/configuration implementation. Never mint a handler
            // for hardware the kernel has not actually programmed.
            Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            )))
        }
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

/// Resolve an IOAPIC request against the immutable boot catalog, then program the exact
/// controller-local pin before publishing the handler capability.
#[cfg(target_arch = "x86_64")]
fn issue_x86_ioapic_irq_handler(_args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    unsafe {
        let s = KERNEL.get();
        let inv_tcb = s.scheduler.slab.get(invoker);
        let dest_cptr = inv_tcb.msg_regs[0];
        let depth = inv_tcb.msg_regs[1] as u32;
        let ioapic = inv_tcb.msg_regs[2];
        let pin = inv_tcb.msg_regs[3];
        let level = inv_tcb.msg_regs[4];
        let polarity = inv_tcb.msg_regs[5];
        let vector = inv_tcb.msg_regs[6];
        let dest_root = if inv_tcb.pending_extra_caps_count > 0 {
            inv_tcb.pending_extra_caps[0]
        } else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;

        if vector < crate::interrupt::FIRST_IOAPIC_IRQ as u64
            || vector > crate::interrupt::LAST_IOAPIC_IRQ as u64
            || ioapic > usize::MAX as u64
            || pin > u32::MAX as u64
            || level > 1
            || polarity > 1
        {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RangeError,
            )));
        }
        match crate::arch::x86_64::ioapic::validate_route(ioapic as usize, pin as u32) {
            Ok(()) => {}
            Err(crate::arch::x86_64::ioapic::IoApicError::NoTopology) => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_IllegalOperation,
                )))
            }
            Err(
                crate::arch::x86_64::ioapic::IoApicError::ControllerOutOfRange
                | crate::arch::x86_64::ioapic::IoApicError::PinOutOfRange,
            ) => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_RangeError,
                )))
            }
            Err(_) => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_IllegalOperation,
                )))
            }
        }

        if !matches!(dest_root, Cap::CNode { .. }) {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        let res = crate::cspace::resolve_address_bits(s, &dest_root, dest_cptr, depth)?;
        if res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let cnode_idx = KernelState::cnode_index(res.slot_ptr);
        let Some(slot) = s.cnode_slot(cnode_idx, res.slot_index) else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        if !slot.cap().is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        let handler = Cap::IrqHandler { irq: vector as u16 };
        if crate::kernel::cap_refcount(&handler) != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RevokeFirst,
            )));
        }
        let route_source = crate::interrupt::IrqSource::IoApic {
            controller: ioapic as u16,
            pin: pin as u16,
        };
        crate::interrupt::can_reserve_source(&s.irqs, vector as u16, route_source).map_err(
            |_| KException::SyscallError(SyscallError::new(seL4_Error::seL4_RevokeFirst)),
        )?;
        let cpu_vector = vector as u32 + crate::arch::x86_64::pic::PIC1_VECTOR_BASE as u32;
        crate::arch::x86_64::ioapic::program_redirection(
            ioapic as usize,
            pin as u32,
            cpu_vector,
            level as u32,
            polarity as u32,
            true,
        )
        .map_err(|_| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_IllegalOperation))
        })?;
        crate::interrupt::reserve_source(&mut s.irqs, vector as u16, route_source)
            .expect("validated exclusive IRQ source");
        s.cnode_slot_mut(cnode_idx, res.slot_index)
            .expect("validated destination slot")
            .set_cap(&handler);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// X86 I/O port invocations.
//
// Each `Cap::IOPort` carries an inclusive `[first, last]` port window.
// In*/Out* invocations check the requested port against that window
// and then issue the actual `in`/`out` instruction in kernel mode.
// `seL4_X86_IOPortControl_Issue` mints a fresh `Cap::IOPort` with
// caller-supplied `(first, last)` from the singleton control cap.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "x86_64")]
unsafe fn io_in8(port: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", in("dx") port, out("al") v,
        options(nomem, nostack, preserves_flags));
    v
}
#[cfg(target_arch = "x86_64")]
unsafe fn io_in16(port: u16) -> u16 {
    let v: u16;
    core::arch::asm!("in ax, dx", in("dx") port, out("ax") v,
        options(nomem, nostack, preserves_flags));
    v
}
#[cfg(target_arch = "x86_64")]
unsafe fn io_in32(port: u16) -> u32 {
    let v: u32;
    core::arch::asm!("in eax, dx", in("dx") port, out("eax") v,
        options(nomem, nostack, preserves_flags));
    v
}
#[cfg(target_arch = "x86_64")]
unsafe fn io_out8(port: u16, v: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") v,
        options(nomem, nostack, preserves_flags));
}
#[cfg(target_arch = "x86_64")]
unsafe fn io_out16(port: u16, v: u16) {
    core::arch::asm!("out dx, ax", in("dx") port, in("ax") v,
        options(nomem, nostack, preserves_flags));
}
#[cfg(target_arch = "x86_64")]
unsafe fn io_out32(port: u16, v: u32) {
    core::arch::asm!("out dx, eax", in("dx") port, in("eax") v,
        options(nomem, nostack, preserves_flags));
}

#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_in8(_p: u16) -> u8 {
    0
}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_in16(_p: u16) -> u16 {
    0
}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_in32(_p: u16) -> u32 {
    0
}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_out8(_p: u16, _v: u8) {}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_out16(_p: u16, _v: u16) {}
#[cfg(not(target_arch = "x86_64"))]
unsafe fn io_out32(_p: u16, _v: u32) {}

#[cfg(target_arch = "x86_64")]
fn decode_io_port(
    first_port: u16,
    last_port: u16,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    // ABI for In/Out:
    //   a2 (mr0) = port number (low 16 bits)
    //   a3 (mr1) = value to write (Out only)
    // In ops return the read value via msg_regs[0] (and the SysCall
    // reply path in handle_send fans it back into r10 + IPC buffer).
    let port = (args.a2 & 0xFFFF) as u16;
    if port < first_port || port > last_port {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_RangeError,
        )));
    }
    unsafe {
        let s = KERNEL.get();
        match label {
            InvocationLabel::X86IOPortIn8 => {
                let v = io_in8(port) as u64;
                let inv_tcb = s.scheduler.slab.get_mut(invoker);
                inv_tcb.msg_regs[0] = v;
                inv_tcb.ipc_length = 1;
            }
            InvocationLabel::X86IOPortIn16 => {
                let v = io_in16(port) as u64;
                let inv_tcb = s.scheduler.slab.get_mut(invoker);
                inv_tcb.msg_regs[0] = v;
                inv_tcb.ipc_length = 1;
            }
            InvocationLabel::X86IOPortIn32 => {
                let v = io_in32(port) as u64;
                let inv_tcb = s.scheduler.slab.get_mut(invoker);
                inv_tcb.msg_regs[0] = v;
                inv_tcb.ipc_length = 1;
            }
            InvocationLabel::X86IOPortOut8 => {
                io_out8(port, args.a3 as u8);
            }
            InvocationLabel::X86IOPortOut16 => {
                io_out16(port, args.a3 as u16);
            }
            InvocationLabel::X86IOPortOut32 => {
                io_out32(port, args.a3 as u32);
            }
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_IllegalOperation,
                )));
            }
        }
    }
    Ok(())
}

/// Domain-cap invocations. Mirrors seL4 `decodeDomainInvocation`
/// (src/object/domain.c):
///   * `DomainSet_Set(domain, thread)` — assign a TCB to a domain.
///   * `DomainSet_ScheduleConfigure(index, domain, duration)` — write
///     one entry of the domain schedule table.
///   * `DomainSet_ScheduleSetStart(index)` — set the schedule start
///     index and force an immediate switch.
/// CONFIG_NUM_DOMAINS=4 / CONFIG_NUM_DOMAIN_SCHEDULES=100 in the matched
/// libsel4 (DOMAINS=ON). DOMAINS0000-0005,9999 exercise these.
fn decode_domain(label: InvocationLabel, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    use crate::scheduler::{DSCHED_MAX_DURATION, NUM_DOMAINS, NUM_DOM_SCHEDULES};
    let err = |e| Err(KException::SyscallError(SyscallError::new(e)));
    match label {
        InvocationLabel::DomainSetSet => {
            let domain = args.a2;
            // getSyscallArg(0) = domain; domain >= numDomains is an
            // InvalidArgument (note: ScheduleConfigure uses RangeError).
            if domain >= NUM_DOMAINS as u64 {
                return err(seL4_Error::seL4_InvalidArgument);
            }
            unsafe {
                let s = KERNEL.get();
                let inv_tcb = s.scheduler.slab.get_mut(invoker);
                if inv_tcb.pending_extra_caps_count == 0 {
                    return err(seL4_Error::seL4_TruncatedMessage);
                }
                let tcb_cap = inv_tcb.pending_extra_caps[0];
                inv_tcb.pending_extra_caps_count = 0;
                let tcb_id = match tcb_cap {
                    Cap::Thread { tcb } => crate::tcb::TcbId(tcb.addr() as u16),
                    _ => return err(seL4_Error::seL4_InvalidArgument),
                };
                crate::smp::remote_tcb_stall(s, tcb_id);
                // setDomain: re-queues the thread under the new domain.
                s.scheduler.set_domain(tcb_id, domain as u8);
            }
            Ok(())
        }
        InvocationLabel::DomainScheduleConfigure => {
            // args: index, domain, duration.
            let index = args.a2;
            let domain = args.a3;
            let duration = args.a4;
            // Last entry stays an end marker, hence the -1.
            if index >= (NUM_DOM_SCHEDULES as u64) - 1 {
                return err(seL4_Error::seL4_RangeError);
            }
            if domain >= NUM_DOMAINS as u64 {
                return err(seL4_Error::seL4_RangeError);
            }
            if duration > DSCHED_MAX_DURATION {
                return err(seL4_Error::seL4_InvalidArgument);
            }
            // Both domain and duration must be zero for end markers.
            if duration == 0 && domain != 0 {
                return err(seL4_Error::seL4_InvalidArgument);
            }
            unsafe {
                let s = KERNEL.get();
                // The starting schedule's duration must not be zero.
                if index as usize == s.scheduler.dom_sched_start && duration == 0 {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                s.scheduler.dom_sched[index as usize] = crate::scheduler::DomScheduleEntry {
                    domain: domain as u8,
                    duration,
                };
            }
            Ok(())
        }
        InvocationLabel::DomainScheduleSetStart => {
            let index = args.a2;
            if index >= NUM_DOM_SCHEDULES as u64 {
                return err(seL4_Error::seL4_RangeError);
            }
            unsafe {
                let s = KERNEL.get();
                // The starting schedule must not be an end marker.
                if s.scheduler.dom_sched[index as usize].duration == 0 {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                // Force an immediate switch to the new starting index:
                // end the current slice and park the cursor just before
                // the (reserved) end marker so the next choose_thread
                // wraps to `start`. Mirrors invokeDomainScheduleSetStart.
                s.scheduler.dom_sched_start = index as usize;
                s.scheduler.domain_time = 0;
                s.scheduler.dom_sched_idx = NUM_DOM_SCHEDULES - 2;
                s.scheduler.set_current(None);
            }
            Ok(())
        }
        _ => err(seL4_Error::seL4_IllegalOperation),
    }
}

#[cfg(target_arch = "x86_64")]
fn decode_io_port_control(
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    if !matches!(label, InvocationLabel::X86IOPortControlIssue) {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        )));
    }
    // Upstream `seL4_X86_IOPortControl_Issue` ABI:
    //   a2 (mr0) = first_port
    //   a3 (mr1) = last_port
    //   extraCaps[0] = dest root cap (CNode under which the issued
    //                  IOPort cap lands)
    //   mr2 = dest_index, mr3 = dest_depth
    let first = (args.a2 & 0xFFFF) as u16;
    let last = (args.a3 & 0xFFFF) as u16;
    if first > last {
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_InvalidArgument,
        )));
    }
    unsafe {
        let s = KERNEL.get();
        let inv_tcb = s.scheduler.slab.get_mut(invoker);
        let dest_index = inv_tcb.msg_regs[2];
        let depth = inv_tcb.msg_regs[3] as u32;
        let dest_root = if inv_tcb.pending_extra_caps_count > 0 {
            let c = inv_tcb.pending_extra_caps[0];
            inv_tcb.pending_extra_caps_count = 0;
            c
        } else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        };
        if !matches!(dest_root, Cap::CNode { .. }) {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        let res = crate::cspace::resolve_address_bits(s, &dest_root, dest_index, depth)?;
        if res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let cnode_idx = KernelState::cnode_index(res.slot_ptr);
        let slot = match s.cnode_slot_mut(cnode_idx, res.slot_index) {
            Some(s) => s,
            None => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )))
            }
        };
        if !slot.cap().is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        slot.set_cap(&Cap::IOPort {
            first_port: first,
            last_port: last,
        });
    }
    Ok(())
}

fn decode_irq_handler(
    irq: u16,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    unsafe {
        let s = KERNEL.get();
        match label {
            InvocationLabel::IRQAckIRQ => {
                let source = crate::interrupt::source(&s.irqs, irq).map_err(|_| {
                    KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
                })?;
                if s.irqs
                    .get(irq)
                    .is_none_or(|entry| entry.state == crate::interrupt::IrqState::Inactive)
                {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_InvalidCapability,
                    )));
                }
                #[cfg(target_arch = "x86_64")]
                if let crate::interrupt::IrqSource::IoApic { controller, pin } = source {
                    crate::arch::x86_64::ioapic::set_route_mask(
                        controller as usize,
                        pin as u32,
                        false,
                    )
                    .expect("a live IOAPIC handler must remain rearmable until Ack");
                }
                #[cfg(target_arch = "aarch64")]
                if source == crate::interrupt::IrqSource::Generic {
                    crate::arch::aarch64::gic::unmask(u32::from(irq));
                }
                crate::interrupt::ack_irq(&mut s.irqs, irq)
                    .expect("validated IRQ binding must remain live under the BKL");
                Ok(())
            }
            InvocationLabel::IRQSetIRQHandler => {
                // Two ABI shapes:
                //   * legacy (microtest): a2 = cptr to Notification
                //     in invoker's CSpace.
                //   * upstream (sel4test): notification passed as
                //     extraCaps[0]; no message words.
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                let upstream = info.extra_caps() > 0;
                let inv_tcb = s.scheduler.slab.get_mut(invoker);
                let ntfn_cap = if upstream {
                    if inv_tcb.pending_extra_caps_count == 0 {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )));
                    }
                    let c = inv_tcb.pending_extra_caps[0];
                    inv_tcb.pending_extra_caps_count = 0;
                    c
                } else {
                    let cspace_root = inv_tcb.cspace_root();
                    crate::cspace::lookup_cap(s, &cspace_root, args.a2)?
                };
                let (ntfn_ptr, ntfn_badge) = match ntfn_cap {
                    Cap::Notification { ptr, badge, .. } => (ptr, badge.0),
                    _ => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                };
                let ntfn_idx = KernelState::ntfn_index(ntfn_ptr) as u16;
                // Replace any existing handler binding and install
                // the new one. The badge from the badged cap is
                // recorded on the IRQ entry so handle_interrupt can
                // signal with it (sel4test minted BIT(N) per timer).
                let _ = crate::interrupt::clear_handler(&mut s.irqs, irq);
                crate::interrupt::set_notification(&mut s.irqs, irq, ntfn_idx, ntfn_badge)
                    .map_err(|_| {
                        KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        ))
                    })?;
                #[cfg(target_arch = "x86_64")]
                {
                    if let Ok(crate::interrupt::IrqSource::IoApic { controller, pin }) =
                        crate::interrupt::source(&s.irqs, irq)
                    {
                        if crate::arch::x86_64::ioapic::set_route_mask(
                            controller as usize,
                            pin as u32,
                            false,
                        )
                        .is_err()
                        {
                            crate::interrupt::clear_handler(&mut s.irqs, irq)
                                .expect("new IRQ binding must remain live under the BKL");
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            )));
                        }
                    }
                }
                Ok(())
            }
            InvocationLabel::IRQClearIRQHandler => {
                #[cfg(target_arch = "aarch64")]
                crate::arch::aarch64::gic::mask(u32::from(irq));
                #[cfg(target_arch = "x86_64")]
                {
                    if let Ok(crate::interrupt::IrqSource::IoApic { controller, pin }) =
                        crate::interrupt::source(&s.irqs, irq)
                    {
                        crate::arch::x86_64::ioapic::set_route_mask(
                            controller as usize,
                            pin as u32,
                            true,
                        )
                        .map_err(|_| {
                            KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_IllegalOperation,
                            ))
                        })?;
                    }
                }
                crate::interrupt::clear_handler(&mut s.irqs, irq).map_err(|_| {
                    KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
                })
            }
            _ => Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            ))),
        }
    }
}

// ---------------------------------------------------------------------------
// Untyped invocations.
// ---------------------------------------------------------------------------

fn decode_untyped(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::UntypedRetype => decode_untyped_retype(target, args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

/// `Untyped::Retype(type, size_bits, dest_root, dest_index, dest_depth,
/// dest_offset, num_objects)`. Two wire formats coexist:
///
///   * Legacy compressed (Phase 16, microtest + early kernel specs;
///     msginfo.extra_caps == 0):
///       a2 = object_type word
///       a3 = (size_bits << 32) | num_objects
///       a4 = dest_offset
///       (root defaults to invoker's CSpace root CNode)
///
///   * Phase 42 upstream (sel4test via libsel4; msginfo.extra_caps == 1):
///       a2 (= mr0) = type
///       a3 (= mr1) = size_bits
///       a4 (= mr2) = node_index (offset within root cap)
///       a5 (= mr3) = node_depth (radix bits to walk root)
///       ipc_buf[4] = node_offset (slot offset of first child)
///       ipc_buf[5] = num_objects
///       extraCaps[0] = root (the destination CNode cap)
fn decode_untyped_retype(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() > 0;

    if upstream && INV_TRACE {
        let inv_tcb = unsafe { KERNEL.get().scheduler.slab.get(invoker) };
        crate::arch::log("[ut t=");
        log_dec(args.a2);
        crate::arch::log(" sb=");
        log_dec(args.a3);
        crate::arch::log(" off=");
        log_dec(inv_tcb.msg_regs[4]);
        crate::arch::log(" n=");
        log_dec(inv_tcb.msg_regs[5]);
        crate::arch::log(" base=0x");
        log_hex_u64(unsafe {
            crate::untyped::UntypedState::from_cap(&target)
                .map(|s| s.base)
                .unwrap_or(0)
        });
        crate::arch::log(" fi=0x");
        log_hex_u64(unsafe {
            crate::untyped::UntypedState::from_cap(&target)
                .map(|s| s.free_index_bytes)
                .unwrap_or(0)
        });
        crate::arch::log(" bb=");
        log_dec(unsafe {
            crate::untyped::UntypedState::from_cap(&target)
                .map(|s| s.block_bits as u64)
                .unwrap_or(0)
        });
        crate::arch::log("]\n");
    }

    // Phase 42 — full upstream ABI for the destination cap layout:
    //   extraCaps[0] = root cap (dest CSpace root)
    //   args.a4 (mr2) = node_index — cptr to dest CNode under root
    //   args.a5 (mr3) = node_depth — bits to walk for node_index
    //   msg_regs[4]   = node_offset — offset within dest CNode
    //   msg_regs[5]   = num_objects
    // When node_depth == 0, the root cap itself is the dest CNode.
    // Without this, sel4test's allocman (which carves through a
    // sub-CNode it built for its bookkeeping) would have all its
    // children land in the rootserver's flat root CNode, colliding
    // with later device-UT bisects targeting the same offsets.
    let (object_type, size_bits, num_objects, node_index, node_depth, node_offset, root_cap_opt) =
        if upstream {
            let invoker_tcb = unsafe { KERNEL.get().scheduler.slab.get(invoker) };
            let node_offset = invoker_tcb.msg_regs[4] as usize;
            let num = invoker_tcb.msg_regs[5];
            let root_cap = if invoker_tcb.pending_extra_caps_count > 0 {
                Some(invoker_tcb.pending_extra_caps[0])
            } else {
                None
            };
            (
                ObjectType::from_word(args.a2),
                args.a3 as u32,
                num,
                args.a4,
                args.a5 as u32,
                node_offset,
                root_cap,
            )
        } else {
            (
                ObjectType::from_word(args.a2),
                (args.a3 >> 32) as u32,
                args.a3 & 0xFFFF_FFFF,
                0,
                0,
                args.a4 as usize,
                None,
            )
        };
    // Drain pending_extra_caps so they don't leak into the next IPC.
    unsafe {
        KERNEL
            .get()
            .scheduler
            .slab
            .get_mut(invoker)
            .pending_extra_caps_count = 0;
    }

    let mut state = match crate::untyped::UntypedState::from_cap(&target) {
        Some(s) => s,
        None => {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
    };
    let dest_offset = node_offset;

    // Upstream rejects `num_objects` outside [1, CONFIG_RETYPE_FAN_OUT_LIMIT]
    // with seL4_RangeError, and stamps mr0=1 (min) + mr1=limit so userspace
    // can read the bounds back via seL4_GetMR. RETYPE0000 in sel4test
    // probes this with `num_objects = 0` and asserts on both bounds.
    const RETYPE_FAN_OUT_LIMIT: u64 = 256;
    if num_objects == 0 || num_objects > RETYPE_FAN_OUT_LIMIT {
        unsafe {
            let inv = KERNEL.get().scheduler.slab.get_mut(invoker);
            inv.msg_regs[0] = 1;
            inv.msg_regs[1] = RETYPE_FAN_OUT_LIMIT;
            inv.ipc_length = 2;
        }
        return Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_RangeError,
        )));
    }

    // Resolve the destination CNode. When extraCaps[0] is provided
    // (upstream path), walk it with node_depth bits to land on the
    // actual dest CNode. Otherwise fall back to the invoker's
    // cspace_root — keeps the legacy microtest path working.
    unsafe {
        let s = KERNEL.get();
        let dest_cnode_cap: Cap = if let Some(root_cap) = root_cap_opt {
            if node_depth == 0 {
                // Per upstream: depth=0 means use root cap directly
                // as the destination CNode.
                root_cap
            } else {
                let res =
                    crate::cspace::resolve_address_bits(s, &root_cap, node_index, node_depth)?;
                if res.bits_remaining != 0 {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_FailedLookup,
                    )));
                }
                let cnode_idx = KernelState::cnode_index(res.slot_ptr);
                s.cnode_slot(cnode_idx, res.slot_index)
                    .map(|c| c.cap())
                    .unwrap_or(Cap::Null)
            }
        } else {
            s.scheduler.slab.get(invoker).cspace_root()
        };
        let (cnode_ptr, dest_radix) = match dest_cnode_cap {
            Cap::CNode { ptr, radix, .. } => (ptr, radix),
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_InvalidCapability,
                )));
            }
        };
        let cnode_idx = KernelState::cnode_index(cnode_ptr);
        if INV_TRACE {
            crate::arch::log("[ut.dst cn=");
            log_dec(cnode_idx as u64);
            crate::arch::log(" sl=");
            log_dec(dest_offset as u64);
            crate::arch::log(" ni=0x");
            log_hex_u64(node_index);
            crate::arch::log(" nd=");
            log_dec(node_depth as u64);
            crate::arch::log("]\n");
        }
        // Resolve the SOURCE untyped's slot in the invoker's CSpace
        // BEFORE we take a mutable borrow on `s.cnodes`. We use this
        // (src_cnode_idx, src_slot_index) as the parent_id for each
        // child cap so cnode_revoke walks the right MDB chain. (Using
        // the dest CNode would point children at random slots in the
        // test process's CNode and Revoke would shoot down unrelated
        // caps.)
        let invoker_root = s.scheduler.slab.get(invoker).cspace_root();
        let src_res = crate::cspace::resolve_address_bits(
            s,
            &invoker_root,
            args.a0,
            crate::cspace::WORD_BITS,
        )
        .map_err(|_| KException::SyscallError(SyscallError::new(seL4_Error::seL4_FailedLookup)))?;
        if src_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let src_cnode_idx = KernelState::cnode_index(src_res.slot_ptr);
        let src_slot_index = src_res.slot_index;
        let invoked_source = s
            .cnode_slot(src_cnode_idx, src_slot_index)
            .ok_or_else(|| {
                KException::SyscallError(SyscallError::new(seL4_Error::seL4_FailedLookup))
            })?
            .cap();
        if invoked_source != target {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )));
        }
        // Borrow as raw slice so we don't lock the whole `s` —
        // the surrounding code needs separate access to
        // `s.scheduler` etc. BKL serialises kernel state.
        let cnode_slots: &mut [Cte] = {
            let raw = match s.cnode_slots_at_mut(cnode_idx) {
                Some(s) => s as *mut [Cte],
                None => {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_InvalidCapability,
                    )))
                }
            };
            &mut *raw
        };

        // Verify the destination range is empty — Retype refuses
        // to overwrite caps. Use the dest CNode cap's logical radix,
        // not the underlying storage capacity, so a 4-slot dest
        // (radix=2) really has only 4 valid offsets even though
        // every CNode in our pool is physically 4096 slots.
        // RETYPE0000 in sel4test cares: it sizes the dest CNode at 4
        // and expects offset >= 4 to fail with seL4_RangeError.
        let logical_capacity = 1usize.checked_shl(dest_radix as u32).ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError))
        })?;
        let required = usize::try_from(num_objects).map_err(|_| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError))
        })?;
        let upper = dest_offset.checked_add(required).ok_or_else(|| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError))
        })?;
        if upper > logical_capacity {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RangeError,
            )));
        }
        if upper > cnode_slots.len() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RangeError,
            )));
        }
        for i in dest_offset..upper {
            if !cnode_slots[i].cap().is_null() {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_DeleteFirst,
                )));
            }
        }

        // Validate the complete physical layout before consulting implementation pool capacity.
        // This preserves ABI/source/destination error precedence and guarantees that the commit
        // path cannot discover an invalid generated pointer after clearing memory.
        crate::untyped::validate_retype(&state, object_type, size_bits, num_objects)?;

        let available = match object_type {
            ObjectType::Tcb => Some(s.scheduler.available_cap_tcbs()),
            ObjectType::Endpoint => Some(s.available_endpoints()),
            ObjectType::Notification => Some(s.available_notifications()),
            ObjectType::CapTable => Some(s.available_dynamic_cnodes()),
            ObjectType::SchedContext => Some(s.available_sched_contexts()),
            ObjectType::Reply => Some(s.available_replies()),
            ObjectType::Untyped | ObjectType::Arch(_) => None,
        };
        if available.is_some_and(|count| count < required) {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_NotEnoughMemory,
            )));
        }

        // Carve children. The closure runs once per child; we
        // place the cap into the destination slot at the matching
        // offset.
        //
        // Phase 29h — for `Cap::Thread`, the raw retype path emits
        // a PPtr keyed off the Untyped's physical address, but
        // `decode_tcb` recovers the TcbId via `tcb_ptr.addr() as u16`.
        // Re-encode by admitting a fresh `Tcb::default()` into the
        // slab and storing the TcbId in the cap.
        let mut emit_idx = dest_offset;
        // Need a mutable handle on `s` to allocate from the
        // endpoint / notification / cnode pools too. We reborrow
        // via `KERNEL.get()` to avoid the existing `&mut s.cnodes`
        // borrow's aliasing constraint.
        let s_ptr: *mut crate::kernel::KernelState = KERNEL.get();
        // Phase 30 — record each carved child's parent CTE in the
        // MDB. We resolved the source untyped's location above
        // (src_cnode_idx, src_slot_index).
        let parent_id = crate::cte::MdbId::pack(src_cnode_idx as u32, src_slot_index as u32);
        let result =
            crate::untyped::retype(&mut state, object_type, size_bits, num_objects, |cap| {
                let cap_to_store = match cap {
                    Cap::Thread { .. } => {
                        let mut thread = crate::tcb::Tcb::default();
                        thread.state = crate::tcb::ThreadStateType::Inactive;
                        thread.priority = 0;
                        let id = (*s_ptr)
                            .scheduler
                            .try_admit_cap(thread)
                            .expect("TCB availability preflight must reserve the full fanout");
                        // Phase 43 — scrub any stale kernel
                        // references to this slab slot. The slot may
                        // have been reused after a previous TCB was
                        // freed by a path that didn't fully clean up
                        // (e.g. spec test cleanup that calls
                        // `slab.free` directly). Without this, an SC's
                        // bound_tcb / notification's bound_tcb /
                        // reply's bound_tcb could still point at the
                        // re-used id, and a subsequent mcs_tick or
                        // signal would dereference what it expected to
                        // be a different TCB.
                        scrub_tcb_refs(s_ptr.as_mut().unwrap(), id);
                        Cap::Thread {
                            tcb: PPtr::<crate::cap::Tcb>::new(id.0 as u64).expect("nonzero tcb id"),
                        }
                    }
                    Cap::Endpoint { badge, rights, .. } => {
                        let i = (*s_ptr)
                            .alloc_endpoint()
                            .expect("Endpoint availability preflight must reserve the full fanout");
                        Cap::Endpoint {
                            ptr: KernelState::endpoint_ptr(i),
                            badge,
                            rights,
                        }
                    }
                    Cap::Notification { badge, rights, .. } => {
                        let i = (*s_ptr).alloc_notification().expect(
                            "Notification availability preflight must reserve the full fanout",
                        );
                        Cap::Notification {
                            ptr: KernelState::ntfn_ptr(i),
                            badge,
                            rights,
                        }
                    }
                    Cap::CNode {
                        ptr,
                        radix,
                        guard_size,
                        guard,
                    } => {
                        let vi = (*s_ptr)
                            .alloc_dynamic_cnode(ptr.addr(), radix)
                            .expect("CapTable descriptor preflight must reserve exact backing");
                        Cap::CNode {
                            ptr: KernelState::cnode_ptr(vi),
                            radix,
                            guard_size,
                            guard,
                        }
                    }
                    Cap::SchedContext { size_bits, .. } => {
                        let i = (*s_ptr).alloc_sched_context().expect(
                            "SchedContext availability preflight must reserve the full fanout",
                        );
                        Cap::SchedContext {
                            ptr: KernelState::sched_context_ptr(i),
                            size_bits,
                        }
                    }
                    Cap::Reply { can_grant, .. } => {
                        let i = (*s_ptr)
                            .alloc_reply()
                            .expect("Reply availability preflight must reserve the full fanout");
                        Cap::Reply {
                            ptr: KernelState::reply_ptr(i),
                            can_grant,
                        }
                    }
                    // Phase 33d — when the rootserver retypes a fresh
                    // PML4, copy the boot-captured kernel PML4's entries into it so
                    // the new vspace has the kernel half mapped. Any
                    // thread we later dispatch with this PML4 needs
                    // those entries to enter the kernel from SYSCALL
                    // (gs:-relative loads of PER_CPU_SYSCALL hit the
                    // kernel half) and to take page faults.
                    #[cfg(target_arch = "x86_64")]
                    Cap::PML4 { ptr, mapped, asid } => {
                        let new_paddr = ptr.addr();
                        crate::arch::x86_64::paging::clone_kernel_pml4_to_paddr(new_paddr);
                        Cap::PML4 { ptr, mapped, asid }
                    }
                    other => other,
                };
                cnode_slots[emit_idx].set_cap(&cap_to_store);
                cnode_slots[emit_idx].set_parent(Some(parent_id));
                child_count_inc(parent_id, 1);
                emit_idx += 1;
            });
        result?;

        // Commit through the exact source CTE resolved and verified before mutation. A second lookup
        // could fail or select a same-base ancestor after destination/pool publication.
        let source_slot = s
            .cnode_slot_mut(src_cnode_idx, src_slot_index)
            .expect("validated source CTE must remain registered under the BKL");
        assert_eq!(
            source_slot.cap(),
            target,
            "invoked Untyped CTE changed during a BKL-serialized Retype"
        );
        source_slot.set_cap(&state.to_cap());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CNode invocations.
// ---------------------------------------------------------------------------

fn decode_cnode(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    match label {
        InvocationLabel::CNodeCopy => {
            cnode_copy_or_mint(target, args, invoker, /* mint */ false)
        }
        InvocationLabel::CNodeMint => {
            cnode_copy_or_mint(target, args, invoker, /* mint */ true)
        }
        InvocationLabel::CNodeMove => cnode_move(target, args, invoker, /* mutate */ false),
        InvocationLabel::CNodeMutate => cnode_move(target, args, invoker, /* mutate */ true),
        InvocationLabel::CNodeDelete => cnode_delete(target, args, invoker),
        InvocationLabel::CNodeRevoke => cnode_revoke(target, args, invoker),
        InvocationLabel::CNodeCancelBadgedSends => cnode_cancel_badged_sends(target, args, invoker),
        InvocationLabel::CNodeRotate => cnode_rotate(target, args, invoker),
        _ => Err(KException::SyscallError(SyscallError::new(
            seL4_Error::seL4_IllegalOperation,
        ))),
    }
}

/// `seL4_CNode_Rotate(_service=dest_root, dest_index, dest_depth,
///   dest_badge, pivot_root, pivot_index, pivot_depth, pivot_badge,
///   src_root, src_index, src_depth)` — atomic 3-way move.
///
/// libsel4's stub: msginfo length=8, extra_caps=2.
///   mr0=dest_index, mr1=dest_depth, mr2=dest_badge, mr3=pivot_index,
///   mr4=pivot_depth, mr5=pivot_badge, mr6=src_index, mr7=src_depth,
///   extraCaps[0]=pivot_root, extraCaps[1]=src_root.
///
/// Semantics (mirrors upstream): the cap at `src` moves to `dest`,
/// `src` is cleared, and `pivot` keeps its cap (possibly rebadged).
/// Constraints: dest must be empty (else DeleteFirst), src must be
/// non-empty (else FailedLookup), src != pivot (else IllegalOperation).
fn cnode_rotate(target: Cap, args: &SyscallArgs, invoker: TcbId) -> KResult<()> {
    let dest_root = target;
    let dest_index = args.a2;
    let dest_depth = args.a3 as u32;
    let pivot_index = args.a5;
    unsafe {
        let s = KERNEL.get();
        let inv_tcb = s.scheduler.slab.get(invoker);
        let pivot_depth = inv_tcb.msg_regs[4] as u32;
        let src_index = inv_tcb.msg_regs[6];
        let src_depth = inv_tcb.msg_regs[7] as u32;
        let (pivot_root, src_root) = if inv_tcb.pending_extra_caps_count >= 2 {
            (inv_tcb.pending_extra_caps[0], inv_tcb.pending_extra_caps[1])
        } else {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_TruncatedMessage,
            )));
        };
        s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;

        // Resolve all three slots.
        let dest_res = crate::cspace::resolve_address_bits(s, &dest_root, dest_index, dest_depth)?;
        if dest_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let pivot_res =
            crate::cspace::resolve_address_bits(s, &pivot_root, pivot_index, pivot_depth)?;
        if pivot_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let src_res = crate::cspace::resolve_address_bits(s, &src_root, src_index, src_depth)?;
        if src_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let dest_cn = KernelState::cnode_index(dest_res.slot_ptr);
        let pivot_cn = KernelState::cnode_index(pivot_res.slot_ptr);
        let src_cn = KernelState::cnode_index(src_res.slot_ptr);
        let dest_si = dest_res.slot_index;
        let pivot_si = pivot_res.slot_index;
        let src_si = src_res.slot_index;

        // src == pivot is illegal — would lose the cap.
        if src_cn == pivot_cn && src_si == pivot_si {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            )));
        }
        // src must be non-empty.
        let src_cap = s
            .cnode_slot(src_cn, src_si)
            .map(|c| c.cap())
            .unwrap_or(Cap::Null);
        if src_cap.is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        // dest must be empty unless dest == src (swap with self).
        if !(dest_cn == src_cn && dest_si == src_si) {
            let dest_occupied = s
                .cnode_slot(dest_cn, dest_si)
                .map(|c| !c.cap().is_null())
                .unwrap_or(false);
            if dest_occupied {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_DeleteFirst,
                )));
            }
        }
        let pivot_cap = s
            .cnode_slot(pivot_cn, pivot_si)
            .map(|c| c.cap())
            .unwrap_or(Cap::Null);
        if pivot_cap.is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }

        let (src_parent, src_child_count, src_derived) = s
            .cnode_slot(src_cn, src_si)
            .map(|c| (c.parent(), c.child_count(), c.is_derived()))
            .unwrap_or((None, 0, false));

        // Order of writes matters when dest == src: clear src first
        // would lose the cap. Do dest assignment first; only clear
        // src if it's a distinct slot.
        if let Some(slot) = s.cnode_slot_mut(dest_cn, dest_si) {
            slot.set_cap(&src_cap);
            slot.set_derived(src_derived);
            slot.set_parent(src_parent);
            slot.set_child_count(src_child_count);
            slot.set_revoke_epoch(0);
        }
        if !(dest_cn == src_cn && dest_si == src_si) {
            let src_id = crate::cte::MdbId::pack(src_cn as u32, src_si as u32);
            let dest_id = crate::cte::MdbId::pack(dest_cn as u32, dest_si as u32);
            reparent_direct_children(s, src_id, Some(dest_id), src_child_count);
        }
        if let Some(slot) = s.cnode_slot_mut(pivot_cn, pivot_si) {
            slot.set_cap(&pivot_cap);
        }
        if !(dest_cn == src_cn && dest_si == src_si) {
            if let Some(slot) = s.cnode_slot_mut(src_cn, src_si) {
                slot.set_cap(&Cap::Null);
                slot.set_parent(None);
                slot.set_child_count(0);
                slot.set_revoke_epoch(0);
            }
        }
    }
    Ok(())
}

/// CNode::Revoke — Phase 30. Delete every cap whose MDB-parent
/// chain leads back to `(target_cnode, src_index)`. We track each
/// CTE's parent in `Cte::set_parent` (recorded by `Untyped::Retype`
/// + `CNode::Copy/Mint`); the walk is a fixed-point pass that
/// repeatedly clears CTEs whose parent has already been
/// revoked-or-source. The source slot itself is left intact —
/// Revoke deletes the children only; callers use CNodeDelete to
/// remove the source.
/// Phase 43 — `seL4_CNode_CancelBadgedSends`. Walks the target
/// CNode looking for an Endpoint cap at slot `args.a2`; for that
/// endpoint, finds all queued senders whose stored badge matches
/// the cap's badge, removes them from the queue, and Restarts them.
/// Mirrors upstream's `cancelBadgedSends` (we ignore non-badged
/// caps, returning Ok with no work).
fn cnode_cancel_badged_sends(target: Cap, args: &SyscallArgs, _invoker: TcbId) -> KResult<()> {
    let src_index = args.a2 as usize;
    let cnode_ptr = match target {
        Cap::CNode { ptr, .. } => ptr,
        _ => {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_InvalidCapability,
            )))
        }
    };
    unsafe {
        let s = KERNEL.get();
        let cnode_idx = KernelState::cnode_index(cnode_ptr);
        let slot_count = s.cnode_slots_at(cnode_idx).map(|sl| sl.len()).unwrap_or(0);
        if src_index >= slot_count {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_RangeError,
            )));
        }
        let cap = s
            .cnode_slot(cnode_idx, src_index)
            .map(|c| c.cap())
            .unwrap_or(Cap::Null);
        let (ep_idx, badge) = match cap {
            Cap::Endpoint { ptr, badge, .. } => {
                let i = KernelState::endpoint_index(ptr);
                (i, badge.0)
            }
            // Upstream's `decodeCNodeInvocation` rejects non-Endpoint
            // (and non-Notification) targets here with IllegalOperation.
            // CNODEOP0006 calls cancelBadgedSends on an empty slot and
            // expects exactly that.
            _ => {
                return Err(KException::SyscallError(SyscallError::new(
                    seL4_Error::seL4_IllegalOperation,
                )))
            }
        };
        // Badge of 0 = unbadged, no-op (success).
        if badge == 0 {
            return Ok(());
        }
        let s_ptr: *mut crate::kernel::KernelState = s;
        let ep = &mut (*s_ptr).endpoints[ep_idx];
        if !matches!(ep.state, crate::endpoint::EpState::Send) {
            return Ok(());
        }
        // Walk the send queue and remove threads whose ipc_badge
        // matches our badge.
        let mut cur = ep.head;
        while let Some(t) = cur {
            let next = (*s_ptr).scheduler.slab.get(t).ep_next;
            let t_badge = (*s_ptr).scheduler.slab.get(t).ipc_badge;
            if t_badge == badge {
                crate::endpoint::cancel_ipc_anywhere(&mut (*s_ptr).scheduler, t);
                // Phase 43 — the cancelled sender resumes from its
                // blocked seL4_Call as if the call returned a reply
                // with `seL4_InvalidCapability` as the label, which
                // is what test_ep_cancelBadgedSends asserts on.
                // Without this fan-in, rsi still holds the SENT
                // msginfo (label = 0) and the test fails.
                #[cfg(target_arch = "x86_64")]
                {
                    let cancelled = (*s_ptr).scheduler.slab.get_mut(t);
                    let label = seL4_Error::seL4_InvalidCapability as u64;
                    cancelled.user_context.rsi = label << 12;
                    cancelled.user_context.rdi = 0;
                    cancelled.blocked_is_call = false;
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let cancelled = (*s_ptr).scheduler.slab.get_mut(t);
                    let label = seL4_Error::seL4_InvalidCapability as u64;
                    crate::arch::set_ipc_return(&mut cancelled.user_context, 0, label << 12, &[]);
                    cancelled.blocked_is_call = false;
                }
                (*s_ptr).scheduler.make_runnable(t);
            }
            cur = next;
        }
    }
    Ok(())
}

static mut REVOKE_EPOCH: u32 = 0;

unsafe fn begin_revoke_epoch(s: &mut KernelState) -> u32 {
    let mut epoch = REVOKE_EPOCH.wrapping_add(1);
    if epoch == 0 {
        let mut cursor = CteCursor::new();
        while let Some(id) = cursor.next(s) {
            s.cte_mut(id).unwrap().set_revoke_epoch(0);
        }
        epoch = 1;
    }
    REVOKE_EPOCH = epoch;
    epoch
}

fn cte_revoke_marked(s: &KernelState, id: MdbId, epoch: u32) -> bool {
    s.cte(id).is_some_and(|slot| slot.revoke_epoch() == epoch)
}

#[cfg(target_arch = "x86_64")]
include!("invocation/revoke_dma.rs");

fn cnode_revoke(target: Cap, args: &SyscallArgs, _invoker: TcbId) -> KResult<()> {
    let Cap::CNode { ptr, .. } = target else { unreachable!() };
    unsafe {
        let s = KERNEL.get();
        let source = MdbId::pack(KernelState::cnode_index(ptr) as u32, args.a2 as u32);
        if args.a2 > MdbId::SLOT_MASK || s.cte(source).is_none() {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_RangeError)));
        }
        // Each recorded MDB edge contributes to its source's direct-child count. A zero
        // count proves the existing descendant walk has no work, regardless of CSpace size.
        let slot = s.cte_mut(source).unwrap();
        if slot.child_count() == 0 {
            if let Cap::Untyped { ptr, block_bits, is_device, .. } = slot.cap() {
                slot.set_cap(&Cap::Untyped { ptr, block_bits, free_index: 0, is_device });
            }
            return Ok(());
        }
        let epoch = begin_revoke_epoch(s);
        s.cte_mut(source).unwrap().set_revoke_epoch(epoch);
        let mut progress = true;
        while progress {
            progress = false;
            let mut cursor = CteCursor::new();
            while let Some(id) = cursor.next(s) {
                if cte_revoke_marked(s, id, epoch) {
                    continue;
                }
                if s.cte(id).and_then(|slot| slot.parent())
                    .is_some_and(|parent| cte_revoke_marked(s, parent, epoch))
                {
                    s.cte_mut(id).unwrap().set_revoke_epoch(epoch);
                    progress = true;
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        let (has_finalizers, initial_dma) = {
            let mut finalizers = false;
            let mut dma = false;
            let mut cursor = CteCursor::new();
            while let Some(id) = cursor.next(s) {
                if id == source || !cte_revoke_marked(s, id, epoch) { continue; }
                match s.cte(id).unwrap().cap() {
                    Cap::CNode { .. } | Cap::Thread { .. } => finalizers = true,
                    Cap::Frame { mapped: Some(_), map_type: crate::cap::FrameMapType::IoSpace, .. }
                    | Cap::IoPageTable { is_mapped: true, .. } => dma = true,
                    _ => {}
                }
            }
            (finalizers, dma)
        };
        #[cfg(target_arch = "x86_64")]
        let source_removed = has_finalizers && project_revoke_finalizers(s, source, epoch, false);
        #[cfg(target_arch = "x86_64")]
        let has_mapped_dma = if has_finalizers {
            let mut cursor = CteCursor::new();
            let mut found = false;
            while let Some(id) = cursor.next(s) {
                if (id == source && !source_removed) || !cte_revoke_marked(s, id, epoch) { continue; }
                found = matches!(s.cte(id).unwrap().cap(),
                    Cap::Frame { mapped: Some(_), map_type: crate::cap::FrameMapType::IoSpace, .. }
                    | Cap::IoPageTable { is_mapped: true, .. });
                if found { break; }
            }
            found
        } else { initial_dma };
        #[cfg(target_arch = "x86_64")]
        if has_mapped_dma { preflight_revoke_dma(s, source, source_removed, epoch)?; }
        #[cfg(not(target_arch = "x86_64"))]
        let source_removed = false;
        #[cfg(not(target_arch = "x86_64"))]
        let has_mapped_dma = false;
        // Validate every complex object before any marked ownership edge is retired.
        let mut cursor = CteCursor::new();
        while let Some(id) = cursor.next(s) {
            if (id == source && !source_removed) || !cte_revoke_marked(s, id, epoch) {
                continue;
            }
            let cap = s.cte(id).unwrap().cap();
            if let Cap::CNode { ptr, .. } = cap {
                let vi = KernelState::cnode_index(ptr);
                let (references, self_references) =
                    revoke_cnode_clear_counts(s, vi, epoch, source, source_removed);
                #[cfg(target_arch = "x86_64")]
                let valid = if projected_cnode_finalizes(vi) {
                    cnode_tree_registered(s, &cap)
                } else {
                    cnode_release_mappings_valid(s, &cap, references, self_references)
                };
                #[cfg(not(target_arch = "x86_64"))]
                let valid = cnode_release_mappings_valid(s, &cap, references, self_references);
                if !valid {
                    return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_IllegalOperation)));
                }
            }
        }
        #[cfg(target_arch = "x86_64")]
        let _retirement_reset = RevokeRetirementReset;
        #[cfg(target_arch = "x86_64")]
        set_revoke_retirement_active(true);
        if !has_mapped_dma {
            let mut cursor = CteCursor::new();
            while let Some(id) = cursor.next(s) {
                if (id != source || source_removed) && cte_revoke_marked(s, id, epoch) {
                    delete_cap_slot(s, id).expect("prevalidated revoke slot remains finalizable under BKL");
                }
            }
        } else {
        // Retire DMA leaves before page tables, deepest tables before their
        // parents, and the context root last. The CSpace scan order does not
        // encode the VT-d hierarchy and must not decide DMA teardown order.
        #[cfg(target_arch = "x86_64")]
        let dma_levels = crate::arch::x86_64::iommu::num_iopt_levels() as u8;
        #[cfg(not(target_arch = "x86_64"))]
        let dma_levels = 0u8;
        for phase in 0..=(dma_levels + 1) {
            let mut cursor = CteCursor::new();
            while let Some(id) = cursor.next(s) {
                if (id == source && !source_removed) || !cte_revoke_marked(s, id, epoch) {
                    continue;
                }
                let cap = s.cte(id).unwrap().cap();
                #[cfg(target_arch = "x86_64")]
                let selected = match cap {
                    Cap::Frame { mapped: Some(_), map_type: crate::cap::FrameMapType::IoSpace, .. }
                        => crate::arch::x86_64::iommu::dma_retirement_phase(
                            crate::arch::x86_64::iommu::DmaRetirementKind::Frame, dma_levels)
                            == Some(phase),
                    Cap::IoPageTable { is_mapped: true, level, .. }
                        => crate::arch::x86_64::iommu::dma_retirement_phase(
                            crate::arch::x86_64::iommu::DmaRetirementKind::Table(level), dma_levels)
                            == Some(phase),
                    _ => phase == dma_levels + 1,
                };
                #[cfg(not(target_arch = "x86_64"))]
                let selected = phase == dma_levels + 1;
                if selected {
                    delete_cap_slot(s, id).expect("prevalidated revoke slot remains finalizable under BKL");
                }
            }
        }
        }
        // The source may live inside a CNode retired by this revoke. Only the still-marked
        // original slot may be reset; absence is a completed destructive traversal, not an error.
        if let Some(slot) = s.cte_mut(source).filter(|slot| slot.revoke_epoch() == epoch) {
            assert_eq!(slot.child_count(), 0, "revoke must retire every derived CNode and TCB slot");
            slot.set_revoke_epoch(0);
            if let Cap::Untyped { ptr, block_bits, is_device, .. } = slot.cap() {
                slot.set_cap(&Cap::Untyped { ptr, block_bits, free_index: 0, is_device });
            }
        }
        Ok(())
    }
}

fn cnode_copy_or_mint(target: Cap, args: &SyscallArgs, invoker: TcbId, mint: bool) -> KResult<()> {
    // Two ABI shapes coexist:
    //   * Phase 16 legacy (microtest, extra_caps == 0):
    //       a2 = dest_index, a3 = src_index (same CNode = `target`),
    //       a4 = badge_or_rights (Mint only).
    //       depth defaults to WORD_BITS, src_root = target.
    //   * Phase 42 upstream (sel4test, extra_caps > 0):
    //       a2 = dest_index, a3 = dest_depth,
    //       a4 = src_index,  a5 = src_depth,
    //       extraCaps[0] = src_root,
    //       msg_regs[4] = rights, msg_regs[5] = badge (Mint).
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() > 0;
    if upstream {
        let inv_tcb = unsafe { KERNEL.get().scheduler.slab.get_mut(invoker) };
        let required_words = if mint { 6 } else { 5 };
        if info.length() < required_words || inv_tcb.pending_extra_caps_count == 0 {
            inv_tcb.pending_extra_caps_count = 0;
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_TruncatedMessage,
            )));
        }
    }
    let (dest_index, dest_depth, src_index, src_depth, badge, rights_word) = if upstream {
        let inv_tcb = unsafe { KERNEL.get().scheduler.slab.get(invoker) };
        // Upstream wire layout (mirrors libsel4's CNode_Copy /
        // CNode_Mint stubs): mr4 = rights, mr5 = badge (Mint).
        let r = inv_tcb.msg_regs[4];
        let b = inv_tcb.msg_regs[5];
        (args.a2, args.a3 as u32, args.a4, args.a5 as u32, b, r)
    } else {
        // Legacy microtest path passes badge in a4 and gives no
        // rights word. Default to "all rights" so existing
        // microtest behaviour is preserved.
        (
            args.a2,
            crate::cspace::WORD_BITS,
            args.a3,
            crate::cspace::WORD_BITS,
            args.a4,
            !0u64,
        )
    };
    let dest_root = target;
    unsafe {
        let s = KERNEL.get();
        let inv_tcb = s.scheduler.slab.get_mut(invoker);
        let src_root = if upstream {
            let c = inv_tcb.pending_extra_caps[0];
            inv_tcb.pending_extra_caps_count = 0;
            c
        } else {
            inv_tcb.cspace_root()
        };

        let dest_res = crate::cspace::resolve_address_bits(s, &dest_root, dest_index, dest_depth)?;
        if dest_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let dest_cnode_idx = KernelState::cnode_index(dest_res.slot_ptr);

        let src_res = crate::cspace::resolve_address_bits(s, &src_root, src_index, src_depth)?;
        if src_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let src_cnode_idx = KernelState::cnode_index(src_res.slot_ptr);

        let mut copy = s
            .cnode_slot(src_cnode_idx, src_res.slot_index)
            .map(|c| c.cap())
            .unwrap_or(Cap::Null);
        let dest_occupied = s
            .cnode_slot(dest_cnode_idx, dest_res.slot_index)
            .map(|c| !c.cap().is_null())
            .unwrap_or(false);
        if dest_occupied {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        if copy.is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        // `Arch_deriveCap` preserves mapped paging-structure state and rejects derivation of an
        // unmapped structure. Every mapped alias therefore names the same hardware edge, and only
        // the final alias may explicitly unmap or detach it during deletion. Frame derivation is
        // different: its mapping metadata is cleared in the derived cap.
        copy = derive_cap(
            s.cnode_slot(src_cnode_idx, src_res.slot_index).expect("resolved copy source"),
        )?;
        // Mask rights against `rights_word`. Mirrors upstream
        // `maskCapRights` — applies to BOTH Copy and Mint, regardless
        // of badge. Bit layout matches `seL4_CapRights_t`:
        //   bit 0 = capAllowWrite       (= can_send for EP/NTFN)
        //   bit 1 = capAllowRead        (= can_receive)
        //   bit 2 = capAllowGrant       (= can_grant)
        //   bit 3 = capAllowGrantReply  (= can_grant_reply)
        // sel4test's IPCRIGHTS0001 mints an EP cap with rights = 0
        // and verifies seL4_Send through it is silently dropped.
        const ALLOW_WRITE: u64 = 1 << 0;
        const ALLOW_READ: u64 = 1 << 1;
        const ALLOW_GRANT: u64 = 1 << 2;
        const ALLOW_GRANT_REPLY: u64 = 1 << 3;
        match &mut copy {
            Cap::Endpoint { rights, .. } => {
                rights.can_send &= rights_word & ALLOW_WRITE != 0;
                rights.can_receive &= rights_word & ALLOW_READ != 0;
                rights.can_grant &= rights_word & ALLOW_GRANT != 0;
                rights.can_grant_reply &= rights_word & ALLOW_GRANT_REPLY != 0;
            }
            Cap::Notification { rights, .. } => {
                rights.can_send &= rights_word & ALLOW_WRITE != 0;
                rights.can_receive &= rights_word & ALLOW_READ != 0;
            }
            Cap::Frame { rights, .. } => {
                *rights = rights.masked(rights_word);
            }
            _ => {}
        }
        let mut io_mint_invalid = false;
        if mint {
            // Mirrors upstream `updateCapData(false, badge, cap)`:
            // for Endpoint/Notification, `badge` is the badge value;
            // for CNode caps, `badge` is the seL4_CNode_CapData
            // encoding of (guard, guardSize) which the kernel applies
            // to the derived cap so it walks the new CSpace at the
            // expected depth. Without this, sel4test's
            // create_cspace mints the new CNode cap into its own
            // slot 1 expecting guard_size=47 (skipping the high
            // 47 bits of any cptr lookup) and our resolve falls 47
            // bits short → FailedLookup on every cnode_move/mint
            // through that cap.
            match &mut copy {
                Cap::Endpoint { badge: b, .. } => {
                    *b = crate::cap::Badge(badge);
                }
                Cap::Notification { badge: b, .. } => {
                    *b = crate::cap::Badge(badge);
                }
                // Phase 44 — minting an io_space cap stamps the PCI
                // request-id + IO domain from the badge (mirrors
                // upstream updateCapData for cap_io_space_cap:
                // io_space_capdata { domainID[31:16], PCIDevice[15:0] }).
                // Only the master (pci_device == 0) may be re-stamped,
                // and the domain must be non-zero, else the result is a
                // null cap. `io_mint_invalid` defers the null assignment
                // until after the `&mut copy` borrow ends.
                Cap::IoSpace {
                    domain_id,
                    pci_device,
                } => {
                    let new_domain = ((badge >> 16) & 0xffff) as u16;
                    let new_pci = (badge & 0xffff) as u16;
                    if *pci_device == 0 && new_domain != 0 {
                        *domain_id = new_domain;
                        *pci_device = new_pci;
                    } else {
                        io_mint_invalid = true;
                    }
                }
                Cap::CNode {
                    ptr,
                    radix,
                    guard_size,
                    guard,
                } => {
                    if badge != 0 {
                        let new_guard_size = (badge & 0x3F) as u8;
                        let new_guard_raw = badge >> 6;
                        if (new_guard_size as u32) + (*radix as u32) <= 64 {
                            let mask = if new_guard_size == 0 {
                                0
                            } else {
                                (1u64 << new_guard_size) - 1
                            };
                            *guard_size = new_guard_size;
                            *guard = new_guard_raw & mask;
                        }
                        let _ = ptr;
                    }
                }
                _ => {}
            }
        }
        if io_mint_invalid {
            copy = Cap::Null;
        }
        if let Some(slot) = s.cnode_slot_mut(dest_cnode_idx, dest_res.slot_index) {
            slot.set_cap(&copy);
            // Phase 30 — the new cap is derived from the source slot;
            // its MDB parent is the source CTE.
            let src_id = crate::cte::MdbId::pack(src_cnode_idx as u32, src_res.slot_index as u32);
            slot.set_parent(Some(src_id));
            slot.set_child_count(0);
            slot.set_revoke_epoch(0);
            slot.set_derived(true);
            record_copy(s, src_id);
        }
    }
    Ok(())
}

fn cnode_move(target: Cap, args: &SyscallArgs, invoker: TcbId, _mutate: bool) -> KResult<()> {
    // Two ABI shapes coexist (mirrors `cnode_copy_or_mint`):
    //   * legacy (microtest): a2 = dest, a3 = src, both in `target`'s
    //     CNode, depth = WORD_BITS.
    //   * upstream (sel4test): a2/a3 = dest_idx/dest_depth, a4/a5 =
    //     src_idx/src_depth, extraCaps[0] = src_root.
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let upstream = info.extra_caps() > 0;
    let (dest_index, dest_depth, src_index, src_depth) = if upstream {
        (args.a2, args.a3 as u32, args.a4, args.a5 as u32)
    } else {
        (
            args.a2,
            crate::cspace::WORD_BITS,
            args.a3,
            crate::cspace::WORD_BITS,
        )
    };
    let dest_root = target;
    unsafe {
        let s = KERNEL.get();
        let inv_tcb = s.scheduler.slab.get_mut(invoker);
        let src_root = if upstream && inv_tcb.pending_extra_caps_count > 0 {
            let c = inv_tcb.pending_extra_caps[0];
            inv_tcb.pending_extra_caps_count = 0;
            c
        } else {
            inv_tcb.cspace_root()
        };

        // Resolve dest slot via the dest_root cap.
        let dest_res = crate::cspace::resolve_address_bits(s, &dest_root, dest_index, dest_depth)?;
        if dest_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let dest_cnode_idx = KernelState::cnode_index(dest_res.slot_ptr);

        let src_res = crate::cspace::resolve_address_bits(s, &src_root, src_index, src_depth)?;
        if src_res.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        let src_cnode_idx = KernelState::cnode_index(src_res.slot_ptr);

        if INV_TRACE {
            crate::arch::log("[mov src=cn");
            log_dec(src_cnode_idx as u64);
            crate::arch::log("/sl");
            log_dec(src_res.slot_index as u64);
            crate::arch::log(" dst=cn");
            log_dec(dest_cnode_idx as u64);
            crate::arch::log("/sl");
            log_dec(dest_res.slot_index as u64);
            crate::arch::log("]\n");
        }
        // Snapshot the complete source ownership state before mutating either slot — both might
        // be in the same CNode, in which case the borrow checker
        // would object to two simultaneous &mut on the same array.
        let (src_cap, src_parent, src_child_count, src_derived) = s
            .cnode_slot(src_cnode_idx, src_res.slot_index)
            .map(|c| (c.cap(), c.parent(), c.child_count(), c.is_derived()))
            .unwrap_or((Cap::Null, None, 0, false));
        // Upstream order: dest-not-empty check first (DeleteFirst),
        // then src-empty check (FailedLookup). Matches sel4test's
        // `is_slot_empty` helper in helpers.c.
        let dest_occupied = s
            .cnode_slot(dest_cnode_idx, dest_res.slot_index)
            .map(|c| !c.cap().is_null())
            .unwrap_or(false);
        if dest_occupied {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_DeleteFirst,
            )));
        }
        if src_cap.is_null() {
            return Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_FailedLookup,
            )));
        }
        if let Some(slot) = s.cnode_slot_mut(dest_cnode_idx, dest_res.slot_index) {
            slot.set_cap(&src_cap);
            slot.set_derived(src_derived);
            slot.set_parent(src_parent);
            slot.set_child_count(src_child_count);
            slot.set_revoke_epoch(0);
        }
        let src_id = crate::cte::MdbId::pack(src_cnode_idx as u32, src_res.slot_index as u32);
        let dest_id = crate::cte::MdbId::pack(dest_cnode_idx as u32, dest_res.slot_index as u32);
        reparent_direct_children(s, src_id, Some(dest_id), src_child_count);
        if let Some(slot) = s.cnode_slot_mut(src_cnode_idx, src_res.slot_index) {
            slot.set_cap(&Cap::Null);
            slot.set_parent(None);
            slot.set_child_count(0);
            slot.set_revoke_epoch(0);
        }
    }
    Ok(())
}

/// Phase 43 — clear every `Option<TcbId>` field across the kernel
/// that points at `id`. Used both at TCB destruction time
/// (`destroy_tcb`) and at slot-reuse time in retype, so a freshly
/// allocated TCB doesn't inherit dangling back-references from a
/// previous occupant of its slab slot.
unsafe fn scrub_tcb_refs(s: &mut crate::kernel::KernelState, id: TcbId) {
    crate::reply::retire_tcb(s, id);
    crate::endpoint::cancel_ipc_anywhere(&mut s.scheduler, id);
    s.scheduler.scrub_tcb(id);
    for n in s.notifications.iter_mut() {
        if n.bound_tcb == Some(id) {
            n.bound_tcb = None;
        }
    }
    for sc in s.sched_contexts.iter_mut() {
        if sc.bound_tcb == Some(id) {
            sc.bound_tcb = None;
        }
    }
    for opt in s.scheduler.slab.entries.iter_mut() {
        if let Some(t) = opt.as_mut() {
            if t.reply_to == Some(id) {
                t.reply_to = None;
            }
        }
    }
}

/// Phase 43 — destroy a TCB whose last cap was just deleted.
/// Walks every kernel structure that might still reference `id` and
/// scrubs the link before freeing the slab entry. Without this, a
/// later signal_or_wait / pop_head / mcs_tick can dereference a stale
/// id (manifests as `TcbSlab::get on empty slot id=N`).
unsafe fn destroy_tcb(s: &mut crate::kernel::KernelState, id: TcbId) {
    // Idempotent: revoke walks call this once per cleared slot, so a
    // TCB cap duplicated across multiple slots in the revoked subtree
    // would otherwise re-enter destroy after the first call already
    // freed the slab entry. Bail if we've already freed this slot.
    if s.scheduler.slab.entries[id.0 as usize].is_none() {
        return;
    }
    // seL4 `remoteTCBStall`: if this thread is running on a remote core,
    // make that core switch off it before we free the slab entry —
    // otherwise the remote core keeps executing a freed TCB
    // (MULTICORE0005 remote-delete).
    crate::smp::remote_tcb_stall(s, id);
    crate::endpoint::cancel_ipc_anywhere(&mut s.scheduler, id);
    // YieldTo bookkeeping (SCHED0018 delete phases):
    //   * a yielder waiting on the dying thread's SC gets its
    //     consumed-report now;
    //   * if the dying thread itself has an outstanding yield,
    //     unhook the SC's back-reference so it doesn't dangle.
    if let Some(sc_idx) = s.scheduler.slab.get(id).sc {
        if let Some(yielder) = s.sched_contexts[sc_idx as usize].yield_from {
            if yielder != id {
                crate::sched_context::complete_yield_to(s, yielder, sc_idx as usize);
            }
        }
    }
    if let Some(y_sc) = s.scheduler.slab.get(id).yield_to {
        if (y_sc as usize) < s.sched_contexts.len() {
            s.sched_contexts[y_sc as usize].yield_from = None;
        }
    }
    s.scheduler.block(id, crate::tcb::ThreadStateType::Inactive);
    scrub_tcb_refs(s, id);
    // seL4 `fpuRelease`: drop any core's ownership of this thread's FPU
    // state before its save area vanishes, so a later `fpu_switch_to`
    // can't `fxsave` into a freed TCB.
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::fpu_ctx::fpu_release(id);
    for slot in TcbSlot::ALL {
        delete_cap_slot(s, MdbId::tcb(id, slot))
            .expect("retiring TCB capability slots remain finalizable under BKL");
    }
    s.scheduler.slab.free(id);
}

unsafe fn cnode_has_only_self_refs(s: &crate::kernel::KernelState, cap: &Cap) -> bool {
    let Cap::CNode { ptr, .. } = cap else {
        return false;
    };
    let vi = KernelState::cnode_index(*ptr);
    let Some(slots) = s.cnode_slots_at(vi) else {
        return false;
    };
    let self_refs = slots
        .iter()
        .filter(|slot| {
            matches!(slot.cap(), Cap::CNode { ptr: inner, .. } if inner.addr() == ptr.addr())
        })
        .count();
    crate::kernel::cap_refcount(cap) as usize == self_refs
}

#[cfg(feature = "spec")]
static REPARENT_SCAN_SLOTS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Rewrite the exact direct MDB edges owned by a CTE whose identity is changing or disappearing.
/// The per-CTE child count makes the overwhelmingly common leaf case O(1); only a CTE that really
/// owns descendants needs the registry walk required by the compact parent-only MDB representation.
unsafe fn reparent_direct_children(
    s: &mut crate::kernel::KernelState,
    old_parent: crate::cte::MdbId,
    new_parent: Option<crate::cte::MdbId>,
    expected_children: u32,
) {
    if expected_children == 0 {
        return;
    }

    let mut moved = 0u32;
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        #[cfg(feature = "spec")]
        REPARENT_SCAN_SLOTS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if s.cte(id).and_then(|slot| slot.parent()) != Some(old_parent) {
            continue;
        }
        s.cte_mut(id).unwrap().set_parent(new_parent);
        moved = moved.checked_add(1).expect("MDB child count overflow");
    }
    if moved != expected_children {
        crate::arch::log("MDB reparent mismatch: moved=");
        log_dec(moved as u64);
        crate::arch::log(" expected=");
        log_dec(expected_children as u64);
        crate::arch::log(" parent_cnode=");
        log_dec(old_parent.cnode_idx() as u64);
        crate::arch::log(" parent_slot=");
        log_dec(old_parent.slot() as u64);
        crate::arch::log("\n");
    }
    assert_eq!(
        moved, expected_children,
        "MDB child count must equal the registered direct derivation edges"
    );
}

/// Splice the direct derivation children of a disappearing CTE to its own parent. seL4's linked MDB
/// performs this in `emptySlot`; our compact explicit-parent model must do it before a CNode backing
/// descriptor can be reused, otherwise those children would point into the next object assigned the
/// same descriptor identity.
unsafe fn splice_cte_out(
    s: &mut crate::kernel::KernelState,
    removed: crate::cte::MdbId,
) -> Option<crate::cte::MdbId> {
    let removed_cte = s
        .cte(removed)
        .expect("removed CTE must remain registered while its MDB edge is spliced");
    let new_parent = removed_cte.parent();
    let recorded_children = removed_cte.child_count();
    reparent_direct_children(s, removed, new_parent, recorded_children);
    if let Some(parent) = new_parent {
        let parent = s
            .cte_mut(parent)
            .expect("derived cap parent must remain live while its child is deleted");
        let adopted = parent
            .child_count()
            .checked_add(recorded_children)
            .expect("MDB child count overflow while splicing a CTE");
        parent.set_child_count(adopted);
    }
    s.cte_mut(removed)
        .expect("finalized CNode slot must remain registered until it is cleared")
        .set_child_count(0);
    new_parent
}

unsafe fn assert_cnode_release_invariants(s: &crate::kernel::KernelState, vi: usize) {
    let slots = s
        .cnode_slots_at(vi)
        .expect("released CNode must remain registered during validation");
    for slot in slots {
        assert!(
            slot.cap().is_null(),
            "released CNode must contain only null caps"
        );
        assert_eq!(
            slot.parent(),
            None,
            "released CNode slot retains an MDB parent"
        );
        assert_eq!(
            slot.child_count(),
            0,
            "released CNode slot retains MDB children"
        );
        assert_eq!(
            slot.revoke_epoch(),
            0,
            "released CNode slot retains a revoke mark"
        );
    }
    let released = Cap::CNode {
        ptr: KernelState::cnode_ptr(vi),
        radix: slots.len().trailing_zeros() as u8,
        guard_size: 0,
        guard: 0,
    };
    assert_eq!(
        crate::kernel::cap_refcount(&released),
        0,
        "released CNode descriptor retains a live capability reference"
    );
    let mut cursor = CteCursor::new();
    while let Some(id) = cursor.next(s) {
        let parent = s.cte(id).and_then(|slot| slot.parent());
        assert!(parent.is_none_or(|parent| parent.tcb_slot().is_some()
            || parent.cnode_idx() as usize != vi),
            "released CNode descriptor retains an inbound MDB edge");
    }
}

/// Release the tracked object or IRQ vector behind `cap` if the last reference is gone. The caller
/// clears its CTE before entering here, so refcounts already exclude that ownership edge. CNode
/// contents are finalized with a registry-sized iterative worklist: arbitrary valid nesting is
/// drained completely without recursive kernel-stack growth or a depth-truncation fallback.
include!("invocation/object_finalization.rs");

unsafe fn maybe_free_object(s: &mut crate::kernel::KernelState, cap: &Cap) {
    use crate::kernel::cap_refcount;
    match cap {
        Cap::Thread { tcb } => {
            if cap_refcount(cap) == 0 {
                finalize_object(s, FinalizationObject::Thread(TcbId(tcb.addr() as u16)));
            }
        }
        Cap::Endpoint { ptr, .. } => {
            if cap_refcount(cap) == 0 {
                s.free_endpoint(KernelState::endpoint_index(*ptr));
            }
        }
        Cap::Notification { ptr, .. } => {
            if cap_refcount(cap) == 0 {
                s.free_notification(KernelState::ntfn_index(*ptr));
            }
        }
        Cap::SchedContext { ptr, .. } => {
            if cap_refcount(cap) == 0 {
                s.free_sched_context(KernelState::sched_context_index(*ptr));
            }
        }
        Cap::Reply { ptr, .. } => {
            if cap_refcount(cap) == 0 {
                let idx = KernelState::reply_index(*ptr);
                // If a caller is still parked on this reply, deleting
                // the Reply cap cancels the in-flight call. Clear the
                // receiver's reply/temporary-charge state just like a
                // real reply transfer would; otherwise a non-passive
                // server keeps `active_sc` pointing at a caller SC that
                // may be deleted immediately afterwards.
                s.free_reply(idx);
            }
        }
        Cap::IrqHandler { irq } => {
            if cap_refcount(cap) == 0 {
                let source = crate::interrupt::source(&s.irqs, *irq).unwrap_or_default();
                #[cfg(target_arch = "aarch64")]
                if source == crate::interrupt::IrqSource::Generic {
                    crate::arch::aarch64::gic::mask(u32::from(*irq));
                }
                #[cfg(target_arch = "x86_64")]
                if let crate::interrupt::IrqSource::IoApic { controller, pin } = source {
                    crate::arch::x86_64::ioapic::set_route_mask(
                        controller as usize,
                        pin as u32,
                        true,
                    )
                    .expect("live IOAPIC route must remain maskable until handler finalization");
                }
                let _ = crate::interrupt::release_handler(&mut s.irqs, *irq);
            }
        }
        Cap::CNode { ptr, .. } => {
            if cnode_has_only_self_refs(s, cap) {
                finalize_object(s, FinalizationObject::CNode(KernelState::cnode_index(*ptr)));
            }
        }
        _ => {}
    }
}

/// A no-effect refusal leaves the capability and its derivation links in place.
#[cfg(target_arch = "x86_64")]
unsafe fn retire_vtd_mapping_before_delete(cap: &Cap) -> KResult<()> {
    use crate::arch::x86_64::iommu::retire_last_iopt_alias;
    match *cap {
        Cap::Frame {
            ptr, asid, mapped: Some(address), map_type: crate::cap::FrameMapType::IoSpace, ..
        } => unmap_io_page(asid, address, ptr.addr()).map_err(|_| {
            KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
        }),
        Cap::IoPageTable { ptr, is_mapped: true, level, mapped_address, ioasid }
            if retire_last_iopt_alias(iopt_mapping_alias_count(ptr.addr(), ioasid)) =>
        {
            delete_io_page_table(ptr.addr(), true, level, mapped_address, ioasid)
        }
        _ => Ok(()),
    }
}

pub(crate) unsafe fn delete_cap_slot(s: &mut KernelState, id: MdbId) -> KResult<()> {
    let slot = s.cte(id).ok_or_else(|| {
        KException::SyscallError(SyscallError::new(seL4_Error::seL4_InvalidCapability))
    })?;
    let cap = slot.cap();
    if cap.is_null() {
        assert_eq!(slot.parent(), None, "empty capability retains a derivation parent");
        assert_eq!(slot.child_count(), 0, "empty capability retains derivation children");
        s.cte_mut(id).unwrap().set_revoke_epoch(0);
        return Ok(());
    }
    #[cfg(target_arch = "x86_64")]
    let finalizer_plan = !revoke_retirement_active()
        && direct_finalizer_is_last(s, id, &cap)
        && direct_finalizer_may_own_dma(s, &cap);
    #[cfg(target_arch = "x86_64")]
    let _retirement_reset = finalizer_plan.then_some(RevokeRetirementReset);
    #[cfg(target_arch = "x86_64")]
    if finalizer_plan { preflight_direct_finalizer(s, id)?; }
    if let Cap::CNode { ptr, .. } = cap {
        let index = KernelState::cnode_index(ptr);
        let self_reference = id.tcb_slot().is_none() && id.cnode_idx() as usize == index;
        let valid = cnode_release_mappings_valid(s, &cap, 1, u32::from(self_reference));
        #[cfg(target_arch = "x86_64")]
        if finalizer_plan {
            assert!(valid, "prevalidated final CNode remains releasable after DMA retirement");
        } else if !valid {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_IllegalOperation)));
        }
        #[cfg(not(target_arch = "x86_64"))]
        if !valid {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_IllegalOperation)));
        }
    }
    #[cfg(target_arch = "x86_64")]
    retire_vtd_mapping_before_delete(&cap)?;
    // Revoke can withdraw a live TCB's authority while independent aliases keep the
    // underlying object alive. Stop its remote execution before clearing the owned slot.
    if let Some((thread, _)) = id.tcb_slot() {
        crate::smp::remote_tcb_stall(s, thread);
    }
    let parent = splice_cte_out(s, id);
    finalise_cap_mapping(s, id, &cap);
    assert!(s.write_cte_cap(id, &Cap::Null));
    let slot = s.cte_mut(id).unwrap();
    slot.set_parent(None);
    slot.set_child_count(0);
    slot.set_revoke_epoch(0);
    // The parent may be inside an object released by this cap's finalizer.
    release_parent_edge(s, parent);
    maybe_free_object(s, &cap);
    Ok(())
}

fn cnode_delete(target: Cap, args: &SyscallArgs, _invoker: TcbId) -> KResult<()> {
    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
    let depth = if info.length() >= 2 { args.a3 as u32 } else { crate::cspace::WORD_BITS };
    unsafe {
        let s = KERNEL.get();
        let resolved = crate::cspace::resolve_address_bits(s, &target, args.a2, depth)?;
        if resolved.bits_remaining != 0 {
            return Err(KException::SyscallError(SyscallError::new(seL4_Error::seL4_FailedLookup)));
        }
        delete_cap_slot(s, MdbId::pack(KernelState::cnode_index(resolved.slot_ptr) as u32,
            resolved.slot_index as u32))
    }
}

/// Per-parent live-child accounting lives in the parent CTE's MDB storage. This follows a CNode
/// Move with the CTE and scales with memory-backed CNodes without a second kernel-image array.
pub unsafe fn child_count_inc(pid: crate::cte::MdbId, by: u32) {
    let s = KERNEL.get();
    let parent = s
        .cte_mut(pid)
        .expect("MDB parent must resolve while adding a derivation edge");
    let count = parent
        .child_count()
        .checked_add(by)
        .expect("MDB child count overflow");
    parent.set_child_count(count);
}

/// The cap in `source` was copied: the copy is its child, and neither is the object's only cap.
pub(crate) unsafe fn record_copy(s: &mut KernelState, source: crate::cte::MdbId) {
    child_count_inc(source, 1);
    s.cte_mut(source).expect("the source of a copy resolves").set_derived(true);
}

/// Clear ownership metadata before a CNode descriptor or static page is reused.
pub unsafe fn child_counts_reset_page(vi: usize) {
    if let Some(slots) = KERNEL.get().cnode_slots_at_mut(vi) {
        for slot in slots {
            slot.set_child_count(0);
            slot.set_revoke_epoch(0);
        }
    }
}

/// Remove exactly one live MDB ownership edge. An empty Untyped becomes reusable, but its own
/// parent remains occupied until this CTE is itself deleted; emptiness never propagates authority
/// upward through a still-live child cap.
unsafe fn release_parent_edge(s: &mut KernelState, parent_id: Option<crate::cte::MdbId>) {
    let Some(parent_id) = parent_id else {
        return;
    };
    let parent = s
        .cte_mut(parent_id)
        .expect("MDB parent must resolve while removing a derivation edge");
    let remaining = parent
        .child_count()
        .checked_sub(1)
        .expect("MDB parent child count underflow");
    parent.set_child_count(remaining);
    if remaining == 0 {
        if let Cap::Untyped {
            ptr,
            block_bits,
            is_device,
            ..
        } = parent.cap()
        {
            #[cfg(all(feature = "spec", target_arch = "x86_64"))]
            spec::observe_untyped_release(parent_id);
            parent.set_cap(&Cap::Untyped {
                ptr,
                block_bits,
                free_index: 0,
                is_device,
            });
        }
    }
}

// ---------------------------------------------------------------------------
// TCB invocations.
// ---------------------------------------------------------------------------

include!("invocation/tcb_cap_ownership.rs");
#[path = "invocation/tcb_debug_reply_observation.rs"]
mod tcb_debug_reply_observation;

const TCB_DEBUG_STATE_WORDS: usize = 34;
const TCB_DEBUG_NONE: Word = Word::MAX;
const TCB_DEBUG_AMBIGUOUS: Word = tcb_debug_reply_observation::AMBIGUOUS;

#[inline]
fn debug_opt_tcb(v: Option<TcbId>) -> Word {
    v.map(|id| id.0 as Word).unwrap_or(TCB_DEBUG_NONE)
}

#[inline]
fn debug_opt_u16(v: Option<u16>) -> Word {
    v.map(|id| id as Word).unwrap_or(TCB_DEBUG_NONE)
}

#[inline]
fn debug_cspace_index(t: &crate::tcb::Tcb) -> Word {
    match t.cspace_root() {
        Cap::CNode { ptr, .. } => KernelState::cnode_index(ptr) as Word,
        _ => TCB_DEBUG_NONE,
    }
}

/// Raw Call Reply identity plus a receiver only when both sides still name this Call.
/// Inconsistent state is diagnostic data, never a reason to panic in debug inspection.
pub(crate) fn debug_call_reply(s: &KernelState, id: TcbId) -> [Word; 5] {
    use crate::reply::ReplyNode;
    let t = s.scheduler.slab.get(id);
    let Some(node) = t.call_reply else {
        return [0, TCB_DEBUG_NONE, TCB_DEBUG_NONE, TCB_DEBUG_NONE, TCB_DEBUG_NONE];
    };
    let (kind, index, bound) = match node {
        ReplyNode::Object(index) => (
            1,
            index as Word,
            s.replies.get(index as usize),
        ),
        ReplyNode::Legacy(caller) => (
            2,
            caller.0 as Word,
            s.scheduler.slab.try_get(caller).map(|t| &t.legacy_reply),
        ),
    };
    let reciprocal = t.state == crate::tcb::ThreadStateType::BlockedOnReply
        && !matches!(node, ReplyNode::Legacy(caller) if caller != id)
        && bound.is_some_and(|reply| reply.bound_tcb == Some(id) && reply.offered_tcb.is_none());
    let receivers = s.scheduler.slab.entries.iter().enumerate().filter_map(|(index, slot)| {
        let receiver = slot.as_ref()?;
        (receiver.reply_to == Some(id)).then(|| {
            tcb_debug_reply_observation::ReceiverObservation {
                tcb: index as Word,
                cspace: debug_cspace_index(receiver),
                state: receiver.state as Word,
            }
        })
    });
    let receiver = tcb_debug_reply_observation::select_exact_receiver(reciprocal, receivers);
    [kind, index, receiver.tcb, receiver.cspace, receiver.state]
}

#[inline]
fn debug_cap_kind(c: &Cap) -> Word {
    match c {
        Cap::Null => 0,
        Cap::Endpoint { .. } => 1,
        Cap::Notification { .. } => 2,
        Cap::Reply { .. } => 3,
        Cap::CNode { .. } => 4,
        Cap::Thread { .. } => 5,
        _ => 255,
    }
}

#[inline]
fn debug_endpoint_state(ep: &crate::endpoint::Endpoint) -> Word {
    match ep.state {
        crate::endpoint::EpState::Idle => 0,
        crate::endpoint::EpState::Send => 1,
        crate::endpoint::EpState::Recv => 2,
    }
}

fn debug_tcb_fault_slot(s: &KernelState, cspace_idx: Word) -> [Word; 6] {
    if cspace_idx == TCB_DEBUG_NONE {
        return [
            TCB_DEBUG_NONE,
            0,
            TCB_DEBUG_NONE,
            TCB_DEBUG_NONE,
            TCB_DEBUG_NONE,
            TCB_DEBUG_NONE,
        ];
    }
    let cap = s
        .cnode_slot(cspace_idx as usize, 6)
        .map(|slot| slot.cap())
        .unwrap_or(Cap::Null);
    let kind = debug_cap_kind(&cap);
    let mut detail = TCB_DEBUG_NONE;
    let mut ep_state = TCB_DEBUG_NONE;
    let mut ep_head = TCB_DEBUG_NONE;
    let mut ep_tail = TCB_DEBUG_NONE;
    if let Cap::Endpoint { ptr, badge, rights } = cap {
        let ep_idx = KernelState::endpoint_index(ptr);
        detail = (ep_idx as Word) << 32
            | ((badge.0 & 0xFFFF) << 8)
            | (rights.can_send as Word)
            | ((rights.can_receive as Word) << 1)
            | ((rights.can_grant as Word) << 2)
            | ((rights.can_grant_reply as Word) << 3);
        if let Some(ep) = s.endpoints.get(ep_idx) {
            ep_state = debug_endpoint_state(ep);
            ep_head = debug_opt_tcb(ep.head);
            ep_tail = debug_opt_tcb(ep.tail);
        }
    }
    [cspace_idx, kind, detail, ep_state, ep_head, ep_tail]
}

fn write_invocation_words(invoker_tcb: &mut crate::tcb::Tcb, ipc_paddr: Word, words: &[Word]) {
    let count = words.len().min(if ipc_paddr == 0 { 4 } else { crate::types::seL4_MsgMaxLength });
    let words = &words[..count];
    let in_regs = words.len().min(invoker_tcb.msg_regs.len());
    for (i, word) in words.iter().copied().enumerate().take(in_regs) {
        invoker_tcb.msg_regs[i] = word;
    }
    invoker_tcb.ipc_length = words.len() as u32;
    if words.len() > 4 && ipc_paddr != 0 {
        let buf = (crate::arch::phys_to_virt(ipc_paddr) as *mut u64).wrapping_add(1);
        for (i, word) in words
            .iter()
            .copied()
            .enumerate()
            .skip(4)
        {
            unsafe {
                core::ptr::write_volatile(buf.add(i), word);
            }
        }
    }
    crate::arch::set_ipc_return(
        &mut invoker_tcb.user_context,
        0,
        (words.len() as u64) & 0x7f,
        &words[..words.len().min(4)],
    );
}

fn decode_tcb(
    target: Cap,
    label: InvocationLabel,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    let tcb_ptr = match target {
        Cap::Thread { tcb } => tcb,
        _ => unreachable!(),
    };
    // Our TcbId pool indexes 0..MAX_TCBS; the cap's PPtr addr
    // doubles as the slab index for now. See KernelState::endpoint
    // convention.
    let id = TcbId(tcb_ptr.addr() as u16);
    unsafe {
        let s = KERNEL.get();
        match label {
            InvocationLabel::TCBYieldTo => {
                if args.a1 != (InvocationLabel::TCBYieldTo as u64) << 12
                    || s.scheduler.slab.get(invoker).pending_extra_caps_count != 0
                {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_InvalidArgument,
                    )));
                }
                let target = u16::try_from(tcb_ptr.addr())
                    .ok()
                    .map(TcbId)
                    .filter(|&candidate| s.scheduler.slab.try_get(candidate).is_some())
                    .ok_or_else(|| KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_InvalidCapability,
                    )))?;
                if !s.scheduler.request_one_shot_handoff(invoker, target) {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_IllegalOperation,
                    )));
                }
                Ok(())
            }
            InvocationLabel::TCBReadLegacyContext | InvocationLabel::TCBWriteLegacyContext => {
                legacy_context::invoke(s, tcb_ptr.addr(), label, args, invoker)
            }
            InvocationLabel::TCBAcquireExecutionHold | InvocationLabel::TCBReleaseExecutionHold => {
                execution_hold::invoke(s, id, label, args, invoker)
            }
            InvocationLabel::TCBQueryReplyBinding => {
                reply_binding::invoke(s, tcb_ptr.addr(), args, invoker)
            }
            #[cfg(target_arch = "x86_64")]
            InvocationLabel::X86TCBSetTaskPriorityByte => {
                task_priority::invoke(s, tcb_ptr.addr(), args, invoker)
            }
            InvocationLabel::TCBQueryVSpaceBinding => {
                vspace_binding::invoke(s, tcb_ptr.addr(), args, invoker)
            }
            InvocationLabel::TCBSuspend => {
                // Upstream `suspend()` = cancelIPC + Inactive. A
                // server blocked in an endpoint recv queue must be
                // REMOVED from that queue — otherwise the next
                // sender pops the suspended thread and the message
                // vanishes into it (SCHED0009 suspends servers in
                // reverse priority order and expects each Call to
                // reach the next-highest remaining server).
                // seL4 `remoteTCBStall`: if the thread is running on a
                // remote core, stall that core off it before suspending
                // so the counter freezes immediately (MULTICORE0001).
                suspend_tcb(s, id);
                Ok(())
            }
            InvocationLabel::TCBResume => {
                // SCHED0010 — Resume succeeds even on a thread with
                // no SchedContext, but such a thread cannot run.
                // Mark Running so a future SchedContextBind picks it
                // up; only enqueue when an SC is actually present.
                if s.scheduler.slab.get(id).sc.is_some() {
                    s.scheduler.make_runnable(id);
                } else {
                    s.scheduler.slab.get_mut(id).state = crate::tcb::ThreadStateType::Running;
                }
                Ok(())
            }
            // rust-micro extension — put the target thread into
            // hosted-syscall mode. Raw Windows `syscall` instructions
            // fault to the handler as UnknownSyscall instead of
            // dispatching natively; syscall_entry.rs still lets the
            // explicit userspace-ntos native ntdll Call envelope through.
            // Takes no message args; mirrors TCBResume's minimal
            // plumbing. The flag is write-once (never cleared).
            InvocationLabel::TCBSetHostedSyscalls => {
                s.scheduler.slab.get_mut(id).hosted_syscalls = true;
                Ok(())
            }
            InvocationLabel::TCBReadDebugState => {
                let reply_bound = if args.a2 != 0 {
                    let inv_cspace = s.scheduler.slab.get(invoker).cspace_root();
                    match lookup_cap(s, &inv_cspace, args.a2)? {
                        Cap::Reply { ptr, .. } => {
                            let reply_idx = KernelState::reply_index(ptr);
                            s.replies
                                .get(reply_idx)
                                .and_then(|reply| reply.bound_tcb)
                                .map(|t| t.0 as Word)
                                .unwrap_or(TCB_DEBUG_NONE)
                        }
                        _ => {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidCapability,
                            )))
                        }
                    }
                } else {
                    TCB_DEBUG_NONE
                };
                let t = s.scheduler.slab.get(id);
                // #589: the Executive's exact primary wait probe names its physical worker
                // and Reply. Watch only a still-queued, schedulable target through the next
                // genuine no-thread idle entry; the query remains otherwise observational.
                if args.a2 != 0 && t.is_schedulable() && t.enqueued {
                    s.scheduler.arm_idle_watch(id, args.a2);
                }
                let cspace_idx = debug_cspace_index(t);
                let fault_slot = debug_tcb_fault_slot(s, cspace_idx);
                let queue_top_priority = s.scheduler.nodes[t.affinity as usize].queues
                    [t.domain as usize]
                    .peek_highest()
                    .map(|prio| prio as Word)
                    .unwrap_or(TCB_DEBUG_NONE);
                let direct_handoff =
                    debug_opt_tcb(s.scheduler.nodes[t.affinity as usize].direct_handoff);
                let call_reply = debug_call_reply(s, id);
                // Keep the original 29 words stable. Appended words 29..34 are the
                // Call Reply kind/index and reciprocal receiver TCB/CSpace/state.
                let words: [Word; TCB_DEBUG_STATE_WORDS] = [
                    t.state as Word,
                    t.is_schedulable() as Word,
                    t.enqueued as Word,
                    t.priority as Word,
                    debug_opt_u16(t.sc),
                    debug_opt_u16(t.active_sc),
                    debug_opt_u16(t.pending_reply),
                    debug_opt_tcb(t.reply_to),
                    debug_opt_u16(t.bound_notification),
                    t.blocked_is_call as Word,
                    t.blocked_can_grant as Word,
                    debug_opt_u16(t.donated_sc),
                    t.pending_fault as Word,
                    t.hosted_syscalls as Word,
                    reply_bound,
                    debug_opt_tcb(s.scheduler.current()),
                    id.0 as Word,
                    fault_slot[0],
                    fault_slot[1],
                    fault_slot[2],
                    fault_slot[3],
                    fault_slot[4],
                    fault_slot[5],
                    debug_opt_tcb(t.composite_reply_handoff),
                    t.affinity as Word,
                    t.domain as Word,
                    s.scheduler.cur_domain as Word,
                    queue_top_priority,
                    direct_handoff,
                    call_reply[0],
                    call_reply[1],
                    call_reply[2],
                    call_reply[3],
                    call_reply[4],
                ];
                let ipc_paddr = s.scheduler.slab.get(invoker).ipc_buffer_receive_paddr();
                let inv = s.scheduler.slab.get_mut(invoker);
                write_invocation_words(inv, ipc_paddr, &words);
                Ok(())
            }
            InvocationLabel::TCBConfigure => configure_tcb_caps(s, id, args, invoker),
            InvocationLabel::TCBSetPriority => {
                let prio = args.a2 as u8;
                // SCHED0005 — when the upstream form is used
                // (extraCaps[0] = authority TCB), reject prio that
                // exceeds authority's MCP with seL4_RangeError.
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                if info.extra_caps() > 0 {
                    let inv_tcb = s.scheduler.slab.get_mut(invoker);
                    let count = inv_tcb.pending_extra_caps_count as usize;
                    let auth_cap = if count > 0 {
                        Some(inv_tcb.pending_extra_caps[0])
                    } else {
                        None
                    };
                    inv_tcb.pending_extra_caps_count = 0;
                    let auth_mcp = match auth_cap {
                        Some(Cap::Thread { tcb }) => {
                            let auth_id = crate::tcb::TcbId(tcb.addr() as u16);
                            s.scheduler.slab.get(auth_id).mcp
                        }
                        _ => {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidCapability,
                            )))
                        }
                    };
                    if prio > auth_mcp {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_RangeError,
                        )));
                    }
                }
                // Phase 43 — properly migrate the thread between
                // priority queues. Without this, a TCB's priority
                // field is updated but it stays in its OLD priority
                // bucket — choose_thread keeps picking it as if it
                // were still high-priority, blocking lower-priority
                // wakes. sel4test's BIND005/006 lower the driver
                // from 255 to 9 expecting the helper at 10 to run;
                // without re-queue, the driver stays in the 255
                // bucket and the helper is starved.
                let cpu = s.scheduler.slab.get(id).affinity as usize;
                let dom = s.scheduler.slab.get(id).domain as usize;
                let was_runnable = s.scheduler.slab.get(id).is_runnable();
                if was_runnable {
                    s.scheduler.nodes[cpu].queues[dom].dequeue(&mut s.scheduler.slab, id);
                }
                s.scheduler.slab.get_mut(id).priority = prio;
                if was_runnable {
                    s.scheduler.nodes[cpu].queues[dom].enqueue(&mut s.scheduler.slab, id);
                    // If we just demoted the current thread on this
                    // CPU and a higher-priority thread is waiting,
                    // force a reschedule.
                    if s.scheduler.nodes[cpu].current == Some(id) {
                        if let Some(top) = s.scheduler.nodes[cpu].queues[dom].peek_highest() {
                            if top > prio {
                                s.scheduler.request_reschedule_on(cpu);
                            }
                        }
                    }
                    // SCHED0020 — if we raised ANOTHER thread above
                    // the current thread's priority on this CPU,
                    // force a reschedule. Mirrors upstream
                    // `possibleSwitchTo`.
                    if let Some(cur) = s.scheduler.nodes[cpu].current {
                        if cur != id {
                            let cur_prio = s.scheduler.slab.get(cur).priority;
                            if prio > cur_prio {
                                s.scheduler.request_reschedule_on(cpu);
                            }
                        }
                    }
                } else {
                    // SCHED0008 — if the thread is blocked in an
                    // endpoint or notification wait queue, that
                    // queue is priority-ordered. Reposition so the
                    // new priority is honoured on the next pop.
                    use crate::tcb::ThreadStateType::*;
                    let state = s.scheduler.slab.get(id).state;
                    if matches!(state, BlockedOnSend | BlockedOnReceive) {
                        crate::endpoint::reposition_in_wait_queue(&mut s.scheduler, id);
                    } else if matches!(state, BlockedOnNotification) {
                        crate::notification::reposition_in_wait_queue(&mut s.scheduler, id);
                    }
                }
                Ok(())
            }
            InvocationLabel::TCBWriteRegisters => {
                // Two ABI shapes coexist:
                //   * Legacy (msginfo.length == 0):
                //       a2 = rip, a3 = rsp, a4 = arg0 (rdi).
                //   * Upstream (msginfo.length > 0): MR0 contains
                //     resume/arch flags, MR1 the count, and MR2 onward
                //     the architecture's seL4_UserContext words.
                #[cfg(target_arch = "x86_64")]
                {
                    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                    let length = info.length();
                    if length == 0 {
                        crate::smp::remote_tcb_stall(s, id);
                        let t = s.scheduler.slab.get_mut(id);
                        t.user_context.rcx = args.a2;
                        t.user_context.rsp = args.a3;
                        t.user_context.rdi = args.a4;
                        t.user_context.r11 = 0x202;
                        t.user_context.cs = crate::arch::x86_64::user_selectors::USER_CS as u64;
                    } else {
                        // Upstream seL4_TCB_WriteRegisters wire layout
                        // (per libsel4 stub):
                        //   mr0 = (resume_target & 1) | (arch_flags << 8)
                        //   mr1 = count
                        //   mr2 = rip      (= regs[0])
                        //   mr3 = rsp      (= regs[1])
                        //   for i = 2..count: SetMR(i + 2, ...)
                        //     so msg[4..] = rflags, rax, rbx, rcx, rdx,
                        //                   rsi, rdi, rbp, r8, r9, r10,
                        //                   r11, r12, r13, r14, r15,
                        //                   fs_base, gs_base.
                        // Mapping into our SyscallArgs (a1=info, a2=mr0,
                        // a3=mr1, a4=mr2, a5=mr3); later words require
                        // the invoker's readable retained IPC Frame.
                        let resume = (args.a2 & 1) != 0;
                        let inv = s.scheduler.slab.get(invoker);
                        let (regs, count) = read_tcb_register_request::<20>(inv, args)?;
                        if id == invoker {
                            return Err(tcb_cap_error(seL4_Error::seL4_IllegalOperation));
                        }
                        crate::smp::remote_tcb_stall(s, id);
                        let t = s.scheduler.slab.get_mut(id);
                        legacy_context::install_registers(t, &regs[..count]);
                        if resume {
                            // Upstream `restart()` cancels any
                            // in-flight IPC/fault/reply wait — the
                            // thread is being forcibly re-pointed, so a
                            // later reply to its old operation must not
                            // rewrite the registers we just set. sel4test
                            // restarts helpers after they report
                            // completion via Call; leaving that Call's
                            // Reply object bound makes the next helper
                            // round depend on stale receiver state.
                            crate::endpoint::cancel_ipc_anywhere(&mut s.scheduler, id);
                            cancel_reply_wait_for_caller(s, id);
                            s.scheduler.slab.get_mut(id).pending_fault = 0;
                            s.scheduler.make_runnable(id);
                        }
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                    if info.length() == 0 {
                        crate::smp::remote_tcb_stall(s, id);
                        let t = s.scheduler.slab.get_mut(id);
                        t.user_context.fault_ip = args.a2;
                        t.user_context.elr_el1 = args.a2;
                        t.user_context.sp_el0 = args.a3;
                        t.user_context.x[0] = args.a4;
                        t.user_context.spsr_el1 = 1 << 6;
                    } else {
                        let resume = args.a2 & 1 != 0;
                        let inv = s.scheduler.slab.get(invoker);
                        let (regs, count) = read_tcb_register_request::<36>(inv, args)?;
                        if id == invoker {
                            return Err(tcb_cap_error(seL4_Error::seL4_IllegalOperation));
                        }
                        crate::smp::remote_tcb_stall(s, id);

                        let t = s.scheduler.slab.get_mut(id);
                        if count > 0 {
                            t.user_context.fault_ip = regs[0];
                            t.user_context.elr_el1 = regs[0];
                        }
                        if count > 1 {
                            t.user_context.sp_el0 = regs[1];
                        }
                        if count > 2 {
                            t.user_context.spsr_el1 = (regs[2] & 0xf000_0000) | (1 << 6);
                        }
                        for public in 3..count.min(12) {
                            t.user_context.x[public - 3] = regs[public];
                        }
                        for (public, register) in [(12, 16), (13, 17), (14, 18), (15, 29), (16, 30)]
                        {
                            if count > public {
                                t.user_context.x[register] = regs[public];
                            }
                        }
                        for public in 17..count.min(24) {
                            t.user_context.x[public - 8] = regs[public];
                        }
                        for public in 24..count.min(34) {
                            t.user_context.x[public - 5] = regs[public];
                        }
                        if count > 34 {
                            t.user_context.tpidr_el0 = regs[34];
                        }
                        if count > 35 {
                            t.user_context.tpidrro_el0 = regs[35];
                        }
                        if resume {
                            crate::endpoint::cancel_ipc_anywhere(&mut s.scheduler, id);
                            cancel_reply_wait_for_caller(s, id);
                            s.scheduler.slab.get_mut(id).pending_fault = 0;
                            s.scheduler.make_runnable(id);
                        }
                    }
                }
                Ok(())
            }
            InvocationLabel::TCBReadRegisters => {
                // Two ABI shapes coexist (mirror of WriteRegisters):
                //   * Legacy (msginfo.length == 0):
                //       writes 3 words back: rcx (= rip), rsp, rax.
                //   * Upstream `seL4_TCB_ReadRegisters` (length > 0):
                //       a2 = suspend_source | (arch_flags << 8)
                //       a3 = count
                //       writes `count` words back in seL4_UserContext
                //       order: rip, rsp, rflags, rax, rbx, rcx, rdx,
                //       rsi, rdi, rbp, r8..r15, fs_base, gs_base.
                //       Slots 5 (rcx) and 13 (r11) are zeroed in the
                //       output (those user_context fields double as
                //       our iretq RIP/RFLAGS holders); fs_base / gs
                //       _base also zero (not modelled).
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                #[cfg(target_arch = "x86_64")]
                let max_registers = 20;
                #[cfg(target_arch = "aarch64")]
                let max_registers = 36;
                let count = if info.length() == 0 {
                    3
                } else {
                    if info.length() < 2 {
                        return Err(tcb_cap_error(seL4_Error::seL4_TruncatedMessage));
                    }
                    if args.a3 == 0 || args.a3 > max_registers {
                        return Err(tcb_cap_error(seL4_Error::seL4_RangeError));
                    }
                    if id == invoker {
                        return Err(tcb_cap_error(seL4_Error::seL4_IllegalOperation));
                    }
                    args.a3 as usize
                };
                if info.length() != 0 && args.a2 & 1 != 0 {
                    suspend_tcb(s, id);
                } else {
                    crate::smp::remote_tcb_stall(s, id);
                }
                #[cfg(target_arch = "x86_64")]
                {
                    let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                    let length = info.length();
                    let t = s.scheduler.slab.get(id);
                    if length == 0 {
                        let (rip, rsp, rax) = (
                            crate::fault::reported_ip(t),
                            t.user_context.rsp,
                            t.user_context.rax,
                        );
                        let inv = s.scheduler.slab.get_mut(invoker);
                        inv.msg_regs[0] = rip;
                        inv.msg_regs[1] = rsp;
                        inv.msg_regs[2] = rax;
                        inv.ipc_length = 3;
                    } else {
                        // Exception-captured threads (#PF/#UD —
                        // `use_iretq_resume`) carry RIP/RFLAGS in
                        // the dedicated iretq slots and TRUE rcx/
                        // r11 in the GPR slots; sysret-flavor
                        // threads use rcx/r11 as RIP/RFLAGS stand-
                        // ins (real rcx/r11 destroyed by SYSCALL —
                        // report 0 like before).
                        let iq = t.use_iretq_resume;
                        let regs: [u64; 20] = [
                            crate::fault::reported_ip(t),            // 0 rip
                            t.user_context.rsp,                      // 1 rsp
                            crate::fault::resume_flags(t),           // 2 rflags
                            t.user_context.rax,                      // 3  rax
                            t.user_context.rbx,                      // 4  rbx
                            if iq { t.user_context.rcx } else { 0 }, // 5 rcx
                            t.user_context.rdx,                      // 6  rdx
                            t.user_context.rsi,                      // 7  rsi
                            t.user_context.rdi,                      // 8  rdi
                            t.user_context.rbp,                      // 9  rbp
                            t.user_context.r8,                       // 10 r8
                            t.user_context.r9,                       // 11 r9
                            t.user_context.r10,                      // 12 r10
                            if iq { t.user_context.r11 } else { 0 }, // 13 r11
                            t.user_context.r12,                      // 14 r12
                            t.user_context.r13,                      // 15 r13
                            t.user_context.r14,                      // 16 r14
                            t.user_context.r15,                      // 17 r15
                            0,                                       // 18 fs_base (not modelled)
                            0,                                       // 19 gs_base (not modelled)
                        ];
                        // Phase 43 — count is mr1 (= args.a3) per
                        // libsel4's `seL4_TCB_ReadRegisters` stub
                        // (mr0=suspend|flags, mr1=count, mr2..=output).
                        // We were reading it from mr2 (args.a4=0 here),
                        // which made `are_tcbs_distinct` see length=0
                        // and report "different TCBs".
                        let ipc_paddr = s.scheduler.slab.get(invoker).ipc_buffer_receive_paddr();
                        let inv = s.scheduler.slab.get_mut(invoker);
                        write_invocation_words(inv, ipc_paddr, &regs[..count]);
                    }
                }
                #[cfg(target_arch = "aarch64")]
                {
                    let t = s.scheduler.slab.get(id);
                    let mut regs = [0u64; 36];
                    regs[0] = t.user_context.fault_ip;
                    regs[1] = t.user_context.sp_el0;
                    regs[2] = t.user_context.spsr_el1;
                    regs[3..12].copy_from_slice(&t.user_context.x[0..9]);
                    for (public, register) in [(12, 16), (13, 17), (14, 18), (15, 29), (16, 30)] {
                        regs[public] = t.user_context.x[register];
                    }
                    regs[17..24].copy_from_slice(&t.user_context.x[9..16]);
                    regs[24..34].copy_from_slice(&t.user_context.x[19..29]);
                    regs[34] = t.user_context.tpidr_el0;
                    regs[35] = t.user_context.tpidrro_el0;

                    let ipc_paddr = s.scheduler.slab.get(invoker).ipc_buffer_receive_paddr();
                    let inv = s.scheduler.slab.get_mut(invoker);
                    write_invocation_words(inv, ipc_paddr, &regs[..count]);
                }
                Ok(())
            }
            InvocationLabel::TCBSetSpace => set_tcb_space(s, id, args, invoker),
            InvocationLabel::TCBSetIPCBuffer => set_tcb_ipc_buffer(s, id, args, invoker),
            InvocationLabel::TCBBindNotification => {
                // Two ABI shapes:
                //   * legacy (microtest): a2 = ntfn_cptr in invoker's
                //     CSpace.
                //   * upstream (sel4test): notification passed as
                //     extraCaps[0]; no message words.
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                let upstream = info.extra_caps() > 0;
                let inv_tcb_mut = s.scheduler.slab.get_mut(invoker);
                let ntfn_cap = if upstream {
                    if inv_tcb_mut.pending_extra_caps_count == 0 {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )));
                    }
                    let c = inv_tcb_mut.pending_extra_caps[0];
                    inv_tcb_mut.pending_extra_caps_count = 0;
                    c
                } else {
                    let cspace_root = inv_tcb_mut.cspace_root();
                    crate::cspace::lookup_cap(s, &cspace_root, args.a2)?
                };
                let ntfn_idx = match ntfn_cap {
                    Cap::Notification { ptr, .. } => KernelState::ntfn_index(ptr) as u16,
                    _ => {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidCapability,
                        )))
                    }
                };
                // Refuse double-bind (matches seL4's behaviour) on
                // either side of the link.
                let t = s.scheduler.slab.get_mut(id);
                if t.bound_notification.is_some() {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_DeleteFirst,
                    )));
                }
                if s.notifications[ntfn_idx as usize].bound_tcb.is_some() {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_DeleteFirst,
                    )));
                }
                s.scheduler.slab.get_mut(id).bound_notification = Some(ntfn_idx);
                s.notifications[ntfn_idx as usize].bound_tcb = Some(id);
                Ok(())
            }
            InvocationLabel::TCBUnbindNotification => {
                let t = s.scheduler.slab.get_mut(id);
                if let Some(ntfn_idx) = t.bound_notification.take() {
                    if let Some(n) = s.notifications.get_mut(ntfn_idx as usize) {
                        n.bound_tcb = None;
                    }
                }
                Ok(())
            }
            // MCS SetTimeoutEndpoint — store the timeout-fault EP cap
            // (extraCaps[0]) on the target TCB so budget exhaustion
            // delivers a Timeout fault there (TIMEOUTFAULT). A Null
            // cap clears it (api_tcb_configure passes seL4_CapNull).
            InvocationLabel::TCBSetTimeoutEndpoint => set_tcb_timeout(s, id, args, invoker),
            // SetMCPriority sets the maximum-controllable-priority
            // bound. mr0 = mcp; extraCaps[0] = authority TCB.
            // SCHED0005 — new MCP must not exceed authority's MCP.
            InvocationLabel::TCBSetMCPriority => {
                let mcp = args.a2 as u8;
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                if info.extra_caps() > 0 {
                    let inv_tcb = s.scheduler.slab.get_mut(invoker);
                    let count = inv_tcb.pending_extra_caps_count as usize;
                    let auth_cap = if count > 0 {
                        Some(inv_tcb.pending_extra_caps[0])
                    } else {
                        None
                    };
                    inv_tcb.pending_extra_caps_count = 0;
                    let auth_mcp = match auth_cap {
                        Some(Cap::Thread { tcb }) => {
                            let auth_id = crate::tcb::TcbId(tcb.addr() as u16);
                            s.scheduler.slab.get(auth_id).mcp
                        }
                        _ => {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidCapability,
                            )))
                        }
                    };
                    if mcp > auth_mcp {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_RangeError,
                        )));
                    }
                } else {
                    s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;
                }
                s.scheduler.slab.get_mut(id).mcp = mcp;
                Ok(())
            }
            // SetSchedParams (CPriority + MCP combined). Upstream
            // ABI: mr0=mcp, mr1=prio, extraCaps[0]=authority.
            // SCHED0005-style — both bounded by authority's MCP.
            InvocationLabel::TCBSetSchedParams => {
                let mcp = args.a2 as u8;
                let prio = args.a3 as u8;
                let info = crate::types::seL4_MessageInfo_t { words: [args.a1] };
                if info.extra_caps() > 0 {
                    let inv_tcb = s.scheduler.slab.get_mut(invoker);
                    let count = inv_tcb.pending_extra_caps_count as usize;
                    let auth_cap = if count > 0 {
                        Some(inv_tcb.pending_extra_caps[0])
                    } else {
                        None
                    };
                    inv_tcb.pending_extra_caps_count = 0;
                    let auth_mcp = match auth_cap {
                        Some(Cap::Thread { tcb }) => {
                            let auth_id = crate::tcb::TcbId(tcb.addr() as u16);
                            s.scheduler.slab.get(auth_id).mcp
                        }
                        _ => {
                            return Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidCapability,
                            )))
                        }
                    };
                    if mcp > auth_mcp || prio > auth_mcp {
                        return Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_RangeError,
                        )));
                    }
                } else {
                    s.scheduler.slab.get_mut(invoker).pending_extra_caps_count = 0;
                }
                let cpu = s.scheduler.slab.get(id).affinity as usize;
                let dom = s.scheduler.slab.get(id).domain as usize;
                let was_runnable = s.scheduler.slab.get(id).is_runnable();
                if was_runnable {
                    s.scheduler.nodes[cpu].queues[dom].dequeue(&mut s.scheduler.slab, id);
                }
                {
                    let t = s.scheduler.slab.get_mut(id);
                    t.mcp = mcp;
                    t.priority = prio;
                }
                if was_runnable {
                    s.scheduler.nodes[cpu].queues[dom].enqueue(&mut s.scheduler.slab, id);
                    if s.scheduler.nodes[cpu].current == Some(id) {
                        if let Some(top) = s.scheduler.nodes[cpu].queues[dom].peek_highest() {
                            if top > prio {
                                s.scheduler.request_reschedule_on(cpu);
                            }
                        }
                    }
                    if let Some(cur) = s.scheduler.nodes[cpu].current {
                        if cur != id {
                            let cur_prio = s.scheduler.slab.get(cur).priority;
                            if prio > cur_prio {
                                s.scheduler.request_reschedule_on(cpu);
                            }
                        }
                    }
                } else {
                    use crate::tcb::ThreadStateType::*;
                    let state = s.scheduler.slab.get(id).state;
                    if matches!(state, BlockedOnSend | BlockedOnReceive) {
                        crate::endpoint::reposition_in_wait_queue(&mut s.scheduler, id);
                    } else if matches!(state, BlockedOnNotification) {
                        crate::notification::reposition_in_wait_queue(&mut s.scheduler, id);
                    }
                }
                Ok(())
            }
            // SetTLSBase via TCB invocation (vs the SysSetTLSBase
            // syscall which sets the *invoker's* TLS). a2 = base;
            // a3 selects the segment: 0 (default) = %fs (Linux TLS),
            // non-zero = %gs (the Windows TEB anchor). Save into the
            // target TCB so the dispatcher restores it on next entry.
            InvocationLabel::TCBSetTLSBase => {
                let base = args.a2;
                #[cfg(target_arch = "aarch64")]
                {
                    s.scheduler.slab.get_mut(id).user_context.tpidr_el0 = base;
                    if Some(id) == crate::kernel::current_thread() {
                        unsafe {
                            core::arch::asm!(
                                "msr tpidr_el0, {base}",
                                base = in(reg) base,
                                options(nostack),
                            );
                        }
                    }
                }
                #[cfg(target_arch = "x86_64")]
                {
                    let want_gs = args.a3 != 0;
                    if want_gs {
                        s.scheduler.slab.get_mut(id).cpu_context.gs_base = base;
                    } else {
                        s.scheduler.slab.get_mut(id).cpu_context.fs_base = base;
                    }
                    #[cfg(target_arch = "x86_64")]
                    unsafe {
                        if Some(id) == crate::kernel::current_thread() {
                            use crate::arch::x86_64::msr::{wrmsr, IA32_KERNEL_GS_BASE};
                            // The user %gs base is applied via the swapped-out MSR so
                            // the return-to-user `swapgs` makes it the active %gs.
                            if want_gs {
                                wrmsr(IA32_KERNEL_GS_BASE, base);
                            } else {
                                crate::arch::x86_64::user_segments::install(base);
                            }
                        }
                    }
                }
                Ok(())
            }
            // Phase 43 — `seL4_TCB_SetFlags(_service, clear, set)`
            // returns post-update flags via mr0 of the reply. The
            // result struct contains {error, flags}; the libsel4 stub
            // reads `flags = mr0`. Test FPU0003 verifies SetFlags is a
            // round-trip.
            InvocationLabel::TCBSetFlags => {
                let clear = args.a2;
                let set = args.a3;
                let new_flags = {
                    let t = s.scheduler.slab.get_mut(id);
                    t.flags = (t.flags & !clear) | set;
                    t.flags
                };
                let inv_t = s.scheduler.slab.get_mut(invoker);
                inv_t.msg_regs[0] = new_flags;
                inv_t.ipc_length = 1;
                Ok(())
            }
            // --- Hardware debug API (CONFIG_HARDWARE_DEBUG_API) ----------
            InvocationLabel::TCBSetBreakpoint => {
                #[cfg(target_arch = "aarch64")]
                use crate::arch::aarch64::debug as dbg;
                #[cfg(target_arch = "x86_64")]
                use crate::arch::x86_64::debug as dbg;
                let bp_num = args.a2;
                let vaddr = args.a3;
                let ty = args.a4;
                let size = args.a5;
                // MR4 (rw) is in the invoker's IPC buffer (only 4 message
                // registers ride in CPU regs).
                let rw = {
                    let paddr = s.scheduler.slab.get(invoker).ipc_buffer_send_paddr();
                    if paddr == 0 {
                        0
                    } else {
                        let buf = (crate::arch::phys_to_virt(paddr) as *const u64).wrapping_add(1);
                        core::ptr::read_volatile(buf.add(4))
                    }
                };
                let err = |e| Err(KException::SyscallError(SyscallError::new(e)));
                // Validation order mirrors seL4 decodeSetBreakpoint.
                if vaddr >= 0x0000_8000_0000_0000 {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                if ty != dbg::SEL4_INSTRUCTION_BREAKPOINT && ty != dbg::SEL4_DATA_BREAKPOINT {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                if ty == dbg::SEL4_INSTRUCTION_BREAKPOINT {
                    if size != 0 {
                        return err(seL4_Error::seL4_InvalidArgument);
                    }
                    if rw != dbg::SEL4_BREAK_ON_READ {
                        return err(seL4_Error::seL4_InvalidArgument);
                    }
                } else if size == 0 {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                if rw > dbg::SEL4_BREAK_ON_READWRITE {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                if !matches!(size, 0 | 1 | 2 | 4 | 8) {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                if size > 0 && (vaddr & (size - 1)) != 0 {
                    return err(seL4_Error::seL4_AlignmentError);
                }
                if bp_num >= dbg::SEL4_NUM_HW_BREAKPOINTS as u64 {
                    return err(seL4_Error::seL4_RangeError);
                }
                #[cfg(target_arch = "aarch64")]
                if !dbg::valid_id_for_type(bp_num as usize, ty) {
                    return err(seL4_Error::seL4_InvalidArgument);
                }
                crate::smp::remote_tcb_stall(s, id);
                dbg::set_breakpoint(
                    &mut s.scheduler.slab.get_mut(id).debug,
                    bp_num as usize,
                    vaddr,
                    ty,
                    size,
                    rw,
                );
                Ok(())
            }
            InvocationLabel::TCBGetBreakpoint => {
                #[cfg(target_arch = "aarch64")]
                use crate::arch::aarch64::debug as dbg;
                #[cfg(target_arch = "x86_64")]
                use crate::arch::x86_64::debug as dbg;
                let bp_num = args.a2;
                if bp_num >= dbg::SEL4_NUM_HW_BREAKPOINTS as u64 {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_RangeError,
                    )));
                }
                let (vaddr, ty, size, rw, enabled) =
                    dbg::get_breakpoint(&s.scheduler.slab.get(id).debug, bp_num as usize);
                let inv = s.scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = vaddr;
                inv.msg_regs[1] = ty;
                inv.msg_regs[2] = size;
                inv.msg_regs[3] = rw;
                // MR4 (is_enabled) — the SysCall return fans
                // msg_regs[0..length] into the IPC buffer, so set it
                // here rather than writing the buffer directly.
                inv.msg_regs[4] = enabled;
                inv.ipc_length = 5;
                Ok(())
            }
            InvocationLabel::TCBUnsetBreakpoint => {
                #[cfg(target_arch = "aarch64")]
                use crate::arch::aarch64::debug as dbg;
                #[cfg(target_arch = "x86_64")]
                use crate::arch::x86_64::debug as dbg;
                let bp_num = args.a2;
                if bp_num >= dbg::SEL4_NUM_HW_BREAKPOINTS as u64 {
                    return Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_RangeError,
                    )));
                }
                crate::smp::remote_tcb_stall(s, id);
                dbg::unset_breakpoint(&mut s.scheduler.slab.get_mut(id).debug, bp_num as usize);
                Ok(())
            }
            InvocationLabel::TCBConfigureSingleStepping => {
                #[cfg(target_arch = "aarch64")]
                use crate::arch::aarch64::debug as dbg;
                #[cfg(target_arch = "x86_64")]
                use crate::arch::x86_64::debug as dbg;
                let _bp_num = args.a2; // ignored on x86 (TF-based)
                let n_instr = args.a3;
                crate::smp::remote_tcb_stall(s, id);
                let consumed = dbg::configure_single_stepping(
                    &mut s.scheduler.slab.get_mut(id).debug,
                    n_instr,
                );
                #[cfg(target_arch = "x86_64")]
                {
                    let t = s.scheduler.slab.get_mut(id);
                    if n_instr == 0 {
                        // Disable: clear TF on the target's saved RFLAGS.
                        t.user_context.rflags &= !dbg::FLAGS_TF;
                    } else {
                        // Enable: set TF so the thread single-steps when it
                        // next runs; force iretq resume so the rflags slot
                        // (not the sysret r11 path) carries it.
                        t.user_context.rflags |= dbg::FLAGS_TF;
                        t.use_iretq_resume = true;
                    }
                }
                let inv = s.scheduler.slab.get_mut(invoker);
                inv.msg_regs[0] = consumed as u64;
                inv.ipc_length = 1;
                Ok(())
            }
            _ => Err(KException::SyscallError(SyscallError::new(
                seL4_Error::seL4_IllegalOperation,
            ))),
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
    use crate::cap::{Badge, Cap, EndpointObj, EndpointRights, PPtr};
    include!("invocation/cnode_frame_specs.rs");
    include!("invocation/leaf_revoke_specs.rs");
    include!("invocation/paging_finality_specs.rs");
    #[cfg(target_arch = "x86_64")]
    include!("invocation/vtd_delete_specs.rs");
    include!("invocation/asid_specs.rs");
    include!("invocation/frame_mapping_specs.rs");
    include!("invocation/paging_mapping_specs.rs");
    include!("invocation/mapping_catalog_specs.rs");
    include!("invocation/tcb_capability_specs.rs");
    include!("invocation/tcb_register_specs.rs");
    include!("invocation/legacy_context_specs.rs");
    include!("invocation/execution_hold_specs.rs");
    include!("invocation/reply_binding_specs.rs");
    include!("invocation/passive_worker_unbind_specs.rs");
    include!("invocation/supervised_fault_chain_specs.rs");
    include!("invocation/vspace_binding_specs.rs");
    include!("invocation/yield_to_specs.rs");
    include!("invocation/priority_requeue_specs.rs");

    #[cfg(target_arch = "x86_64")]
    pub(super) fn observe_untyped_release(parent_id: crate::cte::MdbId) {
        tcb_capability_specs::observe_untyped_release(parent_id);
    }

    pub fn test_invocation() {
        let _guard = crate::spec::KernelGuard::acquire();
        // Fixture VSpaces are never loaded; keep their retirements reaching every online CPU.
        #[cfg(target_arch = "x86_64")]
        let _remote = crate::smp::AssumeUserTranslations::new();
        unsafe { KERNEL.get().scheduler.reset_queues(); }
        unsafe { INVOKER_CAP_OWNERS = Some(crate::asid::spec::RootOwners::new()); }
        arch::log("Running invocation tests...\n");
        untyped_retype_via_invocation();
        untyped_retype_upstream_abi_far_offset();
        pooled_retype_capacity_is_atomic();
        revoke_chain_clears_only_descendants();
        leaf_revoke_specs::run();
        paging_finality_specs::run();
        repeated_alloc_free_reclaims_untyped();
        cnode_copy_via_invocation();
        cnode_frame_specs::run();
        cnode_move_clears_source();
        cnode_move_reparents_direct_children();
        cnode_delete_splices_derivation_children();
        #[cfg(target_arch = "x86_64")]
        vtd_delete_specs::run();
        cnode_alias_delete_preserves_live_object();
        cnode_finalization_drains_deep_nesting();
        cnode_finalization_splices_external_derivation();
        cnode_revoke_zaps_descendants();
        mdb_records_retype_parent_link();
        mdb_revoke_walks_grandchildren();
        irq_control_issues_handler_cap();
        irq_handler_set_clear_ack();
        zero_device_frame_get_address();
        #[cfg(target_arch = "x86_64")]
        {
            frame_mapping_specs::run();
            frame_map_unmap_get_address();
            frame_map_accepts_upstream_libsel4_abi();
            paging_maps_reject_unassigned_explicit_vspace();
            frame_maps_reject_non_user_extents();
            paging_maps_reject_non_user_extents();
            paging_unmap_requires_exact_physical_identity();
            high_alias_leaf_map_unmap();
            page_table_invocation_tracks_asid_and_detaches_hardware();
            paging_mapping_specs::run();
        }
        tcb_write_read_registers();
        #[cfg(target_arch = "x86_64")]
        tcb_register_specs::run();
        legacy_context_specs::run();
        execution_hold_specs::run();
        reply_binding_specs::run();
        passive_worker_unbind_specs::run();
        supervised_fault_chain_specs::run();
        vspace_binding_specs::run();
        yield_to_specs::run();
        priority_requeue_specs::run();
        tcb_read_debug_state_reports_scheduler_and_reply_binding();
        reply_delete_clears_receiver_call_state();
        reply_alias_move_and_delete_preserve_unrelated_call();
        tcb_write_registers_resume_cancels_reply_wait();
        tcb_set_space_and_bind_notification();
        tcb_set_space_pml4_pins_cr3();
        tcb_configure_one_shot_setup();
        asid_specs::run();
        #[cfg(target_arch = "x86_64")]
        tcb_capability_specs::run();
        sched_context_bind_unbind();
        sched_context_consumed_and_runtime_reports();
        sched_control_configure_sets_period_budget();
        sched_control_reads_processor_time();
        unsupported_label_returns_illegal();
        unsafe { drop((&mut *(&raw mut INVOKER_CAP_OWNERS)).take()); }
        arch::log("Invocation tests completed\n");
    }

    static mut INVOKER_CAP_OWNERS: Option<crate::asid::spec::RootOwners> = None;

    unsafe fn bind_invoker_cap(s: &mut KernelState, id: TcbId, slot: crate::cte::TcbSlot, cap: Cap, data: u64) {
        let owners = (&mut *(&raw mut INVOKER_CAP_OWNERS)).as_mut().expect("invocation fixture owners");
        let source = owners.cap_source_in(s, cap);
        derive_tcb_cap(s, id, slot, Some(source), data).expect("fixture capability derivation");
    }

    static mut POOL_EXHAUSTION_SCRATCH: [u16; crate::kernel::MAX_DYNAMIC_CNODES] =
        [0; crate::kernel::MAX_DYNAMIC_CNODES];

    #[inline]
    fn spec_ram_paddr(paddr: u64) -> u64 {
        #[cfg(target_arch = "x86_64")]
        return paddr;
        #[cfg(target_arch = "aarch64")]
        return paddr + 0x4000_0000;
    }

    fn pooled_available(object_type: ObjectType) -> usize {
        unsafe {
            let s = KERNEL.get();
            match object_type {
                ObjectType::Tcb => s.scheduler.available_cap_tcbs(),
                ObjectType::Endpoint => s.available_endpoints(),
                ObjectType::Notification => s.available_notifications(),
                ObjectType::CapTable => s.available_dynamic_cnodes(),
                ObjectType::SchedContext => s.available_sched_contexts(),
                ObjectType::Reply => s.available_replies(),
                _ => unreachable!("non-pooled Retype object"),
            }
        }
    }

    unsafe fn pooled_alloc_one(object_type: ObjectType, ordinal: usize) -> Option<u16> {
        let s = KERNEL.get();
        match object_type {
            ObjectType::Tcb => {
                let mut thread = crate::tcb::Tcb::default();
                thread.state = crate::tcb::ThreadStateType::Inactive;
                s.scheduler.try_admit_cap(thread).map(|id| id.0)
            }
            ObjectType::Endpoint => s.alloc_endpoint().map(|i| i as u16),
            ObjectType::Notification => s.alloc_notification().map(|i| i as u16),
            ObjectType::CapTable => {
                let paddr = spec_ram_paddr(0x1800_0000 + (ordinal as u64) * 64);
                let backing = crate::arch::phys_to_virt(paddr) as *mut u8;
                core::ptr::write_bytes(backing, 0, 64);
                s.alloc_dynamic_cnode(paddr, 1)
                    .map(|i| u16::try_from(i).expect("CNode identity fits scratch"))
            }
            ObjectType::SchedContext => s.alloc_sched_context().map(|i| i as u16),
            ObjectType::Reply => s.alloc_reply().map(|i| i as u16),
            _ => unreachable!("non-pooled Retype object"),
        }
    }

    unsafe fn pooled_free_one(object_type: ObjectType, identity: u16) {
        let s = KERNEL.get();
        match object_type {
            ObjectType::Tcb => teardown_thread_in(s, TcbId(identity)),
            ObjectType::Endpoint => s.free_endpoint(identity as usize),
            ObjectType::Notification => s.free_notification(identity as usize),
            ObjectType::CapTable => s.free_dynamic_cnode(identity as usize),
            ObjectType::SchedContext => s.free_sched_context(identity as usize),
            ObjectType::Reply => s.free_reply(identity as usize),
            _ => unreachable!("non-pooled Retype object"),
        }
    }

    fn assert_pooled_retype_capacity(object_type: ObjectType, size_bits: u32, base: u64) {
        let invoker = setup_invoker(0);
        let base = spec_ram_paddr(base);
        let source = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(base),
            block_bits: 16,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&source);
        }

        let baseline = pooled_available(object_type);
        assert!(
            baseline >= 2,
            "pooled-object spec needs two free identities"
        );
        let scratch = unsafe { &mut *core::ptr::addr_of_mut!(POOL_EXHAUSTION_SCRATCH) };
        let mut owned = 0usize;
        while let Some(identity) = unsafe { pooled_alloc_one(object_type, owned) } {
            scratch[owned] = identity;
            owned += 1;
        }
        assert_eq!(owned, baseline);
        assert_eq!(pooled_available(object_type), 0);

        let mut args = SyscallArgs {
            a0: 0,
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: object_type.to_word(),
            a3: (u64::from(size_bits) << 32) | 1,
            a4: 4,
            ..Default::default()
        };
        let failed = decode_invocation(source, &args, invoker);
        assert!(matches!(
            failed,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_NotEnoughMemory
            }))
        ));
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.cnodes[0].0[0].cap(), source);
            assert_eq!(s.cnodes[0].0[0].child_count(), 0);
            for slot in 4..6 {
                assert!(s.cnodes[0].0[slot].cap().is_null());
                assert_eq!(s.cnodes[0].0[slot].parent(), None);
                assert_eq!(s.cnodes[0].0[slot].child_count(), 0);
                assert_eq!(s.cnodes[0].0[slot].revoke_epoch(), 0);
            }
        }

        owned -= 1;
        unsafe { pooled_free_one(object_type, scratch[owned]) };
        assert_eq!(pooled_available(object_type), 1);
        args.a3 = (u64::from(size_bits) << 32) | 2;
        let partial = decode_invocation(source, &args, invoker);
        assert!(matches!(
            partial,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_NotEnoughMemory
            }))
        ));
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.cnodes[0].0[0].cap(), source);
            assert_eq!(s.cnodes[0].0[0].child_count(), 0);
            assert!(s.cnodes[0].0[4].cap().is_null());
            assert!(s.cnodes[0].0[5].cap().is_null());
        }
        assert_eq!(pooled_available(object_type), 1);

        owned -= 1;
        unsafe { pooled_free_one(object_type, scratch[owned]) };
        assert_eq!(pooled_available(object_type), 2);
        decode_invocation(source, &args, invoker).expect("exact pool capacity Retype");
        assert_eq!(pooled_available(object_type), 0);
        unsafe {
            let s = KERNEL.get();
            assert!(!s.cnodes[0].0[4].cap().is_null());
            assert!(!s.cnodes[0].0[5].cap().is_null());
            assert_eq!(
                s.cnodes[0].0[4].parent(),
                Some(crate::cte::MdbId::pack(0, 0))
            );
            assert_eq!(
                s.cnodes[0].0[5].parent(),
                Some(crate::cte::MdbId::pack(0, 0))
            );
            assert_eq!(s.cnodes[0].0[0].child_count(), 2);
        }

        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        for slot in 4..6 {
            let delete = SyscallArgs {
                a1: (InvocationLabel::CNodeDelete as u64) << 12,
                a2: slot,
                ..Default::default()
            };
            decode_invocation(root, &delete, invoker).expect("delete exact-fit pooled object");
        }
        assert_eq!(pooled_available(object_type), 2);

        for &identity in &scratch[..owned] {
            unsafe { pooled_free_one(object_type, identity) };
        }
        assert_eq!(pooled_available(object_type), baseline);
        teardown_invoker(invoker);
    }

    #[inline(never)]
    fn pooled_retype_capacity_is_atomic() {
        let cases = [
            (ObjectType::Tcb, 0, 0x0400_0000),
            (ObjectType::Endpoint, 0, 0x0401_0000),
            (ObjectType::Notification, 0, 0x0402_0000),
            (ObjectType::CapTable, 1, 0x0403_0000),
            (
                ObjectType::SchedContext,
                crate::object_type::MIN_SCHED_CONTEXT_BITS,
                0x0404_0000,
            ),
            (ObjectType::Reply, 0, 0x0405_0000),
        ];
        for (object_type, size_bits, base) in cases {
            assert_pooled_retype_capacity(object_type, size_bits, base);
        }
        arch::log("  \u{2713} pooled Untyped::Retype capacity failures are atomic\n");
    }


    /// Phase 30 — every cap retyped from an Untyped should record
    /// that Untyped's CTE as its MDB parent.
    #[inline(never)]
    fn mdb_records_retype_parent_link() {
        let invoker = setup_invoker(0);
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(0x0080_0000),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&ut_cap);
        }
        // Retype 3 endpoints into slots 4..6.
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: crate::object_type::ObjectType::Endpoint.to_word(),
            a3: 3,
            a4: 4,
            ..Default::default()
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype");

        unsafe {
            let s = KERNEL.get();
            let expected = crate::cte::MdbId::pack(0, 0);
            for i in 4..7 {
                let p = s.cnodes[0].0[i].parent();
                assert_eq!(p, Some(expected), "slot {i}'s MDB parent should be (0, 0)");
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Untyped::Retype records each child's MDB parent\n");
    }

    /// Phase 30 — Revoke walks the derivation graph transitively.
    /// Retype an Untyped → 1 endpoint, Copy that endpoint into a
    /// new slot, then revoke the Untyped. Both the original AND
    /// the copy must be cleared.
    #[inline(never)]
    fn mdb_revoke_walks_grandchildren() {
        let invoker = setup_invoker(0);
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(0x0090_0000),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&ut_cap);
        }
        // Retype Endpoint at slot 4.
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: crate::object_type::ObjectType::Endpoint.to_word(),
            a3: 1,
            a4: 4,
            ..Default::default()
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype");

        // Copy the endpoint at slot 4 → slot 5.
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeCopy as u64) << 12,
            a2: 5,
            a3: 4,
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("copy");
        unsafe {
            let s = KERNEL.get();
            let original = crate::cte::MdbId::pack(0, 4);
            assert_eq!(
                s.cnodes[0].0[5].parent(),
                Some(original),
                "copy's MDB parent should be the original at slot 4"
            );
        }

        // Revoke the Untyped at slot 0 — should walk transitively
        // and clear both slot 4 (direct child) and slot 5 (grandchild
        // via Copy).
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeRevoke as u64) << 12,
            a2: 0,
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("revoke");
        unsafe {
            let s = KERNEL.get();
            assert!(
                matches!(s.cnodes[0].0[0].cap(), Cap::Untyped { .. }),
                "source Untyped should remain after revoke"
            );
            assert!(
                s.cnodes[0].0[4].cap().is_null(),
                "direct child should be revoked"
            );
            assert!(
                s.cnodes[0].0[5].cap().is_null(),
                "grandchild via Copy should be revoked transitively"
            );
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Revoke walks derivation graph transitively (MDB)\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn paging_unmap_requires_exact_physical_identity() {
        #[repr(C, align(4096))]
        struct Table([u64; 512]);

        static mut PML4: Table = Table([0; 512]);
        static mut PDPT: Table = Table([0; 512]);
        static mut PD: Table = Table([0; 512]);
        static mut PT: Table = Table([0; 512]);

        use crate::arch::x86_64::paging::{
            kernel_virt_to_phys, PTE_PRESENT, PTE_PS, PTE_RW, PTE_USER,
        };
        use crate::arch::x86_64::usermode::{
            unmap_user_1g_in_pml4, unmap_user_2m_in_pml4, unmap_user_4k_in_pml4,
            unmap_user_table_in_paddr,
        };

        unsafe {
            let pml4 = core::ptr::addr_of_mut!(PML4) as *mut u64;
            let pdpt = core::ptr::addr_of_mut!(PDPT) as *mut u64;
            let pd = core::ptr::addr_of_mut!(PD) as *mut u64;
            let pt = core::ptr::addr_of_mut!(PT) as *mut u64;
            core::ptr::write_bytes(pml4, 0, 512);
            core::ptr::write_bytes(pdpt, 0, 512);
            core::ptr::write_bytes(pd, 0, 512);
            core::ptr::write_bytes(pt, 0, 512);

            let pml4_paddr = kernel_virt_to_phys(pml4 as u64);
            let pdpt_paddr = kernel_virt_to_phys(pdpt as u64);
            let pd_paddr = kernel_virt_to_phys(pd as u64);
            let pt_paddr = kernel_virt_to_phys(pt as u64);
            let flags = PTE_PRESENT | PTE_RW | PTE_USER;
            let vaddr = 0x0000_0080_4020_1000u64;
            let pml4_i = ((vaddr >> 39) & 0x1ff) as usize;
            let pdpt_i = ((vaddr >> 30) & 0x1ff) as usize;
            let pd_i = ((vaddr >> 21) & 0x1ff) as usize;
            let pt_i = ((vaddr >> 12) & 0x1ff) as usize;

            core::ptr::write_volatile(pml4.add(pml4_i), pdpt_paddr | flags);
            core::ptr::write_volatile(pdpt.add(pdpt_i), pd_paddr | flags);
            core::ptr::write_volatile(pd.add(pd_i), pt_paddr | flags);

            assert!(!unmap_user_table_in_paddr(
                pml4_paddr,
                1,
                vaddr,
                pt_paddr + 0x1000,
            ));
            assert_eq!(
                core::ptr::read_volatile(pd.add(pd_i)) & 0x000F_FFFF_FFFF_F000,
                pt_paddr,
            );
            assert!(unmap_user_table_in_paddr(pml4_paddr, 1, vaddr, pt_paddr,));

            core::ptr::write_volatile(pdpt.add(pdpt_i), pd_paddr | flags);
            assert!(!unmap_user_table_in_paddr(
                pml4_paddr,
                2,
                vaddr,
                pd_paddr + 0x1000,
            ));
            assert!(unmap_user_table_in_paddr(pml4_paddr, 2, vaddr, pd_paddr,));

            core::ptr::write_volatile(pml4.add(pml4_i), pdpt_paddr | flags);
            assert!(!unmap_user_table_in_paddr(
                pml4_paddr,
                3,
                vaddr,
                pdpt_paddr + 0x1000,
            ));
            assert!(unmap_user_table_in_paddr(pml4_paddr, 3, vaddr, pdpt_paddr,));

            core::ptr::write_volatile(pml4.add(pml4_i), pdpt_paddr | flags);
            core::ptr::write_volatile(pdpt.add(pdpt_i), pd_paddr | flags);
            core::ptr::write_volatile(pd.add(pd_i), pt_paddr | flags);
            let frame_4k = 0x0000_0000_0400_0000u64;
            core::ptr::write_volatile(pt.add(pt_i), frame_4k | flags);
            assert!(!unmap_user_4k_in_pml4(pml4_paddr, vaddr, frame_4k + 0x1000));
            assert!(unmap_user_4k_in_pml4(pml4_paddr, vaddr, frame_4k));

            let frame_2m = 0x0000_0000_0800_0000u64;
            core::ptr::write_volatile(pd.add(pd_i), frame_2m | flags | PTE_PS);
            assert!(!unmap_user_2m_in_pml4(
                pml4_paddr,
                vaddr,
                frame_2m + 0x20_0000
            ));
            assert!(unmap_user_2m_in_pml4(pml4_paddr, vaddr, frame_2m));

            let frame_1g = 0x0000_0000_4000_0000u64;
            core::ptr::write_volatile(pdpt.add(pdpt_i), frame_1g | flags | PTE_PS);
            assert!(!unmap_user_1g_in_pml4(
                pml4_paddr,
                vaddr,
                frame_1g + 0x4000_0000
            ));
            assert!(unmap_user_1g_in_pml4(pml4_paddr, vaddr, frame_1g));
        }

        arch::log("  ✓ paging unmap requires exact physical identity at every level\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn high_alias_leaf_map_unmap() {
        use crate::arch::x86_64::{usermode, vspace};
        use crate::cap::{FrameRights, FrameSize};
        #[repr(C, align(4096))]
        struct Table([u64; 512]);
        static mut PML4: Table = Table([0; 512]);
        static mut PDPT: Table = Table([0; 512]);
        static mut PD: Table = Table([0; 512]);
        static mut PT: Table = Table([0; 512]);
        unsafe {
            use crate::arch::x86_64::paging::{kernel_virt_to_phys, PTE_PRESENT, PTE_RW, PTE_USER};
            let pml4 = core::ptr::addr_of_mut!(PML4) as *mut u64;
            let pdpt = core::ptr::addr_of_mut!(PDPT) as *mut u64;
            let pd = core::ptr::addr_of_mut!(PD) as *mut u64;
            let pt = core::ptr::addr_of_mut!(PT) as *mut u64;
            core::ptr::write_bytes(pml4, 0, 512);
            core::ptr::write_bytes(pdpt, 0, 512);
            core::ptr::write_bytes(pd, 0, 512);
            core::ptr::write_bytes(pt, 0, 512);
            let vaddr = vspace::KUSER_SHARED_DATA_VADDR;
            let indices = vspace::decompose_vaddr(vaddr);
            let flags = PTE_PRESENT | PTE_RW | PTE_USER;
            core::ptr::write_volatile(pml4.add(indices.pml4 as usize),
                kernel_virt_to_phys(pdpt as u64) | flags);
            core::ptr::write_volatile(pdpt.add(indices.pdpt as usize),
                kernel_virt_to_phys(pd as u64) | flags);
            core::ptr::write_volatile(pd.add(indices.pd as usize),
                kernel_virt_to_phys(pt as u64) | flags);
            let root = kernel_virt_to_phys(pml4 as u64);
            let frame = 0x4000u64;
            let attrs = vspace::FrameMappingAttributes::compressed(0b110);
            assert_eq!(usermode::map_user_frame_in_pml4(root, vaddr, frame,
                FrameSize::Small, FrameRights::ReadOnly, attrs),
                Ok(usermode::FrameMappingMutation::InsertedAbsent));
            assert_eq!(usermode::map_user_frame_in_pml4(root, vaddr, frame,
                FrameSize::Small, FrameRights::ReadOnly, attrs),
                Ok(usermode::FrameMappingMutation::ReplacedPresent));
            let leaf = core::ptr::read_volatile(pt.add(indices.pt as usize));
            assert_eq!(leaf & PTE_PRESENT, PTE_PRESENT);
            assert_eq!(leaf & PTE_RW, 0);
            assert_ne!(leaf & PTE_USER, 0);
            assert_ne!(leaf & (1u64 << 63), 0);
            assert_eq!(usermode::map_user_frame_in_pml4(root, vaddr, frame,
                FrameSize::Small, FrameRights::ReadWrite, attrs),
                Ok(usermode::FrameMappingMutation::ReplacedPresent));
            let writable = core::ptr::read_volatile(pt.add(indices.pt as usize));
            assert_ne!(writable & PTE_RW, 0);
            assert_ne!(writable & PTE_USER, 0);
            assert_ne!(writable & (1u64 << 63), 0);
            assert!(!usermode::unmap_user_4k_in_pml4(root, vaddr, frame + 0x1000));
            assert!(usermode::unmap_user_4k_in_pml4(root, vaddr, frame));
            assert_eq!(core::ptr::read_volatile(pt.add(indices.pt as usize)), 0);
        }
        arch::log("  KUSER high alias maps UserRO/UserRW+NX and unmaps by exact frame identity\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn frame_maps_reject_non_user_extents() {
        use crate::cap::{FrameMapType, FrameRights, FrameSize, FrameStorage, PAddr, Pml4Storage};
        let invoker = setup_invoker(0);
        let vspace = Cap::PML4 {
            ptr: PPtr::<Pml4Storage>::new(0x4000).unwrap(),
            mapped: true,
            asid: 7,
        };
        unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&vspace); }
        for size in [FrameSize::Small, FrameSize::Large, FrameSize::Huge] {
            let bits = match size {
                FrameSize::Small => 12,
                FrameSize::Large => 21,
                FrameSize::Huge => 30,
            };
            for address in [0x0000_8000_0000_0000u64, 0x0001_0000_0000_0000,
                0xffff_8000_0000_0000, 0xffff_ffff_c000_0000,
                (1u64 << 47) - (1u64 << bits)] {
                for mapped in [None, Some(address)] {
                    let frame = Cap::Frame {
                        ptr: PAddr::<FrameStorage>::new(0x4000_0000),
                        size,
                        rights: FrameRights::ReadWrite,
                        mapped,
                        asid: if mapped.is_some() { 7 } else { 0 },
                        is_device: false,
                        map_type: FrameMapType::VSpace,
                    };
                    for format in 0..3 {
                        unsafe {
                            let s = KERNEL.get();
                            s.cnodes[0].0[1].set_cap(&frame);
                            let tcb = s.scheduler.slab.get_mut(invoker);
                            tcb.pending_extra_caps_count = if format == 2 { 1 } else { 0 };
                            tcb.pending_extra_caps[0] = vspace;
                        }
                        // CTE packing canonicalizes the mapped-address field; compare and invoke
                        // the actual stored capability, not an unrepresentable test description.
                        let retained_frame = unsafe { KERNEL.get().cnodes[0].0[1].cap() };
                        let retained_vspace = unsafe { KERNEL.get().cnodes[0].0[3].cap() };
                        let args = SyscallArgs {
                            a0: 1,
                            a1: ((InvocationLabel::X86PageMap as u64) << 12)
                                | if format == 2 { (1 << 7) | 3 } else { 3 },
                            a2: address,
                            a3: FrameRights::ReadWrite.to_word(),
                            a4: if format == 1 { 3 } else { 0 },
                            ..Default::default()
                        };
                        assert_eq!(decode_invocation(retained_frame, &args, invoker),
                            Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_InvalidArgument))));
                        unsafe {
                            assert_eq!(KERNEL.get().cnodes[0].0[1].cap(), retained_frame);
                            assert_eq!(KERNEL.get().cnodes[0].0[3].cap(), retained_vspace);
                        }
                        let unaligned = SyscallArgs { a2: address + 1, ..args };
                        assert_eq!(decode_invocation(retained_frame, &unaligned, invoker),
                            Err(KException::SyscallError(SyscallError::new(
                                seL4_Error::seL4_AlignmentError))));
                        unsafe {
                            assert_eq!(KERNEL.get().cnodes[0].0[1].cap(), retained_frame);
                            assert_eq!(KERNEL.get().cnodes[0].0[3].cap(), retained_vspace);
                        }
                    }
                }
            }
        }
        teardown_invoker(invoker);
        arch::log("  frame map rejects non-user extents before mapping or same-VA replay\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn paging_maps_reject_non_user_extents() {
        use crate::cap::{PageTableStorage, PageDirectoryStorage, PdptStorage, Pml4Storage};
        let invoker = setup_invoker(0);
        let vspace = Cap::PML4 {
            ptr: PPtr::<Pml4Storage>::new(0x4000).unwrap(),
            mapped: true,
            asid: 7,
        };
        unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&vspace); }
        let tables = [
            (Cap::PageTable { ptr: PPtr::<PageTableStorage>::new(0x1000).unwrap(),
                mapped: None, asid: 0 }, InvocationLabel::X86PageTableMap),
            (Cap::PageDirectory { ptr: PPtr::<PageDirectoryStorage>::new(0x2000).unwrap(),
                mapped: None, asid: 0 }, InvocationLabel::X86PageDirectoryMap),
            (Cap::Pdpt { ptr: PPtr::<PdptStorage>::new(0x3000).unwrap(),
                mapped: None, asid: 0 }, InvocationLabel::X86PDPTMap),
        ];
        for (table, label) in tables {
            for address in [0x0000_8000_0000_0000u64, 0x0001_0000_0000_0000,
                0xffff_8000_0000_0000, 0xffff_ffff_ffff_f000] {
                for format in 0..3 {
                    unsafe {
                        let s = KERNEL.get();
                        s.cnodes[0].0[1].set_cap(&table);
                        let tcb = s.scheduler.slab.get_mut(invoker);
                        tcb.pending_extra_caps_count = if format == 2 { 1 } else { 0 };
                        tcb.pending_extra_caps[0] = vspace;
                    }
                    let args = SyscallArgs {
                        a0: 1,
                        a1: ((label as u64) << 12)
                            | if format == 2 { (1 << 7) | 2 } else { 2 },
                        a2: address,
                        a3: if format == 1 { 3 } else { 0 },
                        ..Default::default()
                    };
                    assert_eq!(decode_invocation(table, &args, invoker),
                        Err(KException::SyscallError(SyscallError::new(
                            seL4_Error::seL4_InvalidArgument))));
                    unsafe {
                        assert_eq!(KERNEL.get().cnodes[0].0[1].cap(), table);
                        assert_eq!(KERNEL.get().cnodes[0].0[3].cap(), vspace);
                    }
                    let unaligned = SyscallArgs { a2: address + 1, ..args };
                    assert_eq!(decode_invocation(table, &unaligned, invoker),
                        Err(KException::SyscallError(SyscallError::new(
                            if format == 2 { seL4_Error::seL4_InvalidArgument }
                            else { seL4_Error::seL4_AlignmentError }))));
                }
            }
            // A page-aligned address need not be aligned to the table span. These valid
            // containers pass the range guard and reach explicit VSpace-cap validation.
            unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&Cap::Null); }
            for address in [(129u64 << 39) + 0x1000, (1u64 << 47) - 0x1000] {
                let args = SyscallArgs {
                    a0: 1,
                    a1: ((label as u64) << 12) | 2,
                    a2: address,
                    a3: 3,
                    ..Default::default()
                };
                assert_eq!(decode_invocation(table, &args, invoker),
                    Err(KException::SyscallError(SyscallError::new(
                        seL4_Error::seL4_InvalidCapability))));
            }
            unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&vspace); }
        }
        teardown_invoker(invoker);
        arch::log("  PT/PD/PDPT map rejects non-user containers before table access\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn page_table_invocation_tracks_asid_and_detaches_hardware() {
        #[repr(C, align(4096))]
        struct Table([u64; 512]);

        static mut PML4: Table = Table([0; 512]);
        static mut PDPT: Table = Table([0; 512]);
        static mut PD: Table = Table([0; 512]);
        static mut PT: Table = Table([0; 512]);

        use crate::arch::x86_64::paging::{kernel_virt_to_phys, PTE_PRESENT, PTE_RW, PTE_USER};
        use crate::cap::PageTableStorage;

        const ASID: u16 = 4095;
        let invoker = setup_invoker(0);
        unsafe {
            let pml4 = core::ptr::addr_of_mut!(PML4) as *mut u64;
            let pdpt = core::ptr::addr_of_mut!(PDPT) as *mut u64;
            let pd = core::ptr::addr_of_mut!(PD) as *mut u64;
            let pt = core::ptr::addr_of_mut!(PT) as *mut u64;
            core::ptr::write_bytes(pml4, 0, 512);
            core::ptr::write_bytes(pdpt, 0, 512);
            core::ptr::write_bytes(pd, 0, 512);
            core::ptr::write_bytes(pt, 0, 512);

            let pml4_paddr = kernel_virt_to_phys(pml4 as u64);
            let pdpt_paddr = kernel_virt_to_phys(pdpt as u64);
            let pd_paddr = kernel_virt_to_phys(pd as u64);
            let pt_paddr = kernel_virt_to_phys(pt as u64);
            let flags = PTE_PRESENT | PTE_RW | PTE_USER;
            let vaddr = 0x0000_0090_4040_0000u64;
            let pml4_i = ((vaddr >> 39) & 0x1ff) as usize;
            let pdpt_i = ((vaddr >> 30) & 0x1ff) as usize;
            let pd_i = ((vaddr >> 21) & 0x1ff) as usize;
            core::ptr::write_volatile(pml4.add(pml4_i), pdpt_paddr | flags);
            core::ptr::write_volatile(pdpt.add(pdpt_i), pd_paddr | flags);

            let pt_cap = Cap::PageTable {
                ptr: PPtr::<PageTableStorage>::new(pt_paddr).unwrap(),
                mapped: None,
                asid: 0,
            };
            mapping_catalog_specs::root(ASID, pml4_paddr, 3);
            KERNEL.get().cnodes[0].0[2].set_cap(&pt_cap);

            let map_args = SyscallArgs {
                a0: 2,
                a1: (InvocationLabel::X86PageTableMap as u64) << 12,
                a2: vaddr,
                a3: 3,
                ..Default::default()
            };
            decode_invocation(pt_cap, &map_args, invoker).expect("explicit PT map");
            assert_eq!(
                core::ptr::read_volatile(pd.add(pd_i)) & 0x000F_FFFF_FFFF_F000,
                pt_paddr,
            );
            let mapped_cap = KERNEL.get().cnodes[0].0[2].cap();
            assert!(matches!(
                mapped_cap,
                Cap::PageTable {
                    mapped: Some(v),
                    asid: ASID,
                    ..
                } if v == vaddr
            ));

            let root = KERNEL.get().scheduler.slab.get(invoker).cspace_root();
            let copy_args = SyscallArgs {
                a1: (InvocationLabel::CNodeCopy as u64) << 12,
                a2: 4,
                a3: 2,
                ..Default::default()
            };
            decode_invocation(root, &copy_args, invoker).expect("copy mapped PT cap");
            assert_eq!(KERNEL.get().cnodes[0].0[4].cap(), mapped_cap);

            let mut unmap_args = SyscallArgs {
                a0: 2,
                a1: (InvocationLabel::X86PageTableUnmap as u64) << 12,
                ..Default::default()
            };
            assert!(matches!(
                decode_invocation(mapped_cap, &unmap_args, invoker),
                Err(KException::SyscallError(SyscallError {
                    code: seL4_Error::seL4_RevokeFirst,
                }))
            ));
            let delete_args = SyscallArgs {
                a1: (InvocationLabel::CNodeDelete as u64) << 12,
                a2: 2,
                ..Default::default()
            };
            decode_invocation(root, &delete_args, invoker).expect("delete non-final PT alias");
            assert_eq!(
                core::ptr::read_volatile(pd.add(pd_i)) & 0x000F_FFFF_FFFF_F000,
                pt_paddr,
            );

            unmap_args.a0 = 4;
            decode_invocation(mapped_cap, &unmap_args, invoker).expect("unmap final PT alias");
            assert_eq!(core::ptr::read_volatile(pd.add(pd_i)), 0);
            assert!(matches!(
                KERNEL.get().cnodes[0].0[4].cap(),
                Cap::PageTable {
                    mapped: None,
                    asid: 0,
                    ..
                }
            ));

            let mut unmapped_copy_args = copy_args;
            unmapped_copy_args.a2 = 5;
            unmapped_copy_args.a3 = 4;
            assert!(matches!(
                decode_invocation(root, &unmapped_copy_args, invoker),
                Err(KException::SyscallError(SyscallError {
                    code: seL4_Error::seL4_IllegalOperation,
                }))
            ));

            let mut remap_args = map_args;
            remap_args.a0 = 4;
            let unmapped_cap = KERNEL.get().cnodes[0].0[4].cap();
            decode_invocation(unmapped_cap, &remap_args, invoker).expect("remap final PT cap");
            let remapped_cap = KERNEL.get().cnodes[0].0[4].cap();
            core::ptr::write_volatile(pd.add(pd_i), (pt_paddr + 0x1000) | flags);
            decode_invocation(remapped_cap, &unmap_args, invoker)
                .expect("stale parent edge does not block explicit PT unmap");
            assert_eq!(
                core::ptr::read_volatile(pd.add(pd_i)) & 0x000F_FFFF_FFFF_F000,
                pt_paddr + 0x1000,
            );
            assert!(matches!(
                KERNEL.get().cnodes[0].0[4].cap(),
                Cap::PageTable {
                    mapped: None,
                    asid: 0,
                    ..
                }
            ));
            core::ptr::write_volatile(pd.add(pd_i), 0);

            mapping_catalog_specs::withdraw_pool();
        }
        teardown_invoker(invoker);
        arch::log("  ✓ PageTable Map/Unmap persists ASID and detaches hardware\n");
    }

    /// Build a fresh state for one test: invoker TCB id, and a
    /// CNode page wired up with the caps we want.
    fn setup_invoker(cnode_idx: usize) -> TcbId {
        unsafe {
            let s = KERNEL.get();
            let mut t = crate::tcb::Tcb::default();
            t.priority = 50;
            t.state = crate::tcb::ThreadStateType::Running;
            let cspace = Cap::CNode {
                ptr: KernelState::cnode_ptr(cnode_idx),
                radix: 5,
                guard_size: 59,
                guard: 0,
            };
            // Retire previous fixture ownership before reusing any source-slot identity.
            for slot in 0..s.cnodes[cnode_idx].0.len() {
                delete_cap_slot(s, crate::cte::MdbId::pack(cnode_idx as u32, slot as u32))
                    .expect("previous fixture capabilities are finalizable");
            }
            let id = s.scheduler.admit(t);
            bind_invoker_cap(s, id, crate::cte::TcbSlot::CSpace, cspace, 0);
            id
        }
    }

    fn teardown_invoker(id: TcbId) {
        unsafe {
            let s = KERNEL.get();
            teardown_thread_in(s, id);
        }
    }

    fn teardown_thread_in(s: &mut KernelState, id: TcbId) {
        let mut cursor = crate::kernel::CteCursor::new();
        while let Some(slot) = cursor.next(s) {
            if matches!(s.cte(slot).map(Cte::cap), Some(Cap::Thread { tcb }) if tcb.addr() == id.0 as u64) {
                unsafe { delete_cap_slot(s, slot).expect("fixture Thread cap deletion"); }
            }
        }
        if s.scheduler.slab.try_get(id).is_some() {
            unsafe { retire_tcb(s, id); }
        }
    }

    #[inline(never)]
    fn untyped_retype_via_invocation() {
        let invoker = setup_invoker(0);
        // Plant an Untyped cap of size 16 KiB at slot 0.
        let untyped_base = 0x0010_0000u64;
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(untyped_base),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[0].set_cap(&ut_cap);
        }

        // Invoke UntypedRetype to make 4 endpoints in slots 4..7.
        // ABI:
        //   a2 = ObjectType::Endpoint = 2
        //   a3 = (size_bits << 32) | num_objects = (0 << 32) | 4 = 4
        //   a4 = dest_offset = 4
        let args = SyscallArgs {
            a0: 0, // unused at this layer
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: ObjectType::Endpoint.to_word(),
            a3: 4,
            a4: 4,
            a5: 0,
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype ok");

        // Slots 4..7 each hold an Endpoint cap. Phase 29h's pool
        // remap made `ptr.addr()` an index-into-`endpoints[]+1` (so
        // `decode_endpoint` can route to the kernel pool); we just
        // verify each slot is a non-null Endpoint with a unique
        // pool index.
        unsafe {
            let s = KERNEL.get();
            let mut seen_indices = [false; crate::kernel::MAX_ENDPOINTS];
            for i in 4..8 {
                match s.cnodes[0].0[i].cap() {
                    Cap::Endpoint { ptr, .. } => {
                        let idx = (ptr.addr() - 1) as usize;
                        assert!(
                            idx < crate::kernel::MAX_ENDPOINTS,
                            "ep index out of range: {}",
                            idx
                        );
                        assert!(!seen_indices[idx], "duplicate ep index");
                        seen_indices[idx] = true;
                    }
                    other => panic!("expected endpoint at {i}, got {:?}", other),
                }
            }
            // The Untyped's free_index advanced (4 endpoints × 16 bytes).
            match s.cnodes[0].0[0].cap() {
                Cap::Untyped { free_index, .. } => assert_eq!(free_index, 64),
                other => panic!("expected updated untyped, got {:?}", other),
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Untyped::Retype invocation creates child caps\n");
    }

    /// Phase 43 — sel4test driver issues `seL4_Untyped_Retype` via
    /// libsel4's upstream ABI:
    ///   msginfo: label=UntypedRetype, extra_caps=1, length=6
    ///   mr0=type, mr1=size_bits, mr2=node_index, mr3=node_depth
    ///   IPC buf [4]=node_offset, [5]=num_objects
    ///   extraCaps[0]=root (dest CNode)
    /// We were silently failing to land the emitted cap at far slot
    /// indices for some test sequences. Reproduce the exact path here
    /// so any regression shows up in the kernel-spec phase rather than
    /// downstream as `_utspace_split_alloc: Failed to retype untyped`.
    #[inline(never)]
    fn untyped_retype_upstream_abi_far_offset() {
        let invoker = setup_invoker(0);
        // Override the invoker's CSpace cap to advertise the full
        // CNODE_RADIX so the retype can place a child at a "far"
        // slot index (>= 32). setup_invoker uses radix=5 by default
        // for legacy microtest specs.
        unsafe {
            let s = KERNEL.get();
            let cnode_ptr = KernelState::cnode_ptr(0);
            let cspace = Cap::CNode {
                ptr: cnode_ptr,
                radix: crate::kernel::CNODE_RADIX,
                guard_size: 64 - crate::kernel::CNODE_RADIX,
                guard: 0,
            };
            bind_invoker_cap(s, invoker, crate::cte::TcbSlot::CSpace, cspace, 0);
        }
        let untyped_base = 0x0090_0000u64;
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(untyped_base),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[0].set_cap(&ut_cap);
        }
        // Stage the upstream ABI on the invoker's TCB: msg_regs[4] =
        // node_offset, msg_regs[5] = num_objects, pending_extra_caps[0]
        // = root cap. Mirrors what `handle_send` would have populated
        // from the IPC buffer + caps_or_badges[].
        let root_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let target_slot = 0x57f;
        unsafe {
            let s = KERNEL.get();
            let t = s.scheduler.slab.get_mut(invoker);
            t.msg_regs[4] = target_slot;
            t.msg_regs[5] = 1;
            t.pending_extra_caps[0] = root_cap;
            t.pending_extra_caps_count = 1;
        }
        // Upstream ABI args:
        //   info.label = UntypedRetype, info.extra_caps = 1, length = 6
        //   a2 = type, a3 = size_bits, a4 = node_index, a5 = node_depth
        let info_word = ((InvocationLabel::UntypedRetype as u64) << 12)
            | (1u64 << 7)    // extra_caps = 1
            | 6u64; // length = 6
        let args = SyscallArgs {
            a0: 0,
            a1: info_word,
            a2: ObjectType::Endpoint.to_word(),
            a3: 0, // size_bits (unused for Endpoint)
            a4: 0, // node_index = 0 (root cap IS dest CNode)
            a5: 0, // node_depth = 0 (root cap directly)
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype far ok");

        // Verify cap landed at the FAR slot we requested, not somewhere
        // else.
        unsafe {
            let s = KERNEL.get();
            match s.cnodes[0].0[target_slot as usize].cap() {
                Cap::Endpoint { .. } => {}
                other => panic!(
                    "expected Endpoint at far slot 0x{:x}, got {:?}",
                    target_slot, other
                ),
            }
            // No collateral writes at slot 4 (the LEGACY-ABI default
            // dest_offset).
            assert!(
                s.cnodes[0].0[4].cap().is_null(),
                "slot 4 should remain Null when upstream ABI requests slot 0x{:x}",
                target_slot
            );
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Untyped::Retype upstream ABI lands at requested far slot\n");
    }

    /// Phase 43 — sel4test's basic_tear_down revokes each rootserver
    /// Untyped after every test. Verify revoke clears the proper
    /// descendant subtree and leaves UNRELATED slots alone, even
    /// when those slots are far from the source slot index.
    /// (DOMAINS0001 fails after 17 tests; if revoke is silently
    /// nulling slot 0x57f despite no derivation chain to it, this
    /// spec will catch it.)
    #[inline(never)]
    fn revoke_chain_clears_only_descendants() {
        let invoker = setup_invoker(0);
        // Override cspace_root with full radix so slots 100, 200, 0x57f
        // are reachable.
        unsafe {
            let s = KERNEL.get();
            let cnode_ptr = KernelState::cnode_ptr(0);
            let cspace = Cap::CNode {
                ptr: cnode_ptr,
                radix: crate::kernel::CNODE_RADIX,
                guard_size: 64 - crate::kernel::CNODE_RADIX,
                guard: 0,
            };
            bind_invoker_cap(s, invoker, crate::cte::TcbSlot::CSpace, cspace, 0);
        }
        let parent_ut = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(0x00A0_0000),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        // Plant an UNRELATED Untyped at slot 0x57f — must survive a
        // revoke of slot 0.
        let unrelated_ut = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(0x00B0_0000),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[0].set_cap(&parent_ut);
            s.cnodes[0].0[0x57f].set_cap(&unrelated_ut);
            // Default parent for the unrelated cap is None (sentinel).
            assert!(
                s.cnodes[0].0[0x57f].parent().is_none(),
                "fresh Cte::with_cap should have parent=None"
            );
        }
        // Retype parent into a sub-Untyped at slot 100, then sub into
        // an Endpoint at slot 200 (chained derivation). Both should
        // be revoked when we revoke slot 0; slot 0x57f must NOT be.
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        // Legacy ABI: a3 = (size_bits << 32) | num_objects.
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: ObjectType::Untyped.to_word(),
            a3: (8u64 << 32) | 1, // size_bits=8 (256B), num=1
            a4: 100,              // dest_offset
            ..Default::default()
        };
        decode_invocation(parent_ut, &args, invoker).expect("retype sub-ut");

        // Snapshot the sub-Untyped cap.
        let sub_ut = unsafe { KERNEL.get().cnodes[0].0[100].cap() };
        let args = SyscallArgs {
            a0: 100,
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: ObjectType::Endpoint.to_word(),
            a3: 1,
            a4: 200,
            ..Default::default()
        };
        decode_invocation(sub_ut, &args, invoker).expect("retype ep");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(
                s.cnodes[0].0[200].parent(),
                Some(crate::cte::MdbId::pack(0, 100))
            );
            assert!(matches!(
                s.cnodes[0].0[0].cap(),
                Cap::Untyped {
                    free_index: 256,
                    ..
                }
            ));
            assert!(matches!(
                s.cnodes[0].0[100].cap(),
                Cap::Untyped { free_index: 16, .. }
            ));
        }

        // Revoke the parent at slot 0.
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeRevoke as u64) << 12,
            a2: 0,
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("revoke parent");

        unsafe {
            let s = KERNEL.get();
            // Parent cap stays in slot 0 (revoke source is preserved).
            assert!(
                matches!(s.cnodes[0].0[0].cap(), Cap::Untyped { .. }),
                "revoke source slot 0 should keep its cap"
            );
            // Both descendants gone.
            assert!(
                s.cnodes[0].0[100].cap().is_null(),
                "sub-Untyped at 100 should be nulled"
            );
            assert!(
                s.cnodes[0].0[200].cap().is_null(),
                "Endpoint at 200 should be nulled"
            );
            // The unrelated Untyped MUST survive.
            match s.cnodes[0].0[0x57f].cap() {
                Cap::Untyped { ptr, .. } => assert_eq!(
                    ptr.addr(),
                    0x00B0_0000,
                    "unrelated Untyped at 0x57f must survive an unrelated revoke"
                ),
                other => panic!("unrelated cap at 0x57f got nulled by revoke: {:?}", other),
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Revoke walks only the actual descendant subtree\n");
    }

    /// Phase 43 — TRIVIAL0001 in sel4test allocates an endpoint,
    /// frees it, and repeats 100 times. vka_alloc retypes the untyped;
    /// vka_free cnode_deletes the endpoint cap. After enough cycles the
    /// untyped's free_index must roll back so the next retype has room.
    /// Verify the alloc/free/realloc loop completes without
    /// NotEnoughMemory by exercising the kernel-side path directly.
    #[inline(never)]
    fn repeated_alloc_free_reclaims_untyped() {
        let invoker = setup_invoker(0);
        // 16 KiB Untyped — only fits ~256 16-byte endpoints with no
        // reclaim. We'll do 500 cycles to force reclaim to actually
        // happen.
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(0x00C0_0000),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[0].set_cap(&ut_cap);
        }
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        for cycle in 0..500u32 {
            // Retype 1 endpoint at slot 4.
            let args = SyscallArgs {
                a1: (InvocationLabel::UntypedRetype as u64) << 12,
                a2: ObjectType::Endpoint.to_word(),
                a3: 1,
                a4: 4,
                ..Default::default()
            };
            let r = decode_invocation(ut_cap, &args, invoker);
            if r.is_err() {
                panic!(
                    "retype failed at cycle {} (free_index didn't reclaim?)",
                    cycle
                );
            }
            // Confirm cap landed.
            unsafe {
                let s = KERNEL.get();
                assert!(
                    matches!(s.cnodes[0].0[4].cap(), Cap::Endpoint { .. }),
                    "endpoint missing at cycle {}",
                    cycle
                );
            }
            // Mirror vka_free_object: revoke then delete. Some
            // vka implementations only call cnode_delete; others
            // do revoke + delete. Either should work.
            let rev_args = SyscallArgs {
                a1: (InvocationLabel::CNodeRevoke as u64) << 12,
                a2: 4,
                ..Default::default()
            };
            decode_invocation(cnode_cap, &rev_args, invoker).expect("revoke ok");
            let del_args = SyscallArgs {
                a1: (InvocationLabel::CNodeDelete as u64) << 12,
                a2: 4,
                ..Default::default()
            };
            decode_invocation(cnode_cap, &del_args, invoker).expect("delete ok");
            unsafe {
                let s = KERNEL.get();
                assert!(
                    s.cnodes[0].0[4].cap().is_null(),
                    "slot 4 should be empty at cycle {}",
                    cycle
                );
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ 500 alloc/free cycles reclaim untyped free_index\n");
    }

    #[inline(never)]
    fn cnode_copy_via_invocation() {
        let invoker = setup_invoker(0);
        unsafe {
            let s = KERNEL.get();
            // Plant an endpoint cap at slot 1.
            s.cnodes[0].0[1].set_cap(&Cap::Endpoint {
                ptr: PPtr::<EndpointObj>::new(0x123).unwrap(),
                badge: Badge(0xAA),
                rights: EndpointRights {
                    can_send: true,
                    can_receive: false,
                    can_grant: false,
                    can_grant_reply: false,
                },
            });
        }

        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeCopy as u64) << 12,
            a2: 2, // dest slot
            a3: 1, // src slot
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("copy ok");
        unsafe {
            let s = KERNEL.get();
            // Both slot 1 and slot 2 hold the same endpoint cap now.
            assert!(matches!(s.cnodes[0].0[1].cap(), Cap::Endpoint { .. }));
            assert!(matches!(s.cnodes[0].0[2].cap(), Cap::Endpoint { .. }));
        }
        teardown_invoker(invoker);
        arch::log("  ✓ CNode::Copy duplicates a cap to a new slot\n");
    }

    #[inline(never)]
    fn cnode_move_clears_source() {
        let invoker = setup_invoker(0);
        let parent = crate::cte::MdbId::pack(0, 5);
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[5].set_cap(&Cap::Endpoint {
                ptr: PPtr::<EndpointObj>::new(3).unwrap(),
                badge: Badge(0),
                rights: EndpointRights::default(),
            });
            s.cnodes[0].0[1].set_cap(&Cap::Endpoint {
                ptr: PPtr::<EndpointObj>::new(1).unwrap(),
                badge: Badge(0),
                rights: EndpointRights::default(),
            });
            s.cnodes[0].0[1].set_parent(Some(parent));
            s.cnodes[0].0[3].set_parent(Some(crate::cte::MdbId::pack(0, 7)));
            child_count_inc(parent, 1);
        }
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let scan_before = REPARENT_SCAN_SLOTS.load(core::sync::atomic::Ordering::Relaxed);
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeMove as u64) << 12,
            a2: 3, // dest
            a3: 1, // src
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("move ok");
        assert_eq!(
            REPARENT_SCAN_SLOTS.load(core::sync::atomic::Ordering::Relaxed),
            scan_before,
            "moving a leaf CTE must not scan the CNode registry"
        );
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[1].cap().is_null());
            assert_eq!(s.cnodes[0].0[1].parent(), None);
            assert!(matches!(s.cnodes[0].0[3].cap(), Cap::Endpoint { .. }));
            assert_eq!(s.cnodes[0].0[3].parent(), Some(parent));

            // Reuse the moved-from slot with an unrelated root cap. Revoking the old parent must
            // follow the moved MDB edge to slot 3, never the stale slot 1 location.
            s.cnodes[0].0[1].set_cap(&Cap::Endpoint {
                ptr: PPtr::<EndpointObj>::new(2).unwrap(),
                badge: Badge(0),
                rights: EndpointRights::default(),
            });
            s.cnodes[0].0[1].set_parent(None);
        }
        let revoke = SyscallArgs {
            a1: (InvocationLabel::CNodeRevoke as u64) << 12,
            a2: 5,
            ..Default::default()
        };
        decode_invocation(cnode_cap, &revoke, invoker).expect("revoke moved cap parent");
        unsafe {
            let s = KERNEL.get();
            assert!(matches!(s.cnodes[0].0[1].cap(), Cap::Endpoint { .. }));
            assert!(s.cnodes[0].0[3].cap().is_null());
            assert_eq!(s.cnodes[0].0[3].parent(), None);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ CNode::Move transfers cap + MDB ownership and zeroes source\n");
    }

    #[inline(never)]
    fn cnode_move_reparents_direct_children() {
        let invoker = setup_invoker(0);
        let source_id = crate::cte::MdbId::pack(0, 1);
        let destination_id = crate::cte::MdbId::pack(0, 2);
        unsafe {
            let s = KERNEL.get();
            let endpoint = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("moved endpoint")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            s.cnodes[0].0[1].set_cap(&endpoint);
            s.cnodes[0].0[1].set_child_count(1);
            s.cnodes[0].0[3].set_cap(&endpoint);
            s.cnodes[0].0[3].set_parent(Some(source_id));
        }

        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let mut args = SyscallArgs {
            a1: (InvocationLabel::CNodeMove as u64) << 12,
            a2: 2,
            a3: 1,
            ..Default::default()
        };
        decode_invocation(root, &args, invoker).expect("move cap with direct child");
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[1].cap().is_null());
            assert_eq!(s.cnodes[0].0[2].child_count(), 1);
            assert_eq!(s.cnodes[0].0[3].parent(), Some(destination_id));
        }

        args.a1 = (InvocationLabel::CNodeDelete as u64) << 12;
        args.a2 = 3;
        decode_invocation(root, &args, invoker).expect("delete moved cap child");
        args.a2 = 2;
        decode_invocation(root, &args, invoker).expect("delete moved cap");
        teardown_invoker(invoker);
        arch::log("  ✓ CNode::Move reparents exact direct descendants\n");
    }

    #[inline(never)]
    fn cnode_delete_splices_derivation_children() {
        let invoker = setup_invoker(0);
        let parent_id = crate::cte::MdbId::pack(0, 1);
        let middle_id = crate::cte::MdbId::pack(0, 2);
        unsafe {
            let s = KERNEL.get();
            let parent = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("parent endpoint")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            let middle = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("middle endpoint")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            let leaf = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("leaf endpoint")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            s.cnodes[0].0[1].set_cap(&parent);
            s.cnodes[0].0[1].set_child_count(1);
            s.cnodes[0].0[2].set_cap(&middle);
            s.cnodes[0].0[2].set_parent(Some(parent_id));
            s.cnodes[0].0[2].set_child_count(1);
            s.cnodes[0].0[3].set_cap(&leaf);
            s.cnodes[0].0[3].set_parent(Some(middle_id));
        }

        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let mut args = SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12,
            a2: 2,
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("delete middle derivation cap");
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[2].cap().is_null());
            assert_eq!(s.cnodes[0].0[3].parent(), Some(parent_id));
            assert_eq!(s.cnodes[0].0[1].child_count(), 1);
        }
        args.a2 = 3;
        decode_invocation(cnode_cap, &args, invoker).expect("delete reparented leaf");
        args.a2 = 1;
        decode_invocation(cnode_cap, &args, invoker).expect("delete derivation parent");
        teardown_invoker(invoker);
        arch::log("  ✓ CNode::Delete splices surviving derivation children\n");
    }

    #[inline(never)]
    fn cnode_alias_delete_preserves_live_object() {
        use crate::cap::PageTableStorage;

        let invoker = setup_invoker(0);
        let vi = unsafe { KERNEL.get().alloc_small_cnode().expect("alias CNode") };
        let cnode = Cap::CNode {
            ptr: KernelState::cnode_ptr(vi),
            radix: 1,
            guard_size: 63,
            guard: 0,
        };
        let stale_mapping = Cap::PageTable {
            ptr: PPtr::<PageTableStorage>::new(0x00d0_0000).unwrap(),
            mapped: Some(0x0000_0100_2000_0000),
            asid: 0,
        };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[1].set_cap(&cnode);
            s.cnodes[0].0[2].set_cap(&cnode);
            s.cnode_slot_mut(vi, 0)
                .expect("alias CNode slot")
                .set_cap(&stale_mapping);
        }

        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let mut args = SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12,
            a2: 1,
            ..Default::default()
        };
        decode_invocation(root, &args, invoker).expect("delete non-final CNode alias");
        unsafe {
            let s = KERNEL.get();
            assert!(matches!(s.cnodes[0].0[2].cap(), Cap::CNode { .. }));
            assert_eq!(
                s.cnode_slot(vi, 0).expect("live alias contents").cap(),
                stale_mapping
            );
        }

        args.a2 = 2;
        decode_invocation(root, &args, invoker)
            .expect("delete final CNode with detached paging edge");
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[2].cap().is_null());
            assert!(s
                .cnode_slot(vi, 0)
                .expect("finalized CNode storage")
                .cap()
                .is_null());
        }
        teardown_invoker(invoker);
        arch::log("  ✓ final CNode deletion tolerates detached paging edges\n");
    }

    #[inline(never)]
    fn cnode_finalization_drains_deep_nesting() {
        const DEPTH: usize = 8;
        let invoker = setup_invoker(0);
        let mut nodes = [0usize; DEPTH];
        unsafe {
            let s = KERNEL.get();
            for node in &mut nodes {
                *node = s.alloc_small_cnode().expect("deep CNode");
            }
            for i in 0..DEPTH - 1 {
                s.cnode_slot_mut(nodes[i], 0)
                    .expect("deep CNode slot")
                    .set_cap(&Cap::CNode {
                        ptr: KernelState::cnode_ptr(nodes[i + 1]),
                        radix: 1,
                        guard_size: 63,
                        guard: 0,
                    });
            }
            s.cnodes[0].0[1].set_cap(&Cap::CNode {
                ptr: KernelState::cnode_ptr(nodes[0]),
                radix: 1,
                guard_size: 63,
                guard: 0,
            });
        }

        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12,
            a2: 1,
            ..Default::default()
        };
        decode_invocation(root, &args, invoker).expect("delete deep CNode root");
        unsafe {
            let s = KERNEL.get();
            let mut recycled = [0usize; DEPTH];
            for node in &mut recycled {
                *node = s.alloc_small_cnode().expect("recycled deep CNode");
            }
            nodes.sort_unstable();
            recycled.sort_unstable();
            assert_eq!(
                recycled, nodes,
                "every deeply nested CNode must be reclaimed"
            );
            for node in recycled {
                s.free_cnode_virt(node);
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ CNode finalization drains nesting deeper than four levels\n");
    }

    #[inline(never)]
    fn cnode_finalization_splices_external_derivation() {
        let invoker = setup_invoker(0);
        let parent_id = crate::cte::MdbId::pack(0, 10);
        let vi = unsafe { KERNEL.get().alloc_small_cnode().expect("owned CNode") };
        let source_id = crate::cte::MdbId::pack(vi as u32, 0);
        unsafe {
            let s = KERNEL.get();
            let parent = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("derivation parent")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            let derived = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(s.alloc_endpoint().expect("derived endpoint")),
                badge: Badge(0),
                rights: EndpointRights::default(),
            };
            s.cnodes[0].0[10].set_cap(&parent);
            s.cnodes[0].0[10].set_child_count(1);
            let source = s.cnode_slot_mut(vi, 0).expect("owned CNode source slot");
            source.set_cap(&derived);
            source.set_parent(Some(parent_id));
            source.set_child_count(1);
            s.cnodes[0].0[11].set_cap(&derived);
            s.cnodes[0].0[11].set_parent(Some(source_id));
            s.cnodes[0].0[1].set_cap(&Cap::CNode {
                ptr: KernelState::cnode_ptr(vi),
                radix: 1,
                guard_size: 63,
                guard: 0,
            });
        }

        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let mut args = SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12,
            a2: 1,
            ..Default::default()
        };
        decode_invocation(root, &args, invoker).expect("finalize CNode with external derivation");
        unsafe {
            let s = KERNEL.get();
            assert!(matches!(s.cnodes[0].0[11].cap(), Cap::Endpoint { .. }));
            assert_eq!(s.cnodes[0].0[11].parent(), Some(parent_id));
            assert_eq!(s.cnodes[0].0[10].child_count(), 1);
            let reused = s.alloc_small_cnode().expect("reused CNode descriptor");
            assert_eq!(reused, vi);
            assert_ne!(
                s.cnodes[0].0[11].parent(),
                Some(crate::cte::MdbId::pack(reused as u32, 0))
            );
            s.free_cnode_virt(reused);
        }
        args.a2 = 11;
        decode_invocation(root, &args, invoker).expect("delete surviving derived cap");
        args.a2 = 10;
        decode_invocation(root, &args, invoker).expect("delete derivation parent");
        teardown_invoker(invoker);
        arch::log("  ✓ CNode finalization preserves and reparents external derivations\n");
    }

    /// Revoke walks the cap tree and zeroes every derived cap.
    /// Source untyped is left intact; its children are deleted.
    #[inline(never)]
    fn cnode_revoke_zaps_descendants() {
        let invoker = setup_invoker(0);
        let untyped_base = 0x0080_0000u64;
        let ut_cap = Cap::Untyped {
            ptr: PAddr::<crate::cap::UntypedStorage>::new(untyped_base),
            block_bits: 14,
            free_index: 0,
            is_device: false,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&ut_cap);
        }

        // Retype 4 Endpoints into slots 4..7. Phase 30 — the MDB
        // tree records each child's parent CTE, so Revoke walks
        // descendants regardless of whether the cap's PPtr lies
        // inside the Untyped's physical range. (The pool-allocated
        // Endpoint caps would have failed structural Revoke before
        // Phase 30; that's the bug the MDB walk fixes.)
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: crate::object_type::ObjectType::Endpoint.to_word(),
            a3: 4,
            a4: 4,
            ..Default::default()
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype");

        // Verify children present.
        unsafe {
            let s = KERNEL.get();
            for i in 4..8 {
                assert!(matches!(s.cnodes[0].0[i].cap(), Cap::Endpoint { .. }));
            }
        }

        // Revoke the untyped at slot 0 — should zero all 4
        // descendants but leave the untyped intact.
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeRevoke as u64) << 12,
            a2: 0, // src slot = the untyped
            ..Default::default()
        };
        decode_invocation(cnode_cap, &args, invoker).expect("revoke");

        unsafe {
            let s = KERNEL.get();
            // Source untyped still present.
            assert!(matches!(s.cnodes[0].0[0].cap(), Cap::Untyped { .. }));
            // Children gone.
            for i in 4..8 {
                assert!(
                    s.cnodes[0].0[i].cap().is_null(),
                    "slot {i} should have been revoked"
                );
            }
        }
        teardown_invoker(invoker);
        arch::log("  ✓ CNode::Revoke clears Untyped descendants\n");
    }

    #[inline(never)]
    fn irq_control_issues_handler_cap() {
        let invoker = setup_invoker(0);
        // Invoke IRQControl::IssueIRQHandler with IRQ=7,
        // dest_slot=2.
        let args = SyscallArgs {
            a1: (InvocationLabel::IRQIssueIRQHandler as u64) << 12,
            a2: 7,
            a3: 2,
            ..Default::default()
        };
        decode_invocation(Cap::IrqControl, &args, invoker).expect("issue handler ok");
        unsafe {
            let s = KERNEL.get();
            match s.cnodes[0].0[2].cap() {
                Cap::IrqHandler { irq: 7 } => {}
                other => panic!("expected IrqHandler{{7}}, got {:?}", other),
            }
        }
        let duplicate = SyscallArgs {
            a1: (InvocationLabel::IRQIssueIRQHandler as u64) << 12,
            a2: 7,
            a3: 3,
            ..Default::default()
        };
        assert!(matches!(
            decode_invocation(Cap::IrqControl, &duplicate, invoker),
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_RevokeFirst
            }))
        ));
        teardown_invoker(invoker);
        arch::log("  ✓ IRQControl issues one exclusive handler per vector\n");
    }

    #[inline(never)]
    fn irq_handler_set_clear_ack() {
        let invoker = setup_invoker(0);
        // Stage a notification cap at slot 5 in CNode 0.
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[5].set_cap(&Cap::Notification {
                ptr: KernelState::ntfn_ptr(3),
                badge: crate::cap::Badge(0),
                rights: crate::cap::NotificationRights {
                    can_send: true,
                    can_receive: true,
                },
            });
        }

        // SetNotification: bind IRQ 9 to the ntfn cap at slot 5.
        let args = SyscallArgs {
            a1: (InvocationLabel::IRQSetIRQHandler as u64) << 12,
            a2: 5, // CPtr to ntfn cap
            ..Default::default()
        };
        decode_invocation(Cap::IrqHandler { irq: 9 }, &args, invoker).expect("set notification ok");
        unsafe {
            let s = KERNEL.get();
            let entry = s.irqs.get(9).unwrap();
            assert_eq!(entry.state, crate::interrupt::IrqState::Signal);
            assert_eq!(entry.notification, Some(3));
        }

        // Simulate the IRQ firing — pending should go true.
        unsafe {
            let s = KERNEL.get();
            crate::interrupt::handle_interrupt(
                &mut s.irqs,
                &mut s.notifications,
                &mut s.scheduler,
                9,
            );
            assert!(s.irqs.get(9).unwrap().pending);
        }

        // Ack via invocation.
        let args = SyscallArgs {
            a1: (InvocationLabel::IRQAckIRQ as u64) << 12,
            ..Default::default()
        };
        decode_invocation(Cap::IrqHandler { irq: 9 }, &args, invoker).expect("ack ok");
        unsafe {
            let s = KERNEL.get();
            assert!(!s.irqs.get(9).unwrap().pending);
        }

        // Clear via invocation.
        let args = SyscallArgs {
            a1: (InvocationLabel::IRQClearIRQHandler as u64) << 12,
            ..Default::default()
        };
        decode_invocation(Cap::IrqHandler { irq: 9 }, &args, invoker).expect("clear ok");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(
                s.irqs.get(9).unwrap().state,
                crate::interrupt::IrqState::Inactive
            );
        }

        teardown_invoker(invoker);
        arch::log("  ✓ IRQHandler::Set/Ack/Clear cycle\n");
    }

    #[inline(never)]
    fn zero_device_frame_get_address() {
        use crate::cap::{FrameRights, FrameSize, FrameStorage};

        let invoker = setup_invoker(0);
        let frame_cap = Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(0),
            size: FrameSize::Small,
            rights: FrameRights::ReadOnly,
            mapped: None,
            asid: 0,
            is_device: true,
            map_type: crate::cap::FrameMapType::None,
        };
        #[cfg(target_arch = "x86_64")]
        let get_address_label = InvocationLabel::X86PageGetAddress;
        #[cfg(target_arch = "aarch64")]
        let get_address_label = InvocationLabel::ARMPageGetAddress;
        let args = SyscallArgs {
            a1: (get_address_label as u64) << 12,
            ..Default::default()
        };
        decode_invocation(frame_cap, &args, invoker).expect("get page-zero address");
        unsafe {
            assert_eq!(KERNEL.get().scheduler.slab.get(invoker).msg_regs[0], 0);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ page-zero device frame GetAddress preserves physical zero\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn frame_map_unmap_get_address() {
        use crate::cap::{FrameRights, FrameSize, FrameStorage};

        let invoker = setup_invoker(0);
        let live_root = crate::arch::x86_64::usermode::current_pml4_paddr();
        let existing_asid = crate::asid::asid_for_pml4(live_root);
        let live_asid = existing_asid.unwrap_or(4090);
        unsafe { mapping_catalog_specs::root(live_asid, live_root, 3); }
        // Plant sibling Frame caps at slots 1 and 2 of CNode 0. Pick a paddr
        // in the reserved user-page pool and a vaddr in PML4[2]
        // (= same place the user-mode demo uses).
        let paddr = 0x0000_0000_0090_0000u64;
        let frame_cap = Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(paddr),
            size: FrameSize::Small,
            rights: FrameRights::ReadWrite,
            mapped: None,
            asid: 0,
            is_device: false,
            map_type: crate::cap::FrameMapType::None,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[1].set_cap(&frame_cap);
            KERNEL.get().cnodes[0].0[2].set_cap(&frame_cap);
        }

        // Invoke X86PageGetAddress — kernel writes paddr into the
        // invoker's msg_regs[0].
        let args = SyscallArgs {
            a1: (InvocationLabel::X86PageGetAddress as u64) << 12,
            ..Default::default()
        };
        decode_invocation(frame_cap, &args, invoker).expect("get address ok");
        unsafe {
            assert_eq!(KERNEL.get().scheduler.slab.get(invoker).msg_regs[0], paddr);
        }

        // Invoke X86PageMap — install at vaddr 0x100_0040_0000.
        let vaddr = 0x0000_0100_0040_0000u64;
        unsafe {
            crate::arch::x86_64::usermode::map_user_4k_public(vaddr, paddr + 0x1000, true, false);
        }
        let args = SyscallArgs {
            a0: 2,
            a1: (InvocationLabel::X86PageMap as u64) << 12,
            a2: vaddr,
            a3: FrameRights::ReadWrite.to_word(),
            ..Default::default()
        };
        decode_invocation(frame_cap, &args, invoker).expect("map ok");

        // The invoked sibling cap records the mapping; the source sibling remains unmapped and
        // copyable for later derivations.
        unsafe {
            match KERNEL.get().cnodes[0].0[1].cap() {
                Cap::Frame { mapped: None, .. } => {}
                other => panic!("source sibling should stay unmapped, got {:?}", other),
            }
            match KERNEL.get().cnodes[0].0[2].cap() {
                Cap::Frame {
                    mapped: Some(v),
                    rights: FrameRights::ReadWrite,
                    ..
                } if v == vaddr => {}
                other => panic!("expected mapped frame, got {:?}", other),
            }
        }

        // Verify the PTE actually went in by walking the live
        // page tables.
        let translated = crate::arch::x86_64::paging::live_virt_to_phys(vaddr);
        assert_eq!(translated, Some(paddr));

        // A stale cap that names a different physical frame at the same
        // virtual address must not clear the live leaf.
        let live_pml4 = crate::arch::x86_64::usermode::current_pml4_paddr();
        let stale_unmapped = unsafe {
            crate::arch::x86_64::usermode::unmap_user_4k_in_pml4(live_pml4, vaddr, paddr + 0x1000)
        };
        assert!(
            !stale_unmapped,
            "stale frame identity must not unmap a replacement leaf"
        );
        assert_eq!(
            crate::arch::x86_64::paging::live_virt_to_phys(vaddr),
            Some(paddr)
        );

        // Same-address Map revalidates authority and rewrites the leaf permissions.
        let args = SyscallArgs {
            a0: 2,
            a1: (InvocationLabel::X86PageMap as u64) << 12,
            a2: vaddr,
            a3: FrameRights::ReadWrite.to_word(),
            ..Default::default()
        };
        let now_cap = unsafe { KERNEL.get().cnodes[0].0[2].cap() };
        decode_invocation(now_cap, &args, invoker).expect("remap same vaddr ok");

        // Re-mapping at a DIFFERENT vaddr is rejected with InvalidArgument —
        // userspace must Unmap first.
        let other_vaddr = vaddr + 0x1000;
        let args = SyscallArgs {
            a0: 2,
            a1: (InvocationLabel::X86PageMap as u64) << 12,
            a2: other_vaddr,
            a3: FrameRights::ReadWrite.to_word(),
            ..Default::default()
        };
        let r = decode_invocation(now_cap, &args, invoker);
        assert!(matches!(
            r,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_InvalidArgument
            }))
        ));

        // Unmap clears the mapping in the cap.
        let args = SyscallArgs {
            a0: 2,
            a1: (InvocationLabel::X86PageUnmap as u64) << 12,
            ..Default::default()
        };
        decode_invocation(now_cap, &args, invoker).expect("unmap ok");
        unsafe {
            match KERNEL.get().cnodes[0].0[1].cap() {
                Cap::Frame { mapped: None, .. } => {}
                other => panic!("source sibling should remain unmapped, got {:?}", other),
            }
            match KERNEL.get().cnodes[0].0[2].cap() {
                Cap::Frame { mapped: None, .. } => {}
                other => panic!("expected unmapped frame, got {:?}", other),
            }
        }
        unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&Cap::Null); }
        teardown_invoker(invoker);
        arch::log("  ✓ Frame::Map / Unmap / GetAddress round-trip\n");
    }

    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn frame_map_accepts_upstream_libsel4_abi() {
        use crate::cap::{FrameRights, FrameSize, FrameStorage};

        let invoker = setup_invoker(0);
        let paddr = 0x0000_0000_0094_0000u64;
        let seed_paddr = paddr + 0x1000;
        let vaddr = 0x0000_0100_00a0_0000u64;
        let frame_cap = Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(paddr),
            size: FrameSize::Small,
            rights: FrameRights::ReadWrite,
            mapped: None,
            asid: 0,
            is_device: false,
            map_type: crate::cap::FrameMapType::None,
        };
        let pml4_paddr = crate::arch::x86_64::usermode::current_pml4_paddr();
        let existing_asid = crate::asid::asid_for_pml4(pml4_paddr);
        let live_asid = existing_asid.unwrap_or(4090);
        let pml4_cap = unsafe { mapping_catalog_specs::root(live_asid, pml4_paddr, 3) };
        unsafe {
            let s = KERNEL.get();
            s.cnodes[0].0[2].set_cap(&frame_cap);
            // Seed the intermediate page tables via the legacy live-PML4 mapper,
            // then clear only the leaf so the upstream path can install it.
            crate::arch::x86_64::usermode::map_user_4k_public(vaddr, seed_paddr, true, false);
            assert!(crate::arch::x86_64::usermode::unmap_user_4k_public(
                vaddr, seed_paddr,
            ));
            let t = s.scheduler.slab.get_mut(invoker);
            t.pending_extra_caps[0] = pml4_cap;
            t.pending_extra_caps_count = 1;
        }

        let info_word = ((InvocationLabel::X86PageMap as u64) << 12)
            | (1u64 << 7) // extra_caps = 1
            | 3u64; // length = vaddr, rights, attr
        let args = SyscallArgs {
            a0: 2,
            a1: info_word,
            a2: vaddr,
            a3: FrameRights::ReadWrite.to_word(),
            a4: 0, // VM attributes
            ..Default::default()
        };
        decode_invocation(frame_cap, &args, invoker).expect("upstream Page_Map ABI ok");

        unsafe {
            match KERNEL.get().cnodes[0].0[2].cap() {
                Cap::Frame {
                    mapped: Some(v),
                    asid,
                    ..
                } if v == vaddr && asid == live_asid => {}
                other => panic!("expected upstream-mapped frame cap, got {:?}", other),
            }
            assert!(crate::arch::x86_64::usermode::unmap_user_4k_public(
                vaddr, paddr,
            ));
        }
        unsafe { KERNEL.get().cnodes[0].0[3].set_cap(&Cap::Null); }
        teardown_invoker(invoker);
        arch::log("  ✓ Frame::Map accepts upstream libsel4 ABI\n");
    }

    /// Explicit frame maps need a real ASID so later unmap/delete can find the same VSpace.
    #[cfg(target_arch = "x86_64")]
    #[inline(never)]
    fn paging_maps_reject_unassigned_explicit_vspace() {
        use crate::cap::{FrameRights, FrameSize, FrameStorage, PageTableStorage, Pml4Storage};

        let invoker = setup_invoker(0);
        let frame_cap = Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(0x0000_0000_0091_0000),
            size: FrameSize::Small,
            rights: FrameRights::ReadWrite,
            mapped: None,
            asid: 0,
            is_device: false,
            map_type: crate::cap::FrameMapType::None,
        };
        let pml4_cap = Cap::PML4 {
            ptr: PPtr::<Pml4Storage>::new(0x0000_0000_0092_0000).unwrap(),
            mapped: true,
            asid: 0,
        };
        let page_table_cap = Cap::PageTable {
            ptr: PPtr::<PageTableStorage>::new(0x0000_0000_0093_0000).unwrap(),
            mapped: None,
            asid: 0,
        };
        unsafe {
            KERNEL.get().cnodes[0].0[2].set_cap(&frame_cap);
            KERNEL.get().cnodes[0].0[3].set_cap(&pml4_cap);
            KERNEL.get().cnodes[0].0[4].set_cap(&page_table_cap);
        }

        let args = SyscallArgs {
            a0: 2,
            a1: (InvocationLabel::X86PageMap as u64) << 12,
            a2: 0x0000_0100_0060_0000,
            a3: FrameRights::ReadWrite.to_word(),
            a4: 3,
            ..Default::default()
        };
        let result = decode_invocation(frame_cap, &args, invoker);
        assert!(matches!(
            result,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_InvalidCapability
            }))
        ));
        unsafe {
            assert!(matches!(
                KERNEL.get().cnodes[0].0[2].cap(),
                Cap::Frame { mapped: None, .. }
            ));
        }

        let page_table_args = SyscallArgs {
            a0: 4,
            a1: (InvocationLabel::X86PageTableMap as u64) << 12,
            a2: 0x0000_0100_0080_0000,
            a3: 3,
            ..Default::default()
        };
        let result = decode_invocation(page_table_cap, &page_table_args, invoker);
        assert!(matches!(
            result,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_InvalidCapability
            }))
        ));
        unsafe {
            assert!(matches!(
                KERNEL.get().cnodes[0].0[4].cap(),
                Cap::PageTable { mapped: None, .. }
            ));
        }

        teardown_invoker(invoker);
        arch::log("  ✓ paging maps reject an unassigned explicit VSpace\n");
    }

    #[inline(never)]
    fn tcb_write_read_registers() {
        let invoker = setup_invoker(0);
        // Allocate a target TCB to manipulate.
        let target = unsafe {
            let mut t = crate::tcb::Tcb::default();
            t.priority = 100;
            KERNEL.get().scheduler.admit(t)
        };
        let target_cap = Cap::Thread {
            tcb: crate::cap::PPtr::<crate::cap::Tcb>::new(target.0 as u64).unwrap(),
        };

        // WriteRegisters: rip = 0xCAFE_F00D, rsp = 0x100_4000, arg0 = 7.
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBWriteRegisters as u64) << 12,
            a2: 0xCAFE_F00D,
            a3: 0x0010_4000,
            a4: 7,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("write regs");
        unsafe {
            let s = KERNEL.get();
            let t = s.scheduler.slab.get(target);
            #[cfg(target_arch = "x86_64")]
            {
                assert_eq!(t.user_context.rcx, 0xCAFE_F00D);
                assert_eq!(t.user_context.rsp, 0x0010_4000);
                assert_eq!(t.user_context.rdi, 7);
            }
        }

        // ReadRegisters: target's saved regs go into invoker's
        // msg_regs.
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBReadRegisters as u64) << 12,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("read regs");
        unsafe {
            let s = KERNEL.get();
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(inv.msg_regs[0], 0xCAFE_F00D);
            assert_eq!(inv.msg_regs[1], 0x0010_4000);
            assert_eq!(inv.ipc_length, 3);
            teardown_thread_in(s, target);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ TCB::Write/ReadRegisters round-trip\n");
    }

    #[inline(never)]
    fn tcb_read_debug_state_reports_scheduler_and_reply_binding() {
        #[repr(C, align(4096))]
        struct ReplyBuffer([u64; 512]);
        static mut BUFFER: ReplyBuffer = ReplyBuffer([0; 512]);
        let invoker = setup_invoker(0);
        let reply_idx = 9usize;
        let target = unsafe {
            let s = KERNEL.get();
            bind_invoker_cap(s, invoker, TcbSlot::IpcBuffer, Cap::Frame {
                ptr: PAddr::new(crate::arch::virt_to_phys(core::ptr::addr_of!(BUFFER) as u64)),
                size: crate::cap::FrameSize::Small,
                rights: crate::cap::FrameRights::ReadWrite,
                mapped: None, asid: 0, is_device: false,
                map_type: crate::cap::FrameMapType::None,
            }, 0x4000);
            let mut t = crate::tcb::Tcb::default();
            t.priority = 88;
            t.state = crate::tcb::ThreadStateType::BlockedOnReply;
            t.sc = Some(7);
            t.active_sc = Some(8);
            t.pending_reply = Some(11);
            t.reply_to = Some(invoker);
            t.bound_notification = Some(12);
            t.blocked_is_call = true;
            t.blocked_can_grant = true;
            t.donated_sc = Some(13);
            t.pending_fault = 6;
            t.hosted_syscalls = true;
            let target = s.scheduler.admit(t);
            s.cnodes[0].0[2].set_cap(&Cap::Reply {
                ptr: KernelState::reply_ptr(reply_idx),
                can_grant: true,
            });
            s.replies[reply_idx] = crate::reply::Reply::new();
            let projection_sc = s.scheduler.slab.get_mut(target).sc.take();
            crate::reply::offer(s, invoker, reply_idx as u16);
            crate::reply::bind_call(s, target, invoker, Some(reply_idx as u16));
            s.scheduler.slab.get_mut(target).sc = projection_sc;
            s.scheduler.set_current(Some(invoker));
            target
        };
        let target_cap = Cap::Thread {
            tcb: crate::cap::PPtr::<crate::cap::Tcb>::new(target.0 as u64).unwrap(),
        };

        let args = SyscallArgs {
            a1: (InvocationLabel::TCBReadDebugState as u64) << 12,
            a2: 2,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("debug state");
        unsafe {
            let s = KERNEL.get();
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(inv.ipc_length, TCB_DEBUG_STATE_WORDS as u32);
            assert_eq!(
                inv.msg_regs[0],
                crate::tcb::ThreadStateType::BlockedOnReply as u64
            );
            assert_eq!(inv.msg_regs[1], 0);
            assert_eq!(inv.msg_regs[2], 0);
            assert_eq!(inv.msg_regs[3], 88);
            assert_eq!(inv.msg_regs[4], 7);
            assert_eq!(inv.msg_regs[5], 8);
            assert_eq!(inv.msg_regs[6], 11);
            assert_eq!(inv.msg_regs[7], invoker.0 as u64);
            assert_eq!(inv.msg_regs[8], 12);
            assert_eq!(inv.msg_regs[9], 1);
            assert_eq!(inv.msg_regs[10], 1);
            assert_eq!(inv.msg_regs[11], 13);
            assert_eq!(inv.msg_regs[12], 6);
            assert_eq!(inv.msg_regs[13], 1);
            assert_eq!(inv.msg_regs[14], target.0 as u64);
            assert_eq!(inv.msg_regs[15], invoker.0 as u64);
            assert_eq!(inv.msg_regs[16], target.0 as u64);
            assert_eq!(inv.msg_regs[17], TCB_DEBUG_NONE);
            assert_eq!(inv.msg_regs[18], 0);
            assert_eq!(inv.msg_regs[29], 1); // object-backed Call Reply
            assert_eq!(inv.msg_regs[30], reply_idx as u64);
            assert_eq!(inv.msg_regs[31], invoker.0 as u64); // reciprocal receiver
            assert_eq!(inv.msg_regs[32], 0); // receiver CSpace
            assert_eq!(inv.msg_regs[33], crate::tcb::ThreadStateType::Running as u64);
            for index in 4..TCB_DEBUG_STATE_WORDS {
                assert_eq!((core::ptr::addr_of!(BUFFER) as *const u64).add(index + 1).read_volatile(),
                    inv.msg_regs[index]);
            }
            // A stale receiver link or Reply binding must be reported as unknown, not guessed.
            s.scheduler.slab.get_mut(invoker).reply_to = None;
            decode_invocation(target_cap, &args, invoker).expect("debug missing receiver");
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(&inv.msg_regs[29..34], &[1, reply_idx as u64,
                TCB_DEBUG_NONE, TCB_DEBUG_NONE, TCB_DEBUG_NONE]);
            s.scheduler.slab.get_mut(invoker).reply_to = Some(target);
            let bound = s.replies[reply_idx];
            s.replies[reply_idx].bound_tcb = None;
            decode_invocation(target_cap, &args, invoker).expect("debug stale Reply");
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(&inv.msg_regs[29..34], &[1, reply_idx as u64,
                TCB_DEBUG_NONE, TCB_DEBUG_NONE, TCB_DEBUG_NONE]);
            s.replies[reply_idx] = bound;
            let mut duplicate = crate::tcb::Tcb::default();
            duplicate.reply_to = Some(target);
            let duplicate = s.scheduler.admit(duplicate);
            decode_invocation(target_cap, &args, invoker).expect("debug ambiguous receiver");
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(&inv.msg_regs[29..34], &[1, reply_idx as u64,
                TCB_DEBUG_AMBIGUOUS, TCB_DEBUG_AMBIGUOUS, TCB_DEBUG_AMBIGUOUS]);
            s.scheduler.slab.get_mut(duplicate).reply_to = None;
            teardown_thread_in(s, duplicate);
            crate::reply::unlink(s, crate::reply::ReplyNode::Object(reply_idx as u16));
            crate::reply::bind_call(s, target, invoker, None);
            decode_invocation(target_cap, &args, invoker).expect("debug legacy Call");
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(&inv.msg_regs[29..34], &[2, target.0 as u64,
                invoker.0 as u64, 0, crate::tcb::ThreadStateType::Running as u64]);
            crate::reply::unlink(s, crate::reply::ReplyNode::Legacy(target));
            decode_invocation(target_cap, &args, invoker).expect("debug unbound Call");
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(&inv.msg_regs[29..34], &[0, TCB_DEBUG_NONE,
                TCB_DEBUG_NONE, TCB_DEBUG_NONE, TCB_DEBUG_NONE]);
            crate::invocation::delete_cap_slot(s, crate::cte::MdbId::pack(0, 2)).unwrap();
            s.replies[reply_idx] = crate::reply::Reply::new();
            teardown_thread_in(s, target);
            s.scheduler.set_current(None);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ TCB::ReadDebugState reports scheduler and reply binding\n");
    }

    #[inline(never)]
    fn reply_delete_clears_receiver_call_state() {
        let invoker = setup_invoker(0);
        let reply_idx = 10usize;
        let caller_sc = 14usize;
        let server_sc = 15usize;
        let (caller, server) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();
            s.replies[reply_idx] = crate::reply::Reply::new();
            s.cnodes[0].0[4].set_cap(&Cap::Reply {
                ptr: KernelState::reply_ptr(reply_idx),
                can_grant: true,
            });
            s.sched_contexts[caller_sc] =
                crate::sched_context::SchedContext::new(/* period */ 10, /* budget */ 10);
            s.sched_contexts[server_sc] =
                crate::sched_context::SchedContext::new(/* period */ 10, /* budget */ 10);

            let mut caller_t = crate::tcb::Tcb::default();
            caller_t.priority = 80;
            caller_t.state = crate::tcb::ThreadStateType::BlockedOnReply;
            caller_t.sc = Some(caller_sc as u16);
            let caller = s.scheduler.admit(caller_t);
            s.sched_contexts[caller_sc].bound_tcb = Some(caller);

            let mut server_t = crate::tcb::Tcb::default();
            server_t.priority = 100;
            server_t.state = crate::tcb::ThreadStateType::Running;
            server_t.sc = Some(server_sc as u16);
            server_t.active_sc = Some(caller_sc as u16);
            server_t.reply_to = Some(caller);
            let server = s.scheduler.admit(server_t);
            s.sched_contexts[server_sc].bound_tcb = Some(server);
            crate::reply::offer(s, server, reply_idx as u16);
            crate::reply::bind_call(s, caller, server, Some(reply_idx as u16));
            s.scheduler.set_current(Some(invoker));
            (caller, server)
        };

        let root_cnode = Cap::CNode {
            ptr: KernelState::cnode_ptr(0),
            radix: 5,
            guard_size: 59,
            guard: 0,
        };
        let args = SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12,
            a2: 4,
            ..Default::default()
        };
        decode_invocation(root_cnode, &args, invoker).expect("delete bound reply");
        unsafe {
            let s = KERNEL.get();
            let server_t = s.scheduler.slab.get(server);
            assert_eq!(server_t.reply_to, None);
            assert_eq!(server_t.active_sc, None);
            assert_eq!(server_t.sc, Some(server_sc as u16));
            assert_eq!(s.replies[reply_idx].bound_tcb, None);
            assert_eq!(s.scheduler.current(), Some(invoker));
            teardown_thread_in(s, caller);
            teardown_thread_in(s, server);
            s.sched_contexts[caller_sc] = crate::sched_context::SchedContext::new(0, 0);
            s.sched_contexts[server_sc] = crate::sched_context::SchedContext::new(0, 0);
            s.scheduler.reset_queues();
        }
        teardown_invoker(invoker);
        arch::log("  ✓ Reply delete clears receiver call state\n");
    }

    #[inline(never)]
    fn reply_alias_move_and_delete_preserve_unrelated_call() {
        use crate::reply::{Next, Reply, ReplyNode};
        use crate::tcb::{Tcb, ThreadStateType};

        let holder = setup_invoker(0);
        let (caller, server, other, reply_idx, other_reply_idx, caller_sc, other_sc) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();
            let caller = s.scheduler.admit(Tcb::default());
            let server = s.scheduler.admit(Tcb::default());
            let mut other_tcb = Tcb::default();
            other_tcb.msg_regs[0] = 0xBEEF;
            let other = s.scheduler.admit(other_tcb);
            let reply_idx = s.alloc_reply().expect("movable Reply object");
            let other_reply_idx = s.alloc_reply().expect("holder's independent Reply");
            let caller_sc = s.alloc_sched_context().expect("caller SC");
            let other_sc = s.alloc_sched_context().expect("independent caller SC");
            crate::sched_context::sc_donate(s, caller_sc, caller);
            crate::sched_context::sc_donate(s, other_sc, other);
            s.cnodes[0].0[4].set_cap(&Cap::Reply {
                ptr: KernelState::reply_ptr(reply_idx), can_grant: true,
            });
            s.cnodes[0].0[7].set_cap(&Cap::Reply {
                ptr: KernelState::reply_ptr(other_reply_idx), can_grant: true,
            });
            crate::reply::offer(s, server, reply_idx as u16);
            crate::reply::bind_call(s, caller, server, Some(reply_idx as u16));
            crate::reply::offer(s, holder, other_reply_idx as u16);
            crate::reply::bind_call(s, other, holder, Some(other_reply_idx as u16));
            s.scheduler.on_sc_gained(holder);
            s.scheduler.set_current(Some(holder));
            (caller, server, other, reply_idx, other_reply_idx, caller_sc, other_sc)
        };
        let root = unsafe { KERNEL.get().scheduler.slab.get(holder).cspace_root() };
        let original_chain = unsafe { KERNEL.get().replies[reply_idx] };
        let other_chain = unsafe { KERNEL.get().replies[other_reply_idx] };
        let check_other = || unsafe {
            let s = KERNEL.get();
            assert_eq!(s.replies[other_reply_idx], other_chain);
            assert_eq!(s.scheduler.slab.get(holder).reply_to, Some(other));
            assert_eq!(s.scheduler.slab.get(other).state, ThreadStateType::BlockedOnReply);
            assert_eq!(s.scheduler.slab.get(other).call_reply, Some(ReplyNode::Object(other_reply_idx as u16)));
            assert_eq!(s.scheduler.slab.get(other).msg_regs[0], 0xBEEF);
            assert_eq!(s.scheduler.slab.get(other).sc, None);
            assert_eq!(s.scheduler.slab.get(holder).sc, Some(other_sc as u16));
            assert_eq!(s.sched_contexts[other_sc].bound_tcb, Some(holder));
            assert_eq!(s.sched_contexts[other_sc].reply_head, Some(ReplyNode::Object(other_reply_idx as u16)));
        };

        decode_invocation(root, &SyscallArgs {
            a1: (InvocationLabel::CNodeCopy as u64) << 12, a2: 5, a3: 4,
            ..Default::default()
        }, holder).expect("copy live Reply alias");
        decode_invocation(root, &SyscallArgs {
            a1: (InvocationLabel::CNodeMove as u64) << 12, a2: 6, a3: 5,
            ..Default::default()
        }, holder).expect("move copied live Reply alias");
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[5].cap().is_null());
            assert_eq!(s.cnodes[0].0[4].cap(), s.cnodes[0].0[6].cap());
            assert_eq!(s.replies[reply_idx], original_chain);
        }
        decode_invocation(root, &SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12, a2: 4,
            ..Default::default()
        }, holder).expect("non-final Reply alias deletion");
        unsafe {
            let s = KERNEL.get();
            assert!(s.cnodes[0].0[4].cap().is_null());
            assert_eq!(s.replies[reply_idx], original_chain);
            assert_eq!(s.scheduler.slab.get(caller).state, ThreadStateType::BlockedOnReply);
            assert_eq!(s.scheduler.slab.get(caller).call_reply, Some(ReplyNode::Object(reply_idx as u16)));
            assert_eq!(s.sched_contexts[caller_sc].bound_tcb, Some(server));
            assert_eq!(s.replies[reply_idx].next, Some(Next::Head(caller_sc as u16)));
        }
        check_other();

        // The holder has an unrelated incoming Call; only the invoked object chooses the caller.
        let moved = unsafe { KERNEL.get().cnodes[0].0[6].cap() };
        let reply = SyscallArgs { a1: (0x792 << 12) | 1, a2: 0xA11A5, ..Default::default() };
        decode_invocation(moved, &reply, holder).expect("reply through moved alias from another holder");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.slab.get(caller).state, ThreadStateType::Running);
            assert_eq!(s.scheduler.slab.get(caller).msg_regs[0], 0xA11A5);
            assert_eq!(s.scheduler.slab.get(caller).ipc_label, 0x792);
            assert_eq!(s.scheduler.slab.get(caller).ipc_length, 1);
            assert_eq!(s.scheduler.slab.get(caller).call_reply, None);
            assert_eq!(s.scheduler.slab.get(server).reply_to, None);
            assert_eq!(s.scheduler.slab.get(server).sc, None);
            assert_eq!(s.scheduler.slab.get(caller).sc, Some(caller_sc as u16));
            assert_eq!(s.sched_contexts[caller_sc].bound_tcb, Some(caller));
            assert_eq!(s.sched_contexts[caller_sc].reply_head, None);
            assert_eq!(s.replies[reply_idx], Reply::new());
        }
        assert!(decode_invocation(moved, &reply, holder).is_err());
        check_other();

        let available = unsafe {
            let s = KERNEL.get();
            crate::reply::offer(s, server, reply_idx as u16);
            crate::reply::bind_call(s, caller, server, Some(reply_idx as u16));
            s.available_replies()
        };
        decode_invocation(root, &SyscallArgs {
            a1: (InvocationLabel::CNodeDelete as u64) << 12, a2: 6,
            ..Default::default()
        }, holder).expect("final live Reply alias deletion");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.available_replies(), available + 1);
            assert_eq!(s.replies[reply_idx], Reply::new());
            assert_eq!(s.scheduler.slab.get(caller).state, ThreadStateType::Inactive);
            assert_eq!(s.scheduler.slab.get(caller).call_reply, None);
            assert_eq!(s.scheduler.slab.get(server).reply_to, None);
            assert_eq!(s.scheduler.slab.get(server).sc, None);
            assert_eq!(s.scheduler.slab.get(caller).sc, Some(caller_sc as u16));
            assert_eq!(s.sched_contexts[caller_sc].bound_tcb, Some(caller));
            assert_eq!(s.sched_contexts[caller_sc].reply_head, None);
        }
        check_other();
        unsafe {
            let s = KERNEL.get();
            delete_cap_slot(s, MdbId::pack(0, 7)).unwrap();
            for thread in [caller, server, other] { teardown_thread_in(s, thread); }
            s.free_sched_context(caller_sc);
            s.free_sched_context(other_sc);
            s.scheduler.reset_queues();
        }
        teardown_invoker(holder);
        arch::log("  ✓ Reply copy/move and alias deletion preserve an unrelated holder Call\n");
    }

    #[inline(never)]
    fn tcb_write_registers_resume_cancels_reply_wait() {
        let invoker = setup_invoker(0);
        let reply_idx = 11usize;
        let caller_sc = 16usize;
        let receiver_sc = 17usize;
        let (caller, receiver) = unsafe {
            let s = KERNEL.get();
            s.scheduler.reset_queues();
            s.replies[reply_idx] = crate::reply::Reply::new();
            s.sched_contexts[caller_sc] =
                crate::sched_context::SchedContext::new(/* period */ 10, /* budget */ 10);
            s.sched_contexts[receiver_sc] =
                crate::sched_context::SchedContext::new(/* period */ 10, /* budget */ 10);

            let mut caller_t = crate::tcb::Tcb::default();
            caller_t.priority = 90;
            caller_t.state = crate::tcb::ThreadStateType::BlockedOnReply;
            caller_t.sc = Some(caller_sc as u16);
            caller_t.pending_fault = 6;
            let caller = s.scheduler.admit(caller_t);
            s.sched_contexts[caller_sc].bound_tcb = Some(caller);

            let mut receiver_t = crate::tcb::Tcb::default();
            receiver_t.priority = 100;
            receiver_t.state = crate::tcb::ThreadStateType::Running;
            receiver_t.sc = Some(receiver_sc as u16);
            receiver_t.active_sc = Some(caller_sc as u16);
            receiver_t.reply_to = Some(caller);
            let receiver = s.scheduler.admit(receiver_t);
            s.sched_contexts[receiver_sc].bound_tcb = Some(receiver);

            crate::reply::offer(s, receiver, reply_idx as u16);
            crate::reply::bind_call(s, caller, receiver, Some(reply_idx as u16));
            s.scheduler.set_current(Some(invoker));
            (caller, receiver)
        };

        let caller_cap = Cap::Thread {
            tcb: crate::cap::PPtr::<crate::cap::Tcb>::new(caller.0 as u64).unwrap(),
        };
        let args = SyscallArgs {
            a1: crate::types::seL4_MessageInfo_t::new(
                InvocationLabel::TCBWriteRegisters as u64,
                0,
                0,
                4,
            )
            .words[0],
            a2: 1, // resume target
            a3: 2, // rip, rsp
            a4: 0xCAFE_F00D,
            a5: 0x0010_4000,
            ..Default::default()
        };
        decode_invocation(caller_cap, &args, invoker).expect("resume cancels old reply wait");

        unsafe {
            let s = KERNEL.get();
            let caller_t = s.scheduler.slab.get(caller);
            assert_eq!(caller_t.state, crate::tcb::ThreadStateType::Running);
            assert_eq!(caller_t.pending_fault, 0);
            assert_eq!(caller_t.donated_sc, None);
            assert_eq!(s.replies[reply_idx].bound_tcb, None);

            let receiver_t = s.scheduler.slab.get(receiver);
            assert_eq!(receiver_t.reply_to, None);
            assert_eq!(receiver_t.active_sc, None);

            s.scheduler.scrub_tcb(caller);
            s.scheduler.scrub_tcb(receiver);
            teardown_thread_in(s, caller);
            teardown_thread_in(s, receiver);
            s.replies[reply_idx] = crate::reply::Reply::new();
            s.sched_contexts[caller_sc] = crate::sched_context::SchedContext::new(0, 0);
            s.sched_contexts[receiver_sc] = crate::sched_context::SchedContext::new(0, 0);
            s.scheduler.reset_queues();
            s.scheduler.set_current(None);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ TCB::WriteRegisters resume cancels stale reply wait\n");
    }

    #[inline(never)]
    fn tcb_set_space_and_bind_notification() {
        let invoker = setup_invoker(0);
        let target = unsafe {
            let t = crate::tcb::Tcb::default();
            KERNEL.get().scheduler.admit(t)
        };
        let target_cap = Cap::Thread {
            tcb: crate::cap::PPtr::<crate::cap::Tcb>::new(target.0 as u64).unwrap(),
        };

        // Plant caps in invoker's CSpace:
        //   slot 1: a CNode cap (target's new cspace_root)
        //   slot 2: a Notification cap (for BindNotification)
        unsafe {
            let s = KERNEL.get();
            // Use cnode index 1 as the *target's* cspace_root.
            let new_cnode_cap = Cap::CNode {
                ptr: KernelState::cnode_ptr(1),
                radix: 5,
                guard_size: 59,
                guard: 0,
            };
            s.cnodes[0].0[1].set_cap(&new_cnode_cap);
            s.cnodes[0].0[2].set_cap(&Cap::Notification {
                ptr: KernelState::ntfn_ptr(5),
                badge: crate::cap::Badge(0),
                rights: crate::cap::NotificationRights {
                    can_send: true,
                    can_receive: true,
                },
            });
        }

        // SetSpace(fault_ep=0, cnode_cptr=1, vspace_cptr=0)
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBSetSpace as u64) << 12,
            a2: 0,
            a3: 1,
            a4: 0,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("set space");
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            match t.cspace_root() {
                Cap::CNode { ptr, .. } if ptr == KernelState::cnode_ptr(1) => {}
                other => panic!("expected new cspace, got {:?}", other),
            }
        }

        // BindNotification(ntfn_cptr=2)
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBBindNotification as u64) << 12,
            a2: 2,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("bind ntfn");
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            assert_eq!(t.bound_notification, Some(5));
        }

        // Double-bind rejected.
        let r = decode_invocation(target_cap, &args, invoker);
        assert!(matches!(
            r,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_DeleteFirst
            }))
        ));

        // Unbind clears the slot.
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBUnbindNotification as u64) << 12,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("unbind");
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            assert_eq!(t.bound_notification, None);
            teardown_invoker(target);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ TCB::SetSpace + Bind/UnbindNotification\n");
    }

    /// Phase 27 — `TCB::SetSpace` with a typed `Cap::PML4` writes the
    /// PML4's physical address into the target TCB's `cpu_context.cr3`.
    /// The syscall return path uses that as CR3 on resume.
    #[inline(never)]
    fn tcb_set_space_pml4_pins_cr3() {
        let invoker = setup_invoker(0);
        let target = unsafe {
            let mut t = crate::tcb::Tcb::default();
            t.priority = 80;
            KERNEL.get().scheduler.admit(t)
        };
        let target_cap = Cap::Thread {
            tcb: PPtr::<crate::cap::Tcb>::new(target.0 as u64).unwrap(),
        };

        // Plant a PML4 cap at slot 3 of the invoker's CNode.
        let pml4_paddr = 0x0000_0000_00C0_0000u64;
        unsafe {
            mapping_catalog_specs::root(1, pml4_paddr, 3);
        }

        // SetSpace(fault_ep=0, cnode_cptr=0, vspace_cptr=3)
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBSetSpace as u64) << 12,
            a2: 0,
            a3: 0,
            a4: 3,
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("set vspace");
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            assert_eq!(t.cpu_context.cr3, pml4_paddr);
            assert!(matches!(t.vspace_root(), Cap::PML4 { .. }));
            assert_eq!(crate::asid::pml4_refcount(1), 2);
        }

        // SetSpace with a non-PML4 vspace cap (a CNode) is rejected.
        unsafe {
            KERNEL.get().cnodes[0].0[4].set_cap(&Cap::CNode {
                ptr: KernelState::cnode_ptr(1),
                radix: 5,
                guard_size: 59,
                guard: 0,
            });
        }
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBSetSpace as u64) << 12,
            a2: 0,
            a3: 0,
            a4: 4,
            ..Default::default()
        };
        let r = decode_invocation(target_cap, &args, invoker);
        assert!(matches!(
            r,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_InvalidCapability
            }))
        ));
        // A rejected VSpace must not publish the proposed fault or CSpace changes either.
        let (before_fault, before_cspace, before_root) = unsafe {
            let s = KERNEL.get();
            let endpoint = s.alloc_endpoint().unwrap();
            let held_fault = Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(endpoint),
                badge: Badge(0x1234),
                rights: EndpointRights {
                    can_send: true, can_receive: true,
                    can_grant: true, can_grant_reply: true,
                },
            };
            bind_invoker_cap(s, target, TcbSlot::FaultHandler, held_fault, 0);
            let target = s.scheduler.slab.get(target);
            (held_fault, target.cspace_root(), target.vspace_root())
        };
        let rejected = SyscallArgs {
            a1: (InvocationLabel::TCBSetSpace as u64) << 12,
            a2: 0,
            a3: 4,
            a4: 4,
            ..Default::default()
        };
        assert!(matches!(decode_invocation(target_cap, &rejected, invoker),
            Err(KException::SyscallError(SyscallError { code: seL4_Error::seL4_InvalidCapability }))));
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            assert_eq!(t.cpu_context.cr3, pml4_paddr);
            assert_eq!(t.fault_handler_cap(), before_fault);
            assert_eq!(t.cspace_root(), before_cspace);
            assert_eq!(t.vspace_root(), before_root);
            assert_eq!(crate::asid::pml4_refcount(1), 2);
            teardown_invoker(target);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ TCB::SetSpace pins CR3 from a Cap::PML4\n");
    }

    /// Compact Configure derives the fault handler from the authenticated supplied CSpace.
    #[inline(never)]
    fn tcb_configure_one_shot_setup() {
        let invoker = setup_invoker(0);
        let target = unsafe {
            let t = crate::tcb::Tcb::default();
            KERNEL.get().scheduler.admit(t)
        };
        let target_cap = Cap::Thread {
            tcb: PPtr::<crate::cap::Tcb>::new(target.0 as u64).unwrap(),
        };
        // Plant a CNode at slot 4 and a PML4 at slot 5 in the invoker.
        let cnode_cap = Cap::CNode {
            ptr: KernelState::cnode_ptr(2),
            radix: 5,
            guard_size: 59,
            guard: 0,
        };
        let pml4_paddr = 0x0000_0000_00DD_0000u64;
        unsafe {
            KERNEL.get().cnodes[0].0[4].set_cap(&cnode_cap);
            mapping_catalog_specs::root(1, pml4_paddr, 5);
            let s = KERNEL.get();
            let endpoint = s.alloc_endpoint().unwrap();
            s.cnodes[2].0[6].set_cap(&Cap::Endpoint {
                ptr: KernelState::endpoint_ptr(endpoint), badge: Badge(0xCAFE),
                rights: EndpointRights { can_send: true, can_receive: false,
                    can_grant: false, can_grant_reply: true },
            });
        }
        // Configure(target, fault_ep=6, cspace=4, vspace=5,
        //           a5=prio 75 | mcp 200 << 8).
        let args = SyscallArgs {
            a1: (InvocationLabel::TCBConfigure as u64) << 12,
            a2: 6,
            a3: 4,
            a4: 5,
            a5: 75 | (200u64 << 8),
            ..Default::default()
        };
        decode_invocation(target_cap, &args, invoker).expect("Configure");
        unsafe {
            let t = KERNEL.get().scheduler.slab.get(target);
            assert_eq!(t.fault_handler_cap(), KERNEL.get().cnodes[2].0[6].cap());
            assert!(matches!(t.cspace_root(), Cap::CNode { .. }));
            assert_eq!(t.cpu_context.cr3, pml4_paddr);
            assert_eq!(t.priority, 75);
            assert_eq!(t.mcp, 200);
            assert_eq!(crate::asid::pml4_refcount(1), 2);
            teardown_invoker(target);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ compact Configure derives fault, CSpace and VSpace authority\n");
    }

    /// Phase 32c — bind a SchedContext to a TCB.
    ///   1. Retype an Untyped → SchedContext (slot 7).
    ///   2. Plant a TCB cap (slot 8) referring to a freshly admitted
    ///      Tcb in the slab.
    ///   3. Invoke `SchedContextBind(target=SC slot 7, tcb=slot 8)`.
    ///   4. Verify the TCB's `.sc` is Some(idx) and the SC's
    ///      `bound_tcb` is the TCB id.
    ///   5. `Unbind` clears both sides.
    #[inline(never)]
    fn sched_context_bind_unbind() {
        use crate::cap::{SchedContextStorage, UntypedStorage};

        let invoker = setup_invoker(0);

        // Plant an Untyped at slot 0 (radix-5 CNode covers ample
        // space for one SchedContext).
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&Cap::Untyped {
                ptr: PAddr::<UntypedStorage>::new(0x0060_0000),
                block_bits: 14,
                free_index: 0,
                is_device: false,
            });
        }

        // Retype Untyped → SchedContext at slot 7.
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: crate::object_type::ObjectType::SchedContext.to_word(),
            a3: ((crate::object_type::MIN_SCHED_CONTEXT_BITS as u64) << 32) | 1,
            a4: 7,
            ..Default::default()
        };
        let ut_cap = unsafe { KERNEL.get().cnodes[0].0[0].cap() };
        decode_invocation(ut_cap, &args, invoker).expect("retype SC");
        let sc_cap = unsafe { KERNEL.get().cnodes[0].0[7].cap() };
        let sc_idx = match sc_cap {
            Cap::SchedContext { ptr, .. } => {
                let _: PPtr<SchedContextStorage> = ptr;
                KernelState::sched_context_index(ptr)
            }
            other => panic!("expected Cap::SchedContext, got {:?}", other),
        };

        // Admit a target TCB and stash its cap at slot 8.
        let target_tcb = unsafe {
            let mut t = crate::tcb::Tcb::default();
            t.priority = 50;
            KERNEL.get().scheduler.admit(t)
        };
        unsafe {
            KERNEL.get().cnodes[0].0[8].set_cap(&Cap::Thread {
                tcb: PPtr::<crate::cap::Tcb>::new(target_tcb.0 as u64).unwrap(),
            });
        }

        // SchedContextBind(target_sc=slot 7, tcb=slot 8).
        let args = SyscallArgs {
            a1: (InvocationLabel::SchedContextBind as u64) << 12,
            a2: 8, // tcb cap_ptr
            ..Default::default()
        };
        decode_invocation(sc_cap, &args, invoker).expect("bind ok");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.slab.get(target_tcb).sc, Some(sc_idx as u16));
            assert_eq!(s.sched_contexts[sc_idx].bound_tcb, Some(target_tcb));
        }

        // Re-binding the SC (or another SC to this TCB) →
        // IllegalOperation (upstream decodeSchedContext_Bind;
        // SCHED_CONTEXT_0003).
        let r = decode_invocation(sc_cap, &args, invoker);
        assert!(matches!(
            r,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_IllegalOperation
            }))
        ));

        // Unbind clears both sides.
        let args = SyscallArgs {
            a1: (InvocationLabel::SchedContextUnbind as u64) << 12,
            ..Default::default()
        };
        decode_invocation(sc_cap, &args, invoker).expect("unbind ok");
        unsafe {
            let s = KERNEL.get();
            assert_eq!(s.scheduler.slab.get(target_tcb).sc, None);
            assert_eq!(s.sched_contexts[sc_idx].bound_tcb, None);
            // Clean up.
            teardown_thread_in(s, target_tcb);
        }
        teardown_invoker(invoker);
        arch::log("  ✓ SchedContextBind / Unbind\n");
    }

    #[inline(never)]
    fn sched_context_consumed_and_runtime_reports() {
        let invoker = setup_invoker(0);
        let (sc_idx, sc_cap) = unsafe {
            let s = KERNEL.get();
            let sc_idx = s.alloc_sched_context().expect("SC pool");
            let sc = &mut s.sched_contexts[sc_idx];
            *sc = crate::sched_context::SchedContext::new(10, 10);
            sc.consumed = 9;
            sc.bound_consumed = 7;
            sc.donated_consumed = 2;
            (
                sc_idx,
                Cap::SchedContext {
                    ptr: KernelState::sched_context_ptr(sc_idx),
                    size_bits: crate::object_type::MIN_SCHED_CONTEXT_BITS as u8,
                },
            )
        };

        let consumed = SyscallArgs {
            a1: (InvocationLabel::SchedContextConsumed as u64) << 12,
            ..Default::default()
        };
        decode_invocation(sc_cap, &consumed, invoker).expect("Consumed");
        unsafe {
            let s = KERNEL.get();
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(inv.ipc_length, 1);
            assert_eq!(inv.msg_regs[0], 9_000);
            assert_eq!(s.sched_contexts[sc_idx].consumed, 0);
            assert_eq!(s.sched_contexts[sc_idx].bound_consumed, 7);
            assert_eq!(s.sched_contexts[sc_idx].donated_consumed, 2);
        }

        let runtime = SyscallArgs {
            a1: (InvocationLabel::SchedContextReadRuntime as u64) << 12,
            ..Default::default()
        };
        decode_invocation(sc_cap, &runtime, invoker).expect("ReadRuntime");
        unsafe {
            let s = KERNEL.get();
            let inv = s.scheduler.slab.get(invoker);
            assert_eq!(inv.ipc_length, 2);
            assert_eq!(inv.msg_regs[0], 7_000);
            assert_eq!(inv.msg_regs[1], 2_000);
            s.free_sched_context(sc_idx);
        }

        teardown_invoker(invoker);
        arch::log("  ✓ SchedContext consumed reset + cumulative runtime split\n");
    }

    #[inline(never)]
    fn sched_control_reads_processor_time() {
        let invoker = setup_invoker(0);
        let read = SyscallArgs {
            a1: (InvocationLabel::SchedControlReadProcessorTime as u64) << 12,
            ..Default::default()
        };
        let core = crate::arch::get_cpu_id();
        let (idle, total) = crate::sched_context::cpu_ticks(core as usize).unwrap();
        decode_invocation(Cap::SchedControl { core }, &read, invoker).expect("ReadProcessorTime");
        unsafe {
            let inv = KERNEL.get().scheduler.slab.get(invoker);
            assert_eq!(inv.ipc_length, 2);
            assert_eq!((inv.msg_regs[0], inv.msg_regs[1]), (idle * 1000, total * 1000));
        }
        let no_cpu = Cap::SchedControl { core: crate::smp::MAX_CPUS as u32 };
        assert!(decode_invocation(no_cpu, &read, invoker).is_err());
        teardown_invoker(invoker);
        arch::log("  ✓ SchedControl reads its CPU's idle and total time\n");
    }

    /// Phase 32d — SchedControl::Configure programs an SC's
    /// period+budget. We retype an SC, plant a SchedControl cap
    /// in slot 9, then invoke Configure to set period=100 ms,
    /// budget=20 ms; the SC's fields should reflect the values
    /// and a single ready refill should be queued.
    #[inline(never)]
    fn sched_control_configure_sets_period_budget() {
        use crate::cap::UntypedStorage;

        let invoker = setup_invoker(0);

        // Plant Untyped at slot 0 + retype to SchedContext at slot 7.
        unsafe {
            KERNEL.get().cnodes[0].0[0].set_cap(&Cap::Untyped {
                ptr: PAddr::<UntypedStorage>::new(0x0070_0000),
                block_bits: 14,
                free_index: 0,
                is_device: false,
            });
        }
        let ut_cap = unsafe { KERNEL.get().cnodes[0].0[0].cap() };
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            a2: crate::object_type::ObjectType::SchedContext.to_word(),
            a3: ((crate::object_type::MIN_SCHED_CONTEXT_BITS as u64) << 32) | 1,
            a4: 7,
            ..Default::default()
        };
        decode_invocation(ut_cap, &args, invoker).expect("retype SC");

        // Plant a SchedControl singleton cap at slot 9.
        unsafe {
            KERNEL.get().cnodes[0].0[9].set_cap(&Cap::SchedControl { core: 0 });
        }
        let sched_control = Cap::SchedControl { core: 0 };

        // Invoke Configure(target=slot 7, budget=20, period=100).
        // ABI: a0 = invoking SchedControl cptr (looked up by
        // handle_send), a2 = target SC cptr, a3 = budget, a4 = period.
        let args = SyscallArgs {
            a1: (InvocationLabel::SchedControlConfigureFlags as u64) << 12,
            a2: 7,   // target SC cap_ptr
            a3: 20,  // budget
            a4: 100, // period
            ..Default::default()
        };
        decode_invocation(sched_control, &args, invoker).expect("configure ok");

        // Verify the SC got reprogrammed.
        let sc_idx = match unsafe { KERNEL.get().cnodes[0].0[7].cap() } {
            Cap::SchedContext { ptr, .. } => KernelState::sched_context_index(ptr),
            _ => panic!("expected SchedContext at slot 7"),
        };
        unsafe {
            let sc = &KERNEL.get().sched_contexts[sc_idx];
            assert_eq!(sc.budget, 20);
            assert_eq!(sc.period, 100);
            assert_eq!(sc.count, 1, "should have one ready refill");
            assert_eq!(sc.refills[0].amount, 20);
            assert_eq!(sc.refills[0].release_time, 0);
        }

        // budget > period is rejected as RangeError.
        let args = SyscallArgs {
            a1: (InvocationLabel::SchedControlConfigureFlags as u64) << 12,
            a2: 7,
            a3: 200, // budget
            a4: 100, // period
            ..Default::default()
        };
        let r = decode_invocation(sched_control, &args, invoker);
        assert!(matches!(
            r,
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_RangeError
            }))
        ));

        teardown_invoker(invoker);
        arch::log("  ✓ SchedControl::ConfigureFlags sets period/budget\n");
    }

    #[inline(never)]
    fn unsupported_label_returns_illegal() {
        let invoker = setup_invoker(0);
        let cnode_cap = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        // Pick a cap-type-irrelevant label (UntypedRetype on a CNode).
        let args = SyscallArgs {
            a1: (InvocationLabel::UntypedRetype as u64) << 12,
            ..Default::default()
        };
        let r = decode_invocation(cnode_cap, &args, invoker);
        match r {
            Err(KException::SyscallError(SyscallError {
                code: seL4_Error::seL4_IllegalOperation,
            })) => {}
            other => panic!("expected IllegalOperation, got {:?}", other),
        }
        teardown_invoker(invoker);
        arch::log("  ✓ unsupported invocation surfaces IllegalOperation\n");
    }
}
