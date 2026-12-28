use super::*;

/// `TCBSetTaskPriorityByte`: one word, the address in the target's VSpace, or 0 for none.
pub(super) fn invoke(
    s: &mut KernelState,
    target: u64,
    args: &SyscallArgs,
    invoker: TcbId,
) -> KResult<()> {
    const _: () = assert!(InvocationLabel::X86TCBSetTaskPriorityByte as u64 == 79);
    const USER_END: u64 = 1 << 47;
    if args.a1 != ((InvocationLabel::X86TCBSetTaskPriorityByte as u64) << 12 | 1)
        || s.scheduler.slab.get(invoker).pending_extra_caps_count != 0
        || args.a2 >= USER_END
    {
        return Err(tcb_cap_error(seL4_Error::seL4_InvalidArgument));
    }
    let target = u16::try_from(target)
        .ok()
        .map(TcbId)
        .filter(|id| s.scheduler.slab.try_get(*id).is_some())
        .ok_or_else(|| tcb_cap_error(seL4_Error::seL4_InvalidCapability))?;
    s.scheduler.slab.get_mut(target).task_priority = args.a2;
    s.scheduler.slab.get_mut(invoker).ipc_length = 0;
    Ok(())
}

/// The invocation on `thread`, asked by the thread itself.
#[cfg(feature = "spec")]
pub(crate) fn invoke_for_spec(s: &mut KernelState, thread: TcbId, args: &SyscallArgs) -> bool {
    invoke(s, u64::from(thread.0), args, thread).is_ok()
}
