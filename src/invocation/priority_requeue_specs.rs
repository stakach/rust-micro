mod priority_requeue_specs {
    use super::*;
    use crate::tcb::ThreadStateType;

    /// A thread that got its answer is ready in front of its peers. Setting its priority, also
    /// to the value it has, puts it behind them: a server that did much work for one caller
    /// ends that caller's turn this way.
    pub(super) fn run() {
        unsafe {
            let invoker = setup_invoker(0);
            let s = KERNEL.get();
            let ready = || {
                let mut tcb = crate::tcb::Tcb::default();
                tcb.priority = 95;
                tcb.state = ThreadStateType::Running;
                tcb.sc = Some(0);
                KERNEL.get().scheduler.admit(tcb)
            };
            let (peer, busy) = (ready(), ready());
            let first = || {
                let s = KERNEL.get();
                s.scheduler.queues().peek_top_with_affinity(&s.scheduler.slab, 0)
            };
            s.scheduler.block(invoker, ThreadStateType::Inactive);
            s.scheduler.block(busy, ThreadStateType::BlockedOnReply);
            s.scheduler.make_runnable(busy);
            assert_eq!(first(), Some(busy));

            let args = SyscallArgs {
                a1: (InvocationLabel::TCBSetPriority as u64) << 12 | 1,
                a2: 95,
                ..Default::default()
            };
            let busy_cap = Cap::Thread { tcb: PPtr::new(busy.0 as u64).unwrap() };
            decode_invocation(busy_cap, &args, invoker).unwrap();
            assert_eq!(first(), Some(peer));
            assert_eq!(s.scheduler.slab.get(busy).priority, 95);
            assert_eq!(s.scheduler.queues().len_at(&s.scheduler.slab, 95), 2);

            teardown_thread_in(s, busy);
            teardown_thread_in(s, peer);
            teardown_invoker(invoker);
        }
        arch::log("  ✓ setting a ready thread's priority puts it behind its peers\n");
    }
}
