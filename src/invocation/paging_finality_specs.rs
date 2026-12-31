mod paging_finality_specs {
    use super::*;
    use crate::cap::{PPtr, PageTableStorage};
    use crate::cte::MdbId;

    fn scans() -> usize {
        crate::kernel::CTE_CURSOR_NEXT_CALLS.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// A mapped page table. Its VSpace is gone, so taking it out of there has nothing to do.
    fn table(paddr: u64) -> Cap {
        Cap::PageTable {
            ptr: PPtr::<PageTableStorage>::new(paddr).unwrap(),
            mapped: Some(0x8000_0000),
            asid: 7,
        }
    }

    fn invoke(invoker: TcbId, label: InvocationLabel, a2: u64, a3: u64) {
        let root = unsafe { KERNEL.get().scheduler.slab.get(invoker).cspace_root() };
        let args = SyscallArgs { a1: (label as u64) << 12, a2, a3, ..Default::default() };
        decode_invocation(root, &args, invoker).expect("CNode invocation");
    }

    #[inline(never)]
    fn deleting_the_only_cap_looks_at_no_other_slot() {
        let invoker = setup_invoker(0);
        unsafe { KERNEL.get().cnodes[0].0[2].set_cap(&table(0x4000_0000)); }
        let before = scans();
        invoke(invoker, InvocationLabel::CNodeMove, 3, 2);
        invoke(invoker, InvocationLabel::CNodeDelete, 3, 0);
        assert_eq!(scans(), before, "one deletion must not cost a walk of every CNode");
        unsafe { assert!(KERNEL.get().cnodes[0].0[3].cap().is_null()); }
        teardown_invoker(invoker);
    }

    /// The mark follows a moved cap, outlives the other cap, and ends with its own.
    #[inline(never)]
    fn a_copied_cap_is_the_last_only_when_the_others_are_gone() {
        let invoker = setup_invoker(0);
        let cap = table(0x4000_0000);
        let last = |slot: usize| unsafe {
            paging_cap_is_final(KERNEL.get(), MdbId::pack(0, slot as u32), &cap)
        };
        unsafe { KERNEL.get().cnodes[0].0[2].set_cap(&cap); }
        assert!(last(2));
        invoke(invoker, InvocationLabel::CNodeCopy, 4, 2);
        assert!(!last(2) && !last(4));
        invoke(invoker, InvocationLabel::CNodeMove, 5, 4);
        invoke(invoker, InvocationLabel::CNodeMove, 6, 2);
        assert!(!last(5) && !last(6));
        // The copy of a copy outlives both.
        invoke(invoker, InvocationLabel::CNodeCopy, 7, 5);
        invoke(invoker, InvocationLabel::CNodeDelete, 6, 0);
        assert!(!last(5) && !last(7));
        invoke(invoker, InvocationLabel::CNodeDelete, 5, 0);
        assert!(last(7));
        invoke(invoker, InvocationLabel::CNodeDelete, 7, 0);
        unsafe {
            for slot in 2..=7 {
                let slot = &KERNEL.get().cnodes[0].0[slot];
                assert!(slot.cap().is_null() && !slot.is_derived());
            }
        }
        teardown_invoker(invoker);
    }

    pub(super) fn run() {
        deleting_the_only_cap_looks_at_no_other_slot();
        a_copied_cap_is_the_last_only_when_the_others_are_gone();
        arch::log("  a paging cap that was never copied is known to be the last one\n");
    }
}
