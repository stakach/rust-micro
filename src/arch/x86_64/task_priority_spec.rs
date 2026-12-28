//! The real emulation and invocation against owned page tables of one thread.

use super::*;
use crate::cte::TcbSlot;
use crate::kernel::KERNEL;
use crate::syscall_handler::SyscallArgs;
use crate::syscalls::InvocationLabel;
use crate::tcb::{TcbId, ThreadStateType};

#[repr(C, align(4096))]
struct Page([u8; 4096]);
/// Root, three tables, two pages of code, a writable and a read-only data page.
static mut PAGES: [Page; 8] = [const { Page([0; 4096]) }; 8];

const CODE: u64 = 0x40_0000;
const WRITABLE: u64 = CODE + 0x2000;
const READ_ONLY: u64 = CODE + 0x3000;
const ABSENT: u64 = CODE + 0x4000;
const OFFSET: usize = 0x123;

fn page(index: usize) -> *mut u8 {
    unsafe { core::ptr::addr_of_mut!(PAGES[index]) as *mut u8 }
}

fn physical(index: usize) -> u64 {
    crate::arch::virt_to_phys(page(index) as u64)
}

fn map(table: usize, slot: usize, target: usize, bits: u64) {
    unsafe { (page(table) as *mut u64).add(slot).write_volatile(physical(target) | bits) };
}

fn byte(index: usize) -> *mut u8 {
    unsafe { page(index).add(OFFSET) }
}

fn sample() -> UserContext {
    let mut context = UserContext::default();
    for number in 0..16 {
        *register(&mut context, number) = 0x1111_0000_0000_0000 + u64::from(number);
    }
    context.rflags = 0x346;
    context.rip = CODE;
    context
}

fn same(left: &UserContext, right: &UserContext) -> bool {
    let (mut left, mut right) = (*left, *right);
    left.rip == right.rip
        && left.rflags == right.rflags
        && (0..16).all(|n| *register(&mut left, n) == *register(&mut right, n))
}

fn code(ip: u64, bytes: [u8; 4]) {
    for (address, value) in (ip..).zip(bytes) {
        let index = 4 + ((address - CODE) >> 12) as usize;
        unsafe { page(index).add((address & 4095) as usize).write_volatile(value) };
    }
}

/// Run `bytes` at `ip` with `context`; the registers afterwards, or None for a fault.
fn run(thread: TcbId, ip: u64, bytes: [u8; 4], mut context: UserContext) -> Option<UserContext> {
    code(ip, bytes);
    context.rip = ip;
    let tcb = unsafe { KERNEL.get().scheduler.slab.get_mut(thread) };
    tcb.user_context = context;
    let done = emulate(tcb);
    assert!(done || same(&tcb.user_context, &context), "a refusal changes no register");
    done.then_some(tcb.user_context)
}

fn name(thread: TcbId, address: u64) -> bool {
    let args = SyscallArgs {
        a1: (InvocationLabel::X86TCBSetTaskPriorityByte as u64) << 12 | 1,
        a2: address,
        ..SyscallArgs::default()
    };
    unsafe { crate::invocation::invoke_task_priority_for_spec(KERNEL.get(), thread, &args) }
}

fn encoding(number: u8, write: bool) -> [u8; 4] {
    [0x44 | number >> 3, 0x0f, if write { 0x22 } else { 0x20 }, 0xc0 | number & 7]
}

fn every_register_reads_and_writes_the_byte(thread: TcbId) {
    for number in 0..16u8 {
        unsafe { byte(6).write_volatile(number) };
        let before = sample();
        let mut read = run(thread, CODE, encoding(number, false), before).expect("a CR8 read");
        assert_eq!(*register(&mut read, number), u64::from(number));
        let mut expected = before;
        *register(&mut expected, number) = u64::from(number);
        expected.rip = CODE + 4;
        assert!(same(&read, &expected), "only the target register and RIP change");

        let mut context = sample();
        *register(&mut context, number) = u64::from(15 - number);
        let mut after = run(thread, CODE, encoding(number, true), context).expect("a CR8 write");
        assert_eq!(unsafe { byte(6).read_volatile() }, 15 - number);
        after.rip = CODE;
        assert!(same(&after, &context), "a write changes only RIP");
    }
}

fn anything_else_stays_a_fault(thread: TcbId) {
    unsafe { byte(6).write_volatile(2) };
    for bytes in [
        [0x0f, 0x20, 0xc0, 0x90], // mov rax, cr0
        [0x40, 0x0f, 0x20, 0xc0], // mov rax, cr0 with an empty prefix
        [0x44, 0x0f, 0x20, 0xc8], // a control register that does not exist
        [0x44, 0x0f, 0x20, 0x00], // a memory form
        [0x44, 0x0f, 0x21, 0xc0], // a debug register
        [0xfa, 0x90, 0x90, 0x90], // cli
    ] {
        assert!(run(thread, CODE, bytes, sample()).is_none());
    }
    let mut high = sample();
    high.rax = 16;
    assert!(run(thread, CODE, encoding(0, true), high).is_none());
    assert_eq!(unsafe { byte(6).read_volatile() }, 2);
    unsafe { byte(6).write_volatile(16) };
    assert!(run(thread, CODE, encoding(0, false), sample()).is_none());
    unsafe { byte(6).write_volatile(2) };
}

fn the_page_tables_decide(thread: TcbId) {
    // An instruction may cross into the next page, which then has to be there.
    assert!(run(thread, CODE + 0xffe, encoding(3, false), sample()).is_some());
    map(3, 1, 5, 4);
    assert!(run(thread, CODE + 0xffe, encoding(3, false), sample()).is_none());
    map(3, 1, 5, 5);

    unsafe { byte(7).write_volatile(9) };
    assert!(name(thread, READ_ONLY + OFFSET as u64));
    let read = run(thread, CODE, encoding(0, false), sample()).expect("a readable byte");
    assert_eq!(read.rax, 9);
    let mut low = sample();
    low.rax = 1;
    assert!(run(thread, CODE, encoding(0, true), low).is_none());
    assert_eq!(unsafe { byte(7).read_volatile() }, 9);

    assert!(name(thread, ABSENT));
    assert!(run(thread, CODE, encoding(0, false), sample()).is_none());
    assert!(!name(thread, 1 << 47), "a kernel address is refused");
    assert!(name(thread, 0));
    assert!(run(thread, CODE, encoding(0, false), sample()).is_none(), "0 names no byte");
}

pub fn test_task_priority_byte() {
    let mut owners = crate::asid::spec::RootOwners::new();
    for index in 0..8 {
        unsafe { page(index).write_bytes(0, 4096) };
    }
    owners.root(physical(0));
    let source = owners.root_source(physical(0));
    map(0, 0, 1, 7);
    map(1, 0, 2, 7);
    map(2, 2, 3, 7);
    for (slot, bits) in [(0, 5), (1, 5), (2, 7), (3, 5)] {
        map(3, slot, 4 + slot, bits);
    }
    let thread = unsafe {
        let state = KERNEL.get();
        let mut tcb = Tcb::default();
        tcb.state = ThreadStateType::Inactive;
        let thread = state.scheduler.admit(tcb);
        crate::invocation::derive_tcb_cap(state, thread, TcbSlot::VSpace, Some(source), 0).unwrap();
        thread
    };
    assert!(run(thread, CODE, encoding(0, false), sample()).is_none(), "off for a new thread");
    assert!(name(thread, WRITABLE + OFFSET as u64));
    every_register_reads_and_writes_the_byte(thread);
    anything_else_stays_a_fault(thread);
    the_page_tables_decide(thread);

    assert!(name(thread, WRITABLE));
    unsafe {
        let tcb = KERNEL.get().scheduler.slab.get_mut(thread);
        tcb.update_cap_cache(TcbSlot::VSpace, tcb.vspace_root());
        assert_eq!(tcb.task_priority, 0, "a new VSpace has no byte");
        crate::invocation::retire_tcb(KERNEL.get(), thread);
    }
    drop(owners);
    crate::arch::log("  checked CR8 accesses use the thread's own task priority byte\n");
}
