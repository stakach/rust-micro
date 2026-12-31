//! Live ring-3 threads that go back and forth between 64-bit and 32-bit code, as `wow64cpu.dll`
//! does: a far jump in, `fs:` for the 32-bit TEB, a far jump out.
//!
//! Two of them share AP1. Interrupts stop them in either kind of code, and each must find its
//! own TEB behind `fs:` when it goes on, whether it loads FS again or not.

use super::map_user_4k_into_pml4;
use crate::arch::x86_64::paging::{install_kernel_page_tables, kernel_virt_to_phys};
use crate::arch::x86_64::syscall_entry::UserContext;
use crate::arch::x86_64::user_selectors::{FLAGS_CODE32, USER32_CS, USER_CS};
use crate::asid::spec::RootOwners;
use crate::kernel::KERNEL;
use crate::sched_context::{Refill, SchedContext};
use crate::tcb::{Tcb, TcbId, ThreadStateType};
use core::sync::atomic::{AtomicU32, Ordering};

/// Below 4 GiB, where 32-bit code can reach them.
const CODE: u64 = 0x0040_0000;
const TEB: [u64; 2] = [0x0041_0000, 0x0042_0000];
const STACK_TOP: u64 = 0xff0;

/// One page per thread: the TEB (its own address at 0x18), results, and the stack above.
#[repr(C, align(4096))]
struct ThreadPage {
    _head: [u32; 6],
    self_pointer: AtomicU32,
    _pad: AtomicU32,
    /// Rounds that ended with every check passed.
    rounds: AtomicU32,
    /// The number of the check that failed.
    failed: AtomicU32,
    /// Set by the spec: execute SYSCALL in 32-bit code.
    trap: AtomicU32,
    _rest: [u32; 1013],
}
const _: () = assert!(core::mem::size_of::<ThreadPage>() == 4096);

static mut PAGES: [ThreadPage; 2] = [const {
    ThreadPage {
        _head: [0; 6],
        self_pointer: AtomicU32::new(0),
        _pad: AtomicU32::new(0),
        rounds: AtomicU32::new(0),
        failed: AtomicU32::new(0),
        trap: AtomicU32::new(0),
        _rest: [0; 1013],
    }
}; 2];

#[repr(C, align(4096))]
struct CodePage([u8; 4096]);
static mut CODE_PAGE: CodePage = CodePage([0; 4096]);

extern "C" {
    static compat_probe_start: u8;
    static compat_probe_trap: u8;
    static compat_probe_end: u8;
}

// RDI holds the TEB for good. R12 holds a 64-bit value that 32-bit code cannot see and the
// kernel must keep.
core::arch::global_asm!(
    ".pushsection .rodata.compat_probe, \"a\"",
    ".globl compat_probe_start, compat_probe_trap, compat_probe_end",
    ".code64",
    "compat_probe_start:",
    "movabsq $0x1122334455667788, %r12",
    "20: ljmpl *30f(%rip)",
    ".code32",
    "21:",
    // The segments as the kernel left them.
    "movl $1, %ebx",
    "cmpl %fs:0x18, %edi",
    "jne 29f",
    "movl $7, %ebx",
    "movw %ds, %ax",
    "movw %es, %cx",
    "movw %ss, %dx",
    "cmpw $0x2b, %ax",
    "jne 29f",
    "cmpw $0x2b, %cx",
    "jne 29f",
    "cmpw $0x2b, %dx",
    "jne 29f",
    // Spin, so that interrupts find this code, and look again.
    "movl $1000000, %ecx",
    "22: decl %ecx",
    "jnz 22b",
    "movl $2, %ebx",
    "cmpl %fs:0x18, %edi",
    "jne 29f",
    // FS from the descriptor.
    "movl $3, %ebx",
    "movl $0x53, %eax",
    "movw %ax, %fs",
    "cmpl %fs:0x18, %edi",
    "jne 29f",
    // Stack, string and data segments.
    "movl $4, %ebx",
    "pushl $0x5aa55aa5",
    "popl %eax",
    "cmpl $0x5aa55aa5, %eax",
    "jne 29f",
    "movl $5, %ebx",
    "movw %cs, %ax",
    "cmpw $0x23, %ax",
    "jne 29f",
    "cmpl $0, %fs:0x28",
    "jne 28f",
    "ljmpl $0x33, ${code} + (23f - compat_probe_start)",
    "28:",
    "compat_probe_trap:",
    "syscall",
    "29: movl %ebx, 0x24(%edi)",
    "27: jmp 27b",
    ".code64",
    "23:",
    "movl $6, %ebx",
    "movabsq $0x1122334455667788, %rax",
    "cmpq %rax, %r12",
    "jne 24f",
    "lock incl 0x20(%rdi)",
    // Leave other data segments behind, and SysYield: on through SYSCALL and SYSRETQ.
    "xorl %eax, %eax",
    "movw %ax, %ds",
    "movw %ax, %es",
    "movq $-11, %rdx",
    "syscall",
    "jmp 20b",
    "24: movl %ebx, 0x24(%rdi)",
    "25: jmp 25b",
    "30: .long {code} + (21b - compat_probe_start)",
    ".word 0x23",
    "compat_probe_end:",
    ".popsection",
    code = const CODE,
    options(att_syntax),
);

fn page(index: usize) -> &'static ThreadPage {
    unsafe { &*(&raw const PAGES[index]) }
}

/// Caller holds the BKL and keeps the owners until the threads are gone.
unsafe fn launch() -> ([TcbId; 2], [RootOwners; 2]) {
    install_kernel_page_tables();
    let start = &raw const compat_probe_start;
    let length = (&raw const compat_probe_end) as usize - start as usize;
    core::ptr::copy_nonoverlapping(start, (&raw mut CODE_PAGE) as *mut u8, length);
    let pml4 = crate::arch::x86_64::paging::make_user_pml4();
    map_user_4k_into_pml4(
        pml4, CODE, kernel_virt_to_phys((&raw const CODE_PAGE) as u64), false, false,
    );
    for (index, &teb) in TEB.iter().enumerate() {
        page(index).self_pointer.store(teb as u32, Ordering::Relaxed);
        let physical = kernel_virt_to_phys(page(index) as *const ThreadPage as u64);
        map_user_4k_into_pml4(pml4, teb, physical, true, true);
    }
    let mut owners = [const { None }; 2];
    let ids = core::array::from_fn(|index| {
        let mut owner = RootOwners::new();
        let root = owner.root_source(pml4);
        let mut t = Tcb::default();
        t.priority = 100;
        t.state = ThreadStateType::Running;
        t.affinity = 1;
        t.cpu_context.fs_base = TEB[index];
        t.user_context = UserContext::for_entry(CODE, TEB[index] + STACK_TOP, TEB[index]);
        let s = KERNEL.get();
        // Without a scheduling context a thread that wakes up is not queued.
        let context = s.alloc_sched_context().expect("scheduling context");
        s.sched_contexts[context] = SchedContext::new(1_000_000, 1_000_000);
        s.sched_contexts[context].push(Refill { release_time: 0, amount: 1_000_000 }).unwrap();
        t.sc = Some(context as u16);
        let id = s.scheduler.admit(t);
        s.sched_contexts[context].bound_tcb = Some(id);
        crate::invocation::derive_tcb_cap(s, id, crate::cte::TcbSlot::VSpace, Some(root), 0)
            .unwrap();
        owners[index] = Some(owner);
        id
    });
    crate::smp::kick_cpu(1);
    (ids, owners.map(Option::unwrap))
}

fn wait(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..2_000_000_000u64 {
        if done() {
            return;
        }
        for index in 0..2 {
            let failed = page(index).failed.load(Ordering::Acquire);
            assert_eq!(failed, 0, "32-bit code of thread {index}: check {failed}");
        }
        core::hint::spin_loop();
    }
    crate::arch::log(what);
    panic!("no progress in 32-bit code: {what}");
}

fn with_kernel<T>(f: impl FnOnce(&mut crate::kernel::KernelState) -> T) -> T {
    crate::smp::bkl_acquire();
    let result = f(unsafe { KERNEL.get() });
    crate::smp::bkl_release();
    result
}

/// Rounds each thread still has to finish from here.
fn both_go_on(rounds: u32) {
    let target: [u32; 2] =
        core::array::from_fn(|index| page(index).rounds.load(Ordering::Acquire) + rounds);
    wait("rounds", || {
        (0..2).all(|index| page(index).rounds.load(Ordering::Acquire) >= target[index])
    });
}

/// Runs with the BKL free and at least two CPUs.
pub fn code32_threads_keep_mode_and_teb() {
    crate::smp::bkl_acquire();
    let (ids, owners) = unsafe { launch() };
    crate::smp::bkl_release();
    both_go_on(20);

    // Interrupts pass the CPU from the 32-bit code of one thread to that of the other: a more
    // urgent thread wakes up while the first one runs.
    let set_priority = |s: &mut crate::kernel::KernelState, priority| unsafe {
        crate::smp::remote_tcb_stall(s, ids[1]);
        s.scheduler.block(ids[1], ThreadStateType::Inactive);
        s.scheduler.slab.get_mut(ids[1]).priority = priority;
    };
    for _ in 0..200 {
        with_kernel(|s| set_priority(s, 101));
        crate::smp::kick_cpu(1);
        for _ in 0..20_000 { core::hint::spin_loop(); }
        with_kernel(|s| s.scheduler.make_runnable(ids[1]));
        crate::smp::kick_cpu(1);
        for _ in 0..20_000 { core::hint::spin_loop(); }
    }
    with_kernel(|s| {
        set_priority(s, 100);
        s.scheduler.make_runnable(ids[1]);
    });
    crate::smp::kick_cpu(1);
    both_go_on(20);

    // Stop a thread inside 32-bit code: its registers say so, and it goes on from there.
    let mut seen = [false; 2];
    wait("a stop in either code", || {
        with_kernel(|s| unsafe {
            crate::smp::remote_tcb_stall(s, ids[0]);
            let t = s.scheduler.slab.get(ids[0]);
            let code32 = t.user_context.cs == USER32_CS as u64;
            assert!(code32 || t.user_context.cs == USER_CS as u64);
            assert_eq!(crate::fault::resume_flags(t) & FLAGS_CODE32 != 0, code32);
            assert!(!code32 || t.use_iretq_resume, "SYSRETQ cannot enter 32-bit code");
            assert_eq!(t.user_context.r12, 0x1122_3344_5566_7788);
            seen[code32 as usize] = true;
        });
        crate::smp::kick_cpu(1);
        for _ in 0..5_000 { core::hint::spin_loop(); }
        seen == [true; 2]
    });
    both_go_on(20);

    // SYSCALL is no instruction of 32-bit code, whatever the processor makes of it.
    let trap = CODE
        + ((&raw const compat_probe_trap) as u64 - (&raw const compat_probe_start) as u64);
    for (index, &id) in ids.iter().enumerate() {
        page(index).trap.store(1, Ordering::Release);
        wait("the invalid opcode", || {
            with_kernel(|s| s.scheduler.slab.get(id).state == ThreadStateType::Inactive)
        });
        with_kernel(|s| {
            let t = s.scheduler.slab.get(id);
            assert_eq!(t.user_context.rip, trap);
            assert_eq!(t.user_context.cs, USER32_CS as u64);
            assert_eq!(t.user_context.rsp, TEB[index] + STACK_TOP);
        });
    }
    with_kernel(|s| unsafe {
        for id in ids {
            let context = s.scheduler.slab.get(id).sc.unwrap();
            crate::invocation::retire_tcb(s, id);
            s.free_sched_context(context as usize);
        }
        drop(owners);
    });
    crate::arch::log("  ✓ 32-bit code keeps its mode, stack and TEB under preemption\n");
}
