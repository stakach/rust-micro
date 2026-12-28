//! `mov r64, cr8` and `mov cr8, r64` of a user thread, carried out on a byte of its own.
//!
//! CR8 is the processor's task priority. Kernel-mode code for another system reads and writes it
//! inline, and in user mode each access is a #GP. A thread that has a task priority byte gets the
//! access from the kernel: with the rights of its own page tables and on nothing but that byte.
//! Whatever is unusual stays an ordinary fault, with every register as it was.

use super::syscall_entry::UserContext;
use crate::debug_record::translate_x86_user_with;
use crate::tcb::Tcb;

const PRESENT_USER: u64 = 5;
const PRESENT_USER_WRITABLE: u64 = 7;
/// A task priority is four bits. The processor refuses any other value with a #GP as well.
const HIGHEST: u64 = 15;
const INSTRUCTION_BYTES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Access {
    /// The general register, as the instruction numbers it: 0 rax, 1 rcx, … 15 r15.
    register: u8,
    write: bool,
}

/// REX.R makes control register 0 of the encoding into CR8; REX.B extends the general register.
fn decode(bytes: [u8; INSTRUCTION_BYTES]) -> Option<Access> {
    let [rex, 0x0f, opcode @ (0x20 | 0x22), modrm] = bytes else {
        return None;
    };
    (rex & 0xf4 == 0x44 && modrm & 0xf8 == 0xc0).then_some(Access {
        register: modrm & 7 | (rex & 1) << 3,
        write: opcode == 0x22,
    })
}

fn register(context: &mut UserContext, number: u8) -> &mut u64 {
    match number {
        0 => &mut context.rax,
        1 => &mut context.rcx,
        2 => &mut context.rdx,
        3 => &mut context.rbx,
        4 => &mut context.rsp,
        5 => &mut context.rbp,
        6 => &mut context.rsi,
        7 => &mut context.rdi,
        8 => &mut context.r8,
        9 => &mut context.r9,
        10 => &mut context.r10,
        11 => &mut context.r11,
        12 => &mut context.r12,
        13 => &mut context.r13,
        14 => &mut context.r14,
        _ => &mut context.r15,
    }
}

/// The kernel's address of user byte `address`, while the caller excludes mapping changes.
fn linear(root: u64, address: u64, needed: u64) -> Option<*mut u8> {
    let entry = |table: u64, index: usize| {
        let table = super::paging::try_phys_to_lin(table)? as *const u64;
        // SAFETY: a page table the walk reached from a live root lies in the direct map.
        Some(unsafe { core::ptr::read_volatile(table.add(index)) })
    };
    let (physical, _) = translate_x86_user_with(root, address, needed, entry)?;
    Some(super::paging::try_phys_to_lin(physical)? as *mut u8)
}

/// Carry out the CR8 access that `tcb` stopped at, with its registers in `user_context`. False
/// changes nothing.
pub(super) fn emulate(tcb: &mut Tcb) -> bool {
    if tcb.task_priority == 0 || !tcb.has_current_vspace() {
        return false;
    }
    let root = tcb.vm_root_cr3();
    let ip = tcb.user_context.rip;
    let mut bytes = [0; INSTRUCTION_BYTES];
    for (byte, address) in bytes.iter_mut().zip(ip..) {
        let Some(code) = linear(root, address, PRESENT_USER) else {
            return false;
        };
        // SAFETY: the kernel's own mapping of a present page.
        *byte = unsafe { core::ptr::read_volatile(code) };
    }
    let Some(access) = decode(bytes) else {
        return false;
    };
    let needed = if access.write { PRESENT_USER_WRITABLE } else { PRESENT_USER };
    let Some(priority) = linear(root, tcb.task_priority, needed) else {
        return false;
    };
    let general = register(&mut tcb.user_context, access.register);
    if access.write {
        if *general > HIGHEST {
            return false;
        }
        // SAFETY: as above, and the thread itself may write this page.
        unsafe { core::ptr::write_volatile(priority, *general as u8) };
    } else {
        // SAFETY: as above.
        let value = u64::from(unsafe { core::ptr::read_volatile(priority) });
        if value > HIGHEST {
            return false;
        }
        *general = value;
    }
    tcb.user_context.rip = ip.wrapping_add(INSTRUCTION_BYTES as u64);
    true
}

#[cfg(feature = "spec")]
#[path = "task_priority_spec.rs"]
pub mod spec;
