//! The segment registers a thread finds when it runs again.
//!
//! 64-bit code ignores them, 32-bit code of a WOW64 process does not. As in NT their values are
//! the same for every thread, so they are not part of its saved state: DS and ES are flat user
//! data, FS is the 32-bit TEB. Any thread may have loaded something else since.

use core::arch::asm;

use super::gdt::KERNEL_DS;
use super::msr::{wrmsr, IA32_FS_BASE};
use super::user_selectors::{USER32_TEB, USER_DS};

macro_rules! ensure_selector {
    ($register:literal, $selector:expr) => {{
        let live: u16;
        asm!(concat!("mov {0:x}, ", $register), out(reg) live,
            options(nomem, nostack, preserves_flags));
        if live != $selector {
            // Reads the descriptor from the GDT.
            asm!(concat!("mov ", $register, ", {0:x}"), in(reg) $selector,
                options(nostack, preserves_flags));
        }
    }};
}

/// Give the next user thread of this CPU its segments. `fs_base` is the full base that 64-bit
/// code sees; for a WOW64 thread it is the address of its 32-bit TEB.
///
/// GS is left alone: here its base is the kernel's, and a selector load would lose it.
pub unsafe fn install(fs_base: u64) {
    super::gdt::set_teb32_base(fs_base);
    ensure_selector!("ds", USER_DS);
    ensure_selector!("es", USER_DS);
    ensure_selector!("fs", USER32_TEB);
    // An interrupt from user mode leaves SS null. SYSRET on AMD processors loads the selector but
    // keeps the attributes, and the thread's 32-bit code would then fault on its stack.
    ensure_selector!("ss", KERNEL_DS);
    // Last: a load of FS takes the 32-bit base from the descriptor.
    wrmsr(IA32_FS_BASE, fs_base);
}
