//! Model-specific-register access. rdmsr / wrmsr only work at
//! CPL=0; from a kernel context that's always the case.

use core::arch::asm;

pub const IA32_EFER: u32 = 0xC000_0080;
pub const IA32_STAR: u32 = 0xC000_0081;
pub const IA32_LSTAR: u32 = 0xC000_0082;
pub const IA32_CSTAR: u32 = 0xC000_0083;
pub const IA32_FMASK: u32 = 0xC000_0084;
pub const IA32_SYSENTER_CS: u32 = 0x174;
pub const IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
pub const IA32_GS_BASE: u32 = 0xC000_0101;
pub const IA32_FS_BASE: u32 = 0xC000_0100;

pub const IA32_APIC_BASE_MSR: u32 = 0x1B;
pub const IA32_PAT: u32 = 0x277;

pub const EFER_SCE: u64 = 1 << 0;
pub const EFER_LME: u64 = 1 << 8;
pub const EFER_NXE: u64 = 1 << 11;

#[inline(always)]
pub unsafe fn rdmsr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") low,
        out("edx") high,
        options(nostack, preserves_flags),
    );
    ((high as u64) << 32) | (low as u64)
}

#[inline(always)]
pub unsafe fn wrmsr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") low,
        in("edx") high,
        options(nostack, preserves_flags),
    );
}
