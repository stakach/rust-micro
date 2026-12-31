//! Selectors and code size of user mode, shared by native setup and host regressions.
//!
//! The numbers are those of NT on x86-64. 32-bit code relies on them: `wow64.dll` and
//! `wow64cpu.dll` have them built in, so they are not free to choose.

/// 32-bit user code.
pub const USER32_CS: u16 = 0x20 | 3;
/// User data and stack, for both code sizes.
pub const USER_DS: u16 = 0x28 | 3;
/// 64-bit user code.
pub const USER_CS: u16 = 0x30 | 3;
/// The 32-bit TEB of the running thread. Its descriptor is per CPU and follows the thread.
pub const USER32_TEB: u16 = 0x50 | 3;

pub const fn star_value(kernel_cs: u16, user32_cs: u16) -> u64 {
    // Hardware carries the low RPL bits from STAR into the SYSRET SS/CS
    // selectors. With a base that lacks them KVM returns a ring-0 SS; a subsequent
    // LAPIC interrupt then #GPs when IRET tries to reload that SS
    // while returning to user code.
    ((kernel_cs as u64) << 32) | (((user32_cs | 3) as u64) << 48)
}

/// Bytes `fs:` reaches in 32-bit code, as in NT.
const TEB32_LIMIT: u64 = 0x3c00;

/// A byte-granular, writable ring-3 data segment at the low half of `base`: a descriptor has no
/// room for more, and 32-bit code cannot reach more.
pub const fn teb32_descriptor(base: u64) -> u64 {
    const ACCESS: u64 = 0xf3; // present, DPL 3, data, writable, accessed
    const FLAGS: u64 = 0x4; // 32-bit, limit in bytes
    TEB32_LIMIT
        | (base & 0xff_ffff) << 16
        | ACCESS << 40
        | FLAGS << 52
        | ((base >> 24) & 0xff) << 56
}

/// In a flags word of a fault message or a register transfer: the thread runs 32-bit code.
/// RFLAGS has no bits up there, so a caller that hands over plain flags gets 64-bit code.
pub const FLAGS_CODE32: u64 = 1 << 32;

/// The flags word user space sees for a thread with these flags and this code selector.
pub const fn flags_word(rflags: u64, cs: u64) -> u64 {
    if cs == USER32_CS as u64 { rflags | FLAGS_CODE32 } else { rflags }
}

/// The code selector a flags word asks for. Never anything but one of the two user selectors.
pub const fn code_selector(flags_word: u64) -> u64 {
    if flags_word & FLAGS_CODE32 != 0 { USER32_CS as u64 } else { USER_CS as u64 }
}

const USER_RFLAGS_PRESERVED_MASK: u64 = 0xdd5;
const USER_RFLAGS_FORCED_BITS: u64 = 0x202;

/// Upstream `Arch_sanitiseRegister`: user-legal flags, with the reserved bit and IF forced.
#[inline]
pub const fn sanitize_user_rflags(flags: u64) -> u64 {
    (flags & USER_RFLAGS_PRESERVED_MASK) | USER_RFLAGS_FORCED_BITS
}

/// The same for a flags word, which keeps its code size.
pub const fn sanitize_flags_word(word: u64) -> u64 {
    sanitize_user_rflags(word) | (word & FLAGS_CODE32)
}
