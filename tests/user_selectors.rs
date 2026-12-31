#[path = "../src/arch/x86_64/user_selectors.rs"]
mod user_selectors;

use user_selectors::*;

#[test]
fn sysret_loads_the_selectors_nt_uses() {
    // KVM exposed the hardware selector values: a user base without RPL 3
    // produced a ring-0 SS, and the LAPIC IRQ's IRET then #GP'd on it.
    for base in [USER32_CS, USER32_CS & !3] {
        let star = star_value(0x08, base);
        assert_eq!((star >> 32) as u16, 0x08, "SYSCALL kernel CS");
        let base = (star >> 48) as u16;
        assert_eq!(base, 0x23, "32-bit code");
        assert_eq!(base.wrapping_add(8), 0x2b, "SYSRET user SS");
        assert_eq!(base.wrapping_add(16), 0x33, "SYSRET user CS");
    }
    assert_eq!((USER_DS, USER_CS, USER32_TEB), (0x2b, 0x33, 0x53));
}

#[test]
fn the_teb_descriptor_holds_the_low_half_of_the_base() {
    let base_of = |d: u64| ((d >> 16) & 0xff_ffff) | ((d >> 56) << 24);
    for base in [0, 0x7ffd_e000, 0xfedc_ba98, 0x1234_5678_9abc_d000] {
        let d = teb32_descriptor(base);
        assert_eq!(base_of(d), base & 0xffff_ffff);
        assert_eq!((d & 0xffff) | (d >> 32 & 0xf_0000), 0x3c00, "limit");
        assert_eq!(d >> 40 & 0xff, 0xf3, "present ring-3 writable data");
        assert_eq!(d >> 52 & 0xf, 0x4, "32-bit, byte granular");
    }
}

#[test]
fn the_code_size_travels_with_the_flags_and_nothing_else_selects_code() {
    assert_eq!(flags_word(0x246, USER_CS as u64), 0x246);
    assert_eq!(flags_word(0x246, USER32_CS as u64), 0x246 | FLAGS_CODE32);
    assert_eq!(code_selector(0x246), 0x33);
    assert_eq!(code_selector(FLAGS_CODE32), 0x23);
    assert_eq!(code_selector(!FLAGS_CODE32), 0x33);
    assert_eq!(code_selector(!0), 0x23);
    for word in [0, !0, FLAGS_CODE32 | 0x100] {
        let flags = sanitize_user_rflags(word);
        assert_eq!(flags >> 12, 0, "no privileged flag and no code size in RFLAGS");
        assert_eq!(flags & 0x202, 0x202);
        assert_eq!(sanitize_flags_word(word), flags | (word & FLAGS_CODE32));
    }
}
