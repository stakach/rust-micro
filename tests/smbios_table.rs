//! The SMBIOS 2.1 entry point that the boot loader passes on.

#[path = "../src/boot/smbios_table.rs"]
mod smbios_table;

use smbios_table::{parse, SmbiosTable};

fn seal(entry: &mut [u8]) {
    for (at, from, to) in [(0x15, 0x10, 0x1F), (4, 0, entry.len())] {
        entry[at] = 0;
        entry[at] = entry[from..to].iter().fold(0u8, |sum, byte| sum.wrapping_sub(*byte));
    }
}

/// Version 2.8, revision 0x28, 0x1C2 bytes at 0x7F5E_DF80.
fn entry() -> Vec<u8> {
    let mut entry = vec![0u8; 0x1F];
    entry[..4].copy_from_slice(b"_SM_");
    entry[5] = 0x1F;
    entry[6] = 2;
    entry[7] = 8;
    entry[0x10..0x15].copy_from_slice(b"_DMI_");
    entry[0x16..0x18].copy_from_slice(&0x1C2u16.to_le_bytes());
    entry[0x18..0x1C].copy_from_slice(&0x7F5E_DF80u32.to_le_bytes());
    entry[0x1C] = 9;
    entry[0x1E] = 0x28;
    seal(&mut entry);
    entry
}

#[test]
fn a_checked_entry_point_names_the_table() {
    let table = SmbiosTable {
        paddr: 0x7F5E_DF80,
        length: 0x1C2,
        major: 2,
        minor: 8,
        dmi_revision: 0x28,
    };
    assert_eq!(parse(&entry()), Some(table));
    // What follows the entry point in the tag is not part of it.
    let mut padded = entry();
    padded.extend([0xA5; 9]);
    assert_eq!(parse(&padded), Some(table));
}

#[test]
fn a_damaged_entry_point_names_nothing() {
    for at in 0..0x1F {
        let mut damaged = entry();
        damaged[at] ^= 1;
        assert_eq!(parse(&damaged), None, "byte {at:#x}");
    }
    for length in 0..0x1F {
        assert_eq!(parse(&entry()[..length]), None, "{length} bytes");
    }
    for field in [0x16..0x18, 0x18..0x1C] {
        let mut empty = entry();
        empty[field].fill(0);
        seal(&mut empty);
        assert_eq!(parse(&empty), None);
    }
    // The second checksum covers its own part only.
    let mut inner = entry();
    inner[0x15] ^= 1;
    inner[4] = 0;
    inner[4] = inner.iter().fold(0u8, |sum, byte| sum.wrapping_sub(*byte));
    assert_eq!(parse(&inner), None);
}

#[test]
fn only_memory_the_firmware_keeps_is_handed_out() {
    let table = parse(&entry()).unwrap();
    assert_eq!(table.pages(), (0x7F5E_D000, 0x7F5E_F000));
    let kept = |ranges: &[(u64, u64)]| table.is_kept_by_firmware(ranges.iter().copied());
    assert!(kept(&[(0, 0x1000), (0x7F5E_D000, 0x7F5E_F000)]));
    assert!(!kept(&[(0x7F5E_D000, 0x7F5E_E000)]), "the second page is not kept");
    assert!(!kept(&[(0x7F5E_E000, 0x7F60_0000)]), "the first page is not kept");
    assert!(!kept(&[]));
}
