//! Where the firmware keeps its SMBIOS structure table, from the SMBIOS 2.1 entry point that
//! Simpleboot copies into the boot information.
//!
//! This module is pure so the checks can be tested on the host.

/// The entry point up to its BCD revision; firmware may append to it.
const ENTRY_LENGTH: usize = 0x1F;
const INTERMEDIATE: usize = 0x10;
const PAGE_SIZE: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SmbiosTable {
    pub paddr: u64,
    pub length: u32,
    pub major: u8,
    pub minor: u8,
    pub dmi_revision: u8,
}

fn sums_to_zero(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) == 0
}

/// Read a checked entry point. An entry point without structures names no table.
pub fn parse(entry: &[u8]) -> Option<SmbiosTable> {
    let length = usize::from(*entry.get(5)?);
    if length < ENTRY_LENGTH {
        return None;
    }
    let entry = entry.get(..length)?;
    if !entry.starts_with(b"_SM_")
        || !entry[INTERMEDIATE..].starts_with(b"_DMI_")
        || !sums_to_zero(entry)
        || !sums_to_zero(&entry[INTERMEDIATE..ENTRY_LENGTH])
    {
        return None;
    }
    let table = SmbiosTable {
        paddr: u64::from(u32::from_le_bytes(entry[0x18..0x1C].try_into().ok()?)),
        length: u32::from(u16::from_le_bytes([entry[0x16], entry[0x17]])),
        major: entry[6],
        minor: entry[7],
        dmi_revision: entry[0x1E],
    };
    (table.paddr != 0 && table.length != 0).then_some(table)
}

impl SmbiosTable {
    /// The pages that hold the table.
    pub fn pages(&self) -> (u64, u64) {
        let end = self.paddr + u64::from(self.length);
        (self.paddr & !(PAGE_SIZE - 1), (end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1))
    }

    /// Whether one of the `(start, end)` ranges that the firmware keeps for itself holds all those
    /// pages. Other memory is the kernel's to hand out, so nobody may get it as firmware memory.
    pub fn is_kept_by_firmware(&self, mut kept: impl Iterator<Item = (u64, u64)>) -> bool {
        let (start, end) = self.pages();
        kept.any(|(from, to)| from <= start && end <= to)
    }
}
