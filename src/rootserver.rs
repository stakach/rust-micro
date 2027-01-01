//! Rootserver loader — Phase 29c.
//!
//! Drives the bridge from the embedded ELF (`rootserver_image::ROOTSERVER_ELF`)
//! to a runnable user thread:
//!
//!   1. Parse the ELF header (`crate::elf`).
//!   2. Allocate a fresh PML4 (cloning the kernel half).
//!   3. For every `PT_LOAD` segment, allocate one or more 4 KiB
//!      user pages out of `ROOTSERVER_PAGE_POOL`, copy the segment's
//!      file bytes into them, zero the BSS tail, and map them at
//!      the segment's `vaddr` in the new PML4 with the segment's
//!      W/X bits.
//!   4. Allocate + map a guarded user stack.
//!
//! The output is a `RootserverImage` carrying the PML4 paddr, entry
//! RIP, and stack-top vaddr. Phase 29d/e use those to build the
//! rootserver's TCB and dispatch.
//!
//! Phase 29c stops at "ready to dispatch" — actually wiring the
//! rootserver as the boot thread lands in 29e.

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::paging::{install_kernel_page_tables, make_user_pml4};
#[cfg(target_arch = "x86_64")]
use crate::arch::x86_64::syscall_entry::{enter_user_via_iretq, set_syscall_kernel_rsp};
use crate::arch::UserContext;
use crate::cap::{
    Cap, FrameRights, FrameSize, FrameStorage, PAddr, PPtr, Pml4Storage, UntypedStorage,
};
use crate::elf::{self, LoadSegment};
use crate::kernel::{KernelState, KERNEL};
use crate::rootserver_image::rootserver_elf;
use crate::tcb::{Tcb, ThreadStateType};
use crate::types::{
    seL4_BootInfo, seL4_SlotPos, seL4_SlotRegion, seL4_UntypedDesc, seL4_Word as Word,
    BOOT_ACPI_ROOT_RSDT, BOOT_ACPI_ROOT_VALID, BOOT_ACPI_ROOT_XSDT, BOOT_PERSISTENT_CLOCK_CENTURY,
    BOOT_PERSISTENT_CLOCK_PC_CMOS, BOOT_PERSISTENT_CLOCK_VALID,
    CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS,
};

// ---------------------------------------------------------------------------
// Page pool — backing memory for the rootserver's user-mode pages.
//
// Phase 41 — instead of preallocating in kernel BSS (which doesn't
// scale; sel4test-driver alone is ~3.9 MiB of LOAD segments), we
// reserve a contiguous chunk of Simpleboot-identity-mapped low memory
// at boot time and hand out paddrs from it. `alloc_page` returns
// the paddr; because Simpleboot identity-maps the lower 1 GiB at
// PML4[0], that paddr also serves as a valid kernel-virtual pointer
// for the loader to memcpy ELF data into the page. No translation
// step needed.
//
// `boot::kernel_init` carves the chunk via `crate::boot::reserve`
// and calls `install_user_page_region` before the loader runs.
// ---------------------------------------------------------------------------

struct UserPageRegion {
    base_paddr: u64,
    size: u64,
    used: u64,
}

static mut USER_PAGE_REGION: UserPageRegion = UserPageRegion {
    base_paddr: 0,
    size: 0,
    used: 0,
};

/// Wire the boot-time-reserved low-memory region into the loader.
/// Call exactly once at boot, before `launch_rootserver`.
pub unsafe fn install_user_page_region(base_paddr: u64, size: u64) {
    USER_PAGE_REGION.base_paddr = base_paddr;
    USER_PAGE_REGION.size = size;
    USER_PAGE_REGION.used = 0;
}

#[cfg(feature = "extern-rootserver")]
static mut ROOTSERVER_CNODE_BACKING: Option<u64> = None;

/// Publish the boot-reserved physical span that backs the external root task's CSpace. This span
/// is kernel-owned memory and is never exposed through BootInfo as an Untyped.
#[cfg(feature = "extern-rootserver")]
pub unsafe fn install_rootserver_cnode_backing(paddr: u64) {
    assert_eq!(
        paddr & (ROOTSERVER_CNODE_BYTES - 1),
        0,
        "rootserver CNode backing must be naturally aligned"
    );
    ROOTSERVER_CNODE_BACKING = Some(paddr);
}

/// Allocate a 4 KiB page from the user-page region. Returns the
/// paddr — also a valid kernel-virtual pointer (Simpleboot identity
/// at PML4[0]). The page is zero-filled before return.
unsafe fn alloc_page() -> u64 {
    let region = &raw mut USER_PAGE_REGION;
    let used = (*region).used;
    assert!(
        used + 4096 <= (*region).size,
        "rootserver user-page region exhausted: {}/{} bytes used",
        used,
        (*region).size
    );
    let paddr = (*region).base_paddr + used;
    (*region).used = used + 4096;
    // Zero the page through the kernel-half linear map.
    let p = crate::arch::phys_to_virt(paddr) as *mut u8;
    for i in 0..4096 {
        core::ptr::write_volatile(p.add(i), 0);
    }
    paddr
}

/// Reset the page pool. Used by spec teardown to keep multiple
/// loader runs deterministic.
#[cfg(feature = "spec")]
pub unsafe fn reset_page_pool() {
    USER_PAGE_REGION.used = 0;
}

// ---------------------------------------------------------------------------
// Layout. The rootserver linker script picks the text vaddr; we
// place the user stack and (Phase 29d) IPC buffer + BootInfo at
// known offsets above the image.
// ---------------------------------------------------------------------------

/// Number of 4 KiB pages reserved for the rootserver's user stack.
#[cfg(not(feature = "extern-rootserver"))]
pub(crate) const ROOTSERVER_STACK_PAGES: u64 = 16;
/// The external NT executive root task has deep loader, service-dispatch, hosted-driver and
/// user-callback chains. A pinned LiberNT keyboard START boot reached the guard below the former
/// 128-page stack, after earlier nested work had already used roughly 477 KiB, and a later boot
/// overflowed 256 pages with three nested dispatches of about 130 KiB each. The executive stops
/// nesting optional work when 256 KiB are left; this size keeps ordinary nesting well above that.
#[cfg(feature = "extern-rootserver")]
pub(crate) const ROOTSERVER_STACK_PAGES: u64 = 512;
/// IPC buffer, BootInfo page, and its extension page are mapped after the stack.
pub(crate) const ROOTSERVER_AUX_PAGES: u64 = 3;

/// Kernel-side CNode index reserved for the rootserver's CSpace.
///
/// * sel4test (built-in rootserver): the big-pool CNode at virtual
///   index 3 (radix 12 = 4096 slots). Matches the AY-demo convention
///   (CNodes 1, 2 went to sender/receiver); cnode_ptr(3) backs
///   `Cap::CNode` slot 2 in the rootserver's own CNode.
/// * extern-rootserver (the NT executive): descriptor zero names a radix-20 CNode whose exact
///   physical storage is reserved from boot RAM. It carries no fixed CTE array in the kernel ELF.
#[cfg(not(feature = "extern-rootserver"))]
pub const ROOTSERVER_CNODE_IDX: usize = 3;
#[cfg(feature = "extern-rootserver")]
pub const ROOTSERVER_CNODE_IDX: usize = crate::kernel::DYNAMIC_CNODE_BASE;

/// Radix (log2 of the slot count) of the rootserver's root CNode.
/// Must match the storage width of the CNode page backing
/// `ROOTSERVER_CNODE_IDX`, and is what the cap's `radix`/`guard_size`
/// and `BootInfo.initThreadCNodeSizeBits`/`empty.end` are derived
/// from — they MUST all agree or cptr resolution corrupts.
#[cfg(not(feature = "extern-rootserver"))]
pub const ROOTSERVER_CNODE_RADIX: u8 = crate::kernel::CNODE_RADIX;
/// The widest a parent link can name. The NT executive keeps a capability for every page of its
/// processes and drivers: a desktop with 37 drivers used 519000 of the 524288 slots of radix 19.
#[cfg(feature = "extern-rootserver")]
pub const ROOTSERVER_CNODE_RADIX: u8 = 20;
#[cfg(feature = "extern-rootserver")]
const _: () = assert!(ROOTSERVER_CNODE_RADIX as u32 <= crate::cte::MdbId::SLOT_BITS);
#[cfg(feature = "extern-rootserver")]
pub const ROOTSERVER_CNODE_SIZE_BITS: u32 =
    ROOTSERVER_CNODE_RADIX as u32 + crate::object_type::CTE_SIZE_BITS;
#[cfg(feature = "extern-rootserver")]
pub const ROOTSERVER_CNODE_BYTES: u64 = 1u64 << ROOTSERVER_CNODE_SIZE_BITS;

/// The always-present architectural device untypeds exposed to the root task, as
/// `(paddr, size_bits)`.
///
/// Extern-rootserver boots append PCI MMIO BAR untypeds discovered from live
/// config-space enumeration. This keeps the NT executive's MMIO catalogue tied to
/// real bus assignment instead of a single QEMU layout. The combined list remains
/// the single source of truth for both CSpace cap planting and BootInfo metadata.
///   * 0x00000000 (4 KiB): BIOS Data Area, including the ACPICA EBDA pointer at 0x40e.
///   * 0x00080000 (512 KiB): upper conventional/BIOS memory, including the RSDP scan window.
///   * 0xFEC00000 / 0xFED00000 / 0xFEE00000 (4 KiB each): IOAPIC / HPET / LAPIC MMIO.
#[cfg(target_arch = "x86_64")]
pub const DEVICE_UTS: &[(u64, u8)] = &[
    (0x00000000, 12),
    (0x00080000, 19),
    (0xFEC00000, 12),
    (0xFED00000, 12),
    (0xFEE00000, 12),
];

#[cfg(target_arch = "aarch64")]
pub const DEVICE_UTS: &[(u64, u8)] = &[(0, 30)];

#[derive(Copy, Clone)]
struct DeviceUntypedSpec {
    paddr: u64,
    size_bits: u8,
}

/// The other entries are the two RAM Untypeds.
const MAX_ROOTSERVER_DEVICE_UNTYPEDS: usize = 
    CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS - 1 - MAX_EXTRA_RAM_UNTYPEDS;

#[derive(Copy, Clone)]
struct DeviceUntypedList {
    entries: [DeviceUntypedSpec; MAX_ROOTSERVER_DEVICE_UNTYPEDS],
    len: usize,
}

impl DeviceUntypedList {
    const fn new() -> Self {
        Self {
            entries: [DeviceUntypedSpec {
                paddr: 0,
                size_bits: 0,
            }; MAX_ROOTSERVER_DEVICE_UNTYPEDS],
            len: 0,
        }
    }

    fn try_push(&mut self, paddr: u64, size_bits: u8) -> bool {
        if size_bits < 12 || self.len >= self.entries.len() {
            return false;
        }
        let Some(size) = 1u64.checked_shl(size_bits as u32) else {
            return false;
        };
        let Some(end) = paddr.checked_add(size) else {
            return false;
        };
        if paddr & (size - 1) != 0 {
            return false;
        }
        if self.entries.iter().take(self.len).any(|entry| {
            let existing_size = 1u64 << entry.size_bits;
            let existing_end = entry.paddr + existing_size;
            paddr < existing_end && entry.paddr < end
        }) {
            return false;
        }
        self.entries[self.len] = DeviceUntypedSpec { paddr, size_bits };
        self.len += 1;
        true
    }

    fn push(&mut self, paddr: u64, size_bits: u8) {
        let _ = self.try_push(paddr, size_bits);
    }

    fn get(&self, index: usize) -> Option<DeviceUntypedSpec> {
        (index < self.len).then_some(self.entries[index])
    }

    fn len(&self) -> usize {
        self.len
    }

    fn unique_containing(&self, paddr: u64, length: u64) -> Option<DeviceUntypedSpec> {
        let range_end = paddr.checked_add(length)?;
        if length == 0 {
            return None;
        }
        let mut result = None;
        for entry in self.entries.iter().take(self.len) {
            let size = 1u64.checked_shl(entry.size_bits as u32)?;
            let Some(end) = entry.paddr.checked_add(size) else {
                continue;
            };
            if paddr >= entry.paddr && range_end <= end {
                if result.is_some() {
                    return None;
                }
                result = Some(*entry);
            }
        }
        result
    }

    fn covers(&self, paddr: u64, length: u64) -> bool {
        let Some(end) = paddr.checked_add(length) else {
            return false;
        };
        let mut cursor = paddr;
        while cursor < end {
            let Some(entry) = self.entries.iter().take(self.len).find(|entry| {
                let entry_end = entry.paddr + (1u64 << entry.size_bits);
                cursor >= entry.paddr && cursor < entry_end
            }) else {
                return false;
            };
            cursor = core::cmp::min(end, entry.paddr + (1u64 << entry.size_bits));
        }
        true
    }
}

#[cfg(feature = "extern-rootserver")]
fn device_block_bits(size_bytes: u64) -> u8 {
    let mut bits = 12u8;
    let mut span = 1u64 << bits;
    while span < size_bytes.max(0x1000) && bits < 63 {
        bits += 1;
        span <<= 1;
    }
    bits
}

#[cfg(not(feature = "extern-rootserver"))]
fn rootserver_device_untypeds() -> DeviceUntypedList {
    let mut list = DeviceUntypedList::new();
    for &(paddr, size_bits) in DEVICE_UTS {
        list.push(paddr, size_bits);
    }
    list
}

fn boot_firmware_memory_ranges(out: &mut [crate::types::seL4_BootFirmwareMemoryRange]) -> usize {
    const E820_USABLE: u32 = 1;
    const E820_RESERVED: u32 = 2;
    const E820_ACPI_RECLAIMABLE: u32 = 3;
    const E820_EXTENDED_ATTRIBUTE_ENABLED: u32 = 1;

    let mut entries = [crate::boot::MemEntry {
        region: crate::region::PRegion::new(0, 0),
        kind: crate::boot::MemKind::Used,
    }; crate::boot::MAX_BOOT_MMAP_ENTRIES];
    let count = crate::boot::read_simpleboot_mmap(&mut entries)
        .expect("Simpleboot memory map must validate before BootInfo publication");
    let mut published = 0usize;
    for entry in entries[..count].iter().copied() {
        let length = entry.region.end.saturating_sub(entry.region.start);
        if length == 0 {
            continue;
        }
        let e820_type = match entry.kind {
            crate::boot::MemKind::Free => E820_USABLE,
            crate::boot::MemKind::Acpi => E820_ACPI_RECLAIMABLE,
            crate::boot::MemKind::Used | crate::boot::MemKind::Mmio => E820_RESERVED,
        };
        if let Some(previous) = published
            .checked_sub(1)
            .and_then(|index| out.get_mut(index))
        {
            if previous.base.checked_add(previous.length) == Some(entry.region.start)
                && previous.e820Type == e820_type
                && previous.extendedAttributes == E820_EXTENDED_ATTRIBUTE_ENABLED
            {
                previous.length = previous
                    .length
                    .checked_add(length)
                    .expect("Simpleboot memory range length overflow");
                continue;
            }
        }
        let slot = out
            .get_mut(published)
            .expect("Simpleboot memory map exceeds typed extra-BootInfo capacity");
        *slot = crate::types::seL4_BootFirmwareMemoryRange {
            base: entry.region.start,
            length,
            e820Type: e820_type,
            extendedAttributes: E820_EXTENDED_ATTRIBUTE_ENABLED,
        };
        published += 1;
    }
    assert!(
        published != 0,
        "Simpleboot supplied no firmware memory ranges"
    );
    published
}

#[cfg(feature = "extern-rootserver")]
const PCI_CONFIG_ADDRESS: u16 = 0xCF8;
#[cfg(feature = "extern-rootserver")]
const PCI_CONFIG_DATA: u16 = 0xCFC;

#[cfg(feature = "extern-rootserver")]
unsafe fn port_out32(port: u16, value: u32) {
    core::arch::asm!(
        "out dx, eax",
        in("dx") port,
        in("eax") value,
        options(nomem, nostack, preserves_flags)
    );
}

#[cfg(feature = "extern-rootserver")]
unsafe fn port_in32(port: u16) -> u32 {
    let value: u32;
    core::arch::asm!(
        "in eax, dx",
        in("dx") port,
        out("eax") value,
        options(nomem, nostack, preserves_flags)
    );
    value
}

#[cfg(feature = "extern-rootserver")]
unsafe fn pci_config_read32(bus: u8, dev: u8, func: u8, reg: u8) -> u32 {
    let address = 0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((reg as u32) & 0xFC);
    port_out32(PCI_CONFIG_ADDRESS, address);
    port_in32(PCI_CONFIG_DATA)
}

#[cfg(feature = "extern-rootserver")]
unsafe fn pci_config_write32(bus: u8, dev: u8, func: u8, reg: u8, value: u32) {
    let address = 0x8000_0000u32
        | ((bus as u32) << 16)
        | ((dev as u32) << 11)
        | ((func as u32) << 8)
        | ((reg as u32) & 0xFC);
    port_out32(PCI_CONFIG_ADDRESS, address);
    port_out32(PCI_CONFIG_DATA, value);
}

/// The base and size of a memory BAR, from its address and what it reads after all ones were written.
#[cfg(any(feature = "extern-rootserver", feature = "spec"))]
fn memory_bar_range(is_64: bool, address: (u32, u32), mask: (u32, u32)) -> Option<(u64, u64)> {
    let join = |(low, high): (u32, u32)| {
        (if is_64 { (high as u64) << 32 } else { 0 }) | (low & 0xFFFF_FFF0) as u64
    };
    let (base, writable) = (join(address), join(mask));
    if base == 0 || base & 0xFFF != 0 || writable == 0 {
        return None;
    }
    // The lowest writable address bit; every one above it has to be writable too.
    let size = writable & writable.wrapping_neg();
    let top = if is_64 { 0 } else { 1u64 << 32 };
    (writable.wrapping_add(size) == top).then_some((base, size))
}

#[cfg(feature = "extern-rootserver")]
unsafe fn pci_memory_bar(bus: u8, dev: u8, func: u8, bar_index: u8) -> Option<(u64, u64, bool)> {
    let reg = 0x10u8 + bar_index * 4;
    let original_low = pci_config_read32(bus, dev, func, reg);
    if original_low == 0 || original_low == 0xFFFF_FFFF || (original_low & 1) != 0 {
        return None;
    }
    let memory_type = (original_low >> 1) & 0x3;
    let is_64 = memory_type == 0x2;
    if memory_type == 0x1 || (is_64 && bar_index >= 5) {
        return None;
    }
    let original_high = if is_64 {
        pci_config_read32(bus, dev, func, reg + 4)
    } else {
        0
    };
    let command = pci_config_read32(bus, dev, func, 0x04) & 0xFFFF;
    pci_config_write32(bus, dev, func, 0x04, command & !0x3);
    pci_config_write32(bus, dev, func, reg, 0xFFFF_FFFF);
    if is_64 {
        pci_config_write32(bus, dev, func, reg + 4, 0xFFFF_FFFF);
    }
    let mask_low = pci_config_read32(bus, dev, func, reg);
    let mask_high = if is_64 {
        pci_config_read32(bus, dev, func, reg + 4)
    } else {
        0
    };
    pci_config_write32(bus, dev, func, reg, original_low);
    if is_64 {
        pci_config_write32(bus, dev, func, reg + 4, original_high);
    }
    pci_config_write32(bus, dev, func, 0x04, command);

    let (base, size) = memory_bar_range(
        is_64,
        (original_low, original_high),
        (mask_low, mask_high),
    )?;
    Some((base, size, is_64))
}

#[cfg(feature = "extern-rootserver")]
unsafe fn append_pci_mmio_device_untypeds(list: &mut DeviceUntypedList) {
    for bus in 0u8..=u8::MAX {
        for dev in 0..32u8 {
            let id0 = pci_config_read32(bus, dev, 0, 0x00);
            if id0 == 0xFFFF_FFFF || (id0 & 0xFFFF) == 0xFFFF {
                continue;
            }
            let header0 = ((pci_config_read32(bus, dev, 0, 0x0C) >> 16) & 0xFF) as u8;
            let functions = if header0 & 0x80 != 0 { 8 } else { 1 };
            for func in 0..functions {
                let id = pci_config_read32(bus, dev, func, 0x00);
                if id == 0xFFFF_FFFF || (id & 0xFFFF) == 0xFFFF {
                    continue;
                }
                let header = ((pci_config_read32(bus, dev, func, 0x0C) >> 16) & 0x7F) as u8;
                if header != 0 {
                    continue;
                }
                let mut bar = 0u8;
                while bar < 6 {
                    if let Some((base, size, is_64)) = pci_memory_bar(bus, dev, func, bar) {
                        list.push(base, device_block_bits(size));
                        bar += if is_64 { 2 } else { 1 };
                    } else {
                        bar += 1;
                    }
                }
            }
        }
    }
}

fn append_device_region(list: &mut DeviceUntypedList, start: u64, end: u64) -> bool {
    const PAGE_SIZE: u64 = 0x1000;
    if start >= end || start & (PAGE_SIZE - 1) != 0 || end & (PAGE_SIZE - 1) != 0 {
        return false;
    }
    let mut cursor = start;
    while cursor < end {
        if list.unique_containing(cursor, PAGE_SIZE).is_some() {
            cursor += PAGE_SIZE;
            continue;
        }
        let run_end = list
            .entries
            .iter()
            .take(list.len)
            .filter(|entry| entry.paddr > cursor)
            .map(|entry| entry.paddr)
            .min()
            .map(|next| core::cmp::min(end, next))
            .unwrap_or(end);
        let remaining = run_end - cursor;
        let alignment_bits = cursor.trailing_zeros().min(63) as u8;
        let remaining_bits = (63 - remaining.leading_zeros()) as u8;
        let size_bits = core::cmp::max(12, core::cmp::min(alignment_bits, remaining_bits));
        if !list.try_push(cursor, size_bits) {
            return false;
        }
        cursor += 1u64 << size_bits;
    }
    true
}

#[cfg(feature = "extern-rootserver")]
fn append_acpi_device_untypeds(list: &mut DeviceUntypedList) -> bool {
    let mut entries = [crate::boot::MemEntry {
        region: crate::region::PRegion::new(0, 0),
        kind: crate::boot::MemKind::Used,
    }; crate::boot::MAX_BOOT_MMAP_ENTRIES];
    let count = crate::boot::read_simpleboot_mmap(&mut entries)
        .expect("Simpleboot memory map must validate before ACPI publication");
    entries[..count]
        .iter()
        .filter(|entry| entry.kind == crate::boot::MemKind::Acpi)
        .all(|entry| append_device_region(list, entry.region.start, entry.region.end))
}

/// Hand out the pages of the SMBIOS table, if the firmware keeps them for itself.
#[cfg(all(feature = "extern-rootserver", target_arch = "x86_64"))]
fn append_smbios_device_untypeds(list: &mut DeviceUntypedList) {
    let Some(table) = crate::simpleboot::smbios_table() else {
        return;
    };
    let mut entries = [crate::boot::MemEntry {
        region: crate::region::PRegion::new(0, 0),
        kind: crate::boot::MemKind::Used,
    }; crate::boot::MAX_BOOT_MMAP_ENTRIES];
    let count = crate::boot::read_simpleboot_mmap(&mut entries)
        .expect("Simpleboot memory map must validate before SMBIOS publication");
    let kept = entries[..count]
        .iter()
        .filter(|entry| {
            matches!(entry.kind, crate::boot::MemKind::Used | crate::boot::MemKind::Acpi)
        })
        .map(|entry| (entry.region.start, entry.region.end));
    if table.is_kept_by_firmware(kept) {
        let (start, end) = table.pages();
        let _ = append_device_region(list, start, end);
    }
}

/// The SMBIOS table, if the rootserver can map it.
#[cfg(target_arch = "x86_64")]
fn boot_smbios_table(
    device_untypeds: &DeviceUntypedList,
) -> Option<crate::types::seL4_BootSmbiosTable> {
    let table = crate::simpleboot::smbios_table()?;
    device_untypeds
        .covers(table.paddr, u64::from(table.length))
        .then_some(crate::types::seL4_BootSmbiosTable {
            paddr: table.paddr,
            length: table.length,
            major: table.major,
            minor: table.minor,
            dmiRevision: table.dmi_revision,
            reserved: 0,
        })
}

#[cfg(feature = "extern-rootserver")]
fn rootserver_device_untypeds() -> DeviceUntypedList {
    let mut list = DeviceUntypedList::new();
    for &(paddr, size_bits) in DEVICE_UTS {
        list.push(paddr, size_bits);
    }
    unsafe {
        append_pci_mmio_device_untypeds(&mut list);
    }
    assert!(
        append_acpi_device_untypeds(&mut list),
        "ACPI reclaim ranges exceed rootserver device-untyped authority"
    );
    let acpi_root =
        crate::arch::x86_64::acpi::root_table_info(crate::simpleboot::acpi_table_address())
            .expect("Simpleboot ACPI root table must validate");
    assert!(
        list.covers(acpi_root.paddr, acpi_root.length as u64),
        "ACPI root table must belong to rootserver device-untyped authority"
    );
    #[cfg(target_arch = "x86_64")]
    append_smbios_device_untypeds(&mut list);
    if let Some(framebuffer) = crate::simpleboot::framebuffer_info() {
        assert!(
            list.unique_containing(framebuffer.paddr, framebuffer.size as u64)
                .is_some(),
            "Simpleboot framebuffer must belong to exactly one PCI BAR device untyped",
        );
    }
    list
}

#[cfg(feature = "extern-rootserver")]
fn log_rootserver_dec(mut value: usize) {
    if value == 0 {
        crate::arch::log("0");
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    while value > 0 {
        i -= 1;
        buf[i] = b'0' + (value % 10) as u8;
        value /= 10;
    }
    unsafe {
        crate::arch::log(core::str::from_utf8_unchecked(&buf[i..]));
    }
}

#[cfg(feature = "extern-rootserver")]
fn log_rootserver_hex(mut value: u64) {
    if value == 0 {
        crate::arch::log("0");
        return;
    }
    let mut buf = [0u8; 16];
    let mut i = buf.len();
    while value > 0 {
        i -= 1;
        let digit = (value & 0xF) as u8;
        buf[i] = if digit < 10 {
            b'0' + digit
        } else {
            b'a' + (digit - 10)
        };
        value >>= 4;
    }
    unsafe {
        crate::arch::log(core::str::from_utf8_unchecked(&buf[i..]));
    }
}

#[cfg(feature = "extern-rootserver")]
fn log_device_untyped_list(list: &DeviceUntypedList) {
    crate::arch::log("[rootserver] device-untypeds=");
    log_rootserver_dec(list.len());
    crate::arch::log("\n");
    for index in 0..list.len() {
        let Some(spec) = list.get(index) else {
            continue;
        };
        crate::arch::log("[rootserver]   paddr=0x");
        log_rootserver_hex(spec.paddr);
        crate::arch::log(" bits=");
        log_rootserver_dec(spec.size_bits as usize);
        crate::arch::log("\n");
    }
}

/// Phase 42 — backing memory for the rootserver's Untyped cap is
/// reserved at boot from Simpleboot free memory rather than from
/// kernel BSS (kernel-image BSS is constrained by the high-memory
/// virtual region; sel4test needs tens of MiB). `boot.rs` calls
/// `install_rootserver_untyped` with the chunk's paddr + power-of-2
/// size_bits before the rootserver dispatch.
struct RootserverUntyped {
    base_paddr: u64,
    size_bits: u8,
}

static mut ROOTSERVER_UT: RootserverUntyped = RootserverUntyped {
    base_paddr: 0,
    size_bits: 0,
};

/// Blocks of RAM besides [`ROOTSERVER_UT`]. A region divides into at most two blocks of each
/// size, so this leaves room for what matters of several regions.
pub const MAX_EXTRA_RAM_UNTYPEDS: usize = 24;

struct RamUntypeds {
    blocks: [seL4_UntypedDesc; MAX_EXTRA_RAM_UNTYPEDS],
    len: usize,
}

static mut RAM_UTS: RamUntypeds = RamUntypeds {
    blocks: [seL4_UntypedDesc { paddr: 0, sizeBits: 0, isDevice: 0, padding: [0; 6] };
        MAX_EXTRA_RAM_UNTYPEDS],
    len: 0,
};

/// Same contract as [`install_rootserver_untyped`], for each of the other blocks.
pub unsafe fn add_ram_untyped(paddr: u64, size_bits: u8) {
    let uts = &mut *core::ptr::addr_of_mut!(RAM_UTS);
    uts.blocks[uts.len] =
        seL4_UntypedDesc { paddr, sizeBits: size_bits, isDevice: 0, padding: [0; 6] };
    uts.len += 1;
}

/// Written only at boot, before the rootserver is loaded.
fn ram_untypeds() -> &'static [seL4_UntypedDesc] {
    let uts = unsafe { &*core::ptr::addr_of!(RAM_UTS) };
    &uts.blocks[..uts.len]
}

/// Wire the boot-time-reserved rootserver Untyped region. Call once
/// before `launch_rootserver`. paddr must be 2^size_bits-aligned.
pub unsafe fn install_rootserver_untyped(base_paddr: u64, size_bits: u8) {
    ROOTSERVER_UT.base_paddr = base_paddr;
    ROOTSERVER_UT.size_bits = size_bits;
}

/// Phase 37a — backing storage for the rootserver's pre-allocated
/// AsidPool (one 4 KiB page, holds 512 PML4 paddrs in seL4). The
/// kernel installs `Cap::AsidPool { ptr: ROOTSERVER_ASID_POOL_PADDR,
/// asid_base: 0 }` at canonical slot 6 of the rootserver's CNode.
#[repr(C, align(4096))]
struct AsidPoolPage([u8; 4096]);
static mut ROOTSERVER_ASID_POOL: AsidPoolPage = AsidPoolPage([0; 4096]);

// ---------------------------------------------------------------------------
// Output of the loader.
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Debug)]
pub struct RootserverImage {
    /// Physical address of the rootserver's PML4. Userspace runs
    /// with this value loaded into CR3.
    pub pml4_paddr: u64,
    /// User-mode entry point (= ELF `e_entry`).
    pub entry: Word,
    /// Top of the user stack — the value `_start` reads as RSP.
    /// Phase 41 — derived at load time from the parsed ELF's
    /// highest PT_LOAD vaddr, so an arbitrary upstream rootserver
    /// (sel4test-driver, hello.elf, Rust rootserver, ...) gets aux
    /// allocations placed cleanly above its image.
    pub stack_top: Word,
    /// User vaddr the IPC buffer page is mapped at (chosen
    /// dynamically — see `stack_top`). seL4_BootInfo.ipcBuffer
    /// holds this; the kernel also stores it on the rootserver TCB.
    pub ipc_buffer_vaddr: u64,
    /// User vaddr the BootInfo page is mapped at (chosen
    /// dynamically — see `stack_top`). Passed to `_start` in `rdi`.
    pub bootinfo_vaddr: u64,
    /// Physical address of the rootserver's IPC buffer page —
    /// stored in the Frame cap at slot 10 of the rootserver's CNode.
    pub ipc_buffer_paddr: u64,
    /// Physical address of the BootInfo page; slot 9.
    pub bootinfo_paddr: u64,
    /// User vaddr of the extended BootInfo page (sized chunks of
    /// optional info — the TSC frequency lives here today).
    pub extra_bi_vaddr: u64,
    /// Physical address of the extended BootInfo page.
    pub extra_bi_paddr: u64,
    /// Number of deduplicated PT_LOAD pages recorded before the root-task
    /// stack, IPC buffer and BootInfo pages were appended.
    pub elf_page_count: usize,
}

/// Errors the loader can surface.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum LoadError {
    Elf(elf::ElfError),
    /// A segment's vaddr or memsz isn't 4 KiB-aligned the way we need.
    UnalignedSegment,
    /// The fixed image-frame publication table is too small for the staged rootserver.
    ImagePageTableFull {
        capacity: usize,
    },
}

unsafe fn make_rootserver_vspace() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        make_user_pml4()
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::aarch64::vspace::make_user_vspace(|| alloc_page())
    }
}

unsafe fn map_user_4k_into_pml4(
    root: u64,
    vaddr: u64,
    paddr: u64,
    writable: bool,
    no_execute: bool,
) {
    #[cfg(target_arch = "x86_64")]
    crate::arch::x86_64::usermode::map_user_4k_into_pml4(root, vaddr, paddr, writable, no_execute);
    #[cfg(target_arch = "aarch64")]
    crate::arch::aarch64::vspace::map_user_4k(root, vaddr, paddr, writable, !no_execute, || {
        alloc_page()
    })
    .expect("rootserver user mapping");
}

// ---------------------------------------------------------------------------
// Loader entry.
//
// SAFETY: must hold the BKL (we walk shared statics). Run only on
// BSP with paging set up — we issue MMIO-free kernel-virtual writes
// that depend on Simpleboot's identity map being present.
// ---------------------------------------------------------------------------

pub unsafe fn load() -> Result<RootserverImage, LoadError> {
    let img = elf::parse(rootserver_elf()).map_err(LoadError::Elf)?;
    let pml4 = make_rootserver_vspace();

    // The linker may emit several PT_LOAD segments that share a
    // single 4 KiB page (e.g. read-only data + .text both starting
    // mid-page). The IMAGE_PAGES table dedupes those overlapping
    // pages and also feeds `userImageFrames` later — so its
    // (vaddr, paddr, writable) entries are the ground truth for
    // "which user pages the loader pre-mapped on the rootserver's
    // behalf."
    let seen: &mut [PageMapping; IMAGE_PAGES_CAP] = unsafe { &mut IMAGE_PAGES };
    for s in seen.iter_mut() {
        *s = PageMapping {
            vaddr: 0,
            paddr: 0,
            writable: false,
        };
    }
    let mut n_seen: usize = 0;

    // Phase 41 — track the highest vaddr any PT_LOAD segment
    // covers. Auxiliary allocations (stack, IPC buffer, BootInfo)
    // get placed past this so they can't collide with the ELF's
    // own layout, regardless of which rootserver the user packed
    // into the initrd.
    let mut image_top: u64 = 0;

    for seg in img.load_segments() {
        load_segment(pml4, &seg, seen, &mut n_seen)?;
        let seg_end = seg.vaddr + seg.mem_size;
        if seg_end > image_top {
            image_top = seg_end;
        }
    }
    let elf_page_count = n_seen;

    // Round the auxiliary base up to a 4 KiB boundary, then leave a
    // one-page guard so a stack overflow in the rootserver hits an
    // unmapped page rather than scribbling onto its own .bss.
    let page = 0x1000u64;
    let aux_base = (image_top + page - 1) & !(page - 1);
    let stack_base = aux_base + page; // skip guard page
    let stack_top = stack_base + ROOTSERVER_STACK_PAGES * page;
    let ipc_buffer_vaddr = stack_top + page; // skip another guard
    let bootinfo_vaddr = ipc_buffer_vaddr + page;

    // Allocate + map the stack pages. `alloc_page` returns a paddr
    // that's also a valid kernel-virtual pointer (Simpleboot identity
    // at PML4[0]) — the loader maps it user-side at `stack_base + i
    // * page` and the kernel can write into it via paddr-as-vaddr.
    // Each aux page is also recorded in IMAGE_PAGES so it appears in
    // userImageFrames; sel4utils then knows not to hand the same
    // vaddr out to its heap allocator.
    for i in 0..ROOTSERVER_STACK_PAGES {
        let stack_phys = alloc_page();
        let vaddr = stack_base + i * page;
        map_user_4k_into_pml4(
            pml4, vaddr, stack_phys, /* writable */ true, /* NX */ true,
        );
        record_image_page(seen, &mut n_seen, vaddr, stack_phys, true)?;
    }

    // Allocate + map the IPC buffer page (data → NX).
    let ipcbuf_phys = alloc_page();
    map_user_4k_into_pml4(
        pml4,
        ipc_buffer_vaddr,
        ipcbuf_phys,
        true,
        /* NX */ true,
    );
    record_image_page(seen, &mut n_seen, ipc_buffer_vaddr, ipcbuf_phys, true)?;

    // Allocate + map the BootInfo page (read-only — userspace reads
    // it but doesn't mutate). The kernel writes the struct via the
    // Simpleboot identity map before dispatch.
    let bi_phys = alloc_page();
    map_user_4k_into_pml4(pml4, bootinfo_vaddr, bi_phys, false, /* NX */ true);
    record_image_page(seen, &mut n_seen, bootinfo_vaddr, bi_phys, false)?;

    // Phase 42 — extended BootInfo page. sel4test's
    // `x86_get_tsc_freq_from_simple` looks here for a
    // `SEL4_BOOTINFO_HEADER_X86_TSC_FREQ` chunk; without it
    // `plat_init` aborts after `init_timer` succeeds. Mapping a
    // single page right after `bootinfo_vaddr` is enough for the
    // headers we currently emit.
    let extra_bi_vaddr = bootinfo_vaddr + page;
    let extra_bi_phys = alloc_page();
    map_user_4k_into_pml4(
        pml4,
        extra_bi_vaddr,
        extra_bi_phys,
        false,
        /* NX */ true,
    );
    record_image_page(seen, &mut n_seen, extra_bi_vaddr, extra_bi_phys, false)?;

    // Publish the count for the BootInfo builder.
    IMAGE_PAGE_COUNT = n_seen;

    Ok(RootserverImage {
        pml4_paddr: pml4,
        entry: img.entry,
        stack_top,
        ipc_buffer_vaddr,
        bootinfo_vaddr,
        ipc_buffer_paddr: ipcbuf_phys,
        bootinfo_paddr: bi_phys,
        extra_bi_vaddr,
        extra_bi_paddr: extra_bi_phys,
        elf_page_count,
    })
}

// ---------------------------------------------------------------------------
// Demo trigger flags. The kernel's SYSCALL dispatcher watches
// these on every `SysDebugPutChar` so the rootserver banner
// driving QEMU exit doesn't need any seL4-side cap plumbing.
// ---------------------------------------------------------------------------

/// Set true once the rootserver is dispatched. While true, the
/// dispatcher watches `SysDebugPutChar` traffic and exits QEMU on
/// `'\n'` from the rootserver — Phase 29e's success signal.
pub static ROOTSERVER_DEMO_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Bytes the rootserver has printed via `SysDebugPutChar`. Exposed
/// so a future spec can poll it.
pub static ROOTSERVER_PRINTED: AtomicUsize = AtomicUsize::new(0);

/// Phase 32g — after the 29h IPC banner finishes (3rd newline),
/// the rootserver moves to the MCS phase: it spawns two child
/// TCBs bound to high- and low-budget SCs that print 'H' and 'B'
/// respectively. The kernel exit hook counts those bytes and
/// exits once we've seen enough to verify both children ran.
pub static MCS_DEMO_ACTIVE: AtomicBool = AtomicBool::new(false);
pub static MCS_H_COUNT: AtomicUsize = AtomicUsize::new(0);
pub static MCS_B_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Phase 34a — when the rootserver is built with `--features
/// microtest`, the kernel's syscall_entry watches for the byte
/// stream `[microtest done]\n` and qemu_exits as soon as it sees
/// that suffix in `SysDebugPutChar` output. The harness prints
/// per-test pass/fail lines first, then the sentinel.
pub static MICROTEST_MATCH_POS: AtomicUsize = AtomicUsize::new(0);
pub const MICROTEST_SENTINEL: &[u8] = b"[microtest done]\n";

/// Feed one debug-put-char byte through the sentinel matcher.
/// Returns true on the byte that completes `MICROTEST_SENTINEL`.
pub fn microtest_check_byte(b: u8) -> bool {
    let pos = MICROTEST_MATCH_POS.load(Ordering::Relaxed);
    let expect = MICROTEST_SENTINEL[pos];
    if b == expect {
        let new_pos = pos + 1;
        if new_pos == MICROTEST_SENTINEL.len() {
            MICROTEST_MATCH_POS.store(0, Ordering::Relaxed);
            return true;
        }
        MICROTEST_MATCH_POS.store(new_pos, Ordering::Relaxed);
        false
    } else {
        // Restart, but credit a 1-char match if `b` is the start.
        MICROTEST_MATCH_POS.store(
            if b == MICROTEST_SENTINEL[0] { 1 } else { 0 },
            Ordering::Relaxed,
        );
        false
    }
}

pub static SEL4TEST_SUCCESS_MATCH_POS: AtomicUsize = AtomicUsize::new(0);
pub static SEL4TEST_FAILURE_MATCH_POS: AtomicUsize = AtomicUsize::new(0);
pub static SEL4TEST_ABORT_MATCH_POS: AtomicUsize = AtomicUsize::new(0);
pub const SEL4TEST_SUCCESS_SENTINEL: &[u8] = b"All is well in the universe\n";
pub const SEL4TEST_FAILURE_SENTINEL: &[u8] = b"*** FAILURES DETECTED ***\n";
pub const SEL4TEST_ABORT_SENTINEL: &[u8] = b"seL4 root server abort()ed\n";

pub fn sel4test_check_byte(b: u8) -> Option<bool> {
    if match_sentinel_byte(&SEL4TEST_SUCCESS_MATCH_POS, SEL4TEST_SUCCESS_SENTINEL, b) {
        return Some(true);
    }
    if match_sentinel_byte(&SEL4TEST_FAILURE_MATCH_POS, SEL4TEST_FAILURE_SENTINEL, b) {
        return Some(false);
    }
    if match_sentinel_byte(&SEL4TEST_ABORT_MATCH_POS, SEL4TEST_ABORT_SENTINEL, b) {
        return Some(false);
    }
    None
}

fn match_sentinel_byte(pos: &AtomicUsize, sentinel: &[u8], b: u8) -> bool {
    let current = pos.load(Ordering::Relaxed);
    let expect = sentinel[current];
    if b == expect {
        let next = current + 1;
        if next == sentinel.len() {
            pos.store(0, Ordering::Relaxed);
            return true;
        }
        pos.store(next, Ordering::Relaxed);
    } else {
        pos.store(if b == sentinel[0] { 1 } else { 0 }, Ordering::Relaxed);
    }
    false
}

/// Phase 29e — replace the AY demo. Loads the rootserver, builds
/// its TCB + CSpace, writes the BootInfo page, demotes the boot
/// thread, swaps CR3, and `sysretq`s into user mode. Never returns;
/// the dispatcher's QEMU-exit hook fires once the rootserver prints
/// `\n`.
/// Write `cap` into slot `si` of the rootserver's root CNode,
/// dispatching to either direct-index spec storage or registered boot RAM. Replaces the old direct
/// `s.cnodes[ROOTSERVER_CNODE_IDX].0[si] = …` writes, which only
/// worked when the root CNode lived in the big pool.
#[inline]
unsafe fn rs_set(s: &mut KernelState, si: usize, cap: &Cap) {
    let slot = s
        .cnode_slot_mut(ROOTSERVER_CNODE_IDX, si)
        .expect("rootserver cnode slot in range");
    slot.set_cap(cap);
    slot.set_parent(None);
}

pub unsafe fn launch_rootserver() -> ! {
    // AP schedulers are already live. Publish the initial user task as one BKL-owned transaction.
    #[cfg(target_arch = "x86_64")]
    core::arch::asm!("cli", options(nostack));
    #[cfg(target_arch = "aarch64")]
    core::arch::asm!("msr daifset, #2", "isb", options(nostack));
    crate::smp::bkl_acquire();
    #[cfg(target_arch = "x86_64")]
    install_kernel_page_tables();

    let img = load().expect("rootserver loads");

    // Standalone spec boots register the bootstrap TCB while running
    // `kernel::spec::test_kernel_state`; lean extern-rootserver boots do not.
    // Do it here when needed so the real initial thread never depends on spec
    // side effects and never receives slab id 0, which cannot be represented by
    // the non-null `PPtr<Tcb>` stored in a Thread cap.
    if crate::kernel::current_thread().is_none() {
        crate::kernel::bootstrap_boot_thread();
    }

    let s = KERNEL.get();

    #[cfg(feature = "extern-rootserver")]
    {
        let backing = ROOTSERVER_CNODE_BACKING.expect("rootserver CNode backing reserved at boot");
        let slots = crate::arch::phys_to_virt(backing) as *mut u8;
        core::ptr::write_bytes(slots, 0, ROOTSERVER_CNODE_BYTES as usize);
        let registered = s
            .alloc_dynamic_cnode(backing, ROOTSERVER_CNODE_RADIX)
            .expect("rootserver CNode descriptor");
        assert_eq!(
            registered, ROOTSERVER_CNODE_IDX,
            "rootserver must own the first dynamic CNode descriptor"
        );
    }

    // Build the rootserver's CNode (slot 2 of itself = `seL4_CapInitThreadCNode`).
    // The cap's radix must match the direct-index or registered physical storage. When userspace
    // allocates new
    // children at high offsets via Untyped::Retype it then addresses
    // them via cptr = node_offset; with radix=6 those high offsets
    // are unreachable through the cap and `lookup_cap` short-circuits
    // to slot 0. `guard_size` makes up the remaining bits to a
    // full 64-bit cptr so userspace can pass small (low-bit) cptrs.
    let cnode_ptr = KernelState::cnode_ptr(ROOTSERVER_CNODE_IDX);
    let cnode_cap = Cap::CNode {
        ptr: cnode_ptr,
        radix: ROOTSERVER_CNODE_RADIX,
        guard_size: 64 - ROOTSERVER_CNODE_RADIX,
        guard: 0,
    };
    // Wipe the direct-index spec CNode or newly registered physical root CNode before planting caps.
    for slot in s
        .cnode_slots_at_mut(ROOTSERVER_CNODE_IDX)
        .expect("rootserver cnode storage")
        .iter_mut()
    {
        slot.set_cap(&Cap::Null);
    }
    // Claim the standalone rootserver's direct-index CNode in its in-use bitmap. Dynamic
    // registration above is the corresponding production ownership transition.
    // Direct init bypasses `alloc_cnode`, which is what stamps in_use,
    // so a later `alloc_cnode` would otherwise see cn3 as free, reuse
    // it for a sub-CSpace allocation, and zero every rootserver cap.
    // DOMAINS0001 hit this after sel4test's per-test allocator
    // exhausted MAX_CNODES and started recycling slots.
    #[cfg(not(feature = "extern-rootserver"))]
    s.claim_cnode(ROOTSERVER_CNODE_IDX);

    // Boot owns this pool and root before publishing any counted CTE or TCB reference. This is
    // the quiescent boot transition, not a reset after live rootserver capabilities are installed.
    let asid_pool_va = (&raw const ROOTSERVER_ASID_POOL) as u64;
    #[cfg(target_arch = "x86_64")]
    let asid_pool_pa = crate::arch::x86_64::paging::kernel_virt_to_phys(asid_pool_va);
    #[cfg(target_arch = "aarch64")]
    let asid_pool_pa = asid_pool_va;
    const ROOTSERVER_ASID: u16 = 1;
    crate::asid::reset();
    crate::asid::install_pool(0, asid_pool_pa).expect("bootstrap ASID pool authority");
    crate::asid::install_root(0, asid_pool_pa, ROOTSERVER_ASID, img.pml4_paddr)
        .expect("bootstrap VSpace assignment");

    // Build the TCB. cspace_root points at the new CNode; the
    // dispatcher consults this for cap lookups.
    let mut t = Tcb::default();
    // Rootserver runs at seL4_MaxPrio (255). sel4test's driver
    // assumes it is strictly higher priority than every test process
    // it spawns (env->init->priority is always seL4_MaxPrio - 1) so
    // that result-send IPCs immediately preempt the test process and
    // the driver's tear_down runs before the test process resumes.
    t.priority = 255;
    t.mcp = 255;
    t.state = ThreadStateType::Running;
    t.affinity = 0;
    #[cfg(target_arch = "x86_64")]
    let initial_sp = img.stack_top - 8;
    #[cfg(target_arch = "aarch64")]
    let initial_sp = img.stack_top;
    t.user_context = UserContext::for_entry(img.entry, initial_sp, img.bootinfo_vaddr);
    let id = s.scheduler.admit(t);

    // Phase 37b — pre-allocate the InitThreadSC. The rootserver
    // gets a SchedContext bound to it from the start; the cap
    // sits at canonical slot 14 (`seL4_CapInitThreadSC`). Period
    // and budget are large enough that the rootserver effectively
    // never runs out of budget — we treat it as the boot thread,
    // not a budget-constrained worker.
    let init_sc_idx = s.alloc_sched_context().expect("init thread SC pool slot");
    {
        let sc = &mut s.sched_contexts[init_sc_idx];
        *sc = crate::sched_context::SchedContext::new(
            /* period */ 1_000_000, /* budget */ 1_000_000,
        );
        sc.refills[0] = crate::sched_context::Refill {
            release_time: 0,
            amount: 1_000_000,
        };
        sc.head = 0;
        sc.count = 1;
        sc.bound_tcb = Some(id);
    }
    s.scheduler.slab.get_mut(id).sc = Some(init_sc_idx as u16);
    // Publish the newly acquired SC to the ready-queue state.
    s.scheduler.on_sc_gained(id);

    // Populate the rootserver's CNode with the canonical initial
    // cap layout (subset of seL4's seL4_RootCNodeCapSlots). The
    // rootserver's own startup code can now invoke any of these by
    // CPtr.
    rs_set(
        s,
        1,
        &Cap::Thread {
            // `decode_tcb` recovers the TcbId via `tcb_ptr.addr() as u16`,
            // so we encode the TcbId directly. `launch_rootserver` ensures
            // the bootstrap TCB occupies slab id 0 first, so this rootserver
            // TCB id is nonzero and can be represented as a `PPtr`.
            tcb: PPtr::<crate::cap::Tcb>::new(id.0 as u64).expect("nonzero tcb id"),
        },
    );
    rs_set(s, 2, &cnode_cap);
    rs_set(
        s,
        3,
        &Cap::PML4 {
            ptr: PPtr::<Pml4Storage>::new(img.pml4_paddr).expect("pml4 paddr"),
            mapped: true,
            asid: ROOTSERVER_ASID,
        },
    );
    rs_set(
        s,
        9,
        &Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(img.bootinfo_paddr),
            size: FrameSize::Small,
            rights: FrameRights::ReadOnly,
            mapped: Some(img.bootinfo_vaddr),
            asid: ROOTSERVER_ASID,
            is_device: false,
            map_type: crate::cap::FrameMapType::VSpace,
        },
    );
    rs_set(
        s,
        10,
        &Cap::Frame {
            ptr: PAddr::<FrameStorage>::new(img.ipc_buffer_paddr),
            size: FrameSize::Small,
            rights: FrameRights::ReadWrite,
            mapped: Some(img.ipc_buffer_vaddr),
            asid: ROOTSERVER_ASID,
            is_device: false,
            map_type: crate::cap::FrameMapType::VSpace,
        },
    );
    // Phase 33b / 36e — IRQControl at canonical slot 4.
    rs_set(s, 4, &Cap::IrqControl);
    // Phase 36e — ASIDControl at canonical slot 5.
    rs_set(s, 5, &Cap::AsidControl);
    // Phase 37a — pre-allocated InitThreadASIDPool at canonical
    // slot 6. asid_base = 0 (rootserver gets the first 512 ASIDs).
    rs_set(
        s,
        6,
        &Cap::AsidPool {
            ptr: PPtr::<crate::cap::AsidPoolStorage>::new(asid_pool_pa).expect("asid pool paddr"),
            asid_base: 0,
        },
    );
    // Bootstrap uses the same derivation graph as later TCB configuration.
    // Publish source CTEs before installing any thread-held capability.
    for (slot, source, data) in [
        (crate::cte::TcbSlot::CSpace, 2, 0),
        (crate::cte::TcbSlot::VSpace, 3, 0),
        (crate::cte::TcbSlot::IpcBuffer, 10, img.ipc_buffer_vaddr),
    ] {
        crate::invocation::derive_tcb_cap(
            s,
            id,
            slot,
            Some(crate::cte::MdbId::pack(ROOTSERVER_CNODE_IDX as u32, source)),
            data,
        )
        .expect("bootstrap thread capability derivation");
    }
    // Phase 42 — IOPortControl at canonical slot 7
    // (`seL4_CapIOPortControl`). sel4test's pc99 timer driver
    // calls `seL4_X86_IOPortControl_Issue` here when it falls back
    // to PIT (which it does whenever ACPI/HPET discovery fails),
    // so without this cap the timer driver silently bails.
    #[cfg(target_arch = "x86_64")]
    rs_set(s, 7, &Cap::IOPortControl);
    // Phase 43 — slot 11 is the canonical seL4_CapDomain. sel4test's
    // DOMAINS0001-3 invoke DomainSet_Set on it; the kernel's decode_
    // domain handler stamps the domain field on the target TCB
    // (NUM_DOMAINS=1, so only domain 0 is valid).
    rs_set(s, 11, &Cap::Domain);
    // Phase 44 — master IO-space cap at canonical slot 8
    // (`seL4_CapIOSpace`), present only when a VT-d unit was found.
    // sel4test's IOPT tests CNode_Mint a per-device io_space cap from
    // this master (badge = (domainID << 16) | pciRequestID).
    #[cfg(target_arch = "x86_64")]
    if crate::arch::x86_64::iommu::iommu_present() {
        rs_set(
            s,
            8,
            &Cap::IoSpace {
                domain_id: 0,
                pci_device: 0,
            },
        );
    }
    // Slots 12, 13, 15: empty (no SMMU / SMC support).
    // Phase 37b — InitThreadSC at canonical slot 14. The
    // SchedContext object was allocated above and bound to the
    // rootserver TCB.
    rs_set(
        s,
        14,
        &Cap::SchedContext {
            ptr: KernelState::sched_context_ptr(init_sc_idx),
            size_bits: crate::object_type::MIN_SCHED_CONTEXT_BITS as u8,
        },
    );
    // Phase 36e — per-CPU SchedControl caps in the schedcontrol
    // region [16, 16+ncores). bi.schedcontrol points at this range.
    let n_cores = crate::simpleboot::get_num_cores() as usize;
    let schedcontrol_start: usize = 16;
    for core in 0..n_cores.min(4) {
        rs_set(
            s,
            schedcontrol_start + core,
            &Cap::SchedControl { core: core as u32 },
        );
    }
    // Phase 36e / 42 — Untyped at slot 20 (after the schedcontrol
    // region). bi.untyped points here. Backing memory is reserved
    // at boot from Simpleboot free memory (see install_rootserver_untyped).
    let ut_paddr = ROOTSERVER_UT.base_paddr;
    let ut_size_bits = ROOTSERVER_UT.size_bits;
    let untyped_slot: usize = 20;
    rs_set(
        s,
        untyped_slot,
        &Cap::Untyped {
            ptr: PAddr::<UntypedStorage>::new(ut_paddr),
            block_bits: ut_size_bits,
            free_index: 0,
            is_device: false,
        },
    );
    // Phase 42 — device untypeds at slots 21.., paralleling
    // build_bootinfo's untypedList[1..]. The boot-computed list is the
    // single source of truth, so caps and BootInfo metadata cannot drift.
    let device_untypeds = rootserver_device_untypeds();
    #[cfg(feature = "extern-rootserver")]
    log_device_untyped_list(&device_untypeds);
    for i in 0..device_untypeds.len() {
        let Some(spec) = device_untypeds.get(i) else {
            continue;
        };
        rs_set(
            s,
            untyped_slot + 1 + i,
            &Cap::Untyped {
                ptr: PAddr::<UntypedStorage>::new(spec.paddr),
                block_bits: spec.size_bits,
                free_index: 0,
                is_device: true,
            },
        );
    }
    // The other RAM Untypeds come last, so that the device Untypeds keep their slots.
    let mut untyped_end = untyped_slot + 1 + device_untypeds.len();
    for block in ram_untypeds() {
        rs_set(
            s,
            untyped_end,
            &Cap::Untyped {
                ptr: PAddr::<UntypedStorage>::new(block.paddr),
                block_bits: block.sizeBits,
                free_index: 0,
                is_device: false,
            },
        );
        untyped_end += 1;
    }
    // Phase 42 — userImageFrames: install one `Cap::Frame` per page
    // the loader pre-mapped for the rootserver (image + stack + IPC
    // buffer + BootInfo). sel4utils' vspace bootstrap walks these
    // and registers the mapped vaddrs as reserved, which keeps its
    // heap allocator from picking vaddrs that overlap the loader's
    // already-installed PTs (without this, allocman's PT_Map fails
    // with `seL4_DeleteFirst` whenever it tries to reuse a PD slot
    // the loader already populated).
    let user_image_start: Word = untyped_end as Word;
    let n_image_pages = IMAGE_PAGE_COUNT;
    for i in 0..n_image_pages {
        let pm = IMAGE_PAGES[i];
        let rights = if pm.writable {
            crate::cap::FrameRights::ReadWrite
        } else {
            crate::cap::FrameRights::ReadOnly
        };
        rs_set(
            s,
            user_image_start as usize + i,
            &Cap::Frame {
                ptr: PAddr::<FrameStorage>::new(pm.paddr),
                size: FrameSize::Small,
                rights,
                mapped: Some(pm.vaddr),
                asid: ROOTSERVER_ASID,
                is_device: false,
                map_type: crate::cap::FrameMapType::VSpace,
            },
        );
    }
    let user_image_end: Word = user_image_start + n_image_pages as Word;

    // Publish the kernel-validated IOAPIC route extents, the loader's authoritative Simpleboot
    // memory map and the place of the SMBIOS table as private typed chunks before the standard TSC-frequency chunk. Keeping the
    // 20-byte TSC chunk last preserves its standard declared length while every preceding header
    // remains naturally aligned.
    #[cfg(target_arch = "x86_64")]
    let (extra_bi_total_len, tsc_frequency_payload) = {
        const SEL4_BI_HEADER_SIZE: usize = 16; // u64 id + u64 len
        const TSC_FREQ_HEADER_ID: u64 = 5; // SEL4_BOOTINFO_HEADER_X86_TSC_FREQ
        let extra_bi_kvaddr = phys_to_kernel_virt(img.extra_bi_paddr);
        let extra_bi_ptr = extra_bi_kvaddr as *mut u8;
        let ioapic_count = crate::arch::x86_64::ioapic::controller_count();
        assert!(ioapic_count <= crate::types::CONFIG_MAX_NUM_BOOTINFO_IOAPICS);
        let mut ioapic_topology = crate::types::seL4_BootIoApicTopology {
            count: ioapic_count as u16,
            reserved: [0; 6],
            controllers: [crate::types::seL4_BootIoApicDesc::default();
                crate::types::CONFIG_MAX_NUM_BOOTINFO_IOAPICS],
        };
        for (ordinal, description) in ioapic_topology.controllers[..ioapic_count]
            .iter_mut()
            .enumerate()
        {
            let (gsi_base, redirection_entries) =
                crate::arch::x86_64::ioapic::controller_route_extent(ordinal)
                    .expect("published IOAPIC catalog entry must remain valid");
            *description = crate::types::seL4_BootIoApicDesc {
                gsiBase: gsi_base,
                redirectionEntries: redirection_entries,
                reserved: 0,
            };
        }
        let topology_chunk_len =
            SEL4_BI_HEADER_SIZE + core::mem::size_of::<crate::types::seL4_BootIoApicTopology>();
        core::ptr::write_volatile(
            extra_bi_ptr as *mut u64,
            crate::types::SEL4_BOOTINFO_HEADER_NT_IOAPIC,
        );
        core::ptr::write_volatile((extra_bi_ptr as *mut u64).add(1), topology_chunk_len as u64);
        core::ptr::write(
            extra_bi_ptr.add(SEL4_BI_HEADER_SIZE) as *mut crate::types::seL4_BootIoApicTopology,
            ioapic_topology,
        );
        let mut firmware_ranges = [crate::types::seL4_BootFirmwareMemoryRange::default();
            crate::types::CONFIG_MAX_NUM_BOOTINFO_FIRMWARE_MEMORY_RANGES];
        let firmware_range_count = boot_firmware_memory_ranges(&mut firmware_ranges);
        let firmware_payload_len = 8 + firmware_range_count
            * core::mem::size_of::<crate::types::seL4_BootFirmwareMemoryRange>();
        let firmware_chunk_len = SEL4_BI_HEADER_SIZE + firmware_payload_len;
        let firmware_chunk = extra_bi_ptr.add(topology_chunk_len);
        core::ptr::write_volatile(
            firmware_chunk as *mut u64,
            crate::types::SEL4_BOOTINFO_HEADER_NT_FIRMWARE_MEMORY_MAP,
        );
        core::ptr::write_volatile(
            (firmware_chunk as *mut u64).add(1),
            firmware_chunk_len as u64,
        );
        let firmware_payload = firmware_chunk.add(SEL4_BI_HEADER_SIZE);
        core::ptr::write_volatile(firmware_payload as *mut u16, firmware_range_count as u16);
        core::ptr::write_bytes(firmware_payload.add(2), 0, 6);
        core::ptr::copy_nonoverlapping(
            firmware_ranges.as_ptr() as *const u8,
            firmware_payload.add(8),
            firmware_range_count
                * core::mem::size_of::<crate::types::seL4_BootFirmwareMemoryRange>(),
        );
        let smbios_chunk = firmware_chunk.add(firmware_chunk_len);
        let smbios_chunk_len = match boot_smbios_table(&device_untypeds) {
            Some(table) => {
                let length = SEL4_BI_HEADER_SIZE + core::mem::size_of_val(&table);
                core::ptr::write_volatile(
                    smbios_chunk as *mut u64,
                    crate::types::SEL4_BOOTINFO_HEADER_NT_SMBIOS,
                );
                core::ptr::write_volatile((smbios_chunk as *mut u64).add(1), length as u64);
                core::ptr::write(smbios_chunk.add(SEL4_BI_HEADER_SIZE).cast(), table);
                length
            }
            None => 0,
        };
        let tsc_chunk = smbios_chunk.add(smbios_chunk_len);
        core::ptr::write_volatile(tsc_chunk as *mut u64, TSC_FREQ_HEADER_ID);
        core::ptr::write_volatile(
            (tsc_chunk as *mut u64).add(1),
            (SEL4_BI_HEADER_SIZE + 4) as u64,
        );
        let tsc_frequency_payload = tsc_chunk.add(SEL4_BI_HEADER_SIZE) as *mut u32;
        core::ptr::write_volatile(tsc_frequency_payload, 0);
        let extra_bi_total_len: Word = (topology_chunk_len
            + firmware_chunk_len
            + smbios_chunk_len
            + SEL4_BI_HEADER_SIZE
            + 4) as Word;
        assert!(
            extra_bi_total_len <= 4096,
            "typed extra BootInfo exceeds its mapped page"
        );
        (extra_bi_total_len, tsc_frequency_payload)
    };
    #[cfg(target_arch = "aarch64")]
    let extra_bi_total_len: Word = 0;

    // Build + write the BootInfo struct into its page. We address
    // it via its kernel-virt mapping (still Simpleboot-identity-mapped)
    // before the CR3 swap; the rootserver reads it through its
    // user-half mapping after sysretq.
    let bi_ptr = phys_to_kernel_virt(img.bootinfo_paddr) as *mut seL4_BootInfo;
    let bi = build_bootinfo(
        &device_untypeds,
        img.ipc_buffer_vaddr,
        ut_paddr,
        ut_size_bits,
        user_image_start,
        user_image_end,
        extra_bi_total_len,
        img.elf_page_count as Word,
    );
    core::ptr::write(bi_ptr, bi);

    // Demote the boot thread out of the way.
    if let Some(boot) = s.scheduler.current() {
        s.scheduler.block(boot, ThreadStateType::Inactive);
    }
    s.scheduler.set_current(Some(id));

    // Pin SYSCALL kernel rsp for BSP.
    #[cfg(target_arch = "x86_64")]
    {
        let rsp: u64;
        core::arch::asm!(
            "mov {}, rsp",
            out(reg) rsp,
            options(nomem, nostack, preserves_flags),
        );
        set_syscall_kernel_rsp(rsp);
    }

    // Arm the dispatcher's exit hook.
    #[cfg(not(feature = "extern-rootserver"))]
    ROOTSERVER_DEMO_ACTIVE.store(true, Ordering::Relaxed);

    // Phase 44 — initialize per-object cap refcounts from the
    // actual pool contents. Everything written before this point
    // (boot CNode planting, spec runs, the rootserver caps above)
    // may have bypassed the `Cte::set_cap` hook; from here on the
    // hook keeps counts exact and cap-delete liveness checks are
    // O(1) instead of whole-pool sweeps.
    crate::kernel::recount_refcounts();

    // LAPIC-timer migration — the kernel's preemption clock
    // (TICK_COUNT + scheduler.tick + mcs_tick) is the LAPIC timer,
    // calibrated against the PIT before anything else touches the
    // chip. The PIT itself belongs to user space: sel4test's
    // ltimer driver programs it through IOPort caps and its IRQs
    // fan through `pit_irq_dispatch` to the user IRQ 2
    // notification. The kernel only installs the handler and
    // unmasks the line (after specs — the PIT spec's mask_all()
    // would otherwise leave IRQ 0 dead).
    #[cfg(target_arch = "x86_64")]
    {
        crate::arch::x86_64::pic::init_pic();
        crate::arch::x86_64::lapic::calibrate_timer_with_pit();
        let tsc_frequency_hz = crate::arch::x86_64::lapic::calibrated_tsc_frequency_hz()
            .expect("PIT calibration must publish a nonzero TSC frequency");
        #[cfg(feature = "extern-rootserver")]
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!((*bi_ptr).tscFrequencyHz),
            tsc_frequency_hz,
        );
        let tsc_frequency_mhz = tsc_frequency_hz
            .saturating_add(500_000)
            .checked_div(1_000_000)
            .and_then(|frequency| u32::try_from(frequency).ok())
            .expect("calibrated TSC frequency must fit the seL4 MHz boot-info payload");
        core::ptr::write_volatile(tsc_frequency_payload, tsc_frequency_mhz);
        crate::arch::x86_64::lapic::enable_periodic_kernel_timer();
        crate::arch::x86_64::pit::install_irq_handler();

        // Swap CR3 to the rootserver's PML4 (kernel half preserved).
        crate::smp::load_root(img.pml4_paddr);

        // Establish the rootserver as this core's FPU owner so its
        // x87/SSE state is tracked from first entry (otherwise a later
        // switch wouldn't save it).
        crate::arch::x86_64::fpu_ctx::fpu_switch_to(&mut s.scheduler.slab, id);

        let launch_fs_base = s.scheduler.slab.get(id).cpu_context.fs_base;
        let launch_gs_base = s.scheduler.slab.get(id).cpu_context.gs_base;
        unsafe {
            crate::arch::x86_64::user_segments::install(launch_fs_base);
            crate::arch::x86_64::msr::wrmsr(
                crate::arch::x86_64::msr::IA32_KERNEL_GS_BASE,
                launch_gs_base,
            );
        }
    }

    #[cfg(all(feature = "extern-rootserver", target_arch = "x86_64"))]
    {
        let ctx = s.scheduler.slab.get(id).user_context;
        crate::arch::log("[rootserver-enter] tcb=");
        log_rootserver_dec(id.0 as usize);
        crate::arch::log(" entry=0x");
        log_rootserver_hex(ctx.rcx);
        crate::arch::log(" rsp=0x");
        log_rootserver_hex(ctx.rsp);
        crate::arch::log(" bootinfo=0x");
        log_rootserver_hex(img.bootinfo_vaddr);
        crate::arch::log(" rdi=0x");
        log_rootserver_hex(ctx.rdi);
        crate::arch::log(" fs=0x");
        log_rootserver_hex(s.scheduler.slab.get(id).cpu_context.fs_base);
        crate::arch::log(" gs-shadow=0x");
        log_rootserver_hex(s.scheduler.slab.get(id).cpu_context.gs_base);
        crate::arch::log(" pml4=0x");
        log_rootserver_hex(img.pml4_paddr);
        crate::arch::log("\n");
    }
    #[cfg(target_arch = "aarch64")]
    {
        let tcb = s.scheduler.slab.get_mut(id);
        crate::arch::aarch64::debug::restore_user_debug_context(&tcb.debug, &mut tcb.user_context);
    }
    let ctx = &s.scheduler.slab.get(id).user_context as *const UserContext;
    s.scheduler.set_active_user(Some(id));
    #[cfg(target_arch = "x86_64")]
    {
        crate::smp::bkl_release();
        enter_user_via_iretq(ctx);
    }
    #[cfg(target_arch = "aarch64")]
    {
        crate::arch::aarch64::vspace::activate_user_vspace(img.pml4_paddr, ROOTSERVER_ASID);
        crate::arch::aarch64::timer::enable_periodic_kernel_timer();
        crate::smp::bkl_release();
        crate::arch::aarch64::context::enter_user(ctx);
    }
}

/// Convert a physical address to its kernel-virt counterpart. The
/// kernel runs with Simpleboot's identity map for low memory, so the
/// kernel virt of a physical page is just `paddr +
/// KERNEL_VIRT_TO_PHYS_OFFSET`. We avoid exposing the offset
/// directly; just invert `kernel_virt_to_phys`.
unsafe fn phys_to_kernel_virt(paddr: u64) -> u64 {
    // Phase 42 — single regime: every paddr (alloc_page output,
    // kernel-image-pool output, etc.) is reachable through the
    // kernel-half linear map.
    crate::arch::phys_to_virt(paddr)
}

unsafe fn build_bootinfo(
    device_untypeds: &DeviceUntypedList,
    ipc_buffer_vaddr: u64,
    untyped_paddr: u64,
    untyped_size_bits: u8,
    user_image_start: Word,
    user_image_end: Word,
    extra_bi_size: Word,
    elf_image_frame_count: Word,
) -> seL4_BootInfo {
    let mut empty_untypeds = [seL4_UntypedDesc::default(); CONFIG_MAX_NUM_BOOTINFO_UNTYPED_CAPS];
    // Phase 42 — slot 20: the rootserver's RAM Untyped (allocman
    // carves all TCBs / CNodes / frames / page tables out of this).
    empty_untypeds[0] = seL4_UntypedDesc {
        paddr: untyped_paddr,
        sizeBits: untyped_size_bits,
        isDevice: 0,
        padding: [0; 6],
    };
    // Phase 42 — device untypeds. Built from the same boot-computed list
    // the cap placement consumed, so `untypedList` and the CSpace caps never
    // drift.
    for i in 0..device_untypeds.len() {
        let Some(spec) = device_untypeds.get(i) else {
            continue;
        };
        empty_untypeds[1 + i] = seL4_UntypedDesc {
            paddr: spec.paddr,
            sizeBits: spec.size_bits,
            isDevice: 1,
            padding: [0; 6],
        };
    }
    let mut untyped_count: Word = 1 + device_untypeds.len() as Word;
    for block in ram_untypeds() {
        empty_untypeds[untyped_count as usize] = *block;
        untyped_count += 1;
    }

    let n_cores = crate::simpleboot::get_num_cores() as Word;
    // Phase 36e / 42 — canonical slot layout under MCS:
    //   0..15  initial caps (some Null where unsupported)
    //   16..(16+n_cores)  per-CPU SchedControl
    //   20..20+untyped_count  Untypeds (RAM at 20, device at 21.., other RAM last)
    //   (rest)  empty (sel4test allocates here)
    let schedcontrol_start: Word = 16;
    let schedcontrol_end: Word = schedcontrol_start + n_cores.min(4);
    let untyped_start: Word = 20;
    let untyped_end: Word = untyped_start + untyped_count;
    let cnode_slots: Word = 1u64 << ROOTSERVER_CNODE_RADIX;
    #[cfg(feature = "extern-rootserver")]
    let framebuffer = crate::simpleboot::framebuffer_info();
    #[cfg(feature = "extern-rootserver")]
    let wall_clock = crate::simpleboot::wall_clock_snapshot();
    #[cfg(feature = "extern-rootserver")]
    let persistent_clock =
        crate::arch::x86_64::acpi::find_pc_rtc(crate::simpleboot::acpi_table_address()).ok();
    #[cfg(feature = "extern-rootserver")]
    let acpi_root =
        crate::arch::x86_64::acpi::root_table_info(crate::simpleboot::acpi_table_address()).ok();
    #[cfg(all(feature = "extern-rootserver", target_arch = "x86_64"))]
    let processor_apic_ids = crate::smp::started_boot_apic_ids()
        .expect("started APIC IDs must match the dense x86 scheduler topology");
    seL4_BootInfo {
        extraLen: extra_bi_size,
        nodeID: 0,
        numNodes: n_cores,
        // Phase 44 — VT-d uses 4 IO page-table levels (see iommu.rs);
        // 0 when no IOMMU is present.
        numIOPTLevels: {
            #[cfg(target_arch = "x86_64")]
            {
                if crate::arch::x86_64::iommu::iommu_present() {
                    crate::arch::x86_64::iommu::num_iopt_levels() as Word
                } else {
                    0
                }
            }
            #[cfg(not(target_arch = "x86_64"))]
            {
                0
            }
        },
        ipcBuffer: ipc_buffer_vaddr as *mut crate::types::seL4_IPCBuffer,
        empty: seL4_SlotRegion {
            start: user_image_end,
            end: cnode_slots,
        },
        sharedFrames: seL4_SlotRegion { start: 0, end: 0 },
        userImageFrames: seL4_SlotRegion {
            start: user_image_start,
            end: user_image_end,
        },
        // userImagePaging would describe the PT/PD/PDPT caps backing
        // the rootserver image's mappings. Our loader's PT/PD/PDPT
        // pages are pulled from a kernel-image pool (`KPT_POOL`) and
        // never exposed as caps; sel4utils tolerates an empty range
        // here as long as userImageFrames is correct (it can't unmap
        // image pages but we don't need that for sel4test bring-up).
        userImagePaging: seL4_SlotRegion { start: 0, end: 0 },
        ioSpaceCaps: seL4_SlotRegion { start: 0, end: 0 },
        extraBIPages: seL4_SlotRegion { start: 0, end: 0 },
        initThreadCNodeSizeBits: ROOTSERVER_CNODE_RADIX as Word,
        initThreadDomain: 0,
        schedcontrol: seL4_SlotRegion {
            start: schedcontrol_start,
            end: schedcontrol_end,
        },
        untyped: seL4_SlotRegion {
            start: untyped_start,
            end: untyped_end,
        },
        untypedList: empty_untypeds,
        // Phase 0a — framebuffer geometry (extern-rootserver). All-zero
        // when Simpleboot exposed no framebuffer.
        #[cfg(feature = "extern-rootserver")]
        fb_paddr: framebuffer.map(|geometry| geometry.paddr).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        fb_width: framebuffer.map(|geometry| geometry.width).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        fb_height: framebuffer.map(|geometry| geometry.height).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        fb_scanline: framebuffer.map(|geometry| geometry.scanline).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        fb_size: framebuffer.map(|geometry| geometry.size).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        fb_type: framebuffer
            .map(|geometry| geometry.fb_type as u32)
            .unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        userImageElfFrameCount: elf_image_frame_count,
        #[cfg(feature = "extern-rootserver")]
        wallClockUnixSeconds: wall_clock.map(|clock| clock.unix_seconds).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        wallClockTimezoneMinutes: wall_clock.map(|clock| clock.timezone_minutes).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        wallClockFlags: wall_clock.map(|clock| clock.flags).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockKind: persistent_clock
            .map(|_| BOOT_PERSISTENT_CLOCK_PC_CMOS)
            .unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockFlags: persistent_clock
            .map(|clock| {
                BOOT_PERSISTENT_CLOCK_VALID
                    | if clock.century_register.is_some() {
                        BOOT_PERSISTENT_CLOCK_CENTURY
                    } else {
                        0
                    }
            })
            .unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockIndexPort: persistent_clock.map(|clock| clock.index_port).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockDataPort: persistent_clock.map(|clock| clock.data_port).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockCenturyRegister: persistent_clock
            .and_then(|clock| clock.century_register)
            .unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        persistentClockReserved: [0; 7],
        #[cfg(feature = "extern-rootserver")]
        acpiRootTablePaddr: acpi_root.map(|root| root.paddr).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        acpiRootTableLength: acpi_root.map(|root| root.length).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        acpiRootTableKind: acpi_root
            .map(|root| match root.kind {
                crate::arch::x86_64::acpi::AcpiRootTableKind::Rsdt => BOOT_ACPI_ROOT_RSDT,
                crate::arch::x86_64::acpi::AcpiRootTableKind::Xsdt => BOOT_ACPI_ROOT_XSDT,
            })
            .unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        acpiRootTableFlags: acpi_root.map(|_| BOOT_ACPI_ROOT_VALID).unwrap_or(0),
        #[cfg(feature = "extern-rootserver")]
        tscFrequencyHz: 0,
        #[cfg(all(feature = "extern-rootserver", target_arch = "x86_64"))]
        processorApicIds: processor_apic_ids,
    }
}

// suppress unused parameter warning in helper above
#[allow(dead_code)]
fn _silence_seL4_slotpos_unused(_: seL4_SlotPos) {}

/// Tracks "this page-aligned vaddr has been mapped at `paddr`". The
/// loader uses it to dedupe overlapping PT_LOAD segments; later the
/// BootInfo builder iterates IMAGE_PAGES to emit `userImageFrames`
/// Frame caps so sel4utils' vspace allocator knows which user vaddrs
/// the loader pre-reserved for the rootserver image, stack, IPC
/// buffer and BootInfo page.
#[derive(Copy, Clone)]
pub struct PageMapping {
    pub vaddr: u64,
    pub paddr: u64,
    /// True if the page was mapped writable (for the eventual Frame
    /// cap rights — readonly = ReadOnly, writable = ReadWrite).
    pub writable: bool,
}

/// Capacity of the per-rootserver page-mapping table.
///
/// The default path stays sized for sel4test-driver-class workloads (~3.6 MiB image ≈ 900 pages
/// plus stack/IPC/BootInfo aux pages). The extern-rootserver path carries the NT executive as the
/// root task; its mapped image is intentionally larger and its userImageFrames table must publish
/// every pre-mapped ELF/stack/IPC/BootInfo page to sel4utils.
#[cfg(not(feature = "extern-rootserver"))]
pub const IMAGE_PAGES_CAP: usize = 2048;
#[cfg(feature = "extern-rootserver")]
pub const IMAGE_PAGES_CAP: usize = 8192;

/// All user-image pages the loader installed in the rootserver's
/// PML4. Populated by `load()`, consumed by `install_rootserver_initial_caps`
/// to materialise `userImageFrames`.
pub static mut IMAGE_PAGES: [PageMapping; IMAGE_PAGES_CAP] = [PageMapping {
    vaddr: 0,
    paddr: 0,
    writable: false,
}; IMAGE_PAGES_CAP];
pub static mut IMAGE_PAGE_COUNT: usize = 0;

unsafe fn load_segment(
    pml4: u64,
    seg: &LoadSegment,
    seen: &mut [PageMapping],
    n_seen: &mut usize,
) -> Result<(), LoadError> {
    if seg.mem_size == 0 { return Ok(()); }
    // Iterate every 4 KiB page that the segment touches. We don't
    // require `vaddr` to be page-aligned (lld emits overlapping R-only
    // segments mid-page).
    let start_page = seg.vaddr & !0xFFF;
    let end_page = (seg.vaddr + seg.mem_size + 0xFFF) & !0xFFF;

    let mut page_vaddr = start_page;
    while page_vaddr < end_page {
        // Find or allocate the kernel-virt backing for this page.
        // `alloc_page` returns a paddr; we reach it from kernel mode
        // through the linear map at `phys_to_lin(paddr)`.
        let writable = seg.writable();
        // W^X: only the executable (code) segment gets X; data + read-only
        // segments (incl. the heap in .bss) are mapped NX. Non-executable
        // segments never carry code, so this never breaks execution.
        let execute_never = !seg.executable();
        let phys_addr = match find_seen(seen, *n_seen, page_vaddr) {
            Some(p) => p,
            None => {
                let phys = alloc_page();
                map_user_4k_into_pml4(pml4, page_vaddr, phys, writable, execute_never);
                record_image_page(seen, n_seen, page_vaddr, phys, writable)?;
                phys
            }
        };
        let kva = crate::arch::phys_to_virt(phys_addr);

        // Copy the slice of this segment that lies in this page:
        // [max(seg.vaddr, page_vaddr) .. min(seg.vaddr + filesize, page_vaddr + 4096)).
        // Anything beyond filesize stays zero (BSS tail; alloc_page
        // zero-filled).
        let seg_file_end = seg.vaddr + seg.file_size;
        let copy_start = seg.vaddr.max(page_vaddr);
        let copy_end = seg_file_end.min(page_vaddr + 0x1000);
        if copy_end > copy_start {
            let file_off = seg.file_off + (copy_start - seg.vaddr);
            let src = rootserver_elf().as_ptr().add(file_off as usize);
            let dst = (kva + (copy_start - page_vaddr)) as *mut u8;
            let len = (copy_end - copy_start) as usize;
            core::ptr::copy_nonoverlapping(src, dst, len);
        }

        page_vaddr += 0x1000;
    }

    Ok(())
}

fn find_seen(seen: &[PageMapping], n: usize, vaddr: u64) -> Option<u64> {
    for i in 0..n {
        if seen[i].vaddr == vaddr {
            return Some(seen[i].paddr);
        }
    }
    None
}

fn record_image_page(
    seen: &mut [PageMapping],
    n_seen: &mut usize,
    vaddr: u64,
    paddr: u64,
    writable: bool,
) -> Result<(), LoadError> {
    if *n_seen >= seen.len() {
        return Err(LoadError::ImagePageTableFull {
            capacity: seen.len(),
        });
    }
    seen[*n_seen] = PageMapping {
        vaddr,
        paddr,
        writable,
    };
    *n_seen += 1;
    Ok(())
}

// ---------------------------------------------------------------------------
// Specs
// ---------------------------------------------------------------------------

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_rootserver() {
        arch::log("Running rootserver loader tests...\n");
        device_untyped_range_selection();
        memory_bar_ranges();
        loads_and_maps_segments();
        arch::log("Rootserver loader tests completed\n");
    }

    fn device_untyped_range_selection() {
        let mut list = DeviceUntypedList::new();
        list.push(0x8000_0000, 24);
        assert_eq!(
            list.unique_containing(0x8000_4000, 0x30_0000)
                .map(|entry| (entry.paddr, entry.size_bits)),
            Some((0x8000_0000, 24)),
        );
        assert!(list.unique_containing(0x7fff_f000, 0x2000).is_none());
        assert!(list.unique_containing(u64::MAX - 0x1000, 0x2000).is_none());

        assert!(!list.try_push(0x8000_0000 + 0x20_0000, 22));
        assert!(list.unique_containing(0x8020_0000, 0x10_0000).is_some());

        let mut acpi = DeviceUntypedList::new();
        assert!(append_device_region(&mut acpi, 0, 0x1000));
        assert!(acpi.covers(0x40e, 2));
        assert!(append_device_region(&mut acpi, 0x7ffe_1000, 0x7ffe_a000));
        assert!(acpi.covers(0x7ffe_1000, 0x9000));
        assert!(!append_device_region(
            &mut DeviceUntypedList::new(),
            0x7ffe_1003,
            0x7ffe_a000
        ));
        arch::log("  ✓ device-untyped range authority is unique and bounded\n");
    }

    fn memory_bar_ranges() {
        let bar = |address, mask| memory_bar_range(false, (address, 0), (mask, 0));
        assert_eq!(bar(0x8108_0000, 0xFFFE_0000), Some((0x8108_0000, 0x2_0000)));
        // The registers of a small BAR still take a page of the address space.
        assert_eq!(bar(0x810A_4000, 0xFFFF_FFE0), Some((0x810A_4000, 0x20)));
        assert_eq!(bar(0x810A_4020, 0xFFFF_FFE0), None, "its page belongs to another BAR");
        assert_eq!(bar(0x810A_4000, 0), None);
        assert_eq!(bar(0, 0xFFFF_F000), None);
        assert_eq!(
            memory_bar_range(true, (0xC, 0x10), (0xC, 0xFFFF_FFFE)),
            Some((0x10_0000_0000, 0x2_0000_0000)),
        );
        assert_eq!(memory_bar_range(true, (0xC, 0x10), (0xC, 0)), None);
        arch::log("  ✓ memory BARs of every size have a range\n");
    }

    /// Parse + load the embedded rootserver into a fresh VSpace and
    /// verify the result has sane shape: entry inside an executable
    /// segment, stack mapped at the documented top, page pool
    /// consumed by ≥ n_segments + 1 (segment pages + stack).
    #[inline(never)]
    fn loads_and_maps_segments() {
        unsafe {
            super::reset_page_pool();
            let used_before = super::USER_PAGE_REGION.used;
            let result = super::load().expect("rootserver loads");

            // Entry must equal the ELF's e_entry (sanity vs the
            // 29b spec).
            let img = crate::elf::parse(super::rootserver_elf()).unwrap();
            assert_eq!(result.entry, img.entry);

            // Stack-top must sit above the highest PT_LOAD vaddr —
            // Phase 41 made aux placement dynamic per ELF.
            let mut image_top: u64 = 0;
            for seg in img.load_segments() {
                let end = seg.vaddr + seg.mem_size;
                if end > image_top {
                    image_top = end;
                }
            }
            assert!(
                result.stack_top > image_top,
                "stack_top {:#x} must be past image_top {:#x}",
                result.stack_top,
                image_top
            );
            let aux_base = (image_top + 0xFFF) & !0xFFF;
            assert_eq!(
                result.stack_top,
                aux_base + 0x1000 + super::ROOTSERVER_STACK_PAGES * 0x1000,
                "stack_top must include guard + configured rootserver stack pages",
            );
            assert!(
                result.ipc_buffer_vaddr > result.stack_top,
                "IPC buffer must sit above stack"
            );
            assert!(
                result.bootinfo_vaddr > result.ipc_buffer_vaddr,
                "BootInfo must sit above IPC buffer"
            );
            let aux_pages = super::IMAGE_PAGE_COUNT as u64 - result.elf_page_count as u64;
            assert_eq!(
                aux_pages,
                super::ROOTSERVER_STACK_PAGES + super::ROOTSERVER_AUX_PAGES,
                "aux mappings must be stack pages plus IPC/BootInfo/extra-BI",
            );

            // PML4 is non-zero and 4 KiB-aligned.
            assert!(result.pml4_paddr != 0);
            assert_eq!(result.pml4_paddr & 0xFFF, 0);

            // We allocated at least one page per segment + one for the
            // stack.
            let mut seg_pages = 0u64;
            for seg in img.load_segments() {
                seg_pages += (seg.mem_size + 0xFFF) / 0x1000;
            }
            let used_after = super::USER_PAGE_REGION.used;
            let pages_alloc = (used_after - used_before) / 0x1000;
            assert!(
                pages_alloc >= seg_pages + 1,
                "expected ≥{} pages allocated, got {}",
                seg_pages + 1,
                pages_alloc,
            );
            super::reset_page_pool();
            arch::log("  ✓ rootserver loads + segments map into a fresh PML4\n");
        }
    }
}
