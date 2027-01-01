//! x86_64 virtual-address-space helpers.
//!
//! This is the algorithmic core of seL4's `arch/x86/64/kernel/vspace.c`:
//! decompose a virtual address into the four page-table indices,
//! build the right PTE / PDE / PDPTE / PML4E for a given mapping,
//! and walk the table chain. Actual TLB invalidation, ASID
//! allocation, and the cap-derivation rules tying frames to vspace
//! roots will land alongside the syscall trap entry; everything in
//! this module is hardware-free and testable today.

use crate::structures::arch::{PdeLarge, PdePt, Pdpte1g, PdptePd, Pml4e, Pte};
use crate::types::seL4_Word as Word;

// `Pde` and `Pdpte` are tagged unions in the .bf and our codegen
// only emits structs for `block`s, not `tagged_union`s. The wire
// format is one word in both cases — the variant is selected by the
// `page_size` bit. We surface the per-variant types here directly.

// ---------------------------------------------------------------------------
// Address decomposition.
//
// Layout of a 4-level x86_64 virtual address (canonical 48-bit):
//   bits 47..40 -> PML4 index (9)
//   bits 39..31 -> PDPT index (9)
//   bits 30..22 -> PD   index (9)
//   bits 21..13 -> PT   index (9)
//   bits 11..00 -> page offset (12)
// 2 MiB pages live in the PD level (skip the PT entry); 1 GiB pages
// live in the PDPT level (skip both).
// ---------------------------------------------------------------------------

pub const ENTRIES_PER_TABLE: usize = 512;
pub const PAGE_BITS_4K: u32 = 12;
pub const PAGE_BITS_2M: u32 = 21;
pub const PAGE_BITS_1G: u32 = 30;
pub const USER_VADDR_END: Word = 1u64 << 47;
pub const KUSER_SHARED_DATA_VADDR: Word = 0xffff_f780_0000_0000;

/// The sole admitted upper-canonical user container is the paging chain covering KUSER.
pub const fn kuser_container_range(vaddr: Word, size_bits: u32) -> bool {
    match size_bits {
        21 | 30 | 39 => vaddr == KUSER_SHARED_DATA_VADDR & !((1u64 << size_bits) - 1),
        _ => false,
    }
}

/// KUSER is a single non-executable 4 KiB user leaf. The frame capability may grant a
/// writable private kernel-personality alias; a read-only capability cannot gain write access.
pub const fn kuser_frame_mapping(
    vaddr: Word,
    size_bits: u32,
    rights: crate::cap::FrameRights,
    attributes: FrameMappingAttributes,
) -> bool {
    vaddr == KUSER_SHARED_DATA_VADDR
        && size_bits == PAGE_BITS_4K
        && matches!(rights, crate::cap::FrameRights::ReadOnly | crate::cap::FrameRights::ReadWrite)
        && attributes.execute_never
        && !attributes.write_through
        && !attributes.cache_disabled
        && !attributes.pat
}

/// Whether a complete mapping extent lies in the lower canonical user half. This does not
/// enforce alignment: paging-structure callers pass the base of the containing table span.
/// Internal kernel mappings continue to use `canonical`, which permits the upper half.
pub const fn user_mapping_range(vaddr: Word, size_bits: u32) -> bool {
    let Some(bytes) = 1u64.checked_shl(size_bits) else {
        return false;
    };
    let Some(end) = vaddr.checked_add(bytes) else {
        return false;
    };
    vaddr < USER_VADDR_END && end <= USER_VADDR_END
}

/// Public frame-map boundary. seL4 compares the exclusive frame end against inclusive
/// `USER_TOP` (2^47 - 1), so the final aligned user page is reserved. Paging containers may
/// still span that page; their admission uses `user_mapping_range` instead.
pub const fn user_frame_mapping_range(vaddr: Word, size_bits: u32) -> bool {
    let Some(bytes) = 1u64.checked_shl(size_bits) else {
        return false;
    };
    let Some(end) = vaddr.checked_add(bytes) else {
        return false;
    };
    vaddr < USER_VADDR_END && end < USER_VADDR_END
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct VAddrIndices {
    pub pml4: u16,
    pub pdpt: u16,
    pub pd: u16,
    pub pt: u16,
    pub offset: u32,
}

pub const fn decompose_vaddr(vaddr: Word) -> VAddrIndices {
    VAddrIndices {
        pml4: ((vaddr >> 39) & 0x1FF) as u16,
        pdpt: ((vaddr >> 30) & 0x1FF) as u16,
        pd: ((vaddr >> 21) & 0x1FF) as u16,
        pt: ((vaddr >> 12) & 0x1FF) as u16,
        offset: (vaddr & 0xFFF) as u32,
    }
}

/// Inverse of `decompose_vaddr` — useful for spec assertions.
pub const fn compose_vaddr(idx: VAddrIndices) -> Word {
    (idx.pml4 as Word) << 39
        | (idx.pdpt as Word) << 30
        | (idx.pd as Word) << 21
        | (idx.pt as Word) << 12
        | (idx.offset as Word & 0xFFF)
}

// ---------------------------------------------------------------------------
// Mapping rights — a tiny VMRights enum + helpers to pack into PTE
// flag bits. seL4 passes these around as a `vm_rights_t` (kernel/
// user / read / write distinctions).
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum VmRights {
    /// Kernel-only, read+write.
    KernelOnly,
    /// User read-only.
    UserRO,
    /// User read-write.
    UserRW,
}

impl VmRights {
    pub const fn user(self) -> bool {
        matches!(self, VmRights::UserRO | VmRights::UserRW)
    }
    pub const fn writable(self) -> bool {
        matches!(self, VmRights::KernelOnly | VmRights::UserRW)
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum CacheAttr {
    /// Default writeback cacheable memory.
    Writeback,
    /// Strong uncached (UC) — used for MMIO.
    Uncached,
    /// Write-through (WT).
    WriteThrough,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMappingAttributes {
    pub write_through: bool,
    pub cache_disabled: bool,
    pub pat: bool,
    pub execute_never: bool,
}

impl FrameMappingAttributes {
    pub const fn upstream(word: Word) -> Self {
        Self {
            write_through: word & 1 != 0,
            cache_disabled: word & 2 != 0,
            pat: word & 4 != 0,
            execute_never: false,
        }
    }

    pub const fn compressed(rights: Word) -> Self {
        // Compressed map bit 3 opts into strong UC: PWT=1, PCD=1. Bit 4 alone opts into
        // write-combining: entry 4 of `cpu::MEMORY_TYPES`. Bits 0-1 remain
        // capability rights and bit 2 is NX.
        Self {
            write_through: rights & 0b1000 != 0,
            cache_disabled: rights & 0b1000 != 0,
            pat: rights & 0b1_0000 != 0,
            execute_never: rights & 4 != 0,
        }
    }
}

/// Construct a public frame-map leaf without changing the source capability's authority.
/// As in seL4's x64 huge-page constructor, the 1 GiB encoding leaves PAT clear.
pub const fn frame_mapping_entry(
    paddr: Word,
    size_bits: u32,
    rights: crate::cap::FrameRights,
    attributes: FrameMappingAttributes,
) -> Option<Word> {
    use crate::cap::FrameRights;
    let pat_bit = match size_bits {
        12 => 7,
        21 => 12,
        30 => 0,
        _ => return None,
    };
    let mut entry = paddr & 0x000f_ffff_ffff_f000 & !((1u64 << size_bits) - 1);
    entry |= 1;
    if !matches!(rights, FrameRights::ReadOnly) {
        entry |= 1 << 1;
    }
    if !matches!(rights, FrameRights::KernelOnly) {
        entry |= 1 << 2;
    }
    if attributes.write_through {
        entry |= 1 << 3;
    }
    if attributes.cache_disabled {
        entry |= 1 << 4;
    }
    if size_bits != 12 {
        entry |= 1 << 7;
    }
    if attributes.pat && pat_bit != 0 {
        entry |= 1 << pat_bit;
    }
    if attributes.execute_never {
        entry |= 1 << 63;
    }
    Some(entry)
}

// ---------------------------------------------------------------------------
// PTE / PDE / PDPTE / PML4E construction.
//
// The bitfield types ship from build.rs codegen; we provide
// type-safe helpers that fill the right fields given a physical
// address, rights, and cache attributes.
// ---------------------------------------------------------------------------

const fn split_cache(c: CacheAttr) -> (u64, u64, u64) {
    // (PAT, PCD, PWT)
    match c {
        CacheAttr::Writeback => (0, 0, 0),
        CacheAttr::Uncached => (0, 1, 0),
        CacheAttr::WriteThrough => (0, 0, 1),
    }
}

/// Build a 4 KiB PTE pointing to `paddr` (must be page-aligned).
pub fn make_pte(paddr: Word, rights: VmRights, cache: CacheAttr, executable: bool) -> Pte {
    let (pat, pcd, pwt) = split_cache(cache);
    Pte::zeroed()
        .with_present(1)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pat(pat)
        .with_cache_disabled(pcd)
        .with_write_through(pwt)
        // The codegen's `field_high` setter drops the low
        // (canonical_size - field_size) bits, so we pass the full
        // physical address through and let the bitfield handle the
        // alignment shift.
        .with_page_base_address(paddr)
}

/// Build a PD entry pointing to a page table at `pt_paddr`.
pub fn make_pde_pt(pt_paddr: Word, rights: VmRights, executable: bool) -> PdePt {
    PdePt::zeroed()
        .with_present(1)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pt_base_address(pt_paddr)
}

/// Build a PD entry mapping a 2 MiB large page directly.
pub fn make_pde_large(
    paddr: Word,
    rights: VmRights,
    cache: CacheAttr,
    executable: bool,
) -> PdeLarge {
    let (pat, pcd, pwt) = split_cache(cache);
    PdeLarge::zeroed()
        .with_present(1)
        .with_page_size(1)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pat(pat)
        .with_cache_disabled(pcd)
        .with_write_through(pwt)
        .with_page_base_address(paddr)
}

/// Build a PDPT entry pointing to a page directory.
pub fn make_pdpte_pd(pd_paddr: Word, rights: VmRights, executable: bool) -> PdptePd {
    PdptePd::zeroed()
        .with_present(1)
        .with_page_size(0)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pd_base_address(pd_paddr)
}

/// Build a PDPT entry mapping a 1 GiB page.
pub fn make_pdpte_1g(paddr: Word, rights: VmRights, cache: CacheAttr, executable: bool) -> Pdpte1g {
    let (pat, pcd, pwt) = split_cache(cache);
    Pdpte1g::zeroed()
        .with_present(1)
        .with_page_size(1)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pat(pat)
        .with_cache_disabled(pcd)
        .with_write_through(pwt)
        .with_page_base_address(paddr)
}

/// Build a PML4 entry pointing to a PDPT.
pub fn make_pml4e(pdpt_paddr: Word, rights: VmRights, executable: bool) -> Pml4e {
    Pml4e::zeroed()
        .with_present(1)
        .with_read_write(rights.writable() as u64)
        .with_super_user(rights.user() as u64)
        .with_xd((!executable) as u64)
        .with_pdpt_base_address(pdpt_paddr)
}

// ---------------------------------------------------------------------------
// Map / unmap a 4 KiB frame inside a fully-populated PT slice.
//
// In the full kernel, `frame_map` resolves the PT containing the
// target slot via the cap chain (PML4 → PDPT → PD → PT) and writes
// the PTE there. The cap-side wiring lands when we have a real
// VSpace cap and ASID pool; for now we deliver the function that
// writes the entry given the resolved PT.
// ---------------------------------------------------------------------------

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum MapError {
    /// Target slot already holds a present PTE.
    AlreadyMapped,
    /// `paddr` or `vaddr` not 4 KiB-aligned.
    AlignmentError,
    /// `vaddr` outside the canonical 48-bit user/kernel space.
    OutOfRange,
}

pub fn frame_map_4k(
    pt: &mut [Pte; ENTRIES_PER_TABLE],
    vaddr: Word,
    paddr: Word,
    rights: VmRights,
    cache: CacheAttr,
    executable: bool,
) -> Result<(), MapError> {
    if (vaddr & 0xFFF) != 0 || (paddr & 0xFFF) != 0 {
        return Err(MapError::AlignmentError);
    }
    if !canonical(vaddr) {
        return Err(MapError::OutOfRange);
    }
    let idx = decompose_vaddr(vaddr).pt as usize;
    if pt[idx].present() != 0 {
        return Err(MapError::AlreadyMapped);
    }
    pt[idx] = make_pte(paddr, rights, cache, executable);
    Ok(())
}

pub fn frame_unmap_4k(pt: &mut [Pte; ENTRIES_PER_TABLE], vaddr: Word) {
    let idx = decompose_vaddr(vaddr).pt as usize;
    pt[idx] = Pte::zeroed();
}

/// True if `vaddr` is in the canonical 48-bit range — i.e. bits
/// 47..63 are all 0 (low half) or all 1 (high half).
pub const fn canonical(vaddr: Word) -> bool {
    let high = vaddr >> 47;
    high == 0 || high == 0x1_FFFF
}

// ---------------------------------------------------------------------------
// Specs
// ---------------------------------------------------------------------------

#[cfg(feature = "spec")]
pub mod spec {
    use super::*;
    use crate::arch;

    pub fn test_vspace() {
        arch::log("Running vspace tests...\n");
        decompose_user_addr();
        decompose_kernel_addr();
        canonical_check();
        user_mapping_extents();
        kuser_high_alias_admission();
        frame_mapping_attributes_and_rights();
        pte_round_trip();
        frame_map_writes_pte();
        frame_map_rejects_alignment();
        frame_map_rejects_double_map();
        arch::log("vspace tests completed\n");
    }

    #[inline(never)]
    fn user_mapping_extents() {
        const PS_BRANCH: u64 = 129u64 << 39;
        for bits in [12u32, 21, 30, 39] {
            let bytes = 1u64 << bits;
            assert!(user_mapping_range(0, bits));
            assert!(user_mapping_range(PS_BRANCH, bits));
            assert!(user_mapping_range(USER_VADDR_END - bytes, bits));
            assert!(!user_mapping_range(USER_VADDR_END - bytes + 1, bits));
            for address in [
                USER_VADDR_END,
                0x0001_0000_0000_0000,
                0xffff_8000_0000_0000,
                u64::MAX - bytes + 1,
                u64::MAX,
            ] {
                assert!(!user_mapping_range(address, bits));
            }
        }
        for bits in [12u32, 21, 30] {
            let bytes = 1u64 << bits;
            assert!(user_frame_mapping_range(0, bits));
            assert!(user_frame_mapping_range(PS_BRANCH, bits));
            assert!(user_frame_mapping_range(USER_VADDR_END - 2 * bytes, bits));
            assert!(!user_frame_mapping_range(USER_VADDR_END - bytes, bits));
            for address in [
                USER_VADDR_END,
                0x0001_0000_0000_0000,
                0xffff_8000_0000_0000,
                u64::MAX - bytes + 1,
                u64::MAX,
            ] {
                assert!(!user_frame_mapping_range(address, bits));
            }
        }
        assert!(!user_mapping_range(0, 64));
        assert!(!user_mapping_range(0, u32::MAX));
        assert!(!user_frame_mapping_range(0, 64));
        assert!(!user_frame_mapping_range(0, u32::MAX));
        assert!(canonical(0xffff_8000_0000_0000));
        arch::log("  user mapping extents exclude noncanonical and kernel addresses\n");
    }

    #[inline(never)]
    fn kuser_high_alias_admission() {
        use crate::cap::FrameRights;
        let base = KUSER_SHARED_DATA_VADDR;
        for bits in [21, 30, 39] {
            let span = 1u64 << bits;
            let container = base & !(span - 1);
            assert!(kuser_container_range(container, bits));
            assert!(!kuser_container_range(container - span, bits));
            assert!(!kuser_container_range(container + span, bits));
            assert!(!user_mapping_range(container, bits));
        }
        assert!(!kuser_container_range(base, 12));
        let nx = FrameMappingAttributes::compressed(0b110);
        assert!(kuser_frame_mapping(base, 12, FrameRights::ReadOnly, nx));
        assert!(!kuser_frame_mapping(base + 0x1000, 12, FrameRights::ReadOnly, nx));
        assert!(!kuser_frame_mapping(base, 21, FrameRights::ReadOnly, nx));
        assert!(kuser_frame_mapping(base, 12, FrameRights::ReadWrite, nx));
        assert!(!kuser_frame_mapping(base + 0x1000, 12, FrameRights::ReadWrite, nx));
        assert!(!kuser_frame_mapping(base, 12, FrameRights::KernelOnly, nx));
        assert!(!kuser_frame_mapping(base, 12, FrameRights::ReadOnly,
            FrameMappingAttributes::upstream(0)));
        assert!(!kuser_frame_mapping(base, 12, FrameRights::ReadOnly,
            FrameMappingAttributes { cache_disabled: true, ..nx }));
        arch::log("  KUSER high alias is exact, capability-rights gated, and non-executable\n");
    }

    #[inline(never)]
    fn frame_mapping_attributes_and_rights() {
        use crate::cap::FrameRights;
        for bits in [12u32, 21, 30] {
            for word in 0u64..8 {
                let attrs = FrameMappingAttributes::upstream(word | !7);
                let leaf =
                    frame_mapping_entry(0x4000_0000, bits, FrameRights::ReadWrite, attrs).unwrap();
                assert_eq!(leaf >> 63, 0);
                assert_eq!((leaf >> 3) & 3, word & 3);
                let pat_bit = if bits == 12 { 7 } else { 12 };
                assert_eq!(
                    (leaf >> pat_bit) & 1,
                    if bits == 30 { 0 } else { (word >> 2) & 1 }
                );
            }
            let attrs = FrameMappingAttributes::compressed(7);
            let uncached = FrameMappingAttributes::compressed(0b1111);
            let uncached_leaf = frame_mapping_entry(0x4000_0000, bits,
                FrameRights::ReadWrite, uncached).unwrap();
            assert_eq!(uncached_leaf & (3 << 3), 3 << 3);
            assert_eq!(uncached_leaf >> 63, 1);
            let combining_leaf = frame_mapping_entry(0x4000_0000, bits,
                FrameRights::ReadWrite, FrameMappingAttributes::compressed(0b1_0111)).unwrap();
            assert_eq!(combining_leaf & (3 << 3), 0);
            assert_eq!(combining_leaf >> 63, 1);
            match bits {
                12 => assert_ne!(combining_leaf & 1 << 7, 0),
                21 => assert_ne!(combining_leaf & 1 << 12, 0),
                _ => {}
            }
            for (rights, flags) in [
                (FrameRights::KernelOnly, 3u64),
                (FrameRights::ReadOnly, 5),
                (FrameRights::ReadWrite, 7),
            ] {
                let leaf = frame_mapping_entry(0x4000_0000, bits, rights, attrs).unwrap();
                assert_eq!(leaf & 7, flags);
                assert_eq!(leaf >> 63, 1);
                assert_eq!(leaf & (3 << 3), 0);
            }
        }
        assert!(frame_mapping_entry(
            0,
            13,
            FrameRights::ReadWrite,
            FrameMappingAttributes::upstream(0)
        )
        .is_none());
        arch::log("  frame leaf encoding preserves rights and wire attribute dialects\n");
    }

    #[inline(never)]
    fn decompose_user_addr() {
        // Pick a userspace address with distinct nybbles so an
        // off-by-one would fail loudly.
        // PML4=0x12, PDPT=0xAB, PD=0x34, PT=0xCD, off=0x123.
        // 0x12 << 39 | 0xAB << 30 | 0x34 << 21 | 0xCD << 12 | 0x123
        let v: Word = (0x12u64 << 39) | (0xABu64 << 30) | (0x34u64 << 21) | (0xCDu64 << 12) | 0x123;
        let i = decompose_vaddr(v);
        assert_eq!(i.pml4, 0x12);
        assert_eq!(i.pdpt, 0xAB);
        assert_eq!(i.pd, 0x34);
        assert_eq!(i.pt, 0xCD);
        assert_eq!(i.offset, 0x123);
        // And recompose round-trips for canonical addresses.
        assert_eq!(compose_vaddr(i), v);
        arch::log("  ✓ decompose_vaddr extracts the 4 indices + offset\n");
    }

    #[inline(never)]
    fn decompose_kernel_addr() {
        // Kernel-half address: high bits set. Indices are the same
        // canonical 9-bit slices.
        let v: Word = 0xFFFF_8000_DEAD_B000;
        let i = decompose_vaddr(v);
        // PML4 = bits 39..47 of 0xFFFF_8000_DEAD_B000 = 0x100.
        assert_eq!(i.pml4, 0x100);
        arch::log("  ✓ decompose_vaddr handles kernel-half addresses\n");
    }

    #[inline(never)]
    fn canonical_check() {
        assert!(canonical(0x0000_0000_DEAD_B000));
        assert!(canonical(0xFFFF_FFFF_DEAD_B000));
        assert!(canonical(0x0000_7FFF_FFFF_FFFF));
        assert!(canonical(0xFFFF_8000_0000_0000));
        // Address with bit 47 set but bits 48..63 zero is NOT canonical.
        assert!(!canonical(0x0000_8000_0000_0000));
        // Address with bit 47 clear but bits 48..63 set is NOT canonical.
        assert!(!canonical(0xFFFF_7FFF_FFFF_FFFF));
        arch::log("  ✓ canonical address check matches Intel SDM\n");
    }

    #[inline(never)]
    fn pte_round_trip() {
        // Build a PTE for a user-rw frame at 0x1000_0000 with
        // writeback caching, no-execute set.
        let pte = make_pte(0x1000_0000, VmRights::UserRW, CacheAttr::Writeback, false);
        assert_eq!(pte.present(), 1);
        assert_eq!(pte.read_write(), 1);
        assert_eq!(pte.super_user(), 1);
        assert_eq!(pte.xd(), 1);
        // The codegen's getter re-applies the alignment shift, so
        // we get the original physical address back.
        assert_eq!(pte.page_base_address(), 0x1000_0000);
        // Cache attr is Writeback → all three bits 0.
        assert_eq!(pte.pat(), 0);
        assert_eq!(pte.cache_disabled(), 0);
        assert_eq!(pte.write_through(), 0);
        arch::log("  ✓ make_pte round-trips through the bitfield encoding\n");
    }

    #[inline(never)]
    fn frame_map_writes_pte() {
        let mut pt = [Pte::zeroed(); ENTRIES_PER_TABLE];
        let vaddr: Word = 0x0000_1234_5678_9000;
        let paddr: Word = 0x0000_0000_4000_0000;
        frame_map_4k(
            &mut pt,
            vaddr,
            paddr,
            VmRights::UserRW,
            CacheAttr::Writeback,
            true,
        )
        .unwrap();
        let idx = decompose_vaddr(vaddr).pt as usize;
        assert_eq!(pt[idx].present(), 1);
        assert_eq!(pt[idx].page_base_address(), paddr);
        // Other entries untouched.
        let other = (idx + 1) % ENTRIES_PER_TABLE;
        assert_eq!(pt[other].present(), 0);
        // Unmap clears the slot.
        frame_unmap_4k(&mut pt, vaddr);
        assert_eq!(pt[idx].present(), 0);
        arch::log("  ✓ frame_map_4k writes PTE at the expected slot\n");
    }

    #[inline(never)]
    fn frame_map_rejects_alignment() {
        let mut pt = [Pte::zeroed(); ENTRIES_PER_TABLE];
        // vaddr unaligned.
        assert_eq!(
            frame_map_4k(
                &mut pt,
                0x1001,
                0x2000,
                VmRights::UserRW,
                CacheAttr::Writeback,
                true
            ),
            Err(MapError::AlignmentError),
        );
        // paddr unaligned.
        assert_eq!(
            frame_map_4k(
                &mut pt,
                0x1000,
                0x2008,
                VmRights::UserRW,
                CacheAttr::Writeback,
                true
            ),
            Err(MapError::AlignmentError),
        );
        // Non-canonical vaddr.
        assert_eq!(
            frame_map_4k(
                &mut pt,
                0x0000_8000_0000_0000,
                0x2000,
                VmRights::UserRW,
                CacheAttr::Writeback,
                true
            ),
            Err(MapError::OutOfRange),
        );
        arch::log("  ✓ frame_map_4k rejects unaligned and non-canonical addrs\n");
    }

    #[inline(never)]
    fn frame_map_rejects_double_map() {
        let mut pt = [Pte::zeroed(); ENTRIES_PER_TABLE];
        let vaddr: Word = 0x1000;
        frame_map_4k(
            &mut pt,
            vaddr,
            0x2000,
            VmRights::UserRW,
            CacheAttr::Writeback,
            true,
        )
        .unwrap();
        assert_eq!(
            frame_map_4k(
                &mut pt,
                vaddr,
                0x3000,
                VmRights::UserRW,
                CacheAttr::Writeback,
                true
            ),
            Err(MapError::AlreadyMapped),
        );
        arch::log("  ✓ frame_map_4k rejects double-map without unmap first\n");
    }
}
