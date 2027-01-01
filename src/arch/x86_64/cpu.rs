use crate::arch::CpuId;
use core::arch::asm;
#[cfg(feature = "spec")]
use core::sync::atomic::{AtomicU64, Ordering};

// Count the existing hardware identity lookup per physical CPU in spec builds.
// Every sample below reads both IA32_APIC_BASE and the local APIC ID MMIO register.
#[cfg(feature = "spec")]
static APIC_IDENTITY_SAMPLES: [AtomicU64; crate::smp::MAX_CPUS] =
    [const { AtomicU64::new(0) }; crate::smp::MAX_CPUS];

#[cfg(feature = "spec")]
pub(crate) fn apic_identity_samples(cpu: CpuId) -> u64 {
    APIC_IDENTITY_SAMPLES[cpu as usize].load(Ordering::Relaxed)
}

#[cfg(feature = "spec")]
static ENTRY_NO_EXECUTE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// The memory types that a page table entry selects with PWT, PCD and PAT (bits 0 to 2 of the
/// index): write-back, write-through, UC-, strong uncached, write-combining, write-through, UC-,
/// strong uncached. These are the reset values, except that entry 4 is write-combining as in seL4.
/// No mapping uses entry 4 before this CPU has the table, so no stale translation can disagree.
const MEMORY_TYPES: u64 = 0x0007_0401_0007_0406;

/// Kernel mappings set bit 63 (NX), which is a reserved bit until this CPU's EFER.NXE is
/// set. Simpleboot enters each AP with its own loader EFER, and a late AP reads the MBI and
/// its APIC ID through the BSP's NX linear map before its own init: without NXE that walk
/// takes a reserved-bit #PF on the loader IDT and triple-faults the machine
/// (userspace-ntos#287). Every CPU also gets the same memory types. Call first on every CPU, before any kernel memory access.
#[inline(always)]
pub fn prepare_entry() {
    use super::msr::{rdmsr, wrmsr, EFER_NXE, IA32_EFER, IA32_PAT};
    unsafe {
        wrmsr(IA32_EFER, rdmsr(IA32_EFER) | EFER_NXE);
        wrmsr(IA32_PAT, MEMORY_TYPES);
        #[cfg(feature = "spec")]
        if rdmsr(IA32_EFER) & EFER_NXE != 0 {
            ENTRY_NO_EXECUTE.fetch_or(1 << initial_apic_id(), Ordering::Relaxed);
        }
        #[cfg(feature = "spec")]
        if rdmsr(IA32_PAT) >> (4 * 8) & 0xff == 1 {
            WRITE_COMBINING.fetch_or(1 << initial_apic_id(), Ordering::Relaxed);
        }
    }
}

/// CPUID's initial APIC ID; needs no memory mapping.
#[cfg(feature = "spec")]
fn initial_apic_id() -> u32 {
    unsafe { core::arch::x86_64::__cpuid(1).ebx >> 24 }
}

/// Turn this CPU's caches on. An AP leaves reset with CR0.CD and CR0.NW set, and neither the
/// firmware nor Simpleboot clears them. Such a CPU caches nothing, and under AMD-V each of its CR0
/// accesses leaves the guest (userspace-ntos#1535).
pub fn enable_caches() {
    const CR0_NOT_WRITE_THROUGH: u64 = 1 << 29;
    const CR0_CACHE_DISABLE: u64 = 1 << 30;
    unsafe {
        let mut cr0: u64;
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
        cr0 &= !(CR0_NOT_WRITE_THROUGH | CR0_CACHE_DISABLE);
        asm!("mov cr0, {}", in(reg) cr0, options(nostack, preserves_flags));
        #[cfg(feature = "spec")]
        {
            asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack, preserves_flags));
            if cr0 & (CR0_NOT_WRITE_THROUGH | CR0_CACHE_DISABLE) == 0 {
                CACHES_ENABLED.fetch_or(1 << get_cpu_id(), Ordering::Relaxed);
            }
        }
    }
}

#[cfg(feature = "spec")]
static CACHES_ENABLED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// CPUs that left `enable_caches` with their caches on.
#[cfg(feature = "spec")]
pub(crate) fn caches_enabled_mask() -> u32 {
    CACHES_ENABLED.load(Ordering::Relaxed)
}

#[cfg(feature = "spec")]
static WRITE_COMBINING: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// CPUs on which a leaf with only the PAT bit is write-combining.
#[cfg(feature = "spec")]
pub(crate) fn write_combining_mask() -> u32 {
    WRITE_COMBINING.load(Ordering::Relaxed)
}

/// CPUs whose EFER.NXE was set when they left `prepare_entry`.
#[cfg(feature = "spec")]
pub(crate) fn entry_no_execute_mask() -> u32 {
    ENTRY_NO_EXECUTE.load(Ordering::Relaxed)
}

/// After `ltr`, the live Task Register names this CPU's TSS in the shared
/// GDT. It remains valid across address spaces and user/kernel transitions.
#[inline(always)]
pub fn get_cpu_id() -> CpuId {
    let selector: u16;
    unsafe {
        asm!(
            "str {selector:x}",
            selector = out(reg) selector,
            options(nomem, nostack, preserves_flags),
        );
    }
    decode_tss_selector(selector).expect("current Task Register must name a per-CPU TSS")
}

#[inline(always)]
fn decode_tss_selector(selector: u16) -> Option<CpuId> {
    let base = super::gdt::TSS_SEL_BASE;
    // Reject the LDT bit and any non-zero requested privilege level, then
    // require an aligned TSS descriptor inside our per-CPU GDT range.
    if selector & 0x7 != 0 || selector < base {
        return None;
    }
    let offset = selector - base;
    if offset & 0xF != 0 {
        return None;
    }
    let cpu = (offset / 0x10) as CpuId;
    ((cpu as usize) < crate::smp::MAX_CPUS).then_some(cpu)
}

/// The bootloader enters each CPU before its GDT/TSS is installed. Only the
/// entry path and Simpleboot's missing-SMP-tag fallback use this hardware ID.
pub fn get_hardware_cpu_id() -> CpuId {
    // Read the APIC ID register. Two regimes coexist:
    //   * Pre-`install_kernel_page_tables` (very-early boot, before
    //     we have the kernel-half linear map): use the loader's
    //     initial low-memory/MMIO mappings.
    //   * After `install_kernel_page_tables`: use the explicit strong-UC
    //     LAPIC aperture. The RAM direct map deliberately excludes MMIO.
    let apic_base = get_apic_base();
    const APIC_ID_OFFSET: u64 = 0x20;
    let apic_id_reg = unsafe {
        let kva = if super::paging::LINEAR_MAP_BASE.load(core::sync::atomic::Ordering::Acquire) == 0 {
            apic_base + APIC_ID_OFFSET
        } else {
            super::paging::KERNEL_LAPIC_VBASE + APIC_ID_OFFSET
        };
        core::ptr::read_volatile(kva as *const u32)
    };
    let cpu = (apic_id_reg >> 24) & 0xFF;
    #[cfg(feature = "spec")]
    if let Some(samples) = APIC_IDENTITY_SAMPLES.get(cpu as usize) {
        samples.fetch_add(1, Ordering::Relaxed);
    }
    cpu
}

#[cfg(feature = "spec")]
pub(crate) fn test_tss_selector_decode() {
    let base = super::gdt::TSS_SEL_BASE;
    for cpu in 0..crate::smp::MAX_CPUS {
        assert_eq!(
            decode_tss_selector(super::gdt::tss_selector(cpu as u32)),
            Some(cpu as CpuId)
        );
    }
    for invalid in [
        0,
        base - 8,
        base + 1,
        base + 2,
        base + 4,
        base + 8,
        super::gdt::tss_selector(crate::smp::MAX_CPUS as u32),
    ] {
        assert_eq!(decode_tss_selector(invalid), None);
    }
}

fn get_apic_base() -> u64 {
    // Read APIC base address from MSR 0x1B (IA32_APIC_BASE)
    let apic_base_msr = unsafe {
        let mut low: u32;
        let mut high: u32;
        asm!(
            "rdmsr",
            in("ecx") 0x1Bu32,
            out("eax") low,
            out("edx") high,
        );
        ((high as u64) << 32) | (low as u64)
    };

    // APIC base address is in bits 63:12, but we mask to get the base address
    apic_base_msr & 0xFFFFF000
}

pub fn halt_cpu() {
    unsafe {
        asm!("hlt");
    }
}

pub fn cpuid(leaf: u32) -> (u32, u32, u32, u32) {
    let mut eax: u32;
    let mut ebx: u32;
    let mut ecx: u32;
    let mut edx: u32;

    unsafe {
        asm!(
            "push rbx",
            "mov eax, {0:e}",
            "cpuid",
            "mov {1:e}, ebx",
            "pop rbx",
            in(reg) leaf,
            out(reg) ebx,
            out("ecx") ecx,
            out("edx") edx,
            out("eax") eax,
        );
    }

    (eax, ebx, ecx, edx)
}

pub fn check_cpu_features() {
    let (_, _, _ecx, edx) = cpuid(0x1);

    if (edx & (1 << 5)) == 0 {
        panic!("MSR support required but not available");
    }

    if (edx & (1 << 9)) == 0 {
        panic!("APIC support required but not available");
    }

    if (edx & (1 << 25)) == 0 {
        panic!("SSE support required but not available");
    }
}
