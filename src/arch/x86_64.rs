pub mod serial;

#[cfg(any(feature = "spec", feature = "extern-rootserver"))]
pub mod qemu;

pub mod acpi;
pub mod context;
pub mod cpu;
pub mod debug;
mod debug_output_cost;
#[cfg(feature = "debug-ring")]
mod debug_ring;
pub mod cpu_exception_vectors;
pub mod exceptions;
pub mod fpu_ctx;
pub mod gdt;
pub mod interrupts;
pub mod ioapic;
pub mod iommu;
pub mod lapic;
pub mod msr;
pub mod paging;
pub mod pic;
pub mod pit;
pub mod syscall_entry;
pub mod task_priority;
pub mod tick_clock;
pub mod user_segments;
pub(crate) mod user_selectors;
pub mod usermode;
pub mod vspace;

pub use cpu::{get_cpu_id, halt_cpu};
pub use exceptions::init_exceptions;
pub use gdt::{init_gdt, init_gdt_for_cpu};
pub use interrupts::{init_interrupts, load_idt};
pub use syscall_entry::init_syscall_msrs;
