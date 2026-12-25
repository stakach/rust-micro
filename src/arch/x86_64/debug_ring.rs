//! Debug output kept in kernel memory, for a reader outside the guest.
//!
//! A port costs one VM exit per byte. This ring costs none: the kernel announces its physical
//! address once, and the host reads it from the memory that backs the guest. The writer never
//! waits, so a reader that falls a whole ring behind has lost bytes. `written` lets it see that.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU64, Ordering};

/// The header fills its own page, so the bytes start at a fixed offset.
pub const HEADER_BYTES: usize = 4096;

#[repr(C, align(4096))]
pub struct DebugRing<const N: usize> {
    /// Bytes ever written. The next one goes to `written % N`.
    written: AtomicU64,
    _header: [u8; HEADER_BYTES - 8],
    bytes: UnsafeCell<[u8; N]>,
}

// SAFETY: the kernel lock serializes output, as it does for a port. A fault inside a write can
// lose the interrupted byte, nothing else.
unsafe impl<const N: usize> Sync for DebugRing<N> {}

impl<const N: usize> DebugRing<N> {
    pub const fn new() -> Self {
        Self {
            written: AtomicU64::new(0),
            _header: [0; HEADER_BYTES - 8],
            bytes: UnsafeCell::new([0; N]),
        }
    }

    pub fn put(&self, byte: u8) {
        let at = self.written.load(Ordering::Relaxed);
        // SAFETY: the index is within the array, and the kernel lock admits one writer.
        unsafe { self.bytes.get().cast::<u8>().add((at % N as u64) as usize).write_volatile(byte) };
        // The host reads the count first, so a counted byte is always there.
        self.written.store(at + 1, Ordering::Release);
    }
}
