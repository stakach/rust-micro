//! Polled output to a 16550 UART, one transmit FIFO at a time.
//!
//! Each register access of a virtual machine leaves the guest, and the kernel holds its lock
//! meanwhile. "Transmitter empty" means the whole FIFO is, so one poll admits a full burst.

/// The "transmitter holding register empty" bit of the line status register.
const TRANSMITTER_EMPTY: u8 = 0x20;
const FIFO_BYTES: usize = 16;
const SPIN_LIMIT_PER_BYTE: usize = 256;

pub trait Transmitter {
    fn line_status(&mut self) -> u8;
    /// Write one burst that the empty transmitter has room for.
    fn transmit(&mut self, burst: &[u8]);
}

/// Bytes an empty transmitter takes, from the interrupt identification register after the FIFO
/// was enabled. Both upper bits are set only when the UART has a working FIFO.
pub fn fifo_depth(interrupt_identification: u8) -> usize {
    if interrupt_identification >> 6 == 0b11 { FIFO_BYTES } else { 1 }
}

/// Debug output must not become a kernel liveness dependency: a transmitter that stays busy for
/// longer than a burst takes to send loses the rest of these bytes.
pub fn write(uart: &mut impl Transmitter, depth: usize, bytes: &[u8]) {
    for burst in bytes.chunks(depth) {
        let mut polls = 0;
        while uart.line_status() & TRANSMITTER_EMPTY == 0 {
            polls += 1;
            if polls == depth * SPIN_LIMIT_PER_BYTE {
                return;
            }
            core::hint::spin_loop();
        }
        uart.transmit(burst);
    }
}
