use core::sync::atomic::{AtomicUsize, Ordering};

use super::uart16550::{self, Transmitter};

const SERIAL_PORT: u16 = 0x3F8; // COM1
const SERIAL_FIFO_CONTROL: u16 = SERIAL_PORT + 2; // Interrupt identification when read
const SERIAL_LINE_STATUS: u16 = SERIAL_PORT + 5;
#[cfg(feature = "qemu-debugcon")]
const DEBUGCON_PORT: u16 = 0xE9;

/// Bytes the transmitter takes at once; one until `init_uart` has seen a working FIFO.
static FIFO_DEPTH: AtomicUsize = AtomicUsize::new(1);

struct Com1;

impl Transmitter for Com1 {
    fn line_status(&mut self) -> u8 {
        unsafe { inb(SERIAL_LINE_STATUS) }
    }

    fn transmit(&mut self, burst: &[u8]) {
        unsafe { outsb(SERIAL_PORT, burst) }
    }
}

pub fn init_serial() {
    #[cfg(not(feature = "qemu-debugcon"))]
    init_uart();
}

fn init_uart() {
    unsafe {
        outb(SERIAL_PORT + 1, 0x00); // Disable interrupts
        outb(SERIAL_PORT + 3, 0x80); // Enable DLAB
        outb(SERIAL_PORT + 0, 0x03); // Set baud rate divisor (LSB)
        outb(SERIAL_PORT + 1, 0x00); // Set baud rate divisor (MSB)
        outb(SERIAL_PORT + 3, 0x03); // 8 bits, no parity, one stop bit
        outb(SERIAL_FIFO_CONTROL, 0xC7); // Enable FIFO, clear them, 14-byte threshold
        outb(SERIAL_PORT + 4, 0x0B); // IRQs enabled, RTS/DSR set
        FIFO_DEPTH.store(uart16550::fifo_depth(inb(SERIAL_FIFO_CONTROL)), Ordering::Relaxed);
    }
}

pub fn log(msg: &str) {
    #[cfg(feature = "qemu-debugcon")]
    unsafe {
        outsb(DEBUGCON_PORT, msg.as_bytes())
    }
    #[cfg(not(feature = "qemu-debugcon"))]
    uart16550::write(&mut Com1, FIFO_DEPTH.load(Ordering::Relaxed), msg.as_bytes());
}

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val);
}

/// Write every byte to one port. A virtual machine leaves the guest once for the whole string.
#[inline(always)]
unsafe fn outsb(port: u16, bytes: &[u8]) {
    core::arch::asm!(
        "rep outsb",
        in("dx") port,
        inout("rsi") bytes.as_ptr() => _,
        inout("rcx") bytes.len() => _,
        options(readonly, nostack, preserves_flags),
    );
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    core::arch::asm!("in al, dx", in("dx") port, out("al") value);
    value
}
