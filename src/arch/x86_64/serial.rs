const SERIAL_PORT: u16 = 0x3F8; // COM1
const SERIAL_LINE_STATUS: u16 = SERIAL_PORT + 5;
const SERIAL_THR_EMPTY: u8 = 0x20;
const SERIAL_WRITE_SPIN_LIMIT: usize = 256;
#[cfg(feature = "qemu-debugcon")]
const DEBUGCON_PORT: u16 = 0xE9;

#[cfg(feature = "debug-ring")]
static RING: super::debug_ring::DebugRing<{ 1 << 20 }> = super::debug_ring::DebugRing::new();
#[cfg(feature = "debug-ring")]
static RING_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Announce the ring on the port and send all later output to it. The kernel's physical offset
/// must be known, so this follows `install_kernel_page_tables`.
#[cfg(feature = "debug-ring")]
pub fn start_debug_ring() {
    let paddr = super::paging::kernel_virt_to_phys(&RING as *const _ as u64);
    log("[debug-ring] paddr=0x");
    for shift in (0..16).rev() {
        let digit = b"0123456789abcdef"[(paddr >> (shift * 4)) as usize & 0xF];
        log(core::str::from_utf8(&[digit]).unwrap_or("?"));
    }
    log(" bytes=1048576\n");
    RING_STARTED.store(true, core::sync::atomic::Ordering::Release);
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
        outb(SERIAL_PORT + 2, 0xC7); // Enable FIFO, clear them, 14-byte threshold
        outb(SERIAL_PORT + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

pub fn log(msg: &str) {
    #[cfg(feature = "debug-ring")]
    if RING_STARTED.load(core::sync::atomic::Ordering::Acquire) {
        for byte in msg.bytes() {
            RING.put(byte);
        }
        return;
    }
    for byte in msg.bytes() {
        unsafe {
            #[cfg(feature = "qemu-debugcon")]
            outb(DEBUGCON_PORT, byte);
            #[cfg(not(feature = "qemu-debugcon"))]
            write_uart_byte(byte);
        }
    }
}

unsafe fn write_uart_byte(byte: u8) {
    for _ in 0..SERIAL_WRITE_SPIN_LIMIT {
        if serial_thr_empty(unsafe { inb(SERIAL_LINE_STATUS) }) {
            unsafe {
                outb(SERIAL_PORT, byte);
            }
            return;
        }
        core::hint::spin_loop();
    }
    // Debug output must not become a kernel liveness dependency. If the UART or host-side serial
    // sink is backed up, drop this byte and let the caller continue.
}

#[inline(always)]
fn serial_thr_empty(line_status: u8) -> bool {
    line_status & SERIAL_THR_EMPTY != 0
}

#[inline(always)]
unsafe fn outb(port: u16, val: u8) {
    core::arch::asm!("out dx, al", in("dx") port, in("al") val);
}

#[inline(always)]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    core::arch::asm!("in al, dx", in("dx") port, out("al") value);
    value
}
