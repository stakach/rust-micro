#[path = "../src/arch/x86_64/uart16550.rs"]
mod uart16550;

use uart16550::{fifo_depth, write, Transmitter};

/// A UART that takes `depth` bytes once its transmitter is empty, and counts register accesses.
struct Uart {
    depth: usize,
    /// Polls until the transmitter is empty again after each burst; `None` never empties.
    drain: Option<usize>,
    busy: usize,
    polls: usize,
    writes: usize,
    sent: Vec<u8>,
}

impl Uart {
    fn new(depth: usize, drain: Option<usize>) -> Self {
        Self { depth, drain, busy: 0, polls: 0, writes: 0, sent: Vec::new() }
    }
}

impl Transmitter for Uart {
    fn line_status(&mut self) -> u8 {
        self.polls += 1;
        let ready = self.drain.is_some() && self.busy == 0;
        self.busy = self.busy.saturating_sub(1);
        if ready { 0x60 } else { 0 }
    }

    fn transmit(&mut self, burst: &[u8]) {
        assert!(!burst.is_empty() && burst.len() <= self.depth, "the FIFO would overrun");
        assert_eq!(self.busy, 0, "written while the transmitter was busy");
        self.writes += 1;
        self.busy = self.drain.unwrap_or(0);
        self.sent.extend_from_slice(burst);
    }
}

#[test]
fn one_poll_covers_a_full_fifo() {
    let text: Vec<u8> = (0..100).collect();
    let mut uart = Uart::new(16, Some(0));
    write(&mut uart, 16, &text);
    assert_eq!(uart.sent, text, "every byte once and in order");
    assert_eq!((uart.polls, uart.writes), (7, 7), "two register accesses per 16 bytes");
}

#[test]
fn a_uart_without_a_fifo_gets_one_byte_per_poll() {
    let mut uart = Uart::new(1, Some(3));
    write(&mut uart, 1, b"plain 16450");
    assert_eq!(uart.sent, b"plain 16450");
    assert_eq!(uart.writes, 11);
}

/// At a real baud rate a full FIFO takes as long to send as its bytes did one by one.
#[test]
fn a_slow_uart_is_given_time_for_the_whole_burst() {
    let mut uart = Uart::new(16, Some(16 * 200));
    write(&mut uart, 16, &[b'x'; 64]);
    assert_eq!(uart.sent.len(), 64);
}

#[test]
fn a_blocked_uart_never_holds_the_kernel() {
    let mut uart = Uart::new(16, None);
    write(&mut uart, 16, &[b'x'; 4096]);
    assert!(uart.sent.is_empty());
    assert!(uart.polls <= 16 * 256, "one record waits for one burst, not for each byte: {}",
        uart.polls);
}

#[test]
fn only_a_working_fifo_is_used() {
    assert_eq!(fifo_depth(0xc1), 16, "16550A, FIFO enabled");
    assert_eq!(fifo_depth(0x01), 1, "8250 or 16450");
    assert_eq!(fifo_depth(0x81), 1, "16550, whose FIFO does not work");
}

#[test]
fn a_user_record_reaches_the_serial_port_as_one_write() {
    let entry = include_str!("../src/arch/x86_64/syscall_entry.rs");
    let record = entry.split_once("fn put_record(").unwrap().1.split_once("Channel::Record").unwrap().0;
    assert!(!record.contains("put_byte"), "a record is not handed over byte by byte");
}
