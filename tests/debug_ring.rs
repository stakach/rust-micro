#[path = "../src/arch/x86_64/debug_ring.rs"]
mod debug_ring;

use debug_ring::{DebugRing, HEADER_BYTES};

/// What a reader outside the guest sees: the raw bytes at the ring's address.
fn raw<const N: usize>(ring: &DebugRing<N>) -> &[u8] {
    unsafe { std::slice::from_raw_parts((ring as *const DebugRing<N>).cast(), HEADER_BYTES + N) }
}

fn written(raw: &[u8]) -> u64 {
    u64::from_le_bytes(raw[..8].try_into().unwrap())
}

#[test]
fn the_reader_finds_the_count_first_and_the_bytes_after_the_header() {
    let ring = Box::new(DebugRing::<4096>::new());
    for &byte in b"[boot] ready\n" {
        ring.put(byte);
    }
    let raw = raw(&ring);
    assert_eq!(written(raw), 13);
    assert_eq!(&raw[HEADER_BYTES..HEADER_BYTES + 13], b"[boot] ready\n");
    assert_eq!(raw.as_ptr() as usize % 4096, 0);
}

#[test]
fn a_full_ring_wraps_and_the_count_keeps_growing() {
    let ring = Box::new(DebugRing::<4096>::new());
    for index in 0..4096 + 3u32 {
        ring.put(if index < 4096 { b'a' } else { b'b' });
    }
    let raw = raw(&ring);
    assert_eq!(written(raw), 4099);
    // The three newest bytes replaced the three oldest.
    assert_eq!(&raw[HEADER_BYTES..HEADER_BYTES + 5], b"bbbaa");
    assert_eq!(raw[HEADER_BYTES + 4095], b'a');
}
