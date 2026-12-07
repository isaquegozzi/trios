//! Bare-metal `TriInput` consumer reading mouse & keyboard events from the shared `InputRing`.

use crate::arch::inb;
use crate::arch::paging::phys_to_virt;
use core::sync::atomic::{fence, Ordering};
use trios_formats::boot::{InputEvent, InputRing, INPUT_POLL_PORT, INPUT_RING_CAP};

static mut RING_PHYS: u64 = 0;

pub fn init(ring_phys: u64) {
    unsafe {
        RING_PHYS = ring_phys;
    }
}

/// Polls the hypervisor (sleeps up to 8ms when idle -> 0% CPU spin).
/// Returns bitmask: bit 0 = GUI input event queued, bit 1 = COM1 serial byte ready.
pub fn poll_host() -> u8 {
    unsafe { inb(INPUT_POLL_PORT) }
}

pub fn pop_event() -> Option<InputEvent> {
    let phys = unsafe { RING_PHYS };
    if phys == 0 {
        return None;
    }
    let ring = unsafe { &mut *(phys_to_virt(phys) as *mut InputRing) };
    let r = unsafe { core::ptr::read_volatile(&ring.read_idx) };
    let w = unsafe { core::ptr::read_volatile(&ring.write_idx) };
    if r == w {
        return None;
    }
    fence(Ordering::Acquire);
    let slot = (r as usize) % INPUT_RING_CAP;
    let ev = unsafe { core::ptr::read_volatile(&ring.events[slot]) };
    fence(Ordering::Release);
    unsafe {
        core::ptr::write_volatile(&mut ring.read_idx, r.wrapping_add(1));
    }
    Some(ev)
}
