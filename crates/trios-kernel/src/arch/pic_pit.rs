//! 8259A PIC remapping (IRQ 0..15 -> IDT vectors 32..47) and tickless 8254 PIT Mode 0 One-Shot timer.
//!
//! Guarantees zero stale IRR and zero interrupt livelock under KVM:
//! - `disarm()` writes a full lobyte+hibyte reload to port 0x40 so KVM's `pit_load_count()` cancels
//!   any active `hrtimer` immediately.
//! - `arm_oneshot_ms()` resets Master PIC IRR/ISR cleanly before loading the fresh one-shot quantum.

use crate::arch::outb;

const PIC1_CMD: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;

const PIT_CH0_DATA: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
const PIT_TICKS_PER_MS: u32 = 1193; // 1,193,182 Hz / 1000

pub const TIMER_IRQ_VECTOR: usize = 32;
pub const QUANTUM_MS: u32 = 8; // 8 ms preemptive hardware timeslice

fn reset_pics(master_mask: u8) {
    unsafe {
        // ICW1..ICW4 clears IRR and ISR completely in KVM's in-kernel 8259 PIC
        outb(PIC1_CMD, 0x11);
        outb(PIC2_CMD, 0x11);
        outb(PIC1_DATA, 32);
        outb(PIC2_DATA, 40);
        outb(PIC1_DATA, 0x04);
        outb(PIC2_DATA, 0x02);
        outb(PIC1_DATA, 0x01);
        outb(PIC2_DATA, 0x01);
        outb(PIC1_DATA, master_mask);
        outb(PIC2_DATA, 0xFF);
    }
}

pub fn init() {
    reset_pics(0xFF);
    disarm();
}

/// Arms a single hardware one-shot timer IRQ 0 firing after `ms` milliseconds (1..=50 ms),
/// clearing any stale latched PIC IRR first so Ring 3 always gets its full quantum!
pub fn arm_oneshot_ms(ms: u32) {
    let clamped = ms.clamp(1, 50);
    let divisor = (clamped * PIT_TICKS_PER_MS).clamp(100, 65535) as u16;
    unsafe {
        // 1. Reset Master PIC (clears any stale IRR bit 0) with IRQ 0 still masked
        reset_pics(0xFF);
        // 2. Program PIT Mode 0 + full lobyte/hibyte (cancels any prior KVM hrtimer and starts fresh)
        outb(PIT_CMD, 0x30);
        outb(PIT_CH0_DATA, (divisor & 0xFF) as u8);
        outb(PIT_CH0_DATA, (divisor >> 8) as u8);
        // 3. Unmask ONLY IRQ 0 right before entering Ring 3
        outb(PIC1_DATA, 0xFE);
    }
}

/// Masks IRQ 0 and writes a full max-length one-shot reload so KVM cancels the old `hrtimer`.
pub fn disarm() {
    unsafe {
        outb(PIC1_DATA, 0xFF);
        outb(PIT_CMD, 0x30);
        outb(PIT_CH0_DATA, 0xFF);
        outb(PIT_CH0_DATA, 0xFF);
    }
}
