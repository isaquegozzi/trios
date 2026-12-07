//! 8259A PIC remapping (IRQ 0..15 -> IDT vectors 32..47) and tickless 8254 PIT Mode 0 One-Shot timer.
//!
//! Arming a fresh hardware one-shot quantum right before entering Ring 3 guarantees:
//! - Zero interrupt livelock while Ring 0 prints verbose serial logs (`IF=0`),
//! - Exact hardware preemption (IRQ 0 -> Vector 32) whenever a Ring-3 process exceeds its quantum!

use crate::arch::outb;

const PIC1_CMD: u16 = 0x20;
const PIC1_DATA: u16 = 0x21;
const PIC2_CMD: u16 = 0xA0;
const PIC2_DATA: u16 = 0xA1;

const PIT_CH0_DATA: u16 = 0x40;
const PIT_CMD: u16 = 0x43;
const PIT_TICKS_PER_MS: u32 = 1193; // 1,193,182 Hz / 1000

pub const TIMER_IRQ_VECTOR: usize = 32;
pub const QUANTUM_MS: u32 = 6; // 6 ms preemptive hardware timeslice

/// Remaps 8259 PIC IRQs away from CPU exceptions (0..31) to vectors 32..47
/// and keeps PIT Channel 0 disarmed until the scheduler enters Ring 3.
pub fn init() {
    unsafe {
        // ICW1: start initialization in cascade mode
        outb(PIC1_CMD, 0x11);
        outb(PIC2_CMD, 0x11);
        // ICW2: vector offsets (Master -> 32, Slave -> 40)
        outb(PIC1_DATA, 32);
        outb(PIC2_DATA, 40);
        // ICW3: cascade identity
        outb(PIC1_DATA, 0x04);
        outb(PIC2_DATA, 0x02);
        // ICW4: 8086 mode
        outb(PIC1_DATA, 0x01);
        outb(PIC2_DATA, 0x01);

        // Mask all IRQs initially; IRQ 0 is unmasked when arming a Ring-3 quantum
        outb(PIC1_DATA, 0xFF);
        outb(PIC2_DATA, 0xFF);

        // Put PIT Channel 0 into Mode 0 (one-shot) without reload -> halted/disarmed
        outb(PIT_CMD, 0x30);
    }
}

/// Arms a single hardware one-shot timer IRQ 0 firing after `ms` milliseconds (1..=50 ms).
pub fn arm_oneshot_ms(ms: u32) {
    let clamped = ms.clamp(1, 50);
    let divisor = (clamped * PIT_TICKS_PER_MS).clamp(100, 65535) as u16;
    unsafe {
        // Clear any stale EOI and program Mode 0 (Interrupt on Terminal Count)
        outb(PIC1_CMD, 0x20);
        outb(PIT_CMD, 0x30);
        outb(PIT_CH0_DATA, (divisor & 0xFF) as u8);
        outb(PIT_CH0_DATA, (divisor >> 8) as u8);
        // Unmask ONLY IRQ 0 (PIT Timer)
        outb(PIC1_DATA, 0xFE);
    }
}

/// Disarms the PIT one-shot timer and masks IRQ 0 while executing in Ring 0.
pub fn disarm() {
    unsafe {
        outb(PIC1_DATA, 0xFF);
        outb(PIT_CMD, 0x30);
        outb(PIC1_CMD, 0x20);
    }
}
