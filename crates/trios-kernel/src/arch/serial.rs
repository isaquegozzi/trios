use crate::arch::{inb, outb};
use core::fmt;

const COM1: u16 = 0x3F8;

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00); // Disable interrupts
        outb(COM1 + 3, 0x80); // Enable DLAB
        outb(COM1 + 0, 0x01); // 115200 baud
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03); // 8N1
        outb(COM1 + 2, 0xC7); // FIFO
        outb(COM1 + 4, 0x0B); // IRQs enabled, RTS/DSR set
    }
}

static mut LAST_BYTE: u8 = b'\n';

pub fn write_byte(b: u8) {
    unsafe {
        while (inb(COM1 + 5) & 0x20) == 0 {}
        outb(COM1, b);
        LAST_BYTE = b;
    }
}

pub fn ensure_newline() {
    unsafe {
        if LAST_BYTE != b'\n' {
            write_byte(b'\n');
        }
    }
}

pub fn write_bytes(bytes: &[u8]) {
    for &b in bytes {
        write_byte(b);
    }
}

pub fn write_str(s: &str) {
    write_bytes(s.as_bytes());
}

pub fn try_read_byte() -> Option<u8> {
    unsafe {
        if (inb(COM1 + 5) & 0x01) != 0 {
            Some(inb(COM1))
        } else {
            None
        }
    }
}

pub fn read_byte_blocking() -> u8 {
    loop {
        if let Some(b) = try_read_byte() {
            return b;
        }
        let _ = crate::core_os::input::poll_host();
    }
}

pub struct SerialWriter;

impl fmt::Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}

#[macro_export]
macro_rules! kprint {
    ($($arg:tt)*) => {{
        use core::fmt::Write;
        let _ = write!($crate::arch::serial::SerialWriter, $($arg)*);
    }};
}

#[macro_export]
macro_rules! kprintln {
    () => { $crate::kprint!("\n") };
    ($($arg:tt)*) => {{
        $crate::kprint!($($arg)*);
        $crate::kprint!("\n");
    }};
}
