use crate::arch::outb;

/// Clean VM shutdown via VMM / QEMU isa-debug-exit I/O port 0xF4.
pub fn shutdown(exit_code: u8) -> ! {
    unsafe {
        outb(0xF4, exit_code);
        loop {
            core::arch::asm!("cli; hlt", options(nomem, nostack));
        }
    }
}
