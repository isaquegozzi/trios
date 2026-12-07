#![no_std]
#![no_main]

mod arch;
mod core_os;
mod initfs;
mod loader;
mod personality;
mod shell;

use arch::{gdt, idt, paging, power, serial, syscall};
use core::panic::PanicInfo;

extern "C" {
    static mut __bss_start: u8;
    static mut __bss_end: u8;
}

const BOOT_FLAG_DEMO_EXIT: u64 = 1;

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(boot_flags: u64) -> ! {
    // 1. Zero kernel .bss defensively
    unsafe {
        let start = &raw mut __bss_start as usize;
        let end = &raw mut __bss_end as usize;
        if end > start {
            core::ptr::write_bytes(start as *mut u8, 0, end - start);
        }
    }

    // 2. Initialize hardware layers (Serial UART, GDT+TSS, IDT, 4-level Paging, SYSCALL MSRs)
    serial::init();
    gdt::init(syscall::kernel_stack_top());
    idt::init();
    paging::init();
    syscall::init();

    kprintln!();
    kprintln!("\x1b[1;36m  ______     _  ____  _____ \x1b[0m");
    kprintln!("\x1b[1;36m /_  __/____(_)/ __ \\/ ___/ \x1b[0m  \x1b[1mTriOS v0.1\x1b[0m — Polyglot Microkernel in Rust");
    kprintln!("\x1b[1;36m  / / / ___/ // / / /\\__ \\  \x1b[0m  Arquitetura: x86_64 Bare-Metal + OS Personalities");
    kprintln!("\x1b[1;36m / / / /  / // /_/ /___/ /  \x1b[0m  Mundos: \x1b[32mLinux ELF64\x1b[0m + \x1b[36mWindows PE32+\x1b[0m + \x1b[35mmacOS Mach-O\x1b[0m");
    kprintln!("\x1b[1;36m/_/ /_/  /_/ \\____//____/   \x1b[0m");
    kprintln!();
    kprintln!("[BOOT] COM1 UART 16550 inicializada (0x3F8)");
    kprintln!("[BOOT] GDT + TSS 64-bit carregados (Ring 0 CS=0x08, Ring 3 DS=0x1B / CS=0x23)");
    kprintln!("[BOOT] IDT instalada (#DE, #UD, #DF[IST1], #GP, #PF com isolamento Ring 3)");
    kprintln!("[BOOT] Paginacao 4-niveis ativa: Kernel 0x00100000..0x003FFFFF [Ring 0], User 0x00400000..0x005FFFFF [Ring 3]");
    kprintln!("[BOOT] MSRs SYSCALL/SYSRET configurados (EFER.SCE + STAR + LSTAR + SFMASK + swapgs)");
    kprintln!();

    // 3. Execute the 3-Worlds + Ring-3 Hardware Protection Showcase!
    shell::run_showcase();

    if (boot_flags & BOOT_FLAG_DEMO_EXIT) != 0 {
        kprintln!("[BOOT] Modo --demo concluido com sucesso. Encerrando VM...");
        power::shutdown(0);
    }

    // 4. Drop into interactive Ring-0 kernel shell
    shell::run_interactive();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    kprintln!("\x1b[1;41m[KERNEL PANIC]\x1b[0m {}", info);
    power::shutdown(1);
}
