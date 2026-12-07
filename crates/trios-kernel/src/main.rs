#![no_std]
#![no_main]

mod arch;
mod core_os;
mod initfs;
mod loader;
mod personality;
mod shell;

use arch::{gdt, idt, paging, pic_pit, power, serial, syscall};
use core::panic::PanicInfo;
use core_os::{compositor, disk, input, memory};
use trios_formats::boot::{
    BootInfo, BOOT_FLAG_DEMO_EXIT, BOOT_FLAG_SKIP_SHOWCASE, BOOT_INFO_MAGIC, FRAME_ALLOC_START,
    GUEST_RAM_SIZE,
};

extern "C" {
    static mut __bss_start: u8;
    static mut __bss_end: u8;
}

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start(boot_info_phys: u64) -> ! {
    // 1. Zero kernel .bss defensively
    unsafe {
        let start = &raw mut __bss_start as usize;
        let end = &raw mut __bss_end as usize;
        if end > start {
            core::ptr::write_bytes(start as *mut u8, 0, end - start);
        }
    }

    // 2. Snapshot BootInfo from physical RAM before switching CR3
    let boot = unsafe {
        if boot_info_phys >= 0x1000 && boot_info_phys < 0x0040_0000 {
            let candidate = core::ptr::read_unaligned(boot_info_phys as *const BootInfo);
            if candidate.magic == BOOT_INFO_MAGIC {
                candidate
            } else {
                BootInfo::empty()
            }
        } else {
            BootInfo::empty()
        }
    };

    // 3. Initialize hardware layers (Serial, GDT+TSS, IDT, PIC+PIT tickless timer, 4-level HHDM Paging, SYSCALL+NX MSRs)
    serial::init();
    gdt::init(syscall::kernel_stack_top());
    idt::init();
    pic_pit::init();
    paging::init();
    syscall::init();

    // 4. Initialize physical 4 KiB frame allocator, unified ARGB compositor, and external binaries
    let alloc_start = if boot.frame_alloc_start != 0 {
        boot.frame_alloc_start
    } else {
        FRAME_ALLOC_START
    };
    let alloc_end = if boot.frame_alloc_end > alloc_start {
        boot.frame_alloc_end
    } else {
        GUEST_RAM_SIZE
    };
    memory::init(alloc_start, alloc_end);
    disk::init(boot.disk_cmd_phys, boot.disk_dma_phys, boot.disk_sectors);
    input::init(boot.input_ring_phys);
    compositor::init(boot.fb_phys, boot.fb_width, boot.fb_height, boot.fb_stride, boot.timer_hz);
    initfs::register_external(&boot);
    let (_, total_frames) = memory::stats();
    let (disk_ok, boot_cnt, disk_secs, _, _, disk_files, disk_fresh) = disk::stats();

    kprintln!();
    kprintln!("\x1b[1;36m  ______     _  ____  _____ \x1b[0m");
    kprintln!("\x1b[1;36m /_  __/____(_)/ __ \\/ ___/ \x1b[0m  \x1b[1mTriOS v0.5\x1b[0m — Interactive Polyglot Microkernel + Desktop");
    kprintln!("\x1b[1;36m  / / / ___/ // / / /\\__ \\  \x1b[0m  PIT OneShot 8ms · CR3/PID · TriFS Disk · Mouse+Teclado");
    kprintln!("\x1b[1;36m / / / /  / // /_/ /___/ /  \x1b[0m  Mundos: \x1b[32mLinux @0x400000\x1b[0m + \x1b[36mWinNT @0x140000000\x1b[0m + \x1b[35mmacOS @0x100000000\x1b[0m");
    kprintln!("\x1b[1;36m/_/ /_/  /_/ \\____//____/   \x1b[0m");
    kprintln!();
    kprintln!("[BOOT] GDT + TSS + IDT + 8259 PIC + 8254 PIT OneShot (8ms) + SYSCALL/SYSRET + NXE ativos");
    kprintln!(
        "[BOOT] HHDM 0xFFFF800000000000 | Framebuffer {}x{} ARGB @ {:#x} | Pool: {} MiB livres",
        boot.fb_width,
        boot.fb_height,
        boot.fb_phys,
        (total_frames * 4) / 1024
    );
    if disk_ok {
        kprintln!(
            "[BOOT] TriDisk DMA: {} KiB ({} setores) | TriFS Boot #{} ({}, {} arquivo(s) no disco)",
            (disk_secs * 512) / 1024,
            disk_secs,
            boot_cnt,
            if disk_fresh { "formatado agora" } else { "persistente entre reboots!" },
            disk_files
        );
    }
    if initfs::external_count() > 0 {
        kprintln!(
            "[BOOT] BootInfo: {} binario(s) externo(s) carregado(s) do host via --exec",
            initfs::external_count()
        );
    }
    kprintln!();

    // 5. Run external binaries (if passed via --exec) and/or concurrent 3-world showcase
    if (boot.flags & BOOT_FLAG_SKIP_SHOWCASE) == 0 {
        shell::run_concurrent_showcase();
    }
    shell::run_external_binaries();

    if (boot.flags & BOOT_FLAG_DEMO_EXIT) != 0 {
        kprintln!("[BOOT] Execucao concluida com sucesso. Encerrando VM...");
        power::shutdown(0);
    }

    shell::run_interactive();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial::ensure_newline();
    kprintln!("\x1b[1;41m[KERNEL PANIC]\x1b[0m {}", info);
    power::shutdown(1);
}
