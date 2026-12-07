mod disk;
mod gui;
mod kvm;
mod png;
mod tty;

use disk::VirtualDisk;
use gui::LiveWindow;
use kvm::{
    Kvm, KvmRegs, KvmSegment, KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_INTERNAL_ERROR,
    KVM_EXIT_IO, KVM_EXIT_IO_IN, KVM_EXIT_IO_OUT, KVM_EXIT_SHUTDOWN,
};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;
use std::thread;
use std::time::{Duration, Instant};
use trios_formats::boot::{
    BootInfo, ExtBinaryDesc, InputEvent, InputRing, BOOT_FLAG_DEMO_EXIT, BOOT_FLAG_SKIP_SHOWCASE,
    BOOT_INFO_PHYS_ADDR, DISK_CMD_PHYS_ADDR, DISK_DMA_BUF_PHYS_ADDR, DISK_DOORBELL_PORT,
    EXT_BIN_STAGING_BASE, EXT_BIN_STAGING_LIMIT, FB_FLUSH_PORT, FB_HEIGHT, FB_PHYS_ADDR, FB_WIDTH,
    FRAME_ALLOC_START, GUEST_RAM_SIZE, INPUT_POLL_PORT, INPUT_RING_CAP, INPUT_RING_PHYS_ADDR,
    MAX_EXT_BINS,
};
use trios_formats::elf64;
use tty::{RawTerminalGuard, SerialInput};

const BOOT_PML4_ADDR: u64 = 0x2000;
const BOOT_PDPT_ADDR: u64 = 0x3000;
const BOOT_PD_ADDR: u64 = 0x4000;
const INITIAL_KERNEL_STACK: u64 = 0x003F_F000;

fn write_u64_ram(ram: &mut [u8], addr: u64, val: u64) {
    let off = addr as usize;
    ram[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

fn setup_boot_page_tables(ram: &mut [u8]) {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const HUGE_2M: u64 = 1 << 7;

    write_u64_ram(ram, BOOT_PML4_ADDR, BOOT_PDPT_ADDR | PRESENT | WRITABLE);
    write_u64_ram(ram, BOOT_PDPT_ADDR, BOOT_PD_ADDR | PRESENT | WRITABLE);
    for i in 0..32u64 {
        let phys = i * 0x0020_0000;
        write_u64_ram(
            ram,
            BOOT_PD_ADDR + i * 8,
            phys | PRESENT | WRITABLE | HUGE_2M,
        );
    }
}

fn configure_long_mode(vcpu: &kvm::Vcpu, entry_rip: u64, boot_info_phys: u64) -> io::Result<()> {
    let mut sregs = vcpu.get_sregs()?;

    let code_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x08,
        type_: 11,
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: 1,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };

    let data_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x10,
        type_: 3,
        present: 1,
        dpl: 0,
        db: 1,
        s: 1,
        l: 0,
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };

    let tr_seg = KvmSegment {
        base: 0,
        limit: 0x67,
        selector: 0x18,
        type_: 11,
        present: 1,
        dpl: 0,
        db: 0,
        s: 0,
        l: 0,
        g: 0,
        avl: 0,
        unusable: 0,
        padding: 0,
    };

    sregs.cs = code_seg;
    sregs.ds = data_seg;
    sregs.es = data_seg;
    sregs.fs = data_seg;
    sregs.gs = data_seg;
    sregs.ss = data_seg;
    sregs.tr = tr_seg;
    sregs.ldt.unusable = 1;

    sregs.cr3 = BOOT_PML4_ADDR;
    sregs.cr4 = (1 << 5) | (1 << 9) | (1 << 10);
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31);
    sregs.efer = (1 << 0) | (1 << 8) | (1 << 10) | (1 << 11);

    vcpu.set_sregs(&sregs)?;

    let regs = KvmRegs {
        rip: entry_rip,
        rsp: INITIAL_KERNEL_STACK,
        rdi: boot_info_phys,
        rflags: 0x2,
        ..Default::default()
    };
    vcpu.set_regs(&regs)?;
    Ok(())
}

fn default_kernel_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../trios-kernel/target/x86_64-unknown-none/release/trios-kernel")
}

fn default_screenshot_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../output/trios_desktop.png")
}

fn default_disk_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../output/trios_disk.img")
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut demo_mode = false;
    let mut skip_showcase = false;
    let mut enable_gui = false;
    let mut kernel_path = default_kernel_path();
    let mut screenshot_path = default_screenshot_path();
    let mut disk_path = default_disk_path();
    let mut exec_paths: Vec<PathBuf> = Vec::new();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => demo_mode = true,
            "--only-exec" => skip_showcase = true,
            "--gui" => enable_gui = true,
            "--exec" => {
                i += 1;
                if i < args.len() {
                    exec_paths.push(PathBuf::from(&args[i]));
                } else {
                    eprintln!("Erro: --exec requer um caminho de arquivo");
                    process::exit(1);
                }
            }
            "--disk" => {
                i += 1;
                if i < args.len() {
                    disk_path = PathBuf::from(&args[i]);
                }
            }
            "--screenshot" => {
                i += 1;
                if i < args.len() {
                    screenshot_path = PathBuf::from(&args[i]);
                }
            }
            "--kernel" => {
                i += 1;
                if i < args.len() {
                    kernel_path = PathBuf::from(&args[i]);
                }
            }
            "--help" | "-h" => {
                println!("TriOS v0.4 KVM Hypervisor (IRQCHIP + PIT2 + TriDisk DMA + SDL3 Live GUI)");
                println!("Uso: trios-vmm [--demo] [--gui] [--disk <img_path>] [--exec <bin>]... [--only-exec]");
                println!("  --demo             Executa a demo preemptiva / --exec e encerra");
                println!("  --gui              Abre janela nativa SDL3 ao vivo exibindo o compositor 800x500");
                println!("  --disk <img_path>  Disco virtual persistente TriFS (padrao: output/trios_disk.img)");
                println!("  --exec <path>      Carrega um binario ELF64 / PE32+ / Mach-O do host");
                println!("  --only-exec        Pula a demo interna e executa apenas os binarios de --exec");
                println!("  --screenshot <png> Caminho do PNG exportado (padrao: output/trios_desktop.png)");
                return;
            }
            other => {
                eprintln!("Argumento desconhecido: {other}");
                process::exit(1);
            }
        }
        i += 1;
    }

    if exec_paths.len() > MAX_EXT_BINS {
        eprintln!("[VMM] Limite maximo de {MAX_EXT_BINS} binarios em --exec excedido.");
        process::exit(1);
    }

    let kernel_bytes = fs::read(&kernel_path).unwrap_or_else(|e| {
        eprintln!(
            "[VMM] Nao foi possivel ler o kernel em {}: {e}\n      Rode ./run.sh para compilar tudo.",
            kernel_path.display()
        );
        process::exit(1);
    });

    let parsed = elf64::parse(&kernel_bytes).unwrap_or_else(|e| {
        eprintln!("[VMM] Kernel ELF64 invalido: {e:?}");
        process::exit(1);
    });

    let mut vdisk = VirtualDisk::open_or_create(&disk_path).unwrap_or_else(|e| {
        eprintln!("[VMM] Falha ao abrir disco {}: {e}", disk_path.display());
        process::exit(1);
    });

    let gui_window = if enable_gui {
        match LiveWindow::open(FB_WIDTH, FB_HEIGHT, "TriOS v0.6 — Polyglot OS + Native Ring-3 GFX") {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("[TriOS-VMM] Aviso --gui: {e} (continuando headless)");
                None
            }
        }
    } else {
        None
    };

    let boot_start = Instant::now();
    let kvm = Kvm::open().unwrap_or_else(|e| {
        eprintln!("[VMM] Falha ao abrir /dev/kvm: {e}");
        process::exit(1);
    });
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM failed");
    vm.enable_irqchip_and_pit()
        .expect("KVM_CREATE_IRQCHIP / KVM_CREATE_PIT2 failed");

    let ram = vm
        .allocate_ram(GUEST_RAM_SIZE as usize)
        .expect("Failed to allocate 64 MiB guest RAM");

    // 1. Load bare-metal kernel ELF64 into guest RAM
    for seg in parsed.segments() {
        let dst_start = seg.vaddr as usize;
        let dst_end = dst_start + seg.mem_size;
        assert!(dst_end <= ram.len(), "Kernel segment exceeds guest RAM");
        ram[dst_start..dst_start + seg.file_size]
            .copy_from_slice(&kernel_bytes[seg.file_offset..seg.file_offset + seg.file_size]);
        if seg.mem_size > seg.file_size {
            ram[dst_start + seg.file_size..dst_end].fill(0);
        }
    }

    // 2. Stage external binaries (--exec) & populate BootInfo
    let mut boot_info = BootInfo::empty();
    boot_info.total_ram = GUEST_RAM_SIZE;
    boot_info.frame_alloc_start = FRAME_ALLOC_START;
    boot_info.frame_alloc_end = GUEST_RAM_SIZE;
    boot_info.fb_phys = FB_PHYS_ADDR;
    boot_info.fb_width = FB_WIDTH;
    boot_info.fb_height = FB_HEIGHT;
    boot_info.fb_stride = FB_WIDTH;
    boot_info.timer_hz = 250;
    boot_info.disk_cmd_phys = DISK_CMD_PHYS_ADDR;
    boot_info.disk_dma_phys = DISK_DMA_BUF_PHYS_ADDR;
    boot_info.disk_sectors = vdisk.sectors();
    boot_info.input_ring_phys = INPUT_RING_PHYS_ADDR;
    if demo_mode {
        boot_info.flags |= BOOT_FLAG_DEMO_EXIT;
    }
    if skip_showcase {
        boot_info.flags |= BOOT_FLAG_SKIP_SHOWCASE;
    }

    let mut stage_cursor = EXT_BIN_STAGING_BASE;
    for path in &exec_paths {
        let bytes = fs::read(path).unwrap_or_else(|e| {
            eprintln!("[VMM] Falha ao ler binario externo {}: {e}", path.display());
            process::exit(1);
        });
        let aligned_len = ((bytes.len() as u64) + 0xFFF) & !0xFFF;
        if stage_cursor + aligned_len > EXT_BIN_STAGING_LIMIT {
            eprintln!("[VMM] Binarios --exec excedem area de staging de 4 MiB.");
            process::exit(1);
        }
        let dst = stage_cursor as usize;
        ram[dst..dst + bytes.len()].copy_from_slice(&bytes);

        let mut desc = ExtBinaryDesc::empty();
        let file_name = path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ext_bin");
        let nb = file_name.as_bytes();
        let nlen = nb.len().min(desc.name.len());
        desc.name[..nlen].copy_from_slice(&nb[..nlen]);
        desc.name_len = nlen as u32;
        desc.phys_addr = stage_cursor;
        desc.size = bytes.len() as u64;

        let idx = boot_info.ext_bin_count as usize;
        boot_info.ext_bins[idx] = desc;
        boot_info.ext_bin_count += 1;
        stage_cursor += aligned_len.max(0x1000);
    }

    let bi_bytes = unsafe {
        std::slice::from_raw_parts(
            (&boot_info as *const BootInfo) as *const u8,
            std::mem::size_of::<BootInfo>(),
        )
    };
    let bi_off = BOOT_INFO_PHYS_ADDR as usize;
    ram[bi_off..bi_off + bi_bytes.len()].copy_from_slice(bi_bytes);

    setup_boot_page_tables(ram);

    let vcpu = vm.create_vcpu(0).expect("KVM_CREATE_VCPU failed");
    configure_long_mode(&vcpu, parsed.entry_point, BOOT_INFO_PHYS_ADDR)
        .expect("Failed to configure x86_64 Long Mode on vCPU");

    eprintln!(
        "\x1b[2m[TriOS-VMM] KVM/AMD-V + IRQCHIP + PIT2 + TriDisk({}) | FB={}x{} | GUI={}\x1b[0m",
        disk_path.display(),
        FB_WIDTH,
        FB_HEIGHT,
        if gui_window.is_some() { "SDL3" } else { "off" }
    );

    let _tty_guard = if !demo_mode {
        Some(RawTerminalGuard::enter_if_tty())
    } else {
        None
    };
    let mut serial_in = SerialInput::new();
    let mut stdout = io::stdout();
    let mut tx_buf: Vec<u8> = Vec::with_capacity(256);
    let mut pending_gui_events: Vec<InputEvent> = Vec::with_capacity(32);
    let mut last_gui_poll = Instant::now();
    let mut last_gui_present = Instant::now() - Duration::from_millis(50);

    let flush_tx = |buf: &mut Vec<u8>, out: &mut io::Stdout| {
        if !buf.is_empty() {
            let _ = out.write_all(buf);
            let _ = out.flush();
            buf.clear();
        }
    };

    let push_events_to_ring = |ram: &mut [u8], events: &mut Vec<InputEvent>| -> bool {
        if events.is_empty() {
            return false;
        }
        let ring_off = INPUT_RING_PHYS_ADDR as usize;
        let ring = unsafe { &mut *(ram.as_mut_ptr().add(ring_off) as *mut InputRing) };
        let mut pushed = false;
        for ev in events.drain(..) {
            let next_w = ring.write_idx.wrapping_add(1);
            if next_w.wrapping_sub(ring.read_idx) <= INPUT_RING_CAP as u32 {
                let slot = (ring.write_idx as usize) % INPUT_RING_CAP;
                ring.events[slot] = ev;
                std::sync::atomic::fence(std::sync::atomic::Ordering::Release);
                ring.write_idx = next_w;
                pushed = true;
            }
        }
        pushed
    };

    let ring_has_events = |ram: &[u8]| -> bool {
        let ring_off = INPUT_RING_PHYS_ADDR as usize;
        let ring = unsafe { &*(ram.as_ptr().add(ring_off) as *const InputRing) };
        ring.write_idx != ring.read_idx
    };

    loop {
        if let Some(ref win) = gui_window {
            // Poll Wayland/SDL3 events at ~30 Hz during active execution (never per serial byte!)
            if last_gui_poll.elapsed() >= Duration::from_millis(33) {
                last_gui_poll = Instant::now();
                if win.poll_events(&mut pending_gui_events) {
                    flush_tx(&mut tx_buf, &mut stdout);
                    drop(_tty_guard);
                    eprintln!("\x1b[2m[TriOS-VMM] Janela SDL3 fechada pelo usuario.\x1b[0m");
                    process::exit(0);
                }
                if !pending_gui_events.is_empty() {
                    push_events_to_ring(vm.ram_slice_mut(), &mut pending_gui_events);
                }
            }
        }

        let exit_reason = match vcpu.run() {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                flush_tx(&mut tx_buf, &mut stdout);
                eprintln!("[TriOS-VMM] Erro em KVM_RUN: {e}");
                process::exit(1);
            }
        };

        match exit_reason {
            KVM_EXIT_IO => {
                let io_ev = vcpu.io_exit();
                let data = vcpu.io_data_mut(io_ev.data_offset, io_ev.size as usize);
                match (io_ev.port, io_ev.direction) {
                    (0x3F8, KVM_EXIT_IO_OUT) => {
                        let ch = data[0];
                        tx_buf.push(ch);
                        if ch == b'\n' || tx_buf.len() >= 128 {
                            flush_tx(&mut tx_buf, &mut stdout);
                        }
                    }
                    (0x3F8, KVM_EXIT_IO_IN) => {
                        data[0] = serial_in.pop_byte();
                    }
                    (0x3FD, KVM_EXIT_IO_IN) => {
                        // Non-blocking UART Line Status Register: TX always ready (0x60), RX ready if buffered.
                        // Never block/poll stdin here because serial::write_byte() checks 0x3FD on every byte!
                        // Idle stdin + GUI sleeping happens cleanly in INPUT_POLL_PORT (0xF7).
                        let mut lsr = 0x60u8;
                        if !demo_mode && serial_in.has_buffered() {
                            lsr |= 0x01;
                        }
                        data[0] = lsr;
                    }
                    (0x3F9..=0x3FF, KVM_EXIT_IO_IN) => data[0] = 0,
                    (0x3F9..=0x3FF, KVM_EXIT_IO_OUT) => {}
                    // TriDisk DMA doorbell (port 0xF6)
                    (p, KVM_EXIT_IO_OUT) if p == DISK_DOORBELL_PORT => {
                        vdisk.handle_doorbell(vm.ram_slice_mut());
                    }
                    // TriInput unified idle poll (port 0xF7): sleeps up to 8ms waiting for GUI or stdin
                    (p, KVM_EXIT_IO_IN) if p == INPUT_POLL_PORT => {
                        flush_tx(&mut tx_buf, &mut stdout);
                        if let Some(ref win) = gui_window {
                            last_gui_poll = Instant::now();
                            if win.poll_events(&mut pending_gui_events) {
                                drop(_tty_guard);
                                eprintln!("\x1b[2m[TriOS-VMM] Janela SDL3 fechada pelo usuario.\x1b[0m");
                                process::exit(0);
                            }
                            if !pending_gui_events.is_empty() {
                                push_events_to_ring(vm.ram_slice_mut(), &mut pending_gui_events);
                            }
                        }
                        let mut mask = 0u8;
                        if ring_has_events(vm.ram_slice()) {
                            mask |= 1;
                        }
                        let poll_ms = if mask != 0 { 0 } else { 8 };
                        if !demo_mode && serial_in.poll_bytes(poll_ms) {
                            mask |= 2;
                        }
                        data[0] = mask;
                    }
                    // Framebuffer flush hypercall (port 0xF5):
                    //   val == 1 -> Live SDL3 GUI + PNG file export
                    //   val == 2 -> Fast live SDL3 GUI present ONLY (capped ~60Hz for smooth non-blocking Wayland!)
                    (p, KVM_EXIT_IO_OUT) if p == FB_FLUSH_PORT => {
                        let mode = data[0];
                        let fb_start = FB_PHYS_ADDR as usize;
                        let fb_len = (FB_WIDTH as usize) * (FB_HEIGHT as usize) * 4;
                        if let Some(ref win) = gui_window {
                            if mode != 2 || last_gui_present.elapsed() >= Duration::from_millis(12) {
                                {
                                    let fb_bytes = &vm.ram_slice()[fb_start..fb_start + fb_len];
                                    win.present(fb_bytes);
                                }
                                last_gui_present = Instant::now();
                                // Keep Wayland socket drained right after presenting so compositor never stalls
                                if win.poll_events(&mut pending_gui_events) {
                                    flush_tx(&mut tx_buf, &mut stdout);
                                    drop(_tty_guard);
                                    eprintln!("\x1b[2m[TriOS-VMM] Janela SDL3 fechada pelo usuario.\x1b[0m");
                                    process::exit(0);
                                }
                                if !pending_gui_events.is_empty() {
                                    push_events_to_ring(vm.ram_slice_mut(), &mut pending_gui_events);
                                }
                            }
                        }
                        if mode != 2 {
                            flush_tx(&mut tx_buf, &mut stdout);
                            let fb_bytes = &vm.ram_slice()[fb_start..fb_start + fb_len];
                            match png::write_argb_png(&screenshot_path, FB_WIDTH, FB_HEIGHT, fb_bytes) {
                                Ok(()) => {
                                    eprintln!(
                                        "\x1b[2m[TriOS-VMM] Framebuffer exportado -> {} ({}x{} PNG)\x1b[0m",
                                        screenshot_path.display(),
                                        FB_WIDTH,
                                        FB_HEIGHT
                                    );
                                }
                                Err(e) => eprintln!("[TriOS-VMM] Erro ao salvar PNG: {e}"),
                            }
                        }
                    }
                    // Clean shutdown port (0xF4)
                    (0xF4, KVM_EXIT_IO_OUT) => {
                        let code = data[0];
                        let elapsed = boot_start.elapsed();
                        flush_tx(&mut tx_buf, &mut stdout);
                        drop(_tty_guard);
                        eprintln!(
                            "\x1b[2m[TriOS-VMM] VM encerrada (exit_code={code}) em {:.2} ms.\x1b[0m",
                            elapsed.as_secs_f64() * 1000.0
                        );
                        if let Some(ref win) = gui_window {
                            if demo_mode {
                                eprintln!("[TriOS-VMM] Janela GUI ativa — pressione Esc ou feche a janela para sair.");
                                let mut discard = Vec::new();
                                while !win.poll_events(&mut discard) {
                                    discard.clear();
                                    thread::sleep(Duration::from_millis(16));
                                }
                            }
                        }
                        process::exit(code as i32);
                    }
                    (_, KVM_EXIT_IO_IN) => data.fill(0xFF),
                    _ => {}
                }
            }
            KVM_EXIT_HLT => {
                drop(_tty_guard);
                eprintln!("[TriOS-VMM] vCPU executou HLT.");
                process::exit(0);
            }
            KVM_EXIT_SHUTDOWN => {
                drop(_tty_guard);
                let regs = vcpu.get_regs().unwrap_or_default();
                let sregs = vcpu.get_sregs().unwrap_or_default();
                eprintln!(
                    "[TriOS-VMM] Triple fault / Shutdown! RIP={:#x} RSP={:#x} CR2={:#x} CS={:#x}",
                    regs.rip, regs.rsp, sregs.cr2, sregs.cs.selector
                );
                process::exit(2);
            }
            KVM_EXIT_FAIL_ENTRY | KVM_EXIT_INTERNAL_ERROR => {
                drop(_tty_guard);
                let regs = vcpu.get_regs().unwrap_or_default();
                eprintln!(
                    "[TriOS-VMM] KVM VM-entry/internal error (reason={exit_reason}) RIP={:#x}",
                    regs.rip
                );
                process::exit(3);
            }
            other => {
                drop(_tty_guard);
                eprintln!("[TriOS-VMM] KVM exit inesperado: {other}");
                process::exit(4);
            }
        }
    }
}
