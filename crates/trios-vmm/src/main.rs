mod kvm;
mod tty;

use kvm::{
    Kvm, KvmRegs, KvmSegment, KVM_EXIT_FAIL_ENTRY, KVM_EXIT_HLT, KVM_EXIT_INTERNAL_ERROR,
    KVM_EXIT_IO, KVM_EXIT_IO_IN, KVM_EXIT_IO_OUT, KVM_EXIT_SHUTDOWN,
};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process;
use std::time::Instant;
use trios_formats::elf64;
use tty::{RawTerminalGuard, SerialInput};

const GUEST_RAM_SIZE: usize = 32 * 1024 * 1024; // 32 MiB physical RAM
const BOOT_PML4_ADDR: u64 = 0x2000;
const BOOT_PDPT_ADDR: u64 = 0x3000;
const BOOT_PD_ADDR: u64 = 0x4000;
const INITIAL_KERNEL_STACK: u64 = 0x003F_F000;

const BOOT_FLAG_DEMO_EXIT: u64 = 1;

fn write_u64_ram(ram: &mut [u8], addr: u64, val: u64) {
    let off = addr as usize;
    ram[off..off + 8].copy_from_slice(&val.to_le_bytes());
}

/// Sets up bootstrap 64-bit identity page tables (2 MiB pages covering 0..32 MiB)
/// so the vCPU can enter `_start` directly in 64-bit Long Mode.
/// Once running, `trios-kernel` installs its own 4 KiB page tables with Ring 3 separation.
fn setup_boot_page_tables(ram: &mut [u8]) {
    const PRESENT: u64 = 1 << 0;
    const WRITABLE: u64 = 1 << 1;
    const HUGE_2M: u64 = 1 << 7;

    write_u64_ram(ram, BOOT_PML4_ADDR, BOOT_PDPT_ADDR | PRESENT | WRITABLE);
    write_u64_ram(ram, BOOT_PDPT_ADDR, BOOT_PD_ADDR | PRESENT | WRITABLE);
    for i in 0..16u64 {
        let phys = i * 0x0020_0000;
        write_u64_ram(
            ram,
            BOOT_PD_ADDR + i * 8,
            phys | PRESENT | WRITABLE | HUGE_2M,
        );
    }
}

fn configure_long_mode(vcpu: &kvm::Vcpu, entry_rip: u64, boot_flags: u64) -> io::Result<()> {
    let mut sregs = vcpu.get_sregs()?;

    let code_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x08,
        type_: 11, // Execute/Read, accessed
        present: 1,
        dpl: 0,
        db: 0,
        s: 1,
        l: 1, // 64-bit Long Mode code segment
        g: 1,
        avl: 0,
        unusable: 0,
        padding: 0,
    };

    let data_seg = KvmSegment {
        base: 0,
        limit: 0xFFFF_FFFF,
        selector: 0x10,
        type_: 3, // Read/Write, accessed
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

    // AMD-V SVM requires TR present with 64-bit Busy TSS (type=11, s=0) on VMRUN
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
    // CR4: PAE (bit 5) | OSFXSR (bit 9) | OSXMMEXCPT (bit 10)
    sregs.cr4 = (1 << 5) | (1 << 9) | (1 << 10);
    // CR0: PE (0) | MP (1) | ET (4) | NE (5) | WP (16) | PG (31)
    sregs.cr0 = (1 << 0) | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31);
    // EFER: SCE (0) | LME (8) | LMA (10) | NXE (11)
    sregs.efer = (1 << 0) | (1 << 8) | (1 << 10) | (1 << 11);

    vcpu.set_sregs(&sregs)?;

    let regs = KvmRegs {
        rip: entry_rip,
        rsp: INITIAL_KERNEL_STACK,
        rdi: boot_flags,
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

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut demo_mode = false;
    let mut kernel_path = default_kernel_path();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--demo" => demo_mode = true,
            "--kernel" => {
                i += 1;
                if i < args.len() {
                    kernel_path = PathBuf::from(&args[i]);
                }
            }
            "--help" | "-h" => {
                println!("TriOS KVM Hypervisor (x86_64 hardware-accelerated VMM)");
                println!("Uso: trios-vmm [--demo] [--kernel <caminho-elf>]");
                println!("  --demo    Executa a demo dos 3 mundos + isolamento Ring 3 e encerra");
                println!("  (padrao)  Executa a demo e abre o shell interativo Ring 0 do TriOS");
                return;
            }
            other => {
                eprintln!("Argumento desconhecido: {other}");
                process::exit(1);
            }
        }
        i += 1;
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

    let boot_start = Instant::now();
    let kvm = Kvm::open().unwrap_or_else(|e| {
        eprintln!("[VMM] Falha ao abrir /dev/kvm: {e}");
        process::exit(1);
    });
    let mut vm = kvm.create_vm().expect("KVM_CREATE_VM failed");
    let ram = vm
        .allocate_ram(GUEST_RAM_SIZE)
        .expect("Failed to allocate guest RAM");

    // Load every PT_LOAD segment of our bare-metal Rust kernel into guest physical RAM
    for seg in parsed.segments() {
        let dst_start = seg.vaddr as usize;
        let dst_end = dst_start + seg.mem_size;
        assert!(
            dst_end <= ram.len(),
            "Kernel segment {:#x}..{:#x} exceeds guest RAM",
            dst_start,
            dst_end
        );
        ram[dst_start..dst_start + seg.file_size]
            .copy_from_slice(&kernel_bytes[seg.file_offset..seg.file_offset + seg.file_size]);
        if seg.mem_size > seg.file_size {
            ram[dst_start + seg.file_size..dst_end].fill(0);
        }
    }

    setup_boot_page_tables(ram);

    let vcpu = vm.create_vcpu(0).expect("KVM_CREATE_VCPU failed");
    let boot_flags = if demo_mode { BOOT_FLAG_DEMO_EXIT } else { 0 };
    configure_long_mode(&vcpu, parsed.entry_point, boot_flags)
        .expect("Failed to configure x86_64 Long Mode on vCPU");

    eprintln!(
        "\x1b[2m[TriOS-VMM] KVM/AMD-V ativo | RAM=32MiB | Kernel={} ({}B) | Entry={:#x}\x1b[0m",
        kernel_path.display(),
        kernel_bytes.len(),
        parsed.entry_point
    );

    let _tty_guard = if !demo_mode {
        Some(RawTerminalGuard::enter_if_tty())
    } else {
        None
    };
    let mut serial_in = SerialInput::new();
    let mut stdout = io::stdout();

    loop {
        let exit_reason = match vcpu.run() {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("[TriOS-VMM] Erro em KVM_RUN: {e}");
                process::exit(1);
            }
        };

        match exit_reason {
            KVM_EXIT_IO => {
                let io_ev = vcpu.io_exit();
                let data = vcpu.io_data_mut(io_ev.data_offset, io_ev.size as usize);
                match (io_ev.port, io_ev.direction) {
                    // COM1 Data TX (0x3F8)
                    (0x3F8, KVM_EXIT_IO_OUT) => {
                        let _ = stdout.write_all(&data[..1]);
                        let _ = stdout.flush();
                    }
                    // COM1 Data RX (0x3F8)
                    (0x3F8, KVM_EXIT_IO_IN) => {
                        data[0] = serial_in.pop_byte();
                    }
                    // COM1 Line Status Register (0x3FD)
                    (0x3FD, KVM_EXIT_IO_IN) => {
                        // Bit 5 + 6: TX holding & shift register empty
                        let mut lsr = 0x60u8;
                        if !demo_mode && serial_in.poll_bytes(15) {
                            lsr |= 0x01; // Data ready
                        }
                        data[0] = lsr;
                    }
                    // Other COM1 control registers (0x3F9..=0x3FF)
                    (0x3F9..=0x3FF, KVM_EXIT_IO_IN) => {
                        data[0] = 0;
                    }
                    (0x3F9..=0x3FF, KVM_EXIT_IO_OUT) => {}
                    // Clean shutdown port (0xF4)
                    (0xF4, KVM_EXIT_IO_OUT) => {
                        let code = data[0];
                        let elapsed = boot_start.elapsed();
                        let _ = stdout.flush();
                        drop(_tty_guard);
                        eprintln!(
                            "\x1b[2m[TriOS-VMM] VM encerrada (exit_code={code}) em {:.2} ms.\x1b[0m",
                            elapsed.as_secs_f64() * 1000.0
                        );
                        process::exit(code as i32);
                    }
                    (_, KVM_EXIT_IO_IN) => {
                        data.fill(0xFF);
                    }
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
