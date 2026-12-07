mod asm;

use asm::{Asm, Reg};
use std::fs;
use std::path::PathBuf;
use trios_formats::{elf64, macho64, parse_binary, pe32plus, BinaryFormat};

/// Real canonical 64-bit default virtual base addresses for each OS!
const LINUX_BASE: u64 = 0x0000_0000_0040_0000;   // Standard Linux x86_64 non-PIE ELF base (4 MiB)
const MACOS_BASE: u64 = 0x0000_0001_0000_0000;   // Standard macOS x86_64 __TEXT base (4 GiB, after __PAGEZERO)
const WINDOWS_BASE: u64 = 0x0000_0001_4000_0000; // Standard Windows x64 PE32+ ImageBase (5 GiB)

/// Build `/bin/linux/hello.elf` (loaded at canonical `0x0040_0000`):
///   1. `sys_getpid()` (rax=39)
///   2. `sys_write(1, banner, len)` (rax=1)
///   3. `sys_write(3, "Linux[ELF64]", 12)` -> writes into TriOS shared IPC Bus (wakes blocked waiters!)
///   4. `sys_sched_yield()` (rax=24) -> yields CPU so Windows & macOS run concurrently!
///   5. `sys_exit(0)` (rax=60)
fn build_linux_hello() -> Vec<u8> {
    let banner = b"[Linux ELF64  | @0x00400000] Ola do espaco de usuario Linux! Escrevendo no IPC Bus + sched_yield...\n";
    let ipc_msg = b"Linux[ELF64]";

    let data_offset: u64 = 0x200;
    let banner_vaddr = LINUX_BASE + data_offset;
    let ipc_vaddr = banner_vaddr + banner.len() as u64;

    let mut a = Asm::new();
    // 1. sys_getpid() -> rax=39
    a.mov_imm64(Reg::Rax, 39);
    a.syscall();

    // 2. sys_write(fd=1, banner, len) -> rax=1
    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, banner_vaddr);
    a.mov_imm64(Reg::Rdx, banner.len() as u64);
    a.syscall();

    // 3. sys_write(fd=3 [TriOS IPC Bus], "Linux[ELF64]", 12)
    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 3);
    a.mov_imm64(Reg::Rsi, ipc_vaddr);
    a.mov_imm64(Reg::Rdx, ipc_msg.len() as u64);
    a.syscall();

    // 4. sys_sched_yield() -> rax=24 (voluntary CR3 context switch to Windows!)
    a.mov_imm64(Reg::Rax, 24);
    a.syscall();

    // 5. sys_exit(0) -> rax=60
    a.mov_imm64(Reg::Rax, 60);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(payload.len() <= data_offset as usize);
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(banner);
    payload.extend_from_slice(ipc_msg);

    elf64::build_executable(LINUX_BASE, 0, &payload)
}

/// Build `/bin/windows/hello.exe` (PE32+ x64 at canonical ImageBase `0x1_4000_0000`!):
///   1. `NtDisplayString(&UNICODE_STRING)` (eax=0x00B2, UTF-16LE)
///   2. `NtWriteFile(Handle=3, ..., " + Windows[PE32+]", ...)` (eax=0x0008, 9-arg NT x64 ABI)
///   3. `NtYieldExecution()` (eax=0x0046) -> yields CPU so woken macOS runs concurrently!
///   4. `NtTerminateProcess(NtCurrentProcess=-1, STATUS_SUCCESS=0)` (eax=0x002C)
fn build_windows_hello() -> Vec<u8> {
    let text_rva: u32 = 0x1000;
    let rdata_rva: u32 = 0x2000;
    let rdata_vaddr = WINDOWS_BASE + rdata_rva as u64;

    let banner_str = "[Windows PE32+ | @0x140000000] Ola via NT ABI! (NtDisplayString UTF-16LE + NtWriteFile + NtYieldExecution)\n";
    let utf16: Vec<u16> = banner_str.encode_utf16().collect();
    let utf16_byte_len = (utf16.len() * 2) as u16;
    let ipc_msg = b" + Windows[PE32+]";

    let unicode_struct_vaddr = rdata_vaddr;
    let utf16_buf_vaddr = rdata_vaddr + 0x10;
    let ipc_off = 0x180usize;
    let iosb_off = 0x1C0usize;
    let ipc_vaddr = rdata_vaddr + ipc_off as u64;
    let iosb_vaddr = rdata_vaddr + iosb_off as u64;

    let mut rdata = vec![0u8; 0x200];
    rdata[0..2].copy_from_slice(&utf16_byte_len.to_le_bytes());
    rdata[2..4].copy_from_slice(&utf16_byte_len.to_le_bytes());
    rdata[8..16].copy_from_slice(&utf16_buf_vaddr.to_le_bytes());
    let mut cur = 0x10usize;
    for ch in utf16 {
        rdata[cur..cur + 2].copy_from_slice(&ch.to_le_bytes());
        cur += 2;
    }
    assert!(cur <= ipc_off);
    rdata[ipc_off..ipc_off + ipc_msg.len()].copy_from_slice(ipc_msg);

    let mut a = Asm::new();
    a.sub_rsp_imm8(0x60);

    // 1. NtDisplayString(&unicode_str): eax = 0x00B2
    a.mov_imm64(Reg::Rcx, unicode_struct_vaddr);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rax, 0x00B2);
    a.syscall();

    // 2. NtWriteFile(Handle=3, 0, 0, 0, &iosb, ipc_msg, len, 0, 0): eax = 0x0008
    a.mov_imm64(Reg::Rax, iosb_vaddr);
    a.store_rsp_disp8(0x28, Reg::Rax);
    a.mov_imm64(Reg::Rax, ipc_vaddr);
    a.store_rsp_disp8(0x30, Reg::Rax);
    a.mov_imm64(Reg::Rax, ipc_msg.len() as u64);
    a.store_rsp_disp8(0x38, Reg::Rax);
    a.mov_imm64(Reg::Rax, 0);
    a.store_rsp_disp8(0x40, Reg::Rax);
    a.store_rsp_disp8(0x48, Reg::Rax);

    a.mov_imm64(Reg::Rcx, 3);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rdx, 0);
    a.mov_imm64(Reg::R8, 0);
    a.mov_imm64(Reg::R9, 0);
    a.mov_imm64(Reg::Rax, 0x0008);
    a.syscall();

    // 3. NtYieldExecution(): eax = 0x0046 (yields CPU so woken macOS runs!)
    a.mov_imm64(Reg::Rax, 0x0046);
    a.syscall();

    // 4. NtTerminateProcess(NtCurrentProcess=-1, STATUS_SUCCESS=0): eax = 0x002C
    a.mov_imm64(Reg::Rcx, u64::MAX);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rdx, 0);
    a.mov_imm64(Reg::Rax, 0x002C);
    a.syscall();

    let text = a.into_bytes();
    pe32plus::build_executable(WINDOWS_BASE, text_rva, 0, &text, rdata_rva, &rdata)
}

/// Build `/bin/macos/hello.macho` (Mach-O 64-bit at canonical `__TEXT` base `0x1_0000_0000`!):
///   1. Mach trap `task_self_trap()` (0x0100_001C)
///   2. XNU BSD `getpid()` (0x0200_0014)
///   3. XNU BSD `write(1, banner, len)` (0x0200_0004)
///   4. XNU BSD `read(3, stack_buf, 96)` (0x0200_0003) -> BLOCKS if IPC bus is empty, wakes when Linux+Windows write!
///   5. Prints received cross-personality IPC message and calls XNU BSD `exit(0)` (0x0200_0001).
fn build_macos_hello() -> Vec<u8> {
    let banner = b"[macOS Mach-O | @0x100000000] Ola via XNU ABI! Aguardando dados no IPC Bus (blocking BSD_read)...\n";
    let ipc_prefix = b"[macOS Mach-O | IPC Acordado] Recebido em tempo real dos outros mundos:\n";
    let nl = b"\n";

    let data_offset: u64 = 0x200;
    let banner_vaddr = MACOS_BASE + data_offset;
    let prefix_vaddr = banner_vaddr + banner.len() as u64;
    let nl_vaddr = prefix_vaddr + ipc_prefix.len() as u64;

    let mut a = Asm::new();
    a.sub_rsp_imm8(0x70);

    // 1. Mach trap: task_self_trap()
    a.mov_imm64(Reg::Rax, 0x0100_001C);
    a.syscall();

    // 2. XNU BSD: getpid()
    a.mov_imm64(Reg::Rax, 0x0200_0014);
    a.syscall();

    // 3. XNU BSD: write(1, banner, len)
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, banner_vaddr);
    a.mov_imm64(Reg::Rdx, banner.len() as u64);
    a.syscall();

    // 4. XNU BSD: read(3, stack_buf, 96) -> blocks if IPC Bus empty & other procs runnable!
    a.mov_imm64(Reg::Rax, 0x0200_0003);
    a.mov_imm64(Reg::Rdi, 3);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_imm64(Reg::Rdx, 96);
    a.syscall();

    a.mov_rr(Reg::R12, Reg::Rax);
    a.test_rr(Reg::R12, Reg::R12);
    let skip_ipc = a.jle_placeholder();

    // 5a. write(1, ipc_prefix, len)
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, prefix_vaddr);
    a.mov_imm64(Reg::Rdx, ipc_prefix.len() as u64);
    a.syscall();

    // 5b. write(1, stack_buf, r12)
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_rr(Reg::Rdx, Reg::R12);
    a.syscall();

    // 5c. write(1, "\n", 1)
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, nl_vaddr);
    a.mov_imm64(Reg::Rdx, 1);
    a.syscall();

    a.patch_rel32_here(skip_ipc);

    // 6. XNU BSD: exit(0)
    a.mov_imm64(Reg::Rax, 0x0200_0001);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(payload.len() <= data_offset as usize);
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(banner);
    payload.extend_from_slice(ipc_prefix);
    payload.extend_from_slice(nl);

    macho64::build_executable(MACOS_BASE, 0, &payload)
}

/// Build `/bin/linux/fault_test.elf`: deliberately reads Ring-0 kernel memory (0x0010_0000).
fn build_ring3_fault_test() -> Vec<u8> {
    let msg = b"[Ring 3 Security Test] Tentando invadir memoria do Kernel (0x00100000) a partir do Ring 3...\n";
    let data_offset: u64 = 0x100;
    let msg_vaddr = LINUX_BASE + data_offset;

    let mut a = Asm::new();
    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, msg_vaddr);
    a.mov_imm64(Reg::Rdx, msg.len() as u64);
    a.syscall();

    a.mov_imm64(Reg::Rax, 0x0010_0000);
    a.load_deref(Reg::Rbx, Reg::Rax);

    a.mov_imm64(Reg::Rax, 60);
    a.mov_imm64(Reg::Rdi, 99);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(payload.len() <= data_offset as usize);
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(msg);

    elf64::build_executable(LINUX_BASE, 0, &payload)
}

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets");
    fs::create_dir_all(&out_dir).expect("failed to create assets/");

    let artifacts: [(&str, Vec<u8>, BinaryFormat); 4] = [
        ("hello_linux.elf", build_linux_hello(), BinaryFormat::Elf64),
        ("hello_windows.exe", build_windows_hello(), BinaryFormat::Pe32Plus),
        ("hello_macos.macho", build_macos_hello(), BinaryFormat::MachO64),
        ("fault_test.elf", build_ring3_fault_test(), BinaryFormat::Elf64),
    ];

    for (name, bytes, expected_fmt) in artifacts {
        let parsed = parse_binary(&bytes)
            .unwrap_or_else(|e| panic!("failed to self-parse {name}: {e:?}"));
        assert_eq!(parsed.format, expected_fmt);

        let dest = out_dir.join(name);
        fs::write(&dest, &bytes).unwrap_or_else(|e| panic!("failed to write {dest:?}: {e}"));
        println!(
            "Generated {:<20} {:>5} bytes | {:<28} | entry={:#012x} | segs={}",
            name,
            bytes.len(),
            parsed.format.name(),
            parsed.entry_point,
            parsed.segment_count
        );
    }
}
