mod asm;

use asm::{Asm, Reg};
use std::fs;
use std::path::PathBuf;
use trios_formats::{elf64, macho64, parse_binary, pe32plus, BinaryFormat};

/// Real canonical 64-bit default virtual base addresses for each OS!
const LINUX_BASE: u64 = 0x0000_0000_0040_0000;   // Standard Linux x86_64 non-PIE ELF base (4 MiB)
const MACOS_BASE: u64 = 0x0000_0001_0000_0000;   // Standard macOS x86_64 __TEXT base (4 GiB)
const WINDOWS_BASE: u64 = 0x0000_0001_4000_0000; // Standard Windows x64 PE32+ ImageBase (5 GiB)

/// Busy loop iterations (~18-24 ms on Ryzen 5600G -> spans ~3 PIT 6ms one-shot quantums!)
const PREEMPT_WORK_ITERS: u64 = 1_800_000;

/// Build `/bin/linux/hello.elf` (loaded at canonical `0x0040_0000`):
///   1. `sys_getpid()` + `sys_write(1, banner)`
///   2. CPU-bound busy loop (NO yield!) -> real PIT IRQ0 preemption!
///   3. `sys_write(3, "[Linux/ELF64] ")` -> TriOS IPC Bus (wakes macOS!)
///   4. `sys_openat("/disk/shared.log", O_CREAT|O_WRONLY|O_APPEND)` + `sys_write` + `sys_close` (persists to TriFS!)
///   5. Short busy loop + completion print + `sys_exit(0)`
fn build_linux_hello() -> Vec<u8> {
    let banner = b"[Linux ELF64] Ring 3 @ 0x00400000\nABI: SysV (openat + write + exit)\nLoop CPU-bound SEM yield...\n";
    let done = b"IPC: '[Linux/ELF64]' -> TriOS::IpcBus\nDisk: gravou /disk/shared.log (TriFS)\nPreempcao PIT IRQ0 + CR3 OK!\n";
    let ipc_msg = b"[Linux/ELF64] ";
    let disk_path = b"/disk/shared.log\0";
    let disk_line = b"[Linux/ELF64] gravou via openat+write\n";

    let data_offset: u64 = 0x240;
    let banner_vaddr = LINUX_BASE + data_offset;
    let done_vaddr = banner_vaddr + banner.len() as u64;
    let ipc_vaddr = done_vaddr + done.len() as u64;
    let path_vaddr = ipc_vaddr + ipc_msg.len() as u64;
    let line_vaddr = path_vaddr + disk_path.len() as u64;

    let mut a = Asm::new();
    // 1. sys_getpid() + sys_write(1, banner)
    a.mov_imm64(Reg::Rax, 39);
    a.syscall();

    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, banner_vaddr);
    a.mov_imm64(Reg::Rdx, banner.len() as u64);
    a.syscall();

    // 2. CPU-bound busy loop (NO yield!)
    a.emit_busy_loop(PREEMPT_WORK_ITERS);

    // 3. Write "[Linux/ELF64] " to TriOS::IpcBus (fd=3)
    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 3);
    a.mov_imm64(Reg::Rsi, ipc_vaddr);
    a.mov_imm64(Reg::Rdx, ipc_msg.len() as u64);
    a.syscall();

    // 4. Open /disk/shared.log via sys_openat(AT_FDCWD=-100, path, O_WRONLY|O_CREAT|O_APPEND=0x441, 0644)
    a.mov_imm64(Reg::Rax, 257);
    a.mov_imm64(Reg::Rdi, (-100i64) as u64);
    a.mov_imm64(Reg::Rsi, path_vaddr);
    a.mov_imm64(Reg::Rdx, 0x0441);
    a.mov_imm64(Reg::R10, 0o644);
    a.syscall();

    a.mov_rr(Reg::R12, Reg::Rax);
    a.test_rr(Reg::R12, Reg::R12);
    let skip_disk = a.js_placeholder();

    // sys_write(fd=r12, disk_line, len)
    a.mov_imm64(Reg::Rax, 1);
    a.mov_rr(Reg::Rdi, Reg::R12);
    a.mov_imm64(Reg::Rsi, line_vaddr);
    a.mov_imm64(Reg::Rdx, disk_line.len() as u64);
    a.syscall();

    // sys_close(fd=r12)
    a.mov_imm64(Reg::Rax, 3);
    a.mov_rr(Reg::Rdi, Reg::R12);
    a.syscall();

    a.patch_rel32_here(skip_disk);

    // 5. Short post-work + completion message + exit
    a.emit_busy_loop(PREEMPT_WORK_ITERS / 2);

    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, done_vaddr);
    a.mov_imm64(Reg::Rdx, done.len() as u64);
    a.syscall();

    a.mov_imm64(Reg::Rax, 60);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(
        payload.len() <= data_offset as usize,
        "linux code {} > data_offset {}",
        payload.len(),
        data_offset
    );
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(banner);
    payload.extend_from_slice(done);
    payload.extend_from_slice(ipc_msg);
    payload.extend_from_slice(disk_path);
    payload.extend_from_slice(disk_line);

    elf64::build_executable(LINUX_BASE, 0, &payload)
}

/// Build `/bin/windows/hello.exe` (PE32+ x64 at canonical ImageBase `0x1_4000_0000`!):
///   1. `NtDisplayString` (UTF-16LE)
///   2. CPU-bound busy loop (NO yield!) -> real PIT IRQ0 preemption!
///   3. `NtWriteFile(Handle=3, "[WinNT/PE32+] ")` -> TriOS IPC Bus
///   4. `NtCreateFile(0x0055)` opening `\??\C:\disk\shared.log` (UTF-16LE OBJECT_ATTRIBUTES!) + `NtWriteFile` + `NtClose`!
///   5. Short busy loop + completion `NtDisplayString` + `NtTerminateProcess`
fn build_windows_hello() -> Vec<u8> {
    let text_rva: u32 = 0x1000;
    let rdata_rva: u32 = 0x2000;
    let rdata_vaddr = WINDOWS_BASE + rdata_rva as u64;

    let banner_str = "[Windows PE32+] Ring 3 @ 0x140000000\nABI: Win64 NT (NtCreateFile + UTF-16LE)\nLoop CPU-bound SEM yield...\n";
    let done_str = "IPC: '[WinNT/PE32+]' -> TriOS::IpcBus\nDisk: \\??\\C:\\disk\\shared.log (TriFS)\nPreempcao PIT IRQ0 + CR3 OK!\n";
    let nt_path_str = "\\??\\C:\\disk\\shared.log";
    let ipc_msg = b"[WinNT/PE32+] ";
    let disk_line = b"[WinNT/PE32+] gravou via NtCreateFile\n";

    let utf16_1: Vec<u16> = banner_str.encode_utf16().collect();
    let utf16_2: Vec<u16> = done_str.encode_utf16().collect();
    let utf16_path: Vec<u16> = nt_path_str.encode_utf16().collect();

    // .rdata layout (0x600 bytes):
    //   0x000: UNICODE_STRING #1 (banner)
    //   0x010: UNICODE_STRING #2 (done)
    //   0x020: UNICODE_STRING #3 (NT path `\??\C:\disk\shared.log`)
    //   0x030: OBJECT_ATTRIBUTES (48 bytes -> +16 points to UNICODE_STRING #3!)
    //   0x060: UTF-16LE #1 (banner)
    //   0x220: UTF-16LE #2 (done)
    //   0x3E0: UTF-16LE #3 (NT path)
    //   0x460: ASCII ipc_msg
    //   0x4A0: ASCII disk_line
    //   0x500: IO_STATUS_BLOCK (16B writable)
    //   0x520: HANDLE out slot (8B writable)
    let ustr1_vaddr = rdata_vaddr;
    let ustr2_vaddr = rdata_vaddr + 0x10;
    let ustr_path_vaddr = rdata_vaddr + 0x20;
    let oa_vaddr = rdata_vaddr + 0x30;
    let buf1_vaddr = rdata_vaddr + 0x60;
    let buf2_vaddr = rdata_vaddr + 0x220;
    let buf_path_vaddr = rdata_vaddr + 0x3E0;
    let ipc_vaddr = rdata_vaddr + 0x460;
    let disk_line_vaddr = rdata_vaddr + 0x4A0;
    let iosb_vaddr = rdata_vaddr + 0x500;
    let handle_out_vaddr = rdata_vaddr + 0x520;

    let mut rdata = vec![0u8; 0x600];

    let write_ustr = |buf: &mut [u8], off: usize, u16_len: usize, ptr: u64| {
        let blen = (u16_len * 2) as u16;
        buf[off..off + 2].copy_from_slice(&blen.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&blen.to_le_bytes());
        buf[off + 8..off + 16].copy_from_slice(&ptr.to_le_bytes());
    };
    write_ustr(&mut rdata, 0x00, utf16_1.len(), buf1_vaddr);
    write_ustr(&mut rdata, 0x10, utf16_2.len(), buf2_vaddr);
    write_ustr(&mut rdata, 0x20, utf16_path.len(), buf_path_vaddr);

    // OBJECT_ATTRIBUTES (length=48, object_name=&ustr_path at +16)
    rdata[0x30..0x34].copy_from_slice(&48u32.to_le_bytes());
    rdata[0x40..0x48].copy_from_slice(&ustr_path_vaddr.to_le_bytes());

    let write_utf16 = |buf: &mut [u8], mut off: usize, src: &[u16]| {
        for &ch in src {
            buf[off..off + 2].copy_from_slice(&ch.to_le_bytes());
            off += 2;
        }
        off
    };
    assert!(write_utf16(&mut rdata, 0x60, &utf16_1) <= 0x220);
    assert!(write_utf16(&mut rdata, 0x220, &utf16_2) <= 0x3E0);
    assert!(write_utf16(&mut rdata, 0x3E0, &utf16_path) <= 0x460);
    rdata[0x460..0x460 + ipc_msg.len()].copy_from_slice(ipc_msg);
    rdata[0x4A0..0x4A0 + disk_line.len()].copy_from_slice(disk_line);

    let mut a = Asm::new();
    a.sub_rsp_imm8(0x60);

    // 1. NtDisplayString(&ustr1)
    a.mov_imm64(Reg::Rcx, ustr1_vaddr);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rax, 0x00B2);
    a.syscall();

    // 2. CPU-bound busy loop (NO yield!)
    a.emit_busy_loop(PREEMPT_WORK_ITERS);

    // 3. NtWriteFile(Handle=3, ..., ipc_msg, len)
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

    // 4. NtCreateFile(0x0055): open/create `\??\C:\disk\shared.log` with FILE_APPEND_DATA (0x0004)
    //    r10=&handle_out, rdx=0x40000004, r8=&OBJECT_ATTRIBUTES, r9=&iosb, [rsp+0x40]=FILE_OPEN_IF(3)
    a.mov_imm64(Reg::Rax, 3);
    a.store_rsp_disp8(0x40, Reg::Rax);
    a.mov_imm64(Reg::Rcx, handle_out_vaddr);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rdx, 0x4000_0004);
    a.mov_imm64(Reg::R8, oa_vaddr);
    a.mov_imm64(Reg::R9, iosb_vaddr);
    a.mov_imm64(Reg::Rax, 0x0055);
    a.syscall();

    a.test_rr(Reg::Rax, Reg::Rax);
    let skip_nt_disk = a.jnz_placeholder();

    // Load returned HANDLE from [handle_out_vaddr] into r12, then call NtWriteFile + NtClose
    a.mov_imm64(Reg::Rax, handle_out_vaddr);
    a.load_deref(Reg::R12, Reg::Rax);

    a.mov_imm64(Reg::Rax, iosb_vaddr);
    a.store_rsp_disp8(0x28, Reg::Rax);
    a.mov_imm64(Reg::Rax, disk_line_vaddr);
    a.store_rsp_disp8(0x30, Reg::Rax);
    a.mov_imm64(Reg::Rax, disk_line.len() as u64);
    a.store_rsp_disp8(0x38, Reg::Rax);
    a.mov_imm64(Reg::Rax, 0);
    a.store_rsp_disp8(0x40, Reg::Rax);
    a.store_rsp_disp8(0x48, Reg::Rax);
    a.mov_rr(Reg::R10, Reg::R12);
    a.mov_imm64(Reg::Rdx, 0);
    a.mov_imm64(Reg::R8, 0);
    a.mov_imm64(Reg::R9, 0);
    a.mov_imm64(Reg::Rax, 0x0008);
    a.syscall();

    // NtClose(handle=r12): eax = 0x000F
    a.mov_rr(Reg::R10, Reg::R12);
    a.mov_imm64(Reg::Rax, 0x000F);
    a.syscall();

    a.patch_rel32_here(skip_nt_disk);

    // 5. Short busy loop + NtDisplayString(&ustr2) + NtTerminateProcess
    a.emit_busy_loop(PREEMPT_WORK_ITERS / 2);

    a.mov_imm64(Reg::Rcx, ustr2_vaddr);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rax, 0x00B2);
    a.syscall();

    a.mov_imm64(Reg::Rcx, u64::MAX);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rdx, 0);
    a.mov_imm64(Reg::Rax, 0x002C);
    a.syscall();

    let text = a.into_bytes();
    pe32plus::build_executable(WINDOWS_BASE, text_rva, 0, &text, rdata_rva, &rdata)
}

/// Build `/bin/macos/hello.macho` (Mach-O 64-bit at canonical `__TEXT` base `0x1_0000_0000`!):
///   1. Mach trap `task_self_trap()` + XNU BSD `getpid()` + `write(1, banner)`
///   2. Blocking XNU `BSD_read(3)` on IPC Bus -> wakes when Linux & Windows write!
///   3. Opens `/disk/shared.log` via XNU `BSD_open` (`0x0200_0005`), verifies persistent disk read via `BSD_read`!
///   4. Prints cross-personality IPC + TriFS verification + XNU `BSD_exit(0)`.
fn build_macos_hello() -> Vec<u8> {
    let banner = b"[macOS Mach-O] Ring 3 @ 0x100000000\nABI: XNU Mach Traps + BSD 0x2000000\nBloqueado em BSD_read(IPC Bus)...\n";
    let ipc_prefix = b"IPC Bus recebido dos outros mundos:\n  -> ";
    let nl = b"\n";
    let disk_path = b"/disk/shared.log\0";
    let disk_ok = b"Disk: /disk/shared.log lido via BSD_open!\n";

    let data_offset: u64 = 0x280;
    let banner_vaddr = MACOS_BASE + data_offset;
    let prefix_vaddr = banner_vaddr + banner.len() as u64;
    let nl_vaddr = prefix_vaddr + ipc_prefix.len() as u64;
    let path_vaddr = nl_vaddr + nl.len() as u64;
    let disk_ok_vaddr = path_vaddr + disk_path.len() as u64;

    let mut a = Asm::new();
    a.sub_rsp_imm8(0x70);

    // 1. Mach trap + BSD getpid + banner
    a.mov_imm64(Reg::Rax, 0x0100_001C);
    a.syscall();
    a.mov_imm64(Reg::Rax, 0x0200_0014);
    a.syscall();
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, banner_vaddr);
    a.mov_imm64(Reg::Rdx, banner.len() as u64);
    a.syscall();

    // 2. Blocking BSD_read(3, stack_buf, 96)
    a.mov_imm64(Reg::Rax, 0x0200_0003);
    a.mov_imm64(Reg::Rdi, 3);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_imm64(Reg::Rdx, 96);
    a.syscall();

    a.mov_rr(Reg::R12, Reg::Rax);
    a.test_rr(Reg::R12, Reg::R12);
    let skip_ipc = a.jle_placeholder();

    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, prefix_vaddr);
    a.mov_imm64(Reg::Rdx, ipc_prefix.len() as u64);
    a.syscall();

    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_rr(Reg::Rdx, Reg::R12);
    a.syscall();

    // Busy loop so both peers finish IPC + disk writes, then read #2
    a.emit_busy_loop(PREEMPT_WORK_ITERS);

    a.mov_imm64(Reg::Rax, 0x0200_0003);
    a.mov_imm64(Reg::Rdi, 3);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_imm64(Reg::Rdx, 96);
    a.syscall();

    a.mov_rr(Reg::R12, Reg::Rax);
    a.test_rr(Reg::R12, Reg::R12);
    let skip_ipc2 = a.jle_placeholder();

    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_rr(Reg::Rdx, Reg::R12);
    a.syscall();

    a.patch_rel32_here(skip_ipc2);

    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, nl_vaddr);
    a.mov_imm64(Reg::Rdx, 1);
    a.syscall();

    a.patch_rel32_here(skip_ipc);

    // 3. XNU BSD_open("/disk/shared.log", O_RDONLY=0) -> BSD_read -> BSD_close
    a.mov_imm64(Reg::Rax, 0x0200_0005);
    a.mov_imm64(Reg::Rdi, path_vaddr);
    a.mov_imm64(Reg::Rsi, 0);
    a.mov_imm64(Reg::Rdx, 0);
    a.syscall();

    a.mov_rr(Reg::R12, Reg::Rax);
    a.test_rr(Reg::R12, Reg::R12);
    let skip_disk = a.js_placeholder();

    a.mov_imm64(Reg::Rax, 0x0200_0003);
    a.mov_rr(Reg::Rdi, Reg::R12);
    a.lea_rsp_disp8(Reg::Rsi, 0);
    a.mov_imm64(Reg::Rdx, 96);
    a.syscall();

    a.mov_imm64(Reg::Rax, 0x0200_0006);
    a.mov_rr(Reg::Rdi, Reg::R12);
    a.syscall();

    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, disk_ok_vaddr);
    a.mov_imm64(Reg::Rdx, disk_ok.len() as u64);
    a.syscall();

    a.patch_rel32_here(skip_disk);

    // 4. XNU BSD_exit(0)
    a.mov_imm64(Reg::Rax, 0x0200_0001);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(
        payload.len() <= data_offset as usize,
        "macos code {} > data_offset {}",
        payload.len(),
        data_offset
    );
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(banner);
    payload.extend_from_slice(ipc_prefix);
    payload.extend_from_slice(nl);
    payload.extend_from_slice(disk_path);
    payload.extend_from_slice(disk_ok);

    macho64::build_executable(MACOS_BASE, 0, &payload)
}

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
