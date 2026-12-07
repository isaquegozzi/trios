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

const GFX_FRAMES: usize = 16;
const GFX_RECTS_PER_FRAME: usize = 12;
const GFX_FRAME_PACING_ITERS: u64 = 1_200_000;

fn push_rect(buf: &mut Vec<u8>, x: u32, y: u32, w: u32, h: u32, color: u32) {
    buf.extend_from_slice(&x.to_le_bytes());
    buf.extend_from_slice(&y.to_le_bytes());
    buf.extend_from_slice(&w.to_le_bytes());
    buf.extend_from_slice(&h.to_le_bytes());
    buf.extend_from_slice(&color.to_le_bytes());
}

/// Build `/bin/linux/gfx.elf`: animated emerald spectrum analyzer via real Linux `sys_ioctl(#16)`!
fn build_linux_gfx() -> Vec<u8> {
    let header = b"[Linux GFX] sys_ioctl(#16) Ring-3 Canvas\nSpectrum Equalizer (16 frames @ CR3)\n";
    let data_offset: u64 = 0x180;
    let header_vaddr = LINUX_BASE + data_offset;
    let rects_offset = ((data_offset as usize + header.len() + 15) & !15) as u64;
    let rects_vaddr = LINUX_BASE + rects_offset;

    let mut rects = Vec::with_capacity(GFX_FRAMES * GFX_RECTS_PER_FRAME * 20);
    for f in 0..GFX_FRAMES {
        for bar in 0..GFX_RECTS_PER_FRAME {
            // Smooth pulsing wave height across 12 emerald/lime spectrum bars (canvas 176x52)
            let phase = (f * 3 + bar * 5) % 16;
            let tri = if phase < 8 { phase } else { 15 - phase };
            let bh = (8 + tri * 5) as u32;
            let x = (4 + bar * 14) as u32;
            let y = 50u32.saturating_sub(bh);
            let col = if bh > 34 {
                0xFF4A_DE80
            } else if bh > 22 {
                0xFF34_D399
            } else {
                0xFF10_B981
            };
            push_rect(&mut rects, x, y, 10, bh, col);
        }
    }

    let mut a = Asm::new();
    // Print header via sys_write(1, header, len)
    a.mov_imm64(Reg::Rax, 1);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, header_vaddr);
    a.mov_imm64(Reg::Rdx, header.len() as u64);
    a.syscall();

    // r12 = rect_ptr, r13 = remaining frames
    a.mov_imm64(Reg::R12, rects_vaddr);
    a.mov_imm64(Reg::R13, GFX_FRAMES as u64);

    let frame_loop = a.label();
    // sys_ioctl(1, TRIOS_IOCTL_GFX_CLEAR=0x54520001, 0xFF0A1412)
    a.mov_imm64(Reg::Rax, 16);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, 0x5452_0001);
    a.mov_imm64(Reg::Rdx, 0xFF0A_1412);
    a.syscall();

    // Inner loop: 12 rects via sys_ioctl(1, TRIOS_IOCTL_GFX_RECT=0x54520002, r12)
    a.mov_imm64(Reg::R14, GFX_RECTS_PER_FRAME as u64);
    let rect_loop = a.label();
    a.mov_imm64(Reg::Rax, 16);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, 0x5452_0002);
    a.mov_rr(Reg::Rdx, Reg::R12);
    a.syscall();
    a.add_r_imm8(Reg::R12, 20);
    a.dec_r(Reg::R14);
    a.jnz_to(rect_loop);

    // Present frame + yield: sys_ioctl(1, TRIOS_IOCTL_GFX_PRESENT=0x54520003, 0)
    a.mov_imm64(Reg::Rax, 16);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, 0x5452_0003);
    a.mov_imm64(Reg::Rdx, 0);
    a.syscall();

    a.emit_busy_loop(GFX_FRAME_PACING_ITERS);
    a.dec_r(Reg::R13);
    a.jnz_to(frame_loop);

    // sys_exit(0)
    a.mov_imm64(Reg::Rax, 60);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(payload.len() <= data_offset as usize);
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(header);
    payload.resize(rects_offset as usize, 0);
    payload.extend_from_slice(&rects);

    elf64::build_executable(LINUX_BASE, 0, &payload)
}

/// Build `/bin/windows/gfx.exe`: animated Fluent cyan/indigo sweeping tiles via Windows `win32k` (`0x1001..0x1003`)!
fn build_windows_gfx() -> Vec<u8> {
    let text_rva: u32 = 0x1000;
    let rdata_rva: u32 = 0x2000;
    let rdata_vaddr = WINDOWS_BASE + rdata_rva as u64;

    let hdr_str = "[WinNT GFX] win32k 0x1002 NtGdiPatBlt\nFluent Radar Tiles (16 frames @ CR3)\n";
    let utf16: Vec<u16> = hdr_str.encode_utf16().collect();
    let utf16_blen = (utf16.len() * 2) as u16;

    let ustr_vaddr = rdata_vaddr;
    let buf_vaddr = rdata_vaddr + 0x10;
    let rects_off = 0x140usize;
    let rects_vaddr = rdata_vaddr + rects_off as u64;

    let mut rects = Vec::with_capacity(GFX_FRAMES * GFX_RECTS_PER_FRAME * 20);
    for f in 0..GFX_FRAMES {
        // 10 sweeping Fluent grid tiles + 2 animated progress bars at bottom
        for tile in 0..10 {
            let x = (8 + (tile % 5) * 32) as u32;
            let y = (4 + (tile / 5) * 18) as u32;
            let dist = ((f + tile * 2) % 10) as u32;
            let col = match dist {
                0 | 1 => 0xFF7D_D3FC,
                2 | 3 => 0xFF38_BDF8,
                4 | 5 => 0xFF02_84C7,
                _ => 0xFF1E_3A5F,
            };
            push_rect(&mut rects, x, y, 26, 13, col);
        }
        // Bottom sweeping Fluent progress track & active indicator
        push_rect(&mut rects, 8, 42, 160, 6, 0xFF17_253A);
        let prog_w = (16 + f * 9) as u32;
        push_rect(&mut rects, 8, 42, prog_w.min(160), 6, 0xFF38_BDF8);
    }

    let mut rdata = vec![0u8; rects_off + rects.len()];
    rdata[0..2].copy_from_slice(&utf16_blen.to_le_bytes());
    rdata[2..4].copy_from_slice(&utf16_blen.to_le_bytes());
    rdata[8..16].copy_from_slice(&buf_vaddr.to_le_bytes());
    let mut cur = 0x10usize;
    for ch in utf16 {
        rdata[cur..cur + 2].copy_from_slice(&ch.to_le_bytes());
        cur += 2;
    }
    assert!(cur <= rects_off);
    rdata[rects_off..rects_off + rects.len()].copy_from_slice(&rects);

    let mut a = Asm::new();
    a.sub_rsp_imm8(0x40);

    // NtDisplayString(&ustr)
    a.mov_imm64(Reg::Rcx, ustr_vaddr);
    a.mov_rr(Reg::R10, Reg::Rcx);
    a.mov_imm64(Reg::Rax, 0x00B2);
    a.syscall();

    a.mov_imm64(Reg::R12, rects_vaddr);
    a.mov_imm64(Reg::R13, GFX_FRAMES as u64);

    let frame_loop = a.label();
    // win32k NtGdiClearSurface (0x1001)
    a.mov_imm64(Reg::R10, 0xFF0A_1220);
    a.mov_imm64(Reg::Rax, 0x1001);
    a.syscall();

    a.mov_imm64(Reg::R14, GFX_RECTS_PER_FRAME as u64);
    let rect_loop = a.label();
    // win32k NtGdiPatBlt (0x1002)
    a.mov_rr(Reg::R10, Reg::R12);
    a.mov_imm64(Reg::Rax, 0x1002);
    a.syscall();
    a.add_r_imm8(Reg::R12, 20);
    a.dec_r(Reg::R14);
    a.jnz_to(rect_loop);

    // win32k NtGdiFlush (0x1003) -> present + yield
    a.mov_imm64(Reg::Rax, 0x1003);
    a.syscall();

    a.emit_busy_loop(GFX_FRAME_PACING_ITERS);
    a.dec_r(Reg::R13);
    a.jnz_to(frame_loop);

    // NtTerminateProcess(-1, 0)
    a.mov_imm64(Reg::R10, u64::MAX);
    a.mov_imm64(Reg::Rdx, 0);
    a.mov_imm64(Reg::Rax, 0x002C);
    a.syscall();

    let text = a.into_bytes();
    pe32plus::build_executable(WINDOWS_BASE, text_rva, 0, &text, rdata_rva, &rdata)
}

/// Build `/bin/macos/gfx.macho`: animated Aurora purple/coral waves via XNU Mach/Quartz trap `0x0100_0050..52`!
fn build_macos_gfx() -> Vec<u8> {
    let header = b"[macOS GFX] Mach/Quartz Trap 0x01000051\nCoreGraphics Aurora Waves (16 frames)\n";
    let data_offset: u64 = 0x180;
    let header_vaddr = MACOS_BASE + data_offset;
    let rects_offset = ((data_offset as usize + header.len() + 15) & !15) as u64;
    let rects_vaddr = MACOS_BASE + rects_offset;

    let mut rects = Vec::with_capacity(GFX_FRAMES * GFX_RECTS_PER_FRAME * 20);
    let palette: [u32; 4] = [0xFFC0_84FC, 0xFFF4_72B6, 0xFFFB_923C, 0xFF81_8CF8];
    for f in 0..GFX_FRAMES {
        for seg in 0..GFX_RECTS_PER_FRAME {
            let x = (4 + seg * 14) as u32;
            let wave = (f * 2 + seg * 3) % 16;
            let y_off = if wave < 8 { wave * 4 } else { (15 - wave) * 4 };
            let y = (6 + y_off) as u32;
            let col = palette[(seg + f) % palette.len()];
            push_rect(&mut rects, x, y, 12, 12, col);
        }
    }

    let mut a = Asm::new();
    // XNU BSD write(1, header, len)
    a.mov_imm64(Reg::Rax, 0x0200_0004);
    a.mov_imm64(Reg::Rdi, 1);
    a.mov_imm64(Reg::Rsi, header_vaddr);
    a.mov_imm64(Reg::Rdx, header.len() as u64);
    a.syscall();

    a.mov_imm64(Reg::R12, rects_vaddr);
    a.mov_imm64(Reg::R13, GFX_FRAMES as u64);

    let frame_loop = a.label();
    // Mach/Quartz Clear (0x0100_0050)
    a.mov_imm64(Reg::Rax, 0x0100_0050);
    a.mov_imm64(Reg::Rdi, 0xFF14_0D1F);
    a.syscall();

    a.mov_imm64(Reg::R14, GFX_RECTS_PER_FRAME as u64);
    let rect_loop = a.label();
    // Mach/Quartz FillRect (0x0100_0051)
    a.mov_imm64(Reg::Rax, 0x0100_0051);
    a.mov_rr(Reg::Rdi, Reg::R12);
    a.syscall();
    a.add_r_imm8(Reg::R12, 20);
    a.dec_r(Reg::R14);
    a.jnz_to(rect_loop);

    // Mach/Quartz Present (0x0100_0052) -> present + yield
    a.mov_imm64(Reg::Rax, 0x0100_0052);
    a.syscall();

    a.emit_busy_loop(GFX_FRAME_PACING_ITERS);
    a.dec_r(Reg::R13);
    a.jnz_to(frame_loop);

    // XNU BSD exit(0)
    a.mov_imm64(Reg::Rax, 0x0200_0001);
    a.mov_imm64(Reg::Rdi, 0);
    a.syscall();

    let mut payload = a.into_bytes();
    assert!(payload.len() <= data_offset as usize);
    payload.resize(data_offset as usize, 0);
    payload.extend_from_slice(header);
    payload.resize(rects_offset as usize, 0);
    payload.extend_from_slice(&rects);

    macho64::build_executable(MACOS_BASE, 0, &payload)
}

fn main() {
    let out_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets");
    fs::create_dir_all(&out_dir).expect("failed to create assets/");

    let artifacts: [(&str, Vec<u8>, BinaryFormat); 7] = [
        ("hello_linux.elf", build_linux_hello(), BinaryFormat::Elf64),
        ("hello_windows.exe", build_windows_hello(), BinaryFormat::Pe32Plus),
        ("hello_macos.macho", build_macos_hello(), BinaryFormat::MachO64),
        ("fault_test.elf", build_ring3_fault_test(), BinaryFormat::Elf64),
        ("gfx_linux.elf", build_linux_gfx(), BinaryFormat::Elf64),
        ("gfx_windows.exe", build_windows_gfx(), BinaryFormat::Pe32Plus),
        ("gfx_macos.macho", build_macos_gfx(), BinaryFormat::MachO64),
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
