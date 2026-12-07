//! macOS / Darwin (XNU) x86_64 OS Personality
//! Syscall class is encoded in bits 31..24 of `rax`:
//!   - Class 1 (0x0100_0000): Mach Traps (capabilities / ports / thread switch)
//!   - Class 2 (0x0200_0000): XNU BSD Syscalls

use crate::arch::serial;
use crate::core_os::{
    compositor, core_open_file, core_read, core_write, with_kernel, CoreError, PersonalityKind,
    SyscallAction,
};
use crate::kprintln;
use crate::personality::{read_user_cstr, user_slice, user_slice_mut};

const SYSCALL_CLASS_MACH: u64 = 1;
const SYSCALL_CLASS_UNIX: u64 = 2;

const MACH_REPLY_PORT: u64 = 26;
const MACH_TASK_SELF_TRAP: u64 = 28;
const MACH_SWTCH_PRI: u64 = 59;
// Quartz / CoreGraphics Mach traps on TriOS Darwin personality
const MACH_QUARTZ_CLEAR: u64 = 0x50;
const MACH_QUARTZ_RECT: u64 = 0x51;
const MACH_QUARTZ_PRESENT: u64 = 0x52;

const BSD_EXIT: u64 = 1;
const BSD_READ: u64 = 3;
const BSD_WRITE: u64 = 4;
const BSD_OPEN: u64 = 5;
const BSD_CLOSE: u64 = 6;
const BSD_GETPID: u64 = 20;
const BSD_MMAP: u64 = 197;

const ENOENT: u64 = (-2i64) as u64;
const EBADF: u64 = (-9i64) as u64;
const ENOMEM: u64 = (-12i64) as u64;
const EFAULT: u64 = (-14i64) as u64;
const ENOSYS: u64 = (-78i64) as u64;

pub fn handle(slot: usize, trace: bool) -> SyscallAction {
    let frame = with_kernel(|k| k.procs[slot].frame);
    let class = (frame.rax >> 24) & 0xFF;
    let num = frame.rax & 0x00FF_FFFF;

    let set_ret = |val: u64| {
        with_kernel(|k| k.procs[slot].frame.rax = val);
    };

    match (class, num) {
        (SYSCALL_CLASS_MACH, MACH_TASK_SELF_TRAP) => {
            let port_cap = with_kernel(|k| 0x100 + k.procs[slot].pid);
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] Mach trap #28  task_self_trap() -> MachPort({:#x})\x1b[0m",
                    port_cap
                );
            }
            set_ret(port_cap);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_MACH, MACH_REPLY_PORT) => {
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Darwin ] Mach trap #26  mach_reply_port() -> MachPort(0x207)\x1b[0m");
            }
            set_ret(0x207);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_MACH, MACH_SWTCH_PRI) => {
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Darwin ] Mach trap #59  swtch_pri() -> cedendo CPU\x1b[0m");
            }
            set_ret(0);
            SyscallAction::Yield
        }
        (SYSCALL_CLASS_MACH, MACH_QUARTZ_CLEAR) => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            compositor::gfx_clear(PersonalityKind::Darwin, pid, frame.rdi as u32);
            set_ret(0);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_MACH, MACH_QUARTZ_RECT) => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            let Some(raw) = (unsafe { user_slice(frame.rdi, 20) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let x = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            let y = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let w = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let h = u32::from_le_bytes(raw[12..16].try_into().unwrap());
            let col = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            compositor::gfx_fill_rect(PersonalityKind::Darwin, pid, x, y, w, h, col);
            set_ret(0);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_MACH, MACH_QUARTZ_PRESENT) => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            compositor::gfx_present(PersonalityKind::Darwin, pid);
            set_ret(0);
            SyscallAction::Yield
        }
        (SYSCALL_CLASS_UNIX, BSD_READ) => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                serial::ensure_newline();
                let src = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::VFS/In" };
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000003  read(fd={} <- {}, max={})\x1b[0m",
                    fd, src, len
                );
            }
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, len) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            match core_read(fd, dst, true) {
                Ok(n) => {
                    set_ret(n as u64);
                    SyscallAction::Continue
                }
                Err(CoreError::WouldBlock) => SyscallAction::BlockIpcRead {
                    handle: fd,
                    buf_ptr,
                    max_len: len,
                    iosb_ptr: 0,
                },
                Err(_) => {
                    set_ret(EBADF);
                    SyscallAction::Continue
                }
            }
        }
        (SYSCALL_CLASS_UNIX, BSD_WRITE) => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                serial::ensure_newline();
                let target = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000004  write(fd={} -> {}, len={})\x1b[0m",
                    fd, target, len
                );
            }
            let Some(data) = (unsafe { user_slice(buf_ptr, len) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let res = match core_write(fd, data) {
                Ok(n) => n as u64,
                Err(_) => EBADF,
            };
            set_ret(res);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_UNIX, BSD_OPEN) => {
            let mut path_buf = [0u8; 128];
            let Some(path) = (unsafe { read_user_cstr(frame.rdi, &mut path_buf) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let flags = frame.rsi;
            // Darwin/macOS open() flags: O_APPEND=0x0008, O_CREAT=0x0200, O_TRUNC=0x0400
            let create = (flags & 0x0200) != 0;
            let trunc = (flags & 0x0400) != 0;
            let append = (flags & 0x0008) != 0;
            let res = match core_open_file(path, create, trunc, append) {
                Ok(fd) => fd,
                Err(CoreError::NotFound) => ENOENT,
                Err(_) => ENOMEM,
            };
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000005  open(\"{}\", flags={:#x}) -> fd={}\x1b[0m",
                    path, flags, res as i64
                );
            }
            set_ret(res);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_UNIX, BSD_CLOSE) => {
            let ok = with_kernel(|k| k.procs[slot].close_handle(frame.rdi));
            set_ret(if ok { 0 } else { EBADF });
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_UNIX, BSD_GETPID) => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Darwin ] BSD 0x2000014  getpid() -> {}\x1b[0m", pid);
            }
            set_ret(pid);
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_UNIX, BSD_MMAP) => {
            let len = (frame.rsi as usize).min(1024 * 1024);
            let mapped = with_kernel(|k| k.procs[slot].alloc_anon_pages(frame.rdi, len));
            set_ret(mapped.unwrap_or(ENOMEM));
            SyscallAction::Continue
        }
        (SYSCALL_CLASS_UNIX, BSD_EXIT) => {
            let code = frame.rdi as i64;
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000001  exit(code={})\x1b[0m",
                    code
                );
            }
            SyscallAction::Exit(code)
        }
        _ => {
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[33m[ABI/Darwin ] syscall {:#010x} (class={}, num={}) nao implementada\x1b[0m",
                    frame.rax, class, num
                );
            }
            set_ret(ENOSYS);
            SyscallAction::Continue
        }
    }
}
