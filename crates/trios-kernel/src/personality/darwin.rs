//! macOS / Darwin (XNU) x86_64 OS Personality
//! Syscall class is encoded in bits 31..24 of `rax`:
//!   - Class 1 (0x0100_0000): Mach Traps (capabilities / ports)
//!   - Class 2 (0x0200_0000): XNU BSD Syscalls (POSIX layer)

use crate::arch::syscall::SyscallFrame;
use crate::core_os::{core_read, core_write, with_kernel};
use crate::kprintln;
use crate::personality::{user_slice, user_slice_mut};

const SYSCALL_CLASS_MACH: u64 = 1;
const SYSCALL_CLASS_UNIX: u64 = 2;

const MACH_REPLY_PORT: u64 = 26;
const MACH_TASK_SELF_TRAP: u64 = 28;

const BSD_EXIT: u64 = 1;
const BSD_READ: u64 = 3;
const BSD_WRITE: u64 = 4;
const BSD_GETPID: u64 = 20;

const EFAULT: u64 = (-14i64) as u64;
const EBADF: u64 = (-9i64) as u64;
const ENOSYS: u64 = (-78i64) as u64;

pub fn handle(frame: &mut SyscallFrame, trace: bool) -> bool {
    let class = (frame.rax >> 24) & 0xFF;
    let num = frame.rax & 0x00FF_FFFF;

    match (class, num) {
        (SYSCALL_CLASS_MACH, MACH_TASK_SELF_TRAP) => {
            let port_cap = with_kernel(|k| {
                let pid = k.current.as_ref().map(|p| p.pid).unwrap_or(0);
                0x100 + pid
            });
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] Mach trap #28  task_self_trap() -> MachPort({:#x})\x1b[0m",
                    port_cap
                );
            }
            frame.rax = port_cap;
            false
        }
        (SYSCALL_CLASS_MACH, MACH_REPLY_PORT) => {
            if trace {
                kprintln!("  \x1b[2m[ABI/Darwin ] Mach trap #26  mach_reply_port() -> MachPort(0x207)\x1b[0m");
            }
            frame.rax = 0x207;
            false
        }
        (SYSCALL_CLASS_UNIX, BSD_READ) => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                let src = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::ConsoleIn" };
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000003  read(fd={} <- {}, max={})\x1b[0m",
                    fd, src, len
                );
            }
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, len) }) else {
                frame.rax = EFAULT;
                return false;
            };
            frame.rax = match core_read(fd, dst) {
                Ok(n) => n as u64,
                Err(_) => EBADF,
            };
            false
        }
        (SYSCALL_CLASS_UNIX, BSD_WRITE) => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                crate::arch::serial::ensure_newline();
                let target = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000004  write(fd={} -> {}, len={})\x1b[0m",
                    fd, target, len
                );
            }
            let Some(data) = (unsafe { user_slice(buf_ptr, len) }) else {
                frame.rax = EFAULT;
                return false;
            };
            frame.rax = match core_write(fd, data) {
                Ok(n) => n as u64,
                Err(_) => EBADF,
            };
            false
        }
        (SYSCALL_CLASS_UNIX, BSD_GETPID) => {
            let pid = with_kernel(|k| k.current.as_ref().map(|p| p.pid).unwrap_or(0));
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000014  getpid() -> {}\x1b[0m",
                    pid
                );
            }
            frame.rax = pid;
            false
        }
        (SYSCALL_CLASS_UNIX, BSD_EXIT) => {
            let code = frame.rdi;
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Darwin ] BSD 0x2000001  exit(code={})\x1b[0m",
                    code
                );
            }
            frame.rax = code;
            true
        }
        _ => {
            if trace {
                kprintln!(
                    "  \x1b[33m[ABI/Darwin ] syscall {:#010x} (class={}, num={}) nao implementada\x1b[0m",
                    frame.rax, class, num
                );
            }
            frame.rax = ENOSYS;
            false
        }
    }
}
