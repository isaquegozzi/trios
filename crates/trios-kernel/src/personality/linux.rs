//! Linux x86_64 OS Personality (System V ABI: rax=nr, args: rdi, rsi, rdx, r10, r8, r9).

use crate::arch::syscall::SyscallFrame;
use crate::core_os::{core_read, core_write, with_kernel};
use crate::kprintln;
use crate::personality::{user_slice, user_slice_mut};

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_EXIT_GROUP: u64 = 231;

const EFAULT: u64 = (-14i64) as u64;
const EBADF: u64 = (-9i64) as u64;
const ENOSYS: u64 = (-38i64) as u64;

pub fn handle(frame: &mut SyscallFrame, trace: bool) -> bool {
    let nr = frame.rax;
    match nr {
        SYS_READ => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #0   sys_read(fd={}, buf={:#x}, len={})\x1b[0m",
                    fd, buf_ptr, len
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
        SYS_WRITE => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                let target = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #1   sys_write(fd={} -> {}, len={})\x1b[0m",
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
        SYS_GETPID => {
            let pid = with_kernel(|k| k.current.as_ref().map(|p| p.pid).unwrap_or(0));
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #39  sys_getpid() -> {}\x1b[0m",
                    pid
                );
            }
            frame.rax = pid;
            false
        }
        SYS_EXIT | SYS_EXIT_GROUP => {
            let code = frame.rdi;
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #{}  sys_exit(code={})\x1b[0m",
                    nr, code
                );
            }
            frame.rax = code;
            true
        }
        _ => {
            if trace {
                kprintln!(
                    "  \x1b[33m[ABI/Linux  ] syscall #{} nao implementada -> -ENOSYS\x1b[0m",
                    nr
                );
            }
            frame.rax = ENOSYS;
            false
        }
    }
}
