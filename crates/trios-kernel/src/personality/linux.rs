//! Linux x86_64 OS Personality (System V ABI: rax=nr, args: rdi, rsi, rdx, r10, r8, r9).

use crate::arch::{serial, syscall};
use crate::core_os::{
    compositor, core_open_file, core_read, core_write, disk, with_kernel, CoreError,
    PersonalityKind, SyscallAction,
};
use crate::kprintln;
use crate::personality::{read_user_cstr, user_slice, user_slice_mut};

const SYS_READ: u64 = 0;
const SYS_WRITE: u64 = 1;
const SYS_OPEN: u64 = 2;
const SYS_CLOSE: u64 = 3;
const SYS_MMAP: u64 = 9;
const SYS_MUNMAP: u64 = 11;
const SYS_BRK: u64 = 12;
const SYS_IOCTL: u64 = 16;
const SYS_WRITEV: u64 = 20;

const TRIOS_IOCTL_GFX_CLEAR: u64 = 0x5452_0001;
const TRIOS_IOCTL_GFX_RECT: u64 = 0x5452_0002;
const TRIOS_IOCTL_GFX_PRESENT: u64 = 0x5452_0003;
const SYS_SCHED_YIELD: u64 = 24;
const SYS_GETPID: u64 = 39;
const SYS_EXIT: u64 = 60;
const SYS_UNAME: u64 = 63;
const SYS_ARCH_PRCTL: u64 = 158;
const SYS_CLOCK_GETTIME: u64 = 228;
const SYS_EXIT_GROUP: u64 = 231;
const SYS_OPENAT: u64 = 257;
const SYS_UNLINKAT: u64 = 263;
const SYS_GETRANDOM: u64 = 318;

const LINUX_O_CREAT: u64 = 0x0040;
const LINUX_O_TRUNC: u64 = 0x0200;
const LINUX_O_APPEND: u64 = 0x0400;

const ARCH_SET_FS: u64 = 0x1002;

const ENOENT: u64 = (-2i64) as u64;
const EBADF: u64 = (-9i64) as u64;
const ENOMEM: u64 = (-12i64) as u64;
const EFAULT: u64 = (-14i64) as u64;
const EINVAL: u64 = (-22i64) as u64;
const ENOSYS: u64 = (-38i64) as u64;

#[repr(C)]
struct IoVec {
    iov_base: u64,
    iov_len: u64,
}

#[repr(C)]
struct UtsName {
    sysname: [u8; 65],
    nodename: [u8; 65],
    release: [u8; 65],
    version: [u8; 65],
    machine: [u8; 65],
    domainname: [u8; 65],
}

fn copy_cstr_field(dst: &mut [u8; 65], s: &str) {
    dst.fill(0);
    let b = s.as_bytes();
    let n = b.len().min(64);
    dst[..n].copy_from_slice(&b[..n]);
}

#[inline]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

pub fn handle(slot: usize, trace: bool) -> SyscallAction {
    let frame = with_kernel(|k| k.procs[slot].frame);
    let nr = frame.rax;

    let set_ret = |val: u64| {
        with_kernel(|k| k.procs[slot].frame.rax = val);
    };

    match nr {
        SYS_READ => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #0   sys_read(fd={}, buf={:#x}, len={})\x1b[0m",
                    fd, buf_ptr, len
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
        SYS_WRITE => {
            let fd = frame.rdi;
            let buf_ptr = frame.rsi;
            let len = (frame.rdx as usize).min(4096);
            if trace {
                serial::ensure_newline();
                let target = if fd == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #1   sys_write(fd={} -> {}, len={})\x1b[0m",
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
        SYS_IOCTL => {
            let req = frame.rsi;
            let arg = frame.rdx;
            let pid = with_kernel(|k| k.procs[slot].pid);
            match req {
                TRIOS_IOCTL_GFX_CLEAR => {
                    compositor::gfx_clear(PersonalityKind::Linux, pid, arg as u32);
                    set_ret(0);
                }
                TRIOS_IOCTL_GFX_RECT => {
                    let Some(raw) = (unsafe { user_slice(arg, 20) }) else {
                        set_ret(EFAULT);
                        return SyscallAction::Continue;
                    };
                    let x = u32::from_le_bytes(raw[0..4].try_into().unwrap());
                    let y = u32::from_le_bytes(raw[4..8].try_into().unwrap());
                    let w = u32::from_le_bytes(raw[8..12].try_into().unwrap());
                    let h = u32::from_le_bytes(raw[12..16].try_into().unwrap());
                    let col = u32::from_le_bytes(raw[16..20].try_into().unwrap());
                    compositor::gfx_fill_rect(PersonalityKind::Linux, pid, x, y, w, h, col);
                    set_ret(0);
                }
                TRIOS_IOCTL_GFX_PRESENT => {
                    compositor::gfx_present(PersonalityKind::Linux, pid);
                    set_ret(0);
                    return SyscallAction::Yield;
                }
                _ => set_ret(EINVAL),
            }
            SyscallAction::Continue
        }
        SYS_WRITEV => {
            let fd = frame.rdi;
            let iov_ptr = frame.rsi;
            let iovcnt = (frame.rdx as usize).min(32);
            let Some(raw) = (unsafe { user_slice(iov_ptr, iovcnt * core::mem::size_of::<IoVec>()) })
            else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let mut total = 0usize;
            for i in 0..iovcnt {
                let off = i * core::mem::size_of::<IoVec>();
                let iov = unsafe { core::ptr::read_unaligned(raw.as_ptr().add(off) as *const IoVec) };
                if iov.iov_len == 0 {
                    continue;
                }
                let Some(chunk) = (unsafe { user_slice(iov.iov_base, (iov.iov_len as usize).min(4096)) })
                else {
                    set_ret(EFAULT);
                    return SyscallAction::Continue;
                };
                match core_write(fd, chunk) {
                    Ok(n) => total += n,
                    Err(_) => {
                        set_ret(EBADF);
                        return SyscallAction::Continue;
                    }
                }
            }
            set_ret(total as u64);
            SyscallAction::Continue
        }
        SYS_OPEN | SYS_OPENAT => {
            let (path_ptr, flags) = if nr == SYS_OPEN {
                (frame.rdi, frame.rsi)
            } else {
                (frame.rsi, frame.rdx)
            };
            let mut path_buf = [0u8; 128];
            let Some(path) = (unsafe { read_user_cstr(path_ptr, &mut path_buf) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let create = (flags & LINUX_O_CREAT) != 0;
            let trunc = (flags & LINUX_O_TRUNC) != 0;
            let append = (flags & LINUX_O_APPEND) != 0;
            let res = match core_open_file(path, create, trunc, append) {
                Ok(fd) => fd,
                Err(CoreError::NotFound) => ENOENT,
                Err(_) => ENOMEM,
            };
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #{:<3} sys_open(\"{}\", flags={:#x}) -> {}\x1b[0m",
                    nr, path, flags, res as i64
                );
            }
            set_ret(res);
            SyscallAction::Continue
        }
        SYS_UNLINKAT => {
            let mut path_buf = [0u8; 128];
            let Some(path) = (unsafe { read_user_cstr(frame.rsi, &mut path_buf) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let ok = disk::normalize_disk_path(path)
                .map(disk::delete_file)
                .unwrap_or(false);
            set_ret(if ok { 0 } else { ENOENT });
            SyscallAction::Continue
        }
        SYS_CLOSE => {
            let fd = frame.rdi;
            let ok = with_kernel(|k| k.procs[slot].close_handle(fd));
            set_ret(if ok { 0 } else { EBADF });
            SyscallAction::Continue
        }
        SYS_BRK => {
            let req = frame.rdi;
            let cur = with_kernel(|k| k.procs[slot].set_brk(req));
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #12  sys_brk(req={:#x}) -> {:#x}\x1b[0m",
                    req, cur
                );
            }
            set_ret(cur);
            SyscallAction::Continue
        }
        SYS_MMAP => {
            let addr = frame.rdi;
            let len = (frame.rsi as usize).min(1024 * 1024);
            let mapped = with_kernel(|k| k.procs[slot].alloc_anon_pages(addr, len));
            let res = mapped.unwrap_or(ENOMEM);
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #9   sys_mmap(len={}) -> {:#x}\x1b[0m",
                    len, res
                );
            }
            set_ret(res);
            SyscallAction::Continue
        }
        SYS_MUNMAP => {
            set_ret(0);
            SyscallAction::Continue
        }
        SYS_SCHED_YIELD => {
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Linux  ] syscall #24  sys_sched_yield() -> cedendo CPU\x1b[0m");
            }
            set_ret(0);
            SyscallAction::Yield
        }
        SYS_GETPID => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Linux  ] syscall #39  sys_getpid() -> {}\x1b[0m", pid);
            }
            set_ret(pid);
            SyscallAction::Continue
        }
        SYS_UNAME => {
            let buf_ptr = frame.rdi;
            let sz = core::mem::size_of::<UtsName>();
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, sz) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let mut uts = UtsName {
                sysname: [0; 65],
                nodename: [0; 65],
                release: [0; 65],
                version: [0; 65],
                machine: [0; 65],
                domainname: [0; 65],
            };
            copy_cstr_field(&mut uts.sysname, "TriOS");
            copy_cstr_field(&mut uts.nodename, "trios-microkernel");
            copy_cstr_field(&mut uts.release, "0.6.0-polyglot");
            copy_cstr_field(&mut uts.version, "#1 Bare-Metal Rust (Linux+WinNT+Darwin)");
            copy_cstr_field(&mut uts.machine, "x86_64");
            copy_cstr_field(&mut uts.domainname, "(none)");
            unsafe {
                core::ptr::write_unaligned(dst.as_mut_ptr() as *mut UtsName, uts);
            }
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/Linux  ] syscall #63  sys_uname() -> TriOS 0.6.0-polyglot x86_64\x1b[0m");
            }
            set_ret(0);
            SyscallAction::Continue
        }
        SYS_ARCH_PRCTL => {
            let code = frame.rdi;
            let addr = frame.rsi;
            if code == ARCH_SET_FS {
                with_kernel(|k| k.procs[slot].fs_base = addr);
                syscall::set_fs_base(addr);
                set_ret(0);
            } else {
                set_ret(EINVAL);
            }
            SyscallAction::Continue
        }
        SYS_CLOCK_GETTIME => {
            let tp_ptr = frame.rsi;
            let Some(dst) = (unsafe { user_slice_mut(tp_ptr, 16) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let tsc = rdtsc();
            let sec = tsc / 3_000_000_000;
            let nsec = (tsc % 3_000_000_000) / 3;
            dst[0..8].copy_from_slice(&sec.to_le_bytes());
            dst[8..16].copy_from_slice(&nsec.to_le_bytes());
            set_ret(0);
            SyscallAction::Continue
        }
        SYS_GETRANDOM => {
            let buf_ptr = frame.rdi;
            let len = (frame.rsi as usize).min(256);
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, len) }) else {
                set_ret(EFAULT);
                return SyscallAction::Continue;
            };
            let mut x = rdtsc() ^ 0x9E37_79B9_7F4A_7C15;
            for b in dst.iter_mut() {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                *b = (x & 0xFF) as u8;
            }
            set_ret(len as u64);
            SyscallAction::Continue
        }
        SYS_EXIT | SYS_EXIT_GROUP => {
            let code = frame.rdi as i64;
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/Linux  ] syscall #{}  sys_exit(code={})\x1b[0m",
                    nr, code
                );
            }
            SyscallAction::Exit(code)
        }
        _ => {
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[33m[ABI/Linux  ] syscall #{} nao implementada -> -ENOSYS\x1b[0m",
                    nr
                );
            }
            set_ret(ENOSYS);
            SyscallAction::Continue
        }
    }
}
