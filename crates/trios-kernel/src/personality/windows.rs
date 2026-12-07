//! Windows NT x64 OS Personality
//! Native NT syscall ABI: eax=nr, r10=arg1 (from rcx), rdx=arg2, r8=arg3, r9=arg4,
//! stack args: [user_rsp+0x28]=arg5, [user_rsp+0x30]=arg6, [user_rsp+0x38]=arg7, ...

use crate::arch::serial;
use crate::core_os::{
    core_read, core_write, current_addr_space, with_kernel, CoreError, SyscallAction,
};
use crate::kprintln;
use crate::personality::{user_slice, user_slice_mut};

const NT_READ_FILE: u64 = 0x0006;
const NT_WRITE_FILE: u64 = 0x0008;
const NT_CLOSE: u64 = 0x000F;
const NT_ALLOCATE_VIRTUAL_MEMORY: u64 = 0x0018;
const NT_TERMINATE_PROCESS: u64 = 0x002C;
const NT_YIELD_EXECUTION: u64 = 0x0046;
const NT_DISPLAY_STRING: u64 = 0x00B2;

const STATUS_SUCCESS: u64 = 0x0000_0000;
const STATUS_NOT_IMPLEMENTED: u64 = 0xC000_0002;
const STATUS_ACCESS_VIOLATION: u64 = 0xC000_0005;
const STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
const STATUS_NO_MEMORY: u64 = 0xC000_0017;

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    _pad: u32,
    buffer: u64,
}

#[repr(C)]
struct IoStatusBlock {
    status: u64,
    information: u64,
}

unsafe fn read_user_u64(addr: u64) -> Option<u64> {
    let aspace = current_addr_space()?;
    if !aspace.validate_user_range(addr, 8, false) {
        return None;
    }
    Some(core::ptr::read_unaligned(addr as *const u64))
}

unsafe fn write_user_u64(addr: u64, val: u64) -> bool {
    let Some(aspace) = current_addr_space() else {
        return false;
    };
    if !aspace.validate_user_range(addr, 8, true) {
        return false;
    }
    core::ptr::write_unaligned(addr as *mut u64, val);
    true
}

pub fn handle(slot: usize, trace: bool) -> SyscallAction {
    let frame = with_kernel(|k| k.procs[slot].frame);
    let nr = frame.rax & 0xFFFF;
    let set_ret = |val: u64| {
        with_kernel(|k| k.procs[slot].frame.rax = val);
    };

    match nr {
        NT_DISPLAY_STRING => {
            let ustr_ptr = frame.r10;
            let Some(aspace) = current_addr_space() else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            if !aspace.validate_user_range(ustr_ptr, core::mem::size_of::<UnicodeString>(), false) {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            }
            let ustr = unsafe { core::ptr::read_unaligned(ustr_ptr as *const UnicodeString) };
            let byte_len = (ustr.length as usize).min(2048);
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x00B2 NtDisplayString(UNICODE_STRING len={}B UTF-16LE -> TriOS::Console)\x1b[0m",
                    byte_len
                );
            }
            let Some(utf16_bytes) = (unsafe { user_slice(ustr.buffer, byte_len) }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };

            let mut utf8_buf = [0u8; 256];
            let mut out_len = 0usize;
            for pair in utf16_bytes.chunks_exact(2) {
                let code_unit = u16::from_le_bytes([pair[0], pair[1]]);
                let ch = char::from_u32(code_unit as u32).unwrap_or('?');
                let mut tmp = [0u8; 4];
                let enc = ch.encode_utf8(&mut tmp).as_bytes();
                if out_len + enc.len() > utf8_buf.len() {
                    let _ = core_write(1, &utf8_buf[..out_len]);
                    out_len = 0;
                }
                utf8_buf[out_len..out_len + enc.len()].copy_from_slice(enc);
                out_len += enc.len();
            }
            if out_len > 0 {
                let _ = core_write(1, &utf8_buf[..out_len]);
            }
            set_ret(STATUS_SUCCESS);
            SyscallAction::Continue
        }
        NT_WRITE_FILE => {
            let handle = frame.r10;
            let rsp = frame.user_rsp;
            let (Some(iosb_ptr), Some(buf_ptr), Some(len_u64)) = (unsafe {
                (
                    read_user_u64(rsp + 0x28),
                    read_user_u64(rsp + 0x30),
                    read_user_u64(rsp + 0x38),
                )
            }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            let len = (len_u64 as usize).min(4096);
            if trace {
                serial::ensure_newline();
                let target = if handle == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x0008 NtWriteFile(Handle={} -> {}, len={}, IoStatus={:#x})\x1b[0m",
                    handle, target, len, iosb_ptr
                );
            }
            let Some(data) = (unsafe { user_slice(buf_ptr, len) }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            match core_write(handle, data) {
                Ok(written) => {
                    if iosb_ptr != 0 {
                        if let Some(aspace) = current_addr_space() {
                            if aspace.validate_user_range(
                                iosb_ptr,
                                core::mem::size_of::<IoStatusBlock>(),
                                true,
                            ) {
                                unsafe {
                                    core::ptr::write_unaligned(
                                        iosb_ptr as *mut IoStatusBlock,
                                        IoStatusBlock {
                                            status: STATUS_SUCCESS,
                                            information: written as u64,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    set_ret(STATUS_SUCCESS);
                }
                Err(_) => set_ret(STATUS_INVALID_HANDLE),
            }
            SyscallAction::Continue
        }
        NT_READ_FILE => {
            let handle = frame.r10;
            let rsp = frame.user_rsp;
            let (Some(iosb_ptr), Some(buf_ptr), Some(len_u64)) = (unsafe {
                (
                    read_user_u64(rsp + 0x28),
                    read_user_u64(rsp + 0x30),
                    read_user_u64(rsp + 0x38),
                )
            }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            let len = (len_u64 as usize).min(4096);
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, len) }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            match core_read(handle, dst, true) {
                Ok(n) => {
                    if iosb_ptr != 0 {
                        if let Some(aspace) = current_addr_space() {
                            if aspace.validate_user_range(
                                iosb_ptr,
                                core::mem::size_of::<IoStatusBlock>(),
                                true,
                            ) {
                                unsafe {
                                    core::ptr::write_unaligned(
                                        iosb_ptr as *mut IoStatusBlock,
                                        IoStatusBlock {
                                            status: STATUS_SUCCESS,
                                            information: n as u64,
                                        },
                                    );
                                }
                            }
                        }
                    }
                    set_ret(STATUS_SUCCESS);
                    SyscallAction::Continue
                }
                Err(CoreError::WouldBlock) => SyscallAction::BlockIpcRead {
                    handle,
                    buf_ptr,
                    max_len: len,
                    iosb_ptr,
                },
                Err(_) => {
                    set_ret(STATUS_INVALID_HANDLE);
                    SyscallAction::Continue
                }
            }
        }
        NT_ALLOCATE_VIRTUAL_MEMORY => {
            // Arg1(r10)=ProcessHandle, Arg2(rdx)=*mut BaseAddress, Arg3(r8)=ZeroBits, Arg4(r9)=*mut RegionSize
            let base_ptr = frame.rdx;
            let size_ptr = frame.r9;
            let (Some(req_base), Some(req_size)) = (unsafe {
                (read_user_u64(base_ptr), read_user_u64(size_ptr))
            }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            let alloc_len = (req_size as usize).clamp(4096, 1024 * 1024);
            let Some(mapped) = with_kernel(|k| k.procs[slot].alloc_anon_pages(req_base, alloc_len))
            else {
                set_ret(STATUS_NO_MEMORY);
                return SyscallAction::Continue;
            };
            let rounded = ((alloc_len + 4095) & !4095) as u64;
            unsafe {
                if !write_user_u64(base_ptr, mapped) || !write_user_u64(size_ptr, rounded) {
                    set_ret(STATUS_ACCESS_VIOLATION);
                    return SyscallAction::Continue;
                }
            }
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x0018 NtAllocateVirtualMemory(size={}B) -> {:#x}\x1b[0m",
                    rounded, mapped
                );
            }
            set_ret(STATUS_SUCCESS);
            SyscallAction::Continue
        }
        NT_YIELD_EXECUTION => {
            if trace {
                serial::ensure_newline();
                kprintln!("  \x1b[2m[ABI/WinNT  ] syscall 0x0046 NtYieldExecution() -> cedendo CPU\x1b[0m");
            }
            set_ret(STATUS_SUCCESS);
            SyscallAction::Yield
        }
        NT_CLOSE => {
            let ok = with_kernel(|k| k.procs[slot].close_handle(frame.r10));
            set_ret(if ok { STATUS_SUCCESS } else { STATUS_INVALID_HANDLE });
            SyscallAction::Continue
        }
        NT_TERMINATE_PROCESS => {
            let status = frame.rdx as i64;
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x002C NtTerminateProcess(Handle={:#x}, Status={:#x})\x1b[0m",
                    frame.r10, status
                );
            }
            SyscallAction::Exit(status)
        }
        _ => {
            if trace {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[33m[ABI/WinNT  ] syscall {:#06x} nao implementada -> STATUS_NOT_IMPLEMENTED\x1b[0m",
                    nr
                );
            }
            set_ret(STATUS_NOT_IMPLEMENTED);
            SyscallAction::Continue
        }
    }
}
