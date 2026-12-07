//! Windows NT x64 OS Personality
//! Native NT syscall ABI: eax=nr, r10=arg1 (moved from rcx by ntdll), rdx=arg2, r8=arg3, r9=arg4,
//! stack args: [user_rsp+0x28]=arg5, [user_rsp+0x30]=arg6, [user_rsp+0x38]=arg7, ...

use crate::arch::paging;
use crate::arch::syscall::SyscallFrame;
use crate::core_os::{core_read, core_write};
use crate::kprintln;
use crate::personality::{user_slice, user_slice_mut};

const NT_READ_FILE: u64 = 0x0006;
const NT_WRITE_FILE: u64 = 0x0008;
const NT_TERMINATE_PROCESS: u64 = 0x002C;
const NT_DISPLAY_STRING: u64 = 0x00B2;

const STATUS_SUCCESS: u64 = 0x0000_0000;
const STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
const STATUS_ACCESS_VIOLATION: u64 = 0xC000_0005;
const STATUS_NOT_IMPLEMENTED: u64 = 0xC000_0002;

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
    if !paging::validate_user_range(addr, 8) {
        return None;
    }
    Some(core::ptr::read_unaligned(addr as *const u64))
}

pub fn handle(frame: &mut SyscallFrame, trace: bool) -> bool {
    let nr = frame.rax & 0xFFFF;
    match nr {
        NT_DISPLAY_STRING => {
            let ustr_ptr = frame.r10;
            if !paging::validate_user_range(ustr_ptr, core::mem::size_of::<UnicodeString>()) {
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            }
            let ustr = unsafe { core::ptr::read_unaligned(ustr_ptr as *const UnicodeString) };
            let byte_len = (ustr.length as usize).min(2048);
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x00B2 NtDisplayString(UNICODE_STRING len={}B UTF-16LE -> TriOS::Console)\x1b[0m",
                    byte_len
                );
            }
            let Some(utf16_bytes) = (unsafe { user_slice(ustr.buffer, byte_len) }) else {
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            };

            // Transcode UTF-16LE -> UTF-8 on stack in chunks and route through unified core_write(1)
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
            frame.rax = STATUS_SUCCESS;
            false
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
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            };
            let len = (len_u64 as usize).min(4096);
            if trace {
                let target = if handle == 3 { "TriOS::IpcBus" } else { "TriOS::Console" };
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x0008 NtWriteFile(Handle={} -> {}, len={}, IoStatus={:#x})\x1b[0m",
                    handle, target, len, iosb_ptr
                );
            }
            let Some(data) = (unsafe { user_slice(buf_ptr, len) }) else {
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            };
            match core_write(handle, data) {
                Ok(written) => {
                    if iosb_ptr != 0
                        && paging::validate_user_range(
                            iosb_ptr,
                            core::mem::size_of::<IoStatusBlock>(),
                        )
                    {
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
                    frame.rax = STATUS_SUCCESS;
                }
                Err(_) => frame.rax = STATUS_INVALID_HANDLE,
            }
            false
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
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            };
            let len = (len_u64 as usize).min(4096);
            let Some(dst) = (unsafe { user_slice_mut(buf_ptr, len) }) else {
                frame.rax = STATUS_ACCESS_VIOLATION;
                return false;
            };
            match core_read(handle, dst) {
                Ok(n) => {
                    if iosb_ptr != 0
                        && paging::validate_user_range(
                            iosb_ptr,
                            core::mem::size_of::<IoStatusBlock>(),
                        )
                    {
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
                    frame.rax = STATUS_SUCCESS;
                }
                Err(_) => frame.rax = STATUS_INVALID_HANDLE,
            }
            false
        }
        NT_TERMINATE_PROCESS => {
            let status = frame.rdx;
            if trace {
                kprintln!(
                    "  \x1b[2m[ABI/WinNT  ] syscall 0x002C NtTerminateProcess(Handle={:#x}, Status={:#x})\x1b[0m",
                    frame.r10, status
                );
            }
            frame.rax = status;
            true
        }
        _ => {
            if trace {
                kprintln!(
                    "  \x1b[33m[ABI/WinNT  ] syscall {:#06x} nao implementada -> STATUS_NOT_IMPLEMENTED\x1b[0m",
                    nr
                );
            }
            frame.rax = STATUS_NOT_IMPLEMENTED;
            false
        }
    }
}
