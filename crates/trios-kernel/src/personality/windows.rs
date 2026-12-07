//! Windows NT x64 OS Personality
//! Native NT syscall ABI: eax=nr, r10=arg1 (from rcx), rdx=arg2, r8=arg3, r9=arg4,
//! stack args: [user_rsp+0x28]=arg5, [user_rsp+0x30]=arg6, [user_rsp+0x38]=arg7, ...

use crate::arch::serial;
use crate::core_os::{
    compositor, core_open_file, core_read, core_write, current_addr_space, with_kernel, CoreError,
    PersonalityKind, SyscallAction,
};
use crate::kprintln;
use crate::personality::{user_slice, user_slice_mut};

const NT_READ_FILE: u64 = 0x0006;
const NT_WRITE_FILE: u64 = 0x0008;
const NT_CLOSE: u64 = 0x000F;
const NT_ALLOCATE_VIRTUAL_MEMORY: u64 = 0x0018;
const NT_TERMINATE_PROCESS: u64 = 0x002C;
const NT_YIELD_EXECUTION: u64 = 0x0046;
const NT_CREATE_FILE: u64 = 0x0055;
const NT_DISPLAY_STRING: u64 = 0x00B2;

// Real Windows NT win32k.sys graphical syscall range (0x1000+)
const NT_GDI_CLEAR_SURFACE: u64 = 0x1001;
const NT_GDI_PAT_BLT: u64 = 0x1002;
const NT_GDI_FLUSH: u64 = 0x1003;

const STATUS_SUCCESS: u64 = 0x0000_0000;
const STATUS_NOT_IMPLEMENTED: u64 = 0xC000_0002;
const STATUS_ACCESS_VIOLATION: u64 = 0xC000_0005;
const STATUS_INVALID_HANDLE: u64 = 0xC000_0008;
const STATUS_NO_MEMORY: u64 = 0xC000_0017;
const STATUS_OBJECT_NAME_NOT_FOUND: u64 = 0xC000_0034;

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    _pad0: u32,
    root_directory: u64,
    object_name: u64, // *const UnicodeString
    attributes: u32,
    _pad1: u32,
    security_descriptor: u64,
    security_qos: u64,
}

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
                let target = if handle == 3 {
                    "TriOS::IpcBus"
                } else if handle >= 4 {
                    "TriFS::DiskFile"
                } else {
                    "TriOS::Console"
                };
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
        NT_CREATE_FILE => {
            // Arg1(r10)=*mut FileHandle, Arg2(rdx)=DesiredAccess, Arg3(r8)=*const ObjectAttributes,
            // Arg4(r9)=*mut IoStatusBlock, [rsp+0x40]=CreateDisposition (1=OPEN, 2=CREATE, 3=OPEN_IF, 5=OVERWRITE_IF)
            let handle_out_ptr = frame.r10;
            let desired_access = frame.rdx;
            let oa_ptr = frame.r8;
            let iosb_ptr = frame.r9;
            let disposition = unsafe { read_user_u64(frame.user_rsp + 0x40).unwrap_or(3) };

            let Some(aspace) = current_addr_space() else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            if !aspace.validate_user_range(oa_ptr, core::mem::size_of::<ObjectAttributes>(), false) {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            }
            let oa = unsafe { core::ptr::read_unaligned(oa_ptr as *const ObjectAttributes) };
            if !aspace.validate_user_range(oa.object_name, core::mem::size_of::<UnicodeString>(), false) {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            }
            let ustr = unsafe { core::ptr::read_unaligned(oa.object_name as *const UnicodeString) };
            let byte_len = (ustr.length as usize).min(256);
            let Some(utf16) = (unsafe { user_slice(ustr.buffer, byte_len) }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };

            // Transcode UTF-16LE NT path (e.g. `\??\C:\disk\shared.log`) -> UTF-8
            let mut path_buf = [0u8; 128];
            let mut plen = 0usize;
            for pair in utf16.chunks_exact(2) {
                let cu = u16::from_le_bytes([pair[0], pair[1]]);
                if cu == 0 || plen >= path_buf.len() {
                    break;
                }
                path_buf[plen] = if cu < 128 { cu as u8 } else { b'?' };
                plen += 1;
            }
            let path = core::str::from_utf8(&path_buf[..plen]).unwrap_or("");
            let create = disposition >= 2;
            let trunc = disposition == 5;
            // FILE_APPEND_DATA (0x0004) or default append on OPEN_IF for shared logs
            let append = (desired_access & 0x0004) != 0;

            match core_open_file(path, create, trunc, append) {
                Ok(h) => {
                    if !unsafe { write_user_u64(handle_out_ptr, h) } {
                        set_ret(STATUS_ACCESS_VIOLATION);
                        return SyscallAction::Continue;
                    }
                    if iosb_ptr != 0
                        && aspace.validate_user_range(iosb_ptr, core::mem::size_of::<IoStatusBlock>(), true)
                    {
                        unsafe {
                            core::ptr::write_unaligned(
                                iosb_ptr as *mut IoStatusBlock,
                                IoStatusBlock {
                                    status: STATUS_SUCCESS,
                                    information: 1, // FILE_OPENED
                                },
                            );
                        }
                    }
                    if trace {
                        serial::ensure_newline();
                        kprintln!(
                            "  \x1b[2m[ABI/WinNT  ] syscall 0x0055 NtCreateFile(\"{}\") -> Handle={}\x1b[0m",
                            path, h
                        );
                    }
                    set_ret(STATUS_SUCCESS);
                }
                Err(_) => set_ret(STATUS_OBJECT_NAME_NOT_FOUND),
            }
            SyscallAction::Continue
        }
        NT_GDI_CLEAR_SURFACE => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            compositor::gfx_clear(PersonalityKind::WindowsNt, pid, frame.r10 as u32);
            set_ret(STATUS_SUCCESS);
            SyscallAction::Continue
        }
        NT_GDI_PAT_BLT => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            let Some(raw) = (unsafe { user_slice(frame.r10, 20) }) else {
                set_ret(STATUS_ACCESS_VIOLATION);
                return SyscallAction::Continue;
            };
            let x = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            let y = u32::from_le_bytes(raw[4..8].try_into().unwrap());
            let w = u32::from_le_bytes(raw[8..12].try_into().unwrap());
            let h = u32::from_le_bytes(raw[12..16].try_into().unwrap());
            let col = u32::from_le_bytes(raw[16..20].try_into().unwrap());
            compositor::gfx_fill_rect(PersonalityKind::WindowsNt, pid, x, y, w, h, col);
            set_ret(STATUS_SUCCESS);
            SyscallAction::Continue
        }
        NT_GDI_FLUSH => {
            let pid = with_kernel(|k| k.procs[slot].pid);
            compositor::gfx_present(PersonalityKind::WindowsNt, pid);
            set_ret(STATUS_SUCCESS);
            SyscallAction::Yield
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
