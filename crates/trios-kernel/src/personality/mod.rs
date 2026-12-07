pub mod darwin;
pub mod linux;
pub mod windows;

use crate::core_os::{current_addr_space, with_kernel, PersonalityKind, SyscallAction};

/// Central Ring-0 syscall dispatcher for the active process slot.
pub fn handle_syscall(slot: usize) -> SyscallAction {
    let (personality, trace) = with_kernel(|k| {
        k.procs[slot].syscalls += 1;
        (k.procs[slot].personality, k.trace_syscalls)
    });

    match personality {
        PersonalityKind::Linux => linux::handle(slot, trace),
        PersonalityKind::WindowsNt => windows::handle(slot, trace),
        PersonalityKind::Darwin => darwin::handle(slot, trace),
    }
}

/// Validates and borrows an immutable Ring-3 user slice via active CR3 page-table walk.
pub unsafe fn user_slice<'a>(ptr: u64, len: usize) -> Option<&'a [u8]> {
    let aspace = current_addr_space()?;
    if !aspace.validate_user_range(ptr, len, false) {
        return None;
    }
    Some(core::slice::from_raw_parts(ptr as *const u8, len))
}

/// Validates and borrows a mutable Ring-3 user slice (checks WRITABLE bit in active CR3!).
pub unsafe fn user_slice_mut<'a>(ptr: u64, len: usize) -> Option<&'a mut [u8]> {
    let aspace = current_addr_space()?;
    if !aspace.validate_user_range(ptr, len, true) {
        return None;
    }
    Some(core::slice::from_raw_parts_mut(ptr as *mut u8, len))
}

/// Safely reads a NUL-terminated UTF-8 path string from Ring-3 memory (up to `max_len` bytes).
pub unsafe fn read_user_cstr<'a>(ptr: u64, buf: &'a mut [u8]) -> Option<&'a str> {
    let aspace = current_addr_space()?;
    for (i, slot) in buf.iter_mut().enumerate() {
        let addr = ptr.checked_add(i as u64)?;
        if !aspace.validate_user_range(addr, 1, false) {
            return None;
        }
        let b = *(addr as *const u8);
        if b == 0 {
            return core::str::from_utf8(&buf[..i]).ok();
        }
        *slot = b;
    }
    None
}
