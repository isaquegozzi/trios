pub mod darwin;
pub mod linux;
pub mod windows;

use crate::arch::paging;
use crate::arch::syscall::SyscallFrame;
use crate::core_os::{with_kernel, PersonalityKind};

/// Central Ring-0 syscall dispatcher.
/// Routes the hardware `SYSCALL` trap to the active process's OS Personality translator.
/// Returns `true` if the process requested termination (with exit code stored in `frame.rax`).
pub fn handle_syscall(frame: &mut SyscallFrame) -> bool {
    let (personality, trace) = with_kernel(|k| {
        if let Some(p) = k.current.as_mut() {
            p.syscalls += 1;
            (p.personality, k.trace_syscalls)
        } else {
            (PersonalityKind::Linux, k.trace_syscalls)
        }
    });

    match personality {
        PersonalityKind::Linux => linux::handle(frame, trace),
        PersonalityKind::WindowsNt => windows::handle(frame, trace),
        PersonalityKind::Darwin => darwin::handle(frame, trace),
    }
}

/// Safely reads an immutable user-space slice after verifying Ring-3 bounds.
pub unsafe fn user_slice<'a>(ptr: u64, len: usize) -> Option<&'a [u8]> {
    if !paging::validate_user_range(ptr, len) {
        return None;
    }
    Some(core::slice::from_raw_parts(ptr as *const u8, len))
}

/// Safely acquires a mutable user-space slice after verifying Ring-3 bounds.
pub unsafe fn user_slice_mut<'a>(ptr: u64, len: usize) -> Option<&'a mut [u8]> {
    if !paging::validate_user_range(ptr, len) {
        return None;
    }
    Some(core::slice::from_raw_parts_mut(ptr as *mut u8, len))
}
