use crate::arch::{gdt, rdmsr, wrmsr};

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;
const MSR_GS_BASE: u32 = 0xC000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

const EFER_SCE: u64 = 1 << 0;

/// Full register frame saved on the kernel stack upon every Ring-3 `SYSCALL`.
#[repr(C)]
#[derive(Debug)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r9: u64,
    pub r8: u64,
    pub r10: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rax: u64,
    pub user_rip: u64,
    pub user_rflags: u64,
    pub user_rsp: u64,
}

#[repr(C, align(16))]
struct SyscallStack([u8; 32768]);

static mut KERNEL_SYSCALL_STACK: SyscallStack = SyscallStack([0; 32768]);

#[repr(C)]
struct CpuControl {
    kernel_syscall_rsp: u64, // offset 0
    user_rsp_scratch: u64,   // offset 8
    saved_kernel_rsp: u64,   // offset 16
}

static mut CPU_CONTROL: CpuControl = CpuControl {
    kernel_syscall_rsp: 0,
    user_rsp_scratch: 0,
    saved_kernel_rsp: 0,
};

pub fn kernel_stack_top() -> u64 {
    unsafe { (&raw const KERNEL_SYSCALL_STACK.0 as usize + 32768) as u64 & !0xF }
}

pub fn init() {
    unsafe {
        let kstack = kernel_stack_top();
        CPU_CONTROL.kernel_syscall_rsp = kstack;
        gdt::set_kernel_stack(kstack);

        // Enable SYSCALL/SYSRET instruction extension in EFER
        let efer = rdmsr(MSR_EFER);
        wrmsr(MSR_EFER, efer | EFER_SCE);

        // STAR[47:32] = 0x08 (Kernel CS -> SS=0x10)
        // STAR[63:48] = 0x10 (SYSRET 64-bit -> SS=0x18|3=0x1B, CS=0x20|3=0x23)
        let star: u64 = ((0x0010u64) << 48) | ((0x0008u64) << 32);
        wrmsr(MSR_STAR, star);

        // LSTAR = RIP target of SYSCALL
        wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);

        // SFMASK = clear TF | IF | DF | AC on SYSCALL entry
        wrmsr(MSR_SFMASK, 0x0000_0000_0000_4700);

        // Invariant: Outside of SYSCALL handler, GS_BASE=0 and KERNEL_GS_BASE=&CPU_CONTROL
        wrmsr(MSR_GS_BASE, 0);
        wrmsr(MSR_KERNEL_GS_BASE, &raw const CPU_CONTROL as u64);
    }
}

#[unsafe(naked)]
unsafe extern "C" fn syscall_entry() {
    core::arch::naked_asm!(
        "swapgs",
        "mov gs:[8], rsp",         // Save Ring-3 user RSP
        "mov rsp, gs:[0]",         // Switch to Ring-0 kernel syscall stack (16-byte aligned)

        // Push 16 qwords (128 bytes) -> keeps RSP 16-byte aligned for C ABI call!
        "push qword ptr gs:[8]",   // user_rsp
        "push r11",                // user_rflags
        "push rcx",                // user_rip
        "push rax",                // syscall number / return value
        "push rdi",
        "push rsi",
        "push rdx",
        "push r10",
        "push r8",
        "push r9",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",

        "mov rdi, rsp",
        "call {dispatch}",

        // dispatch returns 1 if process terminated, 0 to resume Ring 3
        "test rax, rax",
        "jnz 2f",

        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r9",
        "pop r8",
        "pop r10",
        "pop rdx",
        "pop rsi",
        "pop rdi",
        "pop rax",                 // Syscall return value for Ring 3
        "pop rcx",                 // User RIP
        "pop r11",                 // User RFLAGS
        "pop rsp",                 // Restore User RSP
        "swapgs",
        "sysretq",

        // Process exited cleanly via OS personality exit syscall
        "2:",
        "mov rax, [rsp + 96]",     // frame.rax = exit code (12 * 8 = 96)
        "mov rsp, gs:[16]",        // Restore saved_kernel_rsp from enter_usermode
        "swapgs",                  // Restore GS_BASE=0, KERNEL_GS_BASE=&CPU_CONTROL
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        dispatch = sym rust_syscall_dispatch,
    );
}

extern "C" fn rust_syscall_dispatch(frame: &mut SyscallFrame) -> u64 {
    if crate::personality::handle_syscall(frame) {
        1
    } else {
        0
    }
}

/// Drops CPU privilege from Ring 0 to Ring 3 at `(entry_rip, user_rsp)` via `iretq`.
/// Returns the process exit code once the Ring-3 binary exits (or faults safely).
pub fn enter_usermode(entry_rip: u64, user_rsp: u64) -> i64 {
    unsafe { enter_usermode_raw(entry_rip, user_rsp) }
}

#[unsafe(naked)]
unsafe extern "C" fn enter_usermode_raw(entry_rip: u64, user_rsp: u64) -> i64 {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "lea rax, [rip + {cpu_ctrl}]",
        "mov [rax + 16], rsp",

        // Construct hardware iretq frame for Ring 3
        "push 0x1B",               // User SS (USER_DS = 0x18 | 3)
        "push rsi",                // User RSP
        "push 0x0002",             // User RFLAGS (bit 1 reserved, IF=0)
        "push 0x23",               // User CS (USER_CS = 0x20 | 3)
        "push rdi",                // User RIP

        // Scrub all GPRs before entering Ring 3
        "xor rax, rax",
        "xor rbx, rbx",
        "xor rcx, rcx",
        "xor rdx, rdx",
        "xor rsi, rsi",
        "xor rdi, rdi",
        "xor rbp, rbp",
        "xor r8, r8",
        "xor r9, r9",
        "xor r10, r10",
        "xor r11, r11",
        "xor r12, r12",
        "xor r13, r13",
        "xor r14, r14",
        "xor r15, r15",
        "iretq",
        cpu_ctrl = sym CPU_CONTROL,
    );
}

/// Called from IDT exception handler when Ring 3 faults (`#PF`/`#GP`/`#UD`).
/// Unwinds cleanly back to `enter_usermode` without touching `swapgs`.
#[unsafe(naked)]
pub unsafe extern "C" fn abort_usermode_from_fault(exit_code: i64) -> ! {
    core::arch::naked_asm!(
        "mov rax, rdi",
        "lea rcx, [rip + {cpu_ctrl}]",
        "mov rsp, [rcx + 16]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
        cpu_ctrl = sym CPU_CONTROL,
    );
}
