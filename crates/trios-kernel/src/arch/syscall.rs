use crate::arch::{gdt, paging, pic_pit, rdmsr, wrmsr};

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_SFMASK: u32 = 0xC000_0084;
const MSR_FS_BASE: u32 = 0xC000_0100;
const MSR_GS_BASE: u32 = 0xC000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

const EFER_SCE: u64 = 1 << 0;
const EFER_NXE: u64 = 1 << 11;

/// Full Ring-3 register context (18 qwords = 144 bytes) saved/restored across SYSCALL
/// AND preemptive hardware timer IRQs (preserves ALL 15 GPRs including `rcx` & `r11`!).
/// Field offsets MUST match the naked assembly in `syscall.rs` and `idt.rs`!
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct SyscallFrame {
    pub r15: u64,         // 0
    pub r14: u64,         // 8
    pub r13: u64,         // 16
    pub r12: u64,         // 24
    pub rbp: u64,         // 32
    pub rbx: u64,         // 40
    pub r11: u64,         // 48
    pub r10: u64,         // 56
    pub r9: u64,          // 64
    pub r8: u64,          // 72
    pub rdx: u64,         // 80
    pub rcx: u64,         // 88
    pub rsi: u64,         // 96
    pub rdi: u64,         // 104
    pub rax: u64,         // 112
    pub user_rip: u64,    // 120
    pub user_rflags: u64, // 128
    pub user_rsp: u64,    // 136
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrapReason {
    Syscall,
    UserFault,
    TimerTick,
}

#[repr(C, align(16))]
struct SyscallStack([u8; 32768]);

static mut KERNEL_SYSCALL_STACK: SyscallStack = SyscallStack([0; 32768]);

#[repr(C)]
pub struct CpuControl {
    pub kernel_syscall_rsp: u64, // offset 0
    pub user_rsp_scratch: u64,   // offset 8
    pub saved_kernel_rsp: u64,   // offset 16
    pub active_frame_ptr: u64,   // offset 24
}

pub static mut CPU_CONTROL: CpuControl = CpuControl {
    kernel_syscall_rsp: 0,
    user_rsp_scratch: 0,
    saved_kernel_rsp: 0,
    active_frame_ptr: 0,
};

pub fn kernel_stack_top() -> u64 {
    unsafe { (&raw const KERNEL_SYSCALL_STACK.0 as usize + 32768) as u64 & !0xF }
}

pub fn set_fs_base(base: u64) {
    unsafe {
        wrmsr(MSR_FS_BASE, base);
    }
}

pub fn init() {
    unsafe {
        let kstack = kernel_stack_top();
        CPU_CONTROL.kernel_syscall_rsp = kstack;
        gdt::set_kernel_stack(kstack);

        // Enable SYSCALL/SYSRET (SCE) + No-Execute page protection (NXE)
        let efer = rdmsr(MSR_EFER);
        wrmsr(MSR_EFER, efer | EFER_SCE | EFER_NXE);

        let star: u64 = ((0x0010u64) << 48) | ((0x0008u64) << 32);
        wrmsr(MSR_STAR, star);

        wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);
        wrmsr(MSR_SFMASK, 0x0000_0000_0000_4700); // Mask TF | IF | DF | AC on SYSCALL entry

        wrmsr(MSR_FS_BASE, 0);
        wrmsr(MSR_GS_BASE, 0);
        wrmsr(MSR_KERNEL_GS_BASE, &raw const CPU_CONTROL as u64);
    }
}

/// Loads `cr3` and `fs_base`, arms a fresh tickless PIT one-shot quantum, drops to Ring 3
/// restoring full `frame` (with `IF=1`), and runs until `SYSCALL`, hardware `TimerTick`, or fault.
pub fn run_to_trap(frame: &mut SyscallFrame, cr3: u64, fs_base: u64) -> TrapReason {
    frame.user_rflags = (frame.user_rflags | 0x0202) & !0x3000;
    paging::load_cr3(cr3);
    set_fs_base(fs_base);
    pic_pit::arm_oneshot_ms(pic_pit::QUANTUM_MS);
    let rc = unsafe { run_to_trap_raw(frame as *mut SyscallFrame) };
    pic_pit::disarm();
    match rc {
        0 => TrapReason::Syscall,
        2 => TrapReason::TimerTick,
        _ => TrapReason::UserFault,
    }
}

#[unsafe(naked)]
unsafe extern "C" fn run_to_trap_raw(frame: *mut SyscallFrame) -> u64 {
    core::arch::naked_asm!(
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",

        "lea rax, [rip + {cpu_ctrl}]",
        "mov [rax + 16], rsp",        // saved_kernel_rsp
        "mov [rax + 24], rdi",        // active_frame_ptr = &mut SyscallFrame

        // Build hardware Ring-3 iretq frame from SyscallFrame
        "push 0x1B",                  // User SS (USER_DS = 0x18 | 3)
        "push qword ptr [rdi + 136]", // user_rsp
        "push qword ptr [rdi + 128]", // user_rflags (IF=1 enables hardware timer preemption!)
        "push 0x23",                  // User CS (USER_CS = 0x20 | 3)
        "push qword ptr [rdi + 120]", // user_rip

        // Restore ALL 15 Ring-3 GPRs including rcx & r11 (restore rdi LAST!)
        "mov r15, [rdi + 0]",
        "mov r14, [rdi + 8]",
        "mov r13, [rdi + 16]",
        "mov r12, [rdi + 24]",
        "mov rbp, [rdi + 32]",
        "mov rbx, [rdi + 40]",
        "mov r11, [rdi + 48]",
        "mov r10, [rdi + 56]",
        "mov r9,  [rdi + 64]",
        "mov r8,  [rdi + 72]",
        "mov rdx, [rdi + 80]",
        "mov rcx, [rdi + 88]",
        "mov rsi, [rdi + 96]",
        "mov rax, [rdi + 112]",
        "mov rdi, [rdi + 104]",
        "iretq",
        cpu_ctrl = sym CPU_CONTROL,
    );
}

#[unsafe(naked)]
unsafe extern "C" fn syscall_entry() {
    core::arch::naked_asm!(
        "swapgs",
        "mov gs:[8], rsp",            // Save Ring-3 user_rsp
        "mov rsp, gs:[24]",           // rsp = active_frame_ptr (&mut SyscallFrame)

        "mov [rsp + 0],   r15",
        "mov [rsp + 8],   r14",
        "mov [rsp + 16],  r13",
        "mov [rsp + 24],  r12",
        "mov [rsp + 32],  rbp",
        "mov [rsp + 40],  rbx",
        "mov [rsp + 48],  r11",       // (caller-clobbered by SYSCALL)
        "mov [rsp + 56],  r10",
        "mov [rsp + 64],  r9",
        "mov [rsp + 72],  r8",
        "mov [rsp + 80],  rdx",
        "mov [rsp + 88],  rcx",       // (caller-clobbered by SYSCALL)
        "mov [rsp + 96],  rsi",
        "mov [rsp + 104], rdi",
        "mov [rsp + 112], rax",
        "mov [rsp + 120], rcx",       // user_rip saved by SYSCALL hardware
        "mov [rsp + 128], r11",       // user_rflags saved by SYSCALL hardware
        "mov rax, gs:[8]",
        "mov [rsp + 136], rax",       // user_rsp

        // Return straight to Rust scheduler with TrapReason::Syscall (0)
        "mov rsp, gs:[16]",
        "swapgs",
        "xor eax, eax",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",
    );
}

/// Unwinds cleanly back to `run_to_trap` with `TrapReason::UserFault (1)` (no swapgs).
#[unsafe(naked)]
pub unsafe extern "C" fn abort_to_scheduler() -> ! {
    core::arch::naked_asm!(
        "mov eax, 1",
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
