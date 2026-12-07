use crate::arch::{gdt, pic_pit, power, serial, syscall};
use crate::kprintln;
use core::mem::size_of;

#[derive(Clone, Copy)]
#[repr(C)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn set_handler(&mut self, addr: u64, ist: u8) {
        self.offset_low = addr as u16;
        self.selector = gdt::KERNEL_CS;
        self.ist = ist & 0x7;
        self.type_attr = 0x8E; // Present=1, DPL=0, 64-bit Interrupt Gate (clears IF on entry!)
        self.offset_mid = (addr >> 16) as u16;
        self.offset_high = (addr >> 32) as u32;
        self.zero = 0;
    }
}

#[repr(C, packed)]
struct Idtr {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct IdtTable([IdtEntry; 256]);

static mut IDT: IdtTable = IdtTable([IdtEntry::missing(); 256]);

macro_rules! isr_no_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "push 0",
                "mov rdi, {vec}",
                "jmp {common}",
                vec = const $vec as u64,
                common = sym isr_common,
            );
        }
    };
}

macro_rules! isr_with_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "mov rdi, {vec}",
                "jmp {common}",
                vec = const $vec as u64,
                common = sym isr_common,
            );
        }
    };
}

isr_no_err!(isr_de, 0);
isr_no_err!(isr_ud, 6);
isr_with_err!(isr_df, 8);
isr_with_err!(isr_gp, 13);
isr_with_err!(isr_pf, 14);
isr_no_err!(isr_generic, 255);

/// Hardware PIT Timer IRQ 0 (IDT vector 32): preempts Ring-3 processes cleanly!
/// Saves EVERY single one of the 15 GPRs + RIP/RFLAGS/RSP into `*CPU_CONTROL.active_frame_ptr`,
/// sends EOI to the 8259 PIC, and returns `TrapReason::TimerTick (2)` to the Rust scheduler!
#[unsafe(naked)]
unsafe extern "C" fn isr_timer() {
    // Hardware interrupt stack on entry (no error code):
    //   [rsp + 0]  = rip
    //   [rsp + 8]  = cs
    //   [rsp + 16] = rflags
    //   [rsp + 24] = user_rsp (only valid when CS & 3 == 3)
    //   [rsp + 32] = user_ss
    core::arch::naked_asm!(
        "push rax",
        "push rbx",
        // Offsets now +16: [rsp+0]=rbx, [rsp+8]=rax, [rsp+16]=rip, [rsp+24]=cs, [rsp+32]=rflags, [rsp+40]=user_rsp

        // Check if interrupt struck in Ring 3 (CPL == 3)
        "mov rax, [rsp + 24]",
        "and rax, 3",
        "cmp rax, 3",
        "jne 2f",

        // Preempting Ring 3: store ALL 15 GPRs + iretq frame into *CPU_CONTROL.active_frame_ptr!
        "lea rax, [rip + {cpu_ctrl}]",
        "mov rax, [rax + 24]",         // rax = active_frame_ptr (&mut SyscallFrame)

        "mov [rax + 0],   r15",
        "mov [rax + 8],   r14",
        "mov [rax + 16],  r13",
        "mov [rax + 24],  r12",
        "mov [rax + 32],  rbp",
        "mov [rax + 48],  r11",
        "mov [rax + 56],  r10",
        "mov [rax + 64],  r9",
        "mov [rax + 72],  r8",
        "mov [rax + 80],  rdx",
        "mov [rax + 88],  rcx",
        "mov [rax + 96],  rsi",
        "mov [rax + 104], rdi",

        "mov rbx, [rsp + 0]",          // original user rbx
        "mov [rax + 40],  rbx",
        "mov rbx, [rsp + 8]",          // original user rax
        "mov [rax + 112], rbx",
        "mov rbx, [rsp + 16]",         // original user rip
        "mov [rax + 120], rbx",
        "mov rbx, [rsp + 32]",         // original user rflags
        "mov [rax + 128], rbx",
        "mov rbx, [rsp + 40]",         // original user rsp
        "mov [rax + 136], rbx",

        // Send Master 8259 PIC EOI (port 0x20 <- 0x20)
        "mov al, 0x20",
        "out 0x20, al",

        // Unwind cleanly back to `run_to_trap_raw` with TrapReason::TimerTick (2)
        "mov eax, 2",
        "lea rcx, [rip + {cpu_ctrl}]",
        "mov rsp, [rcx + 16]",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "ret",

        // Interrupted Ring 0 (rare): acknowledge PIC EOI and resume Ring 0 transparently
        "2:",
        "mov al, 0x20",
        "out 0x20, al",
        "pop rbx",
        "pop rax",
        "iretq",
        cpu_ctrl = sym syscall::CPU_CONTROL,
    );
}

#[unsafe(naked)]
unsafe extern "C" fn isr_irq_ignore() {
    core::arch::naked_asm!(
        "push rax",
        "mov al, 0x20",
        "out 0x20, al",
        "pop rax",
        "iretq",
    );
}

#[unsafe(naked)]
unsafe extern "C" fn isr_common() {
    core::arch::naked_asm!(
        "mov rsi, [rsp + 0]",
        "mov rdx, [rsp + 8]",
        "mov rcx, [rsp + 16]",
        "mov r8, cr2",
        "call {handler}",
        "1: cli",
        "hlt",
        "jmp 1b",
        handler = sym rust_exception_handler,
    );
}

extern "C" fn rust_exception_handler(
    vector: u64,
    error_code: u64,
    rip: u64,
    cs: u64,
    cr2: u64,
) -> ! {
    let from_ring3 = (cs & 3) == 3;
    let exc_name = match vector {
        0 => "#DE (Divide Error)",
        6 => "#UD (Invalid Opcode)",
        8 => "#DF (Double Fault)",
        13 => "#GP (General Protection Fault)",
        14 => "#PF (Page Fault)",
        _ => "CPU Exception",
    };

    if from_ring3 {
        serial::ensure_newline();
        kprintln!(
            "\x1b[1;31m[KERNEL/MMU] Violacao de hardware capturada no Ring 3: {}\x1b[0m",
            exc_name
        );
        kprintln!(
            "             RIP={:#010x}  CS={:#04x} (CPL=3)  ERR={:#x}  CR2={:#010x}",
            rip, cs, error_code, cr2
        );
        if vector == 14 {
            let present = if (error_code & 1) != 0 {
                "PROTECTION_VIOLATION"
            } else {
                "NON_PRESENT_PAGE"
            };
            let access = if (error_code & 16) != 0 {
                "EXEC_NX"
            } else if (error_code & 2) != 0 {
                "WRITE"
            } else {
                "READ"
            };
            let mode = if (error_code & 4) != 0 {
                "USER(Ring3)"
            } else {
                "SUPERVISOR"
            };
            kprintln!(
                "             Causa: {} | {} | {} -> Memoria protegida!",
                mode, access, present
            );
        }
        kprintln!(
            "\x1b[1;33m[KERNEL/MMU] Processo encerrado com seguranca (SIGSEGV / -11). Demais processos e kernel intactos!\x1b[0m"
        );
        unsafe {
            syscall::abort_to_scheduler();
        }
    } else {
        serial::ensure_newline();
        kprintln!(
            "\x1b[1;41m[KERNEL PANIC] Excecao fatal em Ring 0: {}\x1b[0m",
            exc_name
        );
        kprintln!(
            "  VEC={} RIP={:#018x} CS={:#x} ERR={:#x} CR2={:#018x}",
            vector, rip, cs, error_code, cr2
        );
        power::shutdown(2);
    }
}

pub fn init() {
    unsafe {
        for i in 0..256 {
            IDT.0[i].set_handler(isr_generic as *const () as u64, 0);
        }
        IDT.0[0].set_handler(isr_de as *const () as u64, 0);
        IDT.0[6].set_handler(isr_ud as *const () as u64, 0);
        IDT.0[8].set_handler(isr_df as *const () as u64, 1);
        IDT.0[13].set_handler(isr_gp as *const () as u64, 0);
        IDT.0[14].set_handler(isr_pf as *const () as u64, 0);

        // Hardware PIC IRQs (vectors 32..47)
        IDT.0[pic_pit::TIMER_IRQ_VECTOR].set_handler(isr_timer as *const () as u64, 0);
        for vec in 33..48 {
            IDT.0[vec].set_handler(isr_irq_ignore as *const () as u64, 0);
        }

        let idtr = Idtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: &raw const IDT.0 as u64,
        };
        core::arch::asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}
