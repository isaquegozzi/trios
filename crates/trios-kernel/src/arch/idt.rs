use crate::arch::{gdt, power, syscall};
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
        self.type_attr = 0x8E; // Present=1, DPL=0, 64-bit Interrupt Gate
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

#[unsafe(naked)]
unsafe extern "C" fn isr_common() {
    // Stack at entry (6 qwords -> 16-byte aligned):
    //   [rsp + 0]  = error_code (or dummy 0)
    //   [rsp + 8]  = rip
    //   [rsp + 16] = cs
    //   [rsp + 24] = rflags
    //   [rsp + 32] = rsp
    //   [rsp + 40] = ss
    // rdi already holds vector number.
    core::arch::naked_asm!(
        "mov rsi, [rsp + 0]",   // error_code
        "mov rdx, [rsp + 8]",   // rip
        "mov rcx, [rsp + 16]",  // cs
        "mov r8, cr2",          // cr2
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
        kprintln!();
        kprintln!(
            "\x1b[1;31m[KERNEL/MMU] Violacao de hardware capturada no Ring 3: {}\x1b[0m",
            exc_name
        );
        kprintln!(
            "             RIP={:#010x}  CS={:#04x} (CPL=3)  ERR={:#x}  CR2={:#010x}",
            rip,
            cs,
            error_code,
            cr2
        );
        if vector == 14 {
            let present = if (error_code & 1) != 0 { "PROTECTION_VIOLATION" } else { "NON_PRESENT_PAGE" };
            let access = if (error_code & 2) != 0 { "WRITE" } else { "READ" };
            let mode = if (error_code & 4) != 0 { "USER(Ring3)" } else { "SUPERVISOR" };
            kprintln!(
                "             Causa: {} | {} | {} -> Memoria do Kernel protegida!",
                mode,
                access,
                present
            );
        }
        kprintln!(
            "\x1b[1;33m[KERNEL/MMU] Processo encerrado com seguranca (SIGSEGV / -11). Kernel intacto!\x1b[0m"
        );
        unsafe {
            syscall::abort_usermode_from_fault(-11);
        }
    } else {
        kprintln!();
        kprintln!("\x1b[1;41m[KERNEL PANIC] Excecao fatal em Ring 0: {}\x1b[0m", exc_name);
        kprintln!(
            "  VEC={} RIP={:#018x} CS={:#x} ERR={:#x} CR2={:#018x}",
            vector,
            rip,
            cs,
            error_code,
            cr2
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
        IDT.0[8].set_handler(isr_df as *const () as u64, 1); // Dedicated IST1 stack!
        IDT.0[13].set_handler(isr_gp as *const () as u64, 0);
        IDT.0[14].set_handler(isr_pf as *const () as u64, 0);

        let idtr = Idtr {
            limit: (size_of::<IdtTable>() - 1) as u16,
            base: &raw const IDT.0 as u64,
        };
        core::arch::asm!("lidt [{}]", in(reg) &idtr, options(readonly, nostack, preserves_flags));
    }
}
