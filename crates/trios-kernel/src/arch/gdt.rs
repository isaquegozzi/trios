use core::mem::size_of;

pub const KERNEL_CS: u16 = 0x08;
pub const KERNEL_DS: u16 = 0x10;
#[allow(dead_code)]
pub const USER_DS: u16 = 0x18 | 3; // 0x1B — MUST come before USER_CS for x86_64 SYSRET!
#[allow(dead_code)]
pub const USER_CS: u16 = 0x20 | 3; // 0x23
pub const TSS_SEL: u16 = 0x28;

#[repr(C, packed)]
struct Tss {
    _reserved0: u32,
    rsp0: u64,
    rsp1: u64,
    rsp2: u64,
    _reserved1: u64,
    ist1: u64,
    ist2: u64,
    ist3: u64,
    ist4: u64,
    ist5: u64,
    ist6: u64,
    ist7: u64,
    _reserved2: u64,
    _reserved3: u16,
    iopb_offset: u16,
}

#[repr(C, packed)]
struct DescriptorTablePointer {
    limit: u16,
    base: u64,
}

#[repr(C, align(16))]
struct Stack16K([u8; 16384]);

static mut DOUBLE_FAULT_STACK: Stack16K = Stack16K([0; 16384]);

static mut TSS: Tss = Tss {
    _reserved0: 0,
    rsp0: 0,
    rsp1: 0,
    rsp2: 0,
    _reserved1: 0,
    ist1: 0,
    ist2: 0,
    ist3: 0,
    ist4: 0,
    ist5: 0,
    ist6: 0,
    ist7: 0,
    _reserved2: 0,
    _reserved3: 0,
    iopb_offset: size_of::<Tss>() as u16,
};

#[repr(C, align(16))]
struct GdtTable([u64; 7]);

static mut GDT: GdtTable = GdtTable([
    0x0000_0000_0000_0000, // 0x00: Null
    0x00AF_9A00_0000_FFFF, // 0x08: Kernel CS (64-bit, DPL=0)
    0x00CF_9200_0000_FFFF, // 0x10: Kernel DS (DPL=0)
    0x00CF_F200_0000_FFFF, // 0x18: User DS   (DPL=3)
    0x00AF_FA00_0000_FFFF, // 0x20: User CS   (64-bit, DPL=3)
    0,                     // 0x28: TSS low 64 bits
    0,                     // 0x30: TSS high 64 bits
]);

pub fn set_kernel_stack(rsp0: u64) {
    unsafe {
        TSS.rsp0 = rsp0;
    }
}

pub fn init(kernel_rsp0: u64) {
    unsafe {
        let df_top = (&raw const DOUBLE_FAULT_STACK.0 as usize + 16384) as u64 & !0xF;
        TSS.rsp0 = kernel_rsp0;
        TSS.ist1 = df_top;

        let tss_addr = &raw const TSS as u64;
        let tss_limit = (size_of::<Tss>() - 1) as u64;

        let low = (tss_limit & 0xFFFF)
            | ((tss_addr & 0xFF_FFFF) << 16)
            | (0x89u64 << 40) // Present=1, DPL=0, Type=0x9 (Available 64-bit TSS)
            | (((tss_limit >> 16) & 0xF) << 48)
            | (((tss_addr >> 24) & 0xFF) << 56);
        let high = tss_addr >> 32;

        GDT.0[5] = low;
        GDT.0[6] = high;

        let gdtr = DescriptorTablePointer {
            limit: (size_of::<GdtTable>() - 1) as u16,
            base: &raw const GDT.0 as u64,
        };

        core::arch::asm!(
            "lgdt [{gdtr}]",
            "push {kcs}",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, {kds}",
            "mov ds, ax",
            "mov es, ax",
            "mov ss, ax",
            "xor ax, ax",
            "mov fs, ax",
            "mov gs, ax",
            "ltr {tss:x}",
            gdtr = in(reg) &gdtr,
            kcs = const KERNEL_CS as u64,
            kds = const KERNEL_DS,
            tss = in(reg) TSS_SEL,
            out("rax") _,
            options(preserves_flags)
        );
    }
}
