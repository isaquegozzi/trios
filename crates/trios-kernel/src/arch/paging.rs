pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
pub const PAGE_USER: u64 = 1 << 2;

/// Ring-3 user-space virtual/physical window (2 MiB): 0x0040_0000 .. 0x0060_0000
pub const USER_SPACE_START: u64 = 0x0040_0000;
pub const USER_SPACE_END: u64 = 0x0060_0000;
pub const USER_STACK_TOP: u64 = 0x005F_F000;

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

static mut PML4: PageTable = PageTable([0; 512]);
static mut PDPT: PageTable = PageTable([0; 512]);
static mut PD: PageTable = PageTable([0; 512]);
static mut PT0: PageTable = PageTable([0; 512]); // 0x0000_0000 .. 0x001F_FFFF (Kernel, Ring 0 ONLY)
static mut PT1: PageTable = PageTable([0; 512]); // 0x0020_0000 .. 0x003F_FFFF (Kernel BSS/Stacks, Ring 0 ONLY)
static mut PT2: PageTable = PageTable([0; 512]); // 0x0040_0000 .. 0x005F_FFFF (User Space, Ring 3!)

/// Builds 4-level x86_64 page tables enforcing hardware Ring 0 / Ring 3 separation:
/// - `0x0000_0000..0x0000_0FFF`: Unmapped NULL guard page
/// - `0x0000_1000..0x003F_FFFF`: Ring 0 Supervisor RW only (kernel code, data, stacks)
/// - `0x0040_0000..0x005F_FFFF`: Ring 3 User RWX (loaded ELF64 / PE32+ / Mach-O + user stack)
pub fn init() {
    unsafe {
        // PT0: NULL guard at index 0, Supervisor RW for pages 1..512
        PT0.0[0] = 0;
        for i in 1..512 {
            PT0.0[i] = ((i as u64) * 4096) | PAGE_PRESENT | PAGE_WRITABLE;
        }

        // PT1: 2 MiB..4 MiB Supervisor RW
        for i in 0..512 {
            PT1.0[i] = (0x0020_0000 + (i as u64) * 4096) | PAGE_PRESENT | PAGE_WRITABLE;
        }

        // PT2: 4 MiB..6 MiB User RW (Ring 3 accessible!)
        for i in 0..512 {
            PT2.0[i] =
                (USER_SPACE_START + (i as u64) * 4096) | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
        }

        PD.0[0] = (&raw const PT0.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        PD.0[1] = (&raw const PT1.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        PD.0[2] = (&raw const PT2.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;

        PDPT.0[0] = (&raw const PD.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
        PML4.0[0] = (&raw const PDPT.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;

        let pml4_addr = &raw const PML4.0 as u64;
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) pml4_addr,
            options(nostack, preserves_flags)
        );
    }
}

/// Validates that a user pointer range `[ptr, ptr + len)` stays strictly inside Ring-3 memory
/// (prevents confused-deputy kernel memory disclosure via syscalls).
pub fn validate_user_range(ptr: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = ptr.checked_add(len as u64) else {
        return false;
    };
    ptr >= USER_SPACE_START && end <= USER_SPACE_END
}

/// Zeroes a Ring-3 memory region before loading a fresh process image.
pub fn clear_user_region(start: u64, len: usize) {
    assert!(validate_user_range(start, len));
    unsafe {
        core::ptr::write_bytes(start as *mut u8, 0, len);
    }
}
