//! 4-Level x86_64 Virtual Memory Manager:
//! - Direct Physical Map (HHDM) at `0xFFFF_8000_0000_0000` (PML4[256], Ring 0 only, NX)
//! - Kernel low map `0x0000_1000..0x003F_FFFF` (Ring 0 only; page 0 unmapped NULL guard)
//! - Private per-process `AddressSpace` (independent CR3 per PID) with W^X + NX enforcement!

use crate::core_os::memory;

pub const PAGE_SIZE: u64 = 4096;
pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
pub const PAGE_USER: u64 = 1 << 2;
pub const PAGE_HUGE_2M: u64 = 1 << 7;
pub const PAGE_NX: u64 = 1 << 63;

const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Higher-Half Direct Physical Map (PML4 index 256): maps all 64 MiB of physical RAM Ring-0-only.
pub const PHYS_MAP_OFFSET: u64 = 0xFFFF_8000_0000_0000;

/// Canonical high user-space stack top (just under 128 TiB canonical boundary)
pub const USER_STACK_TOP: u64 = 0x0000_7FFF_F000_0000;
pub const USER_STACK_PAGES: usize = 16; // 64 KiB private user stack per process

#[inline]
pub const fn phys_to_virt(phys: u64) -> u64 {
    PHYS_MAP_OFFSET + phys
}

#[repr(C, align(4096))]
struct PageTable([u64; 512]);

static mut KERNEL_PML4: PageTable = PageTable([0; 512]);
static mut KERNEL_PDPT0: PageTable = PageTable([0; 512]);
static mut KERNEL_PD0: PageTable = PageTable([0; 512]);
static mut KERNEL_PT0: PageTable = PageTable([0; 512]); // 0x0000_0000..0x001F_FFFF (Ring 0 only)
static mut KERNEL_PT1: PageTable = PageTable([0; 512]); // 0x0020_0000..0x003F_FFFF (Ring 0 only)

static mut DIRECT_PDPT: PageTable = PageTable([0; 512]); // PML4[256] -> 0xFFFF_8000_0000_0000
static mut DIRECT_PD: PageTable = PageTable([0; 512]);   // 32 x 2 MiB = 64 MiB physical RAM

pub fn kernel_cr3() -> u64 {
    unsafe { &raw const KERNEL_PML4.0 as u64 }
}

pub fn load_cr3(pml4_phys: u64) {
    unsafe {
        core::arch::asm!(
            "mov cr3, {}",
            in(reg) pml4_phys,
            options(nostack, preserves_flags)
        );
    }
}

pub fn init() {
    unsafe {
        // PT0: Page 0 unmapped NULL guard; 0x1000..0x1F_FFFF Ring 0 RW
        KERNEL_PT0.0[0] = 0;
        for i in 1..512 {
            KERNEL_PT0.0[i] = ((i as u64) * PAGE_SIZE) | PAGE_PRESENT | PAGE_WRITABLE;
        }
        // PT1: 0x0020_0000..0x003F_FFFF Ring 0 RW
        for i in 0..512 {
            KERNEL_PT1.0[i] =
                (0x0020_0000 + (i as u64) * PAGE_SIZE) | PAGE_PRESENT | PAGE_WRITABLE;
        }

        // Low 4 MiB mapped Ring 0 ONLY (USER = 0)
        KERNEL_PD0.0[0] = (&raw const KERNEL_PT0.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        KERNEL_PD0.0[1] = (&raw const KERNEL_PT1.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        KERNEL_PDPT0.0[0] = (&raw const KERNEL_PD0.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        KERNEL_PML4.0[0] = (&raw const KERNEL_PDPT0.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;

        // Higher-Half Direct Map at 0xFFFF_8000_0000_0000 (32 x 2 MiB = 64 MiB, Ring 0 only, NX)
        for i in 0..32u64 {
            let phys = i * 0x0020_0000;
            DIRECT_PD.0[i as usize] =
                phys | PAGE_PRESENT | PAGE_WRITABLE | PAGE_HUGE_2M | PAGE_NX;
        }
        DIRECT_PDPT.0[0] = (&raw const DIRECT_PD.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        KERNEL_PML4.0[256] = (&raw const DIRECT_PDPT.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;

        load_cr3(kernel_cr3());
    }
}

#[inline]
unsafe fn table_at(phys: u64) -> &'static mut [u64; 512] {
    &mut *(phys_to_virt(phys) as *mut [u64; 512])
}

/// Private per-process 4-level virtual address space (own `CR3`).
#[derive(Debug, Clone, Copy)]
pub struct AddressSpace {
    pub pml4_phys: u64,
    pub mapped_user_pages: usize,
}

impl AddressSpace {
    pub const fn empty() -> Self {
        Self {
            pml4_phys: 0,
            mapped_user_pages: 0,
        }
    }

    /// Creates a brand new private CR3 address space sharing only Ring-0 kernel mappings.
    pub fn new() -> Option<Self> {
        let pml4_phys = memory::alloc_frame_zeroed()?;
        let pdpt0_phys = match memory::alloc_frame_zeroed() {
            Some(p) => p,
            None => {
                memory::free_frame(pml4_phys);
                return None;
            }
        };
        let pd0_phys = match memory::alloc_frame_zeroed() {
            Some(p) => p,
            None => {
                memory::free_frame(pdpt0_phys);
                memory::free_frame(pml4_phys);
                return None;
            }
        };

        unsafe {
            let pml4 = table_at(pml4_phys);
            let pdpt0 = table_at(pdpt0_phys);
            let pd0 = table_at(pd0_phys);

            // Share kernel low 4 MiB page tables (USER = 0 -> Ring 3 gets #PF!)
            pd0[0] = (&raw const KERNEL_PT0.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
            pd0[1] = (&raw const KERNEL_PT1.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;

            // Parent entries carry USER=1 so PD0[2..] (0x0040_0000+) and PDPT0[1..] (macOS/Win)
            // can map Ring-3 user pages while PD0[0..=1] stays strictly Ring-0!
            pdpt0[0] = pd0_phys | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
            pml4[0] = pdpt0_phys | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;

            // Share Higher-Half Direct Physical Map (Ring 0 only)
            pml4[256] = (&raw const DIRECT_PDPT.0 as u64) | PAGE_PRESENT | PAGE_WRITABLE;
        }

        Some(Self {
            pml4_phys,
            mapped_user_pages: 0,
        })
    }

    /// Maps one 4 KiB user virtual page to a newly allocated zeroed physical frame.
    /// If already mapped, relaxes flags (e.g. overlapping ELF/PE sections) and returns its phys addr.
    pub fn map_user_page(
        &mut self,
        vaddr: u64,
        writable: bool,
        executable: bool,
    ) -> Option<u64> {
        // Reject kernel low 4 MiB and non-canonical / kernel-half addresses
        if vaddr < 0x0040_0000 || vaddr >= 0x0000_8000_0000_0000 {
            return None;
        }
        let vpage = vaddr & !0xFFF;
        let i4 = ((vpage >> 39) & 0x1FF) as usize;
        let i3 = ((vpage >> 30) & 0x1FF) as usize;
        let i2 = ((vpage >> 21) & 0x1FF) as usize;
        let i1 = ((vpage >> 12) & 0x1FF) as usize;

        // Guard against accidentally touching kernel PD0[0..=1]
        if i4 == 0 && i3 == 0 && i2 < 2 {
            return None;
        }

        unsafe {
            let pml4 = table_at(self.pml4_phys);
            let pdpt_phys = if (pml4[i4] & PAGE_PRESENT) != 0 {
                pml4[i4] & ADDR_MASK
            } else {
                let p = memory::alloc_frame_zeroed()?;
                pml4[i4] = p | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
                p
            };

            let pdpt = table_at(pdpt_phys);
            let pd_phys = if (pdpt[i3] & PAGE_PRESENT) != 0 {
                pdpt[i3] & ADDR_MASK
            } else {
                let p = memory::alloc_frame_zeroed()?;
                pdpt[i3] = p | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
                p
            };

            let pd = table_at(pd_phys);
            let pt_phys = if (pd[i2] & PAGE_PRESENT) != 0 {
                pd[i2] & ADDR_MASK
            } else {
                let p = memory::alloc_frame_zeroed()?;
                pd[i2] = p | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER;
                p
            };

            let pt = table_at(pt_phys);
            let mut flags = PAGE_PRESENT | PAGE_USER;
            if writable {
                flags |= PAGE_WRITABLE;
            }
            if !executable {
                flags |= PAGE_NX;
            }

            if (pt[i1] & PAGE_PRESENT) != 0 {
                // Existing page (adjacent segments sharing a 4 KiB page): merge permissive bits
                let existing_phys = pt[i1] & ADDR_MASK;
                let existing_flags = pt[i1] & !ADDR_MASK;
                let merged_w = ((existing_flags | flags) & PAGE_WRITABLE) != 0;
                let merged_x = (existing_flags & PAGE_NX) == 0 || executable;
                let mut new_flags = PAGE_PRESENT | PAGE_USER;
                if merged_w {
                    new_flags |= PAGE_WRITABLE;
                }
                if !merged_x {
                    new_flags |= PAGE_NX;
                }
                pt[i1] = existing_phys | new_flags;
                return Some(existing_phys);
            }

            let frame_phys = memory::alloc_frame_zeroed()?;
            pt[i1] = frame_phys | flags;
            self.mapped_user_pages += 1;
            Some(frame_phys)
        }
    }

    /// Maps `[vaddr, vaddr + mem_size)` with W^X/NX permissions and copies `file_data` via HHDM.
    pub fn map_and_copy_segment(
        &mut self,
        vaddr: u64,
        file_data: &[u8],
        mem_size: usize,
        writable: bool,
        executable: bool,
    ) -> Option<()> {
        if mem_size == 0 {
            return Some(());
        }
        let end_vaddr = vaddr.checked_add(mem_size as u64)?;
        let start_page = vaddr & !0xFFF;
        let end_page = (end_vaddr + PAGE_SIZE - 1) & !0xFFF;

        let mut page = start_page;
        while page < end_page {
            let phys = self.map_user_page(page, writable, executable)?;
            // Copy overlapping slice from file_data directly into physical frame via HHDM
            let seg_start = vaddr;
            let seg_file_end = vaddr + file_data.len() as u64;
            let copy_start = page.max(seg_start);
            let copy_end = (page + PAGE_SIZE).min(seg_file_end);
            if copy_end > copy_start {
                let page_off = (copy_start - page) as usize;
                let file_off = (copy_start - seg_start) as usize;
                let count = (copy_end - copy_start) as usize;
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        file_data.as_ptr().add(file_off),
                        (phys_to_virt(phys) as *mut u8).add(page_off),
                        count,
                    );
                }
            }
            page += PAGE_SIZE;
        }
        Some(())
    }

    /// Copies bytes directly into an already-mapped user virtual range via HHDM (CR3-independent!).
    pub fn write_user_bytes(&self, vaddr: u64, data: &[u8]) -> Option<()> {
        let mut remaining = data;
        let mut cur_vaddr = vaddr;
        while !remaining.is_empty() {
            let phys = self.translate_user(cur_vaddr, true)?;
            let page_off = (cur_vaddr & 0xFFF) as usize;
            let chunk = remaining.len().min((PAGE_SIZE as usize) - page_off);
            unsafe {
                core::ptr::copy_nonoverlapping(
                    remaining.as_ptr(),
                    (phys_to_virt(phys) as *mut u8).add(page_off),
                    chunk,
                );
            }
            cur_vaddr += chunk as u64;
            remaining = &remaining[chunk..];
        }
        Some(())
    }

    /// Translates a Ring-3 virtual address to its physical page base, verifying USER + optional WRITE.
    pub fn translate_user(&self, vaddr: u64, need_write: bool) -> Option<u64> {
        if self.pml4_phys == 0 || vaddr >= 0x0000_8000_0000_0000 {
            return None;
        }
        let i4 = ((vaddr >> 39) & 0x1FF) as usize;
        let i3 = ((vaddr >> 30) & 0x1FF) as usize;
        let i2 = ((vaddr >> 21) & 0x1FF) as usize;
        let i1 = ((vaddr >> 12) & 0x1FF) as usize;
        unsafe {
            let e4 = table_at(self.pml4_phys)[i4];
            if (e4 & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER) {
                return None;
            }
            let e3 = table_at(e4 & ADDR_MASK)[i3];
            if (e3 & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER) {
                return None;
            }
            let e2 = table_at(e3 & ADDR_MASK)[i2];
            if (e2 & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER) {
                return None;
            }
            let e1 = table_at(e2 & ADDR_MASK)[i1];
            if (e1 & (PAGE_PRESENT | PAGE_USER)) != (PAGE_PRESENT | PAGE_USER) {
                return None;
            }
            if need_write && (e1 & PAGE_WRITABLE) == 0 {
                return None;
            }
            Some(e1 & ADDR_MASK)
        }
    }

    /// Verifies that every 4 KiB page in `[ptr, ptr + len)` is mapped Ring-3 accessible.
    pub fn validate_user_range(&self, ptr: u64, len: usize, need_write: bool) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = ptr.checked_add(len as u64) else {
            return false;
        };
        let mut page = ptr & !0xFFF;
        while page < end {
            if self.translate_user(page, need_write).is_none() {
                return false;
            }
            page += PAGE_SIZE;
        }
        true
    }

    /// Frees every private page table and physical user frame owned by this process!
    pub fn destroy(&mut self) {
        if self.pml4_phys == 0 {
            return;
        }
        // Switch away to kernel CR3 before tearing down our own page tables
        load_cr3(kernel_cr3());
        unsafe {
            let pml4 = table_at(self.pml4_phys);
            for i4 in 0..256 {
                if (pml4[i4] & PAGE_PRESENT) == 0 {
                    continue;
                }
                let pdpt_phys = pml4[i4] & ADDR_MASK;
                let pdpt = table_at(pdpt_phys);
                for i3 in 0..512 {
                    if (pdpt[i3] & PAGE_PRESENT) == 0 {
                        continue;
                    }
                    let pd_phys = pdpt[i3] & ADDR_MASK;
                    let pd = table_at(pd_phys);
                    for i2 in 0..512 {
                        // Never free shared kernel low tables PD0[0..=1]
                        if i4 == 0 && i3 == 0 && i2 < 2 {
                            continue;
                        }
                        if (pd[i2] & PAGE_PRESENT) == 0 {
                            continue;
                        }
                        let pt_phys = pd[i2] & ADDR_MASK;
                        let pt = table_at(pt_phys);
                        for i1 in 0..512 {
                            if (pt[i1] & PAGE_PRESENT) != 0 {
                                memory::free_frame(pt[i1] & ADDR_MASK);
                            }
                        }
                        memory::free_frame(pt_phys);
                    }
                    memory::free_frame(pd_phys);
                }
                memory::free_frame(pdpt_phys);
            }
        }
        memory::free_frame(self.pml4_phys);
        self.pml4_phys = 0;
        self.mapped_user_pages = 0;
    }
}
