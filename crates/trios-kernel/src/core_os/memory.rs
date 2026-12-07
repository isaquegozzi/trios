//! 4 KiB Physical Page Frame Allocator (bitmap-backed, O(1)/fast scan, supports free!).
//! Manages guest physical RAM from `0x0100_0000` (16 MiB) up to `0x0400_0000` (64 MiB):
//! 12,288 frames = 48 MiB of dynamic memory for per-process CR3 page tables & user pages.

use crate::arch::paging::{phys_to_virt, PAGE_SIZE};

const MAX_FRAMES: usize = 12_288; // 48 MiB / 4 KiB
const BITMAP_WORDS: usize = MAX_FRAMES / 64;

struct FrameAllocator {
    base_phys: u64,
    total_frames: usize,
    used_frames: usize,
    bitmap: [u64; BITMAP_WORDS], // bit=1 means allocated
}

static mut ALLOC: FrameAllocator = FrameAllocator {
    base_phys: 0x0100_0000,
    total_frames: 0,
    used_frames: 0,
    bitmap: [0; BITMAP_WORDS],
};

pub fn init(start_phys: u64, end_phys: u64) {
    let aligned_start = (start_phys + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
    let aligned_end = end_phys & !(PAGE_SIZE - 1);
    let count = ((aligned_end.saturating_sub(aligned_start)) / PAGE_SIZE) as usize;
    unsafe {
        ALLOC.base_phys = aligned_start;
        ALLOC.total_frames = count.min(MAX_FRAMES);
        ALLOC.used_frames = 0;
        ALLOC.bitmap = [0; BITMAP_WORDS];
    }
}

/// Allocates a single zeroed 4 KiB physical page frame and returns its physical address.
pub fn alloc_frame_zeroed() -> Option<u64> {
    unsafe {
        let total = ALLOC.total_frames;
        for word_idx in 0..BITMAP_WORDS {
            let word = ALLOC.bitmap[word_idx];
            if word != u64::MAX {
                let bit = word.trailing_ones() as usize;
                let frame_idx = word_idx * 64 + bit;
                if frame_idx >= total {
                    return None;
                }
                ALLOC.bitmap[word_idx] |= 1u64 << bit;
                ALLOC.used_frames += 1;
                let phys = ALLOC.base_phys + (frame_idx as u64) * PAGE_SIZE;
                core::ptr::write_bytes(phys_to_virt(phys) as *mut u8, 0, PAGE_SIZE as usize);
                return Some(phys);
            }
        }
        None
    }
}

/// Returns a previously allocated 4 KiB physical page frame to the free pool.
pub fn free_frame(phys: u64) {
    unsafe {
        if phys < ALLOC.base_phys || (phys & (PAGE_SIZE - 1)) != 0 {
            return;
        }
        let frame_idx = ((phys - ALLOC.base_phys) / PAGE_SIZE) as usize;
        if frame_idx >= ALLOC.total_frames {
            return;
        }
        let word_idx = frame_idx / 64;
        let bit = frame_idx % 64;
        if (ALLOC.bitmap[word_idx] & (1u64 << bit)) != 0 {
            ALLOC.bitmap[word_idx] &= !(1u64 << bit);
            ALLOC.used_frames -= 1;
        }
    }
}

pub fn stats() -> (usize, usize) {
    unsafe { (ALLOC.used_frames, ALLOC.total_frames) }
}
