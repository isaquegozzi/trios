//! Shared bare-metal boot protocol between `trios-vmm` and `trios-kernel` (v0.3).

pub const BOOT_INFO_MAGIC: u64 = 0x5452_494F_5330_3033; // "TRIOS003"
pub const BOOT_INFO_PHYS_ADDR: u64 = 0x0001_0000;

pub const EXT_BIN_STAGING_BASE: u64 = 0x0080_0000;
pub const EXT_BIN_STAGING_LIMIT: u64 = 0x00C0_0000; // 4 MiB staging for --exec binaries

pub const FB_PHYS_ADDR: u64 = 0x00C0_0000; // 2 MiB linear 32-bit ARGB framebuffer (0xC00000..0xE00000)
pub const FB_WIDTH: u32 = 800;
pub const FB_HEIGHT: u32 = 500;
pub const FB_FLUSH_PORT: u16 = 0xF5;

pub const FRAME_ALLOC_START: u64 = 0x0100_0000; // 16 MiB
pub const GUEST_RAM_SIZE: u64 = 0x0400_0000; // 64 MiB

pub const BOOT_FLAG_DEMO_EXIT: u64 = 1 << 0;
pub const BOOT_FLAG_SKIP_SHOWCASE: u64 = 1 << 1;

pub const MAX_EXT_BINS: usize = 8;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct ExtBinaryDesc {
    pub name: [u8; 64],
    pub name_len: u32,
    pub _pad: u32,
    pub phys_addr: u64,
    pub size: u64,
}

impl ExtBinaryDesc {
    pub const fn empty() -> Self {
        Self {
            name: [0; 64],
            name_len: 0,
            _pad: 0,
            phys_addr: 0,
            size: 0,
        }
    }

    pub fn name_str(&self) -> &str {
        let len = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..len]).unwrap_or("ext")
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct BootInfo {
    pub magic: u64,
    pub flags: u64,
    pub total_ram: u64,
    pub frame_alloc_start: u64,
    pub frame_alloc_end: u64,
    pub fb_phys: u64,
    pub fb_width: u32,
    pub fb_height: u32,
    pub fb_stride: u32,
    pub timer_hz: u32,
    pub ext_bin_count: u32,
    pub _pad: u32,
    pub ext_bins: [ExtBinaryDesc; MAX_EXT_BINS],
}

impl BootInfo {
    pub const fn empty() -> Self {
        Self {
            magic: BOOT_INFO_MAGIC,
            flags: 0,
            total_ram: GUEST_RAM_SIZE,
            frame_alloc_start: FRAME_ALLOC_START,
            frame_alloc_end: GUEST_RAM_SIZE,
            fb_phys: FB_PHYS_ADDR,
            fb_width: FB_WIDTH,
            fb_height: FB_HEIGHT,
            fb_stride: FB_WIDTH,
            timer_hz: 250,
            ext_bin_count: 0,
            _pad: 0,
            ext_bins: [ExtBinaryDesc::empty(); MAX_EXT_BINS],
        }
    }
}
