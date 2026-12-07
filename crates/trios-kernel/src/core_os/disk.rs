//! TriDisk DMA Block Device Driver + Persistent `TriFS` Filesystem (`#![no_std]`).
//!
//! Disk Layout (2048 x 512B sectors = 1 MiB persistent image on host `output/trios_disk.img`):
//!   - Sector 0       : Superblock (`TRIOFS01`, persistent `boot_count`)
//!   - Sectors 1..=4  : Directory Table (32 x 64-byte `DirEntry` slots)
//!   - Sectors 16..   : File Data Slots (32 slots x 32 contiguous sectors = 16 KiB max per file)
//!
//! Unified path normalization allows Linux (`/disk/foo`), macOS (`/disk/foo`),
//! and Windows NT (`\??\C:\disk\foo` or `C:\disk\foo`) to read/write the SAME persistent files!

use crate::arch::outb;
use crate::arch::paging::phys_to_virt;
use crate::core_os::PersonalityKind;
use trios_formats::boot::{
    DiskCommand, DISK_DOORBELL_PORT, DISK_OP_FLUSH, DISK_OP_READ, DISK_OP_WRITE, DISK_SECTOR_SIZE,
};

const TRIFS_MAGIC: &[u8; 8] = b"TRIOFS01";
const DIR_START_SECTOR: u64 = 1;
const DIR_SECTORS: usize = 4;
pub const MAX_FILES: usize = 32;
const DATA_START_SECTOR: u32 = 16;
const SECTORS_PER_FILE: u32 = 32;
pub const MAX_FILE_SIZE: usize = (SECTORS_PER_FILE as usize) * (DISK_SECTOR_SIZE as usize); // 16 KiB

#[repr(C)]
#[derive(Clone, Copy)]
struct Superblock {
    magic: [u8; 8],
    version: u32,
    total_sectors: u32,
    boot_count: u64,
    _reserved: [u8; 488],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct DirEntry {
    pub used: u8,
    pub name_len: u8,
    pub owner_os: u8, // 0=Kernel, 1=Linux, 2=WindowsNT, 3=Darwin
    pub _pad: u8,
    pub size: u32,
    pub first_sector: u32,
    pub name: [u8; 44],
    pub _reserved: [u8; 8],
}

impl DirEntry {
    const fn empty() -> Self {
        Self {
            used: 0,
            name_len: 0,
            owner_os: 0,
            _pad: 0,
            size: 0,
            first_sector: 0,
            name: [0; 44],
            _reserved: [0; 8],
        }
    }

    pub fn name_str(&self) -> &str {
        let n = (self.name_len as usize).min(self.name.len());
        core::str::from_utf8(&self.name[..n]).unwrap_or("")
    }

    pub fn owner_tag(&self) -> &'static str {
        match self.owner_os {
            1 => "Linux",
            2 => "WinNT",
            3 => "macOS",
            _ => "Ring0",
        }
    }
}

pub fn owner_code(kind: PersonalityKind) -> u8 {
    match kind {
        PersonalityKind::Linux => 1,
        PersonalityKind::WindowsNt => 2,
        PersonalityKind::Darwin => 3,
    }
}

struct DiskState {
    ready: bool,
    cmd_phys: u64,
    dma_phys: u64,
    total_sectors: u64,
    boot_count: u64,
    formatted_fresh: bool,
    sector_reads: u64,
    sector_writes: u64,
    dir: [DirEntry; MAX_FILES],
}

static mut DISK: DiskState = DiskState {
    ready: false,
    cmd_phys: 0,
    dma_phys: 0,
    total_sectors: 0,
    boot_count: 0,
    formatted_fresh: false,
    sector_reads: 0,
    sector_writes: 0,
    dir: [DirEntry::empty(); MAX_FILES],
};

fn with_disk<R>(f: impl FnOnce(&mut DiskState) -> R) -> R {
    unsafe { f(&mut *(&raw mut DISK)) }
}

fn dma_exec(cmd_phys: u64, dma_phys: u64, opcode: u32, start_sector: u64, sector_count: u32) -> bool {
    let cmd = DiskCommand {
        opcode,
        status: 0xFFFF_FFFF,
        start_sector,
        sector_count,
        _pad: 0,
        data_phys: dma_phys,
    };
    let cmd_ptr = phys_to_virt(cmd_phys) as *mut DiskCommand;
    unsafe {
        core::ptr::write_volatile(cmd_ptr, cmd);
        outb(DISK_DOORBELL_PORT, 1);
        let done = core::ptr::read_volatile(cmd_ptr);
        done.status == 0
    }
}

fn read_sectors(d: &mut DiskState, start: u64, count: u32, dst: &mut [u8]) -> bool {
    let need = (count as usize) * (DISK_SECTOR_SIZE as usize);
    if !d.ready || dst.len() < need || count == 0 || count > 64 {
        return false;
    }
    if !dma_exec(d.cmd_phys, d.dma_phys, DISK_OP_READ, start, count) {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(phys_to_virt(d.dma_phys) as *const u8, dst.as_mut_ptr(), need);
    }
    d.sector_reads += count as u64;
    true
}

fn write_sectors(d: &mut DiskState, start: u64, count: u32, src: &[u8]) -> bool {
    let need = (count as usize) * (DISK_SECTOR_SIZE as usize);
    if !d.ready || src.len() < need || count == 0 || count > 64 {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(src.as_ptr(), phys_to_virt(d.dma_phys) as *mut u8, need);
    }
    if !dma_exec(d.cmd_phys, d.dma_phys, DISK_OP_WRITE, start, count) {
        return false;
    }
    d.sector_writes += count as u64;
    true
}

fn flush_disk(d: &mut DiskState) {
    if d.ready {
        let _ = dma_exec(d.cmd_phys, d.dma_phys, DISK_OP_FLUSH, 0, 0);
    }
}

fn sync_dir_to_disk(d: &mut DiskState) -> bool {
    let bytes = unsafe {
        core::slice::from_raw_parts(
            d.dir.as_ptr() as *const u8,
            DIR_SECTORS * (DISK_SECTOR_SIZE as usize),
        )
    };
    let ok = write_sectors(d, DIR_START_SECTOR, DIR_SECTORS as u32, bytes);
    flush_disk(d);
    ok
}

/// Initializes `TriDisk`, mounts existing `TriFS` or formats fresh on first boot,
/// and increments the persistent `boot_count` on sector 0!
pub fn init(cmd_phys: u64, dma_phys: u64, total_sectors: u64) {
    if cmd_phys == 0 || dma_phys == 0 || total_sectors < 64 {
        return;
    }
    with_disk(|d| {
        d.ready = true;
        d.cmd_phys = cmd_phys;
        d.dma_phys = dma_phys;
        d.total_sectors = total_sectors;

        let mut sb_buf = [0u8; 512];
        if !read_sectors(d, 0, 1, &mut sb_buf) {
            d.ready = false;
            return;
        }
        let mut sb = unsafe { core::ptr::read_unaligned(sb_buf.as_ptr() as *const Superblock) };

        if &sb.magic != TRIFS_MAGIC {
            // First-ever boot on blank disk image: format TriFS!
            d.formatted_fresh = true;
            sb = Superblock {
                magic: *TRIFS_MAGIC,
                version: 1,
                total_sectors: total_sectors as u32,
                boot_count: 1,
                _reserved: [0; 488],
            };
            d.dir = [DirEntry::empty(); MAX_FILES];
            let _ = sync_dir_to_disk(d);
        } else {
            d.formatted_fresh = false;
            sb.boot_count = sb.boot_count.saturating_add(1);
            let mut dir_buf = [0u8; DIR_SECTORS * 512];
            if read_sectors(d, DIR_START_SECTOR, DIR_SECTORS as u32, &mut dir_buf) {
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        dir_buf.as_ptr(),
                        d.dir.as_mut_ptr() as *mut u8,
                        dir_buf.len(),
                    );
                }
            }
        }

        d.boot_count = sb.boot_count;
        unsafe {
            core::ptr::write_unaligned(sb_buf.as_mut_ptr() as *mut Superblock, sb);
        }
        let _ = write_sectors(d, 0, 1, &sb_buf);
        flush_disk(d);
    });
}

/// Normalizes POSIX (`/disk/foo`) AND Windows NT (`\??\C:\disk\foo`, `C:\disk\foo`, `\disk\foo`) paths.
pub fn normalize_disk_path(raw: &str) -> Option<&str> {
    let s = raw.trim().trim_end_matches('\0');
    let rest = s
        .strip_prefix("/disk/")
        .or_else(|| s.strip_prefix("\\??\\C:\\disk\\"))
        .or_else(|| s.strip_prefix("C:\\disk\\"))
        .or_else(|| s.strip_prefix("c:\\disk\\"))
        .or_else(|| s.strip_prefix("\\disk\\"))?;
    if rest.is_empty() || rest.len() > 44 || rest.contains('/') || rest.contains('\\') {
        return None;
    }
    Some(rest)
}

/// Opens an existing file on `/disk/` or creates it when `create == true`. Returns `slot_idx`.
pub fn open_file(name: &str, create: bool, truncate: bool, owner_os: u8) -> Option<u8> {
    with_disk(|d| {
        if !d.ready {
            return None;
        }
        // Check existing entry
        for (idx, entry) in d.dir.iter_mut().enumerate() {
            if entry.used == 1 && entry.name_str() == name {
                if truncate {
                    entry.size = 0;
                    let _ = sync_dir_to_disk(d);
                }
                return Some(idx as u8);
            }
        }
        if !create {
            return None;
        }
        // Allocate free directory slot
        let slot = d.dir.iter().position(|e| e.used == 0)?;
        let nb = name.as_bytes();
        let nlen = nb.len().min(44);
        let mut entry = DirEntry::empty();
        entry.used = 1;
        entry.name_len = nlen as u8;
        entry.owner_os = owner_os;
        entry.size = 0;
        entry.first_sector = DATA_START_SECTOR + (slot as u32) * SECTORS_PER_FILE;
        entry.name[..nlen].copy_from_slice(&nb[..nlen]);
        d.dir[slot] = entry;
        let _ = sync_dir_to_disk(d);
        Some(slot as u8)
    })
}

/// Reads bytes from file `slot` starting at `offset`. Returns bytes read.
pub fn read_file(slot: u8, offset: usize, dst: &mut [u8]) -> usize {
    with_disk(|d| {
        let idx = slot as usize;
        if !d.ready || idx >= MAX_FILES || d.dir[idx].used == 0 {
            return 0;
        }
        let file_size = d.dir[idx].size as usize;
        if offset >= file_size || dst.is_empty() {
            return 0;
        }
        let to_read = (file_size - offset).min(dst.len());
        let first_sec = d.dir[idx].first_sector as u64;
        let start_rel_sec = offset / 512;
        let end_rel_sec = (offset + to_read + 511) / 512;
        let sec_count = (end_rel_sec - start_rel_sec) as u32;

        // Read into a stack bounce buffer (up to 4 KiB per chunk)
        let mut copied = 0usize;
        let mut cur_off = offset;
        let _ = sec_count;
        while copied < to_read {
            let rel_sec = cur_off / 512;
            let in_sec_off = cur_off % 512;
            let chunk = (512 - in_sec_off).min(to_read - copied);
            let mut sec_buf = [0u8; 512];
            if !read_sectors(d, first_sec + rel_sec as u64, 1, &mut sec_buf) {
                break;
            }
            dst[copied..copied + chunk].copy_from_slice(&sec_buf[in_sec_off..in_sec_off + chunk]);
            copied += chunk;
            cur_off += chunk;
        }
        copied
    })
}

/// Writes `data` into file `slot` at `offset` (or appends when `append == true`). Persists immediately!
pub fn write_file(slot: u8, offset: usize, append: bool, data: &[u8]) -> usize {
    with_disk(|d| {
        let idx = slot as usize;
        if !d.ready || idx >= MAX_FILES || d.dir[idx].used == 0 || data.is_empty() {
            return 0;
        }
        let write_pos = if append {
            d.dir[idx].size as usize
        } else {
            offset
        };
        if write_pos >= MAX_FILE_SIZE {
            return 0;
        }
        let to_write = data.len().min(MAX_FILE_SIZE - write_pos);
        let first_sec = d.dir[idx].first_sector as u64;

        let mut written = 0usize;
        let mut cur_off = write_pos;
        while written < to_write {
            let rel_sec = cur_off / 512;
            let in_sec_off = cur_off % 512;
            let chunk = (512 - in_sec_off).min(to_write - written);
            let mut sec_buf = [0u8; 512];
            if in_sec_off != 0 || chunk < 512 {
                let _ = read_sectors(d, first_sec + rel_sec as u64, 1, &mut sec_buf);
            }
            sec_buf[in_sec_off..in_sec_off + chunk]
                .copy_from_slice(&data[written..written + chunk]);
            if !write_sectors(d, first_sec + rel_sec as u64, 1, &sec_buf) {
                break;
            }
            written += chunk;
            cur_off += chunk;
        }

        let new_end = (write_pos + written) as u32;
        if new_end > d.dir[idx].size {
            d.dir[idx].size = new_end;
        }
        let _ = sync_dir_to_disk(d);
        written
    })
}

pub fn delete_file(name: &str) -> bool {
    with_disk(|d| {
        if !d.ready {
            return false;
        }
        for entry in d.dir.iter_mut() {
            if entry.used == 1 && entry.name_str() == name {
                *entry = DirEntry::empty();
                return sync_dir_to_disk(d);
            }
        }
        false
    })
}

pub fn stats() -> (bool, u64, u64, u64, u64, usize, bool) {
    with_disk(|d| {
        let files = d.dir.iter().filter(|e| e.used == 1).count();
        (
            d.ready,
            d.boot_count,
            d.total_sectors,
            d.sector_reads,
            d.sector_writes,
            files,
            d.formatted_fresh,
        )
    })
}

pub fn snapshot_dir() -> [DirEntry; MAX_FILES] {
    with_disk(|d| d.dir)
}
