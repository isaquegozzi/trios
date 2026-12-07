//! Host-side persistent virtual block device backend (`TriDisk`) for `trios-vmm`.
//! Backed by a real host file (default `output/trios_disk.img`, 1 MiB = 2048 x 512B sectors)
//! executing DMA sector transfers straight into/out of guest physical RAM on port `0xF6`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use trios_formats::boot::{
    DiskCommand, DISK_CMD_PHYS_ADDR, DISK_OP_FLUSH, DISK_OP_READ, DISK_OP_WRITE, DISK_SECTOR_SIZE,
    DISK_TOTAL_SECTORS,
};

pub struct VirtualDisk {
    file: File,
    total_sectors: u64,
}

impl VirtualDisk {
    pub fn open_or_create(path: &Path) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .open(path)?;
        let expected_len = DISK_TOTAL_SECTORS * (DISK_SECTOR_SIZE as u64);
        if file.metadata()?.len() < expected_len {
            file.set_len(expected_len)?;
        }
        Ok(Self {
            file,
            total_sectors: DISK_TOTAL_SECTORS,
        })
    }

    pub fn sectors(&self) -> u64 {
        self.total_sectors
    }

    /// Services a DMA `DiskCommand` at `DISK_CMD_PHYS_ADDR` inside guest RAM.
    pub fn handle_doorbell(&mut self, guest_ram: &mut [u8]) {
        let cmd_off = DISK_CMD_PHYS_ADDR as usize;
        let cmd_size = std::mem::size_of::<DiskCommand>();
        if cmd_off + cmd_size > guest_ram.len() {
            return;
        }

        let mut cmd = unsafe {
            std::ptr::read_unaligned(guest_ram.as_ptr().add(cmd_off) as *const DiskCommand)
        };

        cmd.status = match cmd.opcode {
            DISK_OP_READ => self.do_read(&cmd, guest_ram),
            DISK_OP_WRITE => self.do_write(&cmd, guest_ram),
            DISK_OP_FLUSH => match self.file.sync_data() {
                Ok(()) => 0,
                Err(_) => 3,
            },
            _ => 1,
        };

        unsafe {
            std::ptr::write_unaligned(guest_ram.as_mut_ptr().add(cmd_off) as *mut DiskCommand, cmd);
        }
    }

    fn validate_transfer(&self, cmd: &DiskCommand, ram_len: usize) -> Option<(u64, usize, usize)> {
        if cmd.sector_count == 0 || cmd.sector_count > 128 {
            return None;
        }
        let end_sec = cmd.start_sector.checked_add(cmd.sector_count as u64)?;
        if end_sec > self.total_sectors {
            return None;
        }
        let byte_len = (cmd.sector_count as usize) * (DISK_SECTOR_SIZE as usize);
        let dma_off = cmd.data_phys as usize;
        if dma_off.checked_add(byte_len)? > ram_len {
            return None;
        }
        let file_off = cmd.start_sector * (DISK_SECTOR_SIZE as u64);
        Some((file_off, dma_off, byte_len))
    }

    fn do_read(&mut self, cmd: &DiskCommand, guest_ram: &mut [u8]) -> u32 {
        let Some((file_off, dma_off, byte_len)) = self.validate_transfer(cmd, guest_ram.len())
        else {
            return 2;
        };
        if self.file.seek(SeekFrom::Start(file_off)).is_err() {
            return 3;
        }
        if self
            .file
            .read_exact(&mut guest_ram[dma_off..dma_off + byte_len])
            .is_err()
        {
            return 3;
        }
        0
    }

    fn do_write(&mut self, cmd: &DiskCommand, guest_ram: &[u8]) -> u32 {
        let Some((file_off, dma_off, byte_len)) = self.validate_transfer(cmd, guest_ram.len())
        else {
            return 2;
        };
        if self.file.seek(SeekFrom::Start(file_off)).is_err() {
            return 3;
        }
        if self
            .file
            .write_all(&guest_ram[dma_off..dma_off + byte_len])
            .is_err()
        {
            return 3;
        }
        0
    }
}
