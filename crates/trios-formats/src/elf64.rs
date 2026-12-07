use crate::{
    read_u16_le, read_u32_le, read_u64_le, BinaryDetail, BinaryFormat, FormatError, LoadSegment,
    ParsedBinary, MAX_SEGMENTS,
};

pub const ELF_MAGIC: &[u8; 4] = b"\x7fELF";
pub const ELFCLASS64: u8 = 2;
pub const ELFDATA2LSB: u8 = 1;
pub const EM_X86_64: u16 = 0x3E;
pub const PT_LOAD: u32 = 1;
pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub fn parse(bytes: &[u8]) -> Result<ParsedBinary, FormatError> {
    if bytes.len() < 64 {
        return Err(FormatError::TooSmall);
    }
    if &bytes[0..4] != ELF_MAGIC {
        return Err(FormatError::UnknownMagic);
    }
    if bytes[4] != ELFCLASS64 || bytes[5] != ELFDATA2LSB {
        return Err(FormatError::UnsupportedArch);
    }

    let osabi = bytes[7];
    let machine = read_u16_le(bytes, 18).ok_or(FormatError::InvalidHeader)?;
    if machine != EM_X86_64 {
        return Err(FormatError::UnsupportedArch);
    }

    let entry_point = read_u64_le(bytes, 24).ok_or(FormatError::InvalidHeader)?;
    let phoff = read_u64_le(bytes, 32).ok_or(FormatError::InvalidHeader)? as usize;
    let phentsize = read_u16_le(bytes, 54).ok_or(FormatError::InvalidHeader)? as usize;
    let phnum = read_u16_le(bytes, 56).ok_or(FormatError::InvalidHeader)?;

    if phentsize < 56 {
        return Err(FormatError::InvalidHeader);
    }

    let mut segments = [None; MAX_SEGMENTS];
    let mut segment_count = 0;
    let mut image_base = u64::MAX;

    for i in 0..(phnum as usize) {
        let off = phoff
            .checked_add(i.checked_mul(phentsize).ok_or(FormatError::OutOfBounds)?)
            .ok_or(FormatError::OutOfBounds)?;
        if off + 56 > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }

        let p_type = read_u32_le(bytes, off).ok_or(FormatError::OutOfBounds)?;
        if p_type != PT_LOAD {
            continue;
        }
        if segment_count >= MAX_SEGMENTS {
            return Err(FormatError::TooManySegments);
        }

        let p_flags = read_u32_le(bytes, off + 4).ok_or(FormatError::OutOfBounds)?;
        let p_offset = read_u64_le(bytes, off + 8).ok_or(FormatError::OutOfBounds)? as usize;
        let p_vaddr = read_u64_le(bytes, off + 16).ok_or(FormatError::OutOfBounds)?;
        let p_filesz = read_u64_le(bytes, off + 32).ok_or(FormatError::OutOfBounds)? as usize;
        let p_memsz = read_u64_le(bytes, off + 40).ok_or(FormatError::OutOfBounds)? as usize;

        if p_offset.checked_add(p_filesz).ok_or(FormatError::OutOfBounds)? > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }
        if p_memsz < p_filesz {
            return Err(FormatError::InvalidHeader);
        }

        if p_vaddr < image_base {
            image_base = p_vaddr;
        }

        segments[segment_count] = Some(LoadSegment {
            vaddr: p_vaddr,
            file_offset: p_offset,
            file_size: p_filesz,
            mem_size: p_memsz,
            readable: (p_flags & PF_R) != 0,
            writable: (p_flags & PF_W) != 0,
            executable: (p_flags & PF_X) != 0,
        });
        segment_count += 1;
    }

    if segment_count == 0 {
        return Err(FormatError::InvalidHeader);
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Elf64,
        entry_point,
        image_base,
        segments,
        segment_count,
        detail: BinaryDetail::Elf {
            machine,
            phnum,
            osabi,
        },
    })
}

#[cfg(feature = "alloc")]
pub fn build_executable(base_vaddr: u64, entry_offset: u64, payload: &[u8]) -> alloc::vec::Vec<u8> {
    use alloc::vec;

    // Layout:
    //   0x0000..0x0040: ELF64 Header (64 bytes)
    //   0x0040..0x0078: 1 Program Header (PT_LOAD, 56 bytes)
    //   0x1000..      : Payload mapped at `base_vaddr`
    let payload_file_off = 0x1000usize;
    let total_len = payload_file_off + payload.len();
    let mut out = vec![0u8; total_len];

    // e_ident
    out[0..4].copy_from_slice(ELF_MAGIC);
    out[4] = ELFCLASS64;
    out[5] = ELFDATA2LSB;
    out[6] = 1; // EV_CURRENT
    out[7] = 3; // ELFOSABI_LINUX

    // e_type = ET_EXEC (2), e_machine = EM_X86_64 (0x3E), e_version = 1
    out[16..18].copy_from_slice(&2u16.to_le_bytes());
    out[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    out[20..24].copy_from_slice(&1u32.to_le_bytes());

    // e_entry, e_phoff, e_shoff
    out[24..32].copy_from_slice(&(base_vaddr + entry_offset).to_le_bytes());
    out[32..40].copy_from_slice(&64u64.to_le_bytes());
    out[40..48].copy_from_slice(&0u64.to_le_bytes());

    // e_flags, e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx
    out[48..52].copy_from_slice(&0u32.to_le_bytes());
    out[52..54].copy_from_slice(&64u16.to_le_bytes());
    out[54..56].copy_from_slice(&56u16.to_le_bytes());
    out[56..58].copy_from_slice(&1u16.to_le_bytes());
    out[58..60].copy_from_slice(&64u16.to_le_bytes());
    out[60..62].copy_from_slice(&0u16.to_le_bytes());
    out[62..64].copy_from_slice(&0u16.to_le_bytes());

    // Program header (PT_LOAD, RWX)
    let ph = 64;
    out[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    out[ph + 4..ph + 8].copy_from_slice(&(PF_R | PF_W | PF_X).to_le_bytes());
    out[ph + 8..ph + 16].copy_from_slice(&(payload_file_off as u64).to_le_bytes());
    out[ph + 16..ph + 24].copy_from_slice(&base_vaddr.to_le_bytes());
    out[ph + 24..ph + 32].copy_from_slice(&base_vaddr.to_le_bytes());
    out[ph + 32..ph + 40].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    out[ph + 40..ph + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    out[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    out[payload_file_off..payload_file_off + payload.len()].copy_from_slice(payload);
    out
}
