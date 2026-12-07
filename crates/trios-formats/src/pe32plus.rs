use crate::{
    read_u16_le, read_u32_le, read_u64_le, BinaryDetail, BinaryFormat, FormatError, LoadSegment,
    ParsedBinary, MAX_SEGMENTS,
};

pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const PE32PLUS_MAGIC: u16 = 0x020B;
pub const IMAGE_SUBSYSTEM_WINDOWS_CUI: u16 = 3;

pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;

pub fn parse(bytes: &[u8]) -> Result<ParsedBinary, FormatError> {
    if bytes.len() < 0x40 || &bytes[0..2] != b"MZ" {
        return Err(FormatError::UnknownMagic);
    }

    let pe_off = read_u32_le(bytes, 0x3C).ok_or(FormatError::InvalidHeader)? as usize;
    if pe_off + 24 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(FormatError::InvalidHeader);
    }

    // COFF File Header starts at pe_off + 4 (20 bytes)
    let coff_off = pe_off + 4;
    let machine = read_u16_le(bytes, coff_off).ok_or(FormatError::InvalidHeader)?;
    if machine != IMAGE_FILE_MACHINE_AMD64 {
        return Err(FormatError::UnsupportedArch);
    }
    let num_sections = read_u16_le(bytes, coff_off + 2).ok_or(FormatError::InvalidHeader)?;
    let opt_hdr_size =
        read_u16_le(bytes, coff_off + 16).ok_or(FormatError::InvalidHeader)? as usize;

    // Optional Header (PE32+) starts at pe_off + 24
    let opt_off = coff_off + 20;
    if opt_hdr_size < 112 || opt_off + opt_hdr_size > bytes.len() {
        return Err(FormatError::InvalidHeader);
    }

    let opt_magic = read_u16_le(bytes, opt_off).ok_or(FormatError::InvalidHeader)?;
    if opt_magic != PE32PLUS_MAGIC {
        return Err(FormatError::UnsupportedArch);
    }

    let entry_rva = read_u32_le(bytes, opt_off + 16).ok_or(FormatError::InvalidHeader)?;
    let image_base = read_u64_le(bytes, opt_off + 24).ok_or(FormatError::InvalidHeader)?;
    let subsystem = read_u16_le(bytes, opt_off + 68).ok_or(FormatError::InvalidHeader)?;

    let sec_table_off = opt_off + opt_hdr_size;
    let mut segments = [None; MAX_SEGMENTS];
    let mut segment_count = 0;

    for i in 0..(num_sections as usize) {
        let s_off = sec_table_off + i * 40;
        if s_off + 40 > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }
        if segment_count >= MAX_SEGMENTS {
            return Err(FormatError::TooManySegments);
        }

        let virtual_size = read_u32_le(bytes, s_off + 8).ok_or(FormatError::OutOfBounds)? as usize;
        let virtual_addr = read_u32_le(bytes, s_off + 12).ok_or(FormatError::OutOfBounds)? as u64;
        let raw_size = read_u32_le(bytes, s_off + 16).ok_or(FormatError::OutOfBounds)? as usize;
        let raw_ptr = read_u32_le(bytes, s_off + 20).ok_or(FormatError::OutOfBounds)? as usize;
        let characteristics = read_u32_le(bytes, s_off + 36).ok_or(FormatError::OutOfBounds)?;

        if raw_ptr.checked_add(raw_size).ok_or(FormatError::OutOfBounds)? > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }

        let mem_size = if virtual_size > raw_size {
            virtual_size
        } else {
            raw_size
        };

        segments[segment_count] = Some(LoadSegment {
            vaddr: image_base + virtual_addr,
            file_offset: raw_ptr,
            file_size: raw_size,
            mem_size,
            readable: (characteristics & IMAGE_SCN_MEM_READ) != 0,
            writable: (characteristics & IMAGE_SCN_MEM_WRITE) != 0,
            executable: (characteristics & IMAGE_SCN_MEM_EXECUTE) != 0,
        });
        segment_count += 1;
    }

    if segment_count == 0 {
        return Err(FormatError::InvalidHeader);
    }

    Ok(ParsedBinary {
        format: BinaryFormat::Pe32Plus,
        entry_point: image_base + entry_rva as u64,
        image_base,
        segments,
        segment_count,
        detail: BinaryDetail::Pe {
            machine,
            subsystem,
            sections: num_sections,
            entry_rva,
        },
    })
}

#[cfg(feature = "alloc")]
pub fn build_executable(
    image_base: u64,
    text_rva: u32,
    entry_offset_in_text: u32,
    text_bytes: &[u8],
    rdata_rva: u32,
    rdata_bytes: &[u8],
) -> alloc::vec::Vec<u8> {
    use alloc::vec;

    fn align_up(v: usize, align: usize) -> usize {
        (v + align - 1) & !(align - 1)
    }

    let file_align = 0x200usize;
    let sec_align = 0x1000usize;

    let pe_off = 0x80usize;
    let opt_hdr_size = 240usize; // Standard PE32+ Optional Header (112 + 16*8 data dirs)
    let num_sections = 2usize; // .text + .rdata
    let headers_raw_end = pe_off + 4 + 20 + opt_hdr_size + num_sections * 40;
    let size_of_headers = align_up(headers_raw_end, file_align);

    let text_raw_ptr = size_of_headers;
    let text_raw_size = align_up(text_bytes.len().max(1), file_align);
    let rdata_raw_ptr = text_raw_ptr + text_raw_size;
    let rdata_raw_size = align_up(rdata_bytes.len().max(1), file_align);

    let total_file_size = rdata_raw_ptr + rdata_raw_size;
    let size_of_image = align_up(rdata_rva as usize + rdata_bytes.len().max(1), sec_align);

    let mut out = vec![0u8; total_file_size];

    // DOS Header ("MZ") + e_lfanew = 0x80
    out[0..2].copy_from_slice(b"MZ");
    out[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());

    // PE signature
    out[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");

    // COFF File Header
    let coff = pe_off + 4;
    out[coff..coff + 2].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
    out[coff + 2..coff + 4].copy_from_slice(&(num_sections as u16).to_le_bytes());
    out[coff + 16..coff + 18].copy_from_slice(&(opt_hdr_size as u16).to_le_bytes());
    // Characteristics: EXECUTABLE_IMAGE (0x0002) | LARGE_ADDRESS_AWARE (0x0020)
    out[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes());

    // Optional Header (PE32+)
    let opt = coff + 20;
    out[opt..opt + 2].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
    out[opt + 2] = 14; // MajorLinkerVersion
    out[opt + 4..opt + 8].copy_from_slice(&(text_raw_size as u32).to_le_bytes()); // SizeOfCode
    out[opt + 8..opt + 12].copy_from_slice(&(rdata_raw_size as u32).to_le_bytes()); // SizeOfInitializedData
    out[opt + 16..opt + 20].copy_from_slice(&(text_rva + entry_offset_in_text).to_le_bytes()); // AddressOfEntryPoint
    out[opt + 20..opt + 24].copy_from_slice(&text_rva.to_le_bytes()); // BaseOfCode
    out[opt + 24..opt + 32].copy_from_slice(&image_base.to_le_bytes()); // ImageBase
    out[opt + 32..opt + 36].copy_from_slice(&(sec_align as u32).to_le_bytes()); // SectionAlignment
    out[opt + 36..opt + 40].copy_from_slice(&(file_align as u32).to_le_bytes()); // FileAlignment
    out[opt + 40..opt + 42].copy_from_slice(&10u16.to_le_bytes()); // MajorOperatingSystemVersion (Win10)
    out[opt + 48..opt + 50].copy_from_slice(&10u16.to_le_bytes()); // MajorSubsystemVersion
    out[opt + 56..opt + 60].copy_from_slice(&(size_of_image as u32).to_le_bytes()); // SizeOfImage
    out[opt + 60..opt + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes()); // SizeOfHeaders
    out[opt + 68..opt + 70].copy_from_slice(&IMAGE_SUBSYSTEM_WINDOWS_CUI.to_le_bytes());
    out[opt + 72..opt + 80].copy_from_slice(&0x100000u64.to_le_bytes()); // SizeOfStackReserve
    out[opt + 80..opt + 88].copy_from_slice(&0x1000u64.to_le_bytes()); // SizeOfStackCommit
    out[opt + 88..opt + 96].copy_from_slice(&0x100000u64.to_le_bytes()); // SizeOfHeapReserve
    out[opt + 96..opt + 104].copy_from_slice(&0x1000u64.to_le_bytes()); // SizeOfHeapCommit
    out[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // Section 0: .text
    let s0 = opt + opt_hdr_size;
    out[s0..s0 + 5].copy_from_slice(b".text");
    out[s0 + 8..s0 + 12].copy_from_slice(&(text_bytes.len() as u32).to_le_bytes());
    out[s0 + 12..s0 + 16].copy_from_slice(&text_rva.to_le_bytes());
    out[s0 + 16..s0 + 20].copy_from_slice(&(text_raw_size as u32).to_le_bytes());
    out[s0 + 20..s0 + 24].copy_from_slice(&(text_raw_ptr as u32).to_le_bytes());
    out[s0 + 36..s0 + 40].copy_from_slice(
        &(IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ).to_le_bytes(),
    );

    // Section 1: .rdata
    let s1 = s0 + 40;
    out[s1..s1 + 6].copy_from_slice(b".rdata");
    out[s1 + 8..s1 + 12].copy_from_slice(&(rdata_bytes.len() as u32).to_le_bytes());
    out[s1 + 12..s1 + 16].copy_from_slice(&rdata_rva.to_le_bytes());
    out[s1 + 16..s1 + 20].copy_from_slice(&(rdata_raw_size as u32).to_le_bytes());
    out[s1 + 20..s1 + 24].copy_from_slice(&(rdata_raw_ptr as u32).to_le_bytes());
    out[s1 + 36..s1 + 40].copy_from_slice(
        &(IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE).to_le_bytes(),
    );

    out[text_raw_ptr..text_raw_ptr + text_bytes.len()].copy_from_slice(text_bytes);
    out[rdata_raw_ptr..rdata_raw_ptr + rdata_bytes.len()].copy_from_slice(rdata_bytes);
    out
}
