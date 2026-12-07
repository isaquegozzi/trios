#![no_std]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod boot;
pub mod elf64;
pub mod macho64;
pub mod pe32plus;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryFormat {
    Elf64,
    Pe32Plus,
    MachO64,
}

impl BinaryFormat {
    pub const fn name(self) -> &'static str {
        match self {
            BinaryFormat::Elf64 => "ELF64 (Linux)",
            BinaryFormat::Pe32Plus => "PE32+ (Windows NT)",
            BinaryFormat::MachO64 => "Mach-O 64-bit (macOS Darwin)",
        }
    }

    pub const fn short_tag(self) -> &'static str {
        match self {
            BinaryFormat::Elf64 => "LINUX/ELF64",
            BinaryFormat::Pe32Plus => "WIN64/PE32+",
            BinaryFormat::MachO64 => "DARWIN/MACH-O",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatError {
    TooSmall,
    UnknownMagic,
    UnsupportedArch,
    InvalidHeader,
    OutOfBounds,
    TooManySegments,
    MissingEntryPoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadSegment {
    pub vaddr: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub mem_size: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BinaryDetail {
    Elf {
        machine: u16,
        phnum: u16,
        osabi: u8,
    },
    Pe {
        machine: u16,
        subsystem: u16,
        sections: u16,
        entry_rva: u32,
    },
    MachO {
        cputype: u32,
        filetype: u32,
        ncmds: u32,
        uses_unixthread: bool,
    },
}

pub const MAX_SEGMENTS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedBinary {
    pub format: BinaryFormat,
    pub entry_point: u64,
    pub image_base: u64,
    pub segments: [Option<LoadSegment>; MAX_SEGMENTS],
    pub segment_count: usize,
    pub detail: BinaryDetail,
}

impl ParsedBinary {
    pub fn segments(&self) -> impl Iterator<Item = &LoadSegment> {
        self.segments[..self.segment_count]
            .iter()
            .filter_map(|s| s.as_ref())
    }
}

pub fn detect_format(bytes: &[u8]) -> Option<BinaryFormat> {
    if bytes.len() >= 5 && &bytes[0..4] == b"\x7fELF" && bytes[4] == 2 {
        return Some(BinaryFormat::Elf64);
    }
    if bytes.len() >= 0x40 && &bytes[0..2] == b"MZ" {
        let pe_off = read_u32_le(bytes, 0x3C)? as usize;
        if bytes.len() >= pe_off + 26
            && &bytes[pe_off..pe_off + 4] == b"PE\0\0"
            && read_u16_le(bytes, pe_off + 24)? == 0x020B
        {
            return Some(BinaryFormat::Pe32Plus);
        }
    }
    if bytes.len() >= 4 && read_u32_le(bytes, 0) == Some(0xFEED_FACF) {
        return Some(BinaryFormat::MachO64);
    }
    None
}

pub fn parse_binary(bytes: &[u8]) -> Result<ParsedBinary, FormatError> {
    match detect_format(bytes) {
        Some(BinaryFormat::Elf64) => elf64::parse(bytes),
        Some(BinaryFormat::Pe32Plus) => pe32plus::parse(bytes),
        Some(BinaryFormat::MachO64) => macho64::parse(bytes),
        None => Err(FormatError::UnknownMagic),
    }
}

#[inline]
pub(crate) fn read_u16_le(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

#[inline]
pub(crate) fn read_u32_le(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

#[inline]
pub(crate) fn read_u64_le(bytes: &[u8], offset: usize) -> Option<u64> {
    let slice = bytes.get(offset..offset + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_elf64() {
        let bin = elf64::build_executable(0x0040_0000, 0x10, &[0x90, 0x0F, 0x05]);
        let parsed = parse_binary(&bin).expect("valid ELF64");
        assert_eq!(parsed.format, BinaryFormat::Elf64);
        assert_eq!(parsed.entry_point, 0x0040_0010);
        assert_eq!(parsed.segment_count, 1);
    }

    #[test]
    fn roundtrip_pe32plus() {
        let bin = pe32plus::build_executable(0x0040_0000, 0x1000, 0, &[0x0F, 0x05], 0x2000, b"hi");
        let parsed = parse_binary(&bin).expect("valid PE32+");
        assert_eq!(parsed.format, BinaryFormat::Pe32Plus);
        assert_eq!(parsed.entry_point, 0x0040_1000);
        assert_eq!(parsed.segment_count, 2);
    }

    #[test]
    fn roundtrip_macho64() {
        let bin = macho64::build_executable(0x0040_0000, 0x20, &[0x90, 0x0F, 0x05]);
        let parsed = parse_binary(&bin).expect("valid Mach-O 64-bit");
        assert_eq!(parsed.format, BinaryFormat::MachO64);
        assert_eq!(parsed.entry_point, 0x0040_0020);
        assert_eq!(parsed.segment_count, 1);
    }

    #[test]
    fn rejects_unknown_magic() {
        assert_eq!(parse_binary(b"NOT_A_BINARY"), Err(FormatError::UnknownMagic));
    }
}
