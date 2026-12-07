use crate::{
    read_u32_le, read_u64_le, BinaryDetail, BinaryFormat, FormatError, LoadSegment, ParsedBinary,
    MAX_SEGMENTS,
};

pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
pub const CPU_TYPE_X86_64: u32 = 0x0100_0007;
pub const CPU_SUBTYPE_X86_64_ALL: u32 = 3;
pub const MH_EXECUTE: u32 = 2;

pub const LC_UNIXTHREAD: u32 = 0x05;
pub const LC_SEGMENT_64: u32 = 0x19;
pub const LC_MAIN: u32 = 0x8000_0028;

pub const X86_THREAD_STATE64: u32 = 4;
pub const X86_THREAD_STATE64_COUNT: u32 = 42; // 21 u64 registers

pub const VM_PROT_READ: u32 = 1;
pub const VM_PROT_WRITE: u32 = 2;
pub const VM_PROT_EXECUTE: u32 = 4;

pub fn parse(bytes: &[u8]) -> Result<ParsedBinary, FormatError> {
    if bytes.len() < 32 {
        return Err(FormatError::TooSmall);
    }

    let magic = read_u32_le(bytes, 0).ok_or(FormatError::TooSmall)?;
    if magic != MH_MAGIC_64 {
        return Err(FormatError::UnknownMagic);
    }

    let cputype = read_u32_le(bytes, 4).ok_or(FormatError::InvalidHeader)?;
    if cputype != CPU_TYPE_X86_64 {
        return Err(FormatError::UnsupportedArch);
    }
    let filetype = read_u32_le(bytes, 12).ok_or(FormatError::InvalidHeader)?;
    let ncmds = read_u32_le(bytes, 16).ok_or(FormatError::InvalidHeader)?;
    let sizeofcmds = read_u32_le(bytes, 20).ok_or(FormatError::InvalidHeader)? as usize;

    if 32usize.checked_add(sizeofcmds).ok_or(FormatError::OutOfBounds)? > bytes.len() {
        return Err(FormatError::OutOfBounds);
    }

    let mut segments = [None; MAX_SEGMENTS];
    let mut segment_count = 0;
    let mut text_vmaddr: Option<u64> = None;
    let mut entry_point: Option<u64> = None;
    let mut lc_main_entryoff: Option<u64> = None;
    let mut uses_unixthread = false;

    let mut offset = 32usize;
    for _ in 0..ncmds {
        if offset + 8 > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }
        let cmd = read_u32_le(bytes, offset).ok_or(FormatError::OutOfBounds)?;
        let cmdsize = read_u32_le(bytes, offset + 4).ok_or(FormatError::OutOfBounds)? as usize;
        if cmdsize < 8 || offset + cmdsize > bytes.len() {
            return Err(FormatError::OutOfBounds);
        }

        match cmd {
            LC_SEGMENT_64 => {
                if cmdsize < 72 {
                    return Err(FormatError::InvalidHeader);
                }
                let segname = &bytes[offset + 8..offset + 24];
                let vmaddr = read_u64_le(bytes, offset + 24).ok_or(FormatError::OutOfBounds)?;
                let vmsize =
                    read_u64_le(bytes, offset + 32).ok_or(FormatError::OutOfBounds)? as usize;
                let fileoff =
                    read_u64_le(bytes, offset + 40).ok_or(FormatError::OutOfBounds)? as usize;
                let filesize =
                    read_u64_le(bytes, offset + 48).ok_or(FormatError::OutOfBounds)? as usize;
                let initprot = read_u32_le(bytes, offset + 60).ok_or(FormatError::OutOfBounds)?;

                // Skip __PAGEZERO guard segment (vmaddr == 0, filesize == 0)
                if segname.starts_with(b"__PAGEZERO") || (vmaddr == 0 && filesize == 0) {
                    offset += cmdsize;
                    continue;
                }

                if fileoff.checked_add(filesize).ok_or(FormatError::OutOfBounds)? > bytes.len() {
                    return Err(FormatError::OutOfBounds);
                }
                if segment_count >= MAX_SEGMENTS {
                    return Err(FormatError::TooManySegments);
                }

                if segname.starts_with(b"__TEXT") && text_vmaddr.is_none() {
                    text_vmaddr = Some(vmaddr);
                }

                segments[segment_count] = Some(LoadSegment {
                    vaddr: vmaddr,
                    file_offset: fileoff,
                    file_size: filesize,
                    mem_size: vmsize.max(filesize),
                    readable: (initprot & VM_PROT_READ) != 0,
                    writable: (initprot & VM_PROT_WRITE) != 0,
                    executable: (initprot & VM_PROT_EXECUTE) != 0,
                });
                segment_count += 1;
            }
            LC_UNIXTHREAD => {
                // Header (8) + flavor (4) + count (4) + x86_thread_state64 (21 * 8 = 168)
                // rip is register index 16 (rax..r15 are 0..15, rip is 16)
                if cmdsize < 16 + 17 * 8 {
                    return Err(FormatError::InvalidHeader);
                }
                let flavor = read_u32_le(bytes, offset + 8).ok_or(FormatError::OutOfBounds)?;
                if flavor == X86_THREAD_STATE64 {
                    let rip =
                        read_u64_le(bytes, offset + 16 + 16 * 8).ok_or(FormatError::OutOfBounds)?;
                    entry_point = Some(rip);
                    uses_unixthread = true;
                }
            }
            LC_MAIN => {
                if cmdsize < 24 {
                    return Err(FormatError::InvalidHeader);
                }
                let entryoff = read_u64_le(bytes, offset + 8).ok_or(FormatError::OutOfBounds)?;
                lc_main_entryoff = Some(entryoff);
            }
            _ => {}
        }

        offset += cmdsize;
    }

    if segment_count == 0 {
        return Err(FormatError::InvalidHeader);
    }

    let image_base = text_vmaddr.unwrap_or_else(|| segments[0].unwrap().vaddr);
    let final_entry = match (entry_point, lc_main_entryoff) {
        (Some(ep), _) => ep,
        (None, Some(off)) => image_base + off,
        (None, None) => return Err(FormatError::MissingEntryPoint),
    };

    Ok(ParsedBinary {
        format: BinaryFormat::MachO64,
        entry_point: final_entry,
        image_base,
        segments,
        segment_count,
        detail: BinaryDetail::MachO {
            cputype,
            filetype,
            ncmds,
            uses_unixthread,
        },
    })
}

#[cfg(feature = "alloc")]
pub fn build_executable(
    base_vaddr: u64,
    entry_offset: u64,
    payload: &[u8],
) -> alloc::vec::Vec<u8> {
    use alloc::vec;

    // Mach-O 64-bit layout:
    //   0x0000..0x0020: mach_header_64 (32 bytes)
    //   Load Commands (3):
    //     1. LC_SEGMENT_64 __PAGEZERO (72 bytes)
    //     2. LC_SEGMENT_64 __TEXT + 1 section __text (72 + 80 = 152 bytes)
    //     3. LC_UNIXTHREAD x86_THREAD_STATE64 (16 + 168 = 184 bytes)
    //   0x1000..      : __TEXT payload mapped at `base_vaddr`
    let pagezero_cmd_size = 72usize;
    let text_cmd_size = 72usize + 80usize;
    let unixthread_cmd_size = 16usize + 21 * 8;
    let sizeofcmds = pagezero_cmd_size + text_cmd_size + unixthread_cmd_size;

    let payload_file_off = 0x1000usize;
    let total_len = payload_file_off + payload.len();
    let vmsize = ((payload.len() + 0xFFF) & !0xFFF).max(0x1000) as u64;
    let mut out = vec![0u8; total_len];

    // mach_header_64
    out[0..4].copy_from_slice(&MH_MAGIC_64.to_le_bytes());
    out[4..8].copy_from_slice(&CPU_TYPE_X86_64.to_le_bytes());
    out[8..12].copy_from_slice(&CPU_SUBTYPE_X86_64_ALL.to_le_bytes());
    out[12..16].copy_from_slice(&MH_EXECUTE.to_le_bytes());
    out[16..20].copy_from_slice(&3u32.to_le_bytes()); // ncmds
    out[20..24].copy_from_slice(&(sizeofcmds as u32).to_le_bytes());
    out[24..28].copy_from_slice(&0x0000_0001u32.to_le_bytes()); // MH_NOUNDEFS

    // Cmd 1: LC_SEGMENT_64 __PAGEZERO
    let mut off = 32usize;
    out[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&(pagezero_cmd_size as u32).to_le_bytes());
    out[off + 8..off + 18].copy_from_slice(b"__PAGEZERO");
    out[off + 24..off + 32].copy_from_slice(&0u64.to_le_bytes()); // vmaddr
    out[off + 32..off + 40].copy_from_slice(&base_vaddr.to_le_bytes()); // vmsize
    off += pagezero_cmd_size;

    // Cmd 2: LC_SEGMENT_64 __TEXT + section __text
    out[off..off + 4].copy_from_slice(&LC_SEGMENT_64.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&(text_cmd_size as u32).to_le_bytes());
    out[off + 8..off + 14].copy_from_slice(b"__TEXT");
    out[off + 24..off + 32].copy_from_slice(&base_vaddr.to_le_bytes()); // vmaddr
    out[off + 32..off + 40].copy_from_slice(&vmsize.to_le_bytes()); // vmsize
    out[off + 40..off + 48].copy_from_slice(&(payload_file_off as u64).to_le_bytes()); // fileoff
    out[off + 48..off + 56].copy_from_slice(&(payload.len() as u64).to_le_bytes()); // filesize
    let rwx = VM_PROT_READ | VM_PROT_WRITE | VM_PROT_EXECUTE;
    out[off + 56..off + 60].copy_from_slice(&rwx.to_le_bytes()); // maxprot
    out[off + 60..off + 64].copy_from_slice(&rwx.to_le_bytes()); // initprot
    out[off + 64..off + 68].copy_from_slice(&1u32.to_le_bytes()); // nsects

    // section_64 __text (80 bytes)
    let sec = off + 72;
    out[sec..sec + 6].copy_from_slice(b"__text");
    out[sec + 16..sec + 22].copy_from_slice(b"__TEXT");
    out[sec + 32..sec + 40].copy_from_slice(&base_vaddr.to_le_bytes()); // addr
    out[sec + 40..sec + 48].copy_from_slice(&(payload.len() as u64).to_le_bytes()); // size
    out[sec + 48..sec + 52].copy_from_slice(&(payload_file_off as u32).to_le_bytes()); // offset
    out[sec + 52..sec + 56].copy_from_slice(&4u32.to_le_bytes()); // align (2^4 = 16)
    out[sec + 64..sec + 68].copy_from_slice(&0x8000_0400u32.to_le_bytes()); // S_ATTR_PURE_INSTRUCTIONS | SOME_INSTRUCTIONS
    off += text_cmd_size;

    // Cmd 3: LC_UNIXTHREAD (x86_THREAD_STATE64)
    out[off..off + 4].copy_from_slice(&LC_UNIXTHREAD.to_le_bytes());
    out[off + 4..off + 8].copy_from_slice(&(unixthread_cmd_size as u32).to_le_bytes());
    out[off + 8..off + 12].copy_from_slice(&X86_THREAD_STATE64.to_le_bytes());
    out[off + 12..off + 16].copy_from_slice(&X86_THREAD_STATE64_COUNT.to_le_bytes());
    // rip at index 16
    let entry_vaddr = base_vaddr + entry_offset;
    out[off + 16 + 16 * 8..off + 16 + 17 * 8].copy_from_slice(&entry_vaddr.to_le_bytes());

    out[payload_file_off..payload_file_off + payload.len()].copy_from_slice(payload);
    out
}
