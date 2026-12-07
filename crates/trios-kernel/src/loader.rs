use crate::arch::paging::{self, USER_SPACE_START, USER_STACK_TOP};
use crate::arch::syscall;
use crate::core_os::{begin_process, end_process, PersonalityKind};
use crate::initfs::InitFile;
use crate::kprintln;
use trios_formats::{parse_binary, BinaryDetail, BinaryFormat, FormatError};

pub fn personality_for(format: BinaryFormat) -> PersonalityKind {
    match format {
        BinaryFormat::Elf64 => PersonalityKind::Linux,
        BinaryFormat::Pe32Plus => PersonalityKind::WindowsNt,
        BinaryFormat::MachO64 => PersonalityKind::Darwin,
    }
}

pub fn inspect_binary(file: &InitFile) {
    match parse_binary(file.bytes) {
        Ok(parsed) => {
            kprintln!("  Arquivo     : {} ({} bytes)", file.path, file.bytes.len());
            kprintln!("  Formato     : {}", parsed.format.name());
            kprintln!("  Personalid. : {}", personality_for(parsed.format).name());
            kprintln!(
                "  ImageBase   : {:#010x}   EntryPoint: {:#010x}",
                parsed.image_base, parsed.entry_point
            );
            match parsed.detail {
                BinaryDetail::Elf { machine, phnum, osabi } => {
                    kprintln!(
                        "  ELF64 Info  : e_machine={:#x} (x86_64)  phnum={}  OSABI={}",
                        machine, phnum, osabi
                    );
                }
                BinaryDetail::Pe { machine, subsystem, sections, entry_rva } => {
                    kprintln!(
                        "  PE32+ Info  : Machine={:#x} (AMD64)  Subsystem={} (CUI)  Sections={}  EntryRVA={:#x}",
                        machine, subsystem, sections, entry_rva
                    );
                }
                BinaryDetail::MachO { cputype, filetype, ncmds, uses_unixthread } => {
                    kprintln!(
                        "  Mach-O Info : cputype={:#x} (x86_64)  filetype={}  ncmds={}  LC_UNIXTHREAD={}",
                        cputype, filetype, ncmds, uses_unixthread
                    );
                }
            }
            for (idx, seg) in parsed.segments().enumerate() {
                let r = if seg.readable { 'R' } else { '-' };
                let w = if seg.writable { 'W' } else { '-' };
                let x = if seg.executable { 'X' } else { '-' };
                kprintln!(
                    "  Segmento #{} : vaddr={:#010x}  file_off={:#06x}  filesz={}B  memsz={}B  [{}{}{}]",
                    idx, seg.vaddr, seg.file_offset, seg.file_size, seg.mem_size, r, w, x
                );
            }
        }
        Err(e) => {
            kprintln!("  [ERRO] Falha ao analisar {}: {:?}", file.path, e);
        }
    }
}

pub fn execute_binary(file: &InitFile) -> Result<i64, FormatError> {
    let parsed = parse_binary(file.bytes)?;
    let personality = personality_for(parsed.format);

    // Scrub user-space image window & stack before mapping the foreign binary
    paging::clear_user_region(USER_SPACE_START, 0x0004_0000);
    paging::clear_user_region(USER_STACK_TOP - 0x10000, 0x10000);

    // Map every segment declared by the ELF64 / PE32+ / Mach-O binary into Ring-3 memory
    for seg in parsed.segments() {
        if !paging::validate_user_range(seg.vaddr, seg.mem_size) {
            return Err(FormatError::OutOfBounds);
        }
        unsafe {
            core::ptr::copy_nonoverlapping(
                file.bytes.as_ptr().add(seg.file_offset),
                seg.vaddr as *mut u8,
                seg.file_size,
            );
            if seg.mem_size > seg.file_size {
                core::ptr::write_bytes(
                    (seg.vaddr as *mut u8).add(seg.file_size),
                    0,
                    seg.mem_size - seg.file_size,
                );
            }
        }
    }

    if !paging::validate_user_range(parsed.entry_point, 1) {
        return Err(FormatError::OutOfBounds);
    }

    let pid = begin_process(personality);
    kprintln!(
        "\x1b[1m>>> [LOADER]\x1b[0m {} | PID={} | {} | entry={:#010x} -> entrando em \x1b[1;33mRing 3\x1b[0m",
        personality.tag(),
        pid,
        file.path,
        parsed.entry_point
    );

    // Real hardware CPL=0 -> CPL=3 transition via iretq; traps back via SYSCALL/IDT!
    let exit_code = syscall::enter_usermode(parsed.entry_point, USER_STACK_TOP);
    let (_, syscalls) = end_process();

    kprintln!(
        "\x1b[1m<<< [KERNEL]\x1b[0m {} | PID={} finalizado | exit_code={} | syscalls_traduzidas={}",
        personality.tag(),
        pid,
        exit_code,
        syscalls
    );
    Ok(exit_code)
}
