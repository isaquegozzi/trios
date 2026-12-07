use crate::arch::paging::{AddressSpace, PAGE_SIZE, USER_STACK_PAGES, USER_STACK_TOP};
use crate::core_os::{self, PersonalityKind};
use crate::kprintln;
use trios_formats::{parse_binary, BinaryDetail, BinaryFormat, FormatError};

pub fn personality_for(format: BinaryFormat) -> PersonalityKind {
    match format {
        BinaryFormat::Elf64 => PersonalityKind::Linux,
        BinaryFormat::Pe32Plus => PersonalityKind::WindowsNt,
        BinaryFormat::MachO64 => PersonalityKind::Darwin,
    }
}

pub fn inspect_bytes(label: &str, bytes: &[u8]) {
    match parse_binary(bytes) {
        Ok(parsed) => {
            kprintln!("  Arquivo     : {} ({} bytes)", label, bytes.len());
            kprintln!("  Formato     : {}", parsed.format.name());
            kprintln!("  Personalid. : {}", personality_for(parsed.format).name());
            kprintln!(
                "  ImageBase   : {:#012x}   EntryPoint: {:#012x}",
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
                    "  Segmento #{} : vaddr={:#012x}  file_off={:#06x}  filesz={}B  memsz={}B  [{}{}{}]",
                    idx, seg.vaddr, seg.file_offset, seg.file_size, seg.mem_size, r, w, x
                );
            }
        }
        Err(e) => {
            kprintln!("  [ERRO] Falha ao analisar {}: {:?}", label, e);
        }
    }
}

/// Allocates a private CR3 `AddressSpace`, maps all segments with W^X/NX permissions,
/// allocates a 64 KiB NX user stack, and enqueues the process into the TriOS scheduler.
pub fn spawn_binary(label: &str, bytes: &[u8]) -> Result<u64, FormatError> {
    let parsed = parse_binary(bytes)?;
    let personality = personality_for(parsed.format);

    let mut aspace = AddressSpace::new().ok_or(FormatError::OutOfBounds)?;
    let mut highest_end: u64 = 0x0040_0000;

    for seg in parsed.segments() {
        let file_slice = &bytes[seg.file_offset..seg.file_offset + seg.file_size];
        if aspace
            .map_and_copy_segment(seg.vaddr, file_slice, seg.mem_size, seg.writable, seg.executable)
            .is_none()
        {
            aspace.destroy();
            return Err(FormatError::OutOfBounds);
        }
        let seg_end = seg.vaddr.saturating_add(seg.mem_size as u64);
        if seg_end > highest_end {
            highest_end = seg_end;
        }
    }

    // Allocate 64 KiB private Ring-3 user stack (WRITABLE=true, EXECUTABLE=false -> NX stack!)
    let stack_base = USER_STACK_TOP - (USER_STACK_PAGES as u64) * PAGE_SIZE;
    for i in 0..USER_STACK_PAGES {
        if aspace
            .map_user_page(stack_base + (i as u64) * PAGE_SIZE, true, false)
            .is_none()
        {
            aspace.destroy();
            return Err(FormatError::OutOfBounds);
        }
    }

    // Build initial stack & optional TLS/stack-canary page (fs:[0x28] for GCC -fstack-protector!)
    let (user_rsp, fs_base) = if parsed.format == BinaryFormat::Elf64 {
        let str_addr = USER_STACK_TOP - 64;
        let name_bytes = label.as_bytes();
        let copy_len = name_bytes.len().min(63);
        let _ = aspace.write_user_bytes(str_addr, &name_bytes[..copy_len]);
        let _ = aspace.write_user_bytes(str_addr + copy_len as u64, &[0]);

        let sp = USER_STACK_TOP - 128;
        let stack_words: [u64; 8] = [
            1,        // argc = 1
            str_addr, // argv[0]
            0,        // argv[1] = NULL
            0,        // envp[0] = NULL
            6,        // AT_PAGESZ
            4096,     // 4 KiB
            0,        // AT_NULL
            0,
        ];
        for (i, w) in stack_words.iter().enumerate() {
            let _ = aspace.write_user_bytes(sp + (i as u64) * 8, &w.to_le_bytes());
        }

        // Default Thread Control Block (TCB) page for FS_BASE (self-pointer at +0, stack canary at +0x28)
        let tls_vaddr = USER_STACK_TOP + PAGE_SIZE;
        if aspace.map_user_page(tls_vaddr, true, false).is_none() {
            aspace.destroy();
            return Err(FormatError::OutOfBounds);
        }
        let _ = aspace.write_user_bytes(tls_vaddr, &tls_vaddr.to_le_bytes());
        let canary: u64 = 0x7472_696F_735F_00A5;
        let _ = aspace.write_user_bytes(tls_vaddr + 0x28, &canary.to_le_bytes());

        (sp, tls_vaddr)
    } else {
        (USER_STACK_TOP - 16, 0)
    };

    let brk_base = (highest_end + PAGE_SIZE - 1) & !0xFFF;
    let cr3 = aspace.pml4_phys;
    let pages = aspace.mapped_user_pages;

    let Some(pid) = core_os::spawn_process(
        label,
        personality,
        aspace,
        parsed.entry_point,
        user_rsp,
        brk_base,
        fs_base,
    ) else {
        return Err(FormatError::TooManySegments);
    };

    kprintln!(
        "\x1b[1m>>> [SPAWN ]\x1b[0m {} | PID={} | {} | CR3={:#010x} | entry={:#012x} | paginas={}",
        personality.tag(),
        pid,
        label,
        cr3,
        parsed.entry_point,
        pages
    );
    Ok(pid)
}

/// Spawns a single binary in its own CR3 address space and runs the scheduler until exit.
pub fn execute_single(label: &str, bytes: &[u8]) -> Result<i64, FormatError> {
    spawn_binary(label, bytes)?;
    Ok(core_os::run_scheduler())
}
