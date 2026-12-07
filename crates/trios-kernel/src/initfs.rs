use crate::arch::paging::phys_to_virt;
use trios_formats::boot::{BootInfo, ExtBinaryDesc, MAX_EXT_BINS};

pub struct InitFile {
    pub name: &'static str,
    pub path: &'static str,
    pub description: &'static str,
    pub bytes: &'static [u8],
}

pub static INITFS: &[InitFile] = &[
    InitFile {
        name: "linux",
        path: "/bin/linux/hello.elf",
        description: "Linux ELF64 @ 0x00400000 (SysV ABI -> IPC Bus + sched_yield)",
        bytes: include_bytes!("../../../assets/hello_linux.elf"),
    },
    InitFile {
        name: "windows",
        path: "/bin/windows/hello.exe",
        description: "Windows PE32+ @ 0x140000000 (NtDisplayString UTF-16LE + NtWriteFile + NtYield)",
        bytes: include_bytes!("../../../assets/hello_windows.exe"),
    },
    InitFile {
        name: "macos",
        path: "/bin/macos/hello.macho",
        description: "macOS Mach-O @ 0x100000000 (Mach trap + blocking BSD_read do IPC Bus)",
        bytes: include_bytes!("../../../assets/hello_macos.macho"),
    },
    InitFile {
        name: "fault",
        path: "/bin/linux/fault_test.elf",
        description: "Teste de seguranca Ring 3: tenta ler memoria Ring 0 (0x00100000) -> #PF isolado",
        bytes: include_bytes!("../../../assets/fault_test.elf"),
    },
    InitFile {
        name: "gfx_linux",
        path: "/bin/linux/gfx.elf",
        description: "App grafico Ring 3 Linux (sys_ioctl #16 -> Spectrum Equalizer 16 frames)",
        bytes: include_bytes!("../../../assets/gfx_linux.elf"),
    },
    InitFile {
        name: "gfx_windows",
        path: "/bin/windows/gfx.exe",
        description: "App grafico Ring 3 Windows (win32k 0x1002 NtGdiPatBlt -> Fluent Tiles)",
        bytes: include_bytes!("../../../assets/gfx_windows.exe"),
    },
    InitFile {
        name: "gfx_macos",
        path: "/bin/macos/gfx.macho",
        description: "App grafico Ring 3 macOS (Mach/Quartz 0x01000051 -> Aurora Waves)",
        bytes: include_bytes!("../../../assets/gfx_macos.macho"),
    },
];

static mut EXT_BINS: [ExtBinaryDesc; MAX_EXT_BINS] = [ExtBinaryDesc::empty(); MAX_EXT_BINS];
static mut EXT_BIN_COUNT: usize = 0;

pub fn register_external(boot: &BootInfo) {
    let count = (boot.ext_bin_count as usize).min(MAX_EXT_BINS);
    unsafe {
        EXT_BIN_COUNT = count;
        for i in 0..count {
            EXT_BINS[i] = boot.ext_bins[i];
        }
    }
}

pub fn external_count() -> usize {
    unsafe { EXT_BIN_COUNT }
}

pub fn external_at(index: usize) -> Option<(&'static str, &'static [u8])> {
    unsafe {
        if index >= EXT_BIN_COUNT {
            return None;
        }
        let desc = &EXT_BINS[index];
        let vaddr = phys_to_virt(desc.phys_addr);
        let bytes = core::slice::from_raw_parts(vaddr as *const u8, desc.size as usize);
        Some((desc.name_str(), bytes))
    }
}

pub fn find_any(query: &str) -> Option<(&'static str, &'static [u8])> {
    if let Some(f) = INITFS.iter().find(|f| f.name == query || f.path == query) {
        return Some((f.path, f.bytes));
    }
    for i in 0..external_count() {
        if let Some((name, bytes)) = external_at(i) {
            if name == query {
                return Some((name, bytes));
            }
        }
    }
    None
}
