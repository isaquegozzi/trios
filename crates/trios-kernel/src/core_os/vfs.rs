//! Unified in-memory Virtual Filesystem exposed across Linux, Windows NT, and macOS personalities.

pub struct VfsEntry {
    pub id: u8,
    pub path: &'static str,
    pub content: &'static [u8],
}

pub static VFS_FILES: &[VfsEntry] = &[
    VfsEntry {
        id: 0,
        path: "/etc/trios-release",
        content: b"TriOS 0.4 (Polyglot Preemptive Rust Microkernel + TriFS)\nPersonalities: Linux/ELF64, WindowsNT/PE32+, Darwin/Mach-O\n",
    },
    VfsEntry {
        id: 1,
        path: "/proc/version",
        content: b"TriOS version 0.4.0-rust (x86_64-unknown-none) [PIT OneShot + Per-PID CR3 + ARGB + TriFS]\n",
    },
    VfsEntry {
        id: 2,
        path: "/etc/hostname",
        content: b"trios-microkernel\n",
    },
];

pub fn lookup(path: &str) -> Option<&'static VfsEntry> {
    let trimmed = path.trim_end_matches('\0');
    VFS_FILES.iter().find(|e| e.path == trimmed)
}

pub fn by_id(id: u8) -> Option<&'static VfsEntry> {
    VFS_FILES.iter().find(|e| e.id == id)
}
