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
        description: "Binario Linux ELF64 nativo (SysV ABI -> escreve console + IPC Bus)",
        bytes: include_bytes!("../../../assets/hello_linux.elf"),
    },
    InitFile {
        name: "windows",
        path: "/bin/windows/hello.exe",
        description: "Binario Windows PE32+ x64 (NtDisplayString UTF-16LE + NtWriteFile 9-args -> IPC Bus)",
        bytes: include_bytes!("../../../assets/hello_windows.exe"),
    },
    InitFile {
        name: "macos",
        path: "/bin/macos/hello.macho",
        description: "Binario macOS Mach-O 64-bit (Mach trap + XNU BSD -> le IPC Bus dos outros mundos)",
        bytes: include_bytes!("../../../assets/hello_macos.macho"),
    },
    InitFile {
        name: "fault",
        path: "/bin/linux/fault_test.elf",
        description: "Teste de seguranca Ring 3: tenta ler memoria Ring 0 (0x00100000) -> #PF isolado",
        bytes: include_bytes!("../../../assets/fault_test.elf"),
    },
];

pub fn find(query: &str) -> Option<&'static InitFile> {
    INITFS
        .iter()
        .find(|f| f.name == query || f.path == query)
}
