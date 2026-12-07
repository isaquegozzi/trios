use crate::arch::{power, serial};
use crate::core_os::with_kernel;
use crate::initfs::{self, INITFS};
use crate::loader;
use crate::{kprint, kprintln};

pub fn run_showcase() {
    with_kernel(|k| k.ipc.clear());

    kprintln!("\x1b[1;34m================================================================================\x1b[0m");
    kprintln!("\x1b[1;37m  DEMO: 3 Mundos (Linux + Windows + macOS) em Ring 3 no mesmo Microkernel Rust\x1b[0m");
    kprintln!("\x1b[1;34m================================================================================\x1b[0m");

    for name in ["linux", "windows", "macos"] {
        if let Some(file) = initfs::find(name) {
            let _ = loader::execute_binary(file);
            kprintln!();
        }
    }

    kprintln!("\x1b[1;34m--------------------------------------------------------------------------------\x1b[0m");
    kprintln!("\x1b[1;37m  DEMO DE ISOLAMENTO: Protecao de Hardware Ring 3 -> Ring 0 (#PF MMU)\x1b[0m");
    kprintln!("\x1b[1;34m--------------------------------------------------------------------------------\x1b[0m");
    if let Some(fault_bin) = initfs::find("fault") {
        let _ = loader::execute_binary(fault_bin);
    }
    kprintln!();
}

pub fn run_interactive() -> ! {
    kprintln!("\x1b[1;32mTriOS Kernel Shell pronto.\x1b[0m Digite \x1b[1mhelp\x1b[0m para ver os comandos (ou \x1b[1mhalt\x1b[0m para sair).");

    let mut line = [0u8; 128];
    loop {
        kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");
        let len = read_line(&mut line);
        let cmd_str = core::str::from_utf8(&line[..len]).unwrap_or("").trim();
        if cmd_str.is_empty() {
            continue;
        }

        let mut parts = cmd_str.split_whitespace();
        let cmd = parts.next().unwrap_or("");
        let arg = parts.next();

        match cmd {
            "help" => {
                kprintln!("Comandos do Microkernel TriOS (Ring 0):");
                kprintln!("  ls                 - Lista os binarios ELF64 / PE32+ / Mach-O no initfs");
                kprintln!("  inspect <nome>     - Inspeciona headers e segmentos (linux|windows|macos|fault)");
                kprintln!("  run <nome|all>     - Carrega e executa binario em hardware Ring 3");
                kprintln!("  ipc [clear]        - Mostra ou limpa o barramento IPC compartilhado");
                kprintln!("  trace <on|off>     - Ativa/desativa log de traducao de syscalls por ABI");
                kprintln!("  caps               - Mostra a tabela padrao de capabilities/objetos");
                kprintln!("  halt | exit        - Encerra o microkernel e o hypervisor KVM");
            }
            "ls" => {
                for f in INITFS {
                    kprintln!(
                        "  \x1b[1m{:<8}\x1b[0m {:<26} {:>5}B  {}",
                        f.name,
                        f.path,
                        f.bytes.len(),
                        f.description
                    );
                }
            }
            "inspect" => match arg {
                Some(name) => {
                    if let Some(f) = initfs::find(name) {
                        loader::inspect_binary(f);
                    } else {
                        kprintln!("Binario nao encontrado: '{}'. Use: linux, windows, macos, fault", name);
                    }
                }
                None => {
                    for f in INITFS {
                        loader::inspect_binary(f);
                        kprintln!();
                    }
                }
            },
            "run" => match arg {
                Some("all") | None => run_showcase(),
                Some(name) => {
                    if let Some(f) = initfs::find(name) {
                        if let Err(e) = loader::execute_binary(f) {
                            kprintln!("[ERRO] Falha ao carregar {}: {:?}", f.path, e);
                        }
                    } else {
                        kprintln!("Binario nao encontrado: '{}'. Use: linux, windows, macos, fault, all", name);
                    }
                }
            },
            "ipc" => {
                if arg == Some("clear") {
                    with_kernel(|k| k.ipc.clear());
                    kprintln!("Barramento IPC TriOS limpo.");
                } else {
                    with_kernel(|k| {
                        let data = k.ipc.peek();
                        if data.is_empty() {
                            kprintln!("Barramento IPC TriOS vazio (0 bytes).");
                        } else {
                            let text = core::str::from_utf8(data).unwrap_or("<binario>");
                            kprintln!("Barramento IPC TriOS ({} bytes): \"{}\"", data.len(), text);
                        }
                    });
                }
            }
            "trace" => match arg {
                Some("on") => {
                    with_kernel(|k| k.trace_syscalls = true);
                    kprintln!("Syscall ABI tracing: ATIVADO");
                }
                Some("off") => {
                    with_kernel(|k| k.trace_syscalls = false);
                    kprintln!("Syscall ABI tracing: DESATIVADO");
                }
                _ => {
                    let cur = with_kernel(|k| k.trace_syscalls);
                    kprintln!(
                        "Syscall ABI tracing: {} (use 'trace on' ou 'trace off')",
                        if cur { "ATIVADO" } else { "DESATIVADO" }
                    );
                }
            },
            "caps" => {
                kprintln!("Tabela de Capabilities Unificadas do Microkernel (NT Object + Mach Port):");
                kprintln!("  Handle 0 -> ConsoleIn    [READ]");
                kprintln!("  Handle 1 -> ConsoleOut   [WRITE]  (Linux fd=1, Win STD_OUTPUT_HANDLE, macOS fd=1)");
                kprintln!("  Handle 2 -> ConsoleOut   [WRITE]");
                kprintln!("  Handle 3 -> TriOS::IpcBus [READ | WRITE | IPC] (compartilhado entre os 3 mundos)");
            }
            "halt" | "exit" | "quit" => {
                kprintln!("Encerrando TriOS Microkernel...");
                power::shutdown(0);
            }
            _ => {
                kprintln!("Comando desconhecido: '{}'. Digite 'help'.", cmd);
            }
        }
    }
}

fn read_line(buf: &mut [u8]) -> usize {
    let mut len = 0usize;
    loop {
        let b = serial::read_byte_blocking();
        match b {
            b'\r' | b'\n' => {
                serial::write_byte(b'\n');
                return len;
            }
            0x08 | 0x7F => {
                if len > 0 {
                    len -= 1;
                    serial::write_str("\x08 \x08");
                }
            }
            0x03 | 0x04 => {
                // Ctrl+C / Ctrl+D -> clean shutdown
                serial::write_str("\n");
                power::shutdown(0);
            }
            0x20..=0x7E => {
                if len < buf.len() {
                    buf[len] = b;
                    len += 1;
                    serial::write_byte(b);
                }
            }
            _ => {}
        }
    }
}
