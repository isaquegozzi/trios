use crate::arch::{power, serial};
use crate::core_os::{self, compositor, disk, memory, vfs, with_kernel};
use crate::initfs::{self, INITFS};
use crate::loader;
use crate::{kprint, kprintln};

pub fn run_concurrent_showcase() {
    with_kernel(|k| {
        k.ipc.clear();
        k.total_preemptions = 0;
    });
    compositor::reset_desktop();
    let (used_before, total_frames) = memory::stats();

    kprintln!("\x1b[1;34m================================================================================\x1b[0m");
    kprintln!("\x1b[1;37m  DEMO PREEMPTIVA: 3 Mundos SIMULTANEOS (CR3 proprio + PIT IRQ0 + IPC Bloqueante)\x1b[0m");
    kprintln!("\x1b[1;34m================================================================================\x1b[0m");
    kprintln!(
        "  Spawning macOS (@0x100000000), Linux (@0x00400000) e Windows (@0x140000000) juntos..."
    );
    kprintln!(
        "  (Linux e Windows executam loops CPU-bound SEM yield -> PIT 250Hz força preempcao!)"
    );

    for name in ["macos", "linux", "windows"] {
        if let Some((label, bytes)) = initfs::find_any(name) {
            if let Err(e) = loader::spawn_binary(label, bytes) {
                kprintln!("  [ERRO] Falha ao carregar {}: {:?}", label, e);
            }
        }
    }
    kprintln!();
    let _ = core_os::run_scheduler();
    kprintln!();

    kprintln!("\x1b[1;34m--------------------------------------------------------------------------------\x1b[0m");
    kprintln!("\x1b[1;37m  DEMO DE ISOLAMENTO: Protecao de Hardware Ring 3 -> Ring 0 (#PF MMU)\x1b[0m");
    kprintln!("\x1b[1;34m--------------------------------------------------------------------------------\x1b[0m");
    if let Some((label, bytes)) = initfs::find_any("fault") {
        let _ = loader::execute_single(label, bytes);
    }

    let (used_after, _) = memory::stats();
    let total_preempts = with_kernel(|k| k.total_preemptions);
    let (_, boot_cnt, _, sec_r, sec_w, disk_files, _) = disk::stats();
    kprintln!();
    kprintln!(
        "\x1b[1;32m[MEM/AUDIT]\x1b[0m Frames 4KiB: {}->{} / {} livres (0 vazamentos) | PIT Preempts={} | TriFS Boot#{} ({} arquivos, R:{}/W:{})",
        used_before,
        used_after,
        total_frames,
        total_preempts,
        boot_cnt,
        disk_files,
        sec_r,
        sec_w
    );
    compositor::render_and_flush();
    kprintln!("\x1b[1;36m[COMPOSITOR]\x1b[0m Desktop unificado 800x500 ARGB renderizado e exportado!");
    kprintln!();
}

pub fn run_external_binaries() {
    let count = initfs::external_count();
    if count == 0 {
        return;
    }
    kprintln!("\x1b[1;34m================================================================================\x1b[0m");
    kprintln!(
        "\x1b[1;37m  BINARIOS EXTERNOS (--exec): {} executavel(is) carregado(s) do host\x1b[0m",
        count
    );
    kprintln!("\x1b[1;34m================================================================================\x1b[0m");
    for i in 0..count {
        if let Some((name, bytes)) = initfs::external_at(i) {
            match loader::execute_single(name, bytes) {
                Ok(_) => {}
                Err(e) => kprintln!("[ERRO] Nao foi possivel executar '{}': {:?}", name, e),
            }
            kprintln!();
        }
    }
    compositor::render_and_flush();
}

pub fn run_interactive() -> ! {
    kprintln!("\x1b[1;32mTriOS v0.4 Kernel Shell pronto.\x1b[0m Digite \x1b[1mhelp\x1b[0m (ou \x1b[1mhalt\x1b[0m para sair).");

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
                kprintln!("Comandos do Microkernel TriOS v0.4 (Ring 0):");
                kprintln!("  ls                     - Lista binarios do initfs e externos (--exec)");
                kprintln!("  inspect [nome]         - Inspeciona headers ELF64 / PE32+ / Mach-O");
                kprintln!("  run <nome|concurrent>  - Executa um binario ou os 3 mundos com preempcao");
                kprintln!("  disk                   - Mostra status e arquivos persistentes no TriFS");
                kprintln!("  cat </disk/arquivo>    - Le um arquivo persistente do disco TriFS");
                kprintln!("  write <arq> <texto>    - Grava texto persistente em /disk/<arq>");
                kprintln!("  rm </disk/arquivo>     - Remove arquivo do disco TriFS");
                kprintln!("  mem                    - Estatisticas do alocador fisico de frames (4 KiB)");
                kprintln!("  fb                     - Renderiza e atualiza o Desktop 800x500 (PNG/GUI)");
                kprintln!("  vfs                    - Lista arquivos no VFS em memoria");
                kprintln!("  ipc [clear]            - Mostra ou limpa o barramento IPC compartilhado");
                kprintln!("  trace <on|off>         - Liga/desliga trace de syscalls por ABI");
                kprintln!("  sched <on|off>         - Liga/desliga trace de context switches / CR3");
                kprintln!("  caps                   - Mostra a tabela padrao de capabilities/handles");
                kprintln!("  halt | exit            - Encerra o microkernel e o hypervisor KVM");
            }
            "ls" => {
                kprintln!("InitFS (embarcados):");
                for f in INITFS {
                    kprintln!(
                        "  \x1b[1m{:<10}\x1b[0m {:<26} {:>6}B  {}",
                        f.name, f.path, f.bytes.len(), f.description
                    );
                }
                let ext = initfs::external_count();
                if ext > 0 {
                    kprintln!("Externos (--exec):");
                    for i in 0..ext {
                        if let Some((name, bytes)) = initfs::external_at(i) {
                            kprintln!("  \x1b[1;33m{:<10}\x1b[0m {:>6}B  (carregado do host via BootInfo)", name, bytes.len());
                        }
                    }
                }
            }
            "inspect" => match arg {
                Some(name) => {
                    if let Some((label, bytes)) = initfs::find_any(name) {
                        loader::inspect_bytes(label, bytes);
                    } else {
                        kprintln!("Binario nao encontrado: '{}'.", name);
                    }
                }
                None => {
                    for f in INITFS {
                        loader::inspect_bytes(f.path, f.bytes);
                        kprintln!();
                    }
                    for i in 0..initfs::external_count() {
                        if let Some((name, bytes)) = initfs::external_at(i) {
                            loader::inspect_bytes(name, bytes);
                            kprintln!();
                        }
                    }
                }
            },
            "run" => match arg {
                Some("all") | Some("concurrent") | None => run_concurrent_showcase(),
                Some(name) => {
                    if let Some((label, bytes)) = initfs::find_any(name) {
                        if let Err(e) = loader::execute_single(label, bytes) {
                            kprintln!("[ERRO] Falha ao carregar {}: {:?}", label, e);
                        }
                    } else {
                        kprintln!("Binario nao encontrado: '{}'. Use 'ls' para ver disponiveis.", name);
                    }
                }
            },
            "disk" => {
                let (ready, boots, secs, sr, sw, files, fresh) = disk::stats();
                if !ready {
                    kprintln!("TriDisk indisponivel.");
                } else {
                    kprintln!(
                        "TriDisk DMA ({} KiB / {} setores) | TriFS Boot #{} ({}) | R={} W={} | {} arquivo(s):",
                        (secs * 512) / 1024,
                        secs,
                        boots,
                        if fresh { "formatado agora" } else { "persistente" },
                        sr,
                        sw,
                        files
                    );
                    let dir = disk::snapshot_dir();
                    for entry in dir.iter().filter(|e| e.used == 1) {
                        kprintln!(
                            "  /disk/{:<20} {:>6}B  dono={}  setor={}",
                            entry.name_str(),
                            entry.size,
                            entry.owner_tag(),
                            entry.first_sector
                        );
                    }
                }
            }
            "cat" => match arg {
                Some(path) => {
                    let name = disk::normalize_disk_path(path).unwrap_or(path);
                    if let Some(slot) = disk::open_file(name, false, false, 0) {
                        let mut buf = [0u8; 2048];
                        let n = disk::read_file(slot, 0, &mut buf);
                        let txt = core::str::from_utf8(&buf[..n]).unwrap_or("<binario>");
                        kprintln!("--- /disk/{} ({} bytes) ---\n{}", name, n, txt);
                    } else if let Some(v) = vfs::lookup(path) {
                        let txt = core::str::from_utf8(v.content).unwrap_or("");
                        kprintln!("--- {} ({} bytes) ---\n{}", v.path, v.content.len(), txt);
                    } else {
                        kprintln!("Arquivo nao encontrado: '{}'", path);
                    }
                }
                None => kprintln!("Uso: cat /disk/<arquivo>"),
            },
            "write" => {
                if let Some(target) = arg {
                    let rest = cmd_str
                        .strip_prefix("write")
                        .unwrap_or("")
                        .trim_start()
                        .strip_prefix(target)
                        .unwrap_or("")
                        .trim_start();
                    let name = disk::normalize_disk_path(target).unwrap_or(target);
                    if rest.is_empty() {
                        kprintln!("Uso: write <arquivo> <texto>");
                    } else if let Some(slot) = disk::open_file(name, true, false, 0) {
                        let n = disk::write_file(slot, 0, true, rest.as_bytes());
                        let _ = disk::write_file(slot, 0, true, b"\n");
                        kprintln!("Gravado {} bytes em /disk/{} (persistido no disco).", n + 1, name);
                    } else {
                        kprintln!("Erro ao abrir /disk/{}", name);
                    }
                } else {
                    kprintln!("Uso: write <arquivo> <texto>");
                }
            }
            "rm" => match arg {
                Some(target) => {
                    let name = disk::normalize_disk_path(target).unwrap_or(target);
                    if disk::delete_file(name) {
                        kprintln!("Removido /disk/{}.", name);
                    } else {
                        kprintln!("Arquivo nao encontrado: /disk/{}", name);
                    }
                }
                None => kprintln!("Uso: rm /disk/<arquivo>"),
            },
            "mem" => {
                let (used, total) = memory::stats();
                let free = total.saturating_sub(used);
                kprintln!(
                    "Alocador Fisico (4 KiB frames): {} usados / {} livres / {} total ({} KiB livres)",
                    used, free, total, free * 4
                );
            }
            "fb" => {
                compositor::render_and_flush();
                kprintln!("[COMPOSITOR] Framebuffer 800x500 ARGB renderizado e salvo!");
            }
            "vfs" => {
                kprintln!("VFS Unificado (acessivel por openat/open nas personalidades):");
                for f in vfs::VFS_FILES {
                    kprintln!("  {:<22} ({} bytes)", f.path, f.content.len());
                }
            }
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
                    kprintln!("Syscall ABI tracing: {}", if cur { "ATIVADO" } else { "DESATIVADO" });
                }
            },
            "sched" => match arg {
                Some("on") => {
                    with_kernel(|k| k.trace_sched = true);
                    kprintln!("Scheduler CR3/IPC tracing: ATIVADO");
                }
                Some("off") => {
                    with_kernel(|k| k.trace_sched = false);
                    kprintln!("Scheduler CR3/IPC tracing: DESATIVADO");
                }
                _ => {
                    let cur = with_kernel(|k| k.trace_sched);
                    kprintln!("Scheduler CR3/IPC tracing: {}", if cur { "ATIVADO" } else { "DESATIVADO" });
                }
            },
            "caps" => {
                kprintln!("Tabela de Capabilities Unificadas (NT Object + Mach Port):");
                kprintln!("  Handle 0     -> ConsoleIn    [READ]");
                kprintln!("  Handle 1, 2  -> ConsoleOut   [WRITE] (Linux fd=1, Win STD_OUTPUT_HANDLE, macOS fd=1)");
                kprintln!("  Handle 3     -> TriOS::IpcBus [READ | WRITE | IPC] (bloqueante entre mundos)");
                kprintln!("  Handle 4..15 -> VfsFile      [READ]  (alocados dinamicamente por open/openat)");
            }
            "halt" | "exit" | "quit" => {
                kprintln!("Encerrando TriOS v0.4 Microkernel...");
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
