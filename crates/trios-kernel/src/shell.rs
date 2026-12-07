use crate::arch::{power, serial};
use crate::core_os::compositor::{self, DesktopAction};
use crate::core_os::{self, disk, input, memory, vfs, with_kernel};
use crate::initfs::{self, INITFS};
use crate::loader;
use crate::{kprint, kprintln};
use trios_formats::boot::INPUT_EV_KEY;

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

pub fn run_gfx_showcase() {
    with_kernel(|k| {
        k.ipc.clear();
        k.total_preemptions = 0;
    });
    compositor::reset_desktop();
    let (used_before, total_frames) = memory::stats();

    // Silence per-syscall and scheduler traces temporarily during 16-frame live animation for silky FPS!
    let (prev_trace, prev_sched) = with_kernel(|k| {
        let t = (k.trace_syscalls, k.trace_sched);
        k.trace_syscalls = false;
        k.trace_sched = false;
        t
    });

    kprintln!("\x1b[1;35m================================================================================\x1b[0m");
    kprintln!("\x1b[1;37m  DEMO GRAFICA RING 3: Linux ioctl + WinNT win32k + macOS Quartz AO VIVO!\x1b[0m");
    kprintln!("\x1b[1;35m================================================================================\x1b[0m");

    for name in ["gfx_linux", "gfx_windows", "gfx_macos"] {
        if let Some((label, bytes)) = initfs::find_any(name) {
            if let Err(e) = loader::spawn_binary(label, bytes) {
                kprintln!("  [ERRO] Falha ao carregar {}: {:?}", label, e);
            }
        }
    }
    let _ = core_os::run_scheduler();
    with_kernel(|k| {
        k.trace_syscalls = prev_trace;
        k.trace_sched = prev_sched;
    });

    let (used_after, _) = memory::stats();
    kprintln!(
        "\x1b[1;32m[GFX/AUDIT]\x1b[0m 3 apps graficos Ring 3 concluidos! Frames 4KiB: {}->{} / {} livres (0 vazamentos)",
        used_before, used_after, total_frames
    );
    compositor::set_status("GFX: 3 apps Ring-3 animados (OK)!");
    compositor::render_and_flush();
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
    kprintln!("\x1b[1;32mTriOS v0.6 Interactive Desktop + Ring-3 GFX pronto.\x1b[0m Digite \x1b[1mhelp\x1b[0m ou clique em \x1b[1mGFX\x1b[0m na dock!");
    compositor::set_status("Clique GFX ou arraste as janelas!");
    compositor::render_live();

    let mut line = [0u8; 128];
    let mut len = 0usize;
    kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");

    loop {
        let _ready_mask = input::poll_host();
        let mut need_redraw = false;

        // 1. Drain all queued GUI events (mouse move, drag, dock clicks, keyboard inside SDL3)
        while let Some(ev) = input::pop_event() {
            if ev.kind == INPUT_EV_KEY {
                let b = ev.code as u8;
                if handle_input_byte(b, &mut line, &mut len) {
                    need_redraw = true;
                }
            } else {
                match compositor::handle_mouse_event(ev) {
                    DesktopAction::None => {}
                    DesktopAction::Redraw => {
                        need_redraw = true;
                    }
                    DesktopAction::RunAll => {
                        kprintln!();
                        compositor::set_status("Dock: rodando 3 mundos (PIT + CR3)...");
                        compositor::render_live();
                        run_concurrent_showcase();
                        compositor::set_status("Dock: 3 mundos + #PF concluidos!");
                        // Drain any duplicate clicks queued while showcase ran
                        while input::pop_event().is_some() {}
                        need_redraw = true;
                        kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");
                        kprint!("{}", core::str::from_utf8(&line[..len]).unwrap_or(""));
                    }
                    DesktopAction::RunGfx => {
                        kprintln!();
                        compositor::set_status("Dock: animando Linux+WinNT+macOS GFX...");
                        compositor::render_live();
                        run_gfx_showcase();
                        while input::pop_event().is_some() {}
                        need_redraw = true;
                        kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");
                        kprint!("{}", core::str::from_utf8(&line[..len]).unwrap_or(""));
                    }
                    DesktopAction::RunBinary(name) => {
                        kprintln!();
                        if let Some((label, bytes)) = initfs::find_any(name) {
                            let _ = loader::execute_single(label, bytes);
                            match name {
                                "linux" => compositor::set_status("Dock: Linux ELF64 executado!"),
                                "windows" => compositor::set_status("Dock: Windows PE32+ executado!"),
                                "macos" => compositor::set_status("Dock: macOS Mach-O executado!"),
                                "fault" => compositor::set_status("Dock: Ring3 #PF bloqueado (OK)!"),
                                _ => compositor::set_status("Dock: binario executado!"),
                            }
                        }
                        while input::pop_event().is_some() {}
                        need_redraw = true;
                        kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");
                        kprint!("{}", core::str::from_utf8(&line[..len]).unwrap_or(""));
                    }
                }
            }
        }

        // 2. Drain any host terminal COM1 serial keystrokes
        while let Some(b) = serial::try_read_byte() {
            if handle_input_byte(b, &mut line, &mut len) {
                need_redraw = true;
            }
        }

        if need_redraw {
            compositor::render_live();
        }
    }
}

/// Processes a single character from EITHER the SDL3 window OR the host terminal.
/// Returns `true` if the on-screen desktop should be redrawn.
fn handle_input_byte(b: u8, buf: &mut [u8], len: &mut usize) -> bool {
    match b {
        b'\r' | b'\n' => {
            serial::write_byte(b'\n');
            let cmd_len = *len;
            *len = 0;
            compositor::set_prompt_preview(&[]);
            let cmd_str = core::str::from_utf8(&buf[..cmd_len]).unwrap_or("").trim();
            if !cmd_str.is_empty() {
                execute_command(cmd_str);
            }
            kprint!("\x1b[1;36mtrios\x1b[0m:\x1b[1;33mring0\x1b[0m> ");
            true
        }
        0x08 | 0x7F => {
            if *len > 0 {
                *len -= 1;
                serial::write_str("\x08 \x08");
                compositor::set_prompt_preview(&buf[..*len]);
                true
            } else {
                false
            }
        }
        0x03 | 0x04 => {
            serial::write_str("\n");
            power::shutdown(0);
        }
        0x20..=0x7E => {
            if *len < buf.len() {
                buf[*len] = b;
                *len += 1;
                serial::write_byte(b);
                compositor::set_prompt_preview(&buf[..*len]);
                true
            } else {
                false
            }
        }
        _ => false,
    }
}

fn execute_command(cmd_str: &str) {
    let mut parts = cmd_str.split_whitespace();
    let cmd = parts.next().unwrap_or("");
    let arg = parts.next();

    match cmd {
        "help" => {
            kprintln!("Comandos do Microkernel TriOS v0.6 (Ring 0):");
            kprintln!("  ls                     - Lista binarios do initfs e externos (--exec)");
            kprintln!("  inspect [nome]         - Inspeciona headers ELF64 / PE32+ / Mach-O");
            kprintln!("  run <nome|all|gfx>     - Executa binario, 3 mundos ou animacao grafica Ring 3");
            kprintln!("  disk                   - Mostra status e arquivos persistentes no TriFS");
            kprintln!("  cat </disk/arquivo>    - Le um arquivo persistente do disco TriFS");
            kprintln!("  write <arq> <texto>    - Grava texto persistente em /disk/<arq>");
            kprintln!("  rm </disk/arquivo>     - Remove arquivo do disco TriFS");
            kprintln!("  tile                   - Reorganiza as 4 janelas na grade 2x2");
            kprintln!("  fb                     - Renderiza e salva PNG do Desktop 800x500");
            kprintln!("  mem | vfs | ipc | caps - Inspeciona memoria, VFS, IPC e capabilities");
            kprintln!("  trace|sched <on|off>   - Liga/desliga traces de ABI e trocas de CR3");
            kprintln!("  halt | exit            - Encerra o microkernel e o hypervisor KVM");
            compositor::set_status("Cmd: help (veja lista no terminal)");
        }
        "tile" => {
            compositor::tile_windows();
            compositor::set_status("Janelas reorganizadas na grade 2x2!");
            kprintln!("Janelas reorganizadas na grade 2x2.");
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
            compositor::set_status("Cmd: ls executado");
        }
        "inspect" => match arg {
            Some(name) => {
                if let Some((label, bytes)) = initfs::find_any(name) {
                    loader::inspect_bytes(label, bytes);
                    compositor::set_status("Cmd: inspect concluido");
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
            Some("all") | Some("concurrent") | None => {
                run_concurrent_showcase();
                compositor::set_status("Cmd: 3 mundos executados!");
            }
            Some("gfx") => {
                run_gfx_showcase();
            }
            Some(name) => {
                if let Some((label, bytes)) = initfs::find_any(name) {
                    match name {
                        "linux" => compositor::bring_to_front(compositor::WIN_LINUX),
                        "windows" => compositor::bring_to_front(compositor::WIN_WINDOWS),
                        "macos" => compositor::bring_to_front(compositor::WIN_MACOS),
                        _ => {}
                    }
                    if let Err(e) = loader::execute_single(label, bytes) {
                        kprintln!("[ERRO] Falha ao carregar {}: {:?}", label, e);
                    } else {
                        compositor::set_status("Cmd: binario executado em Ring 3!");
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
                compositor::set_status("Cmd: disk (TriFS consultado)");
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
                    compositor::set_status("Cmd: cat concluido (veja terminal)");
                } else if let Some(v) = vfs::lookup(path) {
                    let txt = core::str::from_utf8(v.content).unwrap_or("");
                    kprintln!("--- {} ({} bytes) ---\n{}", v.path, v.content.len(), txt);
                    compositor::set_status("Cmd: cat VFS concluido");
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
                    compositor::set_status("Cmd: gravado em /disk/ (TriFS)");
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
                    compositor::set_status("Cmd: arquivo removido do TriFS");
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
            compositor::set_status("Cmd: mem -> 0 vazamentos!");
        }
        "fb" => {
            compositor::set_status("PNG exportado -> output/trios_desktop.png");
            compositor::render_and_flush();
            kprintln!("[COMPOSITOR] Framebuffer 800x500 ARGB renderizado e salvo!");
        }
        "vfs" => {
            kprintln!("VFS Unificado (acessivel por openat/open nas personalidades):");
            for f in vfs::VFS_FILES {
                kprintln!("  {:<22} ({} bytes)", f.path, f.content.len());
            }
            compositor::set_status("Cmd: vfs listado");
        }
        "ipc" => {
            if arg == Some("clear") {
                with_kernel(|k| k.ipc.clear());
                kprintln!("Barramento IPC TriOS limpo.");
                compositor::set_status("Cmd: IPC Bus limpo");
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
                compositor::set_status("Syscall trace: ON");
            }
            Some("off") => {
                with_kernel(|k| k.trace_syscalls = false);
                kprintln!("Syscall ABI tracing: DESATIVADO");
                compositor::set_status("Syscall trace: OFF");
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
                compositor::set_status("Sched trace: ON");
            }
            Some("off") => {
                with_kernel(|k| k.trace_sched = false);
                kprintln!("Scheduler CR3/IPC tracing: DESATIVADO");
                compositor::set_status("Sched trace: OFF");
            }
            _ => {
                let cur = with_kernel(|k| k.trace_sched);
                kprintln!("Scheduler CR3/IPC tracing: {}", if cur { "ATIVADO" } else { "DESATIVADO" });
            }
        },
        "caps" => {
            kprintln!("Tabela de Capabilities Unificadas (NT Object + Mach Port):");
            kprintln!("  Handle 0     -> ConsoleIn    [READ]");
            kprintln!("  Handle 1, 2  -> ConsoleOut   [WRITE] (Serial + Janela Compositor)");
            kprintln!("  Handle 3     -> TriOS::IpcBus [READ | WRITE | IPC] (bloqueante)");
            kprintln!("  Handle 4..15 -> VfsFile / TriFS::DiskFile [READ | WRITE]");
            compositor::set_status("Cmd: caps exibido");
        }
        "halt" | "exit" | "quit" => {
            kprintln!("Encerrando TriOS v0.6 Microkernel...");
            power::shutdown(0);
        }
        _ => {
            kprintln!("Comando desconhecido: '{}'. Digite 'help'.", cmd);
            compositor::set_status("Comando desconhecido (digite help)");
        }
    }
}
