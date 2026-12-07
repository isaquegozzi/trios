# TriOS

[![Rust](https://img.shields.io/badge/Rust-no__std%20%2B%20x86__64-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/External%20Crates-0-brightgreen)](#estrutura-do-projeto)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-%2Fdev%2Fkvm%20(AMD--V%20%2F%20VT--x)-blue)](#como-rodar)
[![Version](https://img.shields.io/badge/Version-v0.2-informational)](#escopo-atual-e-roadmap)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](./LICENSE)

**Microkernel poliglota bare-metal em Rust (`x86_64-unknown-none`) + hypervisor `/dev/kvm` próprio — zero dependências externas.**

Executa binários reais de **Linux (`ELF64`)**, **Windows (`PE32+`)** e **macOS (`Mach-O 64-bit`)** **concorrentemente** em hardware **Ring 3 (`CPL=3`)**, cada um em seu **espaço de endereçamento virtual isolado (`CR3`)** e em seu endereço canônico real (`0x0040_0000`, `0x1_4000_0000`, `0x1_0000_0000`), com **W^X + NX**, **IPC bloqueante entre personalidades**, **VFS unificado** e carregamento de **executáveis externos do host (`--exec`)**.

---

## Arquitetura

```mermaid
flowchart TB
    subgraph VMM["trios-vmm (Hypervisor Linux /dev/kvm)"]
        KVM["64 MiB RAM · Long Mode 64-bit · BootInfo · --exec Staging · COM1 UART"]
    end

    subgraph R0["trios-kernel (Bare-Metal Rust #![no_std] · Ring 0)"]
        HW["Hardware x86_64: GDT/TSS · IDT (#PF/#GP/#DF) · HHDM + CR3 por Processo · W^X/NX · SYSCALL/SYSRET"]
        SCHED["Escalonador Multi-Processo Round-Robin + Alocador Fisico 4 KiB (48 MiB) + VFS + IPC Bloqueante"]
        PL["Linux ABI<br/>SysV x86_64"]
        PW["Windows NT ABI<br/>Win64 + UTF-16LE"]
        PD["macOS Darwin ABI<br/>Mach Traps + XNU BSD"]
        HW --> SCHED
        PL --> SCHED
        PW --> SCHED
        PD --> SCHED
    end

    subgraph R3["Processos Concorrentes em Ring 3 (CR3 Privado por PID)"]
        BL["Linux ELF64<br/>@ 0x0040_0000"]
        BW["Windows PE32+<br/>@ 0x1_4000_0000"]
        BM["macOS Mach-O<br/>@ 0x1_0000_0000"]
        BC["Externo --exec<br/>(ex: C via GCC)"]
    end

    KVM --> HW
    BL -. "syscall" .-> PL
    BW -. "syscall" .-> PW
    BM -. "syscall" .-> PD
    BC -. "syscall" .-> PL
```

---

## Personalidades e Syscalls Suportadas

O loader ([loader.rs](./crates/trios-kernel/src/loader.rs)) identifica o formato pelos *magic bytes*, aloca uma `CR3` própria com permissões **W^X / NX** por segmento (e página TLS `FS_BASE` + *stack canary* em `fs:[0x28]` para ELF64), e conecta o processo ao tradutor de ABI correspondente:

| Mundo | Formato & Base Canônica | Syscalls / Traps Traduzidas |
| :--- | :--- | :--- |
| **Linux** | `ELF64` (`0x0040_0000`) | `read` (`0`), `write` (`1`), `close` (`3`), `mmap` (`9`), `munmap` (`11`), `brk` (`12`), `writev` (`20`), `sched_yield` (`24`), `getpid` (`39`), `exit` (`60`), `uname` (`63`), `arch_prctl` (`158`), `clock_gettime` (`228`), `exit_group` (`231`), `openat` (`257`), `getrandom` (`318`) |
| **Windows NT** | `PE32+` (`0x1_4000_0000`) | `NtReadFile` (`0x0006`, bloqueante), `NtWriteFile` (`0x0008`, 9 args + `IO_STATUS_BLOCK`), `NtClose` (`0x000F`), `NtAllocateVirtualMemory` (`0x0018`), `NtTerminateProcess` (`0x002C`), `NtYieldExecution` (`0x0046`), `NtDisplayString` (`0x00B2`, `UNICODE_STRING` UTF-16LE) |
| **macOS / Darwin** | `Mach-O 64-bit` (`0x1_0000_0000`) | Mach (`0x0100_0000`): `mach_reply_port` (`#26`), `task_self_trap` (`#28`), `swtch_pri` (`#59`) · BSD (`0x0200_0000`): `exit` (`1`), `read` (`3`, bloqueante), `write` (`4`), `open` (`5`), `close` (`6`), `getpid` (`20`), `mmap` (`197`) |

### Capabilities e Objetos Unificados

| Handle | Objeto | Permissões | Observação |
| :---: | :--- | :--- | :--- |
| `0` | `ConsoleIn` | `READ` | Entrada serial COM1 |
| `1`, `2` | `ConsoleOut` | `WRITE` | Linux `fd=1`, Windows `STD_OUTPUT_HANDLE` (`-11`), macOS `fd=1` |
| `3` | `TriOS::IpcBus` | `READ \| WRITE \| IPC` | Barramento bloqueante compartilhado entre os 3 mundos |
| `4..15` | `VfsFile` | `READ` | `/etc/trios-release`, `/proc/version`, `/etc/hostname` |

---

## Mapa de Memória (64 MiB RAM + Paginação 4 Níveis)

| Faixa Virtual | Privilégio | Conteúdo |
| :--- | :--- | :--- |
| `0x0000_0000 .. 0x0000_0FFF` | Não mapeada | Página guarda `NULL` (`#PF` imediato) |
| `0x0000_1000 .. 0x003F_FFFF` | **Ring 0** (`USER=0`) | Kernel ELF (`0x0010_0000`), `BootInfo` (`0x0001_0000`), tabelas e pilhas Ring 0 |
| `0x0040_0000 .. 0x0000_7FFF_FFFF_FFFF` | **Ring 3** (`CR3` privado) | Segmentos ELF/PE/Mach-O (W^X/NX), `brk`/`mmap` (`0x2000_0000_0000+`), pilha NX (`0x7FFF_F000_0000`) e TLS |
| `0xFFFF_8000_0000_0000 .. +64 MiB` | **Ring 0** (`USER=0, NX`) | *Higher-Half Direct Map* (HHDM) cobrindo staging `--exec` (`8 MiB`) e pool físico de frames (`48 MiB` / `12.288` frames de 4 KiB) |

---

## Como Rodar

### Pré-requisitos

- Linux `x86_64` com `/dev/kvm` (AMD-V ou Intel VT-x) e `rustup`:

```bash
rustup target add x86_64-unknown-none
```

### Comandos

```bash
git clone https://github.com/isaquegozzi/trios.git
cd trios

# 1. Demo concorrente (macOS + Linux + Windows simultâneos com CR3 próprio + isolamento Ring 3)
./run.sh --demo

# 2. Shell interativo Ring 0 (`trios:ring0>`)
./run.sh

# 3. Compilar e rodar um binário C real externo (GCC) dentro do TriOS
./examples/build.sh
./run.sh --demo --only-exec --exec examples/hello_c.elf

# 4. Testes unitários dos parsers ELF64 / PE32+ / Mach-O 64-bit
cargo test -p trios-formats --features alloc
```

---

## Saída Real (~100 ms em KVM/AMD-V)

```text
>>> [SPAWN ] MACOS   | PID=101 | /bin/macos/hello.macho | CR3=0x01000000 | entry=0x0100000000 | paginas=17
>>> [SPAWN ] LINUX   | PID=102 | /bin/linux/hello.elf   | CR3=0x01019000 | entry=0x0000400000 | paginas=18
>>> [SPAWN ] WINDOWS | PID=103 | /bin/windows/hello.exe | CR3=0x01033000 | entry=0x0140001000 | paginas=18

  [SCHED/CR3  ] Context switch -> MACOS   PID=101 | CR3=0x01000000 | RIP=0x100000000
[macOS Mach-O | @0x100000000] Ola via XNU ABI! Aguardando dados no IPC Bus (blocking BSD_read)...
  [SCHED/IPC  ] MACOS   PID=101 bloqueado aguardando dados no TriOS::IpcBus -> cedendo CPU!

  [SCHED/CR3  ] Context switch -> LINUX   PID=102 | CR3=0x01019000 | RIP=0x00400000
[Linux ELF64  | @0x00400000] Ola do espaco de usuario Linux! Escrevendo no IPC Bus + sched_yield...
  [SCHED/IPC  ] Dados chegaram no IPC Bus -> acordando MACOS   PID=101!

  [SCHED/CR3  ] Context switch -> WINDOWS PID=103 | CR3=0x01033000 | RIP=0x140001000
[Windows PE32+ | @0x140000000] Ola via NT ABI! (NtDisplayString UTF-16LE + NtWriteFile + NtYieldExecution)

  [SCHED/CR3  ] Context switch -> MACOS   PID=101 | CR3=0x01000000 | RIP=0x10000006b
[macOS Mach-O | IPC Acordado] Recebido em tempo real dos outros mundos:
Linux[ELF64] + Windows[PE32+]

[MEM/AUDIT] Frames fisicos (4 KiB): antes=0 -> depois=0 / 12288 livres (0 vazamentos!)
```

<details>
<summary><strong>Saída do binário C externo compilado com GCC (`--exec examples/hello_c.elf`)</strong></summary>

```text
>>> [SPAWN ] LINUX   | PID=101 | hello_c.elf | CR3=0x01000000 | entry=0x00004013c0 | paginas=20
[C/GCC Externo | Ring 3] Executavel ELF64 compilado com GCC rodando no TriOS!
  argv[0] = hello_c.elf
  uname   = TriOS 0.2.0-polyglot (x86_64) #1 Bare-Metal Rust (Linux+WinNT+Darwin)
  VFS /etc/trios-release:
    TriOS 0.2 (Polyglot Bare-Metal Rust Microkernel)
    Personalities: Linux/ELF64, WindowsNT/PE32+, Darwin/Mach-O
  mmap()  = 0x0000200000000000 -> "Dinamicamente alocado via TriOS Frame Allocator!"
<<< [KERNEL] LINUX   | PID=101 finalizado | exit_code=0 | syscalls=10 | paginas_liberadas=21
```

</details>

---

## Shell Interativo (`trios:ring0>`)

| Comando | Ação |
| :--- | :--- |
| `ls` | Lista binários do `initfs` e externos carregados via `--exec` |
| `inspect [nome]` | Exibe headers e segmentos (ELF64 / PE32+ / Mach-O) |
| `run <nome\|concurrent>` | Executa um binário ou os 3 mundos concorrentemente |
| `mem` | Mostra uso/liberação do alocador físico de frames (4 KiB) |
| `vfs` | Lista arquivos disponíveis no VFS unificado |
| `ipc` / `ipc clear` | Inspeciona ou limpa o barramento IPC compartilhado |
| `trace <on\|off>` · `sched <on\|off>` | Alterna logs de tradução de ABI e trocas de `CR3` |
| `caps` · `halt` | Exibe capabilities padrão ou encerra a VM via porta `0xF4` |

---

## Estrutura do Projeto

```text
trios/
├── run.sh                    # Compila payloads, kernel bare-metal e inicia o hypervisor KVM
├── assets/                   # Executáveis Ring-3 embutidos (ELF64, PE32+, Mach-O 64-bit)
├── examples/                 # Programa C real (GCC) + script build.sh para testar `--exec`
└── crates/
    ├── trios-formats/        # Parsers/emissores #![no_std] (ELF64, PE32+, Mach-O) + BootInfo
    ├── trios-payloads/       # Emissor x86_64 dos payloads em endereços canônicos reais
    ├── trios-kernel/         # Microkernel bare-metal (arch/, core_os/, personality/, loader, shell)
    └── trios-vmm/            # Hypervisor Linux /dev/kvm (64 MiB, --exec, COM1, TTY raw)
```

---

## Escopo Atual e Roadmap

O **v0.2** comprova virtualização KVM própria, paginação isolada (`CR3` por processo + W^X/NX + 0 vazamentos), multitarefa cooperativa com IPC bloqueante entre 3 mundos e execução de binários externos compilados com GCC. Ainda é single-core, sem drivers gráficos/de disco e sem suporte a apps Win32/Cocoa completos.

**Próximos passos:**
- [ ] **Escalonamento preemptivo por timer (APIC / PIT)** para alternar processos mesmo sem `yield`
- [ ] **Dispositivo `virtio-blk` / filesystem persistente** entre `trios-vmm` e `trios-kernel`
- [ ] **Framebuffer linear / `virtio-gpu`** para composição gráfica unificada entre personalidades
- [ ] **Suporte a executáveis PE/Mach-O externos compilados com `clang`/`mingw`** e tabela de imports dinâmica

## Licença

Distribuído sob a licença [MIT](./LICENSE).
