# TriOS

[![Rust](https://img.shields.io/badge/Rust-no__std%20%2B%20x86__64-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/External%20Crates-0-brightgreen)](#estrutura-do-projeto)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-%2Fdev%2Fkvm%20(AMD--V%20%2F%20VT--x)-blue)](#como-rodar)
[![Version](https://img.shields.io/badge/Version-v0.6-informational)](#escopo-atual-e-roadmap)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](./LICENSE)

**Microkernel poliglota preemptivo bare-metal em Rust (`x86_64-unknown-none`) + hypervisor `/dev/kvm` próprio + disco persistente `TriFS` + compositor gráfico interativo `800×500` ARGB com apps gráficos nativos em Ring 3 (`--gui`) — zero dependências externas.**

Executa binários reais de **Linux (`ELF64`)**, **Windows (`PE32+`)** e **macOS (`Mach-O 64-bit`)** **concorrentemente** em hardware **Ring 3 (`CPL=3`)**, cada um em sua **`CR3` isolada** e endereço canônico real (`0x0040_0000`, `0x1_4000_0000`, `0x1_0000_0000`), com **preempção real por hardware timer (8254 PIT IRQ 0 → Vetor 32)**, **W^X + NX**, **IPC bloqueante**, **armazenamento persistente compartilhado (`TriDisk` DMA + `TriFS`)**, **gráficos nativos Ring 3 (`sys_ioctl`, `win32k`, `Mach/Quartz`)** e **carregamento de binários externos (`--exec`)**.

![TriOS v0.6 Native Ring-3 Graphics Polyglot Desktop](./docs/trios_desktop.png)

> *Apps gráficos nativos em Ring 3 rodando ao vivo no compositor bare-metal do `trios-kernel`: equalizador Linux (`sys_ioctl #16`), radar Fluent Windows (`win32k 0x1002 NtGdiPatBlt`) e ondas Aurora macOS (`Mach/Quartz 0x0100_0051`) — arraste janelas, clique na dock (`ALL`, `GFX`, `LINUX`, `WINNT`, `MACOS`, `FAULT`, `TILE`) ou digite comandos direto na janela (`--gui`).*

---

## Arquitetura

```mermaid
flowchart TB
    subgraph VMM["trios-vmm (Hypervisor Linux /dev/kvm)"]
        KVM["64 MiB RAM · IRQCHIP + PIT2 · TriDisk DMA (0xF6) · TriInput Ring (0xF7) · SDL3 Live GUI (--gui) & PNG (0xF5)"]
    end

    subgraph R0["trios-kernel (Bare-Metal Rust #![no_std] · Ring 0)"]
        HW["Hardware x86_64: GDT/TSS · IDT (#PF + IRQ0 Vetor 32) · 8259 PIC + 8254 PIT OneShot 8ms · HHDM + CR3 · W^X/NX"]
        CORE["Escalonador Preemptivo · Alocador 4 KiB (48 MiB) · TriFS Persistente · IPC · Compositor + Superfícies TriGfx"]
        PL["Linux ABI<br/>SysV x86_64"]
        PW["Windows NT ABI<br/>Win64 + UTF-16LE"]
        PD["macOS Darwin ABI<br/>Mach Traps + XNU BSD"]
        HW --> CORE
        PL --> CORE
        PW --> CORE
        PD --> CORE
    end

    subgraph R3["Processos Preemptivos Concorrentes em Ring 3 (CR3 Privado)"]
        BL["Linux ELF64<br/>@ 0x0040_0000"]
        BW["Windows PE32+<br/>@ 0x1_4000_0000"]
        BM["macOS Mach-O<br/>@ 0x1_0000_0000"]
        BC["Externo --exec<br/>(ex: C via GCC)"]
    end

    KVM --> HW
    BL -. "syscall / IRQ0" .-> PL
    BW -. "syscall / IRQ0" .-> PW
    BM -. "syscall / IRQ0" .-> PD
    BC -. "syscall / IRQ0" .-> PL
```

---

## Personalidades e Syscalls Suportadas

O loader ([loader.rs](./crates/trios-kernel/src/loader.rs)) identifica o formato pelos *magic bytes*, cria uma `CR3` própria com permissões **W^X / NX** por segmento (e página TLS `FS_BASE` + *stack canary* em `fs:[0x28]` para ELF64), e ativa o tradutor de ABI correspondente:

| Mundo | Formato & Base Canônica | Syscalls / Traps Traduzidas |
| :--- | :--- | :--- |
| **Linux** | `ELF64` (`0x0040_0000`) | `read` (`0`), `write` (`1`), `open` (`2`), `close` (`3`), `mmap` (`9`), `munmap` (`11`), `brk` (`12`), **`ioctl` (`16`, `TriGfx`)**, `writev` (`20`), `sched_yield` (`24`), `getpid` (`39`), `exit` (`60`), `uname` (`63`), `arch_prctl` (`158`), `clock_gettime` (`228`), `exit_group` (`231`), `openat` (`257`), `unlinkat` (`263`), `getrandom` (`318`) |
| **Windows NT** | `PE32+` (`0x1_4000_0000`) | `NtReadFile` (`0x0006`, bloqueante), `NtWriteFile` (`0x0008`, 9 args + `IO_STATUS_BLOCK`), `NtClose` (`0x000F`), `NtAllocateVirtualMemory` (`0x0018`), `NtTerminateProcess` (`0x002C`), `NtYieldExecution` (`0x0046`), `NtCreateFile` (`0x0055`, UTF-16LE `\??\C:\disk\...`), `NtDisplayString` (`0x00B2`), **`win32k` (`0x1001..0x1003`: `NtGdiClearSurface` / `NtGdiPatBlt` / `NtGdiFlush`)** |
| **macOS / Darwin** | `Mach-O 64-bit` (`0x1_0000_0000`) | Mach (`0x0100_0000`): `mach_reply_port` (`#26`), `task_self_trap` (`#28`), `swtch_pri` (`#59`), **`Quartz/CoreGraphics` (`0x0100_0050..0x0100_0052`)** · BSD (`0x0200_0000`): `exit` (`1`), `read` (`3`, bloqueante), `write` (`4`), `open` (`5`), `close` (`6`), `getpid` (`20`), `mmap` (`197`) |

### Recursos do Desktop Interativo (`--gui`), Gráficos Ring 3 (`TriGfx`) e Disco (`TriFS`)

- **Gráficos Nativos em Ring 3 (`TriGfx`):** cada janela OS expõe um canvas de pixels `176×52` ARGB (blitted 2× para `352×104` no compositor) controlado por syscalls gráficas nativas de cada mundo — Linux `sys_ioctl #16` (`0x5452_0001..0003`), Windows `win32k` (`0x1001..0x1003`) e macOS `Mach/Quartz` (`0x0100_0050..0052`).
- **Compositor Bare-Metal + `TriInput` (`0x00E1_2000` / porta `0xF7`):** cursor desenhado pelo kernel, 4 janelas arrastáveis com Z-order real, escalonamento lógico letterbox para janelas redimensionáveis/tiled (Wayland/Hyprland com VSync não-bloqueante), dock clicável (`ALL`, `GFX`, `LINUX`, `WINNT`, `MACOS`, `FAULT`, `TILE`) e prompt `ring0> _` sincronizado entre SDL3 e terminal.
- **`TriDisk` DMA + `TriFS` (`1 MiB` / `2.048` setores em `output/trios_disk.img`):** Linux (`/disk/shared.log`), macOS (`/disk/shared.log`) e Windows NT (`\??\C:\disk\shared.log` via `NtCreateFile`) compartilham os mesmos arquivos persistentes entre reboots.

### Mapa de Memória (64 MiB RAM + Paginação 4 Níveis)

| Faixa Virtual | Privilégio | Conteúdo |
| :--- | :--- | :--- |
| `0x0000_0000 .. 0x0000_0FFF` | Não mapeada | Página guarda `NULL` (`#PF` imediato) |
| `0x0000_1000 .. 0x003F_FFFF` | **Ring 0** (`USER=0`) | Kernel ELF (`0x0010_0000`), `BootInfo` (`0x0001_0000`), tabelas e pilhas Ring 0 |
| `0x0040_0000 .. 0x0000_7FFF_FFFF_FFFF` | **Ring 3** (`CR3` privado) | Segmentos ELF/PE/Mach-O (W^X/NX), `brk`/`mmap` (`0x2000_0000_0000+`), pilha NX (`0x7FFF_F000_0000`) e TLS |
| `0xFFFF_8000_0000_0000 .. +64 MiB` | **Ring 0** (`USER=0, NX`) | HHDM: `--exec` (`0x0080_0000`), framebuffer ARGB (`0x00C0_0000`), `TriDisk` DMA (`0x00E0_0000`), `TriInput` (`0x00E1_2000`) e pool físico (`0x0100_0000`, `48 MiB`) |

---

## Como Rodar

### Pré-requisitos

- Linux `x86_64` com `/dev/kvm` (AMD-V ou Intel VT-x) e `rustup` (`libSDL3.so.0` opcional em runtime para `--gui`):

```bash
rustup target add x86_64-unknown-none
```

### Comandos

```bash
git clone https://github.com/isaquegozzi/trios.git
cd trios

# 1. Desktop interativo ao vivo (mouse, arraste de janelas, dock clicável e teclado na janela!)
./run.sh --gui

# 2. Demo preemptiva headless + disco TriFS + PNG em output/trios_desktop.png
./run.sh --demo

# 3. Apenas shell interativo no terminal (`trios:ring0>`)
./run.sh

# 4. Compilar e rodar o binário C externo (GCC) lendo VFS, mmap e /disk/shared.log
./examples/build.sh
./run.sh --demo --exec examples/hello_c.elf

# 5. Testes unitários dos parsers ELF64 / PE32+ / Mach-O 64-bit
cargo test -p trios-formats --features alloc
```

---

## Shell Interativo (`trios:ring0>` — no terminal ou na janela `--gui`)

| Comando | Ação |
| :--- | :--- |
| `ls` · `inspect [nome]` | Lista e inspeciona headers/segmentos (ELF64 / PE32+ / Mach-O) |
| `run <nome\|all\|gfx>` | Executa um binário, os 3 mundos (PIT + IPC) ou os 3 apps gráficos animados em Ring 3 |
| `disk` · `cat </disk/arq>` | Lista status/arquivos do `TriFS` ou lê arquivo do disco/VFS |
| `write <arq> <texto>` · `rm <arq>` | Grava (append) ou remove arquivo persistente em `/disk/` |
| `tile` · `fb` | Reorganiza as 4 janelas na grade 2×2 ou salva captura PNG |
| `mem` · `vfs` · `ipc` · `caps` | Inspeciona frames 4 KiB, VFS, barramento IPC e capabilities |
| `trace <on\|off>` · `sched <on\|off>` · `halt` | Alterna logs de syscalls/CR3 ou encerra a VM (`Esc` também fecha `--gui`) |

---

## Estrutura do Projeto

```text
trios/
├── run.sh                    # Compila payloads, kernel bare-metal e inicia o hypervisor KVM
├── assets/                   # Executáveis Ring-3 embutidos (ELF64, PE32+, Mach-O 64-bit)
├── docs/trios_desktop.png    # Captura real renderizada pelo compositor bare-metal 800x500
├── examples/                 # Programa C real (GCC) + script build.sh para testar `--exec`
└── crates/
    ├── trios-formats/        # Parsers/emissores #![no_std] (ELF64, PE32+, Mach-O) + BootInfo/Disk/Input
    ├── trios-payloads/       # Emissor x86_64 dos payloads preemptivos com I/O no TriFS
    ├── trios-kernel/         # Microkernel bare-metal (arch/, core_os/[compositor,disk,input,memory,vfs], personality/, shell)
    └── trios-vmm/            # Hypervisor /dev/kvm (IRQCHIP, PIT2, TriDisk DMA, SDL3 --gui + mouse/teclado, PNG export)
```

---

## Escopo Atual e Roadmap

O **v0.6** entrega hypervisor KVM próprio com IRQCHIP/PIT2, preempção real salvando todos os 15 GPRs, `CR3` isolada por processo (0 vazamentos), disco DMA persistente (`TriFS`) compartilhado entre Linux/Windows/macOS, compositor gráfico bare-metal interativo (`--gui`) com **apps gráficos nativos em Ring 3 (`sys_ioctl`, `win32k`, `Mach/Quartz`)** e execução de binários C externos (`--exec`). Ainda é single-core, sem rede e sem dynamic linker.

**Próximos passos:**
- [ ] **SMP multi-core** (2+ vCPUs no `trios-vmm` + spinlocks e fila de escalonamento SMP no kernel)
- [ ] **Dynamic linker / imports** para carregar executáveis ELF/PE/Mach-O linkados dinamicamente
- [ ] **Pilha de rede virtual (`TriNet` / virtio-net)** compartilhada entre personalidades
- [ ] **Áudio sintético virtual (`TriAudio`)** via DMA/SDL3 controlado por Ring 3

## Licença

Distribuído sob a licença [MIT](./LICENSE).
