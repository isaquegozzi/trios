# TriOS

[![Rust](https://img.shields.io/badge/Rust-no__std%20%2B%20x86__64-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/External%20Crates-0-brightgreen)](#estrutura-do-projeto)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-%2Fdev%2Fkvm%20(AMD--V%20%2F%20VT--x)-blue)](#como-rodar)
[![Version](https://img.shields.io/badge/Version-v0.4-informational)](#escopo-atual-e-roadmap)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](./LICENSE)

**Microkernel poliglota preemptivo bare-metal em Rust (`x86_64-unknown-none`) + hypervisor `/dev/kvm` próprio + disco persistente `TriFS` + compositor gráfico `800×500` ARGB com janela ao vivo (`--gui`) — zero dependências externas.**

Executa binários reais de **Linux (`ELF64`)**, **Windows (`PE32+`)** e **macOS (`Mach-O 64-bit`)** **concorrentemente** em hardware **Ring 3 (`CPL=3`)**, cada um em sua **`CR3` isolada** e endereço canônico real (`0x0040_0000`, `0x1_4000_0000`, `0x1_0000_0000`), com **preempção real por hardware timer (8254 PIT IRQ 0 → Vetor 32)**, **W^X + NX**, **IPC bloqueante**, **armazenamento persistente compartilhado (`TriDisk` DMA + `TriFS`)** entre reboots, e **carregamento de binários externos (`--exec`)**.

![TriOS v0.4 Unified Polyglot Desktop](./docs/trios_desktop.png)

> *Captura real renderizada pixel a pixel pelo compositor bare-metal do `trios-kernel` (`800×500` ARGB em RAM compartilhada) — exibida ao vivo em janela nativa Wayland/SDL3 via `--gui` ou exportada como PNG pela porta `0xF5`.*

---

## Arquitetura

```mermaid
flowchart TB
    subgraph VMM["trios-vmm (Hypervisor Linux /dev/kvm)"]
        KVM["64 MiB RAM · IRQCHIP + PIT2 · TriDisk DMA (0xF6) · --exec · SDL3 Live GUI (--gui) & PNG (0xF5)"]
    end

    subgraph R0["trios-kernel (Bare-Metal Rust #![no_std] · Ring 0)"]
        HW["Hardware x86_64: GDT/TSS · IDT (#PF + IRQ0 Vetor 32) · 8259 PIC + 8254 PIT OneShot 6ms · HHDM + CR3 · W^X/NX"]
        CORE["Escalonador Preemptivo · Alocador 4 KiB (48 MiB) · TriFS Persistente · IPC Bloqueante · Compositor 800x500"]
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
| **Linux** | `ELF64` (`0x0040_0000`) | `read` (`0`), `write` (`1`), `open` (`2`), `close` (`3`), `mmap` (`9`), `munmap` (`11`), `brk` (`12`), `writev` (`20`), `sched_yield` (`24`), `getpid` (`39`), `exit` (`60`), `uname` (`63`), `arch_prctl` (`158`), `clock_gettime` (`228`), `exit_group` (`231`), `openat` (`257`), `unlinkat` (`263`), `getrandom` (`318`) |
| **Windows NT** | `PE32+` (`0x1_4000_0000`) | `NtReadFile` (`0x0006`, bloqueante), `NtWriteFile` (`0x0008`, 9 args + `IO_STATUS_BLOCK`), `NtClose` (`0x000F`), `NtAllocateVirtualMemory` (`0x0018`), `NtTerminateProcess` (`0x002C`), `NtYieldExecution` (`0x0046`), `NtCreateFile` (`0x0055`, `OBJECT_ATTRIBUTES` UTF-16LE `\??\C:\disk\...`), `NtDisplayString` (`0x00B2`, `UNICODE_STRING` UTF-16LE) |
| **macOS / Darwin** | `Mach-O 64-bit` (`0x1_0000_0000`) | Mach (`0x0100_0000`): `mach_reply_port` (`#26`), `task_self_trap` (`#28`), `swtch_pri` (`#59`) · BSD (`0x0200_0000`): `exit` (`1`), `read` (`3`, bloqueante), `write` (`4`), `open` (`5`), `close` (`6`), `getpid` (`20`), `mmap` (`197`) |

### Armazenamento Persistente Unificado (`TriDisk` DMA + `TriFS`)

- Disco virtual de **1 MiB** (`2.048` setores de 512 B) salvo em `output/trios_disk.img` (customizável com `--disk`), transferido via DMA (`0x00E0_0000` comando, `0x00E0_1000` buffer, doorbell `0xF6`).
- **Normalização cross-OS:** Linux (`/disk/shared.log`), macOS (`/disk/shared.log`) e Windows NT (`\??\C:\disk\shared.log` via `NtCreateFile`) leem e gravam os **mesmos setores persistentes**, mantendo `boot_count` e arquivos entre reboots.

### Mapa de Memória (64 MiB RAM + Paginação 4 Níveis)

| Faixa Virtual | Privilégio | Conteúdo |
| :--- | :--- | :--- |
| `0x0000_0000 .. 0x0000_0FFF` | Não mapeada | Página guarda `NULL` (`#PF` imediato) |
| `0x0000_1000 .. 0x003F_FFFF` | **Ring 0** (`USER=0`) | Kernel ELF (`0x0010_0000`), `BootInfo` (`0x0001_0000`), tabelas e pilhas Ring 0 |
| `0x0040_0000 .. 0x0000_7FFF_FFFF_FFFF` | **Ring 3** (`CR3` privado) | Segmentos ELF/PE/Mach-O (W^X/NX), `brk`/`mmap` (`0x2000_0000_0000+`), pilha NX (`0x7FFF_F000_0000`) e TLS |
| `0xFFFF_8000_0000_0000 .. +64 MiB` | **Ring 0** (`USER=0, NX`) | HHDM: staging `--exec` (`0x0080_0000`), framebuffer ARGB (`0x00C0_0000`), `TriDisk` DMA (`0x00E0_0000`) e pool físico (`0x0100_0000`, `48 MiB`) |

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

# 1. Demo preemptiva + disco TriFS persistente + PNG em output/trios_desktop.png
./run.sh --demo

# 2. Abrir o desktop 800x500 AO VIVO em janela nativa SDL3/Wayland + shell interativo Ring 0
./run.sh --gui

# 3. Apenas shell interativo no terminal (`trios:ring0>`)
./run.sh

# 4. Compilar e rodar o binário C externo (GCC) lendo VFS, mmap e /disk/shared.log
./examples/build.sh
./run.sh --demo --exec examples/hello_c.elf

# 5. Testes unitários dos parsers ELF64 / PE32+ / Mach-O 64-bit
cargo test -p trios-formats --features alloc
```

---

## Saída Real (Persistência entre Reboots + Preempção PIT)

<details>
<summary><strong>Ver log de Boot #1 → Boot #2 (persistência TriFS, NtCreateFile UTF-16LE e preempção PIT)</strong></summary>

```text
# Boot #1 (disco novo)
[BOOT] TriDisk DMA: 1024 KiB (2048 setores) | TriFS Boot #1 (formatado agora, 0 arquivo(s) no disco)
  [ABI/Linux  ] syscall #257 sys_open("/disk/shared.log", flags=0x441) -> 4
  [ABI/WinNT  ] syscall 0x0055 NtCreateFile("\??\C:\disk\shared.log") -> Handle=4
  [ABI/WinNT  ] syscall 0x0008 NtWriteFile(Handle=4 -> TriFS::DiskFile, len=38, IoStatus=0x140002500)
  [ABI/Darwin ] BSD 0x2000005  open("/disk/shared.log", flags=0x0) -> fd=4
[MEM/AUDIT] Frames 4KiB: 0->0 / 12288 livres (0 vazamentos) | PIT Preempts=22 | TriFS Boot#1 (1 arquivos, R:4/W:19)

# Boot #2 (mesmo output/trios_disk.img — dados preservados!)
[BOOT] TriDisk DMA: 1024 KiB (2048 setores) | TriFS Boot #2 (persistente entre reboots!, 1 arquivo(s) no disco)
  TriFS /disk/shared.log (persistente entre reboots):
[Linux/ELF64] gravou via openat+write
[WinNT/PE32+] gravou via NtCreateFile
[Linux/ELF64] gravou via openat+write
[WinNT/PE32+] gravou via NtCreateFile
```

</details>

---

## Shell Interativo (`trios:ring0>`)

| Comando | Ação |
| :--- | :--- |
| `ls` · `inspect [nome]` | Lista e inspeciona headers/segmentos (ELF64 / PE32+ / Mach-O) |
| `run <nome\|concurrent>` | Executa um binário ou os 3 mundos com preempção PIT |
| `disk` · `cat </disk/arq>` | Lista status/arquivos do `TriFS` ou lê arquivo do disco/VFS |
| `write <arq> <texto>` · `rm <arq>` | Grava (append) ou remove arquivo persistente em `/disk/` |
| `fb` · `mem` · `vfs` | Atualiza desktop 800×500 (PNG/GUI), mostra frames 4 KiB ou VFS |
| `ipc [clear]` · `caps` | Inspeciona barramento IPC e tabela de capabilities |
| `trace <on\|off>` · `sched <on\|off>` · `halt` | Alterna logs de syscalls/CR3 ou encerra a VM via porta `0xF4` |

---

## Estrutura do Projeto

```text
trios/
├── run.sh                    # Compila payloads, kernel bare-metal e inicia o hypervisor KVM
├── assets/                   # Executáveis Ring-3 embutidos (ELF64, PE32+, Mach-O 64-bit)
├── docs/trios_desktop.png    # Captura real renderizada pelo compositor bare-metal 800x500
├── examples/                 # Programa C real (GCC) + script build.sh para testar `--exec`
└── crates/
    ├── trios-formats/        # Parsers/emissores #![no_std] (ELF64, PE32+, Mach-O) + BootInfo/DiskCommand
    ├── trios-payloads/       # Emissor x86_64 dos payloads preemptivos com I/O no TriFS
    ├── trios-kernel/         # Microkernel bare-metal (arch/, core_os/[disk,compositor,memory,vfs], personality/, shell)
    └── trios-vmm/            # Hypervisor /dev/kvm (IRQCHIP, PIT2, TriDisk DMA, SDL3 --gui via dlopen, PNG export)
```

---

## Escopo Atual e Roadmap

O **v0.4** entrega hypervisor KVM próprio com IRQCHIP/PIT2, preempção real salvando todos os 15 GPRs, `CR3` isolada por processo (0 vazamentos), disco DMA persistente (`TriFS`) compartilhado entre Linux/Windows/macOS, compositor bare-metal `800×500` ARGB com janela ao vivo SDL3 (`--gui`) e execução de binários C externos (`--exec`). Ainda é single-core, sem rede e sem frameworks gráficos proprietários (Win32/Cocoa).

**Próximos passos:**
- [ ] **SMP multi-core** (2+ vCPUs no `trios-vmm` + spinlocks e fila de escalonamento SMP no kernel)
- [ ] **Entrada interativa na janela `--gui`** (encaminhar teclado/mouse da janela SDL3 direto para o kernel)
- [ ] **Dynamic linker / imports** para carregar executáveis ELF/PE/Mach-O linkados dinamicamente
- [ ] **Pilha de rede virtual (`TriNet` / virtio-net)** compartilhada entre personalidades

## Licença

Distribuído sob a licença [MIT](./LICENSE).
