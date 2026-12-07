# TriOS

[![Rust](https://img.shields.io/badge/Rust-no__std%20%2B%20x86__64-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/External%20Crates-0-brightgreen)](#estrutura-do-projeto)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-%2Fdev%2Fkvm%20(AMD--V%20%2F%20VT--x)-blue)](#como-rodar)
[![Version](https://img.shields.io/badge/Version-v0.3-informational)](#escopo-atual-e-roadmap)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](./LICENSE)

**Microkernel poliglota preemptivo bare-metal em Rust (`x86_64-unknown-none`) + hypervisor `/dev/kvm` próprio + compositor gráfico 800×500 ARGB — zero dependências externas.**

Executa binários reais de **Linux (`ELF64`)**, **Windows (`PE32+`)** e **macOS (`Mach-O 64-bit`)** **concorrentemente** em hardware **Ring 3 (`CPL=3`)**, cada um em sua **`CR3` isolada** e endereço virtual canônico real (`0x0040_0000`, `0x1_4000_0000`, `0x1_0000_0000`), com **preempção real por hardware timer (8254 PIT IRQ 0 → Vetor 32)**, **W^X + NX**, **IPC bloqueante entre personalidades**, **compositor gráfico unificado** e carregamento de **executáveis externos do host (`--exec`)**.

![TriOS v0.3 Unified Polyglot Desktop](./docs/trios_desktop.png)

> *Captura real renderizada pixel a pixel pelo compositor bare-metal do `trios-kernel` (`800×500` ARGB em RAM compartilhada) e exportada pelo `trios-vmm` via hiperchamada `0xF5`.*

---

## Arquitetura

```mermaid
flowchart TB
    subgraph VMM["trios-vmm (Hypervisor Linux /dev/kvm)"]
        KVM["64 MiB RAM · IRQCHIP + PIT2 · Long Mode 64-bit · --exec Staging · PNG Export (0xF5)"]
    end

    subgraph R0["trios-kernel (Bare-Metal Rust #![no_std] · Ring 0)"]
        HW["Hardware x86_64: GDT/TSS · IDT (#PF + IRQ0 Vetor 32) · 8259 PIC + 8254 PIT OneShot 6ms · HHDM + CR3 · W^X/NX"]
        CORE["Escalonador Preemptivo Round-Robin · Alocador Fisico 4 KiB (48 MiB) · VFS · IPC Bloqueante · Compositor 800x500 ARGB"]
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
| `1`, `2` | `ConsoleOut` | `WRITE` | Saída serial + espelhamento automático na janela do compositor |
| `3` | `TriOS::IpcBus` | `READ \| WRITE \| IPC` | Barramento bloqueante compartilhado entre os 3 mundos |
| `4..15` | `VfsFile` | `READ` | `/etc/trios-release`, `/proc/version`, `/etc/hostname` |

---

## Mapa de Memória (64 MiB RAM + Paginação 4 Níveis)

| Faixa Virtual | Privilégio | Conteúdo |
| :--- | :--- | :--- |
| `0x0000_0000 .. 0x0000_0FFF` | Não mapeada | Página guarda `NULL` (`#PF` imediato) |
| `0x0000_1000 .. 0x003F_FFFF` | **Ring 0** (`USER=0`) | Kernel ELF (`0x0010_0000`), `BootInfo` (`0x0001_0000`), tabelas e pilhas Ring 0 |
| `0x0040_0000 .. 0x0000_7FFF_FFFF_FFFF` | **Ring 3** (`CR3` privado) | Segmentos ELF/PE/Mach-O (W^X/NX), `brk`/`mmap` (`0x2000_0000_0000+`), pilha NX (`0x7FFF_F000_0000`) e TLS |
| `0xFFFF_8000_0000_0000 .. +64 MiB` | **Ring 0** (`USER=0, NX`) | HHDM cobrindo staging `--exec` (`0x0080_0000`), framebuffer linear ARGB (`0x00C0_0000`) e pool de frames (`0x0100_0000`, `48 MiB` / `12.288` frames) |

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

# 1. Demo preemptiva (macOS + Linux + Windows sem yield -> PIT IRQ0 + CR3 + PNG em output/trios_desktop.png)
./run.sh --demo

# 2. Shell interativo Ring 0 (`trios:ring0>`)
./run.sh

# 3. Compilar e rodar um binário C real externo (GCC) dentro do TriOS
./examples/build.sh
./run.sh --demo --exec examples/hello_c.elf
# (ou apenas o binário externo: ./run.sh --demo --only-exec --exec examples/hello_c.elf)

# 4. Testes unitários dos parsers ELF64 / PE32+ / Mach-O 64-bit
cargo test -p trios-formats --features alloc
```

---

## Saída Real (Preempção PIT IRQ 0 + IPC + C Externo)

<details>
<summary><strong>Ver log completo de preempção hardware PIT, troca de CR3 e execução do binário GCC</strong></summary>

```text
>>> [SPAWN ] MACOS   | PID=101 | /bin/macos/hello.macho | CR3=0x01000000 | entry=0x0100000000 | paginas=17
>>> [SPAWN ] LINUX   | PID=102 | /bin/linux/hello.elf   | CR3=0x01019000 | entry=0x0000400000 | paginas=18
>>> [SPAWN ] WINDOWS | PID=103 | /bin/windows/hello.exe | CR3=0x01033000 | entry=0x0140001000 | paginas=18

  [SCHED/IPC  ] MACOS   PID=101 bloqueado aguardando dados no TriOS::IpcBus -> cedendo CPU!
  [SCHED/CR3  ] Context switch -> LINUX   PID=102 | CR3=0x01019000 | RIP=0x00400000
  [IRQ0/PREEMPT] PIT timer interrompeu LINUX   PID=102 em RIP=0x000040004c (preempt #1) -> trocando CR3!
  [SCHED/CR3  ] Context switch -> WINDOWS PID=103 | CR3=0x01033000 | RIP=0x140001000
  [IRQ0/PREEMPT] PIT timer interrompeu WINDOWS PID=103 em RIP=0x0140001033 (preempt #1) -> trocando CR3!
  ...
  [SCHED/IPC  ] Dados chegaram no IPC Bus -> acordando MACOS   PID=101!
  [SCHED/CR3  ] Context switch -> MACOS   PID=101 | CR3=0x01000000 | RIP=0x10000006b
Acordado! Recebido do TriOS::IpcBus:
  -> [WinNT/PE32+] [Linux/ELF64]

<<< [KERNEL] LINUX   | PID=102 finalizado | exit_code=0 | syscalls=5 | preempts=9 | paginas_liberadas=18
<<< [KERNEL] WINDOWS | PID=103 finalizado | exit_code=0 | syscalls=4 | preempts=9 | paginas_liberadas=18
<<< [KERNEL] MACOS   | PID=101 finalizado | exit_code=0 | syscalls=9 | preempts=3 | paginas_liberadas=17

[MEM/AUDIT] Frames fisicos (4 KiB): antes=0 -> depois=0 / 12288 livres (0 vazamentos!) | Preempcoes PIT=21
[TriOS-VMM] Framebuffer exportado -> output/trios_desktop.png (800x500 PNG)

>>> [SPAWN ] LINUX   | PID=105 | hello_c.elf | CR3=0x01000000 | entry=0x0000401570 | paginas=20
[C/GCC Externo | Ring 3] Executavel ELF64 compilado com GCC rodando no TriOS!
  argv[0] = hello_c.elf
  uname   = TriOS 0.3.0-polyglot (x86_64) #1 Bare-Metal Rust (Linux+WinNT+Darwin)
  VFS /etc/trios-release:
    TriOS 0.3 (Polyglot Preemptive Rust Microkernel)
    Personalities: Linux/ELF64, WindowsNT/PE32+, Darwin/Mach-O
  mmap()  = 0x0000200000000000 -> "Dinamicamente alocado via TriOS Frame Allocator!"
<<< [KERNEL] LINUX   | PID=105 finalizado | exit_code=0 | syscalls=10 | preempts=0 | paginas_liberadas=21
```

</details>

---

## Shell Interativo (`trios:ring0>`)

| Comando | Ação |
| :--- | :--- |
| `ls` | Lista binários do `initfs` e externos carregados via `--exec` |
| `inspect [nome]` | Exibe headers e segmentos (ELF64 / PE32+ / Mach-O) |
| `run <nome\|concurrent>` | Executa um binário ou os 3 mundos com preempção PIT |
| `fb` | Renderiza o desktop unificado `800×500` ARGB e exporta o PNG |
| `mem` · `vfs` | Exibe uso de frames físicos (4 KiB) e arquivos do VFS |
| `ipc` / `ipc clear` | Inspeciona ou limpa o barramento IPC compartilhado |
| `trace <on\|off>` · `sched <on\|off>` | Alterna logs de tradução de ABI e trocas/preempções de `CR3` |
| `caps` · `halt` | Exibe capabilities padrão ou encerra a VM via porta `0xF4` |

---

## Estrutura do Projeto

```text
trios/
├── run.sh                    # Compila payloads, kernel bare-metal e inicia o hypervisor KVM
├── assets/                   # Executáveis Ring-3 embutidos (ELF64, PE32+, Mach-O 64-bit)
├── docs/trios_desktop.png    # Captura real renderizada pelo compositor bare-metal 800x500
├── examples/                 # Programa C real (GCC) + script build.sh para testar `--exec`
└── crates/
    ├── trios-formats/        # Parsers/emissores #![no_std] (ELF64, PE32+, Mach-O) + BootInfo
    ├── trios-payloads/       # Emissor x86_64 dos payloads CPU-bound em endereços canônicos
    ├── trios-kernel/         # Microkernel bare-metal (arch/, core_os/, personality/, loader, shell)
    └── trios-vmm/            # Hypervisor Linux /dev/kvm (IRQCHIP, PIT2, --exec, PNG export, TTY raw)
```

---

## Escopo Atual e Roadmap

O **v0.3** comprova hypervisor KVM com IRQCHIP/PIT2, preempção real em hardware salvando todos os 15 GPRs (`rcx`/`r11` inclusos), paginação `CR3` isolada por processo (0 vazamentos), IPC bloqueante, compositor gráfico bare-metal `800×500` ARGB e execução de binários C compilados com GCC. Ainda é single-core, sem disco persistente e sem suporte a frameworks gráficos proprietários (Win32/Cocoa).

**Próximos passos:**
- [ ] **Disco persistente (`virtio-blk` ou MMIO block device)** com leitura/escrita real entre os 3 mundos
- [ ] **Janela gráfica ao vivo no host** (Wayland/SDL viewer lendo o framebuffer do `trios-vmm` em tempo real com mouse/teclado)
- [ ] **SMP multi-core** (subir 2+ vCPUs no `trios-vmm` com spinlocks no kernel)
- [ ] **Dynamic linker / imports** para carregar executáveis PE/Mach-O/ELF linkados dinamicamente

## Licença

Distribuído sob a licença [MIT](./LICENSE).
