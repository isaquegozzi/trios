# TriOS

[![Rust](https://img.shields.io/badge/Rust-no__std%20%2B%20x86__64-orange?logo=rust)](https://www.rust-lang.org/)
[![Dependencies](https://img.shields.io/badge/External%20Crates-0-brightgreen)](#estrutura-do-projeto)
[![Hypervisor](https://img.shields.io/badge/Hypervisor-%2Fdev%2Fkvm%20(AMD--V%20%2F%20VT--x)-blue)](#como-rodar)
[![License](https://img.shields.io/badge/License-MIT-lightgrey)](./LICENSE)

**Microkernel poliglota bare-metal em Rust (`x86_64-unknown-none`) + hypervisor `/dev/kvm` próprio — zero dependências externas.**

Executa binários reais de **Linux (`ELF64`)**, **Windows (`PE32+`)** e **macOS (`Mach-O 64-bit`)** em **Ring 3 (`CPL=3`)** no mesmo núcleo baseado em *capabilities*, traduzindo a ABI nativa de `syscall` de cada sistema em tempo real e permitindo comunicação direta entre eles por um **barramento IPC unificado**.

---

## Arquitetura

```mermaid
flowchart TB
    subgraph VMM["trios-vmm (Hypervisor Linux /dev/kvm)"]
        KVM["32 MiB RAM · Long Mode 64-bit · COM1 UART · Shutdown 0xF4"]
    end

    subgraph R0["trios-kernel (Bare-Metal Rust #![no_std] · Ring 0)"]
        HW["Hardware x86_64: GDT + TSS · IDT (#PF/#GP/#DF) · Paginacao 4 Niveis · SYSCALL/SYSRET + swapgs"]
        CORE["Nucleo Unificado: Capability Handles (Mach/seL4) + Objetos (NT) + TriOS::IpcBus (Handle 3)"]
        PL["Personalidade Linux<br/>SysV x86_64 ABI"]
        PW["Personalidade Windows NT<br/>Win64 NT ABI + UTF-16LE"]
        PD["Personalidade macOS Darwin<br/>Mach Traps + XNU BSD ABI"]
        HW --> CORE
        PL --> CORE
        PW --> CORE
        PD --> CORE
    end

    subgraph R3["Espaco de Usuario Isolado (Hardware Ring 3 · 0x0040_0000..0x005F_FFFF)"]
        BL["/bin/linux/hello.elf<br/>(ELF64)"]
        BW["/bin/windows/hello.exe<br/>(PE32+ x64)"]
        BM["/bin/macos/hello.macho<br/>(Mach-O 64-bit)"]
    end

    KVM --> HW
    BL -. "syscall" .-> PL
    BW -. "syscall" .-> PW
    BM -. "syscall" .-> PD
```

### Ideias reunidas dos 3 mundos

- **Linux:** ABI POSIX direta, carregamento ELF64 limpo e simplicidade de I/O por descritores.
- **Windows NT:** núcleo orientado a objetos (*Object Manager*) e arquitetura explícita de **personalidades/subsistemas**.
- **macOS (XNU/Darwin):** modelo de permissões por **capabilities / ports** (estilo Mach) e isolamento claro de processo.

---

## Personalidades e Syscalls Implementadas

O loader ([loader.rs](./crates/trios-kernel/src/loader.rs)) identifica o formato pelos *magic bytes* do binário, mapeia os segmentos em Ring 3 e ativa automaticamente o tradutor de ABI correspondente:

| Mundo | Formato | Convenção de `SYSCALL` | Syscalls / Traps Traduzidas |
| :--- | :--- | :--- | :--- |
| **Linux** | `ELF64` (`\x7FELF`) | `rax` = nº · args: `rdi, rsi, rdx, r10, r8, r9` | `sys_read` (`0`), `sys_write` (`1`), `sys_getpid` (`39`), `sys_exit` (`60`), `sys_exit_group` (`231`) |
| **Windows NT** | `PE32+` (`MZ` + `PE\0\0`, `0x020B`) | `eax` = nº · args: `r10=rcx, rdx, r8, r9` + pilha `[rsp+0x28..]` | `NtReadFile` (`0x0006`), `NtWriteFile` (`0x0008`, 9 args + `IO_STATUS_BLOCK`), `NtTerminateProcess` (`0x002C`), `NtDisplayString` (`0x00B2`, `UNICODE_STRING` UTF-16LE) |
| **macOS / Darwin** | `Mach-O 64-bit` (`0xFEEDFACF`) | Classe nos bits `31:24` (`0x01` Mach / `0x02` BSD) | Mach: `mach_reply_port` (`#26`), `task_self_trap` (`#28`) · BSD: `exit` (`1`), `read` (`3`), `write` (`4`), `getpid` (`20`) |

### Tabela de Capabilities Padrão (por processo)

| Handle | Objeto do Kernel | Permissões | Uso entre os 3 mundos |
| :---: | :--- | :--- | :--- |
| `0` | `ConsoleIn` | `READ` | Entrada serial COM1 |
| `1`, `2` | `ConsoleOut` | `WRITE` | Linux `fd=1`, Windows `STD_OUTPUT_HANDLE` (`-11`), macOS `fd=1` |
| `3` | `TriOS::IpcBus` | `READ \| WRITE \| IPC` | Barramento compartilhado entre Linux, Windows e macOS |

---

## Mapa de Memória e Isolamento por Hardware

A paginação de 4 níveis ([paging.rs](./crates/trios-kernel/src/arch/paging.rs)) separa fisicamente Ring 0 e Ring 3 no hardware:

| Faixa Virtual / Física | Privilégio | Conteúdo |
| :--- | :--- | :--- |
| `0x0000_0000 .. 0x0000_0FFF` | Não mapeada | Página guarda `NULL` (qualquer acesso gera `#PF`) |
| `0x0000_1000 .. 0x003F_FFFF` | **Ring 0** (`USER=0`) | Imagem ELF do kernel (`0x0010_0000`), tabelas de página, IDT/GDT/TSS e pilhas |
| `0x0040_0000 .. 0x005F_FFFF` | **Ring 3** (`USER=1`) | Segmentos do binário carregado (`0x0040_0000+`) e pilha de usuário (`0x005F_F000`) |

Todos os ponteiros recebidos por syscalls passam por validação de faixa (`validate_user_range`) antes de qualquer leitura/escrita no kernel.

---

## Como Rodar

### Pré-requisitos

- Linux `x86_64` com acesso a `/dev/kvm` (AMD-V ou Intel VT-x)
- Rust (`rustup`, `cargo`) + target bare-metal:

```bash
rustup target add x86_64-unknown-none
```

### Execução

```bash
git clone https://github.com/isaquegozzi/trios.git
cd trios

# Modo demo (executa os 3 mundos + IPC + teste de isolamento Ring 3 e encerra)
./run.sh --demo

# Modo interativo (executa a demo e abre o shell Ring 0 `trios:ring0>`)
./run.sh

# Testes unitários dos parsers ELF64 / PE32+ / Mach-O 64-bit
cargo test -p trios-formats --features alloc
```

---

## Saída Real (~80 ms em KVM/AMD-V)

```text
[TriOS-VMM] KVM/AMD-V ativo | RAM=32MiB | Entry=0x100000

>>> [LOADER] LINUX   | PID=101 | /bin/linux/hello.elf | entry=0x00400000 -> entrando em Ring 3
  [ABI/Linux  ] syscall #39  sys_getpid() -> 101
  [ABI/Linux  ] syscall #1   sys_write(fd=1 -> TriOS::Console, len=106)
[Linux ELF64  | Ring 3] Ola do espaco de usuario Linux! (ABI System V: sys_getpid + sys_write + sys_exit)
  [ABI/Linux  ] syscall #1   sys_write(fd=3 -> TriOS::IpcBus, len=12)
  [ABI/Linux  ] syscall #60  sys_exit(code=0)
<<< [KERNEL] LINUX   | PID=101 finalizado | exit_code=0 | syscalls_traduzidas=4

>>> [LOADER] WINDOWS | PID=102 | /bin/windows/hello.exe | entry=0x00401000 -> entrando em Ring 3
  [ABI/WinNT  ] syscall 0x00B2 NtDisplayString(UNICODE_STRING len=236B UTF-16LE -> TriOS::Console)
[Windows PE32+ | Ring 3] Ola via NT Syscall ABI! (NtDisplayString UTF-16LE + NtWriteFile 9-args + NtTerminateProcess)
  [ABI/WinNT  ] syscall 0x0008 NtWriteFile(Handle=3 -> TriOS::IpcBus, len=17, IoStatus=0x4021c0)
  [ABI/WinNT  ] syscall 0x002C NtTerminateProcess(Handle=0xffffffffffffffff, Status=0x0)
<<< [KERNEL] WINDOWS | PID=102 finalizado | exit_code=0 | syscalls_traduzidas=3

>>> [LOADER] MACOS   | PID=103 | /bin/macos/hello.macho | entry=0x00400000 -> entrando em Ring 3
  [ABI/Darwin ] Mach trap #28  task_self_trap() -> MachPort(0x167)
  [ABI/Darwin ] BSD 0x2000014  getpid() -> 103
  [ABI/Darwin ] BSD 0x2000004  write(fd=1 -> TriOS::Console, len=95)
[macOS Mach-O | Ring 3] Ola via XNU/Darwin ABI! (Mach task_self_trap + BSD 0x2000000 syscalls)
  [ABI/Darwin ] BSD 0x2000003  read(fd=3 <- TriOS::IpcBus, max=96)
[macOS Mach-O | IPC   ] Recebido dos outros mundos (TriOS IPC Bus):
Linux[ELF64] + Windows[PE32+]
<<< [KERNEL] MACOS   | PID=103 finalizado | exit_code=0 | syscalls_traduzidas=8

>>> [LOADER] LINUX   | PID=104 | /bin/linux/fault_test.elf | entry=0x00400000 -> entrando em Ring 3
[Ring 3 Security Test] Tentando invadir memoria do Kernel (0x00100000) a partir do Ring 3...
[KERNEL/MMU] Violacao de hardware capturada no Ring 3: #PF (Page Fault)
             RIP=0x00400034  CS=0x23 (CPL=3)  ERR=0x5  CR2=0x00100000
             Causa: USER(Ring3) | READ | PROTECTION_VIOLATION -> Memoria do Kernel protegida!
[KERNEL/MMU] Processo encerrado com seguranca (SIGSEGV / -11). Kernel intacto!
<<< [KERNEL] LINUX   | PID=104 finalizado | exit_code=-11 | syscalls_traduzidas=1
```

---

## Shell Interativo do Kernel (`trios:ring0>`)

| Comando | Ação |
| :--- | :--- |
| `ls` | Lista os binários embarcados no `initfs` |
| `inspect [linux\|windows\|macos\|fault]` | Exibe headers e segmentos de memória (ELF64 / PE32+ / Mach-O) |
| `run [linux\|windows\|macos\|fault\|all]` | Carrega e executa o binário em hardware Ring 3 |
| `ipc` / `ipc clear` | Inspeciona ou limpa o barramento IPC compartilhado |
| `trace on` / `trace off` | Liga/desliga o log em tempo real das syscalls traduzidas |
| `caps` | Mostra a tabela de capabilities e handles unificados |
| `halt` | Encerra a VM com segurança via porta `0xF4` |

---

## Estrutura do Projeto

```text
trios/
├── run.sh                    # Compila payloads, kernel bare-metal e inicia o hypervisor KVM
├── assets/                   # 4 executáveis x86_64 reais (ELF64, PE32+, Mach-O 64-bit)
└── crates/
    ├── trios-formats/        # Parsers e geradores #![no_std] de ELF64, PE32+ e Mach-O 64-bit
    ├── trios-payloads/       # Emissor de código de máquina x86_64 para os binários de Ring 3
    ├── trios-kernel/         # Microkernel bare-metal (arch/, core_os/, personality/, loader, shell)
    └── trios-vmm/            # Hypervisor Linux /dev/kvm minimalista com emulação COM1 e TTY raw
```

---

## Escopo Atual e Roadmap

O **v0.1** é uma prova de conceito funcional de baixo nível: executa um processo Ring 3 por vez, em núcleo único, com conjunto inicial de syscalls por personalidade e `initfs` embarcado. Não implementa drivers de GPU, Win32/Cocoa ou execução de apps gráficos completos.

**Próximos passos planejados:**
- [ ] **Execução de binários externos** (`trios-vmm --exec <caminho>`) para rodar binários C/Rust estáticos de fora do `initfs`
- [ ] **CR3 por processo + escalonador preemptivo (APIC timer)** para multitarefa concorrente entre personalidades
- [ ] **Alocador de heap (`alloc`) + VFS + `virtio-blk`** no VMM e no kernel
- [ ] **Framebuffer / `virtio-gpu`** para explorar composição gráfica unificada

## Licença

Distribuído sob a licença [MIT](./LICENSE).
