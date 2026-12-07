pub mod compositor;
pub mod disk;
pub mod font;
pub mod input;
pub mod memory;
pub mod vfs;

use crate::arch::paging::{self, AddressSpace, PAGE_SIZE};
use crate::arch::serial;
use crate::arch::syscall::{self, SyscallFrame, TrapReason};
use crate::kprintln;

pub const MAX_PROCS: usize = 16;
const MAX_HANDLES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PersonalityKind {
    Linux,
    WindowsNt,
    Darwin,
}

impl PersonalityKind {
    pub const fn name(self) -> &'static str {
        match self {
            PersonalityKind::Linux => "Linux (POSIX / SysV x86_64)",
            PersonalityKind::WindowsNt => "Windows NT (Win64 Native ABI)",
            PersonalityKind::Darwin => "macOS Darwin (XNU Mach + BSD)",
        }
    }

    pub const fn tag(self) -> &'static str {
        match self {
            PersonalityKind::Linux => "\x1b[1;32mLINUX  \x1b[0m",
            PersonalityKind::WindowsNt => "\x1b[1;36mWINDOWS\x1b[0m",
            PersonalityKind::Darwin => "\x1b[1;35mMACOS  \x1b[0m",
        }
    }
}

/// Capability rights bitmask (inspired by Mach ports / seL4 / macOS sandboxing).
#[derive(Debug, Clone, Copy)]
pub struct Rights(pub u8);

impl Rights {
    pub const READ: u8 = 1 << 0;
    pub const WRITE: u8 = 1 << 1;
    pub const IPC: u8 = 1 << 2;

    pub const fn has(self, bit: u8) -> bool {
        (self.0 & bit) == bit
    }
}

/// Kernel-managed objects exposed uniformly to every OS personality (NT Object Manager style).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectKind {
    ConsoleIn,
    ConsoleOut,
    IpcBus,
    VfsFile { file_id: u8, offset: usize },
    DiskFile { slot: u8, offset: usize, append: bool },
}

#[derive(Debug, Clone, Copy)]
pub struct CapabilityHandle {
    pub object: ObjectKind,
    pub rights: Rights,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    BadHandle,
    PermissionDenied,
    WouldBlock,
    NotFound,
    NoMemory,
}

/// Shared Cross-Personality IPC Bus inside the microkernel core.
pub struct IpcBus {
    buf: [u8; 2048],
    len: usize,
}

impl IpcBus {
    const fn new() -> Self {
        Self {
            buf: [0; 2048],
            len: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn write(&mut self, data: &[u8]) -> usize {
        let avail = self.buf.len().saturating_sub(self.len);
        let n = data.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&data[..n]);
        self.len += n;
        n
    }

    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        let n = self.len.min(dst.len());
        dst[..n].copy_from_slice(&self.buf[..n]);
        if n < self.len {
            let rem = self.len - n;
            self.buf.copy_within(n..self.len, 0);
            self.len = rem;
        } else {
            self.len = 0;
        }
        n
    }

    pub fn peek(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    pub fn clear(&mut self) {
        self.len = 0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcState {
    Free,
    Ready,
    Running,
    BlockedIpcRead {
        handle: u64,
        buf_ptr: u64,
        max_len: usize,
        iosb_ptr: u64,
    },
    ReadyIpcComplete {
        handle: u64,
        buf_ptr: u64,
        max_len: usize,
        iosb_ptr: u64,
    },
}

/// Action returned by an OS personality syscall handler to the scheduler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyscallAction {
    Continue,
    Yield,
    BlockIpcRead {
        handle: u64,
        buf_ptr: u64,
        max_len: usize,
        iosb_ptr: u64,
    },
    Exit(i64),
}

pub struct Process {
    pub pid: u64,
    pub name: [u8; 48],
    pub name_len: usize,
    pub personality: PersonalityKind,
    pub state: ProcState,
    pub addr_space: AddressSpace,
    pub frame: SyscallFrame,
    pub fs_base: u64,
    pub brk_base: u64,
    pub brk_cur: u64,
    pub mmap_next: u64,
    pub syscalls: u64,
    pub switches: u64,
    pub preemptions: u64,
    pub handles: [Option<CapabilityHandle>; MAX_HANDLES],
}

impl Process {
    const fn empty() -> Self {
        Self {
            pid: 0,
            name: [0; 48],
            name_len: 0,
            personality: PersonalityKind::Linux,
            state: ProcState::Free,
            addr_space: AddressSpace::empty(),
            frame: SyscallFrame {
                r15: 0, r14: 0, r13: 0, r12: 0, rbp: 0, rbx: 0,
                r11: 0, r10: 0, r9: 0, r8: 0, rdx: 0, rcx: 0, rsi: 0, rdi: 0, rax: 0,
                user_rip: 0, user_rflags: 0x0202, user_rsp: 0,
            },
            fs_base: 0,
            brk_base: 0,
            brk_cur: 0,
            mmap_next: 0x0000_2000_0000_0000,
            syscalls: 0,
            switches: 0,
            preemptions: 0,
            handles: [None; MAX_HANDLES],
        }
    }

    pub fn name_str(&self) -> &str {
        core::str::from_utf8(&self.name[..self.name_len]).unwrap_or("proc")
    }

    fn init_default_handles(&mut self) {
        self.handles = [None; MAX_HANDLES];
        self.handles[0] = Some(CapabilityHandle {
            object: ObjectKind::ConsoleIn,
            rights: Rights(Rights::READ),
        });
        self.handles[1] = Some(CapabilityHandle {
            object: ObjectKind::ConsoleOut,
            rights: Rights(Rights::WRITE),
        });
        self.handles[2] = Some(CapabilityHandle {
            object: ObjectKind::ConsoleOut,
            rights: Rights(Rights::WRITE),
        });
        self.handles[3] = Some(CapabilityHandle {
            object: ObjectKind::IpcBus,
            rights: Rights(Rights::READ | Rights::WRITE | Rights::IPC),
        });
    }

    pub fn normalize_handle(handle: u64) -> Option<usize> {
        // Map Windows STD_OUTPUT_HANDLE (-11) and STD_ERROR_HANDLE (-12)
        let norm = if handle == (-11i64 as u64) || handle == 0xFFFF_FFF5 {
            1
        } else if handle == (-12i64 as u64) || handle == 0xFFFF_FFF4 {
            2
        } else {
            handle
        };
        if (norm as usize) < MAX_HANDLES {
            Some(norm as usize)
        } else {
            None
        }
    }

    pub fn alloc_vfs_handle(&mut self, file_id: u8) -> Option<u64> {
        for fd in 4..MAX_HANDLES {
            if self.handles[fd].is_none() {
                self.handles[fd] = Some(CapabilityHandle {
                    object: ObjectKind::VfsFile { file_id, offset: 0 },
                    rights: Rights(Rights::READ),
                });
                return Some(fd as u64);
            }
        }
        None
    }

    pub fn alloc_disk_handle(&mut self, slot: u8, append: bool) -> Option<u64> {
        for fd in 4..MAX_HANDLES {
            if self.handles[fd].is_none() {
                self.handles[fd] = Some(CapabilityHandle {
                    object: ObjectKind::DiskFile {
                        slot,
                        offset: 0,
                        append,
                    },
                    rights: Rights(Rights::READ | Rights::WRITE),
                });
                return Some(fd as u64);
            }
        }
        None
    }

    pub fn close_handle(&mut self, handle: u64) -> bool {
        let Some(idx) = Self::normalize_handle(handle) else {
            return false;
        };
        if idx >= 4 && self.handles[idx].is_some() {
            self.handles[idx] = None;
            return true;
        }
        false
    }

    /// Maps `num_pages` anonymous RW+NX user pages for `mmap` / `NtAllocateVirtualMemory`.
    pub fn alloc_anon_pages(&mut self, requested_vaddr: u64, len: usize) -> Option<u64> {
        let pages = (len.max(1) + (PAGE_SIZE as usize) - 1) / (PAGE_SIZE as usize);
        let base = if requested_vaddr != 0 && (requested_vaddr & 0xFFF) == 0 {
            requested_vaddr
        } else {
            let b = self.mmap_next;
            self.mmap_next += (pages as u64 + 1) * PAGE_SIZE; // +1 guard page
            b
        };
        for i in 0..pages {
            self.addr_space
                .map_user_page(base + (i as u64) * PAGE_SIZE, true, false)?;
        }
        Some(base)
    }

    /// Grows the process's `brk` heap lazily on demand.
    pub fn set_brk(&mut self, new_brk: u64) -> u64 {
        if new_brk == 0 || new_brk < self.brk_base {
            return self.brk_cur;
        }
        let max_brk = self.brk_base + 16 * 1024 * 1024;
        if new_brk > max_brk {
            return self.brk_cur;
        }
        let old_page_end = (self.brk_cur + PAGE_SIZE - 1) & !0xFFF;
        let new_page_end = (new_brk + PAGE_SIZE - 1) & !0xFFF;
        let mut page = old_page_end;
        while page < new_page_end {
            if self.addr_space.map_user_page(page, true, false).is_none() {
                return self.brk_cur;
            }
            page += PAGE_SIZE;
        }
        self.brk_cur = new_brk;
        self.brk_cur
    }
}

struct ReadyQueue {
    slots: [usize; 32],
    head: usize,
    tail: usize,
    len: usize,
}

impl ReadyQueue {
    const fn new() -> Self {
        Self {
            slots: [0; 32],
            head: 0,
            tail: 0,
            len: 0,
        }
    }

    fn push(&mut self, slot: usize) {
        if self.len < self.slots.len() {
            self.slots[self.tail] = slot;
            self.tail = (self.tail + 1) % self.slots.len();
            self.len += 1;
        }
    }

    fn pop(&mut self) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let slot = self.slots[self.head];
        self.head = (self.head + 1) % self.slots.len();
        self.len -= 1;
        Some(slot)
    }

    fn is_empty(&self) -> bool {
        self.len == 0
    }
}

pub struct KernelCore {
    pub next_pid: u64,
    pub trace_syscalls: bool,
    pub trace_sched: bool,
    pub active_slot: Option<usize>,
    pub procs: [Process; MAX_PROCS],
    ready: ReadyQueue,
    pub ipc: IpcBus,
    pub boot_ticks: u64,
    pub total_preemptions: u64,
}

static mut KERNEL: KernelCore = KernelCore {
    next_pid: 100,
    trace_syscalls: true,
    trace_sched: true,
    active_slot: None,
    procs: [const { Process::empty() }; MAX_PROCS],
    ready: ReadyQueue::new(),
    ipc: IpcBus::new(),
    boot_ticks: 0,
    total_preemptions: 0,
};

pub fn with_kernel<R>(f: impl FnOnce(&mut KernelCore) -> R) -> R {
    unsafe { f(&mut *(&raw mut KERNEL)) }
}

#[allow(dead_code)]
pub fn current_proc_mut<R>(f: impl FnOnce(&mut Process) -> R) -> Option<R> {
    with_kernel(|k| {
        let slot = k.active_slot?;
        Some(f(&mut k.procs[slot]))
    })
}

pub fn current_addr_space() -> Option<AddressSpace> {
    with_kernel(|k| {
        let slot = k.active_slot?;
        Some(k.procs[slot].addr_space)
    })
}

#[allow(dead_code)]
pub fn has_other_runnable() -> bool {
    with_kernel(|k| !k.ready.is_empty())
}

/// Spawns a prepared Ring-3 process into the process table and enqueues it onto the scheduler.
pub fn spawn_process(
    name: &str,
    personality: PersonalityKind,
    addr_space: AddressSpace,
    entry_rip: u64,
    user_rsp: u64,
    brk_base: u64,
    fs_base: u64,
) -> Option<u64> {
    with_kernel(|k| {
        let slot = k.procs.iter().position(|p| p.state == ProcState::Free)?;
        k.next_pid += 1;
        let pid = k.next_pid;
        let proc = &mut k.procs[slot];
        *proc = Process::empty();
        proc.pid = pid;
        let nbytes = name.as_bytes();
        let nlen = nbytes.len().min(proc.name.len());
        proc.name[..nlen].copy_from_slice(&nbytes[..nlen]);
        proc.name_len = nlen;
        proc.personality = personality;
        proc.state = ProcState::Ready;
        proc.addr_space = addr_space;
        proc.frame.user_rip = entry_rip;
        proc.frame.user_rsp = user_rsp;
        proc.frame.user_rflags = 0x0202; // IF=1: hardware PIT timer preemption enabled in Ring 3!
        proc.fs_base = fs_base;
        proc.brk_base = brk_base;
        proc.brk_cur = brk_base;
        proc.init_default_handles();
        k.ready.push(slot);
        compositor::on_spawn(personality, name, pid, addr_space.pml4_phys, entry_rip);
        Some(pid)
    })
}

/// Wakes any process blocked on `BlockedIpcRead` when new bytes arrive on `TriOS::IpcBus`.
fn wake_ipc_waiters(k: &mut KernelCore) {
    for slot in 0..MAX_PROCS {
        if let ProcState::BlockedIpcRead {
            handle,
            buf_ptr,
            max_len,
            iosb_ptr,
        } = k.procs[slot].state
        {
            k.procs[slot].state = ProcState::ReadyIpcComplete {
                handle,
                buf_ptr,
                max_len,
                iosb_ptr,
            };
            k.ready.push(slot);
            if k.trace_sched {
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[1;33m[SCHED/IPC  ] Dados chegaram no IPC Bus -> acordando {} PID={}!\x1b[0m",
                    k.procs[slot].personality.tag(),
                    k.procs[slot].pid
                );
            }
        }
    }
}

pub fn core_write(handle: u64, data: &[u8]) -> Result<usize, CoreError> {
    with_kernel(|k| {
        let slot = k.active_slot.ok_or(CoreError::BadHandle)?;
        let idx = Process::normalize_handle(handle).ok_or(CoreError::BadHandle)?;
        let cap = k.procs[slot].handles[idx].ok_or(CoreError::BadHandle)?;
        if !cap.rights.has(Rights::WRITE) {
            return Err(CoreError::PermissionDenied);
        }
        match cap.object {
            ObjectKind::ConsoleOut => {
                serial::write_bytes(data);
                let kind = k.procs[slot].personality;
                let pid = k.procs[slot].pid;
                compositor::on_console_output(kind, pid, data);
                Ok(data.len())
            }
            ObjectKind::IpcBus => {
                let n = k.ipc.write(data);
                if n > 0 {
                    wake_ipc_waiters(k);
                }
                Ok(n)
            }
            ObjectKind::DiskFile {
                slot: file_slot,
                offset,
                append,
            } => {
                let n = disk::write_file(file_slot, offset, append, data);
                if let Some(ref mut h) = k.procs[slot].handles[idx] {
                    h.object = ObjectKind::DiskFile {
                        slot: file_slot,
                        offset: offset + n,
                        append,
                    };
                }
                Ok(n)
            }
            ObjectKind::ConsoleIn | ObjectKind::VfsFile { .. } => Err(CoreError::PermissionDenied),
        }
    })
}

pub fn core_read(handle: u64, dst: &mut [u8], allow_block: bool) -> Result<usize, CoreError> {
    with_kernel(|k| {
        let slot = k.active_slot.ok_or(CoreError::BadHandle)?;
        let idx = Process::normalize_handle(handle).ok_or(CoreError::BadHandle)?;
        let cap = k.procs[slot].handles[idx].ok_or(CoreError::BadHandle)?;
        if !cap.rights.has(Rights::READ) {
            return Err(CoreError::PermissionDenied);
        }
        match cap.object {
            ObjectKind::IpcBus => {
                if k.ipc.is_empty() && allow_block && !k.ready.is_empty() {
                    return Err(CoreError::WouldBlock);
                }
                Ok(k.ipc.read(dst))
            }
            ObjectKind::VfsFile { file_id, offset } => {
                let entry = vfs::by_id(file_id).ok_or(CoreError::NotFound)?;
                if offset >= entry.content.len() {
                    return Ok(0);
                }
                let avail = &entry.content[offset..];
                let n = avail.len().min(dst.len());
                dst[..n].copy_from_slice(&avail[..n]);
                if let Some(ref mut h) = k.procs[slot].handles[idx] {
                    h.object = ObjectKind::VfsFile {
                        file_id,
                        offset: offset + n,
                    };
                }
                Ok(n)
            }
            ObjectKind::DiskFile {
                slot: file_slot,
                offset,
                append,
            } => {
                let n = disk::read_file(file_slot, offset, dst);
                if let Some(ref mut h) = k.procs[slot].handles[idx] {
                    h.object = ObjectKind::DiskFile {
                        slot: file_slot,
                        offset: offset + n,
                        append,
                    };
                }
                Ok(n)
            }
            ObjectKind::ConsoleIn => {
                if dst.is_empty() {
                    return Ok(0);
                }
                dst[0] = serial::read_byte_blocking();
                Ok(1)
            }
            ObjectKind::ConsoleOut => Err(CoreError::PermissionDenied),
        }
    })
}

pub fn core_open_file(
    path: &str,
    create: bool,
    truncate: bool,
    append: bool,
) -> Result<u64, CoreError> {
    if let Some(disk_name) = disk::normalize_disk_path(path) {
        let owner = with_kernel(|k| {
            k.active_slot
                .map(|s| disk::owner_code(k.procs[s].personality))
                .unwrap_or(0)
        });
        let file_slot =
            disk::open_file(disk_name, create, truncate, owner).ok_or(CoreError::NotFound)?;
        return with_kernel(|k| {
            let slot = k.active_slot.ok_or(CoreError::BadHandle)?;
            k.procs[slot]
                .alloc_disk_handle(file_slot, append)
                .ok_or(CoreError::NoMemory)
        });
    }
    let entry = vfs::lookup(path).ok_or(CoreError::NotFound)?;
    with_kernel(|k| {
        let slot = k.active_slot.ok_or(CoreError::BadHandle)?;
        k.procs[slot]
            .alloc_vfs_handle(entry.id)
            .ok_or(CoreError::NoMemory)
    })
}

/// Runs the round-robin multi-process scheduler until every spawned process finishes
/// (including waking processes blocked on cross-personality IPC!).
/// Returns the exit code of the last exited process.
pub fn run_scheduler() -> i64 {
    let mut last_exit: i64 = 0;

    loop {
        // Pick next ready process from the round-robin queue
        let next_slot = with_kernel(|k| {
            if let Some(s) = k.ready.pop() {
                return Some(s);
            }
            // Deadlock fallback: if a process is still BlockedIpcRead with nobody else runnable,
            // wake it with 0 bytes (EOF) so the system never hangs.
            for slot in 0..MAX_PROCS {
                if let ProcState::BlockedIpcRead {
                    handle,
                    buf_ptr,
                    max_len,
                    iosb_ptr,
                } = k.procs[slot].state
                {
                    k.procs[slot].state = ProcState::ReadyIpcComplete {
                        handle,
                        buf_ptr,
                        max_len,
                        iosb_ptr,
                    };
                    return Some(slot);
                }
            }
            None
        });

        let Some(slot) = next_slot else {
            paging::load_cr3(paging::kernel_cr3());
            return last_exit;
        };

        let (cr3, _fs_base, pending_ipc, log_switch) = with_kernel(|k| {
            k.active_slot = Some(slot);
            k.boot_ticks += 1;
            let p = &mut k.procs[slot];
            let pending = match p.state {
                ProcState::ReadyIpcComplete {
                    handle,
                    buf_ptr,
                    max_len,
                    iosb_ptr,
                } => Some((handle, buf_ptr, max_len, iosb_ptr)),
                _ => None,
            };
            p.state = ProcState::Running;
            p.switches += 1;
            compositor::on_context_switch();
            let show = k.trace_sched && (p.switches > 1 || pending.is_some() || !k.ready.is_empty());
            (p.addr_space.pml4_phys, p.fs_base, pending, show)
        });

        if log_switch {
            with_kernel(|k| {
                let p = &k.procs[slot];
                serial::ensure_newline();
                kprintln!(
                    "  \x1b[1;34m[SCHED/CR3  ] Context switch -> {} PID={} ({}) | CR3={:#010x} | RIP={:#010x}\x1b[0m",
                    p.personality.tag(),
                    p.pid,
                    p.name_str(),
                    cr3,
                    p.frame.user_rip
                );
            });
        }

        // Load this process's private CR3 before completing any pending IPC read
        paging::load_cr3(cr3);
        if let Some((handle, buf_ptr, max_len, iosb_ptr)) = pending_ipc {
            complete_pending_ipc_read(slot, handle, buf_ptr, max_len, iosb_ptr);
        }

        // Run this process in hardware Ring 3 until it yields, blocks, exits, or faults
        loop {
            let (mut frame_copy, active_cr3, active_fs) = with_kernel(|k| {
                let p = &k.procs[slot];
                (p.frame, p.addr_space.pml4_phys, p.fs_base)
            });

            let reason = syscall::run_to_trap(&mut frame_copy, active_cr3, active_fs);

            with_kernel(|k| {
                k.procs[slot].frame = frame_copy;
                k.boot_ticks += 1;
            });

            match reason {
                TrapReason::UserFault => {
                    last_exit = -11;
                    cleanup_process(slot, -11);
                    break;
                }
                TrapReason::TimerTick => {
                    let should_switch = with_kernel(|k| {
                        // Only count/switch when another process is waiting, avoiding spurious ticks on solo procs
                        if k.ready.is_empty() {
                            return false;
                        }
                        k.total_preemptions += 1;
                        let p = &mut k.procs[slot];
                        p.preemptions += 1;
                        let tag = p.personality.tag();
                        let pid = p.pid;
                        let rip = p.frame.user_rip;
                        let p_cnt = p.preemptions;
                        let kind = p.personality;
                        compositor::on_preempt(kind, pid);
                        if k.trace_sched {
                            serial::ensure_newline();
                            kprintln!(
                                "  \x1b[1;31m[IRQ0/PREEMPT]\x1b[0m PIT timer interrompeu {} PID={} em RIP={:#012x} (preempt #{}) -> trocando CR3!",
                                tag, pid, rip, p_cnt
                            );
                        }
                        p.state = ProcState::Ready;
                        k.ready.push(slot);
                        k.active_slot = None;
                        true
                    });
                    if should_switch {
                        break;
                    }
                }
                TrapReason::Syscall => {
                    let action = crate::personality::handle_syscall(slot);
                    match action {
                        SyscallAction::Continue => continue,
                        SyscallAction::Yield => {
                            with_kernel(|k| {
                                k.procs[slot].state = ProcState::Ready;
                                k.ready.push(slot);
                                k.active_slot = None;
                            });
                            break;
                        }
                        SyscallAction::BlockIpcRead {
                            handle,
                            buf_ptr,
                            max_len,
                            iosb_ptr,
                        } => {
                            with_kernel(|k| {
                                let p = &mut k.procs[slot];
                                if k.trace_sched {
                                    serial::ensure_newline();
                                    kprintln!(
                                        "  \x1b[1;33m[SCHED/IPC  ] {} PID={} bloqueado aguardando dados no TriOS::IpcBus -> cedendo CPU!\x1b[0m",
                                        p.personality.tag(),
                                        p.pid
                                    );
                                }
                                p.state = ProcState::BlockedIpcRead {
                                    handle,
                                    buf_ptr,
                                    max_len,
                                    iosb_ptr,
                                };
                                k.active_slot = None;
                            });
                            break;
                        }
                        SyscallAction::Exit(code) => {
                            last_exit = code;
                            cleanup_process(slot, code);
                            break;
                        }
                    }
                }
            }
        }
    }
}

fn complete_pending_ipc_read(
    slot: usize,
    handle: u64,
    buf_ptr: u64,
    max_len: usize,
    iosb_ptr: u64,
) {
    let aspace = with_kernel(|k| k.procs[slot].addr_space);
    let personality = with_kernel(|k| k.procs[slot].personality);
    if !aspace.validate_user_range(buf_ptr, max_len, true) {
        with_kernel(|k| {
            k.procs[slot].frame.rax = match personality {
                PersonalityKind::WindowsNt => 0xC000_0005, // STATUS_ACCESS_VIOLATION
                _ => (-14i64) as u64,                      // -EFAULT
            };
        });
        return;
    }
    let dst = unsafe { core::slice::from_raw_parts_mut(buf_ptr as *mut u8, max_len) };
    let n = core_read(handle, dst, false).unwrap_or(0);
    with_kernel(|k| {
        let p = &mut k.procs[slot];
        if personality == PersonalityKind::WindowsNt {
            if iosb_ptr != 0 && aspace.validate_user_range(iosb_ptr, 16, true) {
                unsafe {
                    core::ptr::write_unaligned(iosb_ptr as *mut u64, 0); // STATUS_SUCCESS
                    core::ptr::write_unaligned((iosb_ptr + 8) as *mut u64, n as u64);
                }
            }
            p.frame.rax = 0; // STATUS_SUCCESS
        } else {
            p.frame.rax = n as u64;
        }
    });
}

fn cleanup_process(slot: usize, exit_code: i64) {
    with_kernel(|k| {
        let p = &mut k.procs[slot];
        let pid = p.pid;
        let kind = p.personality;
        let tag = kind.tag();
        let syscalls = p.syscalls;
        let preempts = p.preemptions;
        let pages = p.addr_space.mapped_user_pages;
        p.addr_space.destroy();
        p.state = ProcState::Free;
        k.active_slot = None;
        compositor::on_exit(kind, pid, syscalls, exit_code);
        serial::ensure_newline();
        kprintln!(
            "\x1b[1m<<< [KERNEL]\x1b[0m {} | PID={} finalizado | exit_code={} | syscalls={} | preempts={} | paginas_liberadas={}",
            tag, pid, exit_code, syscalls, preempts, pages
        );
    });
}
