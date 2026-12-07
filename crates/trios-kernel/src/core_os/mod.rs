use crate::arch::serial;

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
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct CapabilityHandle {
    pub id: u64,
    pub object: ObjectKind,
    pub rights: Rights,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreError {
    BadHandle,
    PermissionDenied,
    InvalidAddress,
}

/// Shared Cross-Personality IPC Bus inside the microkernel core.
/// Linux `write(3)`, Windows `NtWriteFile(3)`, and macOS `BSD_read(3)` all address this same object.
pub struct IpcBus {
    buf: [u8; 1024],
    len: usize,
}

impl IpcBus {
    const fn new() -> Self {
        Self {
            buf: [0; 1024],
            len: 0,
        }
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
        // Shift remaining unread bytes left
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

pub struct ProcessState {
    pub pid: u64,
    pub personality: PersonalityKind,
    pub syscalls: u64,
    pub handles: [Option<CapabilityHandle>; 8],
}

impl ProcessState {
    pub fn new(pid: u64, personality: PersonalityKind) -> Self {
        let mut handles = [None; 8];
        handles[0] = Some(CapabilityHandle {
            id: 0,
            object: ObjectKind::ConsoleIn,
            rights: Rights(Rights::READ),
        });
        handles[1] = Some(CapabilityHandle {
            id: 1,
            object: ObjectKind::ConsoleOut,
            rights: Rights(Rights::WRITE),
        });
        handles[2] = Some(CapabilityHandle {
            id: 2,
            object: ObjectKind::ConsoleOut,
            rights: Rights(Rights::WRITE),
        });
        handles[3] = Some(CapabilityHandle {
            id: 3,
            object: ObjectKind::IpcBus,
            rights: Rights(Rights::READ | Rights::WRITE | Rights::IPC),
        });
        Self {
            pid,
            personality,
            syscalls: 0,
            handles,
        }
    }

    pub fn lookup(&self, handle: u64) -> Option<CapabilityHandle> {
        // Map Windows STD_OUTPUT_HANDLE (-11 = 0xFFFF_FFFF_FFFF_FFF5) -> handle 1
        let normalized = if handle == (-11i64 as u64) || handle == 0xFFFF_FFF5 {
            1
        } else {
            handle
        };
        if (normalized as usize) < self.handles.len() {
            self.handles[normalized as usize]
        } else {
            None
        }
    }
}

pub struct KernelCore {
    pub next_pid: u64,
    pub trace_syscalls: bool,
    pub current: Option<ProcessState>,
    pub ipc: IpcBus,
}

static mut KERNEL: KernelCore = KernelCore {
    next_pid: 100,
    trace_syscalls: true,
    current: None,
    ipc: IpcBus::new(),
};

pub fn with_kernel<R>(f: impl FnOnce(&mut KernelCore) -> R) -> R {
    // Single-core non-preemptive kernel context
    unsafe { f(&mut *(&raw mut KERNEL)) }
}

pub fn begin_process(personality: PersonalityKind) -> u64 {
    with_kernel(|k| {
        k.next_pid += 1;
        let pid = k.next_pid;
        k.current = Some(ProcessState::new(pid, personality));
        pid
    })
}

pub fn end_process() -> (u64, u64) {
    with_kernel(|k| {
        if let Some(p) = k.current.take() {
            (p.pid, p.syscalls)
        } else {
            (0, 0)
        }
    })
}

pub fn core_write(handle: u64, data: &[u8]) -> Result<usize, CoreError> {
    with_kernel(|k| {
        let proc = k.current.as_ref().ok_or(CoreError::BadHandle)?;
        let cap = proc.lookup(handle).ok_or(CoreError::BadHandle)?;
        if !cap.rights.has(Rights::WRITE) {
            return Err(CoreError::PermissionDenied);
        }
        match cap.object {
            ObjectKind::ConsoleOut => {
                serial::write_bytes(data);
                Ok(data.len())
            }
            ObjectKind::IpcBus => Ok(k.ipc.write(data)),
            ObjectKind::ConsoleIn => Err(CoreError::PermissionDenied),
        }
    })
}

pub fn core_read(handle: u64, dst: &mut [u8]) -> Result<usize, CoreError> {
    with_kernel(|k| {
        let proc = k.current.as_ref().ok_or(CoreError::BadHandle)?;
        let cap = proc.lookup(handle).ok_or(CoreError::BadHandle)?;
        if !cap.rights.has(Rights::READ) {
            return Err(CoreError::PermissionDenied);
        }
        match cap.object {
            ObjectKind::IpcBus => Ok(k.ipc.read(dst)),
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
