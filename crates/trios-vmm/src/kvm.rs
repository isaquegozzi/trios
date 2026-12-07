//! Zero-dependency safe Rust wrapper around Linux `/dev/kvm` ioctls (x86_64).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::ptr;

const KVM_GET_API_VERSION: u64 = 0xae00;
const KVM_CREATE_VM: u64 = 0xae01;
const KVM_GET_VCPU_MMAP_SIZE: u64 = 0xae04;
const KVM_GET_SUPPORTED_CPUID: u64 = 0xc008_ae05;
const KVM_SET_USER_MEMORY_REGION: u64 = 0x4020_ae46;
const KVM_CREATE_IRQCHIP: u64 = 0xae60;
const KVM_CREATE_PIT2: u64 = 0x4040_ae77;
const KVM_CREATE_VCPU: u64 = 0xae41;
const KVM_RUN: u64 = 0xae80;
const KVM_GET_REGS: u64 = 0x8090_ae81;
const KVM_SET_REGS: u64 = 0x4090_ae82;
const KVM_GET_SREGS: u64 = 0x8138_ae83;
const KVM_SET_SREGS: u64 = 0x4138_ae84;
const KVM_SET_CPUID2: u64 = 0x4008_ae90;

pub const KVM_EXIT_IO: u32 = 2;
pub const KVM_EXIT_HLT: u32 = 5;
pub const KVM_EXIT_SHUTDOWN: u32 = 8;
pub const KVM_EXIT_FAIL_ENTRY: u32 = 9;
pub const KVM_EXIT_INTERNAL_ERROR: u32 = 17;

pub const KVM_EXIT_IO_IN: u8 = 0;
pub const KVM_EXIT_IO_OUT: u8 = 1;

const PROT_READ: i32 = 1;
const PROT_WRITE: i32 = 2;
const MAP_SHARED: i32 = 0x01;
const MAP_PRIVATE: i32 = 0x02;
const MAP_ANONYMOUS: i32 = 0x20;
const MAP_FAILED: *mut u8 = usize::MAX as *mut u8;

extern "C" {
    fn ioctl(fd: RawFd, request: u64, ...) -> i32;
    fn mmap(
        addr: *mut u8,
        length: usize,
        prot: i32,
        flags: i32,
        fd: RawFd,
        offset: i64,
    ) -> *mut u8;
    fn munmap(addr: *mut u8, length: usize) -> i32;
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KvmRegs {
    pub rax: u64,
    pub rbx: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
    pub rflags: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KvmSegment {
    pub base: u64,
    pub limit: u32,
    pub selector: u16,
    pub type_: u8,
    pub present: u8,
    pub dpl: u8,
    pub db: u8,
    pub s: u8,
    pub l: u8,
    pub g: u8,
    pub avl: u8,
    pub unusable: u8,
    pub padding: u8,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KvmDtable {
    pub base: u64,
    pub limit: u16,
    pub padding: [u16; 3],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KvmSregs {
    pub cs: KvmSegment,
    pub ds: KvmSegment,
    pub es: KvmSegment,
    pub fs: KvmSegment,
    pub gs: KvmSegment,
    pub ss: KvmSegment,
    pub tr: KvmSegment,
    pub ldt: KvmSegment,
    pub gdt: KvmDtable,
    pub idt: KvmDtable,
    pub cr0: u64,
    pub cr2: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub cr8: u64,
    pub efer: u64,
    pub apic_base: u64,
    pub interrupt_bitmap: [u64; 4],
}

#[repr(C)]
struct KvmUserspaceMemoryRegion {
    slot: u32,
    flags: u32,
    guest_phys_addr: u64,
    memory_size: u64,
    userspace_addr: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KvmCpuidEntry2 {
    function: u32,
    index: u32,
    flags: u32,
    eax: u32,
    ebx: u32,
    ecx: u32,
    edx: u32,
    padding: [u32; 3],
}

#[repr(C)]
struct KvmCpuid2 {
    nent: u32,
    padding: u32,
    entries: [KvmCpuidEntry2; 128],
}

#[repr(C)]
struct KvmPitConfig {
    flags: u32,
    pad: [u32; 15],
}

pub struct Kvm {
    file: File,
}

impl Kvm {
    pub fn open() -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open("/dev/kvm")?;
        let api = unsafe { ioctl(file.as_raw_fd(), KVM_GET_API_VERSION, 0) };
        if api != 12 {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("Expected KVM API 12, got {api}"),
            ));
        }
        Ok(Self { file })
    }

    pub fn create_vm(&self) -> io::Result<Vm> {
        let vm_fd = unsafe { ioctl(self.file.as_raw_fd(), KVM_CREATE_VM, 0) };
        if vm_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let vcpu_mmap_size = unsafe { ioctl(self.file.as_raw_fd(), KVM_GET_VCPU_MMAP_SIZE, 0) };
        if vcpu_mmap_size <= 0 {
            return Err(io::Error::last_os_error());
        }

        let mut cpuid = KvmCpuid2 {
            nent: 128,
            padding: 0,
            entries: [KvmCpuidEntry2::default(); 128],
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                KVM_GET_SUPPORTED_CPUID,
                &mut cpuid as *mut KvmCpuid2,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Vm {
            file: unsafe { File::from_raw_fd(vm_fd) },
            vcpu_mmap_size: vcpu_mmap_size as usize,
            cpuid,
            ram_ptr: ptr::null_mut(),
            ram_len: 0,
        })
    }
}

pub struct Vm {
    file: File,
    vcpu_mmap_size: usize,
    cpuid: KvmCpuid2,
    ram_ptr: *mut u8,
    ram_len: usize,
}

impl Vm {
    pub fn allocate_ram(&mut self, size: usize) -> io::Result<&mut [u8]> {
        let ptr = unsafe {
            mmap(
                ptr::null_mut(),
                size,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let region = KvmUserspaceMemoryRegion {
            slot: 0,
            flags: 0,
            guest_phys_addr: 0,
            memory_size: size as u64,
            userspace_addr: ptr as u64,
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                KVM_SET_USER_MEMORY_REGION,
                &region as *const KvmUserspaceMemoryRegion,
            )
        };
        if rc < 0 {
            unsafe { munmap(ptr, size) };
            return Err(io::Error::last_os_error());
        }

        self.ram_ptr = ptr;
        self.ram_len = size;
        Ok(unsafe { std::slice::from_raw_parts_mut(ptr, size) })
    }

    pub fn ram_slice(&self) -> &[u8] {
        assert!(!self.ram_ptr.is_null());
        unsafe { std::slice::from_raw_parts(self.ram_ptr, self.ram_len) }
    }

    pub fn ram_slice_mut(&mut self) -> &mut [u8] {
        assert!(!self.ram_ptr.is_null());
        unsafe { std::slice::from_raw_parts_mut(self.ram_ptr, self.ram_len) }
    }

    /// Creates KVM's in-kernel 8259 PIC + IOAPIC + Local APIC + 8254 PIT for real hardware timer IRQs!
    pub fn enable_irqchip_and_pit(&self) -> io::Result<()> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_CREATE_IRQCHIP, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let pit = KvmPitConfig {
            flags: 1, // KVM_PIT_SPEAKER_DUMMY
            pad: [0; 15],
        };
        let rc = unsafe {
            ioctl(
                self.file.as_raw_fd(),
                KVM_CREATE_PIT2,
                &pit as *const KvmPitConfig,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn create_vcpu(&self, id: u64) -> io::Result<Vcpu> {
        let fd = unsafe { ioctl(self.file.as_raw_fd(), KVM_CREATE_VCPU, id) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };

        let rc = unsafe {
            ioctl(
                file.as_raw_fd(),
                KVM_SET_CPUID2,
                &self.cpuid as *const KvmCpuid2,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        let run_ptr = unsafe {
            mmap(
                ptr::null_mut(),
                self.vcpu_mmap_size,
                PROT_READ | PROT_WRITE,
                MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if run_ptr == MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        Ok(Vcpu {
            file,
            run_ptr,
            run_len: self.vcpu_mmap_size,
        })
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        if !self.ram_ptr.is_null() {
            unsafe { munmap(self.ram_ptr, self.ram_len) };
        }
    }
}

pub struct Vcpu {
    file: File,
    run_ptr: *mut u8,
    run_len: usize,
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub struct IoExit {
    pub direction: u8,
    pub size: u8,
    pub port: u16,
    pub count: u32,
    pub data_offset: u64,
}

impl Vcpu {
    pub fn get_sregs(&self) -> io::Result<KvmSregs> {
        let mut sregs = KvmSregs::default();
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_GET_SREGS, &mut sregs) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sregs)
    }

    pub fn set_sregs(&self, sregs: &KvmSregs) -> io::Result<()> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_SET_SREGS, sregs) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn get_regs(&self) -> io::Result<KvmRegs> {
        let mut regs = KvmRegs::default();
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_GET_REGS, &mut regs) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(regs)
    }

    pub fn set_regs(&self, regs: &KvmRegs) -> io::Result<()> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_SET_REGS, regs) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    pub fn run(&self) -> io::Result<u32> {
        let rc = unsafe { ioctl(self.file.as_raw_fd(), KVM_RUN, 0) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        // exit_reason is u32 at byte offset 8 inside struct kvm_run
        let exit_reason = unsafe { *(self.run_ptr.add(8) as *const u32) };
        Ok(exit_reason)
    }

    pub fn io_exit(&self) -> IoExit {
        unsafe {
            IoExit {
                direction: *self.run_ptr.add(32),
                size: *self.run_ptr.add(33),
                port: *(self.run_ptr.add(34) as *const u16),
                count: *(self.run_ptr.add(36) as *const u32),
                data_offset: *(self.run_ptr.add(40) as *const u64),
            }
        }
    }

    pub fn io_data_mut(&self, data_offset: u64, len: usize) -> &mut [u8] {
        assert!((data_offset as usize) + len <= self.run_len);
        unsafe { std::slice::from_raw_parts_mut(self.run_ptr.add(data_offset as usize), len) }
    }
}

impl Drop for Vcpu {
    fn drop(&mut self) {
        if !self.run_ptr.is_null() {
            unsafe { munmap(self.run_ptr, self.run_len) };
        }
    }
}
