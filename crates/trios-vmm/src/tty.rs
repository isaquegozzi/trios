//! Raw TTY & non-blocking stdin polling for the interactive TriOS COM1 serial console.

use std::collections::VecDeque;
use std::os::fd::RawFd;

const STDIN_FD: RawFd = 0;
const TCGETS: u64 = 0x5401;
const TCSETS: u64 = 0x5402;
const ICANON: u32 = 0x0002;
const ECHO: u32 = 0x0008;
const ISIG: u32 = 0x0001;
const POLLIN: i16 = 0x0001;

#[repr(C)]
#[derive(Clone, Copy)]
struct Termios {
    c_iflag: u32,
    c_oflag: u32,
    c_cflag: u32,
    c_lflag: u32,
    c_line: u8,
    c_cc: [u8; 32],
    c_ispeed: u32,
    c_ospeed: u32,
}

#[repr(C)]
struct PollFd {
    fd: RawFd,
    events: i16,
    revents: i16,
}

extern "C" {
    fn ioctl(fd: RawFd, request: u64, ...) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn read(fd: RawFd, buf: *mut std::ffi::c_void, count: usize) -> isize;
}

pub struct RawTerminalGuard {
    orig: Option<Termios>,
}

impl RawTerminalGuard {
    pub fn enter_if_tty() -> Self {
        let mut t = unsafe { std::mem::zeroed::<Termios>() };
        let rc = unsafe { ioctl(STDIN_FD, TCGETS, &mut t as *mut Termios) };
        if rc != 0 {
            return Self { orig: None };
        }
        let orig = t;
        t.c_lflag &= !(ICANON | ECHO | ISIG);
        unsafe {
            ioctl(STDIN_FD, TCSETS, &t as *const Termios);
        }
        Self { orig: Some(orig) }
    }
}

impl Drop for RawTerminalGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.orig {
            unsafe {
                ioctl(STDIN_FD, TCSETS, &orig as *const Termios);
            }
        }
    }
}

pub struct SerialInput {
    queue: VecDeque<u8>,
    eof: bool,
}

impl SerialInput {
    pub fn new() -> Self {
        Self {
            queue: VecDeque::new(),
            eof: false,
        }
    }

    pub fn poll_bytes(&mut self, timeout_ms: i32) -> bool {
        if !self.queue.is_empty() {
            return true;
        }
        if self.eof {
            return false;
        }
        let mut pfd = PollFd {
            fd: STDIN_FD,
            events: POLLIN,
            revents: 0,
        };
        let ready = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
        if ready > 0 && (pfd.revents & POLLIN) != 0 {
            let mut buf = [0u8; 64];
            let n = unsafe { read(STDIN_FD, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                for &b in &buf[..n as usize] {
                    self.queue.push_back(b);
                }
                return true;
            } else if n == 0 {
                self.eof = true;
                // On piped EOF, send Ctrl+D (0x04) so the kernel shell exits cleanly
                self.queue.push_back(0x04);
                return true;
            }
        }
        false
    }

    pub fn has_buffered(&self) -> bool {
        !self.queue.is_empty()
    }

    pub fn pop_byte(&mut self) -> u8 {
        self.queue.pop_front().unwrap_or(0)
    }
}
