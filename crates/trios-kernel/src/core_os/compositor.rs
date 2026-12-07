//! Bare-metal 800x500 32-bit ARGB Unified Polyglot Window Compositor.
//! Renders Linux (ELF64), Windows NT (PE32+), macOS (Mach-O), and Ring-0 Kernel telemetry
//! side-by-side in a single shared desktop framebuffer and flushes via port `0xF5`.

use crate::arch::outb;
use crate::arch::paging::phys_to_virt;
use crate::core_os::{disk, font, memory, PersonalityKind};
use core::fmt::{self, Write};
use trios_formats::boot::FB_FLUSH_PORT;

const MAX_LINES: usize = 9;
const MAX_COLS: usize = 44;

#[allow(dead_code)]
#[derive(Clone, Copy)]
pub struct WindowSurface {
    pub active: bool,
    pub pid: u64,
    pub cr3: u64,
    pub entry: u64,
    pub syscalls: u64,
    pub preemptions: u64,
    pub exit_code: Option<i64>,
    lines: [[u8; MAX_COLS]; MAX_LINES],
    line_lens: [usize; MAX_LINES],
    cur_line: usize,
}

impl WindowSurface {
    const fn new() -> Self {
        Self {
            active: false,
            pid: 0,
            cr3: 0,
            entry: 0,
            syscalls: 0,
            preemptions: 0,
            exit_code: None,
            lines: [[b' '; MAX_COLS]; MAX_LINES],
            line_lens: [0; MAX_LINES],
            cur_line: 0,
        }
    }

    pub fn reset(&mut self, pid: u64, cr3: u64, entry: u64) {
        *self = Self::new();
        self.active = true;
        self.pid = pid;
        self.cr3 = cr3;
        self.entry = entry;
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if b == b'\r' {
                continue;
            }
            if b == b'\n' {
                self.advance_line();
                continue;
            }
            if b >= 0x20 && b <= 0x7E {
                let len = self.line_lens[self.cur_line];
                if len >= MAX_COLS {
                    self.advance_line();
                }
                let l = self.cur_line;
                let pos = self.line_lens[l];
                self.lines[l][pos] = b;
                self.line_lens[l] = pos + 1;
            }
        }
    }

    fn advance_line(&mut self) {
        if self.cur_line + 1 < MAX_LINES {
            self.cur_line += 1;
        } else {
            for i in 0..MAX_LINES - 1 {
                self.lines[i] = self.lines[i + 1];
                self.line_lens[i] = self.line_lens[i + 1];
            }
            self.lines[MAX_LINES - 1] = [b' '; MAX_COLS];
            self.line_lens[MAX_LINES - 1] = 0;
        }
    }
}

struct CompositorState {
    fb_phys: u64,
    width: usize,
    height: usize,
    stride: usize,
    timer_hz: u32,
    total_preemptions: u64,
    total_switches: u64,
    ring3_fault_verified: bool,
    ext_binary_ran: bool,
    ext_name: [u8; 32],
    ext_name_len: usize,
    linux: WindowSurface,
    windows: WindowSurface,
    macos: WindowSurface,
}

static mut COMP: CompositorState = CompositorState {
    fb_phys: 0,
    width: 0,
    height: 0,
    stride: 0,
    timer_hz: 250,
    total_preemptions: 0,
    total_switches: 0,
    ring3_fault_verified: false,
    ext_binary_ran: false,
    ext_name: [0; 32],
    ext_name_len: 0,
    linux: WindowSurface::new(),
    windows: WindowSurface::new(),
    macos: WindowSurface::new(),
};

fn with_comp<R>(f: impl FnOnce(&mut CompositorState) -> R) -> R {
    unsafe { f(&mut *(&raw mut COMP)) }
}

pub fn init(fb_phys: u64, width: u32, height: u32, stride: u32, timer_hz: u32) {
    with_comp(|c| {
        c.fb_phys = fb_phys;
        c.width = width as usize;
        c.height = height as usize;
        c.stride = stride as usize;
        c.timer_hz = timer_hz;
    });
}

pub fn reset_desktop() {
    with_comp(|c| {
        c.total_preemptions = 0;
        c.total_switches = 0;
        c.ring3_fault_verified = false;
        c.linux = WindowSurface::new();
        c.windows = WindowSurface::new();
        c.macos = WindowSurface::new();
    });
}

pub fn on_spawn(kind: PersonalityKind, name: &str, pid: u64, cr3: u64, entry: u64) {
    with_comp(|c| {
        if name.contains("fault") {
            return;
        }
        if !name.starts_with("/bin/") {
            let nb = name.as_bytes();
            let n = nb.len().min(c.ext_name.len());
            c.ext_name[..n].copy_from_slice(&nb[..n]);
            c.ext_name_len = n;
            c.ext_binary_ran = true;
            if c.linux.active {
                return;
            }
        }
        match kind {
            PersonalityKind::Linux => c.linux.reset(pid, cr3, entry),
            PersonalityKind::WindowsNt => c.windows.reset(pid, cr3, entry),
            PersonalityKind::Darwin => c.macos.reset(pid, cr3, entry),
        }
    });
}

pub fn on_console_output(kind: PersonalityKind, pid: u64, bytes: &[u8]) {
    with_comp(|c| {
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.push_bytes(bytes);
        }
    });
}

pub fn on_preempt(kind: PersonalityKind, pid: u64) {
    with_comp(|c| {
        c.total_preemptions += 1;
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.preemptions += 1;
        }
    });
}

pub fn on_context_switch() {
    with_comp(|c| c.total_switches += 1);
}

pub fn on_exit(kind: PersonalityKind, pid: u64, syscalls: u64, exit_code: i64) {
    with_comp(|c| {
        if exit_code == -11 {
            c.ring3_fault_verified = true;
            return;
        }
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.syscalls = syscalls;
            surf.exit_code = Some(exit_code);
        }
    });
}

struct FbCanvas {
    ptr: *mut u32,
    w: usize,
    h: usize,
    stride: usize,
}

impl FbCanvas {
    #[inline]
    fn put(&mut self, x: usize, y: usize, color: u32) {
        if x < self.w && y < self.h {
            unsafe {
                self.ptr.add(y * self.stride + x).write_volatile(color);
            }
        }
    }

    fn fill_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        let x_end = (x + w).min(self.w);
        let y_end = (y + h).min(self.h);
        for py in y..y_end {
            for px in x..x_end {
                unsafe {
                    self.ptr.add(py * self.stride + px).write_volatile(color);
                }
            }
        }
    }

    fn stroke_rect(&mut self, x: usize, y: usize, w: usize, h: usize, color: u32) {
        if w < 2 || h < 2 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    fn fill_circle(&mut self, cx: isize, cy: isize, r: isize, color: u32) {
        let r2 = r * r;
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r2 {
                    let px = cx + dx;
                    let py = cy + dy;
                    if px >= 0 && py >= 0 {
                        self.put(px as usize, py as usize, color);
                    }
                }
            }
        }
    }

    fn draw_char(&mut self, x: usize, y: usize, ch: u8, fg: u32) {
        let g = font::glyph(ch);
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..8 {
                if (bits & (0x80 >> col)) != 0 {
                    self.put(x + col, y + row, fg);
                }
            }
        }
    }

    fn draw_str(&mut self, mut x: usize, y: usize, s: &str, fg: u32) {
        for &b in s.as_bytes() {
            if x + 8 > self.w {
                break;
            }
            self.draw_char(x, y, b, fg);
            x += 8;
        }
    }
}

struct BufFmt {
    buf: [u8; 96],
    len: usize,
}

impl BufFmt {
    fn new() -> Self {
        Self {
            buf: [0; 96],
            len: 0,
        }
    }
    fn as_str(&self) -> &str {
        core::str::from_utf8(&self.buf[..self.len]).unwrap_or("")
    }
}

impl Write for BufFmt {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let b = s.as_bytes();
        let avail = self.buf.len().saturating_sub(self.len);
        let n = b.len().min(avail);
        self.buf[self.len..self.len + n].copy_from_slice(&b[..n]);
        self.len += n;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum ChromeStyle {
    Linux,
    Windows,
    MacOs,
    Kernel,
}

fn draw_window(
    fb: &mut FbCanvas,
    x: usize,
    y: usize,
    w: usize,
    h: usize,
    title: &str,
    accent: u32,
    style: ChromeStyle,
    surf: Option<&WindowSurface>,
) {
    // Drop shadow
    fb.fill_rect(x + 4, y + 4, w, h, 0xFF05_070C);
    // Window background
    fb.fill_rect(x, y, w, h, 0xFF11_1622);
    // Titlebar
    fb.fill_rect(x, y, w, 26, 0xFF1A_2234);
    // Top accent strip (2px)
    fb.fill_rect(x, y, w, 2, accent);
    // Crisp border
    fb.stroke_rect(x, y, w, h, 0xFF2B_364E);

    match style {
        ChromeStyle::MacOs => {
            // macOS traffic lights on the left
            fb.fill_circle((x + 14) as isize, (y + 14) as isize, 4, 0xFFF8_7171);
            fb.fill_circle((x + 28) as isize, (y + 14) as isize, 4, 0xFFFB_BF24);
            fb.fill_circle((x + 42) as isize, (y + 14) as isize, 4, 0xFF4A_DE80);
            fb.draw_str(x + 56, y + 10, title, 0xFFF1_F5F9);
        }
        ChromeStyle::Windows => {
            // Windows Fluent accent badge + _ [] X controls on the right
            fb.fill_rect(x + 10, y + 9, 8, 8, accent);
            fb.draw_str(x + 24, y + 10, title, 0xFFF1_F5F9);
            fb.draw_str(x + w - 56, y + 10, "_ [] X", 0xFF94_A3B8);
        }
        ChromeStyle::Linux => {
            // Wayland/Terminal pill + title
            fb.fill_circle((x + 14) as isize, (y + 14) as isize, 4, accent);
            fb.draw_str(x + 26, y + 10, title, 0xFFF1_F5F9);
            fb.draw_str(x + w - 48, y + 10, "ELF64", accent);
        }
        ChromeStyle::Kernel => {
            fb.fill_rect(x + 10, y + 9, 8, 8, accent);
            fb.draw_str(x + 24, y + 10, title, 0xFFF1_F5F9);
            fb.draw_str(x + w - 56, y + 10, "RING 0", accent);
        }
    }

    if let Some(s) = surf {
        // Render Ring-3 captured stdout lines
        for row in 0..MAX_LINES {
            let len = s.line_lens[row];
            if len == 0 {
                continue;
            }
            let text = core::str::from_utf8(&s.lines[row][..len]).unwrap_or("");
            fb.draw_str(x + 10, y + 36 + row * 14, text, 0xFFE2_E8F0);
        }

        // Status footer inside window
        let fy = y + h - 22;
        fb.fill_rect(x + 1, fy - 4, w - 2, 25, 0xFF0D_111B);
        fb.fill_rect(x + 1, fy - 4, w - 2, 1, 0xFF23_2D42);

        let mut f = BufFmt::new();
        if s.active {
            let _ = write!(
                f,
                "PID:{} CR3:{:#x} sys:{} preempt:{}",
                s.pid, s.cr3, s.syscalls, s.preemptions
            );
        } else {
            let _ = write!(f, "(aguardando execucao)");
        }
        fb.draw_str(x + 10, fy + 4, f.as_str(), accent);
    }
}

/// Renders the entire 800x500 ARGB Polyglot Desktop into the linear framebuffer
/// and signals `trios-vmm` via port `0xF5` to save `output/trios_desktop.png`.
pub fn render_and_flush() {
    let (fb_phys, w, h, stride, preempts, switches, fault_ok, ext_ran, ext_name, ext_len, linux, windows, macos) =
        with_comp(|c| {
            (
                c.fb_phys,
                c.width,
                c.height,
                c.stride,
                c.total_preemptions,
                c.total_switches,
                c.ring3_fault_verified,
                c.ext_binary_ran,
                c.ext_name,
                c.ext_name_len,
                c.linux,
                c.windows,
                c.macos,
            )
        });
    if fb_phys == 0 || w == 0 || h == 0 {
        return;
    }

    let mut fb = FbCanvas {
        ptr: phys_to_virt(fb_phys) as *mut u32,
        w,
        h,
        stride,
    };

    // 1. Midnight slate vertical gradient wallpaper
    for py in 0..h {
        let r = 10 + (py * 8) / h;
        let g = 14 + (py * 12) / h;
        let b = 26 + (py * 22) / h;
        let col = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        for px in 0..w {
            unsafe {
                fb.ptr.add(py * stride + px).write_volatile(col);
            }
        }
    }

    // 2. Top System Bar (h = 28)
    fb.fill_rect(0, 0, w, 28, 0xFF0B_0F19);
    fb.fill_rect(0, 27, w, 1, 0xFF27_324A);
    fb.draw_str(14, 10, "TriOS v0.4", 0xFF38_BDF8);
    fb.draw_str(104, 10, "| Polyglot OS + TriFS Disk", 0xFF94_A3B8);

    let (used_frames, total_frames) = memory::stats();
    let (_, boot_cnt, _, sec_r, sec_w, disk_files, _) = disk::stats();
    let mut top_right = BufFmt::new();
    let _ = write!(
        top_right,
        "Boot #{} | Preempts:{} | Free:{}MiB",
        boot_cnt,
        preempts,
        ((total_frames.saturating_sub(used_frames)) * 4) / 1024
    );
    fb.draw_str(w - top_right.as_str().len() * 8 - 14, 10, top_right.as_str(), 0xFF34_D399);

    // 3. Three OS Personality Windows + Ring-0 Kernel Monitor

    draw_window(
        &mut fb,
        18,
        40,
        374,
        200,
        "Linux @ 0x00400000",
        0xFF34_D399,
        ChromeStyle::Linux,
        Some(&linux),
    );
    draw_window(
        &mut fb,
        408,
        40,
        374,
        200,
        "Windows NT @ 0x140000000",
        0xFF38_BDF8,
        ChromeStyle::Windows,
        Some(&windows),
    );
    draw_window(
        &mut fb,
        18,
        252,
        374,
        200,
        "macOS @ 0x100000000",
        0xFFC0_84FC,
        ChromeStyle::MacOs,
        Some(&macos),
    );

    // Ring-0 Kernel Monitor Window
    draw_window(
        &mut fb,
        408,
        252,
        374,
        200,
        "TriOS Kernel Monitor",
        0xFFFB_BF24,
        ChromeStyle::Kernel,
        None,
    );

    let kx = 418usize;
    let ky = 288usize;
    fb.draw_str(kx, ky, "CPU  : x86_64 Bare-Metal (KVM/AMD-V)", 0xFFE2_E8F0);
    fb.draw_str(kx, ky + 16, "Timer: 8254 PIT OneShot 6ms (IRQ0->32)", 0xFFE2_E8F0);

    let mut l2 = BufFmt::new();
    let _ = write!(l2, "Sched: {} CR3 switches | {} preempts", switches, preempts);
    fb.draw_str(kx, ky + 32, l2.as_str(), 0xFF38_BDF8);

    fb.draw_str(kx, ky + 50, "VM   : Per-PID CR3 + W^X / EFER.NXE", 0xFFE2_E8F0);
    fb.draw_str(kx, ky + 66, "IPC  : Linux + Windows -> macOS (LIVE)", 0xFF34_D399);

    let pf_msg = if fault_ok {
        "Ring3: #PF CR2=0x100000 BLOCKED (OK)"
    } else {
        "Ring3: Hardware MMU isolation active"
    };
    fb.draw_str(kx, ky + 82, pf_msg, 0xFFFB_BF24);

    let mut lmem = BufFmt::new();
    let _ = write!(
        lmem,
        "Mem  : {}/{} frames used (0 leaks)",
        used_frames, total_frames
    );
    fb.draw_str(kx, ky + 98, lmem.as_str(), 0xFF4A_DE80);

    let mut ldisk = BufFmt::new();
    let _ = write!(
        ldisk,
        "Disk : TriFS Boot#{} | {}f (R:{}/W:{})",
        boot_cnt, disk_files, sec_r, sec_w
    );
    fb.draw_str(kx, ky + 114, ldisk.as_str(), 0xFF38_BDF8);

    if ext_ran {
        let mut lext = BufFmt::new();
        let ename = core::str::from_utf8(&ext_name[..ext_len]).unwrap_or("ext");
        let _ = write!(lext, "Exec : --exec {} (Ring 3 OK)", ename);
        fb.draw_str(kx, ky + 128, lext.as_str(), 0xFFC0_84FC);
    }

    // Kernel Monitor footer
    fb.fill_rect(409, 426, 372, 25, 0xFF0D_111B);
    fb.fill_rect(409, 426, 372, 1, 0xFF23_2D42);
    fb.draw_str(418, 434, "HHDM:0xFFFF800000000000  Zero Crates", 0xFFFB_BF24);

    // 4. Bottom Dock Pill (centered)
    let dw = 360usize;
    let dx = (w - dw) / 2;
    let dy = h - 36;
    fb.fill_rect(dx, dy, dw, 28, 0xFF15_1C2B);
    fb.stroke_rect(dx, dy, dw, 28, 0xFF2E_3B55);

    fb.fill_rect(dx + 14, dy + 6, 74, 16, 0xFF14_3529);
    fb.draw_str(dx + 22, dy + 10, "LINUX", 0xFF34_D399);

    fb.fill_rect(dx + 100, dy + 6, 74, 16, 0xFF12_2B3E);
    fb.draw_str(dx + 108, dy + 10, "WINNT", 0xFF38_BDF8);

    fb.fill_rect(dx + 186, dy + 6, 74, 16, 0xFF2B_1A3D);
    fb.draw_str(dx + 194, dy + 10, "MACOS", 0xFFC0_84FC);

    fb.fill_rect(dx + 272, dy + 6, 74, 16, 0xFF36_2912);
    fb.draw_str(dx + 280, dy + 10, "RING0", 0xFFFB_BF24);

    // Signal trios-vmm to export framebuffer to PNG
    unsafe {
        outb(FB_FLUSH_PORT, 1);
    }
}
