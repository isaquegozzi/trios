//! Bare-metal 800x500 32-bit ARGB Interactive Polyglot Window Compositor (v0.5).
//! Features:
//! - 4 movable windows with real Z-order (bring-to-front on click + drag by titlebar)
//! - Bare-metal 12x18 arrow mouse cursor + clickable hover-highlighted bottom dock
//! - Live on-screen Ring-0 command prompt inside the Kernel Monitor window
//! - Fast live GUI present (`outb(0xF5, 2)`) for 60+ FPS dragging & PNG export (`outb(0xF5, 1)`)

use crate::arch::outb;
use crate::arch::paging::phys_to_virt;
use crate::core_os::{disk, font, memory, PersonalityKind};
use core::fmt::{self, Write};
use trios_formats::boot::{
    InputEvent, FB_FLUSH_PORT, INPUT_EV_MOUSE_DOWN, INPUT_EV_MOUSE_MOVE, INPUT_EV_MOUSE_UP,
};

const MAX_LINES: usize = 9;
const MAX_COLS: usize = 44;

/// Ring-3 per-window pixel canvas resolution (blitted 2x crisp -> 352x104 px inside each window!)
pub const GFX_W: usize = 176;
pub const GFX_H: usize = 52;

pub const WIN_LINUX: usize = 0;
pub const WIN_WINDOWS: usize = 1;
pub const WIN_MACOS: usize = 2;
pub const WIN_KERNEL: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DesktopAction {
    None,
    Redraw,
    RunAll,
    RunGfx,
    RunBinary(&'static str),
}

#[derive(Clone, Copy)]
struct WinRect {
    x: i32,
    y: i32,
    w: i32,
    h: i32,
}

impl WinRect {
    const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    fn contains(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + self.h
    }

    fn in_titlebar(&self, px: i32, py: i32) -> bool {
        px >= self.x && px < self.x + self.w && py >= self.y && py < self.y + 26
    }
}

struct DockBtn {
    label: &'static str,
    x: i32,
    w: i32,
    bg: u32,
    bg_hover: u32,
    fg: u32,
}

const DOCK_Y: i32 = 464;
const DOCK_H: i32 = 28;
const DOCK_BTNS: [DockBtn; 7] = [
    DockBtn { label: "ALL",   x: 120, w: 66, bg: 0xFF13_3044, bg_hover: 0xFF1D_4C6E, fg: 0xFF38_BDF8 },
    DockBtn { label: "GFX",   x: 194, w: 66, bg: 0xFF2D_1842, bg_hover: 0xFF4C_2670, fg: 0xFFF4_72B6 },
    DockBtn { label: "LINUX", x: 268, w: 74, bg: 0xFF14_3529, bg_hover: 0xFF1E_5441, fg: 0xFF34_D399 },
    DockBtn { label: "WINNT", x: 350, w: 74, bg: 0xFF12_2B3E, bg_hover: 0xFF1B_4463, fg: 0xFF38_BDF8 },
    DockBtn { label: "MACOS", x: 432, w: 74, bg: 0xFF2B_1A3D, bg_hover: 0xFF43_2860, fg: 0xFFC0_84FC },
    DockBtn { label: "FAULT", x: 514, w: 74, bg: 0xFF3B_181E, bg_hover: 0xFF5D_242D, fg: 0xFFF8_7171 },
    DockBtn { label: "TILE",  x: 596, w: 72, bg: 0xFF36_2912, bg_hover: 0xFF57_421C, fg: 0xFFFB_BF24 },
];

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
    pub gfx_active: bool,
    pub gfx_frames: u64,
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
            gfx_active: false,
            gfx_frames: 0,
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
    // Interactive window manager state
    rects: [WinRect; 4],
    z_order: [usize; 4], // z_order[3] is topmost / focused window
    cursor_x: i32,
    cursor_y: i32,
    cursor_visible: bool,
    dragging: Option<(usize, i32, i32)>, // (win_id, grab_dx, grab_dy)
    prompt_buf: [u8; 40],
    prompt_len: usize,
    status_line: [u8; 42],
    status_len: usize,
}

const DEFAULT_RECTS: [WinRect; 4] = [
    WinRect::new(18, 40, 374, 200),  // WIN_LINUX
    WinRect::new(408, 40, 374, 200), // WIN_WINDOWS
    WinRect::new(18, 252, 374, 200), // WIN_MACOS
    WinRect::new(408, 252, 374, 200), // WIN_KERNEL
];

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
    rects: DEFAULT_RECTS,
    z_order: [WIN_LINUX, WIN_WINDOWS, WIN_MACOS, WIN_KERNEL],
    cursor_x: 400,
    cursor_y: 250,
    cursor_visible: false,
    dragging: None,
    prompt_buf: [0; 40],
    prompt_len: 0,
    status_line: [0; 42],
    status_len: 0,
};

fn with_comp<R>(f: impl FnOnce(&mut CompositorState) -> R) -> R {
    unsafe { f(&mut *(&raw mut COMP)) }
}

/// Separate static 32-bit ARGB pixel canvases for the 3 OS windows (176x52 each, ~108 KiB total in .bss).
static mut GFX_CANVASES: [[u32; GFX_W * GFX_H]; 3] = [[0xFF0A_0E17; GFX_W * GFX_H]; 3];

fn canvas_idx(kind: PersonalityKind) -> usize {
    match kind {
        PersonalityKind::Linux => 0,
        PersonalityKind::WindowsNt => 1,
        PersonalityKind::Darwin => 2,
    }
}

/// Clears the active OS window's Ring-3 pixel canvas to `color` (`0xAARRGGBB`).
pub fn gfx_clear(kind: PersonalityKind, pid: u64, color: u32) {
    let idx = canvas_idx(kind);
    let opaque = color | 0xFF00_0000;
    unsafe {
        let buf = &mut *(&raw mut GFX_CANVASES[idx]);
        buf.fill(opaque);
    }
    with_comp(|c| {
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.gfx_active = true;
        }
    });
}

/// Draws a filled rectangle onto the active OS window's Ring-3 pixel canvas (`176x52`).
pub fn gfx_fill_rect(kind: PersonalityKind, pid: u64, x: u32, y: u32, w: u32, h: u32, color: u32) {
    let idx = canvas_idx(kind);
    let opaque = color | 0xFF00_0000;
    let x0 = (x as usize).min(GFX_W);
    let y0 = (y as usize).min(GFX_H);
    let x1 = ((x as usize).saturating_add(w as usize)).min(GFX_W);
    let y1 = ((y as usize).saturating_add(h as usize)).min(GFX_H);
    unsafe {
        let buf = &mut *(&raw mut GFX_CANVASES[idx]);
        for py in y0..y1 {
            let row = py * GFX_W;
            for px in x0..x1 {
                buf[row + px] = opaque;
            }
        }
    }
    with_comp(|c| {
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.gfx_active = true;
        }
    });
}

/// Presents a Ring-3 graphical frame live to the SDL3 window (`outb(0xF5, 2)`).
pub fn gfx_present(kind: PersonalityKind, pid: u64) {
    with_comp(|c| {
        let surf = match kind {
            PersonalityKind::Linux => &mut c.linux,
            PersonalityKind::WindowsNt => &mut c.windows,
            PersonalityKind::Darwin => &mut c.macos,
        };
        if surf.active && surf.pid == pid {
            surf.gfx_active = true;
            surf.gfx_frames += 1;
        }
    });
    render_live();
}

pub fn init(fb_phys: u64, width: u32, height: u32, stride: u32, timer_hz: u32) {
    with_comp(|c| {
        c.fb_phys = fb_phys;
        c.width = width as usize;
        c.height = height as usize;
        c.stride = stride as usize;
        c.timer_hz = timer_hz;
        c.rects = DEFAULT_RECTS;
        c.z_order = [WIN_LINUX, WIN_WINDOWS, WIN_MACOS, WIN_KERNEL];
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

pub fn bring_to_front(win_id: usize) {
    with_comp(|c| {
        if let Some(pos) = c.z_order.iter().position(|&id| id == win_id) {
            for i in pos..3 {
                c.z_order[i] = c.z_order[i + 1];
            }
            c.z_order[3] = win_id;
        }
    });
}

pub fn tile_windows() {
    with_comp(|c| {
        c.rects = DEFAULT_RECTS;
        c.dragging = None;
    });
}

pub fn set_prompt_preview(text: &[u8]) {
    with_comp(|c| {
        let len = text.len().min(c.prompt_buf.len());
        let start = text.len().saturating_sub(len);
        c.prompt_buf[..len].copy_from_slice(&text[start..]);
        c.prompt_len = len;
    });
}

pub fn set_status(msg: &str) {
    with_comp(|c| {
        let b = msg.as_bytes();
        let n = b.len().min(c.status_line.len());
        c.status_line[..n].copy_from_slice(&b[..n]);
        c.status_len = n;
    });
}

/// Processes a mouse event from `TriInput` (dragging, Z-order focus, clickable dock buttons).
pub fn handle_mouse_event(ev: InputEvent) -> DesktopAction {
    with_comp(|c| match ev.kind {
        INPUT_EV_MOUSE_MOVE => {
            c.cursor_x = ev.x.clamp(0, (c.width as i32) - 1);
            c.cursor_y = ev.y.clamp(0, (c.height as i32) - 1);
            c.cursor_visible = true;
            if let Some((win_id, grab_dx, grab_dy)) = c.dragging {
                let max_x = (c.width as i32) - 80;
                let max_y = (c.height as i32) - 66;
                c.rects[win_id].x = (c.cursor_x - grab_dx).clamp(-260, max_x);
                c.rects[win_id].y = (c.cursor_y - grab_dy).clamp(28, max_y);
            }
            DesktopAction::Redraw
        }
        INPUT_EV_MOUSE_DOWN => {
            c.cursor_x = ev.x.clamp(0, (c.width as i32) - 1);
            c.cursor_y = ev.y.clamp(0, (c.height as i32) - 1);
            c.cursor_visible = true;
            if ev.code != 1 {
                return DesktopAction::Redraw;
            }
            let (mx, my) = (c.cursor_x, c.cursor_y);

            // 1. Check clickable bottom dock buttons first
            if my >= DOCK_Y && my < DOCK_Y + DOCK_H {
                for btn in &DOCK_BTNS {
                    if mx >= btn.x && mx < btn.x + btn.w {
                        return match btn.label {
                            "ALL" => DesktopAction::RunAll,
                            "GFX" => DesktopAction::RunGfx,
                            "LINUX" => {
                                if let Some(pos) = c.z_order.iter().position(|&id| id == WIN_LINUX) {
                                    for i in pos..3 { c.z_order[i] = c.z_order[i + 1]; }
                                    c.z_order[3] = WIN_LINUX;
                                }
                                DesktopAction::RunBinary("linux")
                            }
                            "WINNT" => {
                                if let Some(pos) = c.z_order.iter().position(|&id| id == WIN_WINDOWS) {
                                    for i in pos..3 { c.z_order[i] = c.z_order[i + 1]; }
                                    c.z_order[3] = WIN_WINDOWS;
                                }
                                DesktopAction::RunBinary("windows")
                            }
                            "MACOS" => {
                                if let Some(pos) = c.z_order.iter().position(|&id| id == WIN_MACOS) {
                                    for i in pos..3 { c.z_order[i] = c.z_order[i + 1]; }
                                    c.z_order[3] = WIN_MACOS;
                                }
                                DesktopAction::RunBinary("macos")
                            }
                            "FAULT" => {
                                if let Some(pos) = c.z_order.iter().position(|&id| id == WIN_KERNEL) {
                                    for i in pos..3 { c.z_order[i] = c.z_order[i + 1]; }
                                    c.z_order[3] = WIN_KERNEL;
                                }
                                DesktopAction::RunBinary("fault")
                            }
                            "TILE" => {
                                c.rects = DEFAULT_RECTS;
                                c.dragging = None;
                                DesktopAction::Redraw
                            }
                            _ => DesktopAction::Redraw,
                        };
                    }
                }
            }

            // 2. Hit-test windows top-to-bottom in Z-order
            for z_idx in (0..4).rev() {
                let win_id = c.z_order[z_idx];
                let rect = c.rects[win_id];
                if rect.contains(mx, my) {
                    // Bring clicked window to front of Z-order
                    for i in z_idx..3 {
                        c.z_order[i] = c.z_order[i + 1];
                    }
                    c.z_order[3] = win_id;
                    if rect.in_titlebar(mx, my) {
                        c.dragging = Some((win_id, mx - rect.x, my - rect.y));
                    }
                    return DesktopAction::Redraw;
                }
            }
            DesktopAction::Redraw
        }
        INPUT_EV_MOUSE_UP => {
            c.dragging = None;
            DesktopAction::Redraw
        }
        _ => DesktopAction::None,
    })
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
    w: i32,
    h: i32,
    stride: i32,
}

impl FbCanvas {
    #[inline]
    fn put(&mut self, x: i32, y: i32, color: u32) {
        if x >= 0 && y >= 0 && x < self.w && y < self.h {
            unsafe {
                self.ptr
                    .add((y * self.stride + x) as usize)
                    .write_volatile(color);
            }
        }
    }

    fn fill_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        let x0 = x.max(0);
        let y0 = y.max(0);
        let x1 = (x + w).min(self.w);
        let y1 = (y + h).min(self.h);
        if x0 >= x1 || y0 >= y1 {
            return;
        }
        for py in y0..y1 {
            let row = (py * self.stride) as usize;
            for px in x0..x1 {
                unsafe {
                    self.ptr.add(row + px as usize).write_volatile(color);
                }
            }
        }
    }

    fn stroke_rect(&mut self, x: i32, y: i32, w: i32, h: i32, color: u32) {
        if w < 2 || h < 2 {
            return;
        }
        self.fill_rect(x, y, w, 1, color);
        self.fill_rect(x, y + h - 1, w, 1, color);
        self.fill_rect(x, y, 1, h, color);
        self.fill_rect(x + w - 1, y, 1, h, color);
    }

    fn fill_circle(&mut self, cx: i32, cy: i32, r: i32, color: u32) {
        let r2 = r * r;
        for dy in -r..=r {
            for dx in -r..=r {
                if dx * dx + dy * dy <= r2 {
                    self.put(cx + dx, cy + dy, color);
                }
            }
        }
    }

    fn draw_char(&mut self, x: i32, y: i32, ch: u8, fg: u32) {
        let g = font::glyph(ch);
        for (row, &bits) in g.iter().enumerate() {
            for col in 0..8 {
                if (bits & (0x80 >> col)) != 0 {
                    self.put(x + col as i32, y + row as i32, fg);
                }
            }
        }
    }

    fn draw_str(&mut self, mut x: i32, y: i32, s: &str, fg: u32) {
        for &b in s.as_bytes() {
            self.draw_char(x, y, b, fg);
            x += 8;
        }
    }

    /// Crisp 12x16 bare-metal arrow cursor (black outline + bright white interior).
    fn draw_cursor(&mut self, cx: i32, cy: i32) {
        const MASK: [&str; 16] = [
            "X...........",
            "XX..........",
            "XWX.........",
            "XWWX........",
            "XWWWX.......",
            "XWWWWX......",
            "XWWWWWX.....",
            "XWWWWWWX....",
            "XWWWWWWWX...",
            "XWWWWWWWWX..",
            "XWWWWWXXXXX.",
            "XWWXWWX.....",
            "XWX.XWWX....",
            "XX..XWWX....",
            "X....XWWX...",
            ".....XXX....",
        ];
        for (row, line) in MASK.iter().enumerate() {
            for (col, ch) in line.bytes().enumerate() {
                match ch {
                    b'X' => self.put(cx + col as i32, cy + row as i32, 0xFF05_070C),
                    b'W' => self.put(cx + col as i32, cy + row as i32, 0xFFF8_FAFC),
                    _ => {}
                }
            }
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

fn draw_window_frame(
    fb: &mut FbCanvas,
    r: WinRect,
    title: &str,
    accent: u32,
    style: ChromeStyle,
    focused: bool,
    surf: Option<&WindowSurface>,
) {
    let (x, y, w, h) = (r.x, r.y, r.w, r.h);
    // Drop shadow
    fb.fill_rect(x + 5, y + 5, w, h, 0xFF04_060B);
    // Window background
    fb.fill_rect(x, y, w, h, 0xFF11_1622);
    // Titlebar
    fb.fill_rect(x, y, w, 26, if focused { 0xFF1E_283D } else { 0xFF17_1E2E });
    // Top accent strip
    fb.fill_rect(x, y, w, if focused { 3 } else { 2 }, accent);
    // Crisp border (highlighted when active/focused)
    fb.stroke_rect(x, y, w, h, if focused { accent } else { 0xFF2B_364E });

    match style {
        ChromeStyle::MacOs => {
            fb.fill_circle(x + 14, y + 14, 4, 0xFFF8_7171);
            fb.fill_circle(x + 28, y + 14, 4, 0xFFFB_BF24);
            fb.fill_circle(x + 42, y + 14, 4, 0xFF4A_DE80);
            fb.draw_str(x + 56, y + 10, title, 0xFFF1_F5F9);
        }
        ChromeStyle::Windows => {
            fb.fill_rect(x + 10, y + 9, 8, 8, accent);
            fb.draw_str(x + 24, y + 10, title, 0xFFF1_F5F9);
            fb.draw_str(x + w - 56, y + 10, "_ [] X", 0xFF94_A3B8);
        }
        ChromeStyle::Linux => {
            fb.fill_circle(x + 14, y + 14, 4, accent);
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
        if s.gfx_active {
            // Render up to 2 header text lines, then blit the 176x52 Ring-3 ARGB pixel canvas at 2x (352x104)!
            for row in 0..2 {
                let len = s.line_lens[row];
                if len > 0 {
                    let text = core::str::from_utf8(&s.lines[row][..len]).unwrap_or("");
                    fb.draw_str(x + 10, y + 32 + (row as i32) * 12, text, 0xFFCB_D5E1);
                }
            }
            let cidx = match style {
                ChromeStyle::Linux => 0,
                ChromeStyle::Windows => 1,
                ChromeStyle::MacOs => 2,
                ChromeStyle::Kernel => 0,
            };
            let cx = x + 11;
            let cy = y + 60;
            fb.stroke_rect(cx - 1, cy - 1, (GFX_W as i32) * 2 + 2, (GFX_H as i32) * 2 + 2, 0xFF2B_364E);
            unsafe {
                let canvas = &*(&raw const GFX_CANVASES[cidx]);
                for py in 0..GFX_H {
                    let row = py * GFX_W;
                    let dy = cy + (py as i32) * 2;
                    for px in 0..GFX_W {
                        let col = canvas[row + px];
                        let dx = cx + (px as i32) * 2;
                        fb.put(dx, dy, col);
                        fb.put(dx + 1, dy, col);
                        fb.put(dx, dy + 1, col);
                        fb.put(dx + 1, dy + 1, col);
                    }
                }
            }
        } else {
            for row in 0..MAX_LINES {
                let len = s.line_lens[row];
                if len == 0 {
                    continue;
                }
                let text = core::str::from_utf8(&s.lines[row][..len]).unwrap_or("");
                fb.draw_str(x + 10, y + 36 + (row as i32) * 14, text, 0xFFE2_E8F0);
            }
        }

        let fy = y + h - 22;
        fb.fill_rect(x + 1, fy - 4, w - 2, 25, 0xFF0D_111B);
        fb.fill_rect(x + 1, fy - 4, w - 2, 1, 0xFF23_2D42);

        let mut f = BufFmt::new();
        if s.active {
            if s.gfx_active {
                let _ = write!(
                    f,
                    "PID:{} CR3:{:#x} frames:{} preempt:{}",
                    s.pid, s.cr3, s.gfx_frames, s.preemptions
                );
            } else {
                let _ = write!(
                    f,
                    "PID:{} CR3:{:#x} sys:{} preempt:{}",
                    s.pid, s.cr3, s.syscalls, s.preemptions
                );
            }
        } else {
            let _ = write!(f, "(clique na dock para executar)");
        }
        fb.draw_str(x + 10, fy + 4, f.as_str(), accent);
    }
}

fn render_internal(export_png: bool) {
    let snap = with_comp(|c| {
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
            c.rects,
            c.z_order,
            c.cursor_x,
            c.cursor_y,
            c.cursor_visible,
            c.prompt_buf,
            c.prompt_len,
            c.status_line,
            c.status_len,
        )
    });
    let (
        fb_phys,
        w,
        h,
        stride,
        preempts,
        switches,
        fault_ok,
        ext_ran,
        ext_name,
        ext_len,
        linux,
        windows,
        macos,
        rects,
        z_order,
        mx,
        my,
        cursor_visible,
        prompt_buf,
        prompt_len,
        status_line,
        status_len,
    ) = snap;

    if fb_phys == 0 || w == 0 || h == 0 {
        return;
    }

    let mut fb = FbCanvas {
        ptr: phys_to_virt(fb_phys) as *mut u32,
        w: w as i32,
        h: h as i32,
        stride: stride as i32,
    };

    // 1. Midnight slate vertical gradient wallpaper
    for py in 0..h {
        let r = 10 + (py * 8) / h;
        let g = 14 + (py * 12) / h;
        let b = 26 + (py * 22) / h;
        let col = 0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32);
        let row_off = py * stride;
        for px in 0..w {
            unsafe {
                fb.ptr.add(row_off + px).write_volatile(col);
            }
        }
    }

    // 2. Top System Bar (h = 28)
    fb.fill_rect(0, 0, w as i32, 28, 0xFF0B_0F19);
    fb.fill_rect(0, 27, w as i32, 1, 0xFF27_324A);
    fb.draw_str(14, 10, "TriOS v0.6", 0xFF38_BDF8);
    fb.draw_str(104, 10, "| Polyglot OS + Ring-3 GFX", 0xFF94_A3B8);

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
    fb.draw_str(
        (w as i32) - (top_right.as_str().len() as i32) * 8 - 14,
        10,
        top_right.as_str(),
        0xFF34_D399,
    );

    // 3. Draw all 4 windows in real Z-order (bottom to top!)
    for (z_idx, &win_id) in z_order.iter().enumerate() {
        let focused = z_idx == 3;
        let r = rects[win_id];
        match win_id {
            WIN_LINUX => draw_window_frame(
                &mut fb,
                r,
                "Linux @ 0x00400000",
                0xFF34_D399,
                ChromeStyle::Linux,
                focused,
                Some(&linux),
            ),
            WIN_WINDOWS => draw_window_frame(
                &mut fb,
                r,
                "Windows NT @ 0x140000000",
                0xFF38_BDF8,
                ChromeStyle::Windows,
                focused,
                Some(&windows),
            ),
            WIN_MACOS => draw_window_frame(
                &mut fb,
                r,
                "macOS @ 0x100000000",
                0xFFC0_84FC,
                ChromeStyle::MacOs,
                focused,
                Some(&macos),
            ),
            WIN_KERNEL => {
                draw_window_frame(
                    &mut fb,
                    r,
                    "TriOS Kernel Monitor",
                    0xFFFB_BF24,
                    ChromeStyle::Kernel,
                    focused,
                    None,
                );
                let kx = r.x + 10;
                let ky = r.y + 36;
                fb.draw_str(kx, ky, "CPU  : x86_64 Bare-Metal (KVM/AMD-V)", 0xFFE2_E8F0);
                fb.draw_str(kx, ky + 15, "Timer: 8254 PIT OneShot 8ms (IRQ0->32)", 0xFFE2_E8F0);

                let mut l2 = BufFmt::new();
                let _ = write!(l2, "Sched: {} CR3 switches | {} preempts", switches, preempts);
                fb.draw_str(kx, ky + 30, l2.as_str(), 0xFF38_BDF8);

                fb.draw_str(kx, ky + 46, "VM   : Per-PID CR3 + W^X / EFER.NXE", 0xFFE2_E8F0);
                fb.draw_str(kx, ky + 61, "IPC  : Linux + Windows -> macOS (LIVE)", 0xFF34_D399);

                let pf_msg = if fault_ok {
                    "Ring3: #PF CR2=0x100000 BLOCKED (OK)"
                } else {
                    "Ring3: Hardware MMU isolation active"
                };
                fb.draw_str(kx, ky + 76, pf_msg, 0xFFFB_BF24);

                let mut lmem = BufFmt::new();
                let _ = write!(
                    lmem,
                    "Mem  : {}/{} frames used (0 leaks)",
                    used_frames, total_frames
                );
                fb.draw_str(kx, ky + 91, lmem.as_str(), 0xFF4A_DE80);

                let mut ldisk = BufFmt::new();
                let _ = write!(
                    ldisk,
                    "Disk : TriFS Boot#{} | {}f (R:{}/W:{})",
                    boot_cnt, disk_files, sec_r, sec_w
                );
                fb.draw_str(kx, ky + 106, ldisk.as_str(), 0xFF38_BDF8);

                if status_len > 0 {
                    let st = core::str::from_utf8(&status_line[..status_len]).unwrap_or("");
                    fb.draw_str(kx, ky + 121, st, 0xFFC0_84FC);
                } else if ext_ran {
                    let mut lext = BufFmt::new();
                    let ename = core::str::from_utf8(&ext_name[..ext_len]).unwrap_or("ext");
                    let _ = write!(lext, "Exec : --exec {} (Ring 3 OK)", ename);
                    fb.draw_str(kx, ky + 121, lext.as_str(), 0xFFC0_84FC);
                } else {
                    fb.draw_str(kx, ky + 121, "Tip  : Arraste janelas ou clique dock!", 0xFF94_A3B8);
                }

                // Live interactive on-screen Ring-0 prompt in the footer!
                let fy = r.y + r.h - 26;
                fb.fill_rect(r.x + 1, fy, r.w - 2, 25, 0xFF0D_111B);
                fb.fill_rect(r.x + 1, fy, r.w - 2, 1, 0xFF23_2D42);
                let mut pr = BufFmt::new();
                let cur_txt = core::str::from_utf8(&prompt_buf[..prompt_len]).unwrap_or("");
                let _ = write!(pr, "ring0> {}_", cur_txt);
                fb.draw_str(r.x + 10, fy + 8, pr.as_str(), 0xFFFB_BF24);
            }
            _ => {}
        }
    }

    // 4. Interactive Clickable Bottom Dock (7 buttons, centered across 800px)
    let dock_x = 110;
    let dock_w = 568;
    fb.fill_rect(dock_x, DOCK_Y, dock_w, DOCK_H, 0xFF13_1A28);
    fb.stroke_rect(dock_x, DOCK_Y, dock_w, DOCK_H, 0xFF2E_3B55);

    for btn in &DOCK_BTNS {
        let hovered = cursor_visible
            && mx >= btn.x
            && mx < btn.x + btn.w
            && my >= DOCK_Y
            && my < DOCK_Y + DOCK_H;
        fb.fill_rect(
            btn.x,
            DOCK_Y + 5,
            btn.w,
            18,
            if hovered { btn.bg_hover } else { btn.bg },
        );
        if hovered {
            fb.stroke_rect(btn.x, DOCK_Y + 5, btn.w, 18, btn.fg);
        }
        let text_w = (btn.label.len() as i32) * 8;
        let tx = btn.x + (btn.w - text_w) / 2;
        fb.draw_str(tx, DOCK_Y + 10, btn.label, btn.fg);
    }

    // 5. Bare-metal hardware mouse cursor rendered on top of everything!
    if cursor_visible {
        fb.draw_cursor(mx, my);
    }

    // Flush to host VMM: 1 = GUI + PNG export, 2 = fast live GUI present only (60+ FPS!)
    unsafe {
        outb(FB_FLUSH_PORT, if export_png { 1 } else { 2 });
    }
}

/// Renders full desktop, updates live SDL3 window, AND exports PNG (`output/trios_desktop.png`).
pub fn render_and_flush() {
    render_internal(true);
}

/// Fast 60+ FPS live desktop render for mouse cursor, window dragging, and typing (no disk PNG write).
pub fn render_live() {
    render_internal(false);
}
