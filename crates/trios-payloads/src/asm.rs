//! Minimal, exact x86_64 machine-code emitter for Ring-3 user-space payloads.

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
#[repr(u8)]
pub enum Reg {
    Rax = 0,
    Rcx = 1,
    Rdx = 2,
    Rbx = 3,
    Rsp = 4,
    Rbp = 5,
    Rsi = 6,
    Rdi = 7,
    R8 = 8,
    R9 = 9,
    R10 = 10,
    R11 = 11,
    R12 = 12,
    R13 = 13,
    R14 = 14,
}

pub struct Asm {
    code: Vec<u8>,
}

impl Asm {
    pub fn new() -> Self {
        Self { code: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.code
    }

    /// `mov reg, imm64`
    pub fn mov_imm64(&mut self, reg: Reg, imm: u64) {
        let r = reg as u8;
        let rex = 0x48 | if r >= 8 { 0x01 } else { 0x00 };
        self.code.push(rex);
        self.code.push(0xB8 + (r & 7));
        self.code.extend_from_slice(&imm.to_le_bytes());
    }

    /// `mov dst, src` (64-bit)
    pub fn mov_rr(&mut self, dst: Reg, src: Reg) {
        let d = dst as u8;
        let s = src as u8;
        let rex = 0x48 | if s >= 8 { 0x04 } else { 0 } | if d >= 8 { 0x01 } else { 0 };
        self.code.push(rex);
        self.code.push(0x89);
        self.code.push(0xC0 | ((s & 7) << 3) | (d & 7));
    }

    /// `sub rsp, imm8` (signed 7-bit positive immediate, 0..=127)
    pub fn sub_rsp_imm8(&mut self, imm: u8) {
        assert!(imm <= 0x7F, "imm8 is sign-extended; must be <= 0x7F");
        self.code.extend_from_slice(&[0x48, 0x83, 0xEC, imm]);
    }

    /// `mov [rsp + disp8], reg` (64-bit)
    pub fn store_rsp_disp8(&mut self, disp: u8, src: Reg) {
        let s = src as u8;
        let rex = 0x48 | if s >= 8 { 0x04 } else { 0 };
        self.code.push(rex);
        self.code.push(0x89);
        // ModRM: mod=01 (disp8), reg=src&7, rm=100 (SIB)
        self.code.push(0x44 | ((s & 7) << 3));
        self.code.push(0x24); // SIB: base=RSP, index=none
        self.code.push(disp);
    }

    /// `lea dst, [rsp + disp8]`
    pub fn lea_rsp_disp8(&mut self, dst: Reg, disp: u8) {
        let d = dst as u8;
        let rex = 0x48 | if d >= 8 { 0x04 } else { 0 };
        self.code.push(rex);
        self.code.push(0x8D);
        self.code.push(0x44 | ((d & 7) << 3));
        self.code.push(0x24);
        self.code.push(disp);
    }

    /// `mov dst, [src]` (64-bit dereference, for Ring 3 fault testing)
    pub fn load_deref(&mut self, dst: Reg, addr_reg: Reg) {
        let d = dst as u8;
        let a = addr_reg as u8;
        assert!(a != 4 && a != 5, "rsp/rbp need SIB/disp8");
        let rex = 0x48 | if d >= 8 { 0x04 } else { 0 } | if a >= 8 { 0x01 } else { 0 };
        self.code.push(rex);
        self.code.push(0x8B);
        self.code.push(((d & 7) << 3) | (a & 7));
    }

    /// `test reg, reg` (64-bit)
    pub fn test_rr(&mut self, a: Reg, b: Reg) {
        let ra = a as u8;
        let rb = b as u8;
        let rex = 0x48 | if rb >= 8 { 0x04 } else { 0 } | if ra >= 8 { 0x01 } else { 0 };
        self.code.push(rex);
        self.code.push(0x85);
        self.code.push(0xC0 | ((rb & 7) << 3) | (ra & 7));
    }

    /// Emit `jle rel32` and return offset of the 4-byte displacement to patch later.
    pub fn jle_placeholder(&mut self) -> usize {
        self.code.push(0x0F);
        self.code.push(0x8E);
        let patch_off = self.code.len();
        self.code.extend_from_slice(&0i32.to_le_bytes());
        patch_off
    }

    /// Patch a previously emitted rel32 branch to jump to the current position.
    pub fn patch_rel32_here(&mut self, patch_off: usize) {
        let next_ip = patch_off + 4;
        let target = self.code.len();
        let rel = (target as isize - next_ip as isize) as i32;
        self.code[patch_off..patch_off + 4].copy_from_slice(&rel.to_le_bytes());
    }

    /// `add reg, imm8` (64-bit, unsigned <= 127)
    pub fn add_r_imm8(&mut self, reg: Reg, imm: u8) {
        assert!(imm <= 0x7F);
        let r = reg as u8;
        let rex = 0x48 | if r >= 8 { 0x01 } else { 0 };
        self.code.push(rex);
        self.code.push(0x83);
        self.code.push(0xC0 | (r & 7));
        self.code.push(imm);
    }

    /// `dec reg` (64-bit)
    pub fn dec_r(&mut self, reg: Reg) {
        let r = reg as u8;
        let rex = 0x48 | if r >= 8 { 0x01 } else { 0 };
        self.code.push(rex);
        self.code.push(0xFF);
        self.code.push(0xC8 | (r & 7));
    }

    /// Current code offset (used as loop branch target).
    pub fn label(&self) -> usize {
        self.code.len()
    }

    /// `jnz target` (rel32 backward jump)
    pub fn jnz_to(&mut self, target: usize) {
        self.code.extend_from_slice(&[0x0F, 0x85]);
        let next_ip = self.code.len() + 4;
        let rel = (target as isize - next_ip as isize) as i32;
        self.code.extend_from_slice(&rel.to_le_bytes());
    }

    /// `syscall` (0x0F 0x05)
    pub fn syscall(&mut self) {
        self.code.extend_from_slice(&[0x0F, 0x05]);
    }

    /// Emit `js rel32` (jump if sign/negative) and return patch offset.
    pub fn js_placeholder(&mut self) -> usize {
        self.code.push(0x0F);
        self.code.push(0x88);
        let patch_off = self.code.len();
        self.code.extend_from_slice(&0i32.to_le_bytes());
        patch_off
    }

    /// Emit `jnz rel32` and return patch offset.
    pub fn jnz_placeholder(&mut self) -> usize {
        self.code.push(0x0F);
        self.code.push(0x85);
        let patch_off = self.code.len();
        self.code.extend_from_slice(&0i32.to_le_bytes());
        patch_off
    }

    /// Emits a CPU-bound busy loop using `rcx` (counter) and `r11` (live accumulator)
    /// with ZERO `yield` syscalls — proves hardware PIT timer IRQ preemption saves/restores
    /// all 15 GPRs (including `rcx` and `r11`) across CR3 context switches!
    pub fn emit_busy_loop(&mut self, iterations: u64) {
        self.mov_imm64(Reg::Rcx, iterations);
        self.mov_imm64(Reg::R11, 0);
        let loop_start = self.code.len();
        // pause (F3 90)
        self.code.extend_from_slice(&[0xF3, 0x90]);
        // inc r11 (49 FF C3)
        self.code.extend_from_slice(&[0x49, 0xFF, 0xC3]);
        // dec rcx (48 FF C9)
        self.code.extend_from_slice(&[0x48, 0xFF, 0xC9]);
        // jnz loop_start (0F 85 rel32)
        self.code.extend_from_slice(&[0x0F, 0x85]);
        let next_ip = self.code.len() + 4;
        let rel = (loop_start as isize - next_ip as isize) as i32;
        self.code.extend_from_slice(&rel.to_le_bytes());
    }
}
