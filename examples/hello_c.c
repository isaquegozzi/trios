// Real C program compiled with `gcc -nostdlib -static -fno-pie -no-pie -O2`
// Runs natively in Ring 3 inside TriOS via `./run.sh --exec examples/hello_c.elf`!

typedef unsigned long u64;
typedef long i64;

static inline i64 syscall1(u64 nr, u64 a1) {
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(nr), "D"(a1) : "rcx", "r11", "memory");
    return ret;
}

static inline i64 syscall3(u64 nr, u64 a1, u64 a2, u64 a3) {
    i64 ret;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline i64 syscall4(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4) {
    i64 ret;
    register u64 r10 __asm__("r10") = a4;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
                     : "rcx", "r11", "memory");
    return ret;
}

static inline i64 syscall6(u64 nr, u64 a1, u64 a2, u64 a3, u64 a4, u64 a5, u64 a6) {
    i64 ret;
    register u64 r10 __asm__("r10") = a4;
    register u64 r8 __asm__("r8") = a5;
    register u64 r9 __asm__("r9") = a6;
    __asm__ volatile("syscall"
                     : "=a"(ret)
                     : "a"(nr), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return ret;
}

static u64 c_strlen(const char *s) {
    u64 n = 0;
    while (s[n]) n++;
    return n;
}

static void print_line(const char *s) {
    syscall3(1, 1, (u64)s, c_strlen(s));
}

static char *append_str(char *dst, const char *src) {
    while (*src) *dst++ = *src++;
    *dst = '\0';
    return dst;
}

static char *append_hex(char *dst, u64 val) {
    const char *hex = "0123456789abcdef";
    *dst++ = '0';
    *dst++ = 'x';
    for (int i = 0; i < 16; i++) {
        *dst++ = hex[(val >> ((15 - i) * 4)) & 0xF];
    }
    *dst = '\0';
    return dst;
}

struct utsname {
    char sysname[65];
    char nodename[65];
    char release[65];
    char version[65];
    char machine[65];
    char domainname[65];
};

void main_c(u64 argc, char **argv) {
    (void)argc;
    char out[512];
    char *p = out;
    p = append_str(p, "[C/GCC Externo | Ring 3] Executavel ELF64 compilado com GCC rodando no TriOS!\n");
    p = append_str(p, "  argv[0] = ");
    p = append_str(p, argv[0]);
    p = append_str(p, "\n");
    print_line(out);

    // 1. Query kernel identity via Linux sys_uname (#63)
    struct utsname uts;
    if (syscall1(63, (u64)&uts) == 0) {
        p = out;
        p = append_str(p, "  uname   = ");
        p = append_str(p, uts.sysname);
        p = append_str(p, " ");
        p = append_str(p, uts.release);
        p = append_str(p, " (");
        p = append_str(p, uts.machine);
        p = append_str(p, ") ");
        p = append_str(p, uts.version);
        p = append_str(p, "\n");
        print_line(out);
    }

    // 2. Read unified TriOS VFS file `/etc/trios-release` via sys_openat (#257) + sys_read (#0)
    i64 fd = syscall4(257, (u64)-100, (u64)"/etc/trios-release", 0, 0);
    if (fd >= 0) {
        char vfs_buf[256];
        i64 n = syscall3(0, (u64)fd, (u64)vfs_buf, sizeof(vfs_buf) - 1);
        if (n > 0) {
            vfs_buf[n] = '\0';
            p = out;
            p = append_str(p, "  VFS /etc/trios-release:\n    ");
            for (i64 i = 0; i < n; i++) {
                *p++ = vfs_buf[i];
                if (vfs_buf[i] == '\n' && i + 1 < n) {
                    p = append_str(p, "    ");
                }
            }
            *p = '\0';
            print_line(out);
        }
        syscall1(3, (u64)fd);
    }

    // 3. Allocate a dynamic 4 KiB page via sys_mmap (#9), write to it, and verify readback!
    i64 page = syscall6(9, 0, 4096, 3, 0x22, (u64)-1, 0);
    if (page > 0) {
        volatile char *mem = (volatile char *)page;
        const char *tag = "Dinamicamente alocado via TriOS Frame Allocator!";
        for (u64 i = 0; tag[i]; i++) mem[i] = tag[i];
        mem[c_strlen(tag)] = '\0';

        p = out;
        p = append_str(p, "  mmap()  = ");
        p = append_hex(p, (u64)page);
        p = append_str(p, " -> \"");
        p = append_str(p, (const char *)page);
        p = append_str(p, "\"\n");
        print_line(out);
    }

    // 4. Read persistent cross-OS TriFS file `/disk/shared.log` written by Linux + Windows!
    i64 dfd = syscall4(257, (u64)-100, (u64)"/disk/shared.log", 0, 0);
    if (dfd >= 0) {
        char dbuf[384];
        i64 dn = syscall3(0, (u64)dfd, (u64)dbuf, sizeof(dbuf) - 1);
        if (dn > 0) {
            dbuf[dn] = '\0';
            print_line("  TriFS /disk/shared.log (persistente entre reboots):\n");
            print_line(dbuf);
        }
        syscall1(3, (u64)dfd);
    }

    // 5. Clean exit via sys_exit_group (#231)
    syscall1(231, 0);
    for (;;) {}
}

// Entry point receives Linux System V initial stack: [rsp] = argc, [rsp+8] = argv[0]
__attribute__((naked)) void _start(void) {
    __asm__ volatile(
        "movq (%rsp), %rdi\n"
        "leaq 8(%rsp), %rsi\n"
        "andq $-16, %rsp\n"
        "call main_c\n"
        "movq $231, %rax\n"
        "xorq %rdi, %rdi\n"
        "syscall\n"
    );
}
