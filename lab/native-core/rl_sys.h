// rl_sys.h - raw AArch64 `svc #0` syscalls. No libc on this path.
//
// Every detector that matters goes through these. Hooking libc's open()/read()/
// connect() with Interceptor.attach has zero effect here: the instruction stream
// is `mov x8, #nr ; svc #0` inside our own .text. To lie to these you must either
// (a) Stalker-rewrite our code, (b) patch our .text (caught by det_integrity),
// or (c) go to the kernel (KernelSU module / seccomp).
#ifndef RL_SYS_H
#define RL_SYS_H

#include <stdint.h>
#include <stddef.h>

#if !defined(__aarch64__)
#error "rasp-lab native core targets arm64-v8a only"
#endif

#define RL_NOINLINE __attribute__((noinline))
#define RL_USED     __attribute__((used))
#define RL_HIDDEN   __attribute__((visibility("hidden")))

// asm-generic/unistd.h numbers (arm64)
#define RL_NR_getcwd         17
#define RL_NR_fcntl          25
#define RL_NR_ioctl          29
#define RL_NR_faccessat      48
#define RL_NR_openat         56
#define RL_NR_close          57
#define RL_NR_pipe2          59
#define RL_NR_getdents64     61
#define RL_NR_lseek          62
#define RL_NR_read           63
#define RL_NR_write          64
#define RL_NR_readlinkat     78
#define RL_NR_newfstatat     79
#define RL_NR_exit           93
#define RL_NR_exit_group     94
#define RL_NR_nanosleep      101
#define RL_NR_clock_gettime  113
#define RL_NR_ptrace         117
#define RL_NR_sched_yield    124
#define RL_NR_kill           129
#define RL_NR_tgkill         131
#define RL_NR_rt_sigaction   134
#define RL_NR_prctl          167
#define RL_NR_getpid         172
#define RL_NR_getppid        173
#define RL_NR_getuid         174
#define RL_NR_gettid         178
#define RL_NR_socket         198
#define RL_NR_socketpair     199
#define RL_NR_bind           200
#define RL_NR_listen         201
#define RL_NR_connect        203
#define RL_NR_sendto         206
#define RL_NR_recvfrom       207
#define RL_NR_setsockopt     208
#define RL_NR_shutdown       210
#define RL_NR_munmap         215
#define RL_NR_clone          220
#define RL_NR_mmap           222
#define RL_NR_mprotect       226
#define RL_NR_wait4          260
#define RL_NR_prlimit64      261
#define RL_NR_process_vm_readv 270
#define RL_NR_getrandom      278
#define RL_NR_membarrier     283

#define RL_AT_FDCWD          (-100)
#define RL_O_RDONLY          0
#define RL_O_WRONLY          1
#define RL_O_CLOEXEC         02000000   /* 0x80000, asm-generic */
#define RL_O_NONBLOCK        04000       /* 0x800,   asm-generic */
// CAREFUL: arch/arm64/include/uapi/asm/fcntl.h OVERRIDES the asm-generic
// values. On aarch64 O_DIRECTORY is 040000 (0x4000); the asm-generic 0200000
// (0x10000) is O_DIRECT here, and openat() on procfs with it returns -EINVAL.
// Getting this wrong silently disables every directory-walking detector,
// which is exactly the kind of bug that makes a RASP look clean forever.
#define RL_O_DIRECTORY       040000      /* 0x4000,  arm64 override */
#define RL_O_NOFOLLOW        0100000     /* 0x8000,  arm64 override */

#define RL_AF_INET           2
#define RL_SOCK_STREAM       1
#define RL_PROT_READ         1
#define RL_PROT_WRITE        2
#define RL_PROT_EXEC         4
#define RL_MAP_PRIVATE       2
#define RL_MAP_ANONYMOUS     0x20

#define RL_PTRACE_TRACEME    0
#define RL_PTRACE_ATTACH     16
#define RL_PTRACE_DETACH     17

#define RL_PR_SET_DUMPABLE   4
#define RL_PR_GET_DUMPABLE   3

// ---------------------------------------------------------------------------
// The svc stub. `__asm__ volatile` with explicit register constraints so the
// compiler cannot route this through a PLT entry.
// ---------------------------------------------------------------------------
static inline long rl_sys6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}
#define rl_sys0(n)                   rl_sys6((n),0,0,0,0,0,0)
#define rl_sys1(n,a)                 rl_sys6((n),(long)(a),0,0,0,0,0)
#define rl_sys2(n,a,b)               rl_sys6((n),(long)(a),(long)(b),0,0,0,0)
#define rl_sys3(n,a,b,c)             rl_sys6((n),(long)(a),(long)(b),(long)(c),0,0,0)
#define rl_sys4(n,a,b,c,d)           rl_sys6((n),(long)(a),(long)(b),(long)(c),(long)(d),0,0)
#define rl_sys5(n,a,b,c,d,e)         rl_sys6((n),(long)(a),(long)(b),(long)(c),(long)(d),(long)(e),0)

// ---------------------------------------------------------------------------
// thin wrappers
// ---------------------------------------------------------------------------
static inline int  rl_open(const char* p, int flags)  { return (int)rl_sys4(RL_NR_openat, RL_AT_FDCWD, p, flags | RL_O_CLOEXEC, 0); }
static inline long rl_read(int fd, void* b, size_t n) { return rl_sys3(RL_NR_read, fd, b, n); }
static inline long rl_write(int fd, const void* b, size_t n) { return rl_sys3(RL_NR_write, fd, b, n); }
static inline int  rl_close(int fd)                   { return (int)rl_sys1(RL_NR_close, fd); }
static inline long rl_lseek(int fd, long off, int wh) { return rl_sys3(RL_NR_lseek, fd, off, wh); }
static inline long rl_getdents64(int fd, void* b, size_t n) { return rl_sys3(RL_NR_getdents64, fd, b, n); }
static inline int  rl_getpid(void)                    { return (int)rl_sys0(RL_NR_getpid); }
static inline int  rl_gettid(void)                    { return (int)rl_sys0(RL_NR_gettid); }
static inline int  rl_getuid(void)                    { return (int)rl_sys0(RL_NR_getuid); }
static inline long rl_readlink(const char* p, char* b, size_t n) { return rl_sys4(RL_NR_readlinkat, RL_AT_FDCWD, p, b, n); }
static inline long rl_ptrace(long req, long pid, void* a, void* d) { return rl_sys4(RL_NR_ptrace, req, pid, a, d); }
static inline int  rl_socket(int d, int t, int p)     { return (int)rl_sys3(RL_NR_socket, d, t, p); }
static inline int  rl_connect(int fd, const void* sa, unsigned len) { return (int)rl_sys3(RL_NR_connect, fd, sa, len); }
static inline long rl_sendto(int fd, const void* b, size_t n, int fl) { return rl_sys6(RL_NR_sendto, fd, (long)b, (long)n, fl, 0, 0); }
static inline long rl_recvfrom(int fd, void* b, size_t n, int fl) { return rl_sys6(RL_NR_recvfrom, fd, (long)b, (long)n, fl, 0, 0); }
static inline int  rl_setsockopt(int fd, int lv, int on, const void* v, unsigned l) { return (int)rl_sys5(RL_NR_setsockopt, fd, lv, on, v, l); }
static inline int  rl_prctl(int op, long a, long b, long c, long d) { return (int)rl_sys5(RL_NR_prctl, op, a, b, c, d); }
static inline int  rl_mprotect(void* a, size_t l, int p) { return (int)rl_sys3(RL_NR_mprotect, a, l, p); }
static inline int  rl_faccess(const char* p, int mode) { return (int)rl_sys4(RL_NR_faccessat, RL_AT_FDCWD, p, mode, 0); }

struct rl_timespec { long tv_sec; long tv_nsec; };
static inline uint64_t rl_mono_ns(void) {
    struct rl_timespec ts = {0, 0};
    rl_sys2(RL_NR_clock_gettime, 1 /*CLOCK_MONOTONIC*/, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
static inline void rl_sleep_ms(long ms) {
    struct rl_timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
    rl_sys2(RL_NR_nanosleep, &ts, 0);
}

// Read a whole small /proc file through raw svc. Returns bytes read, or -1.
static inline long rl_slurp(const char* path, char* buf, size_t cap) {
    int fd = rl_open(path, RL_O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    for (;;) {
        long n = rl_read(fd, buf + total, cap - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
        if (total >= cap - 1) break;
    }
    rl_close(fd);
    buf[total] = 0;
    return (long)total;
}

#endif // RL_SYS_H
