// det_svc.h - the module this whole lab exists for.
//
// Everything above asks libc a question. libc is userspace; Frida owns
// userspace. These probes ask the KERNEL the same question with a raw
// `svc #0`, then compare the two answers.
//
//   libc says "no such file", svc says "fd 42"  ->  something is lying to libc.
//
// Notice what that buys: the detector no longer needs a signature for frida.
// It detects *the act of hooking*, so it fires on Frida, Xposed, a custom
// inline hook, an LD_PRELOAD shim, anything. The only ways out are to hook
// below our svc (kernel / KernelSU module / seccomp-notify), to Stalker-rewrite
// the svc instruction stream, or to patch our .text - which det_integrity sees.
#ifndef DET_SVC_H
#define DET_SVC_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_elf.h"
#include "rl_probe.h"
#include "rl_tokens.h"

// libc entry points, resolved manually (never via dlsym).
typedef struct {
    uint64_t base, end;
    char     path[256];
    uint64_t f_open, f_openat, f_read, f_connect, f_strstr, f_dlopen, f_pthread_create, f_getpid;
    int      ok;
} rl_libc;

static inline void rl_libc_resolve(rl_libc* L) {
    rl_memset(L, 0, sizeof(*L));
    RL_T(p_libc_short, libcname);
    rl_module m;
    if (!rl_find_module(libcname, &m)) return;
    L->base = m.base; L->end = m.end;
    for (int i = 0; i < 256; i++) L->path[i] = m.path[i];
    RL_T(s_open, s1); RL_T(s_openat, s2); RL_T(s_read, s3); RL_T(s_connect, s4);
    RL_T(s_strstr, s5); RL_T(s_pthread_create, s6); RL_T(s_getpid, s7);
    L->f_open   = rl_elf_sym(L->base, s1);
    L->f_openat = rl_elf_sym(L->base, s2);
    L->f_read   = rl_elf_sym(L->base, s3);
    L->f_connect= rl_elf_sym(L->base, s4);
    L->f_strstr = rl_elf_sym(L->base, s5);
    L->f_pthread_create = rl_elf_sym(L->base, s6);
    L->f_getpid = rl_elf_sym(L->base, s7);
    L->ok = (L->f_open || L->f_openat) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// 1. libc-vs-kernel divergence on file existence.
//
// A "hide frida" script almost always hooks open/openat/fopen/access/stat to
// pretend /data/local/tmp/frida-server is not there. The kernel disagrees.
// ---------------------------------------------------------------------------
typedef int (*rl_fn_openat)(int, const char*, int, int);
typedef int (*rl_fn_open)(const char*, int, int);

static inline void det_svc_diverge_exist(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.diverge.exist", "libc open() vs svc openat() on canary paths", bit, gating);
    rl_sb b = rl_detail(p);
    rl_libc L; rl_libc_resolve(&L);
    if (!L.ok) { rl_sb_s(&b, "could not resolve libc symbols"); rl_end(r, p, RL_ERROR); return; }

    RL_T(p_frida_server, c1);
    RL_T(p_re_frida, c2);
    RL_T(p_maps, c3);
    RL_T(p_cmdline, c4);
    const char* canaries[4] = { c1, c2, c3, c4 };

    int diverged = 0;
    for (int i = 0; i < 4 && !diverged; i++) {
        int via_svc = rl_open(canaries[i], RL_O_RDONLY);
        if (via_svc >= 0) rl_close(via_svc);
        int via_libc = -1;
        if (L.f_openat) {
            rl_fn_openat f = (rl_fn_openat)(uintptr_t)L.f_openat;
            via_libc = f(RL_AT_FDCWD, canaries[i], RL_O_RDONLY | RL_O_CLOEXEC, 0);
        } else {
            rl_fn_open f = (rl_fn_open)(uintptr_t)L.f_open;
            via_libc = f(canaries[i], RL_O_RDONLY | RL_O_CLOEXEC, 0);
        }
        if (via_libc >= 0) rl_close(via_libc);
        int svc_ok = (via_svc >= 0), libc_ok = (via_libc >= 0);
        if (svc_ok != libc_ok) {
            diverged = 1;
            rl_sb_s(&b, "DIVERGENCE on "); rl_sb_s(&b, canaries[i]);
            rl_sb_s(&b, ": svc="); rl_sb_s(&b, svc_ok ? "open" : "ENOENT");
            rl_sb_s(&b, " libc="); rl_sb_s(&b, libc_ok ? "open" : "ENOENT");
        }
    }
    if (!diverged) rl_sb_s(&b, "4 canary paths agree between libc and the kernel");
    rl_end(r, p, diverged ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 2. libc-vs-kernel divergence on file CONTENT.
//
// Hiding the frida lines from /proc/self/maps is the single most common
// anti-anti-frida trick. We read the same file twice, both ways, and diff the
// byte count and the token answer.
// ---------------------------------------------------------------------------
typedef long (*rl_fn_read)(int, void*, size_t);

static inline void det_svc_diverge_content(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.diverge.maps", "libc read() vs svc read() of /proc/self/maps", bit, gating);
    rl_sb b = rl_detail(p);
    rl_libc L; rl_libc_resolve(&L);
    if (!L.ok || !L.f_read) { rl_sb_s(&b, "could not resolve libc read()"); rl_end(r, p, RL_ERROR); return; }

    RL_T(p_maps, mapsp);
    RL_T(frida, tok);

    /*
     * Three reads, not two.
     *
     * /proc/self/maps is a live view: ART's JIT, dex loading and the graphics
     * driver add and remove mappings continuously, so two back-to-back reads
     * legitimately differ by a dozen lines during start-up. Comparing one svc
     * read against one libc read and alarming on any delta produces a false
     * positive on a clean device - which is how a detector ends up disabled in
     * production.
     *
     * So: read via svc, read via libc, read via svc again. The two svc reads
     * give the NOISE FLOOR for this moment. libc only counts as lying if it
     * differs by more than the address space is moving on its own.
     */
    size_t svc_len = 0, svc_len2 = 0;
    char* svc_buf = rl_slurp_big(mapsp, 1 << 20, &svc_len);
    int svc_tok = svc_buf ? (rl_memmem(svc_buf, svc_len, tok, rl_strlen(tok)) != 0) : 0;
    int svc_lines = 0;
    if (svc_buf) for (size_t i = 0; i < svc_len; i++) if (svc_buf[i] == '\n') svc_lines++;

    size_t libc_len = 0;
    int libc_tok = 0, libc_lines = 0;
    char* libc_buf = (char*)rl_alloc(1 << 20);
    if (libc_buf) {
        int fd = -1;
        if (L.f_openat) { rl_fn_openat f = (rl_fn_openat)(uintptr_t)L.f_openat; fd = f(RL_AT_FDCWD, mapsp, RL_O_RDONLY | RL_O_CLOEXEC, 0); }
        else            { rl_fn_open   f = (rl_fn_open)(uintptr_t)L.f_open;     fd = f(mapsp, RL_O_RDONLY | RL_O_CLOEXEC, 0); }
        if (fd >= 0) {
            rl_fn_read rd = (rl_fn_read)(uintptr_t)L.f_read;
            for (;;) {
                long n = rd(fd, libc_buf + libc_len, (1 << 20) - 1 - libc_len);
                if (n <= 0) break;
                libc_len += (size_t)n;
                if (libc_len >= (1 << 20) - 1) break;
            }
            rl_close(fd);
            libc_buf[libc_len] = 0;
            libc_tok = rl_memmem(libc_buf, libc_len, tok, rl_strlen(tok)) != 0;
            for (size_t i = 0; i < libc_len; i++) if (libc_buf[i] == '\n') libc_lines++;
        }
    }

    char* svc_buf2 = rl_slurp_big(mapsp, 1 << 20, &svc_len2);
    int svc_lines2 = 0;
    if (svc_buf2) {
        for (size_t i = 0; i < svc_len2; i++) if (svc_buf2[i] == '\n') svc_lines2++;
        rl_free(svc_buf2, 1 << 20);
    }

    int noise = svc_lines - svc_lines2; if (noise < 0) noise = -noise;
    int delta = svc_lines2 - libc_lines; if (delta < 0) delta = -delta;

    int diverged = 0;
    // a token the kernel can see and libc cannot is conclusive on its own
    if (svc_tok != libc_tok) diverged = 1;
    // otherwise libc has to be lying by more than the address space is moving
    if (delta > noise + 12) diverged = 1;

    rl_sb_s(&b, "svc: "); rl_sb_u(&b, (uint64_t)svc_lines); rl_sb_s(&b, "/");
    rl_sb_u(&b, (uint64_t)svc_lines2); rl_sb_s(&b, " lines tok=");
    rl_sb_u(&b, (uint64_t)svc_tok);
    rl_sb_s(&b, " | libc: "); rl_sb_u(&b, (uint64_t)libc_lines); rl_sb_s(&b, " lines tok=");
    rl_sb_u(&b, (uint64_t)libc_tok);
    rl_sb_s(&b, " | noise="); rl_sb_i(&b, noise);
    rl_sb_s(&b, " delta="); rl_sb_i(&b, delta);
    if (diverged) rl_sb_s(&b, "  <-- libc is filtering");

    if (svc_buf) rl_free(svc_buf, 1 << 20);
    if (libc_buf) rl_free(libc_buf, 1 << 20);
    rl_end(r, p, diverged ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 3. inline-hook shapes in libc prologues.
//
// AArch64 Interceptor trampolines look like one of:
//     LDR  x16, #8 ; BR x16            58000050 d61f0200
//     B    <imm26>                     14xxxxxx / 17xxxxxx
//     ADRP x16,.. ; ADD x16,.. ; BR    90.. 91.. d61f0200
//     BRK  #imm                        d42xxxxx
// We compare the first 16 bytes in memory against the same 16 bytes read out
// of the on-disk ELF with raw svc.
// ---------------------------------------------------------------------------
static inline int rl_looks_like_trampoline(const uint32_t* w) {
    uint32_t i0 = w[0], i1 = w[1];
    if (i0 == 0x58000050u && i1 == 0xd61f0200u) return 1;       // LDR x16,#8 ; BR x16
    if ((i0 & 0xfc000000u) == 0x14000000u) return 2;             // B
    if ((i0 & 0xff000000u) == 0xd4000000u && (i0 & 0x00e00000u) == 0x00200000u) return 3; // BRK
    if ((i0 & 0x9f000000u) == 0x90000000u && i1 != 0 &&
        (w[2] == 0xd61f0200u || w[2] == 0xd61f0220u)) return 4;  // ADRP/ADD/BR
    return 0;
}

static inline void det_svc_libc_prologue(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.hook.prologue", "libc prologues: memory vs on-disk ELF", bit, gating);
    rl_sb b = rl_detail(p);
    rl_libc L; rl_libc_resolve(&L);
    if (!L.ok) { rl_sb_s(&b, "libc not resolvable"); rl_end(r, p, RL_ERROR); return; }

    RL_T(s_open, n1); RL_T(s_openat, n2); RL_T(s_read, n3); RL_T(s_connect, n4);
    RL_T(s_strstr, n5); RL_T(s_pthread_create, n6);
    const char* names[6] = { n1, n2, n3, n4, n5, n6 };
    uint64_t addrs[6] = { L.f_open, L.f_openat, L.f_read, L.f_connect, L.f_strstr, L.f_pthread_create };

    int checked = 0, mismatched = 0, tramp = 0;
    char first[64]; first[0] = 0;
    for (int i = 0; i < 6; i++) {
        if (!addrs[i]) continue;
        long off = rl_elf_file_offset(L.base, addrs[i]);
        if (off < 0) continue;
        uint8_t disk[16], mem[16];
        if (rl_file_pread(L.path, off, disk, 16) != 16) continue;
        if (rl_self_read(addrs[i], mem, 16) != 16) continue;
        checked++;
        int t = rl_looks_like_trampoline((const uint32_t*)mem);
        if (rl_memcmp(disk, mem, 16) != 0) {
            mismatched++;
            if (t) tramp++;
            if (!first[0]) {
                rl_sb fb; rl_sb_init(&fb, first, sizeof(first));
                rl_sb_s(&fb, names[i]); rl_sb_s(&fb, " t"); rl_sb_u(&fb, (uint64_t)t);
            }
        }
    }
    rl_sb_s(&b, "checked="); rl_sb_u(&b, (uint64_t)checked);
    rl_sb_s(&b, " patched="); rl_sb_u(&b, (uint64_t)mismatched);
    rl_sb_s(&b, " trampoline-shaped="); rl_sb_u(&b, (uint64_t)tramp);
    if (first[0]) { rl_sb_s(&b, " first="); rl_sb_s(&b, first); }
    if (!checked) { rl_end(r, p, RL_ERROR); return; }
    rl_end(r, p, mismatched > 0 ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 4. our own svc instructions must still be svc instructions.
//
// The obvious counter to this whole module is to NOP out our svc or rewrite it
// to branch somewhere friendly. So we count them.
// ---------------------------------------------------------------------------
extern "C" {
RL_NOINLINE RL_USED static long rl_canary_getpid(void) { return rl_sys0(RL_NR_getpid); }
}

static inline void det_svc_selfcode(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.self.opcode", "our own svc #0 instruction is intact", bit, gating);
    rl_sb b = rl_detail(p);
    const uint32_t* code = (const uint32_t*)(uintptr_t)&rl_canary_getpid;
    int found = 0, idx = -1;
    uint32_t snapshot[16];
    if (rl_self_read((uint64_t)(uintptr_t)code, snapshot, sizeof(snapshot)) != (long)sizeof(snapshot)) {
        rl_sb_s(&b, "cannot read own .text"); rl_end(r, p, RL_ERROR); return;
    }
    for (int i = 0; i < 16; i++) {
        if (snapshot[i] == 0xd4000001u) { found++; if (idx < 0) idx = i; }
        if (snapshot[i] == 0xd65f03c0u) break;    // RET
    }
    rl_sb_s(&b, "fn=0x"); rl_sb_x(&b, (uint64_t)(uintptr_t)code, 0);
    rl_sb_s(&b, " svc_count="); rl_sb_u(&b, (uint64_t)found);
    rl_sb_s(&b, " first_at_word="); rl_sb_i(&b, idx);
    rl_sb_s(&b, " i0=0x"); rl_sb_x(&b, snapshot[0], 8);
    int tampered = (found == 0) || rl_looks_like_trampoline(snapshot);
    // and the syscall must still answer correctly
    long pid_svc = rl_canary_getpid();
    long pid_proc = (long)rl_status_int("Pid:");
    if (pid_proc > 0 && pid_svc != pid_proc) {
        tampered = 1;
        rl_sb_s(&b, " MISMATCH svc_getpid="); rl_sb_i(&b, pid_svc);
        rl_sb_s(&b, " status_pid="); rl_sb_i(&b, pid_proc);
    }
    rl_end(r, p, tampered ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 5. timing. An Interceptor on a hot libc function costs microseconds per call;
//    a raw svc costs tens of nanoseconds. The RATIO is the signal, so it does
//    not depend on the device being fast or slow.
// ---------------------------------------------------------------------------
typedef int (*rl_fn_getpid)(void);

static inline void det_svc_timing(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.timing.ratio", "libc getpid() vs raw svc getpid() cost ratio", bit, gating);
    rl_sb b = rl_detail(p);
    rl_libc L; rl_libc_resolve(&L);
    if (!L.f_getpid) { rl_sb_s(&b, "getpid not resolvable"); rl_end(r, p, RL_ERROR); return; }
    rl_fn_getpid g = (rl_fn_getpid)(uintptr_t)L.f_getpid;

    const int N = 2000;
    volatile long sink = 0;
    uint64_t t0 = rl_mono_ns();
    for (int i = 0; i < N; i++) sink += rl_sys0(RL_NR_getpid);
    uint64_t t_svc = rl_mono_ns() - t0;

    t0 = rl_mono_ns();
    for (int i = 0; i < N; i++) sink += g();
    uint64_t t_libc = rl_mono_ns() - t0;
    (void)sink;

    // bionic caches the pid, so libc getpid is normally FASTER than our svc.
    // An Interceptor flips that by one to two orders of magnitude.
    uint64_t ns_svc = t_svc / (uint64_t)N;
    uint64_t ns_libc = t_libc / (uint64_t)N;
    rl_sb_s(&b, "svc="); rl_sb_u(&b, ns_svc); rl_sb_s(&b, "ns/call libc=");
    rl_sb_u(&b, ns_libc); rl_sb_s(&b, "ns/call");
    int hooked = (ns_libc > ns_svc * 4 && ns_libc > 500);
    if (hooked) rl_sb_s(&b, "  <-- libc path is instrumented");
    rl_end(r, p, hooked ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 6. seccomp. A seccomp-notify filter is the clean way to lie to a raw svc.
//    An ordinary app process has Seccomp: 2 from zygote; what matters is
//    whether the filter count changed, which we cannot see - so we report it
//    as INFO and let the write-up explain.
// ---------------------------------------------------------------------------
static inline void det_svc_seccomp(rl_report* r) {
    rl_probe* p = rl_begin(r, "svc.seccomp", "seccomp mode (kernel-side svc interception)", -1, 0);
    rl_sb b = rl_detail(p);
    long mode = rl_status_int("Seccomp:");
    long filters = rl_status_int("Seccomp_filters:");
    rl_sb_s(&b, "Seccomp="); rl_sb_i(&b, mode);
    rl_sb_s(&b, " filters="); rl_sb_i(&b, filters);
    rl_sb_s(&b, " (zygote installs 2/1; a notify filter added later can forge svc results)");
    rl_end(r, p, RL_INFO);
}
#endif // DET_SVC_H
