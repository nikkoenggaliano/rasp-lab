// det_debug.h - ptrace, timing and the processes around us.
//
// Frida's injector needs ptrace on the target to plant the agent. Only ONE
// tracer may be attached to a thread at a time, so an app that traces itself
// first does not merely *detect* the attach - it denies it. That is the single
// highest-value trick in this file, and PTRACE_SEIZE makes it safe (unlike
// PTRACE_ATTACH it does not stop the tracee).
#ifndef DET_DEBUG_H
#define DET_DEBUG_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_tokens.h"

#define RL_PTRACE_SEIZE      0x4206
#define RL_PTRACE_INTERRUPT  0x4207
#define RL_SIGCHLD           17
#define RL_SIGKILL           9
#define RL_PR_SET_PDEATHSIG  1

// ---- cross-module state (defined once by RL_DEFINE_GLOBALS) ----
extern int      g_rl_guard_pid;            // pid of our watchdog child, 0 if not armed
extern uint64_t g_rl_timing_baseline_ns;   // .init_array timing calibration

// ---------------------------------------------------------------------------
// 1. TracerPid - the cheapest check there is, and still the one most scripts
//    forget to patch because they only hook the Java-side Debug class.
// ---------------------------------------------------------------------------
static inline void det_dbg_tracerpid(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "dbg.tracerpid", "/proc/self/status TracerPid (via svc)", bit, gating);
    rl_sb b = rl_detail(p);
    long tracer = rl_status_int("TracerPid:");
    if (tracer <= 0) {
        rl_sb_s(&b, "TracerPid: 0 - nothing is attached");
        rl_end(r, p, RL_CLEAN);
        return;
    }
    rl_sb_s(&b, "TracerPid: "); rl_sb_i(&b, tracer);
    if (g_rl_guard_pid > 0 && tracer == g_rl_guard_pid) {
        rl_sb_s(&b, " - this is our own guard child, the slot is ours");
        rl_end(r, p, RL_CLEAN);
        return;
    }
    char path[64]; rl_sb pb; rl_sb_init(&pb, path, sizeof(path));
    rl_sb_s(&pb, "/proc/"); rl_sb_u(&pb, (uint64_t)tracer); rl_sb_s(&pb, "/cmdline");
    char cmd[256];
    long n = rl_slurp(path, cmd, sizeof(cmd));
    if (n > 0) {
        for (long i = 0; i < n - 1; i++) if (!cmd[i]) cmd[i] = ' ';
        rl_sb_s(&b, " tracer='"); rl_sb_s(&b, cmd); rl_sb_c(&b, '\'');
    }
    rl_end(r, p, RL_DETECTED);
}

// ---------------------------------------------------------------------------
// 2. the self-trace guard.
// ---------------------------------------------------------------------------
/**
 * fork() a child that SEIZEs us. After this returns successfully:
 *   - /proc/self/status TracerPid == g_rl_guard_pid
 *   - any other ptrace attach (frida-server's injector included) gets EPERM
 *
 * Raw clone + raw ptrace so there is no libc function to hook, and the child
 * never touches the JVM.
 */
#define RL_PR_SET_PTRACER     0x59616d61
#define RL_PR_SET_PTRACER_ANY (-1L)

/**
 * Android starts non-debuggable apps with PR_SET_DUMPABLE == 0, which makes
 * /proc/self/{fd,map_files} root-owned and denies same-uid ptrace. We lift it
 * for the length of one scan and put it straight back: long enough for the
 * guard child to take the tracer slot (which then survives the restore,
 * because the trace relationship already exists), short enough that the window
 * is measured in milliseconds.
 */
static inline int rl_dumpable_begin(void) {
    int was = rl_prctl(RL_PR_GET_DUMPABLE, 0, 0, 0, 0);
    if (was != 1) rl_prctl(RL_PR_SET_DUMPABLE, 1, 0, 0, 0);
    return was;
}
static inline void rl_dumpable_end(int was) {
    if (was != 1) rl_prctl(RL_PR_SET_DUMPABLE, was < 0 ? 0 : was, 0, 0, 0);
}

static inline int rl_arm_ptrace_guard(void) {
    if (g_rl_guard_pid) return g_rl_guard_pid;
    int parent = rl_getpid();
    int was_dumpable = rl_dumpable_begin();
    // Yama, where present, only lets a declared tracer attach
    rl_prctl(RL_PR_SET_PTRACER, RL_PR_SET_PTRACER_ANY, 0, 0, 0);
    // clone(SIGCHLD, NULL, NULL, NULL, NULL) == fork()
    long pid = rl_sys5(RL_NR_clone, RL_SIGCHLD, 0, 0, 0, 0);
    if (pid < 0) { rl_dumpable_end(was_dumpable); return -1; }
    if (pid == 0) {
        // ---- child: raw syscalls only from here on ----
        rl_prctl(RL_PR_SET_PDEATHSIG, RL_SIGKILL, 0, 0, 0);
        long rc = rl_ptrace(RL_PTRACE_SEIZE, parent, 0, 0);
        if (rc < 0) rl_sys1(RL_NR_exit_group, 1);
        // hold the tracer slot for as long as the app lives
        for (;;) {
            int status = 0;
            long w = rl_sys4(RL_NR_wait4, parent, &status, 0x40000000 /*__WALL*/, 0);
            if (w < 0) rl_sleep_ms(250);
            // if the parent is gone PDEATHSIG kills us; nothing else to do
        }
    }
    g_rl_guard_pid = (int)pid;
    // give the child a moment to land the SEIZE before anyone reads TracerPid
    rl_sleep_ms(60);
    rl_dumpable_end(was_dumpable);
    return g_rl_guard_pid;
}

static inline void det_dbg_guard(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "dbg.guard", "self-trace guard holds the tracer slot", bit, gating);
    rl_sb b = rl_detail(p);
    if (g_rl_guard_pid <= 0) {
        rl_sb_s(&b, "guard not armed");
        rl_end(r, p, RL_ERROR);
        return;
    }
    long tracer = rl_status_int("TracerPid:");
    rl_sb_s(&b, "guard pid="); rl_sb_i(&b, g_rl_guard_pid);
    rl_sb_s(&b, " TracerPid="); rl_sb_i(&b, tracer);
    int bad = (tracer != g_rl_guard_pid);
    if (bad) {
        if (tracer == 0) rl_sb_s(&b, "  <-- guard was killed, the tracer slot is FREE");
        else rl_sb_s(&b, "  <-- someone else owns the tracer slot");
    } else {
        rl_sb_s(&b, " (ptrace attach by anyone else returns EPERM)");
    }
    rl_end(r, p, bad ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 3. PR_GET_DUMPABLE. A non-dumpable process cannot be ptraced by a non-root
//    uid and its /proc entries become root-owned.
// ---------------------------------------------------------------------------
static inline void det_dbg_dumpable(rl_report* r) {
    rl_probe* p = rl_begin(r, "dbg.dumpable", "PR_GET_DUMPABLE", -1, 0);
    rl_sb b = rl_detail(p);
    int d = rl_prctl(RL_PR_GET_DUMPABLE, 0, 0, 0, 0);
    rl_sb_s(&b, "dumpable="); rl_sb_i(&b, d);
    rl_sb_s(&b, d ? " (ptrace allowed for same-uid)" : " (ptrace denied below root)");
    rl_end(r, p, RL_INFO);
}

// ---------------------------------------------------------------------------
// 4. open file descriptors. frida's agent keeps a socket to the server and,
//    when injected from a file, an fd to the agent .so.
// ---------------------------------------------------------------------------
static inline void det_dbg_fdscan(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "dbg.fdscan", "/proc/self/fd link targets", bit, gating);
    rl_sb b = rl_detail(p);
    int was = rl_dumpable_begin();          // /proc/self/fd is root-owned while dumpable==0
    int fd = rl_open("/proc/self/fd", RL_O_RDONLY | RL_O_DIRECTORY);
    if (fd < 0) {
        rl_dumpable_end(was);
        rl_sb_s(&b, "/proc/self/fd is root-owned (PR_SET_DUMPABLE==0); "
                    "raising dumpable for the scan would widen the attack surface");
        rl_end(r, p, RL_INFO);
        return;
    }

    RL_T(frida, t1); RL_T(gum, t2); RL_T(gadget, t3); RL_T(refrida, t4);
    const char* needles[4] = { t1, t2, t3, t4 };

    char dbuf[8192];
    int total = 0, hit = 0;
    char link[256], path[96];
    for (;;) {
        long n = rl_getdents64(fd, dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long off = 0;
        while (off < n && !hit) {
            struct rl_dirent64* d = (struct rl_dirent64*)(dbuf + off);
            off += d->d_reclen;
            if (d->d_reclen == 0) break;
            if (d->d_name[0] == '.') continue;
            total++;
            rl_sb lb; rl_sb_init(&lb, path, sizeof(path));
            rl_sb_s(&lb, "/proc/self/fd/"); rl_sb_s(&lb, d->d_name);
            long k = rl_readlink(path, link, sizeof(link) - 1);
            if (k <= 0) continue;
            link[k] = 0;
            for (int i = 0; i < 4; i++) {
                if (rl_strstr(link, needles[i])) {
                    rl_sb_s(&b, "fd "); rl_sb_s(&b, d->d_name);
                    rl_sb_s(&b, " -> "); rl_sb_s(&b, link);
                    hit = 1; break;
                }
            }
        }
        if (hit) break;
    }
    rl_close(fd);
    rl_dumpable_end(was);
    if (!hit) { rl_sb_s(&b, "fds="); rl_sb_u(&b, (uint64_t)total); rl_sb_s(&b, ", no instrumentation artefact"); }
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 5. the rest of the device. On modern Android /proc is hidepid-restricted for
//    apps, so this usually sees only our own pid - which is itself worth
//    reporting, because a *rooted* shell running frida-server is visible to
//    nobody but root.
// ---------------------------------------------------------------------------
static inline void det_dbg_procscan(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "dbg.procscan", "scan visible /proc for instrumentation daemons", bit, gating);
    rl_sb b = rl_detail(p);
    int fd = rl_open("/proc", RL_O_RDONLY | RL_O_DIRECTORY);
    if (fd < 0) {
        rl_sb_s(&b, "/proc not enumerable by this uid (hidepid)");
        rl_end(r, p, RL_INFO);
        return;
    }

    RL_T(frida, t1); RL_T(gum, t2); RL_T(f_re_system, t3); RL_T(refrida, t4);
    const char* needles[4] = { t1, t2, t3, t4 };

    char dbuf[16384];
    int procs = 0, hit = 0;
    char cmd[256], path[96];
    for (;;) {
        long n = rl_getdents64(fd, dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long off = 0;
        while (off < n && !hit) {
            struct rl_dirent64* d = (struct rl_dirent64*)(dbuf + off);
            off += d->d_reclen;
            if (d->d_reclen == 0) break;
            if (d->d_name[0] < '0' || d->d_name[0] > '9') continue;
            procs++;
            rl_sb lb; rl_sb_init(&lb, path, sizeof(path));
            rl_sb_s(&lb, "/proc/"); rl_sb_s(&lb, d->d_name); rl_sb_s(&lb, "/cmdline");
            long k = rl_slurp(path, cmd, sizeof(cmd));
            if (k <= 0) continue;
            for (long i = 0; i < k - 1; i++) if (!cmd[i]) cmd[i] = ' ';
            for (int i = 0; i < 4; i++) {
                if (rl_strstr(cmd, needles[i])) {
                    rl_sb_s(&b, "pid "); rl_sb_s(&b, d->d_name);
                    rl_sb_s(&b, " = '"); rl_sb_s(&b, cmd); rl_sb_c(&b, '\'');
                    hit = 1; break;
                }
            }
        }
        if (hit) break;
    }
    rl_close(fd);
    if (!hit) {
        rl_sb_s(&b, "visible pids="); rl_sb_u(&b, (uint64_t)procs);
        rl_sb_s(&b, " (hidepid hides root daemons from an app uid)");
    }
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 6. timing. Not "is the device slow" but "is the SAME code path suddenly
//    costing 50x what it cost at startup". Calibrated in .init_array, before
//    an attacker normally gets in.
// ---------------------------------------------------------------------------
RL_NOINLINE static uint64_t rl_timing_workload(void) {
    // deliberately syscall-heavy: Stalker and Interceptor both tax this
    uint64_t acc = 0;
    for (int i = 0; i < 400; i++) {
        acc += (uint64_t)rl_sys0(RL_NR_getpid);
        acc ^= rl_mono_ns();
    }
    return acc;
}

static inline void rl_timing_calibrate(void) {
    uint64_t best = ~0ULL;
    for (int k = 0; k < 5; k++) {
        uint64_t t0 = rl_mono_ns();
        volatile uint64_t s = rl_timing_workload();
        (void)s;
        uint64_t d = rl_mono_ns() - t0;
        if (d < best) best = d;
    }
    g_rl_timing_baseline_ns = best;
}

static inline void det_dbg_timing(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "dbg.timing", "syscall workload vs .init_array baseline", bit, gating);
    rl_sb b = rl_detail(p);
    if (!g_rl_timing_baseline_ns) { rl_sb_s(&b, "no baseline"); rl_end(r, p, RL_ERROR); return; }
    uint64_t best = ~0ULL;
    for (int k = 0; k < 5; k++) {
        uint64_t t0 = rl_mono_ns();
        volatile uint64_t s = rl_timing_workload();
        (void)s;
        uint64_t d = rl_mono_ns() - t0;
        if (d < best) best = d;
    }
    uint64_t base = g_rl_timing_baseline_ns;
    uint64_t ratio_x100 = (best * 100) / (base ? base : 1);
    rl_sb_s(&b, "baseline="); rl_sb_u(&b, base / 1000); rl_sb_s(&b, "us now=");
    rl_sb_u(&b, best / 1000); rl_sb_s(&b, "us ratio=");
    rl_sb_u(&b, ratio_x100 / 100); rl_sb_c(&b, '.');
    rl_sb_u(&b, (ratio_x100 % 100) / 10); rl_sb_c(&b, 'x');
    // CPU governor noise is well under 4x; Stalker is 20x+
    int slow = ratio_x100 > 400;
    if (slow) rl_sb_s(&b, "  <-- the instruction stream is being rewritten");
    rl_end(r, p, slow ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 7. process state + parentage
// ---------------------------------------------------------------------------
static inline void det_dbg_state(rl_report* r) {
    rl_probe* p = rl_begin(r, "dbg.state", "process state / parent / threads", -1, 0);
    rl_sb b = rl_detail(p);
    char buf[1024];
    long n = rl_slurp("/proc/self/stat", buf, sizeof(buf));
    char state = '?';
    if (n > 0) {
        const char* q = buf; const char* close = 0;
        while (*q) { if (*q == ')') close = q; q++; }
        if (close) { q = close + 1; while (*q == ' ') q++; state = *q; }
    }
    long ppid = rl_status_int("PPid:");
    long threads = rl_status_int("Threads:");
    char pcmd[128]; pcmd[0] = 0;
    if (ppid > 0) {
        char path[64]; rl_sb pb; rl_sb_init(&pb, path, sizeof(path));
        rl_sb_s(&pb, "/proc/"); rl_sb_u(&pb, (uint64_t)ppid); rl_sb_s(&pb, "/comm");
        rl_slurp(path, pcmd, sizeof(pcmd));
        for (int i = 0; pcmd[i]; i++) if (pcmd[i] == '\n') { pcmd[i] = 0; break; }
    }
    rl_sb_s(&b, "state="); rl_sb_c(&b, state);
    rl_sb_s(&b, " ppid="); rl_sb_i(&b, ppid);
    if (pcmd[0]) { rl_sb_s(&b, " ("); rl_sb_s(&b, pcmd); rl_sb_c(&b, ')'); }
    rl_sb_s(&b, " threads="); rl_sb_i(&b, threads);
    rl_end(r, p, RL_INFO);
}
#endif // DET_DEBUG_H
