// det_remote.h - look at a process from OUTSIDE it.
//
// Every detector in this lab so far runs inside the process it defends, which
// means the attacker and the detector share an address space and the attacker
// got there first. A second process changes that: `frida -U attach` lands in
// ONE pid. The watcher in the other pid keeps telling the truth until the
// attacker notices it and attaches there too.
//
// The price is real and worth stating: reading /proc/<target>/maps requires
// PTRACE_MODE_READ, so the target has to run with PR_SET_DUMPABLE == 1. That
// is a genuine weakening - it also lets any same-uid process read the target.
// Commercial RASP makes this trade; so does this app, and the write-up says so.
#ifndef DET_REMOTE_H
#define DET_REMOTE_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_tokens.h"
#include "det_thread.h"

static inline void rl_pid_path(char* out, size_t cap, int pid, const char* leaf) {
    rl_sb b; rl_sb_init(&b, out, cap);
    rl_sb_s(&b, "/proc/"); rl_sb_u(&b, (uint64_t)pid); rl_sb_s(&b, leaf);
}

static inline long rl_status_int_pid(int pid, const char* field) {
    char path[64], buf[4096];
    rl_pid_path(path, sizeof(path), pid, "/status");
    long n = rl_slurp(path, buf, sizeof(buf));
    if (n <= 0) return -1;
    const char* p = rl_strstr(buf, field);
    if (!p) return -1;
    p += rl_strlen(field);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    return (long)rl_atoi(p);
}

/** Is the target alive, and can we see inside it at all? */
static inline void det_rem_reach(rl_report* r, int pid, int bit, int gating) {
    rl_probe* p = rl_begin(r, "guard.reach", "guard can read the target's /proc", bit, gating);
    rl_sb b = rl_detail(p);
    char path[64], buf[256];
    rl_pid_path(path, sizeof(path), pid, "/cmdline");
    long n = rl_slurp(path, buf, sizeof(buf));
    if (n <= 0) {
        rl_sb_s(&b, "target pid "); rl_sb_i(&b, pid); rl_sb_s(&b, " not readable - guard is blind");
        rl_end(r, p, RL_DETECTED);
        return;
    }
    for (long i = 0; i < n - 1; i++) if (!buf[i]) buf[i] = ' ';
    rl_pid_path(path, sizeof(path), pid, "/maps");
    int fd = rl_open(path, RL_O_RDONLY);
    int can_maps = fd >= 0;
    if (fd >= 0) rl_close(fd);
    rl_sb_s(&b, "pid "); rl_sb_i(&b, pid); rl_sb_s(&b, " = '"); rl_sb_s(&b, buf);
    rl_sb_s(&b, "' maps="); rl_sb_s(&b, can_maps ? "readable" : "DENIED (target is non-dumpable)");
    rl_end(r, p, can_maps ? RL_CLEAN : RL_DETECTED);
}

/** The target's address space, read from outside it. */
static inline void det_rem_maps(rl_report* r, int pid, int bit, int gating) {
    rl_probe* p = rl_begin(r, "guard.maps", "injected images in the TARGET's address space", bit, gating);
    rl_sb b = rl_detail(p);
    char path[64];
    rl_pid_path(path, sizeof(path), pid, "/maps");
    size_t len = 0;
    char* buf = rl_slurp_big(path, 1 << 20, &len);
    if (!buf) { rl_sb_s(&b, "target maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    RL_T(p_memfd_jit, jit);
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int anonexec = 0, tokenhit = 0, regions = 0, shown = 0;
    while (rl_map_next(&it, &m)) {
        regions++;
        if (m.has_path && (rl_strstr_obf(m.path, RLT_frida, RLT_frida_LEN) ||
                           rl_strstr_obf(m.path, RLT_gadget, RLT_gadget_LEN) ||
                           rl_strstr_obf(m.path, RLT_gum, RLT_gum_LEN))) {
            tokenhit++;
            if (shown < 2) { shown++; rl_sb_s(&b, m.path); rl_sb_s(&b, " | "); }
            continue;
        }
        if (!rl_perm_exec(&m) || !rl_perm_private(&m)) continue;
        int unbacked = (!m.has_path) || (m.path[0] == '[') || rl_strstr(m.path, "/memfd:");
        if (!unbacked) continue;
        if (m.has_path && rl_strstr(m.path, jit)) continue;
        if (m.has_path && (rl_strcmp(m.path, "[vdso]") == 0 ||
                           rl_strcmp(m.path, "[vectors]") == 0 ||
                           rl_strcmp(m.path, "[sigpage]") == 0)) continue;
        anonexec++;
        if (shown < 3) { shown++; rl_sb_s(&b, m.has_path ? m.path : "<anon>"); rl_sb_s(&b, " | "); }
    }
    rl_sb_s(&b, "regions="); rl_sb_u(&b, (uint64_t)regions);
    rl_sb_s(&b, " token="); rl_sb_u(&b, (uint64_t)tokenhit);
    rl_sb_s(&b, " anonexec="); rl_sb_u(&b, (uint64_t)anonexec);
    rl_free(buf, 1 << 20);
    rl_end(r, p, (anonexec || tokenhit) ? RL_DETECTED : RL_CLEAN);
}

/** The target's threads, named from outside it (debounced, see det_thread.h). */
static inline int rl_rem_sample(int pid, char names[16][32], int* total) {
    char dirpath[64];
    rl_pid_path(dirpath, sizeof(dirpath), pid, "/task");
    int fd = rl_open(dirpath, RL_O_RDONLY | RL_O_DIRECTORY);
    if (fd < 0) return -1;
    char procname[128]; procname[0] = 0;
    { char cp[64]; rl_pid_path(cp, sizeof(cp), pid, "/cmdline"); rl_slurp(cp, procname, sizeof(procname)); }
    char dbuf[8192], comm[64], path[128];
    int n = 0; *total = 0;
    for (;;) {
        long got = rl_getdents64(fd, dbuf, sizeof(dbuf));
        if (got <= 0) break;
        long off = 0;
        while (off < got) {
            struct rl_dirent64* d = (struct rl_dirent64*)(dbuf + off);
            off += d->d_reclen;
            if (d->d_reclen == 0) break;
            if (d->d_name[0] == '.') continue;
            (*total)++;
            rl_sb pb; rl_sb_init(&pb, path, sizeof(path));
            rl_sb_s(&pb, "/proc/"); rl_sb_u(&pb, (uint64_t)pid);
            rl_sb_s(&pb, "/task/"); rl_sb_s(&pb, d->d_name); rl_sb_s(&pb, "/comm");
            long k = rl_slurp(path, comm, sizeof(comm));
            if (k <= 0) continue;
            for (long i = 0; i < k; i++) if (comm[i] == '\n') { comm[i] = 0; break; }
            if (rl_comm_allowed(comm, procname)) continue;
            if (n >= 16) continue;
            int j = 0; while (comm[j] && j < 31) { names[n][j] = comm[j]; j++; }
            names[n][j] = 0; n++;
        }
    }
    rl_close(fd);
    return n;
}

static inline void det_rem_threads(rl_report* r, int pid, int bit, int gating) {
    rl_probe* p = rl_begin(r, "guard.threads", "TARGET thread names against the allowlist", bit, gating);
    rl_sb b = rl_detail(p);
    char a[16][32], c[16][32];
    int ta = 0, tc = 0;
    int na = rl_rem_sample(pid, a, &ta);
    if (na < 0) { rl_sb_s(&b, "target task dir unreadable"); rl_end(r, p, RL_ERROR); return; }
    if (na == 0) {
        rl_sb_s(&b, "| off-allowlist=0/"); rl_sb_u(&b, (uint64_t)ta);
        rl_end(r, p, RL_CLEAN); return;
    }
    rl_sleep_ms(60);
    int nc = rl_rem_sample(pid, c, &tc);
    int persistent = 0, shown = 0;
    for (int i = 0; i < na; i++) {
        int again = 0;
        for (int j = 0; j < nc; j++) if (rl_strcmp(a[i], c[j]) == 0) { again = 1; break; }
        if (!again) continue;
        persistent++;
        if (shown < 6) { shown++; rl_sb_c(&b, '\''); rl_sb_s(&b, a[i]); rl_sb_s(&b, "' "); }
    }
    rl_sb_s(&b, "| off-allowlist="); rl_sb_u(&b, (uint64_t)persistent);
    rl_sb_c(&b, '/'); rl_sb_u(&b, (uint64_t)tc);
    if (na != persistent) { rl_sb_s(&b, " ("); rl_sb_u(&b, (uint64_t)(na - persistent)); rl_sb_s(&b, " transient)"); }
    rl_end(r, p, persistent > 0 ? RL_DETECTED : RL_CLEAN);
}

/** Is anybody tracing the target? Visible from here even if the target lies. */
static inline void det_rem_tracer(rl_report* r, int pid, int expect_tracer, int bit, int gating) {
    rl_probe* p = rl_begin(r, "guard.tracer", "TARGET TracerPid seen from another process", bit, gating);
    rl_sb b = rl_detail(p);
    long tracer = rl_status_int_pid(pid, "TracerPid:");
    rl_sb_s(&b, "TracerPid="); rl_sb_i(&b, tracer);
    if (expect_tracer > 0) { rl_sb_s(&b, " expected="); rl_sb_i(&b, expect_tracer); }
    int bad = (tracer > 0 && tracer != expect_tracer);
    if (bad) {
        char path[64], cmd[256];
        rl_pid_path(path, sizeof(path), (int)tracer, "/cmdline");
        long n = rl_slurp(path, cmd, sizeof(cmd));
        if (n > 0) {
            for (long i = 0; i < n - 1; i++) if (!cmd[i]) cmd[i] = ' ';
            rl_sb_s(&b, " tracer='"); rl_sb_s(&b, cmd); rl_sb_c(&b, '\'');
        }
    } else if (tracer <= 0) {
        rl_sb_s(&b, " - nobody is attached to the target");
    }
    rl_end(r, p, bad ? RL_DETECTED : RL_CLEAN);
}
#endif // DET_REMOTE_H
