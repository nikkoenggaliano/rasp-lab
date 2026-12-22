// det_thread.h - who is running inside the process.
//
// Three generations of this technique:
//   gen 1  blacklist comm names ("gum-js-loop", "gmain")     -> firda renames them, dead.
//   gen 2  count threads and alarm on growth                 -> survives renaming.
//   gen 3  ALLOWLIST: every thread in an Android app process -> survives renaming AND
//          has a name from a known, small vocabulary.           late/early attach, because
//          Anything outside it is the intruder.                 the attacker has to pick a
//                                                               name that already exists.
#ifndef DET_THREAD_H
#define DET_THREAD_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_tokens.h"

// --- gen 1: known-bad comm names (includes the firda 17.30.0 replacements) --
typedef struct { rl_sb* out; int hit; int count; const char* found; char found_buf[32]; } rl_thr_ctx;

static inline int rl_comm_is_known_bad(const char* comm) {
    RL_T(gumjs, a1); RL_T(gmain, a2); RL_T(gdbus, a3); RL_T(pool_frida, a4);
    RL_T(frida_main_loop, a5); RL_T(pool_spawner, a6); RL_T(gum_modify, a7);
    RL_T(frida_eternal, a8); RL_T(frida_agent, a9); RL_T(frida_server, a10);
    const char* bad[10] = { a1, a2, a3, a4, a5, a6, a7, a8, a9, a10 };
    for (int i = 0; i < 10; i++) if (rl_strcmp(comm, bad[i]) == 0) return 1;
    // firda renames
    RL_T(f_hwui_worker, b1); RL_T(f_jit_thread_pool, b2); RL_T(f_gpool, b3);
    RL_T(f_gwork, b4); RL_T(f_pool_worker2, b5); RL_T(f_hwinputsysio, b6);
    RL_T(f_jit_compiler, b7); RL_T(f_media_codec, b8); RL_T(f_jit_worker1, b9);
    RL_T(f_sched_helper, b10);
    const char* firda[10] = { b1, b2, b3, b4, b5, b6, b7, b8, b9, b10 };
    for (int i = 0; i < 10; i++) if (rl_strcmp(comm, firda[i]) == 0) return 2;
    return 0;
}

/**
 * gen 3 allowlist: every thread name an unmodified Android 13-16 app process
 * produces. Measured on a stock Pixel 6a / API 35 and widened with the names
 * common libraries add.
 *
 * This is a cost-raiser, not a wall. An attacker who renames the agent thread
 * to "mali-compiler" walks straight through - but they now have to KNOW that,
 * and a collision is far easier to alert on than a blacklist miss.
 */
static const char* const kThreadAllow[] = {
    // ART runtime
    "Signal Catcher", "ReferenceQueueD", "FinalizerDaemon", "FinalizerWatchd",
    "HeapTaskDaemon", "Profile Saver", "Jit thread pool", "Jit thread poo*",
    "perfetto_hprof_", "ADB-JDWP", "JDWP", "Verification*", "Runtime worker*",
    "HeapTrimmer*", "GCDaemon*", "ClassLinker*", "JitThreadPool*",
    // binder + system
    "Binder:*", "binder:*", "android.bg", "android.ui", "android.fg",
    "android.display", "android.anim*", "TracingMuxer", "queued-work-loo", "process reaper", "Metrics*", "Jit*",
    "SharedPreferenc", "BG Thread*", "Instrumentation",
    "TrafficStats", "memory_tracker", "InputDispatcher", "InputReader",
    // graphics
    "RenderThread", "hwuiTask*", "SurfaceSyncGrou", "GPUcompletion",
    "mali-*", "magnifier*", "HWC release", "VizCompositorTh*",
    // media
    "C2*", "NDK MediaCodec*", "CodecLooper", "ACodec*", "AudioTrack",
    // java.util.concurrent / kotlin / okhttp
    "pool-*-thread-*", "AsyncTask #*", "Thread-*", "kotlinx.corouti*",
    "DefaultDispatch*", "OkHttp*", "Okio Watchdog", "RxCachedThreadS*",
    "RxComputationT*", "RxIoScheduler*", "arc_*",
    // play services / firebase, present in most real apps
    "GmsDynamite", "GoogleApiHandle", "Firebase*", "measurement*",
    "ScionFrontendAp*", "ConnectivityThr", "ConnectivityMan*", "NetworkService",
    // webview / chromium
    "Chrome_*", "Compositor*", "CrGpuMain", "CrRendererMain", "CookieMonster*",
    "ThreadPool*", "TaskScheduler*", "Network*", "Java*",
};
#define RL_THREAD_ALLOW_N ((int)(sizeof(kThreadAllow)/sizeof(kThreadAllow[0])))

/** glob with '*' allowed anywhere (iterative, no recursion, no allocation) */
static inline int rl_glob_match(const char* pat, const char* s) {
    const char* star = 0;
    const char* ss = s;
    while (*s) {
        if (*pat == '*') { star = pat++; ss = s; }
        else if (*pat == *s) { pat++; s++; }
        else if (star) { pat = star + 1; s = ++ss; }
        else return 0;
    }
    while (*pat == '*') pat++;
    return *pat == 0;
}

/**
 * The kernel truncates comm to 15 bytes, and Android names the main thread
 * after the process - keeping the TAIL, so "id.nikko.rasplab.threadscan"
 * shows up as "plab.threadscan". ART's own worker threads do the same.
 */
static inline int rl_comm_is_procname(const char* comm, const char* procname) {
    if (!procname || !procname[0] || !comm[0]) return 0;
    size_t cl = rl_strlen(comm), pl = rl_strlen(procname);
    if (cl > pl) return 0;
    if (rl_strcmp(comm, procname) == 0) return 1;              // short package name
    if (rl_strcmp(procname + (pl - cl), comm) == 0) return 1;  // truncated tail
    if (rl_strncmp(comm, procname, cl) == 0) return 1;         // truncated head
    return 0;
}

static inline int rl_comm_allowed(const char* comm, const char* procname) {
    if (!comm[0]) return 1;
    if (rl_comm_is_procname(comm, procname)) return 1;
    for (int i = 0; i < RL_THREAD_ALLOW_N; i++) if (rl_glob_match(kThreadAllow[i], comm)) return 1;
    return 0;
}

// --- thread snapshot -------------------------------------------------------
#define RL_MAX_TIDS 512
typedef struct {
    int n;
    int tids[RL_MAX_TIDS];
} rl_tid_set;

static void rl_collect_tid(const char* tid, void* user) {
    rl_tid_set* s = (rl_tid_set*)user;
    if (s->n < RL_MAX_TIDS) s->tids[s->n++] = rl_atoi(tid);
}

static inline int rl_snapshot_tids(rl_tid_set* s) {
    s->n = 0;
    return rl_each_task(rl_collect_tid, s);
}

/** Captured by the .init_array constructor, i.e. before any Java code runs. */
extern rl_tid_set g_rl_baseline_tids;
extern int        g_rl_baseline_count;
extern char       g_rl_procname[64];

static inline void rl_thread_baseline_capture(void) {
    g_rl_baseline_count = rl_snapshot_tids(&g_rl_baseline_tids);
    char cmd[256];
    long n = rl_slurp("/proc/self/cmdline", cmd, sizeof(cmd));
    if (n > 0) {
        // basename after the last '.' of e.g. id.nikko.rasplab.svcguard
        int i = 0;
        while (cmd[i] && i < 63) { g_rl_procname[i] = cmd[i]; i++; }
        g_rl_procname[i] = 0;
    }
}

// ---------------------------------------------------------------------------
// probes
// ---------------------------------------------------------------------------
static inline void det_thread_names(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.task.comm", "known instrumentation thread names", bit, gating);
    rl_sb b = rl_detail(p);
    rl_tid_set s; rl_snapshot_tids(&s);
    char comm[64];
    int hit = 0, firda = 0;
    for (int i = 0; i < s.n && !hit; i++) {
        char tid[16]; rl_sb tb; rl_sb_init(&tb, tid, sizeof(tid)); rl_sb_u(&tb, (uint64_t)s.tids[i]);
        if (!rl_task_comm(tid, comm, sizeof(comm))) continue;
        int k = rl_comm_is_known_bad(comm);
        if (k) {
            hit = 1; firda = (k == 2);
            rl_sb_s(&b, "tid "); rl_sb_u(&b, (uint64_t)s.tids[i]);
            rl_sb_s(&b, " comm='"); rl_sb_s(&b, comm); rl_sb_c(&b, '\'');
            rl_sb_s(&b, firda ? " [firda rename-map hit]" : " [upstream frida]");
        }
    }
    if (!hit) { rl_sb_s(&b, "threads="); rl_sb_u(&b, (uint64_t)s.n); rl_sb_s(&b, ", 20 known names checked, none present"); }
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

static inline void det_thread_growth(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.task.growth", "thread count vs .init_array baseline", bit, gating);
    rl_sb b = rl_detail(p);
    rl_tid_set s; rl_snapshot_tids(&s);
    // the app legitimately starts its own threads after init; what we care about is
    // how many tids exist now that were NOT in the baseline AND are not allowlisted.
    int unknown = 0, newish = 0;
    char comm[64], first[64];
    first[0] = 0;
    for (int i = 0; i < s.n; i++) {
        int seen = 0;
        for (int j = 0; j < g_rl_baseline_tids.n; j++) if (g_rl_baseline_tids.tids[j] == s.tids[i]) { seen = 1; break; }
        if (seen) continue;
        newish++;
        char tid[16]; rl_sb tb; rl_sb_init(&tb, tid, sizeof(tid)); rl_sb_u(&tb, (uint64_t)s.tids[i]);
        if (!rl_task_comm(tid, comm, sizeof(comm))) continue;
        if (!rl_comm_allowed(comm, g_rl_procname)) {
            unknown++;
            if (!first[0]) { int k = 0; while (comm[k] && k < 63) { first[k] = comm[k]; k++; } first[k] = 0; }
        }
    }
    rl_sb_s(&b, "baseline="); rl_sb_u(&b, (uint64_t)g_rl_baseline_count);
    rl_sb_s(&b, " now="); rl_sb_u(&b, (uint64_t)s.n);
    rl_sb_s(&b, " new="); rl_sb_u(&b, (uint64_t)newish);
    rl_sb_s(&b, " off-allowlist="); rl_sb_u(&b, (uint64_t)unknown);
    if (first[0]) { rl_sb_s(&b, " first='"); rl_sb_s(&b, first); rl_sb_c(&b, '\''); }
    rl_end(r, p, unknown > 0 ? RL_DETECTED : RL_CLEAN);
}

/**
 * Every thread in the process must have a name from the Android vocabulary.
 * This is the gen-3 check and it is the one that survives a full rename pass,
 * because the attacker now has to collide with a name that is already taken.
 */
/**
 * Every thread name must come from the Android vocabulary.
 *
 * Sampled TWICE, 60ms apart, and only names present in both samples count.
 * Android spawns short-lived workers ("Metrics Backgro", mali utility
 * threads) that appear for a few milliseconds; without debouncing they make
 * this probe flap, and a detector that cries wolf once an hour is a detector
 * the product team turns off. frida's threads live for the whole session, so
 * debouncing costs nothing against the thing we actually care about.
 */
#define RL_SUSPECT_MAX 16
typedef struct { char name[RL_SUSPECT_MAX][32]; int n; int total; } rl_suspects;

static inline void rl_sample_suspects(rl_suspects* out) {
    rl_memset(out, 0, sizeof(*out));
    rl_tid_set s; rl_snapshot_tids(&s);
    out->total = s.n;
    char comm[64];
    for (int i = 0; i < s.n; i++) {
        char tid[16]; rl_sb tb; rl_sb_init(&tb, tid, sizeof(tid)); rl_sb_u(&tb, (uint64_t)s.tids[i]);
        if (!rl_task_comm(tid, comm, sizeof(comm))) continue;
        if (rl_comm_allowed(comm, g_rl_procname)) continue;
        if (out->n >= RL_SUSPECT_MAX) break;
        int k = 0; while (comm[k] && k < 31) { out->name[out->n][k] = comm[k]; k++; }
        out->name[out->n][k] = 0;
        out->n++;
    }
}

static inline void det_thread_allowlist(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.task.allow", "every thread name against the Android allowlist", bit, gating);
    rl_sb b = rl_detail(p);

    rl_suspects a, c;
    rl_sample_suspects(&a);
    if (a.n == 0) {
        rl_sb_s(&b, "| off-allowlist=0/"); rl_sb_u(&b, (uint64_t)a.total);
        rl_end(r, p, RL_CLEAN);
        return;
    }
    rl_sleep_ms(60);
    rl_sample_suspects(&c);

    int persistent = 0, shown = 0;
    for (int i = 0; i < a.n; i++) {
        int again = 0;
        for (int j = 0; j < c.n; j++) if (rl_strcmp(a.name[i], c.name[j]) == 0) { again = 1; break; }
        if (!again) continue;
        persistent++;
        if (shown < 8) { shown++; rl_sb_c(&b, '\''); rl_sb_s(&b, a.name[i]); rl_sb_s(&b, "' "); }
    }
    rl_sb_s(&b, "| off-allowlist="); rl_sb_u(&b, (uint64_t)persistent);
    rl_sb_c(&b, '/'); rl_sb_u(&b, (uint64_t)c.total);
    if (a.n != persistent) {
        rl_sb_s(&b, " ("); rl_sb_u(&b, (uint64_t)(a.n - persistent));
        rl_sb_s(&b, " transient, ignored)");
    }
    rl_end(r, p, persistent > 0 ? RL_DETECTED : RL_CLEAN);
}
#endif // DET_THREAD_H
