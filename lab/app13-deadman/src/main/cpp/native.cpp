// APP 13 - Deadman. The executioner is in another process.
//
// Every reaction in app 12 happens inside the process under attack, which
// means every one of them is reachable: hook exit_group, hook tgkill, catch
// SIGABRT, patch the brk. Given time, an agent wins.
//
// This app moves the response out. :reaper holds a nonce; :main must answer it
// every ~700ms with SHA256(secret ‖ nonce ‖ LE64(gate)). The reaper only ever
// accepts the answer for gate == 0. Anything else - a wrong gate, a stale
// beat, a frozen process, a missing beat - and the reaper calls
//
//     kill(main_pid, SIGKILL)
//
// SIGKILL from another pid cannot be caught, blocked or ignored. There is no
// handler to install, no libc entry point to hook, and no instruction in :main
// to patch. To survive you must either keep gate == 0 honestly, or be inside
// :reaper as well.
//
// And it is mutual: :main watches for :reaper disappearing and exits if it
// does, so killing the executioner does not buy a free run either.
#include <jni.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_sha256.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "rl_react.h"
#include "det_maps.h"
#include "det_thread.h"
#include "det_port.h"
#include "det_svc.h"
#include "det_integrity.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()
RL_DEFINE_REACT_GLOBALS()

static const char kSelf[] = "libdeadman.so";
static const char kTag[]  = "RASPLAB";

enum { B_ANONEXEC = 0, B_THREAD = 1, B_SIG = 2, B_PORT = 3, B_DIVERGE = 4, B_SELFSEG = 5 };

/* Shared between the two processes because both map this library. A real
 * product would derive this per-launch and pass it over a socketpair the
 * attacker cannot read; the lab keeps it simple and says so. */
static const uint8_t kBeatSecret[16] = {
    0x9f,0x2c,0x41,0xd8,0x6b,0x07,0xa3,0x55,0x1e,0xc4,0x30,0x88,0x72,0xfd,0x5a,0x16
};

static char g_dir[192] = {0};
static int  g_miss = 0;
static uint64_t g_last_nonce = 0;
static uint64_t g_prev_nonce = 0;

static void path_of(char* out, size_t cap, const char* leaf) {
    rl_sb b; rl_sb_init(&b, out, cap);
    rl_sb_s(&b, g_dir); rl_sb_c(&b, '/'); rl_sb_s(&b, leaf);
}

static long write_file(const char* path, const void* data, size_t n) {
    int fd = (int)rl_sys4(RL_NR_openat, RL_AT_FDCWD, path,
                          RL_O_WRONLY | 0100 /*O_CREAT*/ | 01000 /*O_TRUNC*/ | RL_O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    long w = rl_write(fd, data, n);
    rl_close(fd);
    return w;
}

static long read_file(const char* path, void* data, size_t n) {
    int fd = rl_open(path, RL_O_RDONLY);
    if (fd < 0) return -1;
    long r = rl_read(fd, data, n);
    rl_close(fd);
    return r;
}

/** mac = SHA256(secret ‖ nonce ‖ LE64(gate)) */
static void beat_mac(uint64_t nonce, uint64_t gate, uint8_t out[32]) {
    rl_sha256 s; rl_sha256_init(&s);
    rl_sha256_update(&s, kBeatSecret, sizeof(kBeatSecret));
    uint8_t n[8], g[8];
    for (int i = 0; i < 8; i++) { n[i] = (uint8_t)(nonce >> (8*i)); g[i] = (uint8_t)(gate >> (8*i)); }
    rl_sha256_update(&s, n, 8);
    rl_sha256_update(&s, g, 8);
    rl_sha256_final(&s, out);
}

// ---------------------------------------------------------------------------
// detectors
//
// Two cadences, because a heartbeat cannot afford a full scan.
//
//   CHEAP  (~1ms)  runs on every beat: maps shape, thread allowlist, own .text.
//   FULL   (~1.4s) runs on the UI cadence: adds the memory signature sweep,
//                  the port fingerprint and the libc divergence check.
//
// Anything the full scan finds is LATCHED, so a slow detector still poisons
// every subsequent heartbeat. Without the split the beat took 1.4s, the reaper
// rotated its nonce every 0.7s, and a perfectly healthy app was executed every
// few seconds - the first version of this app did exactly that.
// ---------------------------------------------------------------------------
static volatile uint64_t g_latched_gate = 0;

static void detect_cheap(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_anonexec(rep,    B_ANONEXEC, 1);
    det_thread_allowlist(rep, B_THREAD,   1);
    det_int_self_segment(rep, kSelf, B_SELFSEG, 1);
    rep->gate     |= g_latched_gate;
    rep->evidence |= g_latched_gate;
}

static void detect(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_anonexec(rep,     B_ANONEXEC, 1);
    det_thread_allowlist(rep,  B_THREAD,   1);
    det_mem_signature(rep,     B_SIG,      1);
    det_port_fingerprint(rep,  B_PORT,     1);
    det_svc_diverge_exist(rep, B_DIVERGE,  1);
    det_int_self_segment(rep, kSelf, B_SELFSEG, 1);
    g_latched_gate |= rep->gate;      // slow findings poison every later beat
    rep->gate     |= g_latched_gate;
    rep->evidence |= g_latched_gate;
}

// ---------------------------------------------------------------------------
// :main side
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT void JNICALL
Java_id_nikko_rasplab_deadman_Native_setDir(JNIEnv* env, jclass, jstring dir) {
    const char* s = env->GetStringUTFChars(dir, nullptr);
    if (s) {
        rl_sb b; rl_sb_init(&b, g_dir, sizeof(g_dir)); rl_sb_s(&b, s);
        env->ReleaseStringUTFChars(dir, s);
    }
}

/** Answer the reaper's current challenge with the CURRENT evidence bitmap. */
extern "C" JNIEXPORT jlong JNICALL
Java_id_nikko_rasplab_deadman_Native_beat(JNIEnv*, jclass) {
    if (!g_dir[0]) return -1;
    char np[256], bp[256];
    path_of(np, sizeof(np), "dm.nonce");
    path_of(bp, sizeof(bp), "dm.beat");

    uint64_t nonce = 0;
    if (read_file(np, &nonce, 8) != 8) return -2;

    rl_report rep; detect_cheap(&rep);

    uint8_t buf[40];
    for (int i = 0; i < 8; i++) buf[i] = (uint8_t)(nonce >> (8*i));
    beat_mac(nonce, rep.gate, buf + 8);
    write_file(bp, buf, sizeof(buf));
    return (jlong)rep.gate;
}

/**
 * If the executioner is gone, leave. Mutual deadman.
 *
 * Liveness is probed with kill(pid, 0) - signal 0 sends nothing, it just asks
 * the kernel "does this process exist and may I signal it". That matters here:
 * hidepid stops an app uid from reading /proc/<other>/cmdline even for its own
 * sibling process, so the obvious procfs check reports the reaper dead while
 * it is happily running, and :main exits for no reason. The first version of
 * this app did exactly that and took about eight seconds to kill itself.
 *
 * Two consecutive failures before acting, so a transient ESRCH during
 * service restart does not count.
 */
static int g_reaper_misses = 0;

extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_deadman_Native_watchReaper(JNIEnv*, jclass, jint reaperPid) {
    if (reaperPid <= 0) return 0;
    long rc = rl_sys2(RL_NR_kill, reaperPid, 0);   /* signal 0 = existence probe */
    if (rc == 0) { g_reaper_misses = 0; return 1; }
    if (++g_reaper_misses < 2) return 0;
    __android_log_write(ANDROID_LOG_INFO, kTag,
        "REACTION vector=exit_group(0) via svc trigger=reaper-process-gone "
        "| forensics: clean exit, exit code 0, nothing in logcat, no tombstone");
    rl_sys1(RL_NR_exit_group, 0);
    return 0;
}

// ---------------------------------------------------------------------------
// :reaper side
// ---------------------------------------------------------------------------
/**
 * One tick: verify the previous answer, then post a fresh challenge.
 * Returns misses; kills the target when it runs out of patience.
 */
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_deadman_Native_reap(JNIEnv* env, jclass, jint targetPid, jint maxMiss) {
    char np[256], bp[256];
    path_of(np, sizeof(np), "dm.nonce");
    path_of(bp, sizeof(bp), "dm.beat");

    char msg[256];
    rl_sb m; rl_sb_init(&m, msg, sizeof(msg));

    if (g_last_nonce) {
        uint8_t got[40], want[32];
        int ok = 0;
        uint64_t echoed = 0;
        if (read_file(bp, got, sizeof(got)) == (long)sizeof(got)) {
            for (int i = 0; i < 8; i++) echoed |= ((uint64_t)got[i]) << (8*i);
            /*
             * Accept the current OR the previous nonce.
             *
             * The two processes are not synchronised: :main reads the
             * challenge on its own timer, so it can legitimately still be
             * answering the previous one when a tick lands. Without this
             * window the reaper kills a perfectly healthy app every few
             * seconds - which is exactly the kind of false positive that
             * gets a RASP's kill switch turned off in production.
             *
             * One tick of slack. Not two.
             */
            if (echoed == g_last_nonce || (g_prev_nonce && echoed == g_prev_nonce)) {
                beat_mac(echoed, 0 /* the ONLY gate we accept */, want);
                ok = (rl_memcmp(got + 8, want, 32) == 0);
            }
        }
        if (ok) {
            g_miss = 0;
            rl_sb_s(&m, "beat ok (gate=0 proven) misses=0");
        } else {
            g_miss++;
            int fresh = (echoed == g_last_nonce) || (g_prev_nonce && echoed == g_prev_nonce);
            rl_sb_s(&m, "BAD BEAT misses="); rl_sb_u(&m, (uint64_t)g_miss);
            rl_sb_s(&m, "/"); rl_sb_u(&m, (uint64_t)maxMiss);
            rl_sb_s(&m, fresh ? " (nonce fresh, mac wrong -> gate != 0)"
                              : " (no fresh beat -> frozen, hooked or gone)");
            rl_sb_s(&m, " echoed=0x"); rl_sb_x(&m, echoed, 16);
            if (g_miss >= maxMiss && targetPid > 0) {
                (void)fresh;
                char k[200];
                rl_sb kb; rl_sb_init(&kb, k, sizeof(k));
                rl_sb_s(&kb, "REACTION vector=kill(main, SIGKILL) from :reaper trigger=");
                rl_sb_s(&kb, fresh ? "gate!=0" : "heartbeat-lost");
                rl_sb_s(&kb, " target_pid="); rl_sb_u(&kb, (uint64_t)targetPid);
                rl_sb_s(&kb, " | forensics: SIGKILL from another pid - uncatchable, "
                             "unblockable, no handler, nothing in :main to hook");
                __android_log_write(ANDROID_LOG_INFO, kTag, k);
                rl_sys2(RL_NR_kill, targetPid, 9 /*SIGKILL*/);
                rl_sb_s(&m, " -> SIGKILL SENT");
                g_miss = 0;
            }
        }
    } else {
        rl_sb_s(&m, "first tick, posting challenge");
    }

    // fresh challenge
    uint64_t nonce = 0;
    if (rl_sys3(RL_NR_getrandom, &nonce, 8, 0) != 8) nonce = rl_mono_ns();
    if (!nonce) nonce = 1;
    g_prev_nonce = g_last_nonce;
    g_last_nonce = nonce;
    write_file(np, &nonce, 8);
    rl_sb_s(&m, " | nonce=0x"); rl_sb_x(&m, nonce, 16);
    return env->NewStringUTF(msg);
}

// ---------------------------------------------------------------------------
// UI
// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_deadman_Native_scan(JNIEnv* env, jclass, jint reaperPid, jint misses) {
    rl_report rep; detect(&rep);
    {
        rl_probe* p = rl_begin(&rep, "dm.contract", "heartbeat contract with :reaper", -1, 0);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, "reaper pid="); rl_sb_i(&b, reaperPid);
        rl_sb_s(&b, " | answer = SHA256(secret | nonce | LE64(gate)); the reaper only "
                    "accepts the answer for gate=0");
        rl_end(&rep, p, reaperPid > 0 ? RL_INFO : RL_ERROR);
    }
    {
        rl_probe* p = rl_begin(&rep, "dm.gate", "what the next heartbeat will prove", -1, 0);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, "gate=0x"); rl_sb_x(&b, rep.gate, 16);
        rl_sb_s(&b, " latched=0x"); rl_sb_x(&b, g_latched_gate, 16);
        rl_sb_s(&b, rep.gate == 0 ? " - the mac will verify, the reaper stays its hand"
                                  : " - the mac will NOT verify; SIGKILL follows in ~2s");
        rl_end(&rep, p, rep.gate == 0 ? RL_CLEAN : RL_DETECTED);
    }
    return rl_report_to_jstring(env, &rep);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_deadman_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; detect(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
