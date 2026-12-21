// APP 14 - SlowBurn. Die later, somewhere else, for no apparent reason.
//
// App 12 kills at the moment of detection. That is honest and it is a gift to
// the attacker: the backtrace at the crash site names the check that fired, so
// one run tells them exactly what to go and disable.
//
// This app separates the two in both TIME and CODE:
//
//   t+0s      a detector fires. Nothing happens. The app carries on normally.
//   t+3..20s  a fuse burns down and a vector is APPLIED - and even then,
//             three of the four vectors do not crash anything yet.
//   later     the process dies inside ordinary code that did nothing wrong:
//             a string formatter, a UI callback, a function returning.
//
// An attacker watching the crash learns nothing about the detector. They have
// to find the ARMING, which happened seconds earlier, in a different thread,
// in a function that is no longer on any stack.
//
// Defensive caveat, stated plainly: this is hostile to your own crash
// reporting too. Every one of these looks like a memory-safety bug in
// production, and your users will file them as such.
#include <jni.h>
#include "rl_sys.h"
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

static const char kSelf[] = "libslowburn.so";
static const char kTag[]  = "RASPLAB";

enum { B_ANONEXEC = 0, B_THREAD = 1, B_SIG = 2, B_PORT = 3, B_DIVERGE = 4, B_SELFSEG = 5 };

static volatile int      g_armed      = 0;   // is the fuse mechanism enabled at all
static volatile uint64_t g_fuse_at_ns = 0;   // when it burns down
static volatile int      g_fuse_vec   = 0;   // which vector it will apply
static volatile uint64_t g_lit_at_ns  = 0;
static volatile int      g_applied    = 0;
static char              g_lit_by[64] = {0};

/* Only vectors that do NOT kill at the point of application. That is the
 * whole design: by the time the process dies, the fuse code is long gone. */
static const int kDisplacedVectors[] = {
    RL_KILL_TEXT_PROT_NONE,   // SIGSEGV in whatever runs next
    RL_KILL_FPTR,             // SIGSEGV when an unrelated callback fires
    RL_KILL_STACK_SMASH,      // __stack_chk_fail in a function that did nothing
};
#define RL_DISP_N ((int)(sizeof(kDisplacedVectors)/sizeof(kDisplacedVectors[0])))

static uint64_t rl_rand64(void) {
    uint64_t v = 0;
    if (rl_sys3(RL_NR_getrandom, &v, 8, 0) != 8) v = rl_mono_ns();
    return v;
}

// ---------------------------------------------------------------------------
// the corruptible callback
//
// Something the app legitimately calls on every scan, so RL_KILL_FPTR has
// somewhere innocent to land. The crash backtrace will name THIS, and this
// function has nothing to do with any detector.
// ---------------------------------------------------------------------------
typedef void (*rl_fmt_fn)(char* out, size_t cap);

RL_NOINLINE static void rl_format_uptime(char* out, size_t cap) {
    rl_sb b; rl_sb_init(&b, out, cap);
    rl_sb_s(&b, "process uptime ");
    rl_sb_u(&b, rl_ctor_age_ms() / 1000);
    rl_sb_s(&b, "s, scans served by the formatter callback");
}

static void call_formatter(char* out, size_t cap) {
    if (!g_rl_callback_slot) g_rl_callback_slot = (void*)(uintptr_t)&rl_format_uptime;
    ((rl_fmt_fn)(uintptr_t)g_rl_callback_slot)(out, cap);
}

// ---------------------------------------------------------------------------
static void detect(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_anonexec(rep,     B_ANONEXEC, 1);
    det_thread_allowlist(rep,  B_THREAD,   1);
    det_mem_signature(rep,     B_SIG,      1);
    det_port_fingerprint(rep,  B_PORT,     1);
    det_svc_diverge_exist(rep, B_DIVERGE,  1);
    det_int_self_segment(rep, kSelf, B_SELFSEG, 1);
}

/** Light the fuse. Deliberately does not react; it only schedules. */
static void light_fuse(const rl_report* rep) {
    if (!g_armed || g_fuse_at_ns || !rep->gate) return;
    uint64_t r = rl_rand64();
    uint64_t delay_ms = 3000 + (r % 17000);            // 3 .. 20 s
    g_fuse_vec   = kDisplacedVectors[(r >> 32) % RL_DISP_N];
    g_lit_at_ns  = rl_mono_ns();
    g_fuse_at_ns = g_lit_at_ns + delay_ms * 1000000ULL;

    // name the first gating probe that fired, for the write-up's benefit
    rl_sb nb; rl_sb_init(&nb, g_lit_by, sizeof(g_lit_by));
    for (int i = 0; i < rep->n; i++) {
        if (rep->p[i].verdict == RL_DETECTED && rep->p[i].gating) { rl_sb_s(&nb, rep->p[i].id); break; }
    }

    char line[300];
    rl_sb b; rl_sb_init(&b, line, sizeof(line));
    rl_sb_s(&b, "FUSE LIT by "); rl_sb_s(&b, g_lit_by);
    rl_sb_s(&b, " -> vector="); rl_sb_s(&b, rl_kill_name(g_fuse_vec));
    rl_sb_s(&b, " in "); rl_sb_u(&b, delay_ms); rl_sb_s(&b, "ms");
    rl_sb_s(&b, " | a real build logs NOTHING here - this line exists so the lab is learnable");
    __android_log_write(ANDROID_LOG_INFO, kTag, line);
}

/** Called on a timer. Applies the vector when the fuse burns down. */
extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_slowburn_Native_tick(JNIEnv*, jclass) {
    if (!g_fuse_at_ns || g_applied) return 0;
    if (rl_mono_ns() < g_fuse_at_ns) return 1;
    g_applied = 1;
    char line[260];
    rl_sb b; rl_sb_init(&b, line, sizeof(line));
    rl_sb_s(&b, "FUSE BURNED DOWN vector="); rl_sb_s(&b, rl_kill_name(g_fuse_vec));
    rl_sb_s(&b, " | nothing crashes here. "); rl_sb_s(&b, rl_kill_forensics(g_fuse_vec));
    __android_log_write(ANDROID_LOG_INFO, kTag, line);
    rl_execute_kill(g_fuse_vec);
    return 2;
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_slowburn_Native_scan(JNIEnv* env, jclass) {
    rl_react_init();
    rl_report rep;
    detect(&rep);
    light_fuse(&rep);

    // the innocent callback, called on every scan - this is where FPTR lands
    char up[160];
    call_formatter(up, sizeof(up));
    {
        rl_probe* p = rl_begin(&rep, "burn.callback", "formatter callback (an innocent bystander)", -1, 0);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, up);
        rl_sb_s(&b, " | slot=0x"); rl_sb_x(&b, (uint64_t)(uintptr_t)g_rl_callback_slot, 0);
        rl_end(&rep, p, RL_INFO);
    }
    {
        rl_probe* p = rl_begin(&rep, "burn.fuse", "fuse state", -1, 0);
        rl_sb b = rl_detail(p);
        if (!g_armed) {
            rl_sb_s(&b, "DISARMED - detectors fire, nothing is scheduled");
        } else if (!g_fuse_at_ns) {
            rl_sb_s(&b, "armed, unlit - no gating detector has fired yet");
        } else if (!g_applied) {
            uint64_t now = rl_mono_ns();
            uint64_t left = g_fuse_at_ns > now ? (g_fuse_at_ns - now) / 1000000ULL : 0;
            rl_sb_s(&b, "LIT by "); rl_sb_s(&b, g_lit_by);
            rl_sb_s(&b, " - "); rl_sb_u(&b, left); rl_sb_s(&b, "ms left, vector=");
            rl_sb_s(&b, rl_kill_name(g_fuse_vec));
        } else {
            rl_sb_s(&b, "BURNED - "); rl_sb_s(&b, rl_kill_name(g_fuse_vec));
            rl_sb_s(&b, " applied; the process now dies whenever the poisoned thing is next touched");
        }
        rl_end(&rep, p, g_fuse_at_ns ? RL_DETECTED : RL_INFO);
    }
    return rl_report_to_jstring(env, &rep);
}

extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_slowburn_Native_arm(JNIEnv*, jclass, jint on) {
    g_armed = on ? 1 : 0;
    if (!g_armed) { g_fuse_at_ns = 0; g_applied = 0; g_lit_by[0] = 0; }
    __android_log_write(ANDROID_LOG_INFO, kTag,
        g_armed ? "SLOWBURN ARMED - a detection now lights a 3-20s fuse"
                : "SLOWBURN DISARMED - fuse reset");
    return g_armed;
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_slowburn_Native_flag(JNIEnv* env, jclass) {
    rl_report rep;
    detect(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
