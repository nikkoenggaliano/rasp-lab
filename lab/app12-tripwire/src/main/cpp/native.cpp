// APP 12 - Tripwire. Detection is not the product; the RESPONSE is.
//
// Apps 01-11 all end the same way: a row turns red. That is a lab convenience
// and it is also, unfortunately, what a lot of shipping RASP does - detect,
// report to a backend, and keep running. An attacker gets unlimited attempts
// and full visibility into which check fired.
//
// This app answers differently. Each detector owns a DIFFERENT kill vector, so
// an agent cannot neutralise the response with one hook: blocking exit_group
// leaves tgkill, blocking both leaves abort, and two of the vectors do not
// kill anything at the moment they fire.
//
// It ships disarmed. Read the screen, see which vector each detector would
// pull, then press ARM.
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

static const char kSelf[] = "libtripwire.so";
static const char kTag[]  = "RASPLAB";

enum {
    B_ANONEXEC = 0, B_THREAD = 1, B_SIG = 2, B_PORT = 3,
    B_DIVERGE  = 4, B_PROLOG = 5, B_SELFSEG = 6,
};

static volatile int g_armed = 0;

/** Which wire each detector is tied to. The variety is the point. */
typedef struct { int bit; int vector; const char* probe; } rl_wire;
static const rl_wire kWires[] = {
    { B_ANONEXEC, RL_KILL_SIGKILL,        "svc.maps.anonexec" },
    { B_THREAD,   RL_KILL_EXIT_GROUP,     "svc.task.allow"    },
    { B_SIG,      RL_KILL_ABORT,          "svc.mem.sig"       },
    { B_PORT,     RL_KILL_BRK,            "svc.port.fp"       },
    { B_DIVERGE,  RL_KILL_NULLDEREF,      "svc.diverge.exist" },
    { B_PROLOG,   RL_KILL_TEXT_PROT_NONE, "svc.hook.prologue" },
    { B_SELFSEG,  RL_KILL_STACK_SMASH,    "int.self.seg"      },
};
#define RL_WIRE_N ((int)(sizeof(kWires)/sizeof(kWires[0])))

static void detect(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_anonexec(rep,     B_ANONEXEC, 1);
    det_thread_allowlist(rep,  B_THREAD,   1);
    det_mem_signature(rep,     B_SIG,      1);
    det_port_fingerprint(rep,  B_PORT,     1);
    det_svc_diverge_exist(rep, B_DIVERGE,  1);
    det_svc_libc_prologue(rep, B_PROLOG,   1);
    det_int_self_segment(rep, kSelf, B_SELFSEG, 1);
}

/** Append one row per wire so the mapping is visible before you arm it. */
static void wiring(rl_report* rep) {
    for (int i = 0; i < RL_WIRE_N; i++) {
        const rl_wire* w = &kWires[i];
        int fired = (rep->evidence & (1ULL << w->bit)) != 0;
        rl_probe* p = rl_begin(rep, "wire", "wire", -1, 0);
        p->id = w->probe;
        p->name = rl_kill_name(w->vector);
        rl_sb b = rl_detail(p);
        if (fired && g_armed)      rl_sb_s(&b, "PULLING NOW -> ");
        else if (fired)            rl_sb_s(&b, "detector fired, but DISARMED -> would fire ");
        else                       rl_sb_s(&b, "idle -> ");
        rl_sb_s(&b, rl_kill_name(w->vector));
        rl_sb_s(&b, " | "); rl_sb_s(&b, rl_kill_forensics(w->vector));
        rl_end(rep, p, (fired && g_armed) ? RL_DETECTED : RL_INFO);
    }
}

/**
 * Pull every wire whose detector fired.
 *
 * Note the ordering: the two vectors that do NOT kill immediately
 * (TEXT_PROT_NONE and FPTR) are applied first, so that even if an agent
 * blocks the loud ones the process is already poisoned.
 */
static void pull_wires(const rl_report* rep) {
    if (!g_armed) return;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < RL_WIRE_N; i++) {
            const rl_wire* w = &kWires[i];
            if (!(rep->evidence & (1ULL << w->bit))) continue;
            int deferred = (w->vector == RL_KILL_TEXT_PROT_NONE || w->vector == RL_KILL_FPTR);
            if ((pass == 0) != deferred) continue;
            rl_log_reaction(kTag, w->probe, w->vector);
            rl_execute_kill(w->vector);
        }
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_tripwire_Native_scan(JNIEnv* env, jclass) {
    rl_react_init();
    rl_report rep;
    detect(&rep);
    wiring(&rep);
    jstring out = rl_report_to_jstring(env, &rep);
    // the string is built BEFORE the wires are pulled, so an armed app that
    // dies here still had a report - it just never reaches the screen
    pull_wires(&rep);
    return out;
}

extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_tripwire_Native_arm(JNIEnv*, jclass, jint on) {
    g_armed = on ? 1 : 0;
    __android_log_write(ANDROID_LOG_INFO, kTag,
                        g_armed ? "TRIPWIRE ARMED - the next dirty scan kills the process"
                                : "TRIPWIRE DISARMED");
    return g_armed;
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_tripwire_Native_flag(JNIEnv* env, jclass) {
    rl_report rep;
    detect(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
