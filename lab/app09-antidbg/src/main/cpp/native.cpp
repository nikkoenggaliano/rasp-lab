// APP 09 - AntiDbg. Deny the attach, then notice if the denial was removed.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_debug.h"
#include "det_art.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

enum {
    B_TRACER = 0,   // somebody is tracing us
    B_GUARD  = 1,   // our own guard no longer holds the tracer slot
    B_FD     = 2,   // an instrumentation fd is open
    B_PROC   = 3,   // an instrumentation daemon is visible
    B_TIMING = 4,   // the instruction stream got expensive
};

static int g_armed = 0;

static void guard_info(rl_report* rep) {
    rl_probe* p = rl_begin(rep, "dbg.arm", "ptrace guard arming", -1, 0);
    rl_sb b = rl_detail(p);
    if (!g_armed) {
        int pid = rl_arm_ptrace_guard();
        g_armed = 1;
        rl_sb_s(&b, "forked guard, pid="); rl_sb_i(&b, pid);
        rl_sb_s(&b, " (PTRACE_SEIZE: attaches without stopping us)");
    } else {
        rl_sb_s(&b, "guard already armed, pid="); rl_sb_i(&b, g_rl_guard_pid);
    }
    rl_end(rep, p, RL_INFO);
}

static void run(rl_report* rep) {
    rl_rep_init(rep);
    guard_info(rep);
    det_dbg_guard(rep,     B_GUARD,  1);
    det_dbg_tracerpid(rep, B_TRACER, 0);   // the guard IS a tracer, so informational
    det_dbg_dumpable(rep);
    det_dbg_state(rep);
    det_dbg_fdscan(rep,    B_FD,     1);
    det_dbg_procscan(rep,  B_PROC,   1);
    det_dbg_timing(rep,    B_TIMING, 1);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_antidbg_Native_scan(JNIEnv* env, jclass) {
    rl_report rep; run(&rep); return rl_report_to_jstring(env, &rep);
}
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_antidbg_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
