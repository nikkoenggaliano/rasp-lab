// APP 06 - ThreadScan. Three generations of "who is running in here".
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_thread.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

enum { B_NAMES = 0, B_GROWTH = 1, B_ALLOW = 2 };

static void baseline_info(rl_report* rep) {
    rl_probe* p = rl_begin(rep, "svc.task.baseline", ".init_array baseline", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "captured "); rl_sb_u(&b, rl_ctor_age_ms());
    rl_sb_s(&b, "ms ago, before any Activity existed | threads then=");
    rl_sb_u(&b, (uint64_t)g_rl_baseline_count);
    rl_sb_s(&b, " | proc='"); rl_sb_s(&b, g_rl_procname); rl_sb_c(&b, '\'');
    rl_end(rep, p, RL_INFO);
}

static void run(rl_report* rep) {
    rl_rep_init(rep);
    baseline_info(rep);
    det_thread_names(rep,     B_NAMES,  1);
    det_thread_growth(rep,    B_GROWTH, 1);
    det_thread_allowlist(rep, B_ALLOW,  1);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_threadscan_Native_scan(JNIEnv* env, jclass) {
    rl_report rep; run(&rep); return rl_report_to_jstring(env, &rep);
}
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_threadscan_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
