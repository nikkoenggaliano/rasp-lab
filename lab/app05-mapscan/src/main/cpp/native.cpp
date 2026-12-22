// APP 05 - MapScan. The address space is the evidence.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_maps.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

enum { B_TOKEN = 0, B_ANONEXEC = 1, B_MEMFD = 2, B_ANONELF = 3, B_SIG = 4 };

static void run(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_token(rep,        B_TOKEN,    1);
    det_maps_anonexec(rep,     B_ANONEXEC, 1);
    det_maps_memfd(rep,        B_MEMFD,    1);
    det_maps_elf_in_anon(rep,  B_ANONELF,  1);
    det_mem_signature(rep,     B_SIG,      1);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_mapscan_Native_scan(JNIEnv* env, jclass) {
    rl_report rep; run(&rep); return rl_report_to_jstring(env, &rep);
}
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_mapscan_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
