// APP 08 - Integrity. Diff every exported function against the file it came from.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_integrity.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

static const char kSelf[] = "libintegrity.so";

enum { B_SELF = 0, B_LIBC = 1, B_LIBART = 2, B_GOT = 3, B_SEG = 4 };

static void run(rl_report* rep) {
    rl_rep_init(rep);
    det_int_texthash(rep, kSelf);
    det_int_self_segment(rep, kSelf, B_SEG, 1);
    det_int_self(rep,     kSelf, B_SELF,  1);
    det_int_got(rep,      kSelf, B_GOT,   1);
    det_int_libc(rep,            B_LIBC,  1);
    det_int_libart(rep,          B_LIBART,1);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_integrity_Native_scan(JNIEnv* env, jclass) {
    rl_report rep; run(&rep); return rl_report_to_jstring(env, &rep);
}
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_integrity_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
