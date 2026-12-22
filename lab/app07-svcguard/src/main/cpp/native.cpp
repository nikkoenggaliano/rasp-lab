// APP 07 - SvcGuard.
//
// Asks the kernel directly and compares the answer with what libc claims.
// This is the only module in the lab that detects hooking WITHOUT a signature
// for the hooker.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_svc.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

enum {
    B_EXIST   = 0,   // libc open() disagrees with svc openat()
    B_CONTENT = 1,   // libc read() of maps disagrees with svc read()
    B_PROLOG  = 2,   // libc prologue in memory != on disk
    B_SELF    = 3,   // our own svc instruction was altered
    B_TIMING  = 4,   // libc path is suspiciously expensive
};

static void libc_info(rl_report* rep) {
    rl_probe* p = rl_begin(rep, "svc.libc.map", "libc module + manually resolved symbols", -1, 0);
    rl_sb b = rl_detail(p);
    rl_libc L; rl_libc_resolve(&L);
    if (!L.ok) { rl_sb_s(&b, "libc not resolvable"); rl_end(rep, p, RL_ERROR); return; }
    rl_sb_s(&b, L.path);
    rl_sb_s(&b, " @0x"); rl_sb_x(&b, L.base, 0);
    rl_sb_s(&b, " | open=0x"); rl_sb_x(&b, L.f_open, 0);
    rl_sb_s(&b, " read=0x"); rl_sb_x(&b, L.f_read, 0);
    rl_sb_s(&b, " connect=0x"); rl_sb_x(&b, L.f_connect, 0);
    rl_sb_s(&b, " (resolved from .dynamic, never dlsym)");
    rl_end(rep, p, RL_INFO);
}

static void run(rl_report* rep) {
    rl_rep_init(rep);
    libc_info(rep);
    det_svc_selfcode(rep,        B_SELF,    1);
    det_svc_diverge_exist(rep,   B_EXIST,   1);
    det_svc_diverge_content(rep, B_CONTENT, 1);
    det_svc_libc_prologue(rep,   B_PROLOG,  1);
    det_svc_timing(rep,          B_TIMING,  1);
    det_svc_seccomp(rep);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_svcguard_Native_scan(JNIEnv* env, jclass) {
    rl_report rep; run(&rep); return rl_report_to_jstring(env, &rep);
}
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_svcguard_Native_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
