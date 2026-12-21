// APP 04 - PortProbe. Only one question: can we find the frida control channel
// on the network layer? Five escalating answers, all through raw svc.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_port.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

// evidence bits
enum {
    B_DEFAULT = 0,   // gen 1: connect() on 27042-27045
    B_DBUS    = 1,   // gen 2: legacy D-Bus SASL (frida <= 16)
    B_FP      = 2,   // gen 3: frida-17 HTTP/WS fingerprint on default ports
    B_LISTEN  = 3,   //        /proc/net/tcp (per-UID filtered on Android 10+)
    B_SWEEP   = 4,   // gen 4: full loopback sweep + fingerprint
    B_UNIX    = 5,   //        abstract unix sockets
};

static void run(rl_report* rep) {
    rl_rep_init(rep);
    det_port_default(rep,     B_DEFAULT, 1);
    det_port_dbus(rep,        B_DBUS,    0);   // rotted: informational, not gating
    det_port_fingerprint(rep, B_FP,      1);
    det_port_listeners(rep,   B_LISTEN,  1);
    det_port_sweep(rep,       B_SWEEP,   1, 1024, 65535);
    det_unix_sockets(rep,     B_UNIX,    1);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_portprobe_Native_scan(JNIEnv* env, jclass) {
    rl_report rep;
    run(&rep);
    return rl_report_to_jstring(env, &rep);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_portprobe_Native_flag(JNIEnv* env, jclass) {
    rl_report rep;
    run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
