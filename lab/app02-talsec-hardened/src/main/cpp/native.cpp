// APP 02 - freeRASP + Guard.
//
// App 01 shows what the free SDK detects. This one answers the next question:
// what does a paid RASP add? Not better detectors - the same detectors, plus
// a second, independent opinion that is expensive to silence at the same time
// as the first.
//
// Three additions over app 01:
//   1. WATCH THE WATCHER. libsecurity.so is prologue-diffed against the copy
//      inside the APK, and its presence in the address space is asserted.
//      Neutralising freeRASP by patching or unloading it is itself a finding.
//   2. CROSS-CHECK. The guard runs its own detectors. If the SDK reports a
//      clean device while the guard is looking at an injected agent, the SDK's
//      delivery path has been cut - which is a louder signal than either
//      detector alone.
//   3. GATE NATIVELY. The flag key comes from the guard's evidence bitmap, so
//      forging the Java callbacks changes what the screen says and nothing else.
#include <jni.h>
#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_maps.h"
#include "det_thread.h"
#include "det_port.h"
#include "det_integrity.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

enum {
    B_SDK_GONE   = 0,   // freeRASP's native libs are not where they should be
    B_SDK_PATCH  = 1,   // freeRASP's native libs were modified in memory
    B_LISTENER   = 2,   // the ThreatListener is no longer registered
    B_X_MAPS     = 3,   // guard found an injected image
    B_X_THREAD   = 4,   // guard found an off-allowlist thread
    B_X_PORT     = 5,   // guard found the frida control port
    B_INCONSIST  = 6,   // guard sees instrumentation, the SDK reports clean
};

/** freeRASP 16.x ships these. If they are missing, the SDK is not running. */
static void det_sdk_present(rl_report* r) {
    rl_probe* p = rl_begin(r, "guard.sdk.mapped", "freeRASP native libraries are mapped", B_SDK_GONE, 1);
    rl_sb b = rl_detail(p);
    static const char* kLibs[] = { "libsecurity.so", "libclib.so" };
    int found = 0;
    for (unsigned i = 0; i < sizeof(kLibs) / sizeof(kLibs[0]); i++) {
        rl_module m;
        if (rl_find_module(kLibs[i], &m)) {
            found++;
            rl_sb_s(&b, kLibs[i]); rl_sb_s(&b, "@0x"); rl_sb_x(&b, m.base, 0);
            rl_sb_s(&b, " ("); rl_sb_u(&b, (m.end - m.base) / 1024); rl_sb_s(&b, "KiB) ");
        } else {
            rl_sb_s(&b, kLibs[i]); rl_sb_s(&b, "=MISSING ");
        }
    }
    rl_end(r, p, found < 2 ? RL_DETECTED : RL_CLEAN);
}

static void det_sdk_integrity(rl_report* r) {
    det_int_module(r, "guard.sdk.integrity", "libsecurity.so exports vs the copy in the APK",
                   "libsecurity.so", 4096, B_SDK_PATCH, 1);
}

static void run(rl_report* rep, int sdk_threats, int listener_registered) {
    rl_rep_init(rep);

    // --- 1. watch the watcher -------------------------------------------
    det_sdk_present(rep);
    det_sdk_integrity(rep);
    {
        rl_probe* p = rl_begin(rep, "guard.listener", "ThreatListener still registered", B_LISTENER, 1);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, listener_registered ? "registered" : "NOT registered - freeRASP has nowhere to report");
        rl_end(rep, p, listener_registered ? RL_CLEAN : RL_DETECTED);
    }

    // --- 2. independent opinion ------------------------------------------
    det_maps_anonexec(rep,     B_X_MAPS,   1);
    det_thread_allowlist(rep,  B_X_THREAD, 1);
    det_port_fingerprint(rep,  B_X_PORT,   1);

    // --- 3. do the two opinions agree? -----------------------------------
    {
        int guard_dirty = (rep->evidence & ((1ULL << B_X_MAPS) | (1ULL << B_X_THREAD) | (1ULL << B_X_PORT))) != 0;
        rl_probe* p = rl_begin(rep, "guard.consistency", "guard verdict vs freeRASP verdict", B_INCONSIST, 1);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, "freeRASP callbacks fired="); rl_sb_i(&b, sdk_threats);
        rl_sb_s(&b, " | guard evidence=0x"); rl_sb_x(&b, rep->evidence, 4);
        int inconsistent = guard_dirty && sdk_threats == 0;
        if (inconsistent)
            rl_sb_s(&b, "  <-- the guard sees instrumentation and the SDK reports nothing: "
                        "freeRASP's delivery path has been cut");
        else if (guard_dirty)
            rl_sb_s(&b, " - both agree the process is instrumented");
        else
            rl_sb_s(&b, " - both agree the process is clean");
        rl_end(rep, p, inconsistent ? RL_DETECTED : RL_CLEAN);
    }
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_talsecplus_Native_scan(JNIEnv* env, jclass, jint sdkThreats, jboolean listener) {
    rl_report rep; run(&rep, (int)sdkThreats, listener ? 1 : 0);
    return rl_report_to_jstring(env, &rep);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_talsecplus_Native_flag(JNIEnv* env, jclass, jint sdkThreats, jboolean listener) {
    rl_report rep; run(&rep, (int)sdkThreats, listener ? 1 : 0);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
