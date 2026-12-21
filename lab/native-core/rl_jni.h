// rl_jni.h - the only bridge between the native detectors and Kotlin.
//
// One method, one string. Keeping the surface this small is deliberate: there
// is exactly one JNI function to hook, and hooking it gets you a *display*
// lie, not a flag - because the flag is derived from the evidence bitmap on
// the native side and handed back already decrypted or not at all.
#ifndef RL_JNI_H
#define RL_JNI_H
#include <jni.h>
#include "rl_probe.h"
#include "rl_proc.h"

#define RL_SERIAL_CAP (RL_MAX_PROBES * (RL_DETAIL_CAP + 160) + 256)

static inline jstring rl_report_to_jstring(JNIEnv* env, const rl_report* rep) {
    char* out = (char*)rl_alloc(RL_SERIAL_CAP);
    if (!out) return env->NewStringUTF("");
    rl_serialize(rep, out, RL_SERIAL_CAP);
    jstring s = env->NewStringUTF(out);
    rl_memset(out, 0, RL_SERIAL_CAP);
    rl_free(out, RL_SERIAL_CAP);
    return s;
}

/** Decrypt the flag with the gate value this scan produced. */
static inline jstring rl_flag_to_jstring(JNIEnv* env, const rl_report* rep,
                                         const uint8_t* salt, size_t saltlen,
                                         const uint8_t* ct, size_t ctlen,
                                         const uint8_t* tag8) {
    char out[256];
    int rc = rl_unlock(salt, saltlen, ct, ctlen, tag8, rep->gate, out, sizeof(out));
    if (rc == 0) {
        jstring s = env->NewStringUTF(out);
        rl_memset(out, 0, sizeof(out));
        return s;
    }
    char msg[160];
    rl_sb b; rl_sb_init(&b, msg, sizeof(msg));
    rl_sb_s(&b, "LOCKED \xc2\xb7 gate=0x");
    rl_sb_x(&b, rep->gate, 16);
    rl_sb_s(&b, " \xc2\xb7 key derivation produced the wrong plaintext");
    return env->NewStringUTF(msg);
}
#endif // RL_JNI_H
