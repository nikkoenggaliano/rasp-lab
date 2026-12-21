// native.cpp - APP 18, EarlyJNI.
//
// Section 9 reads ART's structures from both sides and says an agent will need
// them constantly. This app is the reason why, and it is about TIME.
//
// frida's Java bridge is not something that exists when a script loads, it is
// something that arrives. Everything this module decides, it decides inside
// JNI_OnLoad, which runs when System.loadLibrary() runs, which happens before
// the first Activity exists. A Java.use() hook aimed at the check is not slow,
// it is structurally too late: it arms cleanly, logs nothing, and the agent
// reports that the detector cannot be hooked.
//
// Three further properties, all of them deliberate:
//
//   - the methods are bound with RegisterNatives, so there is no Java_* symbol
//     for findExportByName to find and section 9's ArtMethod+0x10 is the way in;
//   - the decision is taken through the JNIEnv function table by slot index,
//     which needs no bridge at all and works from the first instruction;
//   - the call uses the VARIADIC CallObjectMethod, not CallObjectMethodV, so a
//     hook on the ...V spelling never fires for a native caller.
#include <jni.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_jni.h"
#include "rl_flag.h"

#include <android/log.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdlib.h>

/**
 * Read a proc file the ordinary way, through libc.
 *
 * rl_slurp_big in the shared core goes straight to the kernel with svc, which
 * no Interceptor on open/read can see. This app does NOT do that, and the
 * difference is the whole exercise. Apps 03 and 04 are the hardened spelling.
 */
static char* rl_slurp_libc(const char* path, size_t cap, size_t* out_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return nullptr;
    char* buf = (char*)malloc(cap);
    if (!buf) { close(fd); return nullptr; }
    size_t n = 0;
    for (;;) {
        ssize_t k = read(fd, buf + n, cap - n - 1);
        if (k <= 0) break;
        n += (size_t)k;
        if (n + 1 >= cap) break;
    }
    close(fd);
    buf[n] = 0;
    *out_len = n;
    return buf;
}
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "RASPLAB", __VA_ARGS__)

enum {
    B_EARLY_VERDICT = 0,   // gating: the early check found something
};

// --- the clock everything on this page is measured against ------------------
static uint64_t g_load_ns   = 0;   // JNI_OnLoad entry
static uint64_t g_check_ns  = 0;   // the deciding check finished
static int      g_early_hit = -1;  // its verdict, taken once and never retaken
static char     g_early_what[192] = {0};
static int      g_variadic_used = 0;

static uint64_t ms_since_load(void) {
    return g_load_ns ? (rl_mono_ns() - g_load_ns) / 1000000ULL : 0;
}

/**
 * The deciding check, run from JNI_OnLoad through the JNIEnv table by index.
 *
 * It asks the runtime for its own process name through
 * android.os.Process.myPid() and a String concat, which is enough Java to need
 * FindClass, GetStaticMethodID and a CallObjectMethod, and that is the whole
 * point. None of it needs frida's bridge, and all of it happens before the
 * bridge could have armed.
 */
static void early_check(JNIEnv* env) {
    const uint64_t t0 = rl_mono_ns();

    // Slot indices, not symbol names. Section 9 walks this same table from the
    // defender's side, 233 pointers that all have to land inside libart.
    struct JNINativeInterface* tbl = (struct JNINativeInterface*)(*(void**)env);

    jclass sys = env->FindClass("java/lang/System");
    jmethodID getProp = sys ? env->GetStaticMethodID(
        sys, "getProperty", "(Ljava/lang/String;)Ljava/lang/String;") : nullptr;

    int hit = 0;
    g_early_what[0] = 0;
    rl_sb b; rl_sb_init(&b, g_early_what, sizeof(g_early_what));

    if (getProp) {
        jstring key = env->NewStringUTF("java.vm.version");
        // VARIADIC on purpose. ART routes this straight into
        // InvokeStaticMethodWithVarArgs and never forwards to the ...V form,
        // so a hook on CallStaticObjectMethodV is not on this path at all.
        jobject val = env->CallStaticObjectMethod(sys, getProp, key);
        g_variadic_used = 1;
        if (val) {
            const char* s = env->GetStringUTFChars((jstring)val, nullptr);
            if (s) {
                rl_sb_s(&b, "java.vm.version=");
                rl_sb_s(&b, s);
                env->ReleaseStringUTFChars((jstring)val, s);
            }
            env->DeleteLocalRef(val);
        }
        env->DeleteLocalRef(key);
    }
    if (sys) env->DeleteLocalRef(sys);
    if (env->ExceptionCheck()) env->ExceptionClear();

    // The actual detection, kept cheap because it runs on the loading thread:
    // an unbacked executable mapping this early can only be an injected agent,
    // the app has not had a chance to make one yet.
    // Through libc on purpose, not through the raw svc that apps 03 and 04
    // use. This is the common case: a check that runs this early is usually
    // hand-written JNI bolted onto an otherwise ordinary native library, and
    // ordinary native libraries call open() and read(). The svc version is a
    // deliberate hardening step and most products never take it.
    size_t len = 0;
    char* maps = rl_slurp_libc("/proc/self/maps", 1 << 20, &len);
    int anon = 0;
    if (maps) {
        rl_map_iter it; rl_map_iter_init(&it, maps, len);
        rl_map m;
        while (rl_map_next(&it, &m)) {
            if (!rl_perm_exec(&m) || !rl_perm_private(&m)) continue;
            if (m.has_path && m.inode != 0) continue;
            if (m.has_path && (rl_strstr(m.path, "jit") || rl_strstr(m.path, "[v"))) continue;
            anon++;
        }
        free(maps);
    }
    hit = anon > 0;
    rl_sb_s(&b, " | anon-exec at load: "); rl_sb_i(&b, anon);
    rl_sb_s(&b, " | read through libc open/read, which is where this one is reachable");

    g_early_hit = hit;
    g_check_ns = rl_mono_ns();
    LOGI("app18 early check finished %llu ms after library load, verdict=%s",
         (unsigned long long)((g_check_ns - t0) / 1000000ULL), hit ? "DETECTED" : "CLEAN");
}

// ---------------------------------------------------------------------------
// probes, all of them reporting what already happened
// ---------------------------------------------------------------------------
static void probe_when(rl_report* r) {
    rl_probe* p = rl_begin(r, "early.when", "when the deciding check ran", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "check completed "); rl_sb_u(&b, (g_check_ns - g_load_ns) / 1000000ULL);
    rl_sb_s(&b, " ms after JNI_OnLoad, and this report is being built at ");
    rl_sb_u(&b, ms_since_load());
    rl_sb_s(&b, " ms | the verdict was taken once, on the loading thread, and is never retaken");
    rl_end(r, p, RL_INFO);
}

static void probe_verdict(rl_report* r) {
    rl_probe* p = rl_begin(r, "early.verdict", "what the early check decided", B_EARLY_VERDICT, 1);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_early_what);
    rl_sb_s(&b, " | hooking this now changes nothing, it already ran");
    rl_end(r, p, g_early_hit == 1 ? RL_DETECTED : RL_CLEAN);
}

static void probe_binding(rl_report* r) {
    rl_probe* p = rl_begin(r, "early.binding", "how these methods are bound", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "RegisterNatives, so libearlyjni.so exports JNI_OnLoad and nothing else");
    rl_sb_s(&b, " | Module.findExportByName(\"Java_...\") returns null and ArtMethod+0x10 is the way in");
    rl_end(r, p, RL_INFO);
}

static void probe_variadic(rl_report* r) {
    rl_probe* p = rl_begin(r, "early.variadic", "which JNI spelling the call used", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_variadic_used ? "CallStaticObjectMethod (variadic)" : "not reached");
    rl_sb_s(&b, " | ART routes it into InvokeStaticMethodWithVarArgs directly,");
    rl_sb_s(&b, " it never forwards to the ...V form, so a hook on ...V never fires here");
    rl_end(r, p, RL_INFO);
}

static void run_all(rl_report* r) {
    rl_rep_init(r);
    probe_when(r);
    probe_verdict(r);
    probe_binding(r);
    probe_variadic(r);
}

// ---------------------------------------------------------------------------
// RegisterNatives, so there is no Java_* symbol to find
// ---------------------------------------------------------------------------
static jstring n_scan(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_report_to_jstring(env, &r);
}

static jstring n_flag(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_flag_to_jstring(env, &r, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}

/** ms since this library loaded, so an agent can time its own arrival. */
static jlong n_since(JNIEnv*, jclass) { return (jlong)ms_since_load(); }

static const JNINativeMethod kMethods[] = {
    { (char*)"scan",  (char*)"()Ljava/lang/String;", (void*)n_scan },
    { (char*)"flag",  (char*)"()Ljava/lang/String;", (void*)n_flag },
    { (char*)"since", (char*)"()J",                  (void*)n_since },
};

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    g_load_ns = rl_mono_ns();
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;

    jclass k = env->FindClass("id/nikko/rasplab/earlyjni/Native");
    if (!k) return JNI_ERR;
    if (env->RegisterNatives(k, kMethods, 3) != JNI_OK) return JNI_ERR;
    env->DeleteLocalRef(k);

    // Everything that decides anything happens here, on the loading thread,
    // before Application.onCreate and long before an Activity.
    early_check(env);
    return JNI_VERSION_1_6;
}
