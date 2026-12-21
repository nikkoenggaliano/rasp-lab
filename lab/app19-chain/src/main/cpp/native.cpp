// native.cpp - APP 19, Chain.
//
// Section 12 says the interesting question is not whether a kill fires but
// what spelling it uses. This app is five spellings IN SERIES, and the series
// is the whole lesson.
//
// A driver thread walks the stages one at a time. Stage N+1 only runs because
// stage N failed to kill the process, which means the driver is still alive to
// run it. So while stage 1 works you cannot see stage 2 at all, and the moment
// you close stage 1 the app dies anyway, a second later, for a reason that
// looks identical from the outside. The natural reading is that your fix did
// not take. It took. Something else is behind it.
//
// Five stages, five different reachable defeats, in the order you meet them:
//
//   1  alarm(1) with SIGALRM back at SIG_DFL   the kernel sends it, nothing calls kill
//   2  libc raise(SIGTERM)                     the classic, and an Interceptor works
//   3  tgkill(SIGTERM) by raw svc              same signal, no libc frame, so hook the signal not the call
//   4  libc _exit(0)                           not a signal at all, your sigaction work does nothing
//   5  exit_group(0) by raw svc                nothing to hook, so patch the instruction
//
// The flag only comes out if the process is still alive after all five have
// fired. A clean device cannot win this one, which is the point of it.
#include <jni.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#include <stdlib.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_jni.h"
#include "rl_flag.h"

#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "RASPLAB", __VA_ARGS__)

#define RL_NR_unlinkat 35

enum {
    B_UNBEATEN = 0,   // gating: the chain has not been survived end to end
};

static volatile int g_armed = 0;
static volatile int g_stage = 0;    // highest stage that got to fire
static volatile int g_won   = 0;    // alive after all five
static const char*  kStageName[6] = {
    "cold",
    "alarm(1) + SIGALRM at SIG_DFL",
    "libc raise(SIGTERM)",
    "tgkill(SIGTERM) by raw svc",
    "libc _exit(0)",
    "exit_group(0) by raw svc",
};

// Kept out of line and never inlined, so the svc instruction this app wants
// you to find has somewhere stable to live.
__attribute__((noinline)) static void svc_tgkill_term(void) {
    long pid = rl_sys6(RL_NR_getpid, 0, 0, 0, 0, 0, 0);
    rl_sys3(RL_NR_tgkill, pid, pid, SIGTERM);
}

static void (* volatile g_exit)(int) = _exit;

__attribute__((noinline)) static void svc_exit_group(void) {
    rl_sys1(RL_NR_exit_group, 0);
}

static void* driver(void*) {
    rl_sleep_ms(1200);
    for (int s = 1; s <= 5 && g_armed; s++) {
        g_stage = s;
        LOGI("app19 stage %d firing: %s", s, kStageName[s]);
        switch (s) {
            case 1: signal(SIGALRM, SIG_DFL); alarm(1); break;
            case 2: raise(SIGTERM);                     break;
            case 3: svc_tgkill_term();                  break;
            // Through a volatile pointer on purpose. Called directly, clang
            // knows _exit is noreturn, proves everything after it is dead and
            // DELETES STAGE 5 from the binary. The first build of this app
            // shipped a four-stage chain and the disassembly had no exit_group
            // in it at all. Worth remembering when a product's last-resort path
            // is missing from the library you are reading, it may never have
            // been compiled rather than hidden.
            case 4: g_exit(0);                          break;
            case 5: svc_exit_group();                   break;
        }
        // Reaching this line means the stage did not kill us. That is the only
        // reason the next one ever becomes observable.
        rl_sleep_ms(1400);
        LOGI("app19 survived stage %d, moving on", s);
    }
    if (g_armed && g_stage == 5) {
        g_won = 1;
        LOGI("app19 all five fired and the process is still here");
    }
    return nullptr;
}

// --- tombstone, so a run that died leaves a trace the next launch can read --
static void tomb_path(char* out, size_t cap) {
    rl_sb b; rl_sb_init(&b, out, cap);
    rl_sb_s(&b, "/data/data/id.nikko.rasplab.chain/cache/.ch");
}
static int  g_tomb_stage = 0;
static void tomb_write(int stage) {
    char p[256]; tomb_path(p, sizeof(p));
    int fd = (int)rl_sys4(RL_NR_openat, -100, (long)p, 0x241 /*WRONLY|CREAT|TRUNC*/, 0600);
    if (fd < 0) return;
    char buf[16]; rl_sb b; rl_sb_init(&b, buf, sizeof(buf)); rl_sb_i(&b, stage);
    rl_sys3(RL_NR_write, fd, (long)buf, (long)rl_strlen(buf));
    rl_sys1(RL_NR_close, fd);
}
static void tomb_read(void) {
    char p[256]; tomb_path(p, sizeof(p));
    size_t len = 0;
    char* b = rl_slurp_big(p, 4096, &len);
    if (!b) return;
    g_tomb_stage = rl_atoi(b);
    rl_free(b, 4096);
}
static void tomb_clear(void) {
    char p[256]; tomb_path(p, sizeof(p));
    rl_sys3(RL_NR_unlinkat, -100, (long)p, 0);
}

// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_chain_Native_arm(JNIEnv*, jclass, jint on) {
    g_armed = on ? 1 : 0;
    if (g_armed) {
        g_stage = 0; g_won = 0;
        tomb_write(0);
        pthread_t t; pthread_create(&t, nullptr, driver, nullptr); pthread_detach(t);
        LOGI("app19 armed, first stage fires in 1200 ms");
    } else {
        signal(SIGALRM, SIG_IGN); alarm(0);
        tomb_clear();
        LOGI("app19 disarmed");
    }
    return g_armed;
}

/** Called by the driver through JNI is overkill, so the Activity polls this. */
extern "C" JNIEXPORT jint JNICALL
Java_id_nikko_rasplab_chain_Native_stage(JNIEnv*, jclass) { return g_stage; }

// --- probes -----------------------------------------------------------------
static int instrumented(char* why, size_t cap) {
    rl_sb b; rl_sb_init(&b, why, cap);
    size_t len = 0;
    char* maps = rl_slurp_big("/proc/self/maps", 1 << 20, &len);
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
        rl_free(maps, 1 << 20);
    }
    rl_sb_s(&b, "anon-exec="); rl_sb_i(&b, anon);
    return anon > 0;
}

static void probe_order(rl_report* r) {
    rl_probe* p = rl_begin(r, "chain.order", "the five spellings, in series", -1, 0);
    rl_sb b = rl_detail(p);
    for (int i = 1; i <= 5; i++) {
        if (i > 1) rl_sb_s(&b, " · ");
        rl_sb_i(&b, i); rl_sb_s(&b, " "); rl_sb_s(&b, kStageName[i]);
    }
    rl_sb_s(&b, " | stage N+1 only runs because stage N failed, which is why you cannot see it yet");
    rl_end(r, p, RL_INFO);
}

static void probe_reached(rl_report* r) {
    rl_probe* p = rl_begin(r, "chain.reached", "how far the chain got", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "this run reached stage "); rl_sb_i(&b, g_stage);
    rl_sb_s(&b, " of 5");
    if (g_tomb_stage > 0) {
        rl_sb_s(&b, " | the previous run died at stage "); rl_sb_i(&b, g_tomb_stage);
        rl_sb_s(&b, ", which is the only reason you know that stage existed");
    } else {
        rl_sb_s(&b, " | no tombstone, so the last run either stayed cold or won");
    }
    rl_end(r, p, RL_INFO);
}

static void probe_armed(rl_report* r) {
    rl_probe* p = rl_begin(r, "chain.armed", "whether the chain is live", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_armed ? "ARMED" : "cold, nothing will fire");
    rl_sb_s(&b, " | a lab app that kills you on launch teaches nothing, so this one has a button");
    rl_end(r, p, RL_INFO);
}

static void probe_instr(rl_report* r) {
    rl_probe* p = rl_begin(r, "chain.instrumented", "the one input all five share", -1, 0);
    char why[128];
    int hit = instrumented(why, sizeof(why));
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, why);
    rl_sb_s(&b, hit ? " | detected" : " | clean");
    rl_sb_s(&b, " | five reactions, one shared input, and the input is the cheaper target");
    rl_end(r, p, RL_INFO);
}

static void probe_won(rl_report* r) {
    rl_probe* p = rl_begin(r, "chain.survived", "alive after all five fired", B_UNBEATEN, 1);
    rl_sb b = rl_detail(p);
    // Never armed is not a failure, it is just a cold app, so do not paint the
    // whole screen red for it. The bit is only owed once you have taken the
    // chain on and it is still standing.
    int attempted = g_armed || g_stage > 0 || g_tomb_stage > 0;
    if (g_won) {
        rl_sb_s(&b, "all five fired and this process is still answering");
    } else if (!attempted) {
        rl_sb_s(&b, "not attempted, the chain is cold | arm it to start");
    } else {
        rl_sb_s(&b, "not yet, highest stage reached is "); rl_sb_i(&b, g_stage);
        rl_sb_s(&b, " | arm it, see which stage takes you, close that one, arm again");
    }
    rl_end(r, p, g_won ? RL_CLEAN : (attempted ? RL_DETECTED : RL_INFO));
}

static void run_all(rl_report* r) {
    rl_rep_init(r);
    probe_order(r);
    probe_reached(r);
    probe_armed(r);
    probe_instr(r);
    probe_won(r);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_chain_Native_scan(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_report_to_jstring(env, &r);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_chain_Native_flag(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_flag_to_jstring(env, &r, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM*, void*) {
    tomb_read();
    return JNI_VERSION_1_6;
}
