// native.cpp - APP 20, Oracle.
//
// Every RASP product worth money has telemetry, because a vendor that cannot
// say WHY an install was blocked cannot support it. That telemetry is written
// by the product, into the app's own data directory, in a format the vendor
// designed to be read.
//
// Which means the thing you spent two days trying to reverse has been writing
// its answers down the whole time, one labelled line per launch, and you can
// read them with `adb shell run-as`. No hook, no agent, no bridge. The only
// cost is noticing.
//
// Three properties copied from the real shape of this, because all three
// change how you work:
//
//   - LABELLED. Not a hash, not an opaque code. A key and a value, because a
//     support engineer has to read it over a phone call.
//   - FIRST FAILURE ONLY. The product stops at the first check that trips, so
//     one launch teaches you exactly one thing, and the ORDER of the checks
//     falls out of repeated launches for free.
//   - TIMED FROM ITS OWN INIT, not from process start. That number tells you
//     where in its own startup the check sits, which is worth more than the
//     verdict.
#include <jni.h>
#include <unistd.h>
#include <stdlib.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_jni.h"
#include "rl_flag.h"

#include <android/log.h>
#include <fcntl.h>

/**
 * Ordinary libc reads on purpose. This app is about what a product writes
 * down, not about how hard its reads are to intercept, and mixing the two
 * would teach neither. Apps 03 and 04 are the hardened spelling.
 */
static char* slurp_libc(const char* path, size_t cap, size_t* out_len) {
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
    close(fd); buf[n] = 0; if (out_len) *out_len = n;
    return buf;
}
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "RASPLAB", __VA_ARGS__)

enum { B_BLOCKED = 0 };

#define RL_NR_mkdirat 34

static void copy_into(char* d, const char* s, size_t cap) {
    size_t i = 0;
    while (s[i] && i + 1 < cap) { d[i] = s[i]; i++; }
    d[i] = 0;
}

#define REPORT_DIR  "/data/data/id.nikko.rasplab.oracle/files/.reports"
#define SEP         "$%^"
#define EOL         "|*|"

static uint64_t g_init_ns = 0;
static char     g_first_fail[64] = {0};
static uint64_t g_first_fail_ms = 0;
static char     g_report_path[256] = {0};
static int      g_checks_run = 0;

// --- the checks, in a fixed order, stopping at the first one that trips -----
struct check { const char* name; int (*fn)(void); };

static int chk_anon_exec(void) {
    size_t len = 0;
    char* maps = slurp_libc("/proc/self/maps", 1 << 20, &len);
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
    return anon > 0;
}

static int chk_tracer(void) {
    size_t len = 0;
    char* st = slurp_libc("/proc/self/status", 1 << 16, &len);
    if (!st) return 0;
    const char* p = rl_strstr(st, "TracerPid:");
    int pid = p ? rl_atoi(p + 10) : 0;
    free(st);
    return pid != 0;
}

struct tn_ctx { int bad; };
static void tn_one(const char* tid, void* user) {
    tn_ctx* c = (tn_ctx*)user;
    if (c->bad || tid[0] == '.') return;
    char path[128]; rl_sb q; rl_sb_init(&q, path, sizeof(path));
    rl_sb_s(&q, "/proc/self/task/"); rl_sb_s(&q, tid); rl_sb_s(&q, "/comm");
    size_t n = 0;
    char* name = slurp_libc(path, 256, &n);
    if (!name) return;
    if (rl_strstr(name, "gmain") || rl_strstr(name, "gdbus") ||
        rl_strstr(name, "pool-frida") || rl_strstr(name, "gum-js")) c->bad = 1;
    free(name);
}

/**
 * Kept deliberately LAST in the list. An agent that renames its threads and
 * nothing else never learns this check exists, because the one in front of it
 * trips first every time and the report only ever names that one.
 */
static int chk_thread_names(void) {
    tn_ctx c = { 0 };
    rl_each_task(tn_one, &c);
    return c.bad;
}

static const check kChecks[] = {
    { "MEMORY_ANON_EXEC", chk_anon_exec },
    { "DEBUGGER_ATTACHED", chk_tracer },
    { "THREAD_NAME_KNOWN", chk_thread_names },
};

// --- the report the product writes for its own support team ----------------
static void write_report(void) {
    // mkdir -p, both levels. files/ exists once the framework has asked for
    // it, and on the very first launch it has not, so make both.
    rl_sys3(RL_NR_mkdirat, -100, (long)"/data/data/id.nikko.rasplab.oracle/files", 0700);
    rl_sys3(RL_NR_mkdirat, -100, (long)REPORT_DIR, 0700);

    char path[256]; rl_sb pb; rl_sb_init(&pb, path, sizeof(path));
    rl_sb_s(&pb, REPORT_DIR "/r-");
    rl_sb_u(&pb, (uint64_t)rl_sys6(RL_NR_getpid, 0, 0, 0, 0, 0, 0));
    rl_sb_s(&pb, ".txt");
    copy_into(g_report_path, path, sizeof(g_report_path));

    char body[512]; rl_sb b; rl_sb_init(&b, body, sizeof(body));
    rl_sb_s(&b, "SCHEMA" SEP "1" EOL);
    rl_sb_s(&b, "VERDICT" SEP);
    rl_sb_s(&b, g_first_fail[0] ? "BLOCKED" : "ALLOWED");
    rl_sb_s(&b, EOL);
    rl_sb_s(&b, "CHECKS_RUN" SEP); rl_sb_i(&b, g_checks_run); rl_sb_s(&b, EOL);
    if (g_first_fail[0]) {
        rl_sb_s(&b, "FIRST_FAILED_CHECK" SEP); rl_sb_s(&b, g_first_fail); rl_sb_s(&b, EOL);
        rl_sb_s(&b, "MS_FROM_OUR_INIT" SEP); rl_sb_u(&b, g_first_fail_ms); rl_sb_s(&b, EOL);
    }
    rl_sb_s(&b, "NOTE" SEP "written for support, readable with run-as, no hook required" EOL);

    int fd = (int)rl_sys4(RL_NR_openat, -100, (long)path, 0x241, 0600);
    if (fd < 0) { LOGI("app20 could not write its report, openat said %d", fd); return; }
    rl_sys3(RL_NR_write, fd, (long)body, (long)rl_strlen(body));
    rl_sys1(RL_NR_close, fd);

    // And a rolling copy at a fixed name, because support asks for "the last
    // one" and nobody wants to explain which pid to look for.
    int lf = (int)rl_sys4(RL_NR_openat, -100, (long)(REPORT_DIR "/latest.txt"), 0x241, 0600);
    if (lf >= 0) {
        rl_sys3(RL_NR_write, lf, (long)body, (long)rl_strlen(body));
        rl_sys1(RL_NR_close, lf);
    }
    LOGI("app20 wrote %s", path);
}

static void run_checks(void) {
    g_init_ns = rl_mono_ns();
    g_first_fail[0] = 0;
    g_checks_run = 0;
    for (size_t i = 0; i < sizeof(kChecks) / sizeof(kChecks[0]); i++) {
        g_checks_run++;
        if (kChecks[i].fn()) {
            copy_into(g_first_fail, kChecks[i].name, sizeof(g_first_fail));
            g_first_fail_ms = (rl_mono_ns() - g_init_ns) / 1000000ULL;
            break;   // first failure only, exactly like a product that has to
                     // keep its startup cost down
        }
    }
    write_report();
}

// --- probes -----------------------------------------------------------------
static void probe_report(rl_report* r) {
    rl_probe* p = rl_begin(r, "oracle.report", "the file this app writes about itself", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_report_path);
    rl_sb_s(&b, " | adb shell run-as id.nikko.rasplab.oracle cat $(...)");
    rl_sb_s(&b, " | labelled, because a support engineer has to read it aloud on a call");
    rl_end(r, p, RL_INFO);
}

static void probe_order(rl_report* r) {
    rl_probe* p = rl_begin(r, "oracle.order", "first failure only", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "checks run this launch: "); rl_sb_i(&b, g_checks_run);
    rl_sb_s(&b, " of 3 | it stops at the first one that trips, so one launch teaches");
    rl_sb_s(&b, " you one check, and the ORDER falls out of repeated launches for free");
    rl_end(r, p, RL_INFO);
}

static void probe_verdict(rl_report* r) {
    rl_probe* p = rl_begin(r, "oracle.verdict", "what it decided and when", B_BLOCKED, 1);
    rl_sb b = rl_detail(p);
    if (g_first_fail[0]) {
        rl_sb_s(&b, g_first_fail);
        rl_sb_s(&b, " at "); rl_sb_u(&b, g_first_fail_ms);
        rl_sb_s(&b, " ms from this app's own init, not from process start");
        rl_sb_s(&b, " | that number is worth more than the verdict, it says WHERE in startup to look");
    } else {
        rl_sb_s(&b, "ALLOWED, all 3 checks passed");
    }
    rl_end(r, p, g_first_fail[0] ? RL_DETECTED : RL_CLEAN);
}

static void run_all(rl_report* r) {
    run_checks();
    rl_rep_init(r);
    probe_report(r);
    probe_order(r);
    probe_verdict(r);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_oracle_Native_scan(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_report_to_jstring(env, &r);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_oracle_Native_flag(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_flag_to_jstring(env, &r, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
