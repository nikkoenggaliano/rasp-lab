// APP 11 - Fortress. Every technique in the lab, wired together.
//
// What makes this different from "app05 + app07 + app09 in one binary" is the
// SECOND PROCESS. `frida -U attach <pid>` injects an agent into one address
// space. Everything that runs there can be hooked by it, including every
// detector in apps 03-10. The guard runs in :guard, reads /proc/<main>/maps
// from the outside, and its verdict is folded into the key that decrypts the
// payload - so silencing the main process is no longer sufficient.
//
// Layers, cheapest first:
//   .init_array   thread + timing baseline before any Java code runs
//   ptrace guard  forked child holds the tracer slot
//   in-process    maps / threads / signatures / svc divergence / integrity
//   cross-process :guard reads the main process from outside
//   crypto gate   main.gate | guard.gate must be 0 or the DEX stays encrypted
#include <jni.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>

#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_maps.h"
#include "det_thread.h"
#include "det_port.h"
#include "det_svc.h"
#include "det_integrity.h"
#include "det_debug.h"
#include "det_remote.h"
#include "rl_flag.h"

static const char kSelf[] = "libfortress.so";

// ---- evidence bits --------------------------------------------------------
enum {
    // in-process
    B_MAPS    = 0,   B_MEMFD  = 1,  B_ANONELF = 2,  B_SIG    = 3,
    B_THREAD  = 4,   B_DIVERG = 5,  B_PROLOG  = 6,  B_SELFOP = 7,
    B_SELFSEG = 8,   B_LIBC   = 9,  B_GOT     = 10, B_PORT   = 11,
    B_GUARDPT = 12,  B_TIMING = 13,
    // cross-process (reported by :guard, folded in by the main process)
    B_REM_REACH  = 16, B_REM_MAPS = 17, B_REM_THREAD = 18, B_REM_TRACER = 19,
    // the init_array snapshot
    B_EARLY   = 20,
};

// ---------------------------------------------------------------------------
// .init_array: the earliest point this library can observe anything.
// ---------------------------------------------------------------------------
static int      g_early_dirty = 0;
static char     g_early_note[192];
static uint64_t g_early_ns = 0;

RL_DEFINE_GLOBALS()

__attribute__((constructor(102))) static void rl_fortress_ctor(void) {
    g_early_ns = rl_mono_ns();
    // a frida SPAWN is already inside at this point; a frida ATTACH is not.
    // Recording the difference here is what lets the UI tell them apart.
    rl_tid_set s; rl_snapshot_tids(&s);
    char comm[64];
    int bad = 0;
    rl_sb b; rl_sb_init(&b, g_early_note, sizeof(g_early_note));
    for (int i = 0; i < s.n; i++) {
        char tid[16]; rl_sb tb; rl_sb_init(&tb, tid, sizeof(tid)); rl_sb_u(&tb, (uint64_t)s.tids[i]);
        if (!rl_task_comm(tid, comm, sizeof(comm))) continue;
        if (rl_comm_allowed(comm, g_rl_procname)) continue;
        if (bad < 4) { rl_sb_c(&b, '\''); rl_sb_s(&b, comm); rl_sb_s(&b, "' "); }
        bad++;
    }
    g_early_dirty = bad;
    rl_sb_s(&b, "| off-allowlist at library load="); rl_sb_u(&b, (uint64_t)bad);
    rl_sb_s(&b, " of "); rl_sb_u(&b, (uint64_t)s.n);
    // hold the ptrace slot from the earliest possible moment
    rl_arm_ptrace_guard();
}

// ---------------------------------------------------------------------------
// cached full scan
// ---------------------------------------------------------------------------
static rl_report g_cached;
static uint64_t  g_cached_at = 0;
static uint64_t  g_remote_gate = 0;      // folded in from :guard
static char      g_remote_note[RL_DETAIL_CAP] = "guard has not reported yet";
#define RL_CACHE_TTL_NS (1200ULL * 1000ULL * 1000ULL)

static void early_probe(rl_report* rep) {
    rl_probe* p = rl_begin(rep, "early.init_array", "thread set at .init_array (before any Java ran)", B_EARLY, 1);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_early_note);
    rl_sb_s(&b, " | age="); rl_sb_u(&b, (rl_mono_ns() - g_early_ns) / 1000000ULL); rl_sb_s(&b, "ms");
    rl_sb_s(&b, g_early_dirty ? "  <-- somebody was ALREADY inside when the library loaded (spawn-gated)"
                              : " - clean at load time; a later attach shows up in the in-process rows");
    rl_end(rep, p, g_early_dirty ? RL_DETECTED : RL_CLEAN);
}

static void remote_probe(rl_report* rep) {
    rl_probe* p = rl_begin(rep, "guard.verdict", "verdict relayed from the :guard process", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, g_remote_note);
    rl_end(rep, p, g_remote_gate ? RL_DETECTED : (g_remote_gate == 0 && g_remote_note[0] == 'g' ? RL_INFO : RL_CLEAN));
}

static void run_uncached(rl_report* rep) {
    rl_rep_init(rep);
    early_probe(rep);

    // --- address space -------------------------------------------------
    det_maps_anonexec(rep,     B_MAPS,    1);
    det_maps_memfd(rep,        B_MEMFD,   1);
    det_maps_elf_in_anon(rep,  B_ANONELF, 1);
    det_mem_signature(rep,     B_SIG,     1);
    // --- threads ---------------------------------------------------------
    det_thread_allowlist(rep,  B_THREAD,  1);
    // --- syscall truth ---------------------------------------------------
    det_svc_selfcode(rep,      B_SELFOP,  1);
    det_svc_diverge_exist(rep, B_DIVERG,  1);
    det_svc_libc_prologue(rep, B_PROLOG,  1);
    // --- integrity --------------------------------------------------------
    det_int_self_segment(rep, kSelf, B_SELFSEG, 1);
    det_int_got(rep,          kSelf, B_GOT,     1);
    det_int_libc(rep,                B_LIBC,    1);
    // --- network ----------------------------------------------------------
    det_port_fingerprint(rep,  B_PORT,    1);
    // --- ptrace + timing ----------------------------------------------------
    det_dbg_guard(rep,         B_GUARDPT, 1);
    det_dbg_timing(rep,        B_TIMING,  1);
    // --- the other process ---------------------------------------------------
    remote_probe(rep);
    rep->gate |= g_remote_gate;
    rep->evidence |= g_remote_gate;
}

static void run(rl_report* rep) {
    uint64_t now = rl_mono_ns();
    if (g_cached_at && (now - g_cached_at) < RL_CACHE_TTL_NS) {
        rl_memcpy(rep, &g_cached, sizeof(*rep));
        return;
    }
    run_uncached(rep);
    rl_memcpy(&g_cached, rep, sizeof(g_cached));
    g_cached_at = now;
}

// ---------------------------------------------------------------------------
// the :guard process runs this against the main process's pid
// ---------------------------------------------------------------------------
static void run_guard(rl_report* rep, int target_pid, int expect_tracer) {
    rl_rep_init(rep);
    det_rem_reach(rep,   target_pid,                B_REM_REACH,  1);
    det_rem_maps(rep,    target_pid,                B_REM_MAPS,   1);
    det_rem_threads(rep, target_pid,                B_REM_THREAD, 1);
    det_rem_tracer(rep,  target_pid, expect_tracer, B_REM_TRACER, 1);
    det_port_fingerprint(rep, 30, 1);   // a bit the main process does not own
}

/** salt = SHA256("rasplab/app11/dex")[:16] */
static const uint8_t kDexSalt[16] = {
    0x8c,0x56,0x2d,0x39,0x1d,0x6c,0xa5,0x06,0x54,0x06,0x84,0x94,0x06,0xe3,0x7a,0x8b
};

static jbyteArray unpack_dex(JNIEnv* env, jobject assetMgr, uint64_t gate,
                             char* status, size_t status_cap) {
    rl_sb sb; rl_sb_init(&sb, status, status_cap);
    AAssetManager* am = AAssetManager_fromJava(env, assetMgr);
    if (!am) { rl_sb_s(&sb, "no AAssetManager"); return nullptr; }
    AAsset* a = AAssetManager_open(am, "payload.bin", AASSET_MODE_BUFFER);
    if (!a) { rl_sb_s(&sb, "payload.bin missing"); return nullptr; }
    off_t total = AAsset_getLength(a);
    const uint8_t* blob = (const uint8_t*)AAsset_getBuffer(a);
    if (!blob || total < 9) { AAsset_close(a); rl_sb_s(&sb, "payload too small"); return nullptr; }
    size_t ctlen = (size_t)total - 8;
    uint8_t* pt = (uint8_t*)rl_alloc(ctlen + 64);
    if (!pt) { AAsset_close(a); rl_sb_s(&sb, "alloc failed"); return nullptr; }
    int rc = rl_unlock(kDexSalt, sizeof(kDexSalt), blob + 8, ctlen, blob, gate, (char*)pt, ctlen + 64);
    AAsset_close(a);
    if (rc != 0 || !(pt[0] == 'd' && pt[1] == 'e' && pt[2] == 'x')) {
        rl_memset(pt, 0, ctlen); rl_free(pt, ctlen + 64);
        rl_sb_s(&sb, "wrong key (gate=0x"); rl_sb_x(&sb, gate, 16);
        rl_sb_s(&sb, "): no plaintext exists");
        return nullptr;
    }
    jbyteArray out = env->NewByteArray((jsize)ctlen);
    if (out) env->SetByteArrayRegion(out, 0, (jsize)ctlen, (const jbyte*)pt);
    rl_sb_s(&sb, "decrypted "); rl_sb_u(&sb, (uint64_t)ctlen);
    rl_sb_s(&sb, "B after BOTH processes reported clean");
    rl_memset(pt, 0, ctlen); rl_free(pt, ctlen + 64);
    return out;
}

// ---------------------------------------------------------------------------
// JNI (RegisterNatives, no Java_* exports)
// ---------------------------------------------------------------------------
static jstring n_scan(JNIEnv* env, jclass) {
    g_cached_at = 0;
    rl_report rep; run(&rep);
    return rl_report_to_jstring(env, &rep);
}
static jstring n_guardScan(JNIEnv* env, jclass, jint targetPid, jint expectTracer) {
    rl_report rep; run_guard(&rep, (int)targetPid, (int)expectTracer);
    return rl_report_to_jstring(env, &rep);
}
static void n_setRemote(JNIEnv* env, jclass, jlong gate, jstring note) {
    g_remote_gate = (uint64_t)gate;
    const char* s = env->GetStringUTFChars(note, nullptr);
    if (s) {
        rl_sb b; rl_sb_init(&b, g_remote_note, sizeof(g_remote_note));
        rl_sb_s(&b, s);
        env->ReleaseStringUTFChars(note, s);
    }
    g_cached_at = 0;
}
static jint n_guardPid(JNIEnv*, jclass) { return (jint)g_rl_guard_pid; }
static jlong n_gate(JNIEnv*, jclass) { rl_report rep; run(&rep); return (jlong)rep.gate; }
/** let :guard read /proc/<us>; see the header comment in det_remote.h */
static void n_allowGuard(JNIEnv*, jclass) { rl_prctl(RL_PR_SET_DUMPABLE, 1, 0, 0, 0); }
static jbyteArray n_unpack(JNIEnv* env, jclass, jobject am) {
    rl_report rep; run(&rep);
    char st[192];
    return unpack_dex(env, am, rep.gate, st, sizeof(st));
}
static jstring n_unpackStatus(JNIEnv* env, jclass, jobject am) {
    rl_report rep; run(&rep);
    char st[192];
    jbyteArray a = unpack_dex(env, am, rep.gate, st, sizeof(st));
    if (a) env->DeleteLocalRef(a);
    return env->NewStringUTF(st);
}
static jstring n_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass c = env->FindClass("id/nikko/rasplab/fortress/Native");
    if (!c) return JNI_ERR;
    static const JNINativeMethod kM[] = {
        { (char*)"scan",         (char*)"()Ljava/lang/String;",                                   (void*)n_scan },
        { (char*)"guardScan",    (char*)"(II)Ljava/lang/String;",                                 (void*)n_guardScan },
        { (char*)"setRemote",    (char*)"(JLjava/lang/String;)V",                                 (void*)n_setRemote },
        { (char*)"guardPid",     (char*)"()I",                                                    (void*)n_guardPid },
        { (char*)"gate",         (char*)"()J",                                                    (void*)n_gate },
        { (char*)"allowGuard",   (char*)"()V",                                                    (void*)n_allowGuard },
        { (char*)"unpack",       (char*)"(Landroid/content/res/AssetManager;)[B",                 (void*)n_unpack },
        { (char*)"unpackStatus", (char*)"(Landroid/content/res/AssetManager;)Ljava/lang/String;", (void*)n_unpackStatus },
        { (char*)"flag",         (char*)"()Ljava/lang/String;",                                   (void*)n_flag },
    };
    if (env->RegisterNatives(c, kM, (jint)(sizeof(kM) / sizeof(kM[0]))) != JNI_OK) return JNI_ERR;
    return JNI_VERSION_1_6;
}
