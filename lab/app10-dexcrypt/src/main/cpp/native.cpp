// APP 10 - DexCrypt. The protection is not a check, it is a key.
//
// Everything that matters about this app is that there is no `if (clean)`
// anywhere to patch. The business logic is a second DEX that only exists as
// ciphertext until the native detectors come back with gate == 0, because
// gate IS the key material. Flip a detector and the AES-shaped keystream
// comes out wrong, the tag fails, and there are simply no bytes to load.
//
// Three more things a commercial packer does, all here:
//   * the JNI entry points are registered with RegisterNatives from
//     JNI_OnLoad, so `nm -D libunpack.so | grep Java_` is empty and
//     Module.findExportByName("libunpack.so", "Java_..._scan") returns null.
//   * the ciphertext is read through AAssetManager inside native, so it never
//     becomes a Java byte[] an attacker can grab on the way past.
//   * the plaintext buffer is wiped as soon as the class loader has copied it.
#include <jni.h>
#include <android/asset_manager.h>
#include <android/asset_manager_jni.h>

#include "rl_sys.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "det_maps.h"
#include "det_thread.h"
#include "det_svc.h"
#include "det_integrity.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

static const char kSelf[] = "libunpack.so";

enum {
    B_MAPS   = 0,   // injected image in the address space
    B_THREAD = 1,   // off-allowlist thread
    B_SIG    = 2,   // frida signature in unbacked memory
    B_DIVERGE= 3,   // libc disagrees with the kernel
    B_PROLOG = 4,   // a libc prologue was patched
    B_SELF   = 5,   // our own .text was patched
};

/** salt = SHA256("rasplab/app10/dex")[:16], see tools/build-hidden-dex.sh */
static const uint8_t kDexSalt[16] = {
    0x44,0x68,0x0c,0x44,0xd7,0x34,0xec,0x19,0xa5,0x97,0x37,0x79,0x54,0x07,0xf7,0xa6
};

/**
 * One scan per UI action, not three.
 *
 * scan(), unpack() and flag() all need the evidence bitmap. Re-running the
 * detectors for each of them cost 4.2s AND let the gate change between the
 * row the user is reading and the key the unpacker derives - which looks like
 * a bug and is really a race. A short-lived cache fixes both; a real product
 * does the same thing with a background re-scan loop.
 */
static rl_report g_cached;
static uint64_t  g_cached_at = 0;
#define RL_CACHE_TTL_NS (1500ULL * 1000ULL * 1000ULL)

static void run_uncached(rl_report* rep) {
    rl_rep_init(rep);
    det_maps_anonexec(rep,         B_MAPS,    1);
    det_thread_allowlist(rep,      B_THREAD,  1);
    det_mem_signature(rep,         B_SIG,     1);
    det_svc_diverge_exist(rep,     B_DIVERGE, 1);
    det_svc_libc_prologue(rep,     B_PROLOG,  1);
    det_int_self_segment(rep, kSelf, B_SELF,  1);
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

/** Force the next run() to re-measure (the UI rescan button). */
static void run_invalidate(void) { g_cached_at = 0; }

/** Decrypt assets/payload.bin with a key derived from the evidence bitmap. */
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

    const uint8_t* tag = blob;
    const uint8_t* ct  = blob + 8;
    size_t ctlen = (size_t)total - 8;

    uint8_t* pt = (uint8_t*)rl_alloc(ctlen + 64);
    if (!pt) { AAsset_close(a); rl_sb_s(&sb, "alloc failed"); return nullptr; }

    int rc = rl_unlock(kDexSalt, sizeof(kDexSalt), ct, ctlen, tag, gate, (char*)pt, ctlen + 64);
    AAsset_close(a);
    if (rc != 0) {
        rl_free(pt, ctlen + 64);
        rl_sb_s(&sb, "key derivation failed (gate=0x"); rl_sb_x(&sb, gate, 16);
        rl_sb_s(&sb, "), there are no plaintext bytes to hand over");
        return nullptr;
    }
    // sanity: a real DEX starts with "dex\n"
    if (!(pt[0] == 'd' && pt[1] == 'e' && pt[2] == 'x' && pt[3] == '\n')) {
        rl_memset(pt, 0, ctlen);
        rl_free(pt, ctlen + 64);
        rl_sb_s(&sb, "decrypted blob is not a DEX");
        return nullptr;
    }

    jbyteArray out = env->NewByteArray((jsize)ctlen);
    if (out) env->SetByteArrayRegion(out, 0, (jsize)ctlen, (const jbyte*)pt);
    rl_sb_s(&sb, "decrypted "); rl_sb_u(&sb, (uint64_t)ctlen);
    rl_sb_s(&sb, "B, magic='dex\\n', handed to InMemoryDexClassLoader");
    rl_memset(pt, 0, ctlen);                 // wipe before releasing
    rl_free(pt, ctlen + 64);
    return out;
}

// ---------------------------------------------------------------------------
// JNI, registered dynamically (no Java_* exports in the symbol table)
// ---------------------------------------------------------------------------
static jstring n_scan(JNIEnv* env, jclass) {
    run_invalidate();                 // an explicit rescan always re-measures
    rl_report rep; run(&rep);
    // append a row describing the packer state itself
    rl_probe* p = rl_begin(&rep, "dex.gate", "encrypted payload gate", -1, 0);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "gate=0x"); rl_sb_x(&b, rep.gate, 16);
    rl_sb_s(&b, rep.gate == 0 ? " - key derives correctly, payload will decrypt"
                              : " - wrong key, payload stays ciphertext | bits:");
    if (rep.gate) {
        static const char* kBitNames[6] = {
            "maps.anonexec", "task.allow", "mem.sig", "svc.diverge", "svc.prologue", "self.text"
        };
        for (int i = 0; i < 6; i++) if (rep.gate & (1ULL << i)) { rl_sb_c(&b, ' '); rl_sb_s(&b, kBitNames[i]); }
    }
    rl_end(&rep, p, rep.gate == 0 ? RL_CLEAN : RL_DETECTED);
    return rl_report_to_jstring(env, &rep);
}

static jbyteArray n_unpack(JNIEnv* env, jclass, jobject assetMgr) {
    rl_report rep; run(&rep);
    char status[192];
    return unpack_dex(env, assetMgr, rep.gate, status, sizeof(status));
}

static jstring n_unpackStatus(JNIEnv* env, jclass, jobject assetMgr) {
    rl_report rep; run(&rep);
    char status[192];
    jbyteArray arr = unpack_dex(env, assetMgr, rep.gate, status, sizeof(status));
    if (arr) env->DeleteLocalRef(arr);
    return env->NewStringUTF(status);
}

static jlong n_gate(JNIEnv*, jclass) {
    rl_report rep; run(&rep);
    return (jlong)rep.gate;
}

static jstring n_flag(JNIEnv* env, jclass) {
    rl_report rep; run(&rep);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}

extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    JNIEnv* env = nullptr;
    if (vm->GetEnv((void**)&env, JNI_VERSION_1_6) != JNI_OK) return JNI_ERR;
    jclass c = env->FindClass("id/nikko/rasplab/dexcrypt/Native");
    if (!c) return JNI_ERR;
    static const JNINativeMethod kMethods[] = {
        { (char*)"scan",         (char*)"()Ljava/lang/String;",                                      (void*)n_scan },
        { (char*)"flag",         (char*)"()Ljava/lang/String;",                                      (void*)n_flag },
        { (char*)"gate",         (char*)"()J",                                                       (void*)n_gate },
        { (char*)"unpack",       (char*)"(Landroid/content/res/AssetManager;)[B",                    (void*)n_unpack },
        { (char*)"unpackStatus", (char*)"(Landroid/content/res/AssetManager;)Ljava/lang/String;",    (void*)n_unpackStatus },
    };
    if (env->RegisterNatives(c, kMethods, (jint)(sizeof(kMethods) / sizeof(kMethods[0]))) != JNI_OK)
        return JNI_ERR;
    return JNI_VERSION_1_6;
}
