// det_art.h - catching hooks in the MANAGED world, from native.
//
// `Java.use("x.Y").m.implementation = function(){}` does not patch bytecode.
// ART's implementation detail is that a jmethodID *is* an ArtMethod*, and
// Frida's Java bridge turns the target into a native method so its own
// trampoline can take over. That flips kAccNative in access_flags_ - a single
// bit, readable from native, that no amount of Java-side hooking can hide
// because the reader never calls a Java method to find it.
#ifndef DET_ART_H
#define DET_ART_H
#include <jni.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_elf.h"
#include "rl_probe.h"
#include "rl_tokens.h"
#include "det_maps.h"   // rl_self_read

// art/runtime/art_method.h, 64-bit, Android 11..16 - stable layout
//   +0x00 GcRoot<Class> declaring_class_      (4, compressed)
//   +0x04 uint32_t      access_flags_
//   +0x08 uint32_t      dex_method_index_
//   +0x0c uint16_t      method_index_
//   +0x0e uint16_t      hotness_count_
//   +0x10 void*         data_
//   +0x18 void*         entry_point_from_quick_compiled_code_
#define RL_ARTM_ACCESS_FLAGS 0x04
#define RL_ARTM_ENTRY_QUICK  0x18

#define RL_kAccNative            0x00000100u
#define RL_kAccFastNative        0x00080000u
#define RL_kAccCriticalNative    0x00200000u
#define RL_kAccCompileDontBother 0x02000000u

typedef struct {
    uint32_t access_flags;
    uint64_t entry_quick;
    int      ok;
} rl_artmethod;

static inline int rl_read_artmethod(jmethodID mid, rl_artmethod* out) {
    rl_memset(out, 0, sizeof(*out));
    if (!mid) return 0;
    uint64_t base = (uint64_t)(uintptr_t)mid;
    if (rl_self_read(base + RL_ARTM_ACCESS_FLAGS, &out->access_flags, 4) != 4) return 0;
    if (rl_self_read(base + RL_ARTM_ENTRY_QUICK, &out->entry_quick, 8) != 8) return 0;
    out->ok = 1;
    return 1;
}

/**
 * A method we declared in our own DEX as a plain Kotlin function must never
 * carry kAccNative. If it does, something rewrote it at runtime.
 */
static inline void det_art_canary(rl_report* r, JNIEnv* env,
                                  const char* cls, const char* name, const char* sig,
                                  int bit, int gating) {
    rl_probe* p = rl_begin(r, "art.canary", "ArtMethod access_flags of a Kotlin canary", bit, gating);
    rl_sb b = rl_detail(p);

    jclass c = env->FindClass(cls);
    if (!c) { env->ExceptionClear(); rl_sb_s(&b, "canary class not found: "); rl_sb_s(&b, cls); rl_end(r, p, RL_ERROR); return; }
    jmethodID mid = env->GetMethodID(c, name, sig);
    if (!mid) { env->ExceptionClear(); rl_sb_s(&b, "canary method not found"); rl_end(r, p, RL_ERROR); return; }

    rl_artmethod m;
    if (!rl_read_artmethod(mid, &m)) { rl_sb_s(&b, "ArtMethod unreadable at 0x"); rl_sb_x(&b, (uint64_t)(uintptr_t)mid, 0); rl_end(r, p, RL_ERROR); return; }

    rl_sb_s(&b, "ArtMethod=0x"); rl_sb_x(&b, (uint64_t)(uintptr_t)mid, 0);
    rl_sb_s(&b, " access_flags=0x"); rl_sb_x(&b, m.access_flags, 8);
    rl_sb_s(&b, " entry=0x"); rl_sb_x(&b, m.entry_quick, 0);

    int hooked = 0;
    if (m.access_flags & RL_kAccNative) { rl_sb_s(&b, " kAccNative SET"); hooked = 1; }
    if (m.access_flags & RL_kAccCompileDontBother) rl_sb_s(&b, " kAccCompileDontBother");

    // the quick entrypoint must live inside a file-backed module (libart's
    // trampolines, or JIT/AOT code); an entrypoint in anonymous memory is a
    // trampoline somebody mapped in.
    if (m.entry_quick) {
        size_t len = 0;
        char* maps = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
        if (maps) {
            rl_map_iter it; rl_map_iter_init(&it, maps, len);
            rl_map mm; int found = 0;
            while (rl_map_next(&it, &mm)) {
                if (m.entry_quick >= mm.start && m.entry_quick < mm.end) {
                    found = 1;
                    rl_sb_s(&b, " in "); rl_sb_s(&b, mm.has_path ? mm.path : "<anon>");
                    if (!mm.has_path || mm.path[0] != '/') { rl_sb_s(&b, " UNBACKED"); hooked = 1; }
                    break;
                }
            }
            if (!found) { rl_sb_s(&b, " entry not in any mapping"); hooked = 1; }
            rl_free(maps, RL_MAPS_CAP);
        }
    }
    if (!hooked) rl_sb_s(&b, " - clean");
    rl_end(r, p, hooked ? RL_DETECTED : RL_CLEAN);
}

/**
 * Every function pointer in the JNINativeInterface table must point into
 * libart. A JNI-level hook (used by some Xposed-likes and by Frida's
 * `Interceptor` when applied to JNI entry points) shows up here.
 */
static inline void det_art_jnitable(rl_report* r, JNIEnv* env, int bit, int gating) {
    rl_probe* p = rl_begin(r, "art.jnitable", "JNIEnv function table points into libart", bit, gating);
    rl_sb b = rl_detail(p);
    RL_T(p_libart, artname);
    rl_module art;
    if (!rl_find_module(artname, &art)) { rl_sb_s(&b, "libart not found"); rl_end(r, p, RL_ERROR); return; }

    const uint64_t* table = (const uint64_t*)(uintptr_t)(*(void**)env);
    // JNINativeInterface has 233 slots; the first 4 are reserved NULLs
    const int kSlots = 233;
    int checked = 0, outside = 0;
    char first[80]; first[0] = 0;
    for (int i = 4; i < kSlots; i++) {
        uint64_t fp = 0;
        if (rl_self_read((uint64_t)(uintptr_t)(table + i), &fp, 8) != 8) break;
        if (!fp) continue;
        checked++;
        if (fp >= art.base && fp < art.end) continue;
        outside++;
        if (!first[0]) { rl_sb fb; rl_sb_init(&fb, first, sizeof(first));
            rl_sb_s(&fb, "slot "); rl_sb_u(&fb, (uint64_t)i); rl_sb_s(&fb, " -> 0x"); rl_sb_x(&fb, fp, 0); }
    }
    rl_sb_s(&b, "libart=0x"); rl_sb_x(&b, art.base, 0); rl_sb_c(&b, '-'); rl_sb_x(&b, art.end, 0);
    rl_sb_s(&b, " slots="); rl_sb_u(&b, (uint64_t)checked);
    rl_sb_s(&b, " outside="); rl_sb_u(&b, (uint64_t)outside);
    if (first[0]) { rl_sb_s(&b, " | "); rl_sb_s(&b, first); }
    rl_end(r, p, outside > 0 ? RL_DETECTED : RL_CLEAN);
}

/**
 * Frida's Java bridge loads its own DEX into the target so it can build
 * wrapper classes. Asking the ART class-linker whether a frida-internal class
 * resolves is cheap and very specific.
 */
static inline void det_art_classes(rl_report* r, JNIEnv* env, int bit, int gating) {
    rl_probe* p = rl_begin(r, "art.classes", "frida/Xposed support classes resolvable", bit, gating);
    rl_sb b = rl_detail(p);
    static const char* kClasses[] = {
        "re/frida/ClassFactory",
        "re/frida/MethodReplacement",
        "re/frida/Frida",
        "de/robv/android/xposed/XposedBridge",
        "org/lsposed/lspd/core/Main",
    };
    int hit = 0;
    for (unsigned i = 0; i < sizeof(kClasses) / sizeof(kClasses[0]); i++) {
        jclass c = env->FindClass(kClasses[i]);
        if (c) {
            rl_sb_s(&b, "resolved "); rl_sb_s(&b, kClasses[i]);
            env->DeleteLocalRef(c);
            hit = 1;
            break;
        }
        env->ExceptionClear();
    }
    if (!hit) rl_sb_s(&b, "5 instrumentation classes, none resolvable in this classloader");
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}
#endif // DET_ART_H
