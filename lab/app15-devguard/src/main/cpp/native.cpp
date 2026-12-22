// APP 15 - DevGuard. Three different ways to ask "is USB debugging on", and
// what it costs to lie to each of them.
//
// Developer options and USB debugging are NOT system properties. They live in
// Settings.Global, which is a ContentProvider backed by
// /data/system/users/0/settings_global.xml - a file an app cannot open
// (0600 system:system). Measured on Android 15 from inside an app:
//
//     Settings.Global.getInt(cr, "adb_enabled")   -> 1
//     getprop adb_enabled                          -> "" (not a property at all)
//     open("/data/system/users/0/settings_global.xml") -> EPERM
//
// And the read does not even reach the file or binder: the framework caches
// the values in an android.util.ArrayMap on the app's OWN heap, so 50
// consecutive reads cost zero openat and zero BINDER_WRITE_READ. The value an
// app "reads" is a value sitting in memory the attacker already owns.
//
// So this app asks the question three ways and compares:
//
//   L1 JAVA   Settings.Global           - cached in our heap, one Java.use() away
//   L2 LIBC   __system_property_get     - a real syscall-backed read, but a libc
//                                         export, so Interceptor reaches it (and
//                                         app08's prologue diff sees that)
//   L3 RAW    mmap /dev/__properties__/<context> and parse the property area
//             by hand - no libc, no PLT, nothing to Interceptor.attach
//
// L2 and L3 cannot see adb_enabled. They see its CONSEQUENCES: adbd is running
// and the USB function list contains "adb". That is the whole trick - you
// cannot lie about adb_enabled at the Java layer and leave the proxies
// untouched, because then the three layers disagree.
#include <jni.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_elf.h"
#include "rl_probe.h"
#include "rl_globals.h"
#include "rl_jni.h"
#include "rl_tokens.h"
#include "det_svc.h"
#include "det_debug.h"
#include "det_integrity.h"
#include "rl_flag.h"

RL_DEFINE_GLOBALS()

static const char kSelf[] = "libdevguard.so";

enum {
    B_JAVA_ADB   = 0,   // Settings.Global says adb is on
    B_JAVA_DEV   = 1,   // Settings.Global says developer options are on
    B_PROP_ADBD  = 2,   // libc: adbd is running / USB exports adb
    B_RAW_ADBD   = 3,   // raw property area: same
    B_DIVERGE    = 4,   // the three layers disagree -> somebody is lying
    B_PROP_HOOK  = 5,   // the property functions themselves are patched
    B_DEBUGGER   = 6,   // a debugger/tracer is attached
    B_SELFPATCH  = 7,   // our own PF_X segment (which holds .rodata) was edited
};

#define RL_PROT_READ_ONLY 1
#define RL_MAP_PRIVATE_F  2

// ---------------------------------------------------------------------------
// L2 - libc, resolved by hand from .dynamic (never dlsym)
// ---------------------------------------------------------------------------
typedef int  (*fn_prop_get)(const char*, char*);
typedef const void* (*fn_prop_find)(const char*);
typedef void (*fn_prop_readcb)(const void*, void (*)(void*, const char*, const char*, uint32_t), void*);

typedef struct { uint64_t get, find, readcb, base, end; char path[256]; int ok; } rl_propapi;

static void propapi_resolve(rl_propapi* P) {
    rl_memset(P, 0, sizeof(*P));
    RL_T(p_libc_short, libcname);
    rl_module m;
    if (!rl_find_module(libcname, &m)) return;
    P->base = m.base; P->end = m.end;
    for (int i = 0; i < 256; i++) P->path[i] = m.path[i];
    RL_T(s_prop_get, n1); RL_T(s_prop_find, n2); RL_T(s_prop_readcb, n3);
    P->get    = rl_elf_sym(P->base, n1);
    P->find   = rl_elf_sym(P->base, n2);
    P->readcb = rl_elf_sym(P->base, n3);
    P->ok     = P->get != 0;
}

static int prop_get_libc(const rl_propapi* P, const char* key, char* out, size_t cap) {
    out[0] = 0;
    if (!P->get) return 0;
    char tmp[128];
    tmp[0] = 0;
    int n = ((fn_prop_get)(uintptr_t)P->get)(key, tmp);
    if (n <= 0) return 0;
    rl_sb b; rl_sb_init(&b, out, cap); rl_sb_s(&b, tmp);
    return n;
}

/* second libc entry point for the SAME question - hooking only the obvious
 * one (__system_property_get) makes these two disagree */
struct cb_ctx { char* out; size_t cap; int got; };
static void prop_cb(void* ck, const char* name, const char* value, uint32_t serial) {
    (void)name; (void)serial;
    struct cb_ctx* c = (struct cb_ctx*)ck;
    rl_sb b; rl_sb_init(&b, c->out, c->cap);
    rl_sb_s(&b, value ? value : "");
    c->got = 1;
}
static int prop_get_callback(const rl_propapi* P, const char* key, char* out, size_t cap) {
    out[0] = 0;
    if (!P->find || !P->readcb) return 0;
    const void* pi = ((fn_prop_find)(uintptr_t)P->find)(key);
    if (!pi) return 0;
    struct cb_ctx c = { out, cap, 0 };
    ((fn_prop_readcb)(uintptr_t)P->readcb)(pi, prop_cb, &c);
    return c.got;
}

// ---------------------------------------------------------------------------
// L3 - the property area itself, mapped and parsed by hand
//
// Listing /dev/__properties__ is EPERM for an app, but OPENING a context file
// whose properties the app is allowed to read works. bionic's layout:
//
//     struct prop_info { atomic_uint32 serial; char value[92]; char name[]; };
//
// so the value sits 92 bytes before the name. We find the name, step back and
// read. No libc call anywhere on this path.
// ---------------------------------------------------------------------------
#define RL_PROP_AREA_MAX (256 * 1024)
#define RL_PROP_VALUE_MAX 92

struct rl_stat64 { uint64_t pad0[6]; uint64_t st_size; uint64_t pad1[10]; };

static int prop_get_raw(const char* ctx_path, const char* key, char* out, size_t cap) {
    out[0] = 0;
    int fd = rl_open(ctx_path, RL_O_RDONLY);
    if (fd < 0) return -1;

    /* Map only as far as the file goes. Mapping a fixed 256KB over a smaller
     * file looks harmless until the needle is absent: the scan then walks past
     * the last whole page and the process takes SIGBUS. */
    uint8_t stbuf[256];
    rl_memset(stbuf, 0, sizeof(stbuf));
    size_t len = 0;
    if (rl_sys4(RL_NR_newfstatat, fd, "", stbuf, 0x1000 /*AT_EMPTY_PATH*/) == 0) {
        len = (size_t)((struct rl_stat64*)stbuf)->st_size;
    }
    if (!len || len > RL_PROP_AREA_MAX) len = RL_PROP_AREA_MAX;

    long p = rl_sys6(RL_NR_mmap, 0, (long)len, RL_PROT_READ_ONLY,
                     RL_MAP_PRIVATE_F, fd, 0);
    rl_close(fd);
    if (p < 0 && p > -4096) return -2;
    const char* area = (const char*)(uintptr_t)p;

    size_t klen = rl_strlen(key);
    const char* hit = rl_memmem(area, len, key, klen + 1 /* include NUL */);
    int rc = -3;
    if (hit && (size_t)(hit - area) > RL_PROP_VALUE_MAX + 4) {
        const char* value = hit - RL_PROP_VALUE_MAX;
        int n = 0;
        while (n < RL_PROP_VALUE_MAX && value[n] && n + 1 < (int)cap) { out[n] = value[n]; n++; }
        out[n] = 0;
        rc = n;
    }
    rl_sys2(RL_NR_munmap, (long)(uintptr_t)area, (long)len);
    return rc;
}

// ---------------------------------------------------------------------------
// probes
// ---------------------------------------------------------------------------
static void run(rl_report* rep, int java_adb, int java_dev, int java_adbwifi, int java_debugger) {
    rl_rep_init(rep);
    rl_propapi P; propapi_resolve(&P);

    RL_T(k_adbd, k_adbd);
    RL_T(k_usbconf, k_usb);
    RL_T(k_usbpersist, k_usbp);
    RL_T(v_running, v_run);
    RL_T(v_adb, v_adb);
    RL_T(p_prop_usb, ctx_usb);

    char l2_adbd[128], l2_usb[128], l2_usbp[128], l2cb_usb[128], l3_usb[128];

    // ---- L1: what the managed layer believes -----------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.java.settings", "L1 Settings.Global (ContentProvider)", B_JAVA_ADB, 1);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, "adb_enabled="); rl_sb_i(&b, java_adb);
        rl_sb_s(&b, " development_settings_enabled="); rl_sb_i(&b, java_dev);
        rl_sb_s(&b, " adb_wifi_enabled="); rl_sb_i(&b, java_adbwifi);
        rl_sb_s(&b, " | cached in an ArrayMap on OUR heap: 50 reads = 0 openat, 0 binder");
        rl_end(rep, p, java_adb ? RL_DETECTED : RL_CLEAN);
    }
    {
        rl_probe* p = rl_begin(rep, "dev.java.devopts", "L1 developer options", B_JAVA_DEV, 1);
        rl_sb b = rl_detail(p);
        rl_sb_s(&b, java_dev ? "developer options ON" : "developer options off");
        rl_sb_s(&b, " | the XML behind this (/data/system/users/0/settings_global.xml) "
                    "is 0600 system:system - an app gets EPERM, so this is the ONLY way to read it");
        rl_end(rep, p, java_dev ? RL_DETECTED : RL_CLEAN);
    }

    // ---- L2: libc property reads ------------------------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.prop.libc", "L2 __system_property_get (resolved from .dynamic)", B_PROP_ADBD, 1);
        rl_sb b = rl_detail(p);
        if (!P.ok) { rl_sb_s(&b, "libc property API not resolvable"); rl_end(rep, p, RL_ERROR); }
        else {
            prop_get_libc(&P, k_adbd, l2_adbd, sizeof(l2_adbd));
            prop_get_libc(&P, k_usb,  l2_usb,  sizeof(l2_usb));
            prop_get_libc(&P, k_usbp, l2_usbp, sizeof(l2_usbp));
            rl_sb_s(&b, k_adbd); rl_sb_s(&b, "=["); rl_sb_s(&b, l2_adbd); rl_sb_s(&b, "] ");
            rl_sb_s(&b, k_usb);  rl_sb_s(&b, "=["); rl_sb_s(&b, l2_usb);  rl_sb_s(&b, "] ");
            rl_sb_s(&b, k_usbp); rl_sb_s(&b, "=["); rl_sb_s(&b, l2_usbp); rl_sb_s(&b, "]");
            int on = (rl_strcmp(l2_adbd, v_run) == 0) || (rl_strstr(l2_usb, v_adb) != 0);
            rl_sb_s(&b, on ? "  <- adbd is up / USB exports adb" : "  (no adb trace in properties)");
            rl_end(rep, p, on ? RL_DETECTED : RL_CLEAN);
        }
    }
    {
        rl_probe* p = rl_begin(rep, "dev.prop.callback", "L2b same value via __system_property_read_callback", -1, 0);
        rl_sb b = rl_detail(p);
        prop_get_callback(&P, k_usb, l2cb_usb, sizeof(l2cb_usb));
        rl_sb_s(&b, k_usb); rl_sb_s(&b, "=["); rl_sb_s(&b, l2cb_usb); rl_sb_s(&b, "]");
        rl_sb_s(&b, " | a SECOND libc entry point for the same question - hook only the "
                    "obvious one and these two stop agreeing");
        rl_end(rep, p, RL_INFO);
    }

    // ---- L3: the property area, by hand ------------------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.prop.raw", "L3 mmap /dev/__properties__ and parse it ourselves", B_RAW_ADBD, 1);
        rl_sb b = rl_detail(p);
        int rc = prop_get_raw(ctx_usb, k_usb, l3_usb, sizeof(l3_usb));
        if (rc < 0) {
            rl_sb_s(&b, "raw read failed rc="); rl_sb_i(&b, rc);
            rl_sb_s(&b, " (directory listing is EPERM; the context file itself is openable)");
            rl_end(rep, p, RL_ERROR);
        } else {
            rl_sb_s(&b, k_usb); rl_sb_s(&b, "=["); rl_sb_s(&b, l3_usb); rl_sb_s(&b, "]");
            rl_sb_s(&b, " read straight out of the mapped property area - no libc, no PLT, "
                        "nothing for Interceptor to attach to");
            int on = rl_strstr(l3_usb, v_adb) != 0;
            rl_end(rep, p, on ? RL_DETECTED : RL_CLEAN);
        }
    }

    // ---- the point of the whole app ----------------------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.diverge", "do the three layers agree?", B_DIVERGE, 1);
        rl_sb b = rl_detail(p);
        int l2_on = (rl_strcmp(l2_adbd, v_run) == 0) || (rl_strstr(l2_usb, v_adb) != 0);
        int l3_on = rl_strstr(l3_usb, v_adb) != 0;
        int l2b_on = rl_strstr(l2cb_usb, v_adb) != 0;

        rl_sb_s(&b, "L1(java)="); rl_sb_i(&b, java_adb);
        rl_sb_s(&b, " L2(libc)="); rl_sb_i(&b, l2_on);
        rl_sb_s(&b, " L2b(cb)="); rl_sb_i(&b, l2b_on);
        rl_sb_s(&b, " L3(raw)="); rl_sb_i(&b, l3_on);

        int diverged = 0;
        if (java_adb == 0 && (l2_on || l3_on)) {
            diverged = 1;
            rl_sb_s(&b, "  <- Settings says adb is OFF but adbd is running: the managed layer is lying");
        } else if (l2_on != l3_on) {
            diverged = 1;
            rl_sb_s(&b, "  <- libc and the raw property area disagree: __system_property_* is hooked");
        } else if (l2_on != l2b_on) {
            diverged = 1;
            rl_sb_s(&b, "  <- the two libc entry points disagree: only one of them was hooked");
        } else {
            rl_sb_s(&b, "  - consistent");
        }
        rl_end(rep, p, diverged ? RL_DETECTED : RL_CLEAN);
    }

    // ---- is the property API itself patched? --------------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.prop.integrity", "property functions: memory vs on-disk libc", B_PROP_HOOK, 1);
        rl_sb b = rl_detail(p);
        if (!P.ok) { rl_sb_s(&b, "libc not resolvable"); rl_end(rep, p, RL_ERROR); }
        else {
            RL_T(s_prop_get, n1); RL_T(s_prop_find, n2); RL_T(s_prop_readcb, n3);
            const char* names[3] = { n1, n2, n3 };
            uint64_t addrs[3] = { P.get, P.find, P.readcb };
            int checked = 0, patched = 0, tramp = 0;
            char first[72]; first[0] = 0;
            for (int i = 0; i < 3; i++) {
                if (!addrs[i]) continue;
                long off = rl_elf_file_offset(P.base, addrs[i]);
                if (off < 0) continue;
                uint8_t disk[16], mem[16];
                if (rl_file_pread(P.path, off, disk, 16) != 16) continue;
                if (rl_self_read(addrs[i], mem, 16) != 16) continue;
                checked++;
                if (rl_memcmp(disk, mem, 16) == 0) continue;
                patched++;
                if (rl_looks_like_trampoline((const uint32_t*)mem)) tramp++;
                if (!first[0]) { rl_sb fb; rl_sb_init(&fb, first, sizeof(first)); rl_sb_s(&fb, names[i]); }
            }
            rl_sb_s(&b, "checked="); rl_sb_u(&b, (uint64_t)checked);
            rl_sb_s(&b, " patched="); rl_sb_u(&b, (uint64_t)patched);
            rl_sb_s(&b, " trampoline-shaped="); rl_sb_u(&b, (uint64_t)tramp);
            if (first[0]) { rl_sb_s(&b, " first="); rl_sb_s(&b, first); }
            rl_end(rep, p, patched > 0 ? RL_DETECTED : RL_CLEAN);
        }
    }

    // ---- anti-debug ----------------------------------------------------------
    {
        rl_probe* p = rl_begin(rep, "dev.debugger", "debugger attached (Java + native)", B_DEBUGGER, 1);
        rl_sb b = rl_detail(p);
        long tracer = rl_status_int("TracerPid:");
        rl_sb_s(&b, "TracerPid="); rl_sb_i(&b, tracer);
        rl_sb_s(&b, " Debug.isDebuggerConnected="); rl_sb_i(&b, java_debugger);
        int bad = (tracer > 0 && tracer != g_rl_guard_pid) || java_debugger;
        if (tracer > 0 && tracer == g_rl_guard_pid) rl_sb_s(&b, " (our own guard)");
        rl_end(rep, p, bad ? RL_DETECTED : RL_CLEAN);
    }
    det_dbg_guard(rep, -1, 0);
    det_dbg_timing(rep, -1, 0);
    /* Gating, and it matters more here than elsewhere: on this build .rodata
     * sits inside the single PF_X LOAD, so the XOR-obfuscated detection tokens
     * are covered by the same byte-for-byte diff as the code. Patching the
     * token the app searches for is a real bypass against L2 and L3 - and this
     * probe is what notices it. */
    det_int_self_segment(rep, kSelf, B_SELFPATCH, 1);
}

// ---------------------------------------------------------------------------
extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_devguard_Native_scan(JNIEnv* env, jclass,
        jint javaAdb, jint javaDev, jint javaAdbWifi, jint javaDebugger) {
    rl_arm_ptrace_guard();
    rl_report rep;
    run(&rep, javaAdb, javaDev, javaAdbWifi, javaDebugger);
    return rl_report_to_jstring(env, &rep);
}

extern "C" JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_devguard_Native_flag(JNIEnv* env, jclass,
        jint javaAdb, jint javaDev, jint javaAdbWifi, jint javaDebugger) {
    rl_report rep;
    run(&rep, javaAdb, javaDev, javaAdbWifi, javaDebugger);
    return rl_flag_to_jstring(env, &rep, RL_FLAG_SALT, sizeof(RL_FLAG_SALT),
                              RL_FLAG_CT, RL_FLAG_LEN, RL_FLAG_TAG);
}
