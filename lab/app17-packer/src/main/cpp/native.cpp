// native.cpp - APP 17, Packer.
//
// The lab's other modules are honest binaries: what ships on disk is what runs
// in memory, and section 7's integrity probe is built on exactly that. A
// commercial packer breaks the assumption on purpose, and an agent that has
// only ever met the honest kind reads every consequence backwards.
//
// This module reproduces the four properties that matter, and nothing else:
//
//   1. its body is CIPHERTEXT in the shipped file. Twelve bytes of AArch64
//      live in .rodata XOR'd with a position-dependent key, so a disassembler
//      pointed at that offset reads nonsense and `strings` finds nothing.
//   2. it decrypts into a private anonymous page, flips it to r-x and runs
//      from there. That page is where the module actually executes, and no
//      module range contains it.
//   3. it announces the page's base, the way a real packer prints its own
//      decrypted base to the log, so attribution is possible at all.
//   4. its own anon-exec detector has to SUBTRACT that page, or it detects
//      itself. The first build did exactly that and it was very funny for
//      about four seconds.
#include <jni.h>
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_jni.h"
#include "rl_flag.h"

#include <android/log.h>
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "RASPLAB", __VA_ARGS__)

// --- bits ------------------------------------------------------------------
enum {
    B_ANON_EXEC = 0,   // gating: an anon r-x mapping that is not ours
    B_DUP_MAP   = 1,   // gating: our own library mapped twice from one inode
};

// --- the packed body -------------------------------------------------------
// plaintext (never present in the file):  mov x8,#172 ; svc #0 ; ret
static const uint8_t kBody[12] = {
    0xd2, 0x4e, 0xdc, 0x8f, 0x5f, 0x5f, 0x60, 0xb5, 0xa2, 0x60, 0x3b, 0xb3
};

// The key is volatile on purpose, and the first build of this module is why.
// With a plain `0x5A` constant, clang at -Os folded the whole XOR at compile
// time and stored the PLAINTEXT in .rodata, so `svc #0` sat in the shipped
// file at offset 0x680 and the module was packed in name only. Nothing in the
// build warned about it. Same failure the app 15 write-up records for the
// string obfuscator, arriving from a different direction, so the lesson is
// not "use XOR", it is "check the binary".
static volatile uint8_t kKey = 0x5A;

typedef int (*body_fn)(void);

static void*    g_region   = nullptr;   // the decrypted page, our "announced base"
static size_t   g_region_n = 0;
static body_fn  g_body     = nullptr;
static int      g_body_pid = -1;

/** Decrypt kBody into a fresh private anon page and make it executable. */
static int rl_unpack_body(void) {
    if (g_body) return 0;
    const size_t page = 16384;                       // this device's page size
    long p = rl_sys6(RL_NR_mmap, 0, page,
                     RL_PROT_READ | RL_PROT_WRITE,
                     RL_MAP_PRIVATE | RL_MAP_ANONYMOUS, -1, 0);
    if (p <= 0) return -1;
    uint8_t* dst = (uint8_t*)p;
    for (size_t i = 0; i < sizeof(kBody); i++)
        dst[i] = (uint8_t)(kBody[i] ^ ((kKey + i) & 0xFF));
    if (rl_mprotect(dst, page, RL_PROT_READ | RL_PROT_EXEC) != 0) {
        rl_sys2(RL_NR_munmap, p, page);
        return -2;
    }
    // icache maintenance: the bytes were written through the dcache
    __builtin___clear_cache((char*)dst, (char*)dst + sizeof(kBody));
    g_region = dst; g_region_n = page; g_body = (body_fn)dst;
    // A real packer prints this. Without it, attribution is guesswork.
    LOGI("app17 decrypted base 0x%llx .. 0x%llx  (%zu bytes, private anon r-x)",
         (unsigned long long)(uintptr_t)dst,
         (unsigned long long)((uintptr_t)dst + page), page);
    return 0;
}

// ---------------------------------------------------------------------------
// probes
// ---------------------------------------------------------------------------

/** Where our code actually is, and what a module-range test makes of it. */
static void probe_base(rl_report* r) {
    rl_probe* p = rl_begin(r, "pack.base", "the module's real text is a private anon page", -1, 0);
    if (!g_body) { rl_sb b = rl_detail(p); rl_sb_s(&b, "unpack failed"); rl_end(r, p, RL_ERROR); return; }
    uint64_t lo = 0, hi = 0;
    rl_module_range("libpacker.so", &lo, &hi);
    uint64_t a = (uint64_t)(uintptr_t)g_body;
    int inside = (a >= lo && a < hi);
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "body at 0x"); rl_sb_x(&b, a, 0);
    rl_sb_s(&b, ", libpacker.so maps 0x"); rl_sb_x(&b, lo, 0);
    rl_sb_s(&b, "-0x"); rl_sb_x(&b, hi, 0);
    rl_sb_s(&b, " | module-range test says ");
    rl_sb_s(&b, inside ? "OURS" : "NOT OURS");
    rl_sb_s(&b, ", and it is wrong");
    rl_end(r, p, RL_INFO);
}

/** The call really happens, from the anon page, and really reaches the kernel. */
static void probe_attribution(rl_report* r) {
    rl_probe* p = rl_begin(r, "pack.attribution", "a syscall issued from memory no module owns", -1, 0);
    if (!g_body) { rl_end(r, p, RL_ERROR); return; }
    g_body_pid = g_body();
    int real = rl_getpid();
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "anon page returned pid "); rl_sb_i(&b, g_body_pid);
    rl_sb_s(&b, ", kernel says "); rl_sb_i(&b, real);
    rl_sb_s(&b, g_body_pid == real ? " | agree" : " | DISAGREE");
    rl_sb_s(&b, ", so the executing code is real and its return address is anonymous");
    rl_end(r, p, g_body_pid == real ? RL_INFO : RL_DETECTED);
}

/** What section 7 would make of this module, which is the inverted reading. */
static void probe_diskdiff(rl_report* r) {
    rl_probe* p = rl_begin(r, "pack.diskdiff", "memory and disk differ on a clean device", -1, 0);
    if (!g_body) { rl_end(r, p, RL_ERROR); return; }
    int differ = 0;
    for (size_t i = 0; i < sizeof(kBody); i++)
        if (((const uint8_t*)g_body)[i] != kBody[i]) differ++;
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "compared "); rl_sb_u(&b, sizeof(kBody));
    rl_sb_s(&b, "B, differing "); rl_sb_i(&b, differ);
    rl_sb_s(&b, " | file 0x"); rl_sb_hex(&b, kBody, 4);
    rl_sb_s(&b, " vs running 0x"); rl_sb_hex(&b, (const uint8_t*)g_body, 4);
    rl_sb_s(&b, " | a prologue diff would call this patched, nothing patched it");
    rl_end(r, p, RL_INFO);
}

/**
 * The real detector, and the reason this app is a lab app and not a demo.
 *
 * Private anonymous executable mappings, minus ART's JIT, minus the page this
 * module decrypted itself into. Drop that last subtraction and the module
 * reports itself on a clean device, which is section 4's joke arriving from
 * the defender's side.
 */
static void probe_anonexec(rl_report* r) {
    rl_probe* p = rl_begin(r, "pack.anonexec", "anon exec mappings that are not ours", B_ANON_EXEC, 1);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", 1 << 20, &len);
    if (!buf) { rl_end(r, p, RL_ERROR); return; }
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int foreign = 0, jit = 0, mine = 0;
    uint64_t bytes = 0;
    uint64_t self_lo = (uint64_t)(uintptr_t)g_region;
    uint64_t self_hi = self_lo + g_region_n;
    while (rl_map_next(&it, &m)) {
        if (!rl_perm_exec(&m) || !rl_perm_private(&m)) continue;
        if (m.has_path && m.inode != 0) continue;          // file backed
        if (m.has_path && rl_strstr(m.path, "jit")) { jit++; continue; }
        if (g_region && m.start >= self_lo && m.start < self_hi) { mine++; continue; }
        if (m.has_path && rl_strstr(m.path, "[v")) continue; // [vdso] and friends
        foreign++; bytes += (m.end - m.start);
    }
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "foreign="); rl_sb_i(&b, foreign);
    rl_sb_s(&b, " bytes="); rl_sb_u(&b, bytes);
    rl_sb_s(&b, " | subtracted jit="); rl_sb_i(&b, jit);
    rl_sb_s(&b, " self="); rl_sb_i(&b, mine);
    if (!foreign) rl_sb_s(&b, " | nothing in this process is executing from memory we did not make");
    rl_free(buf, 1 << 20);
    rl_end(r, p, foreign ? RL_DETECTED : RL_CLEAN);
}

/**
 * A free presence detector that fell out of fixing a bug in the shared
 * module-range helper.
 *
 * The loader maps a library once, as a run of adjacent segments at one
 * address. An injected agent that wants to read the file compares it, or
 * relocate against it maps the SAME inode a second time, r--p at offset 0,
 * and the kernel puts that mapping wherever it likes. So two clusters of the
 * same inode means somebody other than the loader opened our library, and
 * there is no string to match and nothing to keep updated.
 */
static void probe_dupmap(rl_report* r) {
    rl_probe* p = rl_begin(r, "pack.dupmap", "our own library, mapped twice", B_DUP_MAP, 1);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", 1 << 20, &len);
    if (!buf) { rl_end(r, p, RL_ERROR); return; }
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int clusters = 0, segs = 0;
    uint64_t prev_end = 0, first = 0, other = 0;
    const uint64_t kGap = 4ULL << 20;
    while (rl_map_next(&it, &m)) {
        if (!m.has_path || !rl_strstr(m.path, "libpacker.so")) continue;
        segs++;
        if (!clusters || m.start > prev_end + kGap) {
            clusters++;
            if (clusters == 1) first = m.start; else if (!other) other = m.start;
        }
        prev_end = m.end;
    }
    rl_sb b = rl_detail(p);
    rl_sb_s(&b, "segments="); rl_sb_i(&b, segs);
    rl_sb_s(&b, " clusters="); rl_sb_i(&b, clusters);
    rl_sb_s(&b, " loader@0x"); rl_sb_x(&b, first, 0);
    if (clusters > 1) {
        rl_sb_s(&b, " second@0x"); rl_sb_x(&b, other, 0);
        rl_sb_s(&b, " | somebody other than the loader opened our file");
    } else {
        rl_sb_s(&b, " | one cluster, which is what a loader produces");
    }
    rl_free(buf, 1 << 20);
    rl_end(r, p, clusters > 1 ? RL_DETECTED : RL_CLEAN);
}

static void run_all(rl_report* r) {
    rl_rep_init(r);
    rl_unpack_body();
    probe_base(r);
    probe_attribution(r);
    probe_diskdiff(r);
    probe_anonexec(r);
    probe_dupmap(r);
}

extern "C" {

JNIEXPORT jstring JNICALL
Java_id_nikko_rasplab_packer_Native_scan(JNIEnv* env, jclass) {
    rl_report r; run_all(&r);
    return rl_report_to_jstring(env, &r);
}

/** The gate the Kotlin shim needs to derive the payload key. */
JNIEXPORT jlong JNICALL
Java_id_nikko_rasplab_packer_Native_gate(JNIEnv*, jclass) {
    rl_report r; run_all(&r);
    return (jlong)r.gate;
}

/** The announced decrypted base, so an agent can scope its scan to it. */
JNIEXPORT jlong JNICALL
Java_id_nikko_rasplab_packer_Native_base(JNIEnv*, jclass) {
    rl_unpack_body();
    return (jlong)(uintptr_t)g_region;
}

}
