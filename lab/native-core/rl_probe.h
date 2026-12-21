// rl_probe.h - probe result model shared by every native lab module,
// plus the evidence-bound flag gate.
#ifndef RL_PROBE_H
#define RL_PROBE_H
#include <stdint.h>
#include "rl_str.h"
#include "rl_sha256.h"
#include "rl_sys.h"

typedef enum { RL_CLEAN = 0, RL_DETECTED = 1, RL_ERROR = 2, RL_INFO = 3 } rl_verdict;

#define RL_DETAIL_CAP 448
#define RL_MAX_PROBES 40

typedef struct {
    const char* id;
    const char* name;
    int         verdict;
    int         bit;      // evidence bit index, -1 = informational only
    int         gating;   // 1 = this probe's bit feeds the flag KDF
    uint64_t    micros;
    char        detail[RL_DETAIL_CAP];
} rl_probe;

typedef struct {
    rl_probe p[RL_MAX_PROBES];
    int      n;
    uint64_t evidence;   // every probe that fired
    uint64_t gate;       // only the gating probes
    uint64_t t0;
} rl_report;

static inline void rl_rep_init(rl_report* r) {
    rl_memset(r, 0, sizeof(*r));
}

/** Begin a probe; returns the slot to fill in. */
static inline rl_probe* rl_begin(rl_report* r, const char* id, const char* name, int bit, int gating) {
    if (r->n >= RL_MAX_PROBES) return &r->p[RL_MAX_PROBES - 1];
    rl_probe* p = &r->p[r->n++];
    p->id = id; p->name = name; p->bit = bit; p->gating = gating;
    p->verdict = RL_CLEAN; p->detail[0] = 0;
    r->t0 = rl_mono_ns();
    return p;
}

/** Finish a probe, folding its outcome into the evidence bitmaps. */
static inline void rl_end(rl_report* r, rl_probe* p, int verdict) {
    p->verdict = verdict;
    p->micros = (rl_mono_ns() - r->t0) / 1000;
    if (verdict == RL_DETECTED && p->bit >= 0 && p->bit < 64) {
        r->evidence |= (1ULL << p->bit);
        if (p->gating) r->gate |= (1ULL << p->bit);
    }
}

static inline rl_sb rl_detail(rl_probe* p) {
    rl_sb b; rl_sb_init(&b, p->detail, RL_DETAIL_CAP); return b;
}

// ---------------------------------------------------------------------------
// Flag gate.
//
// key       = SHA256( salt || LE64(gate) )
// keystream = SHA256( key  || LE32(i) )     for each 32-byte block
// plaintext = ciphertext XOR keystream
// tag       = SHA256( key  || plaintext )[0..8]
//
// The point: the flag is NOT behind an `if (clean)`. The detection state *is*
// the key. Hooking a boolean to return false does not change `gate`, because
// `gate` is accumulated inside the native probes. Patching the probes to not
// set their bit works - and that is exactly the skill the lab is teaching -
// but it must be done to every gating probe at once, and the integrity probe
// notices .text edits.
// ---------------------------------------------------------------------------
static inline int rl_unlock(const uint8_t* salt, size_t saltlen,
                            const uint8_t* ct, size_t ctlen,
                            const uint8_t* tag8,
                            uint64_t gate, char* out, size_t cap) {
    uint8_t key[32];
    {
        rl_sha256 s; rl_sha256_init(&s);
        rl_sha256_update(&s, salt, saltlen);
        uint8_t g[8];
        for (int i = 0; i < 8; i++) g[i] = (uint8_t)(gate >> (8 * i));
        rl_sha256_update(&s, g, 8);
        rl_sha256_final(&s, key);
    }
    if (ctlen + 1 > cap) return -1;
    for (size_t off = 0; off < ctlen; off += 32) {
        uint8_t ks[32];
        rl_sha256 s; rl_sha256_init(&s);
        rl_sha256_update(&s, key, 32);
        uint32_t idx = (uint32_t)(off / 32);
        uint8_t ib[4] = { (uint8_t)idx, (uint8_t)(idx >> 8), (uint8_t)(idx >> 16), (uint8_t)(idx >> 24) };
        rl_sha256_update(&s, ib, 4);
        rl_sha256_final(&s, ks);
        size_t take = ctlen - off; if (take > 32) take = 32;
        for (size_t i = 0; i < take; i++) out[off + i] = (char)(ct[off + i] ^ ks[i]);
    }
    out[ctlen] = 0;
    uint8_t chk[32];
    {
        rl_sha256 s; rl_sha256_init(&s);
        rl_sha256_update(&s, key, 32);
        rl_sha256_update(&s, out, ctlen);
        rl_sha256_final(&s, chk);
    }
    if (rl_memcmp(chk, tag8, 8) != 0) { rl_memset(out, 0, ctlen + 1); return -2; }
    return 0;
}

// ---------------------------------------------------------------------------
// Serialisation for the JNI boundary: one string, RS/US separated.
//   record: id US name US verdict US bit US gating US micros US detail
//   records separated by RS; trailer record = "\x01" US evidence US gate
// ---------------------------------------------------------------------------
#define RL_US '\x1f'
#define RL_RS '\x1e'

static inline void rl_serialize(const rl_report* r, char* out, size_t cap) {
    rl_sb b; rl_sb_init(&b, out, cap);
    for (int i = 0; i < r->n; i++) {
        const rl_probe* p = &r->p[i];
        if (i) rl_sb_c(&b, RL_RS);
        rl_sb_s(&b, p->id);   rl_sb_c(&b, RL_US);
        rl_sb_s(&b, p->name); rl_sb_c(&b, RL_US);
        rl_sb_i(&b, p->verdict); rl_sb_c(&b, RL_US);
        rl_sb_i(&b, p->bit);  rl_sb_c(&b, RL_US);
        rl_sb_i(&b, p->gating); rl_sb_c(&b, RL_US);
        rl_sb_u(&b, p->micros); rl_sb_c(&b, RL_US);
        rl_sb_s(&b, p->detail);
    }
    rl_sb_c(&b, RL_RS);
    rl_sb_s(&b, "\x01"); rl_sb_c(&b, RL_US);
    rl_sb_x(&b, r->evidence, 16); rl_sb_c(&b, RL_US);
    rl_sb_x(&b, r->gate, 16);
}
#endif // RL_PROBE_H
