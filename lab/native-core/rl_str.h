// rl_str.h - freestanding string/mem helpers. Deliberately NOT libc:
// strstr/strcmp/memcmp are classic Interceptor targets in anti-RASP scripts.
#ifndef RL_STR_H
#define RL_STR_H
#include <stdint.h>
#include <stddef.h>

static inline size_t rl_strlen(const char* s) { const char* p = s; while (*p) p++; return (size_t)(p - s); }

static inline int rl_memcmp(const void* a, const void* b, size_t n) {
    const unsigned char* x = (const unsigned char*)a; const unsigned char* y = (const unsigned char*)b;
    for (size_t i = 0; i < n; i++) { if (x[i] != y[i]) return (int)x[i] - (int)y[i]; }
    return 0;
}
static inline void* rl_memcpy(void* d, const void* s, size_t n) {
    unsigned char* x = (unsigned char*)d; const unsigned char* y = (const unsigned char*)s;
    for (size_t i = 0; i < n; i++) x[i] = y[i];
    return d;
}
static inline void* rl_memset(void* d, int c, size_t n) {
    unsigned char* x = (unsigned char*)d; for (size_t i = 0; i < n; i++) x[i] = (unsigned char)c; return d;
}
static inline int rl_strcmp(const char* a, const char* b) {
    while (*a && *a == *b) { a++; b++; }
    return (int)(unsigned char)*a - (int)(unsigned char)*b;
}
static inline int rl_strncmp(const char* a, const char* b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (int)(unsigned char)a[i] - (int)(unsigned char)b[i];
        if (!a[i]) return 0;
    }
    return 0;
}
/** case-sensitive substring over a buffer that may contain NULs */
static inline const char* rl_memmem(const char* hay, size_t hn, const char* needle, size_t nn) {
    if (nn == 0 || hn < nn) return 0;
    for (size_t i = 0; i + nn <= hn; i++) {
        if (hay[i] == needle[0] && rl_memcmp(hay + i, needle, nn) == 0) return hay + i;
    }
    return 0;
}
static inline const char* rl_strstr(const char* hay, const char* needle) {
    return rl_memmem(hay, rl_strlen(hay), needle, rl_strlen(needle));
}
static inline int rl_atoi(const char* s) {
    int v = 0, neg = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-') { neg = 1; s++; }
    while (*s >= '0' && *s <= '9') { v = v * 10 + (*s - '0'); s++; }
    return neg ? -v : v;
}
static inline uint64_t rl_xtou(const char* s, int maxlen) {
    uint64_t v = 0;
    for (int i = 0; i < maxlen && s[i]; i++) {
        char c = s[i]; int d;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        v = (v << 4) | (uint64_t)d;
    }
    return v;
}

// ---- tiny bounded string builder -----------------------------------------
typedef struct { char* buf; size_t cap; size_t len; } rl_sb;

static inline void rl_sb_init(rl_sb* b, char* storage, size_t cap) { b->buf = storage; b->cap = cap; b->len = 0; if (cap) storage[0] = 0; }
static inline void rl_sb_c(rl_sb* b, char c) { if (b->len + 1 < b->cap) { b->buf[b->len++] = c; b->buf[b->len] = 0; } }
static inline void rl_sb_s(rl_sb* b, const char* s) { while (*s) rl_sb_c(b, *s++); }
static inline void rl_sb_n(rl_sb* b, size_t s, const char* p) { for (size_t i = 0; i < s; i++) rl_sb_c(b, p[i]); }
static inline void rl_sb_u(rl_sb* b, uint64_t v) {
    char t[24]; int i = 0;
    if (!v) { rl_sb_c(b, '0'); return; }
    while (v && i < 24) { t[i++] = (char)('0' + (v % 10)); v /= 10; }
    while (i--) rl_sb_c(b, t[i]);
}
static inline void rl_sb_i(rl_sb* b, int64_t v) { if (v < 0) { rl_sb_c(b, '-'); v = -v; } rl_sb_u(b, (uint64_t)v); }
static inline void rl_sb_x(rl_sb* b, uint64_t v, int pad) {
    static const char* H = "0123456789abcdef";
    char t[20]; int i = 0;
    if (!v) t[i++] = '0';
    while (v && i < 20) { t[i++] = H[v & 0xF]; v >>= 4; }
    while (i < pad && i < 20) t[i++] = '0';
    while (i--) rl_sb_c(b, t[i]);
}
static inline void rl_sb_hex(rl_sb* b, const uint8_t* p, size_t n) {
    static const char* H = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { rl_sb_c(b, H[p[i] >> 4]); rl_sb_c(b, H[p[i] & 0xF]); }
}

// ---- XOR-obfuscated literals ----------------------------------------------
// `strings libfoo.so | grep frida` is the cheapest triage an analyst runs.
// Every detection token in this lab is stored XOR'd and decoded into a stack
// buffer at the point of use, then wiped.
#define RL_OBF_KEY 0x5Au
static inline const char* rl_deobf(const uint8_t* src, size_t n, char* out) {
    for (size_t i = 0; i < n; i++) out[i] = (char)(src[i] ^ (uint8_t)(RL_OBF_KEY + i));
    out[n] = 0;
    return out;
}

/**
 * Search `hay` for an XOR-obfuscated token WITHOUT ever decoding it into a
 * buffer. Two reasons this matters:
 *
 *  1. a memory scanner that decodes "frida:rpc" onto its own stack and then
 *     scans its own address space FINDS ITS OWN NEEDLE. (Ask how we know.)
 *  2. an analyst dumping the process at the moment of the scan still sees no
 *     plaintext detection strings.
 */
static inline const char* rl_memmem_obf(const char* hay, size_t hn,
                                        const uint8_t* tok, size_t tn) {
    if (tn == 0 || hn < tn) return 0;
    const unsigned char first = (unsigned char)(tok[0] ^ (uint8_t)RL_OBF_KEY);
    for (size_t i = 0; i + tn <= hn; i++) {
        if ((unsigned char)hay[i] != first) continue;
        size_t k = 1;
        for (; k < tn; k++)
            if ((unsigned char)hay[i + k] != (unsigned char)(tok[k] ^ (uint8_t)(RL_OBF_KEY + k))) break;
        if (k == tn) return hay + i;
    }
    return 0;
}

/** Same, but for a NUL-terminated haystack. */
static inline const char* rl_strstr_obf(const char* hay, const uint8_t* tok, size_t tn) {
    return rl_memmem_obf(hay, rl_strlen(hay), tok, tn);
}

#endif // RL_STR_H
