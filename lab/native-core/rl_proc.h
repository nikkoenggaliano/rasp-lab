// rl_proc.h - /proc parsing done entirely through raw svc syscalls.
#ifndef RL_PROC_H
#define RL_PROC_H
#include "rl_sys.h"
#include "rl_str.h"

// ---- anonymous scratch memory (mmap, not malloc: malloc is a hook magnet) --
static inline void* rl_alloc(size_t n) {
    long p = rl_sys6(RL_NR_mmap, 0, (long)n, RL_PROT_READ | RL_PROT_WRITE,
                     RL_MAP_PRIVATE | RL_MAP_ANONYMOUS, -1, 0);
    if (p < 0 && p > -4096) return 0;
    return (void*)p;
}
static inline void rl_free(void* p, size_t n) { if (p) rl_sys2(RL_NR_munmap, p, n); }

/** Slurp an arbitrarily large /proc file into a fresh mmap region. */
static inline char* rl_slurp_big(const char* path, size_t cap, size_t* out_len) {
    char* buf = (char*)rl_alloc(cap);
    if (!buf) return 0;
    int fd = rl_open(path, RL_O_RDONLY);
    if (fd < 0) { rl_free(buf, cap); return 0; }
    size_t total = 0;
    for (;;) {
        long n = rl_read(fd, buf + total, cap - 1 - total);
        if (n <= 0) break;
        total += (size_t)n;
        if (total >= cap - 1) break;
    }
    rl_close(fd);
    buf[total] = 0;
    if (out_len) *out_len = total;
    return buf;
}

// ---- /proc/self/maps ------------------------------------------------------
typedef struct {
    uint64_t start, end, offset, inode;
    char     perms[5];
    char     path[256];
    int      has_path;
} rl_map;

typedef struct { const char* cur; const char* end; } rl_map_iter;

static inline void rl_map_iter_init(rl_map_iter* it, const char* buf, size_t len) {
    it->cur = buf; it->end = buf + len;
}

static inline int rl_map_next(rl_map_iter* it, rl_map* m) {
    if (it->cur >= it->end) return 0;
    const char* line = it->cur;
    const char* nl = line;
    while (nl < it->end && *nl != '\n') nl++;
    it->cur = (nl < it->end) ? nl + 1 : it->end;

    rl_memset(m, 0, sizeof(*m));
    const char* p = line;
    m->start = rl_xtou(p, 16);
    while (p < nl && *p != '-') p++;
    if (p < nl) p++;
    m->end = rl_xtou(p, 16);
    while (p < nl && *p != ' ') p++;
    while (p < nl && *p == ' ') p++;
    for (int i = 0; i < 4 && p < nl && *p != ' '; i++) m->perms[i] = *p++;
    m->perms[4] = 0;
    while (p < nl && *p == ' ') p++;
    m->offset = rl_xtou(p, 16);
    while (p < nl && *p != ' ') p++;           // skip offset
    while (p < nl && *p == ' ') p++;
    while (p < nl && *p != ' ') p++;           // skip dev
    while (p < nl && *p == ' ') p++;
    m->inode = (uint64_t)rl_atoi(p);
    while (p < nl && *p != ' ') p++;           // skip inode
    while (p < nl && *p == ' ') p++;
    if (p < nl) {
        int i = 0;
        while (p < nl && i < (int)sizeof(m->path) - 1) m->path[i++] = *p++;
        m->path[i] = 0;
        m->has_path = i > 0;
    }
    return 1;
}

static inline int rl_perm_exec(const rl_map* m)    { return m->perms[2] == 'x'; }
static inline int rl_perm_read(const rl_map* m)    { return m->perms[0] == 'r'; }
static inline int rl_perm_write(const rl_map* m)   { return m->perms[1] == 'w'; }
static inline int rl_perm_private(const rl_map* m) { return m->perms[3] == 'p'; }

/** Find the mapped range of a module whose path contains `needle`. */
static inline int rl_module_range(const char* needle, uint64_t* lo, uint64_t* hi) {
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", 1 << 20, &len);
    if (!buf) return 0;
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m; int found = 0;
    uint64_t a = ~0ULL, b = 0;
    // Contiguity matters. With frida in the process the SAME library appears a
    // second time, mapped r--p at offset 0 from the same inode, hundreds of
    // gigabytes away from where the loader put it. Taking min(start) and
    // max(end) across every matching line then reports a module spanning most
    // of the address space, and every attribution test built on it goes wrong.
    // Keep only the first contiguous run.
    const uint64_t kGap = 4ULL << 20;
    while (rl_map_next(&it, &m)) {
        if (!m.has_path || !rl_strstr(m.path, needle)) continue;
        if (!found) { a = m.start; b = m.end; found = 1; continue; }
        if (m.start <= b + kGap) { if (m.end > b) b = m.end; }
    }
    rl_free(buf, 1 << 20);
    if (found) { *lo = a; *hi = b; }
    return found;
}


// ---- safe self-memory reads ------------------------------------------------
struct rl_iovec { void* iov_base; size_t iov_len; };

/**
 * Read our own memory via process_vm_readv instead of dereferencing it.
 * An unreadable page returns EFAULT rather than killing the process, so a
 * scanner can walk guard pages and PROT_NONE holes safely. It is also a
 * syscall, so an Interceptor on memcpy/read never sees it.
 */
static inline long rl_self_read(uint64_t addr, void* dst, size_t n) {
    struct rl_iovec liov = { dst, n };
    struct rl_iovec riov = { (void*)(uintptr_t)addr, n };
    return rl_sys6(RL_NR_process_vm_readv, rl_getpid(), (long)&liov, 1, (long)&riov, 1, 0);
}

// ---- /proc/self/status ----------------------------------------------------
/** Returns the integer after "<field>:" in /proc/self/status, or -1. */
static inline long rl_status_int(const char* field) {
    char buf[4096];
    long n = rl_slurp("/proc/self/status", buf, sizeof(buf));
    if (n <= 0) return -1;
    const char* p = rl_strstr(buf, field);
    if (!p) return -1;
    p += rl_strlen(field);
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    return (long)rl_atoi(p);
}

// ---- /proc/self/task ------------------------------------------------------
struct rl_dirent64 { uint64_t d_ino; int64_t d_off; unsigned short d_reclen; unsigned char d_type; char d_name[]; };

/** Calls cb(tid_string) for every entry in /proc/self/task. Returns the count. */
typedef void (*rl_task_cb)(const char* tid, void* user);

static inline int rl_each_task(rl_task_cb cb, void* user) {
    int fd = rl_open("/proc/self/task", RL_O_RDONLY | RL_O_DIRECTORY);
    if (fd < 0) return -1;
    char dbuf[8192];
    int count = 0;
    for (;;) {
        long n = rl_getdents64(fd, dbuf, sizeof(dbuf));
        if (n <= 0) break;
        long off = 0;
        while (off < n) {
            struct rl_dirent64* d = (struct rl_dirent64*)(dbuf + off);
            if (d->d_name[0] != '.') {
                count++;
                if (cb) cb(d->d_name, user);
            }
            off += d->d_reclen;
            if (d->d_reclen == 0) break;
        }
    }
    rl_close(fd);
    return count;
}

/** Reads /proc/self/task/<tid>/comm. */
static inline int rl_task_comm(const char* tid, char* out, size_t cap) {
    char path[96];
    rl_sb b; rl_sb_init(&b, path, sizeof(path));
    rl_sb_s(&b, "/proc/self/task/"); rl_sb_s(&b, tid); rl_sb_s(&b, "/comm");
    long n = rl_slurp(path, out, cap);
    if (n <= 0) return 0;
    for (long i = 0; i < n; i++) if (out[i] == '\n') { out[i] = 0; break; }
    return 1;
}

/** Reads /proc/self/task/<tid>/stat field 29 (startstack). */
static inline uint64_t rl_task_startstack(const char* tid) {
    char path[96], buf[1024];
    rl_sb b; rl_sb_init(&b, path, sizeof(path));
    rl_sb_s(&b, "/proc/self/task/"); rl_sb_s(&b, tid); rl_sb_s(&b, "/stat");
    long n = rl_slurp(path, buf, sizeof(buf));
    if (n <= 0) return 0;
    // skip comm which may contain spaces: find the last ')'
    const char* p = buf; const char* close = 0;
    while (*p) { if (*p == ')') close = p; p++; }
    if (!close) return 0;
    p = close + 1;
    int field = 2;  // we are now before field 3 (state)
    while (*p) {
        while (*p == ' ') p++;
        field++;
        if (field == 28) {   // startstack is field 28 in 0-based-after-comm terms
            uint64_t v = 0;
            while (*p >= '0' && *p <= '9') { v = v * 10 + (uint64_t)(*p - '0'); p++; }
            return v;
        }
        while (*p && *p != ' ') p++;
    }
    return 0;
}
#endif // RL_PROC_H
