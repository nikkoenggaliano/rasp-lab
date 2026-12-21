// rl_elf.h - minimal ELF64 reader used for two things:
//   * resolving symbols WITHOUT dlsym (dlsym is a one-line Interceptor target)
//   * translating a runtime address back to a file offset so the in-memory
//     bytes can be diffed against the bytes on disk
#ifndef RL_ELF_H
#define RL_ELF_H
#include <stdint.h>
#include "rl_str.h"
#include "rl_sys.h"
#include "rl_proc.h"

typedef struct { uint8_t e_ident[16]; uint16_t e_type, e_machine; uint32_t e_version;
    uint64_t e_entry, e_phoff, e_shoff; uint32_t e_flags;
    uint16_t e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx; } Rl_Ehdr;

typedef struct { uint32_t p_type, p_flags; uint64_t p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align; } Rl_Phdr;

typedef struct { int64_t d_tag; uint64_t d_val; } Rl_Dyn;

typedef struct { uint32_t st_name; uint8_t st_info, st_other; uint16_t st_shndx;
    uint64_t st_value, st_size; } Rl_Sym;

#define RL_PT_LOAD     1
#define RL_PT_DYNAMIC  2
#define RL_DT_NULL     0
#define RL_DT_HASH     4
#define RL_DT_STRTAB   5
#define RL_DT_SYMTAB   6
#define RL_DT_STRSZ    10
#define RL_DT_SYMENT   11
#define RL_DT_GNU_HASH 0x6ffffef5

/**
 * Resolve `name` in the module loaded at `base` by walking its own .dynamic.
 * Returns the absolute runtime address, or 0.
 */
static inline uint64_t rl_elf_sym(uint64_t base, const char* name) {
    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)base;
    if (eh->e_ident[0] != 0x7f || eh->e_ident[1] != 'E') return 0;
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(base + eh->e_phoff);

    uint64_t min_vaddr = ~0ULL, dyn_vaddr = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
        if (ph[i].p_type == RL_PT_DYNAMIC) dyn_vaddr = ph[i].p_vaddr;
    }
    if (!dyn_vaddr || min_vaddr == ~0ULL) return 0;
    uint64_t bias = base - min_vaddr;

    const Rl_Dyn* dyn = (const Rl_Dyn*)(uintptr_t)(bias + dyn_vaddr);
    uint64_t symtab = 0, strtab = 0, syment = sizeof(Rl_Sym), strsz = 0, gnuhash = 0, hash = 0;
    for (const Rl_Dyn* d = dyn; d->d_tag != RL_DT_NULL; d++) {
        switch (d->d_tag) {
            case RL_DT_SYMTAB:   symtab  = d->d_val; break;
            case RL_DT_STRTAB:   strtab  = d->d_val; break;
            case RL_DT_SYMENT:   syment  = d->d_val; break;
            case RL_DT_STRSZ:    strsz   = d->d_val; break;
            case RL_DT_GNU_HASH: gnuhash = d->d_val; break;
            case RL_DT_HASH:     hash    = d->d_val; break;
            default: break;
        }
    }
    if (!symtab || !strtab || !syment) return 0;
    // bionic stores already-relocated (absolute) pointers in some builds
    uint64_t sym_addr = (symtab > base) ? symtab : (bias + symtab);
    uint64_t str_addr = (strtab > base) ? strtab : (bias + strtab);

    uint64_t nsyms = 0;
    if (hash) {
        const uint32_t* h = (const uint32_t*)(uintptr_t)((hash > base) ? hash : (bias + hash));
        nsyms = h[1];                                 // nchain == number of symbols
    } else if (str_addr > sym_addr) {
        nsyms = (str_addr - sym_addr) / syment;       // dynsym is immediately before dynstr
    }
    if (!nsyms || nsyms > 200000) nsyms = 60000;

    const Rl_Sym* syms = (const Rl_Sym*)(uintptr_t)sym_addr;
    const char* strs = (const char*)(uintptr_t)str_addr;
    (void)strsz; (void)gnuhash;
    for (uint64_t i = 0; i < nsyms; i++) {
        if (!syms[i].st_name) continue;
        const char* sn = strs + syms[i].st_name;
        if (rl_strcmp(sn, name) == 0 && syms[i].st_value) return bias + syms[i].st_value;
    }
    return 0;
}

/** Translate a runtime address inside a module to an offset in its file. */
static inline long rl_elf_file_offset(uint64_t base, uint64_t addr) {
    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)base;
    if (eh->e_ident[0] != 0x7f) return -1;
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(base + eh->e_phoff);
    uint64_t min_vaddr = ~0ULL;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
    if (min_vaddr == ~0ULL) return -1;
    uint64_t bias = base - min_vaddr;
    uint64_t v = addr - bias;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != RL_PT_LOAD) continue;
        if (v >= ph[i].p_vaddr && v < ph[i].p_vaddr + ph[i].p_filesz)
            return (long)(ph[i].p_offset + (v - ph[i].p_vaddr));
    }
    return -1;
}

/** Read `n` bytes at file offset `off` from `path`, via raw svc only. */
static inline long rl_file_pread(const char* path, long off, void* dst, size_t n) {
    int fd = rl_open(path, RL_O_RDONLY);
    if (fd < 0) return -1;
    if (rl_lseek(fd, off, 0 /*SEEK_SET*/) < 0) { rl_close(fd); return -1; }
    long got = rl_read(fd, dst, n);
    rl_close(fd);
    return got;
}

/** Locate the load base + on-disk path of the module whose path contains `needle`. */
typedef struct { uint64_t base, end; char path[256]; int found; } rl_module;

static inline int rl_find_module(const char* needle, rl_module* out) {
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", 1 << 20, &len);
    if (!buf) return 0;
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    rl_memset(out, 0, sizeof(*out));
    uint64_t lo = ~0ULL, hi = 0;
    char path[256]; path[0] = 0;
    while (rl_map_next(&it, &m)) {
        if (!m.has_path || !rl_strstr(m.path, needle)) continue;
        if (m.start < lo) { lo = m.start; }
        if (m.end > hi) hi = m.end;
        if (!path[0]) { int i = 0; while (m.path[i] && i < 255) { path[i] = m.path[i]; i++; } path[i] = 0; }
    }
    rl_free(buf, 1 << 20);
    if (hi == 0) return 0;
    out->base = lo; out->end = hi; out->found = 1;
    int i = 0; while (path[i] && i < 255) { out->path[i] = path[i]; i++; } out->path[i] = 0;
    return 1;
}
#endif // RL_ELF_H
