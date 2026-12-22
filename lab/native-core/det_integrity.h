// det_integrity.h - "is the code running the code I shipped?"
//
// Signature detection asks *who* is in the process. Integrity detection asks
// *what changed*, which is strictly stronger: it has no signature database to
// go stale, and it fires on a tool nobody has ever seen before. It is also the
// only thing standing between the lab's svc module and an attacker who simply
// patches the svc instructions out.
#ifndef DET_INTEGRITY_H
#define DET_INTEGRITY_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_elf.h"
#include "rl_sha256.h"
#include "rl_probe.h"
#include "rl_tokens.h"
#include "det_maps.h"   // rl_self_read
#include "det_svc.h"    // rl_looks_like_trampoline

#define RL_ELF_FILE_CAP (24u << 20)
#define RL_PF_X 1

typedef struct {
    int      funcs_checked;
    int      funcs_patched;
    int      funcs_trampoline;
    char     first[96];
    int      ok;
} rl_prologue_scan;

/**
 * Diff the first 16 bytes of every exported function of a module against the
 * same bytes in the file it was loaded from.
 *
 * Why 16 bytes: every AArch64 inline-hook backend (Frida Interceptor, Dobby,
 * ShadowHook, xHook) has to overwrite between 4 and 16 bytes at the entry to
 * plant its branch. Why exported functions only: that is where hooks go,
 * and it keeps the scan to milliseconds instead of hashing megabytes.
 */
static inline void rl_scan_prologues(const char* module_needle, int max_syms, rl_prologue_scan* out) {
    rl_memset(out, 0, sizeof(*out));
    rl_module mod;
    if (!rl_find_module(module_needle, &mod)) return;

    size_t flen = 0;
    char* file = rl_slurp_big(mod.path, RL_ELF_FILE_CAP, &flen);
    if (!file) return;

    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)mod.base;
    if (eh->e_ident[0] != 0x7f) { rl_free(file, RL_ELF_FILE_CAP); return; }
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(mod.base + eh->e_phoff);
    uint64_t min_vaddr = ~0ULL, dyn_vaddr = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
        if (ph[i].p_type == RL_PT_DYNAMIC) dyn_vaddr = ph[i].p_vaddr;
    }
    if (!dyn_vaddr || min_vaddr == ~0ULL) { rl_free(file, RL_ELF_FILE_CAP); return; }
    uint64_t bias = mod.base - min_vaddr;

    const Rl_Dyn* dyn = (const Rl_Dyn*)(uintptr_t)(bias + dyn_vaddr);
    uint64_t symtab = 0, strtab = 0, syment = sizeof(Rl_Sym), hash = 0;
    for (const Rl_Dyn* d = dyn; d->d_tag != RL_DT_NULL; d++) {
        if (d->d_tag == RL_DT_SYMTAB) symtab = d->d_val;
        else if (d->d_tag == RL_DT_STRTAB) strtab = d->d_val;
        else if (d->d_tag == RL_DT_SYMENT) syment = d->d_val;
        else if (d->d_tag == RL_DT_HASH) hash = d->d_val;
    }
    if (!symtab || !strtab) { rl_free(file, RL_ELF_FILE_CAP); return; }
    uint64_t sym_addr = (symtab > mod.base) ? symtab : (bias + symtab);
    uint64_t str_addr = (strtab > mod.base) ? strtab : (bias + strtab);
    uint64_t nsyms = 0;
    if (hash) { const uint32_t* h = (const uint32_t*)(uintptr_t)((hash > mod.base) ? hash : (bias + hash)); nsyms = h[1]; }
    else if (str_addr > sym_addr) nsyms = (str_addr - sym_addr) / syment;
    if (!nsyms || nsyms > 400000) nsyms = 20000;

    const Rl_Sym* syms = (const Rl_Sym*)(uintptr_t)sym_addr;
    const char* strs = (const char*)(uintptr_t)str_addr;
    out->ok = 1;

    for (uint64_t i = 0; i < nsyms && out->funcs_checked < max_syms; i++) {
        if ((syms[i].st_info & 0xf) != 2) continue;       // STT_FUNC
        if (!syms[i].st_value || syms[i].st_size < 8) continue;
        uint64_t v = syms[i].st_value;
        long foff = -1;
        for (int k = 0; k < eh->e_phnum; k++) {
            if (ph[k].p_type != RL_PT_LOAD || !(ph[k].p_flags & RL_PF_X)) continue;
            if (v >= ph[k].p_vaddr && v + 16 <= ph[k].p_vaddr + ph[k].p_filesz) {
                foff = (long)(ph[k].p_offset + (v - ph[k].p_vaddr)); break;
            }
        }
        if (foff < 0 || (size_t)foff + 16 > flen) continue;
        uint8_t mem[16];
        if (rl_self_read(bias + v, mem, 16) != 16) continue;
        out->funcs_checked++;
        if (rl_memcmp(file + foff, mem, 16) == 0) continue;
        out->funcs_patched++;
        int t = rl_looks_like_trampoline((const uint32_t*)mem);
        if (t) out->funcs_trampoline++;
        if (!out->first[0]) {
            rl_sb fb; rl_sb_init(&fb, out->first, sizeof(out->first));
            rl_sb_s(&fb, strs + syms[i].st_name);
            rl_sb_s(&fb, "@0x"); rl_sb_x(&fb, bias + v, 0);
            rl_sb_s(&fb, " shape="); rl_sb_u(&fb, (uint64_t)t);
        }
    }
    rl_free(file, RL_ELF_FILE_CAP);
}

// ---------------------------------------------------------------------------
static inline void det_int_module(rl_report* r, const char* probe_id, const char* probe_name,
                                  const char* needle, int max_syms, int bit, int gating) {
    rl_probe* p = rl_begin(r, probe_id, probe_name, bit, gating);
    rl_sb b = rl_detail(p);
    rl_prologue_scan s;
    rl_scan_prologues(needle, max_syms, &s);
    if (!s.ok || !s.funcs_checked) {
        rl_sb_s(&b, "could not scan '"); rl_sb_s(&b, needle); rl_sb_s(&b, "'");
        rl_end(r, p, RL_ERROR);
        return;
    }
    rl_sb_s(&b, "exports checked="); rl_sb_u(&b, (uint64_t)s.funcs_checked);
    rl_sb_s(&b, " patched="); rl_sb_u(&b, (uint64_t)s.funcs_patched);
    rl_sb_s(&b, " trampoline-shaped="); rl_sb_u(&b, (uint64_t)s.funcs_trampoline);
    if (s.first[0]) { rl_sb_s(&b, " | first="); rl_sb_s(&b, s.first); }
    rl_end(r, p, s.funcs_patched > 0 ? RL_DETECTED : RL_CLEAN);
}

/** Our own .so: nobody should be patching this one at all. */
static inline void det_int_self(rl_report* r, const char* self_needle, int bit, int gating) {
    det_int_module(r, "int.self.text", "own library: exports vs on-disk ELF", self_needle, 4096, bit, gating);
}
static inline void det_int_libc(rl_report* r, int bit, int gating) {
    RL_T(p_libc_short, n);
    det_int_module(r, "int.libc.text", "libc.so: every export vs on-disk ELF", n, 4096, bit, gating);
}
static inline void det_int_libart(rl_report* r, int bit, int gating) {
    RL_T(p_libart, n);
    det_int_module(r, "int.libart.text", "libart.so: 6000 exports vs on-disk ELF", n, 6000, bit, gating);
}

// ---------------------------------------------------------------------------
// GOT integrity: every slot in our own global offset table must point at
// mapped, file-backed code. A GOT entry aiming into anonymous memory is a
// PLT hook (what xHook / Substrate / LD_PRELOAD shims leave behind).
// ---------------------------------------------------------------------------
static inline void det_int_got(rl_report* r, const char* self_needle, int bit, int gating) {
    rl_probe* p = rl_begin(r, "int.self.got", "own GOT slots point into file-backed code", bit, gating);
    rl_sb b = rl_detail(p);
    rl_module mod;
    if (!rl_find_module(self_needle, &mod)) { rl_sb_s(&b, "self module not found"); rl_end(r, p, RL_ERROR); return; }

    size_t len = 0;
    char* maps = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!maps) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)mod.base;
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(mod.base + eh->e_phoff);
    uint64_t min_vaddr = ~0ULL, dyn_vaddr = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
        if (ph[i].p_type == RL_PT_DYNAMIC) dyn_vaddr = ph[i].p_vaddr;
    }
    uint64_t bias = mod.base - min_vaddr;
    const Rl_Dyn* dyn = (const Rl_Dyn*)(uintptr_t)(bias + dyn_vaddr);
    uint64_t pltgot = 0, pltrelsz = 0;
    for (const Rl_Dyn* d = dyn; d->d_tag != RL_DT_NULL; d++) {
        if (d->d_tag == 3)  pltgot   = d->d_val;    // DT_PLTGOT
        if (d->d_tag == 2)  pltrelsz = d->d_val;    // DT_PLTRELSZ
    }
    int slots = 0, bad = 0;
    char firstbad[64]; firstbad[0] = 0;
    if (pltgot) {
        uint64_t got = (pltgot > mod.base) ? pltgot : (bias + pltgot);
        uint64_t n = (pltrelsz / 24) + 3;            // Elf64_Rela is 24 bytes; +3 reserved slots
        if (n > 512) n = 512;
        for (uint64_t i = 3; i < n; i++) {
            uint64_t target = 0;
            if (rl_self_read(got + i * 8, &target, 8) != 8) continue;
            if (!target) continue;
            slots++;
            // which region holds it?
            rl_map_iter it; rl_map_iter_init(&it, maps, len);
            rl_map m; int backed = 0;
            while (rl_map_next(&it, &m)) {
                if (target >= m.start && target < m.end) {
                    backed = m.has_path && m.path[0] == '/' && !rl_strstr(m.path, "/memfd:");
                    break;
                }
            }
            if (!backed) {
                bad++;
                if (!firstbad[0]) { rl_sb fb; rl_sb_init(&fb, firstbad, sizeof(firstbad));
                    rl_sb_s(&fb, "slot "); rl_sb_u(&fb, i); rl_sb_s(&fb, " -> 0x"); rl_sb_x(&fb, target, 0); }
            }
        }
    }
    rl_sb_s(&b, "got slots="); rl_sb_u(&b, (uint64_t)slots);
    rl_sb_s(&b, " unbacked="); rl_sb_u(&b, (uint64_t)bad);
    if (firstbad[0]) { rl_sb_s(&b, " | "); rl_sb_s(&b, firstbad); }
    rl_free(maps, RL_MAPS_CAP);
    rl_end(r, p, bad > 0 ? RL_DETECTED : RL_CLEAN);
}

/**
 * Byte-for-byte diff of our OWN executable segment against the .so on disk.
 *
 * Export-prologue scanning (above) is the right tool for libc and libart,
 * where there are thousands of entry points. For our own library it is useless:
 * -fvisibility=hidden means we export two JNI functions, so an attacker who
 * hooks an internal static function is invisible. Here we compare the whole
 * PF_X segment instead. PIC code has no text relocations, so on a clean
 * process the diff is exactly zero bytes.
 */
static inline void det_int_self_segment(rl_report* r, const char* self_needle, int bit, int gating) {
    rl_probe* p = rl_begin(r, "int.self.seg", "own .text segment: memory vs on-disk, byte for byte", bit, gating);
    rl_sb b = rl_detail(p);
    rl_module mod;
    if (!rl_find_module(self_needle, &mod)) { rl_sb_s(&b, "self module not found"); rl_end(r, p, RL_ERROR); return; }
    size_t flen = 0;
    char* file = rl_slurp_big(mod.path, RL_ELF_FILE_CAP, &flen);
    if (!file) { rl_sb_s(&b, "cannot read own .so from disk: "); rl_sb_s(&b, mod.path); rl_end(r, p, RL_ERROR); return; }

    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)mod.base;
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(mod.base + eh->e_phoff);
    uint64_t min_vaddr = ~0ULL;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
    uint64_t bias = mod.base - min_vaddr;

    uint64_t compared = 0, diff = 0;
    uint64_t first_at = 0;
    uint8_t  first_mem[8] = {0}, first_disk[8] = {0};
    uint8_t  chunk[4096];
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != RL_PT_LOAD || !(ph[i].p_flags & RL_PF_X)) continue;
        for (uint64_t off = 0; off < ph[i].p_filesz; off += sizeof(chunk)) {
            size_t want = (size_t)((ph[i].p_filesz - off) > sizeof(chunk) ? sizeof(chunk) : (ph[i].p_filesz - off));
            if ((size_t)(ph[i].p_offset + off) + want > flen) break;
            if (rl_self_read(bias + ph[i].p_vaddr + off, chunk, want) != (long)want) break;
            const uint8_t* disk = (const uint8_t*)(file + ph[i].p_offset + off);
            compared += want;
            for (size_t k = 0; k < want; k++) {
                if (chunk[k] == disk[k]) continue;
                if (!diff) {
                    first_at = bias + ph[i].p_vaddr + off + k;
                    rl_memcpy(first_mem, chunk + (k > want - 8 ? want - 8 : k), 8);
                    rl_memcpy(first_disk, disk + (k > want - 8 ? want - 8 : k), 8);
                }
                diff++;
            }
        }
    }
    rl_free(file, RL_ELF_FILE_CAP);
    rl_sb_s(&b, "compared="); rl_sb_u(&b, compared);
    rl_sb_s(&b, "B differing="); rl_sb_u(&b, diff);
    if (diff) {
        rl_sb_s(&b, " first@0x"); rl_sb_x(&b, first_at, 0);
        rl_sb_s(&b, " mem="); rl_sb_hex(&b, first_mem, 8);
        rl_sb_s(&b, " disk="); rl_sb_hex(&b, first_disk, 8);
    } else {
        rl_sb_s(&b, " (PIC text has no relocations; a clean process diffs to zero)");
    }
    rl_end(r, p, diff > 0 ? RL_DETECTED : RL_CLEAN);
}

/** SHA-256 of our own executable segment, shown so a write-up can diff builds. */
static inline void det_int_texthash(rl_report* r, const char* self_needle) {
    rl_probe* p = rl_begin(r, "int.self.hash", "SHA-256 of own executable segment", -1, 0);
    rl_sb b = rl_detail(p);
    rl_module mod;
    if (!rl_find_module(self_needle, &mod)) { rl_sb_s(&b, "self not found"); rl_end(r, p, RL_ERROR); return; }
    const Rl_Ehdr* eh = (const Rl_Ehdr*)(uintptr_t)mod.base;
    const Rl_Phdr* ph = (const Rl_Phdr*)(uintptr_t)(mod.base + eh->e_phoff);
    uint64_t min_vaddr = ~0ULL;
    for (int i = 0; i < eh->e_phnum; i++)
        if (ph[i].p_type == RL_PT_LOAD && ph[i].p_vaddr < min_vaddr) min_vaddr = ph[i].p_vaddr;
    uint64_t bias = mod.base - min_vaddr;
    rl_sha256 s; rl_sha256_init(&s);
    uint64_t total = 0;
    uint8_t chunk[4096];
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != RL_PT_LOAD || !(ph[i].p_flags & RL_PF_X)) continue;
        for (uint64_t off = 0; off < ph[i].p_filesz; off += sizeof(chunk)) {
            size_t want = (size_t)((ph[i].p_filesz - off) > sizeof(chunk) ? sizeof(chunk) : (ph[i].p_filesz - off));
            if (rl_self_read(bias + ph[i].p_vaddr + off, chunk, want) != (long)want) break;
            rl_sha256_update(&s, chunk, want);
            total += want;
        }
    }
    uint8_t h[32]; rl_sha256_final(&s, h);
    rl_sb_s(&b, "base=0x"); rl_sb_x(&b, mod.base, 0);
    rl_sb_s(&b, " bytes="); rl_sb_u(&b, total);
    rl_sb_s(&b, " sha256="); rl_sb_hex(&b, h, 12); rl_sb_s(&b, "...");
    rl_end(r, p, RL_INFO);
}
#endif // DET_INTEGRITY_H
