// det_maps.h - what the address space says about who else is living in it.
//
// This is the module that still works when the attacker has renamed every
// thread and moved the port. frida's agent is a full ELF that must be mapped
// executable into the target; the *shape* of that mapping is the tell, and the
// JS runtime it carries drags in strings that cannot be renamed without
// breaking the frida client protocol itself ("frida:rpc").
#ifndef DET_MAPS_H
#define DET_MAPS_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_tokens.h"

#define RL_MAPS_CAP (1 << 20)

// ---------------------------------------------------------------------------
// 1. pathname tokens in /proc/self/maps
// ---------------------------------------------------------------------------
static inline void det_maps_token(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.maps.token", "frida/gadget tokens in maps pathnames", bit, gating);
    rl_sb b = rl_detail(p);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!buf) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    RL_T(frida, t1); RL_T(gadget, t2); RL_T(gum, t3); RL_T(refrida, t4); RL_T(linjector, t5);
    const char* needles[5] = { t1, t2, t3, t4, t5 };

    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int hit = 0, regions = 0;
    while (rl_map_next(&it, &m)) {
        regions++;
        if (!m.has_path) continue;
        for (int i = 0; i < 5; i++) {
            if (rl_strstr(m.path, needles[i])) {
                rl_sb_s(&b, "token '"); rl_sb_s(&b, needles[i]); rl_sb_s(&b, "' in ");
                rl_sb_s(&b, m.path);
                hit = 1; break;
            }
        }
        if (hit) break;
    }
    if (!hit) { rl_sb_s(&b, "regions="); rl_sb_u(&b, (uint64_t)regions); rl_sb_s(&b, ", no token in any pathname"); }
    rl_free(buf, RL_MAPS_CAP);
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 2. mapping *shape*: private anonymous executable memory
//
// A legitimately loaded .so is file-backed. ART's JIT caches are MAP_SHARED
// memfds. frida's agent is injected as a private anonymous / memfd mapping and
// marked executable. On a clean Pixel 6a / API 35 app process this count is 0.
// ---------------------------------------------------------------------------
static inline void det_maps_anonexec(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.maps.anonexec", "private anonymous executable mappings", bit, gating);
    rl_sb b = rl_detail(p);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!buf) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    RL_T(p_memfd_jit, jit);
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int count = 0, shown = 0;
    uint64_t bytes = 0;
    while (rl_map_next(&it, &m)) {
        if (!rl_perm_exec(&m) || !rl_perm_private(&m)) continue;
        int unbacked = (!m.has_path) || (m.path[0] == '[') || rl_strstr(m.path, "/memfd:");
        if (!unbacked) continue;
        if (m.has_path && rl_strstr(m.path, jit)) continue;   // ART JIT
        // kernel-provided executable pages, present in every process
        if (m.has_path && (rl_strcmp(m.path, "[vdso]") == 0 ||
                           rl_strcmp(m.path, "[vectors]") == 0 ||
                           rl_strcmp(m.path, "[sigpage]") == 0)) continue;
        count++;
        bytes += (m.end - m.start);
        if (shown < 3) {
            shown++;
            rl_sb_x(&b, m.start, 0); rl_sb_c(&b, '-'); rl_sb_x(&b, m.end, 0);
            rl_sb_c(&b, ' '); rl_sb_s(&b, m.perms); rl_sb_c(&b, ' ');
            rl_sb_s(&b, m.has_path ? m.path : "<anon>");
            rl_sb_s(&b, " | ");
        }
    }
    rl_sb_s(&b, "count="); rl_sb_u(&b, (uint64_t)count);
    rl_sb_s(&b, " bytes="); rl_sb_u(&b, bytes);
    rl_sb_s(&b, " (clean baseline=0)");
    rl_free(buf, RL_MAPS_CAP);
    rl_end(r, p, count > 0 ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 3. an ELF header living in anonymous memory = a library that was never
//    dlopen()'d from a file. frida-agent, gadget and most manual-map injectors
//    all look like this.
// ---------------------------------------------------------------------------
static inline void det_maps_elf_in_anon(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.maps.anonelf", "ELF header inside anonymous memory", bit, gating);
    rl_sb b = rl_detail(p);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!buf) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int hit = 0, scanned = 0;
    unsigned char hdr[20];
    while (rl_map_next(&it, &m) && !hit) {
        if (!rl_perm_read(&m)) continue;
        // file-backed is fine - EXCEPT a memfd or a deleted file, which is a
        // library that exists nowhere on disk. That is how frida-inject lands
        // its agent, so those must stay in scope.
        int memfd_like = m.has_path && (rl_strstr(m.path, "/memfd:") || rl_strstr(m.path, "(deleted)"));
        if (m.has_path && m.path[0] == '/' && !memfd_like) continue;
        if (m.has_path && m.path[0] == '[' && m.path[1] != 'a') continue;  // [stack] [heap] [vvar]
        if ((m.end - m.start) < 0x1000) continue;
        scanned++;
        if (rl_self_read(m.start, hdr, sizeof(hdr)) != (long)sizeof(hdr)) continue;
        if (hdr[0] == 0x7f && hdr[1] == 'E' && hdr[2] == 'L' && hdr[3] == 'F' &&
            hdr[4] == 2 /*ELFCLASS64*/ && (hdr[16] == 3 /*ET_DYN*/ || hdr[16] == 2)) {
            rl_sb_s(&b, "ET_DYN ELF at 0x"); rl_sb_x(&b, m.start, 0);
            rl_sb_s(&b, " in "); rl_sb_s(&b, m.has_path ? m.path : "<anon>");
            rl_sb_s(&b, " perms="); rl_sb_s(&b, m.perms);
            hit = 1;
        }
    }
    if (!hit) { rl_sb_s(&b, "scanned "); rl_sb_u(&b, (uint64_t)scanned); rl_sb_s(&b, " anon/memfd regions, no ELF header"); }
    rl_free(buf, RL_MAPS_CAP);
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 4. signature scan of unbacked memory.
//
// "frida:rpc" is the message envelope every frida client and agent agree on.
// Renaming it breaks the tool. firda explicitly leaves it alone. That makes it
// the single highest-value needle on the device.
// ---------------------------------------------------------------------------
#define RL_SCAN_CHUNK (256 * 1024)

static inline void det_mem_signature(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.mem.sig", "in-memory signature scan of unbacked regions", bit, gating);
    rl_sb b = rl_detail(p);
    size_t len = 0;
    char* maps = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!maps) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    // Needles stay encoded. rl_memmem_obf decodes one byte at a time during the
    // compare, so the plaintext never exists in our address space - otherwise
    // the scanner matches its own needle on its own stack.
    const uint8_t* needles[5] = {
        RLT_frida_rpc, RLT_libfrida, RLT_frida_agent_main, RLT_gum_script, RLT_frida_script_eng
    };
    const size_t nlen[5] = {
        RLT_frida_rpc_LEN, RLT_libfrida_LEN, RLT_frida_agent_main_LEN,
        RLT_gum_script_LEN, RLT_frida_script_eng_LEN
    };
    static const char* kNames[5] = { "frida:rpc", "LIBFRIDA", "frida_agent_main", "GumScript", "FridaScriptEngine" };
    size_t maxn = 0;
    for (int i = 0; i < 5; i++) if (nlen[i] > maxn) maxn = nlen[i];

    char* chunk = (char*)rl_alloc(RL_SCAN_CHUNK + 64);
    if (!chunk) { rl_sb_s(&b, "scratch alloc failed"); rl_free(maps, RL_MAPS_CAP); rl_end(r, p, RL_ERROR); return; }

    // addresses that belong to the scanner itself, so we never scan ourselves
    uint64_t self_stack = (uint64_t)(uintptr_t)&maps;
    uint64_t self_chunk = (uint64_t)(uintptr_t)chunk;
    uint64_t self_maps  = (uint64_t)(uintptr_t)maps;

    rl_map m;
    int hit = -1;
    uint64_t hit_at = 0, scanned_bytes = 0;
    int regions = 0, skipped_self = 0;

    RL_T(p_dev, devp);
    // Pass 0 = memfd / deleted-file images (that is where an injected agent
    // lives, and they are small). Pass 1 = everything else anonymous, within
    // what is left of the budget. Without this ordering the 200MB ART heap
    // eats the budget before the scanner ever reaches the agent.
    for (int pass = 0; pass < 2 && hit < 0; pass++) {
        rl_map_iter it; rl_map_iter_init(&it, maps, len);
        while (rl_map_next(&it, &m) && hit < 0) {
            if (!rl_perm_read(&m)) continue;
            int memfd_like = m.has_path && (rl_strstr(m.path, "/memfd:") || rl_strstr(m.path, "(deleted)"));
            if (pass == 0 && !memfd_like) continue;
            if (pass == 1 && memfd_like) continue;      // already done
            if (!memfd_like) {
                if (m.has_path && m.path[0] == '/') continue;
                if (m.has_path && rl_strstr(m.path, devp)) continue;
                if (m.has_path && m.path[0] == '[' && m.path[1] != 'a') continue;
            }
            uint64_t size = m.end - m.start;
            if (size > (64ULL << 20)) continue;
            if (scanned_bytes > (320ULL << 20)) break;   // hard budget
            if ((self_stack >= m.start && self_stack < m.end) ||
                (self_chunk >= m.start && self_chunk < m.end) ||
                (self_maps  >= m.start && self_maps  < m.end)) { skipped_self++; continue; }
            regions++;
            for (uint64_t off = 0; off < size && hit < 0; off += RL_SCAN_CHUNK - maxn) {
                size_t want = (size_t)((size - off) > RL_SCAN_CHUNK ? RL_SCAN_CHUNK : (size - off));
                long got = rl_self_read(m.start + off, chunk, want);
                if (got <= 0) break;
                scanned_bytes += (uint64_t)got;
                for (int i = 0; i < 5; i++) {
                    const char* f = rl_memmem_obf(chunk, (size_t)got, needles[i], nlen[i]);
                    if (f) { hit = i; hit_at = m.start + off + (uint64_t)(f - chunk); break; }
                }
            }
        }
    }

    if (hit >= 0) {
        rl_sb_s(&b, "signature '"); rl_sb_s(&b, kNames[hit]);
        rl_sb_s(&b, "' at 0x"); rl_sb_x(&b, hit_at, 0);
        rl_sb_s(&b, " in unbacked memory");
    } else {
        rl_sb_s(&b, "scanned "); rl_sb_u(&b, scanned_bytes / 1024);
        rl_sb_s(&b, "KiB over "); rl_sb_u(&b, (uint64_t)regions);
        rl_sb_s(&b, " anon regions (self-skipped "); rl_sb_u(&b, (uint64_t)skipped_self);
        rl_sb_s(&b, "), 5 signatures, clean");
    }
    rl_free(chunk, RL_SCAN_CHUNK + 64);
    rl_free(maps, RL_MAPS_CAP);
    rl_end(r, p, hit >= 0 ? RL_DETECTED : RL_CLEAN);
}

// ---------------------------------------------------------------------------
// 5. a mapping backed by a file that no longer exists, or by a memfd.
//    frida-inject and several loaders write the agent to a memfd and map it.
// ---------------------------------------------------------------------------
static inline void det_maps_memfd(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.maps.memfd", "executable memfd / deleted-file mappings", bit, gating);
    rl_sb b = rl_detail(p);
    size_t len = 0;
    char* buf = rl_slurp_big("/proc/self/maps", RL_MAPS_CAP, &len);
    if (!buf) { rl_sb_s(&b, "maps unreadable"); rl_end(r, p, RL_ERROR); return; }

    RL_T(p_memfd, memfd);
    RL_T(p_deleted, deleted);
    RL_T(p_memfd_jit, jit);
    rl_map_iter it; rl_map_iter_init(&it, buf, len);
    rl_map m;
    int count = 0, shown = 0;
    while (rl_map_next(&it, &m)) {
        if (!m.has_path || !rl_perm_exec(&m)) continue;
        int is_memfd = rl_strstr(m.path, memfd) != 0;
        int is_deleted = rl_strstr(m.path, deleted) != 0;
        if (!is_memfd && !is_deleted) continue;
        if (rl_strstr(m.path, jit)) continue;                 // ART's own JIT memfds
        count++;
        if (shown < 3) { shown++; rl_sb_s(&b, m.path); rl_sb_s(&b, " ["); rl_sb_s(&b, m.perms); rl_sb_s(&b, "] | "); }
    }
    rl_sb_s(&b, "count="); rl_sb_u(&b, (uint64_t)count);
    rl_free(buf, RL_MAPS_CAP);
    rl_end(r, p, count > 0 ? RL_DETECTED : RL_CLEAN);
}
#endif // DET_MAPS_H
