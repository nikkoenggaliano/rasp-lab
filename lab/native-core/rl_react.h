// rl_react.h - what a RASP does AFTER it decides.
//
// Apps 01-11 detect and report. That is the easy half. The hard half is the
// response, and it is where most products are weakest: a single
// `if (detected) System.exit(0)` is one hook away from being a no-op, and a
// crash that happens at the moment of detection tells the attacker exactly
// which check to go and disable.
//
// This header carries the vectors. Three apps use them differently:
//   app 12  immediate, in-process, one vector per detector
//   app 13  out of process - SIGKILL from a pid you are not inside
//   app 14  delayed and displaced - the crash is nowhere near the detection
#ifndef RL_REACT_H
#define RL_REACT_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_probe.h"
#include "rl_elf.h"
#include "rl_tokens.h"

#include <android/log.h>

#define RL_SIGSEGV 11
#define RL_SIGABRT 6
#define RL_SIGTRAP 5
#define RL_SIGILL  4
#define RL_SIGBUS  7

typedef enum {
    RL_KILL_NONE = 0,
    RL_KILL_EXIT_GROUP,     // svc exit_group(0)        - vanishes, no tombstone, no trace
    RL_KILL_SIGKILL,        // svc tgkill(self, SIGKILL)- uncatchable, no tombstone
    RL_KILL_ABORT,          // libc abort()             - SIGABRT, full tombstone
    RL_KILL_BRK,            // brk #0                   - SIGTRAP, PC at the trap site
    RL_KILL_NULLDEREF,      // *(int*)0 = x             - SIGSEGV at a known address
    RL_KILL_TEXT_PROT_NONE, // mprotect own .text       - SIGSEGV on the NEXT call, elsewhere
    RL_KILL_FPTR,           // corrupt a function ptr   - SIGSEGV when something unrelated calls it
    RL_KILL_STACK_SMASH,    // overflow past the canary - __stack_chk_fail, misleading backtrace
    RL_KILL_VECTOR_COUNT,
} rl_kill_vector;

static inline const char* rl_kill_name(int v) {
    switch (v) {
        case RL_KILL_EXIT_GROUP:     return "exit_group(0) via svc";
        case RL_KILL_SIGKILL:        return "tgkill(self, SIGKILL) via svc";
        case RL_KILL_ABORT:          return "abort() via libc";
        case RL_KILL_BRK:            return "brk #0 (SIGTRAP)";
        case RL_KILL_NULLDEREF:      return "null dereference (SIGSEGV)";
        case RL_KILL_TEXT_PROT_NONE: return "mprotect own .text PROT_NONE (SIGSEGV later)";
        case RL_KILL_FPTR:           return "corrupt a function pointer (SIGSEGV elsewhere)";
        case RL_KILL_STACK_SMASH:    return "stack canary overwrite (__stack_chk_fail)";
        default:                     return "none";
    }
}

/** What an analyst gets to work with after each vector fires. */
static inline const char* rl_kill_forensics(int v) {
    switch (v) {
        case RL_KILL_EXIT_GROUP:     return "clean exit, exit code 0, nothing in logcat, no tombstone";
        case RL_KILL_SIGKILL:        return "'Process ... has died' only; no tombstone, no backtrace";
        case RL_KILL_ABORT:          return "tombstone with a full backtrace through the detector";
        case RL_KILL_BRK:            return "SIGTRAP, PC lands exactly on the trap - easiest to trace back";
        case RL_KILL_NULLDEREF:      return "SIGSEGV at 0x0, backtrace points straight at the detector";
        case RL_KILL_TEXT_PROT_NONE: return "SIGSEGV in whatever ran next - the detector is not on the stack";
        case RL_KILL_FPTR:           return "SIGSEGV at a garbage PC with a legitimate-looking caller";
        case RL_KILL_STACK_SMASH:    return "__stack_chk_fail in a function that did nothing wrong";
        default:                     return "-";
    }
}

// ---------------------------------------------------------------------------
// the vectors
// ---------------------------------------------------------------------------
extern volatile int   g_rl_sink;             // defeats dead-store elimination
extern void*          g_rl_callback_slot;    // the pointer app 14 corrupts
extern uint64_t       rl_react_libc_abort;   // resolved once, by hand

typedef void (*rl_void_fn)(void);
typedef void (*rl_abort_fn)(void);

static inline void rl_log_reaction(const char* tag, const char* why, int vector) {
    char line[320];
    rl_sb b; rl_sb_init(&b, line, sizeof(line));
    rl_sb_s(&b, "REACTION vector="); rl_sb_s(&b, rl_kill_name(vector));
    rl_sb_s(&b, " trigger="); rl_sb_s(&b, why);
    rl_sb_s(&b, " | forensics: "); rl_sb_s(&b, rl_kill_forensics(vector));
    __android_log_write(ANDROID_LOG_INFO, tag, line);
}

RL_NOINLINE static void rl_smash_my_own_stack(void) {
    // Write past a local to clobber the stack-protector canary. The compiler
    // checks it on return, so the process dies in __stack_chk_fail with this
    // function's frame already gone.
    volatile char buf[32];
    for (int i = 0; i < 96; i++) buf[i] = (char)(0x41 + (i & 7));
    g_rl_sink += buf[0];
}

static inline void rl_execute_kill(int vector) {
    switch (vector) {
        case RL_KILL_EXIT_GROUP:
            rl_sys1(RL_NR_exit_group, 0);
            break;

        case RL_KILL_SIGKILL:
            rl_sys3(RL_NR_tgkill, rl_getpid(), rl_gettid(), 9 /*SIGKILL*/);
            break;

        case RL_KILL_ABORT:
            // resolved by hand so there is no PLT entry to redirect
            if (rl_react_libc_abort) ((rl_abort_fn)(uintptr_t)rl_react_libc_abort)();
            rl_sys3(RL_NR_tgkill, rl_getpid(), rl_gettid(), RL_SIGABRT);
            break;

        case RL_KILL_BRK:
            __builtin_trap();
            break;

        case RL_KILL_NULLDEREF:
            *(volatile int*)(uintptr_t)0 = 0xdead;
            break;

        case RL_KILL_TEXT_PROT_NONE: {
            // Take our own executable pages away. Nothing happens here; the
            // process dies the next time ANY code in this library runs, with
            // a backtrace that has nothing to do with the detector.
            uint64_t pc = (uint64_t)(uintptr_t)&rl_smash_my_own_stack;
            void* page = (void*)(uintptr_t)(pc & ~0xFFFULL);
            rl_mprotect(page, 0x4000, 0 /*PROT_NONE*/);
            break;
        }

        case RL_KILL_FPTR:
            // Point a callback the app legitimately uses at garbage. It dies
            // whenever that callback next fires, inside unrelated code.
            g_rl_callback_slot = (void*)(uintptr_t)0xA5A5A5A5A5A5A5A5ULL;
            break;

        case RL_KILL_STACK_SMASH:
            rl_smash_my_own_stack();
            break;

        default:
            break;
    }
}

/** Resolve abort() once, by hand (see det_svc.h for why not dlsym). */
static inline void rl_react_init(void) {
    if (rl_react_libc_abort) return;
    RL_T(p_libc_short, libcname);
    rl_module m;
    if (!rl_find_module(libcname, &m)) return;
    RL_T(s_abort, aname);
    rl_react_libc_abort = rl_elf_sym(m.base, aname);
}

#define RL_DEFINE_REACT_GLOBALS()        \
    volatile int g_rl_sink = 0;          \
    void*        g_rl_callback_slot = 0; \
    uint64_t     rl_react_libc_abort = 0;

#endif // RL_REACT_H
