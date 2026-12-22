// rl_globals.h - the one definition of the cross-module state, plus the
// .init_array constructor that captures the "before anyone could have
// attached" baselines.
#ifndef RL_GLOBALS_H
#define RL_GLOBALS_H
#include "rl_sys.h"
#include "det_thread.h"
#include "det_debug.h"

/**
 * Put this exactly once in each app's single translation unit.
 *
 * The constructor matters more than it looks: .init_array runs when the linker
 * maps the library, which for a library loaded from Application.onCreate is
 * long before any Activity exists - and, critically, before a `frida -U attach`
 * can land. A `frida -f` SPAWN, on the other hand, is already inside at this
 * point, which is exactly the difference the write-up uses to explain why
 * spawn-gating beats attach.
 */
#define RL_DEFINE_GLOBALS()                                                    \
    rl_tid_set g_rl_baseline_tids;                                             \
    int        g_rl_baseline_count = 0;                                        \
    char       g_rl_procname[64] = {0};                                        \
    int        g_rl_guard_pid = 0;                                             \
    uint64_t   g_rl_timing_baseline_ns = 0;                                    \
    uint64_t   g_rl_ctor_ns = 0;                                               \
    __attribute__((constructor(101))) static void rl_lab_ctor(void) {          \
        g_rl_ctor_ns = rl_mono_ns();                                           \
        rl_thread_baseline_capture();                                          \
        rl_timing_calibrate();                                                 \
    }

extern uint64_t g_rl_ctor_ns;

/** Milliseconds since .init_array ran. Shown in the UI as the "age" of the baseline. */
static inline uint64_t rl_ctor_age_ms(void) {
    return g_rl_ctor_ns ? (rl_mono_ns() - g_rl_ctor_ns) / 1000000ULL : 0;
}
#endif // RL_GLOBALS_H
