# App 09 — AntiDbg

**Package** `id.nikko.rasplab.antidbg` · **Layer** native · ptrace & timing
· **Source** [`lab/app09-antidbg/`](../lab/app09-antidbg/)

Not a detector — a **denial**. Linux permits exactly one tracer per thread, so
an app that traces itself first does not merely notice frida's injector, it
refuses it.

## The guard

```c
static inline int rl_arm_ptrace_guard(void) {
    int parent = rl_getpid();
    int was_dumpable = rl_dumpable_begin();
    rl_prctl(RL_PR_SET_PTRACER, RL_PR_SET_PTRACER_ANY, 0, 0, 0);

    long pid = rl_sys5(RL_NR_clone, RL_SIGCHLD, 0, 0, 0, 0);   /* fork() */
    if (pid == 0) {
        rl_prctl(RL_PR_SET_PDEATHSIG, RL_SIGKILL, 0, 0, 0);
        if (rl_ptrace(RL_PTRACE_SEIZE, parent, 0, 0) < 0) rl_sys1(RL_NR_exit_group, 1);
        for (;;) { rl_sys4(RL_NR_wait4, parent, &status, __WALL, 0); rl_sleep_ms(250); }
    }
    rl_sleep_ms(60);
    rl_dumpable_end(was_dumpable);
    return (g_rl_guard_pid = (int)pid);
}
```

Design choices that matter:

**`PTRACE_SEIZE`, not `PTRACE_ATTACH`.** SEIZE attaches without stopping the
tracee, so the app keeps running normally while the slot stays occupied.
ATTACH stops the main thread and you have to keep continuing it — a good way to
deadlock a UI.

**Raw `clone`, raw `ptrace`.** No libc function to hook, and the child never
touches the JVM. It speaks only raw syscalls from the moment it exists.

**`PR_SET_PDEATHSIG`** so the guard dies with the app rather than becoming an
orphan that keeps a dead pid traced.

**The dumpable dance.** Android starts non-debuggable apps with
`PR_SET_DUMPABLE == 0`, which denies same-uid ptrace *and* makes
`/proc/self/fd` root-owned. The guard lifts it for about 60 ms and puts it
straight back — long enough for the child to take the slot, which survives the
restore because the trace relationship already exists.

```
INFO  dbg.arm      forked guard, pid=16109 (PTRACE_SEIZE: attaches without stopping us)
PASS  dbg.guard    guard pid=16109 TracerPid=16109 (ptrace attach by anyone else returns EPERM)
PASS  dbg.tracerpid TracerPid: 16109 - this is our own guard child, the slot is ours
```

## The other probes

**`dbg.fdscan`** — readlink every `/proc/self/fd/*` looking for an agent `.so`
or a socket to frida. Needs the dumpable lift; without it the directory is
root-owned and the probe reports that fact rather than erroring:

```
PASS  dbg.fdscan  fds=139, no instrumentation artefact
```

**`dbg.procscan`** — walk `/proc` for an instrumentation daemon. On modern
Android an app uid sees almost nothing, and saying so is more useful than
failing:

```
PASS  dbg.procscan  visible pids=2 (hidepid hides root daemons from an app uid)
```

**`dbg.timing`** — a syscall-heavy workload, calibrated in `.init_array` and
compared per scan. Ratio rather than absolute time, so it does not depend on
the device being fast:

```
PASS  dbg.timing  baseline=144us now=201us ratio=1.3x
```

CPU governor noise sits well under 4×; Stalker is 20×+.

## Measured — the headline result

Frida spawned in, no bypass script:

```
=== app09 AntiDbg | 0 HIT 5 PASS 0 ERR 3 INFO
FLAG app09 :: RASPLAB{app09_the_tracer_slot_was_already_taken}
```

Zero hits — and that is the guard *losing*, not winning. With
`device.spawn()` the agent is inside before `.init_array` ever runs, so frida
did its ptrace work, detached, and the guard then took an empty slot. There was
nothing left to deny and nothing to detect.

Attach late and the ordering reverses: the guard owns the slot and frida's
injector gets `EPERM`.

**Whoever runs first wins.** That is the entire content of this app.

## Bypass

`frida/agent/09-antidbg.js`.

The blunt route — kill the guard:

```js
const kill = new NativeFunction(Module.getGlobalExportByName('kill'), 'int', ['int','int']);
kill(tracer, 9);
```

It frees the slot, and it trips the detector immediately, because an
unexpectedly **empty** slot is the signal:

```
HIT  dbg.guard  guard pid=16109 TracerPid=0  <-- guard was killed, the tracer slot is FREE
```

To do it quietly you would have to keep `TracerPid` non-zero *and* equal to the
pid the app expects — which you cannot, since you are not that process — or
forge the app's read of `/proc/self/status`, which is a raw `svc` read and
therefore [app 07](07-svcguard.md)'s trap.

The real answer is ordering: **spawn, do not attach.**

## What it teaches

For the defender: arm the guard as early as possible — `.init_array` of a
library loaded from `Application.onCreate`, not on first use. Note the
limitation honestly: `PTRACE_SEIZE` attaches to one thread, so full coverage
means seizing each thread, and the brief `PR_SET_DUMPABLE(1)` window is real
attack surface.

For the attacker: this is the clearest demonstration in the lab that
spawn-gating and attaching are different attacks with different detection
profiles. Reach for spawn by default.
