# App 12 — Tripwire

**Package** `id.nikko.rasplab.tripwire` · **Layer** native · immediate response
· **Source** [`lab/app12-tripwire/`](../lab/app12-tripwire/)

The first app in the lab whose protection is a **response** rather than a
report. Apps 01–11 all end the same way: a row turns red. That is a lab
convenience, and it is also what a lot of shipping RASP does — detect, send to
a backend, keep running — which gives an attacker unlimited attempts and full
visibility into which check fired.

## Seven detectors, seven ways to die

The variety is the whole design. A single `if (detected) exit(0)` is one hook
from being a no-op; seven different vectors means seven hooks, and two of them
are not hookable at all.

| detector | vector | what the analyst gets |
|---|---|---|
| `svc.maps.anonexec` | `tgkill(self, SIGKILL)` via svc | "Process … has died". No tombstone, no backtrace. |
| `svc.task.allow` | `exit_group(0)` via svc | Clean exit, code 0, **nothing in logcat at all**. |
| `svc.mem.sig` | `abort()` via libc | Full tombstone with the detector on the stack. |
| `svc.port.fp` | `brk #0` | SIGTRAP, PC exactly on the trap — easiest to trace back. |
| `svc.diverge.exist` | null dereference | SIGSEGV at `0x0`, backtrace points at the detector. |
| `svc.hook.prologue` | `mprotect` own `.text` → `PROT_NONE` | **Nothing happens here.** SIGSEGV in whatever runs next. |
| `int.self.seg` | stack-canary overwrite | `__stack_chk_fail` in a function that did nothing wrong. |

The table is sorted by how much it helps the attacker, roughly worst-to-best
for the defender at the top. `exit_group` tells them nothing; `brk` tells them
everything.

## Two details that matter

**The report is serialised before the wires are pulled.**

```c
jstring out = rl_report_to_jstring(env, &rep);
pull_wires(&rep);          // may not return
return out;
```

An armed app that dies here still produced a report — it just never reaches
the screen. That ordering is what lets the lab show you the wiring at all.

**Deferred vectors go first.**

```c
for (int pass = 0; pass < 2; pass++) {
    int deferred = (w->vector == RL_KILL_TEXT_PROT_NONE || w->vector == RL_KILL_FPTR);
    if ((pass == 0) != deferred) continue;
    rl_execute_kill(w->vector);
}
```

The two vectors that do **not** kill at the point of application are applied
first. If an agent blocks the loud ones, the process is already poisoned and
dies later anyway.

## It ships disarmed

An app that kills itself on sight is useless as teaching material, so the
wiring is visible and inert until you press **ARM**:

```
INFO  svc.maps.anonexec  tgkill(self, SIGKILL) via svc ::
                         idle -> tgkill(self, SIGKILL) via svc
                         | 'Process ... has died' only; no tombstone, no backtrace
```

## Measured

Clean device, armed: nothing fires, nothing dies. That is the correct result
and worth stating — a kill switch that trips on a clean device gets removed
from the product.

frida-server running on 27042, then ARM pressed:

```
pid before=21644  after=<DEAD>

RASPLAB : REACTION vector=brk #0 (SIGTRAP) trigger=svc.port.fp
          | forensics: SIGTRAP, PC lands exactly on the trap

libc    : Fatal signal 5 (SIGTRAP), code 1 (TRAP_BRKPT), fault addr 0x73d9d652b0
          in tid 21668 (pool-3-thread-1), pid 21644 (asplab.tripwire)
ActivityManager: Process id.nikko.rasplab.tripwire (pid 21644) has died: fg TOP
```

## Bypass

`frida/agent/12-tripwire.js`.

**What works on five of the seven:** install signal handlers. SIGTRAP, SIGSEGV,
SIGABRT, SIGBUS and SIGILL are all catchable, and a handler that simply
`longjmp`s away keeps the process alive. That covers `brk`, the null deref,
`abort`, the `mprotect` fallout and the canary.

**What does not:** `exit_group` and `SIGKILL` are raw `svc` instructions inside
`libtripwire.so`. There is no libc function in the path to hook, and SIGKILL
cannot be caught, blocked or ignored. For those two you must patch the
instruction stream or never let the detector fire.

**What is cheapest:** `Interceptor.replace` the JNI `scan` export so it returns
a forged clean report and never reaches `pull_wires`. Works for the UI, and —
as with [app 05](05-mapscan.md) — the flag is derived from a separate real
scan, so it stays locked.

## What it teaches

For the defender: pick the vector for its **forensics**, not its drama.
`exit_group(0)` leaks nothing; `brk #0` hands the attacker a map. And vary it,
because a single response is a single point of failure.

For the attacker: enumerate the vectors before you trip anything. Signal
handlers are cheap insurance and buy you most of them.
