# App 11 — Fortress

**Package** `id.nikko.rasplab.fortress` · **Layer** native · 2 processes · packed
· **Source** [`lab/app11-fortress/`](../lab/app11-fortress/)

Every technique in the lab in one process, plus one that cannot exist in a
single process.

## Layers, cheapest first

| layer | what it does |
|---|---|
| `.init_array` | thread + timing baseline before any Java code runs |
| ptrace guard | forked child holds the tracer slot ([app 09](09-antidbg.md)) |
| in-process | maps, threads, signatures, svc divergence, integrity, port |
| **cross-process** | `:guard` reads the main process from outside |
| crypto gate | `main.gate \| guard.gate` must be 0 or the DEX stays ciphertext |

## The `.init_array` probe

The earliest point a library can observe anything, and it draws the
attach-vs-spawn line explicitly:

```c
__attribute__((constructor(102))) static void rl_fortress_ctor(void) {
    rl_snapshot_tids(&s);
    for (each tid) if (!rl_comm_allowed(comm, g_rl_procname)) bad++;
    g_early_dirty = bad;
    rl_arm_ptrace_guard();
}
```

Under `device.spawn()`:

```
HIT  early.init_array  'gmain' 'pool-frida' 'gdbus' 'gum-js-loop'
                       | off-allowlist at library load=4 of 30 | age=67ms
                       <-- somebody was ALREADY inside when the library loaded (spawn-gated)
```

Under a late attach the same probe reads clean and the in-process rows carry
the detection instead. The distinction is visible in the UI, which is the whole
reason it is a probe rather than an implementation detail.

## The second process

```xml
<service android:name=".GuardService" android:exported="false" android:process=":guard" />
```

`frida -U attach <pid>` lands in **one** address space. Everything that runs
there can be hooked by the agent, including every detector in apps 03–10. The
guard runs in `:guard`, has no Activity, no exported component and no launcher
icon, and reads the main process from outside:

```
PASS  guard.reach    pid 20848 = 'id.nikko.rasplab.fortress' maps=readable
PASS  guard.maps     regions=2262 token=0 anonexec=0
PASS  guard.threads  | off-allowlist=0/31
PASS  guard.tracer   TracerPid=20882 expected=20882
```

Its verdict is OR-ed into the key:

```c
rep->gate |= g_remote_gate;
```

so forging every row on the main process's screen does not produce the key.
Measured under frida:

```
HIT  dex.unpack  wrong key (gate=0x0000000040160a1f): no plaintext exists
```

Bits 16–19 of that gate were contributed by a process the agent never touched.

### The trade the defender makes

Reading `/proc/<target>/maps` requires `PTRACE_MODE_READ`, so the target must
run with `PR_SET_DUMPABLE == 1`:

```kotlin
Native.allowGuard()     // prctl(PR_SET_DUMPABLE, 1)
```

That is a genuine weakening — it also lets **any** same-uid process read the
target. Commercial RASP makes this trade; app 11 makes it explicitly and says
so in its own notes. Weigh it against what it buys.

### Staleness is a signal

Kill `:guard` and the main process notices:

```
HIT  guard.verdict  guard report is 97425ms stale - the guard process was stopped
HIT  guard.link     report is 97425ms old; :guard is not running
```

Two races had to be handled to make that trustworthy:

- **A report from a previous launch** is worse than no report — it is a verdict
  about a process that no longer exists. The activity records its own
  construction time in a field initialiser (which runs before `onCreate` fires
  the first scan) and discards anything older.
- **A cold start** needs a grace period, or every launch accuses the guard of
  being dead before it has booted. Nine seconds here.

## Continuous re-scan

Every two seconds, and a full scan costs ~2.8 s. That exposed a real UI bug: a
single-threaded executor queued the flag request behind several scans and the
button looked dead. The reveal gets its own executor.

Worth noting generally — if your RASP re-scans on a timer, make sure the thing
the user is waiting for is not behind it in a queue.

## Measured

Clean, both processes up:

```
=== app11 Fortress | 0 HIT 22 PASS 0 ERR 2 INFO | 2.8 s
FLAG app11 :: RASPLAB{app11_two_processes_one_key}  [host token fortress]
```

Frida spawned in:

```
=== app11 Fortress | 14 HIT 9 PASS | 13 distinct probes

-- in-process --------------------------------------------------------------
HIT  early.init_array   'gmain' 'pool-frida' 'gdbus' 'gum-js-loop'
                        | off-allowlist at library load=4 of 30
                        <-- somebody was ALREADY inside when the library loaded
HIT  svc.maps.anonexec  /memfd:frida-agent-64.so (deleted), 10 regions, 24,047,616 bytes
HIT  svc.maps.memfd     count=7
HIT  svc.maps.anonelf   ET_DYN ELF at 0x73460f3000
HIT  svc.mem.sig        signature 'frida_agent_main' at 0x73460f5a7c
HIT  svc.task.allow     'gmain' 'pool-frida' 'gdbus' 'gum-js-loop' | 4/36
HIT  int.libc.text      exports checked=1379 patched=7 trampoline-shaped=5 | first=exit
HIT  svc.port.fp        port 27042: 101 Switching Protocols on /ws

-- from the OTHER process --------------------------------------------------
HIT  guard.maps         injected images in the TARGET's address space ::
                        /memfd:frida-agent-64.so (deleted)
HIT  guard.threads      TARGET thread names against the allowlist ::
                        'gmain' 'pool-frida' 'gdbus' 'gum-js-loop'
HIT  guard.verdict      guard gate=0x0000000040060000, 5 remote probes

-- the consequence ---------------------------------------------------------
HIT  dex.unpack         wrong key (gate=0x0000000040160a1f): no plaintext exists
HIT  dex.loaded         not loaded
```

The three `guard.*` rows are the point of this app. They are produced by a
process the agent is not inside, and bits 16-19 of that gate came from there.
An agent that forges every in-process row still cannot contribute those bits.

Note also what PASSes: `svc.diverge.exist`, `svc.hook.prologue`,
`int.self.seg` and `dbg.guard`. Frida is present but hooked nothing in *this*
module, so the action-detectors stay quiet and the shape-detectors do all the
work.

## Bypass

There is no script for app 11, and that is the finding.

What you would need, simultaneously:

1. **Clear `svc.maps.anonexec`, `memfd`, `anonelf`, `mem.sig`** — the agent's
   own image. Not possible from inside the process. Needs a loader that maps
   the agent from a real file, or a kernel-level hider.
2. **Clear `svc.task.allow`** — doable, rename the threads
   ([app 06](06-threadscan.md)).
3. **Clear `int.libc.text`** — frida patches libc before your script runs.
   Needs unhook-around-the-check ([app 08](08-integrity.md)) — but any
   `Interceptor.attach` you place inside `libfortress.so` is caught by
   `int.self.seg`, which diffs the whole segment.
4. **Clear `svc.port.fp`** — host-side: gadget instead of server.
5. **Clear the guard's four bits** — in a second process you must also be
   inside.
6. **Survive `early.init_array`** — which records the state before your agent
   could have arrived, if you attached late, and records your presence if you
   spawned.

Points 1 and 3 are mutually hostile to point 6, and point 5 doubles the work.
The realistic routes leave Frida entirely:

- **static patching** — pull the APK, patch `libfortress.so` so the probes stop
  setting bits, resign, reinstall. Nothing in app 11 checks the APK signature,
  so this works.
- **kernel level** — a KernelSU module that hides the agent's mappings from
  `/proc/<pid>/maps` for both processes.
- **derive the key offline** — [§9 of the guide](00-guide-for-agent-to-bypass-mobile-rasp.md).
  The fortress is the most elaborate construction in the lab and it shares the
  same flaw as app 10: `gate == 0` is a constant.

## What it teaches

Stacking detectors is not what makes app 11 hard — apps 03–10 contain the same
detectors. Two things do:

1. **A second process**, because the attacker's foothold is per-pid.
2. **A key instead of a boolean**, because it removes the option of lying.

And the last section of the guide still applies to both: an evidence-bound key
whose clean state is a known constant is a speed bump, not a lock.
