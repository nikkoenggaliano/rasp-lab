# App 06 — ThreadScan

**Package** `id.nikko.rasplab.threadscan` · **Layer** native · tasks
· **Source** [`lab/app06-threadscan/`](../lab/app06-threadscan/)

Three generations of "who is running inside this process", in one app, so the
argument against blacklists can be made with numbers instead of opinion.

## Generation 1 — the blacklist

```c
"gmain", "gdbus", "gum-js-loop", "pool-frida", "frida-main-loop",
"pool-spawner", "gum-modify-thread-worker", "frida-eternal-agent", …
```

Plus, because this lab was built against it, the
[firda](https://github.com/nikkoenggaliano/firda) 17.30.0 rename map:
`hwui-worker`, `jit-thread-pool`, `gpool`, `gwork`, `pool-worker2`,
`hwinputsysio`, `jit-compiler-thread`, `media-codec-input-worker`.

```
HIT  svc.task.comm  tid 8584 comm='gmain' [upstream frida]
```

The label distinguishes upstream from firda, which is useful triage. It is
still a blacklist: it catches what it has seen, and a `sed` script beats it.

## Generation 2 — the baseline diff

Snapshot the task set in `.init_array` — before any Java code runs, before an
attach can land — and flag tids that appeared later and are not recognised:

```c
__attribute__((constructor(101))) static void rl_lab_ctor(void) {
    rl_thread_baseline_capture();
    rl_timing_calibrate();
}
```

This survives renaming, and it draws a clean line between **attach** and
**spawn**. Under `device.spawn()` the agent is already inside when
`.init_array` runs, so the baseline already contains frida's threads and the
delta is zero:

```
INFO  svc.task.baseline  threads then=30 | proc='id.nikko.rasplab.threadscan'
PASS  svc.task.growth    baseline=30 now=30 new=0 off-allowlist=0
```

That is honest, not broken. It is the reason app 11 reports its `.init_array`
snapshot as a probe of its own.

## Generation 3 — the allowlist

Throw the blacklist away. **Every** thread in an Android app process carries a
name from a small, known vocabulary. Anything outside it is the intruder.

```
HIT  svc.task.allow  'gmain' 'pool-frida' 'gdbus' 'gum-js-loop' | off-allowlist=4/30
```

This is the version that survives a rename pass, because the attacker now has
to **collide** with a name that already exists rather than invent one. firda's
`hwui-worker` is not `hwuiTask0`; `gpool` is not `pool-3-thread-1`.

### Calibrating it is the hard part

An allowlist is a false-positive machine until you measure the device. The
names that cost time here, every one a real Android thread:

| name | source |
|---|---|
| `plab.threadscan` | the main thread — Android names it after the **last 15 chars** of the package |
| `mali-cmar-backe`, `mali-mem-purge`, `mali-utility-wo` | Mali GPU driver |
| `Metrics Backgro` | platform telemetry, lives for a few hundred ms |
| `Verification th` | ART's verifier, during class loading only |
| `process reaper` | spawned by `java.lang.Runtime` |
| `SharedPreferenc` | SharedPreferences background writer |
| `pool-3-thread-1` | plain `java.util.concurrent` |

The main-thread case needs its own rule, because `comm` is truncated to 15
bytes keeping the **tail**:

```c
if (rl_strcmp(procname + (pl - cl), comm) == 0) return 1;   /* truncated tail */
```

And the glob needs `*` anywhere, not just trailing, so `pool-*-thread-*` can
match `pool-3-thread-1` while still rejecting `pool-frida` and `pool-spawner`.

### Debouncing

Two of those names are transient. A probe that flaps once an hour is a probe
the product team turns off, so the check samples twice, 60 ms apart, and only
counts names present in **both**:

```
PASS  svc.task.allow  | off-allowlist=0/25 (1 transient, ignored)
```

frida's threads live for the whole session, so debouncing costs nothing against
the thing that matters.

## Bypass — and this one is a clean win

`frida/agent/06-threadscan.js`. A thread's name is not privileged state:
`/proc/self/task/<tid>/comm` is writable **by the process itself**.

```js
const f = new File('/proc/self/task/' + tid + '/comm', 'w');
f.write('mali-cmar-backe');     // 15 bytes max
f.flush(); f.close();
```

Measured:

```
[+] tid 9660: gmain      -> mali-cmar-backe
[+] tid 9661: pool-frida -> mali-mem-purge
[+] tid 9662: gdbus      -> mali-utility-wo
[+] renamed 3 of 36 threads
=== app06 ThreadScan | 0 HIT 3 PASS
FLAG app06 :: RASPLAB{app06_every_thread_has_a_boring_name}
```

No patching, no Stalker, no symbol resolution. It defeats all three
generations at once, because the cover names are real Android names and
therefore on the allowlist.

Run it on a timer — frida spawns more threads as scripts load.

### The trap that costs an hour

Write the obvious version and it renames nothing:

```js
Process.enumerateThreads().forEach(t => { if (t.name === 'gmain') rename(t); });   // finds 0
```

**Frida cloaks its own threads from its own APIs.** On this app,
`Process.enumerateThreads()` reports 32 threads and `/proc/self/task` reports
36. The four it will not show you are exactly the four you came for. Read
procfs; the kernel does not cloak.

## What it teaches

For the defender: name-matching is a losing game, and the allowlist only buys
you the requirement that the attacker collide with a real name. That is a real
cost increase and not a wall. Pair it with something structural
([app 05](05-mapscan.md)) rather than relying on it alone.

For the attacker: this is the best effort-to-effect ratio in the whole lab.
