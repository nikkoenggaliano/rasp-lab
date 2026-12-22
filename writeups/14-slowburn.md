# App 14 — SlowBurn

**Package** `id.nikko.rasplab.slowburn` · **Layer** native · delayed & displaced
· **Source** [`lab/app14-slowburn/`](../lab/app14-slowburn/)

[App 12](12-tripwire.md) kills at the moment of detection. That is honest, and
it is a gift: the backtrace at the crash site names the check that fired, so
one run tells the attacker exactly what to disable.

This app separates detection from death in both **time** and **code**.

```
t+0s        a detector fires. Nothing happens. The app carries on normally.
t+3..20s    a fuse burns down and a vector is APPLIED — and even then,
            nothing crashes.
some time   the process dies inside ordinary code that did nothing wrong.
later
```

## The fuse

```c
uint64_t r = rl_rand64();                      // getrandom
uint64_t delay_ms = 3000 + (r % 17000);        // 3 .. 20 s
g_fuse_vec = kDisplacedVectors[(r >> 32) % RL_DISP_N];
g_fuse_at_ns = rl_mono_ns() + delay_ms * 1000000ULL;
```

Random delay, random vector, every run. Two consecutive runs on the device:

```
FUSE LIT by svc.port.fp -> vector=mprotect own .text PROT_NONE in 5110ms
FUSE LIT by svc.port.fp -> vector=corrupt a function pointer in 15472ms
```

## Only displaced vectors

The vector pool deliberately excludes everything that kills where it is
applied:

| vector | where the process actually dies |
|---|---|
| `mprotect` own `.text` → `PROT_NONE` | the next time **any** code in this library runs |
| corrupt a function pointer | whenever that callback is next invoked |
| stack-canary overwrite | in `__stack_chk_fail`, with the guilty frame already popped |

To give the function-pointer vector somewhere innocent to land, the app calls
a real formatter through a slot on every scan:

```c
typedef void (*rl_fmt_fn)(char* out, size_t cap);
static void call_formatter(char* out, size_t cap) {
    if (!g_rl_callback_slot) g_rl_callback_slot = (void*)&rl_format_uptime;
    ((rl_fmt_fn)(uintptr_t)g_rl_callback_slot)(out, cap);
}
```

`rl_format_uptime` prints how long the process has been alive. It has nothing
to do with any detector, and it is what the crash will name.

## Measured

```
pid before=21823  after=<DEAD>

RASPLAB : FUSE LIT by svc.port.fp -> vector=corrupt a function pointer in 15472ms
RASPLAB : FUSE BURNED DOWN vector=corrupt a function pointer
          | nothing crashes here.

libc    : Fatal signal 7 (SIGBUS), code 1 (BUS_ADRALN), fault addr 0xa5a5a5a5a5a5a5
          in tid 21847 (pool-3-thread-1), pid 21823 (asplab.slowburn)
```

`0xa5a5a5a5a5a5a5` is the poison value, and the crash is in a worker thread
calling a string formatter. Nothing on that stack has anything to do with
`svc.port.fp`, which fired fifteen seconds earlier on a different thread.

With the `mprotect` vector the signature is different and just as unhelpful:

```
Fatal signal 11 (SIGSEGV), code 2 (SEGV_ACCERR), fault addr 0x73d9d64950
```

`SEGV_ACCERR` — the page is mapped, the access was not permitted. Executing
code that was readable a moment ago.

## The cost, stated plainly

This technique is hostile to **your own** crash reporting. Every one of these
looks like a memory-safety bug in production, and your users and your Crashlytics
dashboard will treat them as such. You are deliberately manufacturing
undiagnosable crashes; if you ship it, you need a side channel that tells you
which ones were yours, and you need to accept that your crash-free-sessions
metric now lies.

The lab logs `FUSE LIT` and `FUSE BURNED DOWN` so it is learnable. A real build
logs nothing at either point — that is the entire value of the technique.

## Bypass

`frida/agent/14-slowburn.js` does not try to prevent the arming. It **repairs
the damage** on a timer, which works because every displaced vector leaves a
durable, observable artefact:

```js
setInterval(() => {
  // 1. did our .text lose PROT_EXEC?
  mod.enumerateRanges('---').forEach(r => Memory.protect(r.base, r.size, 'r-x'));
  // 2. is the callback slot poisoned?
  if (slot.readPointer().equals(ptr('0xa5a5a5a5a5a5a5a5'))) slot.writePointer(original);
}, 200);
```

Both checks are cheap and both are decisive. The stack-canary vector is the one
this does not repair — for that you need a `SIGABRT` handler, or to not trip
the detector in the first place.

The more durable answer is the usual one: find the **arming**, not the crash.
`light_fuse` is not exported, but it is called from the JNI `scan` function,
which is — so trace `scan`, watch for the write to `g_fuse_at_ns`, and you have
the detector that lit it.

## What it teaches

For the defender: delay and displacement cost the attacker far more than they
cost you to implement, and they break the single most effective attacker
workflow — crash, read backtrace, disable. But they also break *your* ability
to diagnose production, so treat them as a deliberate trade and not a default.

For the attacker: when a crash makes no sense, stop reading the backtrace and
start looking at what the process did a few seconds earlier. Correlate by time,
not by stack.
