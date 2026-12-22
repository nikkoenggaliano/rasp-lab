# App 07 — SvcGuard

**Package** `id.nikko.rasplab.svcguard` · **Layer** native · syscall
· **Source** [`lab/app07-svcguard/`](../lab/app07-svcguard/)

The app this lab exists for. Every other module asks libc a question and
believes the answer. This one asks the **kernel** with a raw `svc #0` and then
asks libc the same question.

Disagreement *is* the detection — so there is nothing to fingerprint, nothing
to keep up to date, and it fires on tools that did not exist when it was
written.

## The primitive

```c
static inline long rl_sys6(long nr, long a0, …) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    …
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), … : "memory", "cc");
    return x0;
}
```

Explicit register constraints so the compiler cannot route it through a PLT
entry. The instruction stream inside `libsvcguard.so` is literally
`mov x8, #56 ; svc #0`, so `Interceptor.attach(openat)` hooks nothing on this
path.

Symbols are resolved by walking `.dynamic` by hand — `dlsym` is never called,
because `dlsym` is a one-line hook target:

```
INFO  svc.libc.map  /apex/com.android.runtime/lib64/bionic/libc.so @0x7692682000
                    | open=0x76926ee350 read=0x769274ad80 connect=0x76926e01e0
                    (resolved from .dynamic, never dlsym)
```

## The five probes

### `svc.diverge.exist` — file existence

Four canary paths, opened both ways. A "hide frida" script almost always hooks
`open`/`openat`/`fopen`/`access` so the app cannot see
`/data/local/tmp/frida-server`. The kernel disagrees:

```
HIT  svc.diverge.exist  DIVERGENCE on /data/local/tmp/frida-server:
                        svc=open libc=ENOENT
```

### `svc.diverge.maps` — file content, with a noise floor

Hiding frida's lines from `/proc/self/maps` is the most common
anti-anti-frida trick. Comparing one svc read with one libc read and alarming
on any delta sounds right and is wrong: `/proc/self/maps` is a live view, and
two back-to-back reads legitimately differ by a dozen lines during start-up.
That produced a **false positive on a clean device** in the first build.

The fix is to measure the noise rather than guess a threshold — read svc, then
libc, then svc again:

```c
int noise = |svc_lines - svc_lines2|;
int delta = |svc_lines2 - libc_lines|;
if (svc_tok != libc_tok)   diverged = 1;   /* conclusive on its own */
if (delta > noise + 12)    diverged = 1;   /* libc lying faster than the map moves */
```

Clean: `noise=13 delta=1 → PASS`. With an `openat` hook that filters lines:
`delta=27 → HIT`.

### `svc.hook.prologue` — inline-hook shapes

The first 16 bytes of six libc entry points, in memory, compared against the
same bytes read out of `/apex/.../libc.so` with raw `svc`. Any AArch64
inline-hook backend has to write into that window, and the probe classifies
what it finds:

| shape | pattern |
|---|---|
| 1 | `LDR x16, #8 ; BR x16` — `58000050 d61f0200` |
| 2 | `B <imm26>` — `14xxxxxx` |
| 3 | `BRK #imm` — `d42xxxxx` |
| 4 | `ADRP/ADD/BR x16` |

```
HIT  svc.hook.prologue  checked=6 patched=1 trampoline-shaped=1 first=openat t1
```

### `svc.self.opcode` — is our own `svc` still an `svc`

The obvious counter to this module is to NOP out the `svc` or branch it
somewhere friendly, so the app counts its own opcodes and cross-checks the
result:

```c
if (snapshot[i] == 0xd4000001u) found++;        /* svc #0 */
long pid_svc  = rl_canary_getpid();
long pid_proc = rl_status_int("Pid:");
if (pid_proc > 0 && pid_svc != pid_proc) tampered = 1;
```

### `svc.timing.ratio` — the cost of the libc path

bionic caches the pid, so libc `getpid()` is normally *faster* than a real
syscall. An `Interceptor` flips that by one to two orders of magnitude:

```
PASS  svc.timing.ratio  svc=138ns/call libc=2ns/call
```

## Measured — the headline result

With frida 17.15.0 spawned into the process and **no bypass script**:

```
=== app07 SvcGuard | 0 HIT 5 PASS 0 ERR 2 INFO | 12 ms
FLAG app07 :: RASPLAB{app07_libc_and_kernel_told_the_same_story}
```

Zero. SvcGuard has no signature for frida at all; frida was present and hooked
nothing, so there was nothing to say.

Now run the "classic bypass" — `frida/agent/07-svcguard.js`, which hooks
`openat` to hide `/data/local/tmp/frida-server`:

```
=== app07 SvcGuard | 2 HIT 3 PASS
HIT  svc.diverge.exist   DIVERGENCE on /data/local/tmp/frida-server: svc=open libc=ENOENT
HIT  svc.hook.prologue   checked=6 patched=1 trampoline-shaped=1 first=openat t1
FLAG app07 :: LOCKED · gate=0x0000000000000005
```

**The bypass is what gets you caught.** This is the most important single
result in the lab.

## Bypass

In increasing order of cost:

1. **Do not hook libc.** The divergence probes pass. SvcGuard only detects
   hooking, so delete `/data/local/tmp/frida-server` and the canary agrees
   both ways. Free.
2. **Stalker.** Rewrite the detector's instruction stream so the `svc` never
   reaches the kernel. Expensive, and app 09's timing probe notices the
   slowdown.
3. **Patch the `svc` sites** in the target `.so`. App 07 checks its own opcode;
   apps 08 and 11 diff the whole segment byte for byte.
4. **Go under the syscall** — a KernelSU module, or `seccomp-notify`. Nothing
   in userspace can tell, which is why `svc.seccomp` is reported as INFO
   rather than a verdict:

```
INFO  svc.seccomp  Seccomp=2 filters=1
                   (zygote installs 2/1; a notify filter added later can forge svc results)
```

## What it teaches

Detect **actions**, not **presence**. An action-detector has no signature
database to maintain, no version to chase, and it inverts the attacker's
instinct: the reflexive hook is the thing that trips it. The cost to the
defender is that it says nothing about an attacker who is merely *watching*.
