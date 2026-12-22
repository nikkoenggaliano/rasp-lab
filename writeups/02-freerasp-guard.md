# App 02 — freeRASP + Guard

**Package** `id.nikko.rasplab.talsecplus` · **Layer** vendor SDK + native guard
· **Source** [`lab/app02-talsec-hardened/`](../lab/app02-talsec-hardened/)

The same SDK as [app 01](01-freerasp.md), the same integration, the same
callbacks — plus the three things that separate a hardened integration from a
checklist one. It is the most directly useful app in the lab for a defender,
because the delta is about forty lines.

## The three additions

### 1. Watch the watcher

`libsecurity.so` is the thing doing the detecting, so its own integrity is
load-bearing. The guard walks its dynamic symbol table and diffs the first 16
bytes of **every exported function** against the same bytes in the copy inside
the APK, read through raw `svc`:

```
PASS  guard.sdk.integrity  libsecurity.so exports vs the copy in the APK ::
                           exports checked=1458 patched=0 trampoline-shaped=0
PASS  guard.sdk.mapped     libsecurity.so@0x7334692000 (1060KiB)
                           libclib.so@0x73304f8000 (5016KiB)
```

Patching freeRASP, or unloading it, or never letting it map at all, is now
itself a finding. 1458 prologues cost about 40 ms.

### 2. Form an independent opinion

The guard runs its own detectors — the address-space probe from
[app 05](05-mapscan.md), the thread allowlist from [app 06](06-threadscan.md),
the protocol fingerprint from [app 04](04-portprobe.md). None of them share
code with Talsec, and none of them deliver through Java.

### 3. Make silence a signal

This is the one that matters:

```c
int guard_dirty = (evidence & (MAPS | THREAD | PORT)) != 0;
int inconsistent = guard_dirty && sdk_threats == 0;
```

If the guard is staring at an injected agent while the SDK reports a clean
device, those two statements cannot both be true. Either the SDK is broken or
its delivery path was cut — and both are worth acting on.

## Measured

Run `01-talsec-java.js` (the one-liner that beats app 01) against app 02:

```
PASS  talsec.sdk           freeRASP verdict (push API) :: callbacks fired=0
PASS  guard.sdk.mapped     libsecurity.so / libclib.so both mapped
PASS  guard.sdk.integrity  1458 exports, 0 patched
PASS  guard.listener       registered
HIT   svc.maps.anonexec    /memfd:frida-agent-64.so (deleted) ×10, 24,047,616 bytes
HIT   svc.task.allow       'gmain' 'pool-frida' 'gdbus' 'gum-js-loop' | 4/50
HIT   svc.port.fp          port 27042: 101 Switching Protocols on /ws
HIT   guard.consistency    freeRASP callbacks fired=0 | guard evidence=0x0038
                           <-- the guard sees instrumentation and the SDK
                               reports nothing: freeRASP's delivery path has
                               been cut
FLAG  app02 :: LOCKED · gate=0x0000000000000078
```

The SDK went quiet exactly as it did in app 01. The app noticed anyway, on a
row that did not exist before.

## Bypass

`frida/agent/02-talsec-guard.js` does what is reachable from inside the
process and is honest about the rest.

Reachable:
- **thread names** — rename frida's threads to real Android names
  ([§6.2 of the guide](00-guide-for-agent-to-bypass-mobile-rasp.md)); this
  clears `svc.task.allow`.

Not reachable from inside:
- **`svc.maps.anonexec`** — the agent's memfd image *is* the process. There is
  no script that unmaps it.
- **`svc.port.fp`** — a host-side decision: stop `frida-server`, or use
  `frida-gadget`, which has no listening socket.

So app 02 is not a scripting problem. The realistic routes are to stop giving
it evidence (gadget, no server, renamed threads) or to patch `libraspguard.so`
— which nothing in app 02 is checking, unlike [app 11](11-fortress.md).

## Note on the first-scan race

`LabActivity` fires its first scan from `onCreate`, which is before `onResume`
registers the `ThreatListener`. Without special handling the very first report
accuses the app of having unregistered its own listener. The app tracks
`hasResumed` and reports the listener as registered until the activity has
actually resumed once.

Worth stating because it generalises: a consistency check between two
subsystems has to account for the window where one of them has not started yet,
or it produces a false positive on every cold start — and a detector that cries
wolf on every launch is a detector the product team turns off.

## What it teaches

Three cheap properties, in order of value:

1. **The verdict must not be a Java object.** Gate on native state.
2. **The RASP must guard itself.** Otherwise it is one `Interceptor.replace`
   from being decorative.
3. **Disagreement is evidence.** Two detectors that should agree and do not is
   a louder signal than either alone, and it costs nothing to compute.
