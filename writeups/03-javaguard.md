# App 03 — JavaGuard

**Package** `id.nikko.rasplab.javaguard` · **Layer** ART / managed code only
· **Source** [`lab/app03-javaguard/`](../lab/app03-javaguard/)

Fifteen detectors, zero native code — this app loads no libraries of its own at
all. RootBeer 0.1.2 plus a managed-layer anti-frida suite. It exists so the
write-ups can show, with numbers, that a managed RASP is one `Java.use()` away
from being neutralised, and to give you somewhere to practise before touching
the native modules.

## The detectors

| id | technique |
|---|---|
| `rootbeer.full` | `RootBeer.isRooted()` |
| `rootbeer.breakdown` | all ten sub-checks individually |
| `java.port.direct` | `Socket.connect` to 27042–27045 |
| `java.port.dbus` | D-Bus SASL handshake (dead since frida 17) |
| `java.net.tcp` | `/proc/net/tcp` listener sweep |
| `java.maps.token` | `/proc/self/maps` token scan |
| `java.maps.anon_exec` | private anonymous executable mappings |
| `java.task.comm` | `/proc/self/task/*/comm` |
| `java.task.count` | thread growth since the previous scan |
| `java.thread.api` | `Thread.getAllStackTraces()` names |
| `java.tracerpid` | `/proc/self/status` TracerPid |
| `java.debugger` | `Debug.isDebuggerConnected` + JDWP thread |
| `java.classes` | Xposed/Substrate/Frida classes on the classpath |
| `java.artifacts` | frida binaries on the filesystem |
| `java.stack` | injected frames in its own stack trace |

## Two detectors worth copying

**`java.maps.anon_exec`** is the only one here that survives serious effort,
and it is worth understanding because it has no signature. It does not look for
the string "frida"; it looks for the *shape* of an injected library — a
mapping that is executable, private, and backed by no file that explains it:

```kotlin
val private  = perms.length >= 4 && perms[3] == 'p'
val unbacked = path.isEmpty() || path.startsWith("[anon:") ||
               path.startsWith("/memfd:") || path.endsWith("(deleted)")
if (perms.contains('x') && private && unbacked && !path.contains("memfd:jit")) count++
```

The `memfd:jit` exclusion matters: ART's own JIT caches are memfd-backed, but
`MAP_SHARED`, so the `private` test already excludes them — belt and braces.
Measured baseline on a clean Pixel 6a process: **0**. With frida: **13**.

**`java.task.count`** is included as a counter-example. The naive version —
snapshot the thread count at class-init, alarm if it grows — is useless,
because the app itself climbs from ~12 to ~32 threads during start-up. Any
threshold is either noise or blindness. The version here compares *consecutive
scans*, which is the honest form of the technique: it cannot see an attach that
happened before the app launched, and the UI says so.

## Measured

Clean device, frida-server not running, nothing attached:

```
=== app03 JavaGuard | 1 HIT 14 PASS
HIT  java.artifacts  frida artifacts on filesystem :: /data/local/tmp/frida-server
```

That one hit is correct and is the only detection firing anywhere in the clean
baseline across all eleven apps: the frida-server **binary exists on disk**
even though nothing is running. Dormant artefacts are evidence.

With frida spawned in:

```
=== app03 JavaGuard | 5 HIT 10 PASS
HIT  java.port.direct     open: [27042]
HIT  java.maps.token      tokens: frida,frida-agent
HIT  java.maps.anon_exec  private anon/memfd exec regions=13
HIT  java.task.comm       9757=gmain, 9758=pool-frida, 9759=gdbus
HIT  java.artifacts       /data/local/tmp/frida-server
```

RootBeer stays clean throughout — KernelSU defeats all ten sub-checks.

## Bypass

`frida/agent/03-javaguard.js` takes the surgical route: lie to the primitives
so the detectors run and come back clean, rather than replacing `runProbes`.

```js
File.exists        → false for any path containing frida/gum/gadget/…
BufferedReader.readLine → drops lines naming frida AND lines that LOOK like an
                          agent mapping (private + anon + executable)
Socket.connect     → ConnectException for ports 27000-27100
RootBeer (12 methods) → false
Thread.getName     → boring name
```

The second filter is the one people forget. `/proc/self/maps` lines for the
agent carry **no name**:

```
46141000-46142000 rwxp 00000000 00:00 0
```

There is no token to grep for. You have to recognise the same shape the
detector does.

Thread `comm` needs separate handling: JavaGuard reads it with Kotlin's
`File.readText()`, which goes through `FileInputStream`, not `BufferedReader`.
Rather than chase every IO path, the script changes the thing being read —
`/proc/self/task/<tid>/comm` is writable by its own process
([§6.2](00-guide-for-agent-to-bypass-mobile-rasp.md)).

Measured:

```
[+] renamed 3 frida threads
=== app03 JavaGuard | 0 HIT 15 PASS
FLAG app03 :: RASPLAB{app03_java_gate_passed}
```

The blunt alternative is one line:

```js
Java.use('…javaguard.MainActivity').revealFlag.implementation = () => 'RASPLAB{…}';
```

It works here and fails everywhere from [app 02](02-freerasp-guard.md) onward,
because from there the flag is not a Java return value.

## What it teaches

Managed-layer RASP buys you the cost of writing the script, once. The detectors
can be individually excellent — `java.maps.anon_exec` is the same idea app 05
implements natively — and it makes no difference, because the attacker and the
detector are both objects in a VM the attacker owns.
