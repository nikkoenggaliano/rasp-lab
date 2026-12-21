# Guide for Agent to Bypass Mobile RASP

A field guide written against fifteen Android apps that were built for this
document. Every claim below was measured on a Pixel 6a running Android 15
(API 35) with KernelSU, against frida 17.15.0, and the raw output is in
[`evidence/`](evidence/).

The apps are not demos. They are a graded set: app 01 falls to one line of
JavaScript, app 11 does not fall to JavaScript at all. The point of the
gradient is to make the question *"what layer is this detection living in?"*
answerable by experiment instead of by vibes.

Apps 12–14 ask the other half of the question. Detection is the easy part;
what a product does **after** it has decided is where most of them are
weakest, and where the forensics of a bypass are decided. See
[§11](#11-the-response-is-the-other-half).

> **Scope.** This is material for testing applications you are authorised to
> test, and for building better defences. The whole lab is self-contained:
> every target is in this repository, nothing points at anybody else's app.

---

## 1. The only model you need

Mobile RASP lives in exactly four places, and the layer determines the attack.

| Layer | Example detector | What it costs to defeat |
|---|---|---|
| **Managed (ART)** | `RootBeer.isRooted()`, `File.exists()`, a `ThreatListener` callback | One `Java.use()`. Minutes. |
| **Native, libc-mediated** | `open("/data/local/tmp/frida-server")`, `connect(27042)` | One `Interceptor.attach`. Minutes. |
| **Native, kernel-mediated** | `mov x8,#56 ; svc #0` | You cannot hook it. You must patch, Stalker, or go to the kernel. Hours to days. |
| **Out of process** | a second process reading `/proc/<target>/maps` | Your agent is in one pid. The watcher is in another. |

Almost everything written about "anti-frida" addresses the first two rows.
The interesting engineering, on both sides, is in rows three and four.

A second axis matters just as much:

- **Detectors of PRESENCE** ask "is frida here?" — they need a signature, and
  signatures rot. App 04's D-Bus check is a worked example of one that already
  has (see §4).
- **Detectors of ACTION** ask "did somebody hook something?" — no signature, no
  database, and they fire on tools that did not exist when they were written.
  App 07 and app 08 are these.

The practical consequence is counter-intuitive and worth internalising:

> Against an action-detector, **doing less is how you win**. Against a
> presence-detector, doing less does nothing.

App 07 scores **0 HIT with frida fully attached** — because nothing was hooked.
The moment a script hooks `openat` to hide `/data/local/tmp/frida-server`,
three probes fire at once. The "bypass" is what gets you caught.

---

## 2. Set up the environment, and know these five traps

Five things cost real time during the build of this lab. All five look like
the RASP beating you. None of them are.

### 2.1 frida 17 removed the Java bridge from the runtime

```
ReferenceError: 'Java' is not defined
```

Since 17.0 the JS runtime no longer bundles `frida-java-bridge`. The `frida`
CLI still injects it, so a plain script works there — but the **Python
bindings do not**, so every harness you write breaks silently. Bundle instead:

```bash
npm i frida-compile frida-java-bridge
npx frida-compile agent/03-javaguard.js -o scripts/03-javaguard.js
```

`tools/build-agents.sh` does this for every script in `frida/agent/`.

### 2.2 frida 17 removed `Module.findExportByName(null, …)`

```js
Module.findExportByName(null, 'openat')   // undefined — the function is gone
Module.findGlobalExportByName('openat')   // the replacement
```

Most published anti-RASP scripts predate this and fail with
`TypeError: not a function` on the first line that matters.

### 2.3 Frida **cloaks itself** from its own APIs

This one is genuinely nasty. `Process.enumerateThreads()`,
`Process.enumerateRanges()` and friends filter out frida's own threads, memory
ranges and file descriptors. So a disguise script written like this:

```js
Process.enumerateThreads().forEach(t => { if (t.name === 'gmain') rename(t); });
```

renames **nothing**, finds **nothing**, and leaves you convinced the detector is
smarter than it is. Measured on app 06: `Process.enumerateThreads()` reports 32
threads; `/proc/self/task` reports 36. The four it will not show you are
`gmain`, `gdbus`, `gum-js-loop`, `pool-frida`.

Read procfs. The kernel does not cloak.

```js
// what the detector sees
const dir = new NativeFunction(Module.getGlobalExportByName('opendir'), …);
```

### 2.4 Direct Boot looks exactly like anti-tamper

After a reboot, before anyone unlocks the phone, credential-encrypted storage
is sealed. Every third-party app's components vanish:

```
$ adb shell am start -n id.nikko.rasplab.javaguard/.MainActivity
Error: Activity class {…} does not exist.

$ frida -U -f id.nikko.rasplab.javaguard
Failed to spawn: unable to find a front-door activity
```

`pm list packages` still lists the app. `dumpsys package` still shows the
activity in the resolver table. It looks like the app is actively hiding. It
is Direct Boot. Device-wide launcher activities went from **6 to 95** the
moment the phone was unlocked. Unlock the phone.

### 2.5 `O_DIRECTORY` is not what asm-generic says, on arm64

Writing raw syscalls? `arch/arm64/include/uapi/asm/fcntl.h` **overrides** the
generic values:

| Flag | asm-generic | **arm64** |
|---|---|---|
| `O_DIRECTORY` | `0200000` (0x10000) | **`040000` (0x4000)** |
| `O_DIRECT` | `040000` | **`0200000`** |

Use the generic value and `openat("/proc/self/task", O_RDONLY|O_DIRECTORY)`
returns `-EINVAL`. Every directory-walking detector silently does nothing and
the RASP looks clean forever. This bug shipped in the first build of this lab;
`det_thread.h` found it.

---

## 3. The workflow

### Step 0 — recon before you touch anything

```bash
./tools/frida-run.sh id.nikko.rasplab.<app> 12 frida/scripts/00-recon.js
```

Answer four questions, in order:

1. **What native code is loaded that is not a system library?** If the app
   ships `libsecurity.so` + `libclib.so` + `libtmlib.so` + `libpolarssl.so`,
   that is Talsec freeRASP and §5 applies.
2. **Does the app's own library export any `Java_*` symbols?** If
   `enumerateExports()` returns only `JNI_OnLoad`, the JNI is bound with
   `RegisterNatives` and you will need `ArtMethod+0x10` to find entry points
   (§6.4).
3. **Which `/proc` files can the app read?** On Android 10+,
   an untrusted_app gets **EPERM** on `/proc/net/tcp` and `/proc/net/unix` —
   denied outright, not "filtered to your own sockets", which is the Android 9
   behaviour people still quote. A whole family of published detections
   therefore cannot work at all. If the app checks them anyway, it is running a
   checklist, not a threat model.
4. **How many threads, and what are they called?** This tells you whether the
   app has a baseline to compare against.

### Step 1 — classify, then choose a layer

| If the detection is… | …attack it at |
|---|---|
| a Java callback or `java.io`/`java.net` call | ART (`Java.use`) |
| a libc call | `Interceptor` |
| a raw `svc` | the app's own `.text`, or Stalker, or the kernel |
| in another process | that process |
| a key derivation | the key material, not the check (§7) |

Confirm the layer rather than guessing. One command:

```js
const m = Process.getModuleByName('libportprobe.so');
Memory.scanSync(m.base, m.size, 'd4 00 00 01').length   // svc #0 opcodes
```

If that number is non-zero, your `Interceptor.attach(connect)` is decorative.
App 04's script installs the hook, counts the calls, and prints the zero.

### Step 2 — escalate only as far as you must

Every rung costs more and leaves more evidence:

1. **Change the environment.** Delete `/data/local/tmp/frida-server`; move the
   port; use the gadget instead of the server. Costs nothing, detected by
   nothing, and defeats every artefact and port check in this lab.
2. **Rename.** Thread names are writable by their own process. See §6.2.
3. **Hook managed code.** Cheap, and invisible to native integrity checks.
4. **Hook native code.** Now you are writing trampolines into function
   prologues, which app 08 diffs against the on-disk ELF.
5. **Patch the target.** Works, and app 08/11 compare their own `.text` to the
   APK byte for byte.
6. **Leave the process.** Static patching + resigning, or a kernel module.

---

## 4. What the detectors actually do, and which have rotted

Measured, with frida spawned into each app and no bypass scripts
([`evidence/matrix-frida.txt`](evidence/matrix-frida.txt)):

| App | Probes firing | Flag |
|---|---|---|
| 01 freeRASP | 1 / 17 (`onHookDetected`) | **unlocked** — see below |
| 02 freeRASP + Guard | 4 / 8 | locked |
| 03 JavaGuard | 5 / 15 | locked |
| 04 PortProbe | 3 / 6 | locked |
| 05 MapScan | **5 / 5** | locked |
| 06 ThreadScan | 2 / 4 | locked |
| 07 SvcGuard | **0 / 7** | **unlocked** |
| 08 Integrity | 1 / 6 | locked |
| 09 AntiDbg | **0 / 8** | **unlocked** |
| 10 DexCrypt | 6 / 10 | locked |
| 11 Fortress | 10 / 19 | locked |

Three results in that table deserve attention.

**App 01 unlocks with frida inside.** freeRASP's API is *push*: native
detectors run on their own schedule and report through a LocalBroadcast. On
this device `onHookDetected` arrives about **three seconds** after
`Talsec.start()`. The flag was requested at 6.5s and the callback had fired —
but on the three scans before it, the app genuinely believed the device was
clean. Any decision made in that window is made blind. If you are integrating
freeRASP, do not gate anything on "no callbacks have fired yet".

**App 07 scores zero with frida attached.** It has no signature for frida at
all. It compares what libc says with what the kernel says, so an agent that
hooks nothing is invisible to it — and an agent that hooks `openat` lights up
three probes:

```
HIT  svc.diverge.exist   DIVERGENCE on /data/local/tmp/frida-server: svc=open libc=ENOENT
HIT  svc.hook.prologue   checked=6 patched=1 trampoline-shaped=1 first=openat t1
HIT  svc.diverge.maps    libc is filtering
```

**App 09 scores zero because frida won.** It forks a child that
`PTRACE_SEIZE`s the app, so no one else can attach. With `device.spawn()` the
agent is already inside before `.init_array` runs, so there is nothing to
detect and nothing to deny. Attach late and the guard owns the slot; your
injector gets `EPERM`.

### The rotted one

Every anti-frida article recommends this:

```c
send(fd, "\0AUTH\r\n", 7);   /* frida-server answers "REJECTED …" */
```

It has not worked since frida 17. The server no longer speaks raw D-Bus on the
TCP port — it speaks **HTTP**, and upgrades `/ws` to a WebSocket:

```
GET /ws HTTP/1.1          ->  HTTP/1.1 101 Switching Protocols
Upgrade: websocket            Sec-WebSocket-Accept: ICX+Yqv66kxgM0FcWaLWlFLwTAI=

GET / HTTP/1.1            ->  HTTP/1.1 404 Not Found
                              Date: …
                              Content-Length: 0
```

That bare 404 carries no `Server:` header and no body, which is already a
narrow fingerprint. The 101 on `/ws` is conclusive — it identifies frida-server
**by protocol**, so renaming the binary, renaming every string inside it, and
moving the port all fail to help. App 04 implements both the dead check and the
live one so you can watch one pass and the other fire.

Corollary for the attacker: the only robust answer to a protocol fingerprint is
not to speak the protocol. Use `frida-gadget`, which has no listening socket.

---

## 5. freeRASP in particular

freeRASP Community 16.0.1 (`com.aheaditec.talsec.security:TalsecSecurity-Community`,
from `https://nexus3-public.monetplus.cz/repository/ahead-talsec-free-rasp`)
ships five native libraries and a seventeen-callback interface.

Its detectors are decent. Its **delivery** is the problem:

```
libsecurity.so  →  LocalBroadcast  →  ThreatListener.onReceive  →  your callback
                   ↑ ordinary Java from here on
```

Three independent cuts, any one of which is enough:

```js
// A — nothing is ever dispatched. Preferred: the SDK keeps running, so
//     anything checking "is freeRASP alive" still sees a healthy SDK.
Java.use('com.aheaditec.talsec_security.security.api.ThreatListener')
    .onReceive.implementation = function (ctx, intent) { /* swallow */ };

// B — dispatch happens, the app ignores it
Act.onHookDetected.implementation = function () {};

// C — the SDK never starts (noisy: observable SDK state changes)
Java.use('…api.Talsec').start.implementation = function () {};
```

Measured: app 01 goes from `1 HIT` to `0 HIT` and the flag unlocks.

Note what freeRASP does **not** catch on this device: `onRootDetected` never
fires under KernelSU. The su implementation is in the kernel, there is no
`/system/bin/su` for a userspace check to find, and RootBeer's ten sub-checks
all come back clean too. Root detection as a category is largely over on
kernel-level su; hook detection is where the signal is.

**App 02** is the same SDK with three things added, and it is the realistic
shape of a hardened integration:

1. it prologue-diffs `libsecurity.so` against the copy inside its own APK, so
   patching or unloading the SDK is itself a finding;
2. it forms an independent opinion with its own native detectors;
3. the flag key comes from the guard's evidence bitmap, not from the SDK.

Run `01-talsec-java.js` against it and the SDK goes quiet exactly as before —
and a row lights up that did not exist in app 01:

```
HIT  guard.consistency   freeRASP callbacks fired=0 | guard evidence=0x0014
                         <-- the guard sees instrumentation and the SDK reports
                             nothing: freeRASP's delivery path has been cut
```

Silence became a signal. That is the single highest-value thing a defender can
add to a vendor SDK, and it costs about forty lines.

---

## 6. Techniques that work

### 6.1 Hide the artefacts (free, undetectable)

`/data/local/tmp/frida-server` existing on disk is enough to trip app 03 even
with nothing running. Delete it, or push it somewhere the app cannot stat, or
run the gadget. In the clean baseline this is the **only** detection firing
across all eleven apps.

### 6.2 Rename the threads (cheap, defeats a whole generation)

A thread's name is not privileged state. `/proc/self/task/<tid>/comm` is
writable **by the process itself**, so from inside the target:

```js
const f = new File('/proc/self/task/' + tid + '/comm', 'w');
f.write('mali-cmar-backe');   // 15 bytes max
f.flush(); f.close();
```

Measured against app 06: three threads renamed, `2 HIT → 0 HIT`, flag unlocked.
Re-run it on a timer — frida spawns more threads as scripts load.

Pick names that **already exist on the device**. An allowlist detector (app 06
probe 3) demands membership of a known vocabulary, so inventing
`totally-normal` fails where colliding with `mali-cmar-backe` passes.

This is also the complete answer to the question *"does renaming frida's
strings help?"* — see §8.

### 6.3 Know when not to hook

Repeating because it is the single most expensive lesson in this document:
against `svc`-based detection, installing a libc hook is how you get caught.
App 07 is seven probes, zero of which look for frida. Leave libc alone and it
has nothing to say.

### 6.4 Find entry points in a library that exports nothing

Apps 10 and 11 bind their JNI with `RegisterNatives` from `JNI_OnLoad`, so:

```
$ llvm-nm -D --defined-only libunpack.so
0000000000001e6c T JNI_OnLoad
```

`Module.findExportByName` will never find `Java_…_scan`, because it does not
exist. But a `jmethodID` **is** an `ArtMethod*`, and for a registered native
method `ArtMethod+0x10` (`data_`) holds the raw function pointer:

```js
const mid = Java.use('id.nikko.rasplab.dexcrypt.Native').unpack.overloads[0].handle;
const fn  = ptr(mid.toString()).add(0x10).readPointer();
console.log(fn, Process.findModuleByAddress(fn).name);   // -> libunpack.so
```

The same `ArtMethod` layout gives you ART-level hook detection for free, which
is what app 11 uses in the other direction: `access_flags_` at `+0x04`, and
`kAccNative` (`0x0100`) set on a method you declared in Kotlin means something
rewrote it at runtime.

### 6.5 Unhook around the check

If you must hook an exported libc function and the app diffs prologues, remove
your hooks on the way into the check and restore them on the way out:

```js
Interceptor.attach(scanAddr, {
  onEnter() { listener.detach(); Interceptor.flush(); },
  onLeave() { reinstall();       Interceptor.flush(); },
});
```

This beats app 08's libc scan. It does **not** beat app 11, because your
`Interceptor.attach` on `scanAddr` is itself a patched prologue inside the
module doing the checking, and `int.self.seg` diffs that whole segment byte for
byte.

---

## 7. What actually stops you

### 7.1 The agent's own mapping

The frida agent is an ELF that must be mapped executable into the target:

```
734782a000-7348ef6000 r-xp  /memfd:frida-agent-64.so (deleted)
… 10 regions, 24,047,616 bytes
```

A clean app process on this device has **zero** private anonymous executable
mappings. There is no script that makes this go away from inside the process,
because it *is* the process. App 05 catches it five different ways and every
one of them fires.

Note that `Process.enumerateRanges()` will not show it to you (§2.3). Read
`/proc/self/maps`.

### 7.2 Strings frida cannot rename

`frida:rpc` is the message envelope every frida client and agent agree on.
Rename it and the tool stops working. App 05 finds `frida_agent_main` in
unbacked memory in ~550 ms.

### 7.3 Two processes

`frida -U attach <pid>` lands in one address space. App 11's guard runs in
`:guard`, has no Activity, no exported component and no launcher icon, and
reads `/proc/<main>/maps` from outside. Its verdict is OR-ed into the key that
decrypts the payload:

```
dex.unpack  wrong key (gate=0x0000000040160a1f): no plaintext exists
```

Forging every row on the main process's screen does not produce the key,
because bits 16–19 were contributed by a process the agent never touched.

The defender pays for this: cross-process `/proc` reads need
`PR_SET_DUMPABLE(1)` on the target, which also lets any other same-uid process
read it. App 11 makes that trade explicitly and says so in its own UI.

### 7.4 Keys instead of booleans

This is the structural idea that separates a commercial packer from a free SDK,
and it is what apps 10 and 11 are built around.

In apps 03–09 the detectors produce a boolean and something downstream believes
it. In app 10 the detectors produce **key material**:

```
key = SHA256(salt ‖ LE64(gate))      gate == 0 means "every detector clean"
ct  = dex XOR SHA256(key ‖ LE32(i))
tag = SHA256(key ‖ dex)[0:8]
```

There is no `if (clean)` to patch. Hook a probe to return false and `gate` is
unchanged, because `gate` is accumulated inside the native probes themselves —
the wrong key, a failed tag, and **no bytes at all** to hand to the class
loader. The business logic simply does not exist in the process.

And it works: `strings`, `apktool` and `jadx` find nothing of app 10's hidden
class, and the flag literal is absent from the APK in every form. Dumping
`classes.dex` at runtime does not contain it either.

---

## 8. The firda question

[`github.com/nikkoenggaliano/firda`](https://github.com/nikkoenggaliano/firda)
patches frida's release binaries in place, replacing identifier strings with
same-length substitutes so nothing has to be relinked. Release 17.30.0 maps,
among others:

| upstream | firda 17.30.0 |
|---|---|
| `gum-js-loop` | `hwui-worker` |
| `gmain` | `gpool` |
| `gdbus` | `gwork` |
| `frida-agent-` | `grallochal6-` |
| `frida-gadget` | `hwinputsysio` |
| `re.frida.server` | `re.system.cache` |

Measured against this lab, that buys:

| Detector | firda's effect |
|---|---|
| app 06 `svc.task.comm` blacklist | **defeated** — until the blacklist adds the new names, which this lab already did |
| app 06 `svc.task.allow` allowlist | **not defeated** — `hwui-worker` is not `hwuiTask0`, and the probe demands membership, not absence |
| app 05 `svc.maps.anonexec` | **not defeated** — the mapping shape is unchanged |
| app 05 `svc.mem.sig` | **not defeated** — `frida:rpc` is deliberately left alone, because stock clients need it |
| app 04 `svc.port.fp` | **not defeated** — port 27042 and the HTTP/WS protocol are unchanged |
| app 07, 08, 09 | **irrelevant** — they have no names to match |

The README says as much: it removes name-level indicators and does not hide
frida's behaviour. That is the right framing. Renaming is a real win against
blacklists and nothing else — and §6.2 gets you the same win at runtime, for
free, with names you choose per-run instead of per-release.

One detail from the release notes worth keeping: a binary named `frida-server`
still shows `pool-frida-serv` in `comm`, because GLib builds thread names from
`argv[0]`. Rename the file too. The `eglsrv` binary sitting in
`/data/local/tmp` on this device is a stock frida-server with the filename
changed and every string intact — `strings` still shows `frida:rpc`,
`re.frida.helper` and the whole `FRIDA_*` environment block.

---

## 9. A design critique of the lab itself

The evidence-bound gate in §7.4 has a flaw, and it generalises to every product
that ships the same idea.

`gate == 0` is not a secret. The salt is a constant in `.rodata`. The
ciphertext is a constant. So anybody holding the APK can compute the key
offline and never run a detector:

```
[*] module libmapscan.so (app05)
[+] salt found at 0x73d9d5e800
[*] known-plaintext needle for "RASPLAB{" = a9 aa 0e 00 e1 aa 33 45
[+] ciphertext located at 0x73d9d5e7a0
[+] FLAG (derived offline, detectors never consulted):
        RASPLAB{app05_no_agent_in_my_add
```

`frida/agent/90-flag-oracle.js` does this with a pure-JS SHA-256 and no Java
bridge. Note it is a **known-plaintext attack**: every flag starts with
`RASPLAB{`, so XOR-ing that against the first eight keystream bytes gives a
fixed needle that finds the ciphertext wherever the compiler put it.

Binding a key to the detection state only helps when the clean state is
**unpredictable** — a server nonce, a hardware-backed key, something an
attacker with the file cannot reproduce. Otherwise it raises the bar from
"patch a boolean" to "read a constant", which is not very far.

(The output truncates at 32 bytes for an unrelated and rather nice reason: at
`-Os`, with `rl_unlock` inlined, clang keeps the first 32 bytes of the array in
`.rodata` and materialises the tail as immediates inside the function. The
compiler fragmented the constant table as a side effect of optimising, which
frustrates naive byte-pattern extraction entirely by accident.)

---

## 10. Scoreboard

Apply the matching script from `frida/scripts/` and measure again:

| App | Script | Result |
|---|---|---|
| 01 freeRASP | `01-talsec-java.js` | **bypassed** — `0 HIT`, flag unlocked |
| 02 freeRASP + Guard | `02-talsec-guard.js` | partial — SDK silenced, `guard.consistency` fires |
| 03 JavaGuard | `03-javaguard.js` | **bypassed** — `0 HIT / 15 PASS`, flag unlocked |
| 04 PortProbe | `04-portprobe.js` | not by hooking; stop the server or use the gadget |
| 05 MapScan | `05-mapscan.js` | UI forged, **flag stays locked** (display ≠ gate) |
| 06 ThreadScan | `06-threadscan.js` | **bypassed** — flag unlocked |
| 07 SvcGuard | `07-svcguard.js` | passes by doing nothing; hooking fails it |
| 08 Integrity | `08-integrity.js` | unhook-around-the-check works for libc |
| 09 AntiDbg | `09-antidbg.js` | spawn beats the guard; killing it is detected |
| 10 DexCrypt | `10-dexcrypt.js` | needs a clean gate first; dumps the DEX when you have one |
| 11 Fortress | — | not a scripting problem |
| 12 Tripwire | `12-tripwire.js` | signal handlers survive 5 of 7 vectors; 2 are raw `svc` |
| 13 Deadman | `13-deadman.js` | **bypassed** — forged heartbeat, 132 beats, app survives |
| 14 SlowBurn | `14-slowburn.js` | **bypassed** — repairs the poison on a 200ms timer |
| 15 DevGuard | `15-devguard.js` | 3 stages: L1 lie → divergence; +L2 → still caught; +patch → integrity fires |
| any | `90-flag-oracle.js` | **flag without running a single detector** |

---

## 11. The response is the other half

Everything above is about detection. Apps 12–14 are about what happens next,
and the choice matters more than most products treat it.

### The vector decides what the attacker learns

The same detection, delivered seven ways, hands over wildly different amounts
of information:

| vector | what the attacker gets |
|---|---|
| `exit_group(0)` via svc | clean exit, code 0. **Nothing in logcat at all.** |
| `tgkill(self, SIGKILL)` | "Process … has died". No tombstone, no backtrace. |
| `abort()` | full tombstone with the detector on the stack |
| `brk #0` | SIGTRAP, PC exactly on the trap — a map to the check |
| null dereference | SIGSEGV at `0x0`, backtrace points at the detector |
| `mprotect` own `.text` | SIGSEGV **in whatever ran next** — detector not on the stack |
| stack-canary overwrite | `__stack_chk_fail` in a function that did nothing wrong |

The top two leak nothing. The middle three are a gift. Products reach for
`abort()` because it is one call, and then wonder why their protection has a
public bypass within a week.

### Three structural choices, in order of strength

**1. In-process, immediate** ([app 12](12-tripwire.md)). Simple, and every
vector is reachable eventually. Five of the seven deliver a *signal*, and a
signal is a contract you can join — install a handler and the process keeps
running:

```js
sigaction(SIGTRAP, handler);   // survives brk #0
sigaction(SIGSEGV, handler);   // survives null deref and the mprotect fallout
sigaction(SIGABRT, handler);   // survives abort() and __stack_chk_fail
```

The other two — `exit_group` and `SIGKILL` — are raw `svc` instructions inside
the app's own `.text`. No libc function in the path, and SIGKILL cannot be
caught by anyone. For those you patch the instruction stream or you stop the
detector firing.

**2. Out of process** ([app 13](13-deadman.md)). The structural upgrade.
`:main` proves it is clean to `:reaper` every 700ms:

```
answer = SHA256(secret ‖ nonce ‖ LE64(gate))     only gate == 0 is accepted
```

Miss four ticks and the reaper calls `kill(main_pid, SIGKILL)`. There is no
handler to install, no entry point to hook, and nothing in `:main` to patch.
Measured: with frida-server merely *listening* on 27042, the app is dead 2.8
seconds after launch, before it draws a frame.

It is also mutual — `:main` probes the reaper with `kill(pid, 0)` and exits if
it is gone, so killing the executioner first does not help.

**And it still falls**, because the heartbeat secret is a 16-byte constant in
the shipped library. `13-deadman.js` replaces the app's own `beat` export with
a no-op, then writes forged beats itself:

```
[+] replaced 0x73d9d6715c - the app no longer writes its own beat
[+] forged 105 heartbeats claiming gate=0 - the reaper is satisfied
```

The architecture is sound; the key management undoes it. Derive the heartbeat
key per launch over a channel the attacker cannot read, or anchor it in the
TEE. **A shared secret shipped in the binary is not a secret.**

**3. Delayed and displaced** ([app 14](14-slowburn.md)). Detection at *t*, a
random 3–20 s fuse, then a vector that does not crash where it is applied. The
process dies inside a string formatter:

```
FUSE LIT by svc.port.fp -> vector=corrupt a function pointer in 15472ms
libc : Fatal signal 7 (SIGBUS), code 1 (BUS_ADRALN), fault addr 0xa5a5a5a5a5a5a5
       in tid 21847 (pool-3-thread-1)
```

Nothing on that stack relates to the detector that fired fifteen seconds
earlier on another thread. It breaks the attacker's most effective loop —
crash, read backtrace, disable what is on it.

The counter is to stop reading backtraces and start polling for the poison,
because every displaced vector leaves a durable artefact:

```js
mod.enumerateRanges('---').forEach(r => Memory.protect(r.base, r.size, 'r-x'));
if (slot.readPointer().equals(ptr('0xa5a5a5a5a5a5a5a5'))) slot.writePointer(original);
```

Measured: with that repair loop running at 200 ms the fuse burns down and the
app survives.

### What this costs the defender

Delay-and-displace is hostile to **your own** crash reporting. Every one of
those crashes looks like a memory-safety bug, your users file them as such,
and your crash-free-sessions metric starts lying. Ship it only with a side
channel that tells you which crashes were yours.

And whatever vector you pick: **a kill switch that trips on a clean device
gets removed from the product.** Both calibration bugs found while building
app 13 — a nonce race and a heartbeat too expensive to answer in time — were
false positives that executed a perfectly healthy app. That is the failure
mode to design against, not the attacker.


---

## 12. Per-app write-ups

| # | App | Technique |
|---|---|---|
| [01](01-freerasp.md) | freeRASP | vendor SDK, push callbacks |
| [02](02-freerasp-guard.md) | freeRASP + Guard | watching the watcher, cross-check, native gate |
| [03](03-javaguard.md) | JavaGuard | RootBeer + managed-layer anti-frida |
| [04](04-portprobe.md) | PortProbe | five generations of finding the control channel |
| [05](05-mapscan.md) | MapScan | address-space shape and in-memory signatures |
| [06](06-threadscan.md) | ThreadScan | blacklist → baseline → allowlist |
| [07](07-svcguard.md) | SvcGuard | raw `svc` vs libc, divergence as detection |
| [08](08-integrity.md) | Integrity | prologue diffing against the on-disk ELF |
| [09](09-antidbg.md) | AntiDbg | owning your own ptrace slot |
| [10](10-dexcrypt.md) | DexCrypt | encrypted DEX, evidence-bound key |
| [11](11-fortress.md) | Fortress | everything, plus a second process |
| [12](12-tripwire.md) | Tripwire | seven detectors, seven kill vectors |
| [13](13-deadman.md) | Deadman | out-of-process SIGKILL on a missed heartbeat |
| [14](14-slowburn.md) | SlowBurn | delayed, displaced, deniable crash |
| [15](15-devguard.md) | DevGuard | dev options / ADB via Java, libc and the raw property area |

Build, install and measure:

```bash
source tools/env.sh
./tools/install-all.sh          # build + install all 11
./tools/run-matrix.sh           # clean baseline
./tools/build-agents.sh         # bundle the frida scripts
./tools/matrix-frida.sh         # frida spawned into each app
./tools/frida-run.sh id.nikko.rasplab.javaguard 12 frida/scripts/03-javaguard.js
```
