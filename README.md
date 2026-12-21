# RASP_EXPLORE

A graded Android RASP lab and the field guide written against it.

Twenty apps. Eleven isolate one **detection** methodology each, from "one
line of JavaScript beats it" to "this is not a scripting problem any more".
Three isolate the **response**, what the app does once it has decided,
up to and including killing itself. One looks at developer options and ADB
across three layers at once, one is a plain version gate with no RASP in it
at all as the control, and four carry the shapes a real commercial product
has that a one-mechanism app does not. Plus twenty four Frida agents that
bypass them, or explain precisely why they cannot.

**Start here:** [`writeups/00-guide-for-agent-to-bypass-mobile-rasp.md`](writeups/00-guide-for-agent-to-bypass-mobile-rasp.md)

Everything in the guide was measured on a Pixel 6a running Android 15 (API 35)
with KernelSU, against frida 17.15.0. Raw output is in
[`writeups/evidence/`](writeups/evidence/).

> For testing applications you are authorised to test, and for building better
> defences. Every target is in this repository; nothing points at anybody
> else's app.

---

## The apps

| # | App | Layer | Flag under frida |
|---|---|---|---|
| 01 | [freeRASP](writeups/01-freerasp.md) | Talsec SDK 16.0.1, push callbacks | **unlocked** (verdict arrives ~3 s late) |
| 02 | [freeRASP + Guard](writeups/02-freerasp-guard.md) | SDK + native guard, cross-check | locked |
| 03 | [JavaGuard](writeups/03-javaguard.md) | RootBeer + managed-layer anti-frida | locked |
| 04 | [PortProbe](writeups/04-portprobe.md) | sockets, five generations | locked |
| 05 | [MapScan](writeups/05-mapscan.md) | address-space shape + memory signatures | locked (5/5 probes) |
| 06 | [ThreadScan](writeups/06-threadscan.md) | blacklist → baseline → allowlist | locked |
| 07 | [SvcGuard](writeups/07-svcguard.md) | raw `svc` vs libc divergence | **unlocked** (detects hooking, not presence) |
| 08 | [Integrity](writeups/08-integrity.md) | prologue diffing vs the on-disk ELF | locked |
| 09 | [AntiDbg](writeups/09-antidbg.md) | owning your own ptrace slot | **unlocked** (spawn beat the guard) |
| 10 | [DexCrypt](writeups/10-dexcrypt.md) | encrypted DEX, evidence-bound key | locked |
| 11 | [Fortress](writeups/11-fortress.md) | all of it + a second process | locked |

### Reaction apps, the protection is what happens *after* detection

| # | App | Response | Result |
|---|---|---|---|
| 12 | [Tripwire](writeups/12-tripwire.md) | seven detectors, seven different kill vectors | dies at the moment of detection |
| 13 | [Deadman](writeups/13-deadman.md) | proves it is clean to `:reaper` every 700ms, or gets SIGKILLed from outside | dies ~2.8s after it stops proving |
| 14 | [SlowBurn](writeups/14-slowburn.md) | arms a 3 to 20s fuse, then crashes somewhere unrelated | dies later, in innocent code |

### Environment app

| # | App | Question | Result |
|---|---|---|---|
| 15 | [DevGuard](writeups/15-devguard.md) | is USB debugging on? asked via Java, libc and the raw property area | a partial lie is louder than silence |

### Shapes a real product has that a one-mechanism app does not

| # | App | Shape | Result |
|---|---|---|---|
| 17 | [Packer](writeups/17-packer.md) | ciphertext `.text`, own classloader, decryption *not* bound to the verdict | **unlocked** with 2 detectors firing |
| 18 | [EarlyJNI](writeups/18-earlyjni.md) | the deciding check runs in `JNI_OnLoad`, ~900ms before the Java bridge arrives | **unlocked** by being in the process first |
| 19 | [Chain](writeups/19-chain.md) | five kill spellings in series, each only visible once the one before it stops working | **unlocked** after surviving all five |
| 20 | [Oracle](writeups/20-oracle.md) | writes a labelled verdict file every launch, first failing check only | **unlocked**, and the first half needs no hook at all |

App 16 is a plain version gate with no RASP in it at all, which is the control
case for everything above.

Apps 12, 14 and 19 ship **disarmed**, an app that kills itself on sight is
useless as teaching material. Read the wiring, then press ARM.

Every app shares the same UI, reports to logcat under the `RASPLAB` tag, and
holds a flag. Flags in apps 02 and 04 to 11 are **not** `if (clean) return flag`,
the detection state is the key:

```
key = SHA256(salt ‖ LE64(gate))     gate == 0 means every gating detector was clean
```

so hooking a boolean to return `false` produces the wrong key rather than the
flag. ([Why that is still not enough.](writeups/00-guide-for-agent-to-bypass-mobile-rasp.md#9-a-design-critique-of-the-lab-itself))

## Layout

```
lab/                   15 Gradle app modules + the shared native core
  native-core/         rl_sys.h (raw svc), rl_elf.h, det_*.h, rl_react.h (kill vectors)
                       header-only, one copy per APK
  common/              the shared Kotlin UI, compiled into each APK separately
  hidden-dex/          the encrypted payload template for apps 10, 11 and 17
  keystore/            a fixed signing key, so cert-hash checks have something stable
frida/
  agent/               bypass scripts (ES modules)
  scripts/             the same scripts bundled with frida-compile, run these
tools/                 env, build, install, matrix runners
writeups/              the guide + one write-up per app
  evidence/            raw measured output
dist/                  built release APKs
```

## Quick start

```bash
source tools/env.sh
./tools/install-all.sh        # build + install all 15 (first run pulls the NDK deps)
./tools/run-matrix.sh         # clean baseline: every app, every probe, every flag
./tools/build-agents.sh       # bundle the frida agents
./tools/matrix-frida.sh       # frida spawned into each app
./tools/matrix-reaction.sh    # apps 12-14: launch disarmed, ARM, record how they die

# one app, one script
./tools/frida-run.sh id.nikko.rasplab.javaguard 12 frida/scripts/03-javaguard.js
```

`matrix-reaction.sh` taps the ARM button at (540,1196) on a 1080x2400 screen;
override with `ARM_X`/`ARM_Y`.

Requirements: JDK 17, Android SDK (platform 35, build-tools 35, NDK 27.2),
Gradle 8.11, a rooted arm64 device, frida 17.x, Node for `frida-compile`.
`tools/env.sh` pins all the paths.

## Things that will waste your time

Five environment traps, all of which look exactly like the RASP winning. Each
is explained in [§2 of the guide](writeups/00-guide-for-agent-to-bypass-mobile-rasp.md#2-set-up-the-environment-and-know-these-five-traps):

1. **frida 17 removed the Java bridge** from the JS runtime,
   `ReferenceError: 'Java' is not defined` under the Python bindings. Bundle
   with `frida-compile`.
2. **frida 17 removed `Module.findExportByName(null, …)`**, use
   `Module.findGlobalExportByName`.
3. **Frida cloaks its own threads and ranges** from `Process.enumerateThreads()`
   and `Process.enumerateRanges()`. Read `/proc`.
4. **Direct Boot**, before the first unlock after a reboot, every third-party
   activity reports "does not exist" and frida reports "unable to find a
   front-door activity". Unlock the phone.
5. **`O_DIRECTORY` is `040000` on arm64**, not the asm-generic `0200000` (which
   is `O_DIRECT` there). Get it wrong and every directory-walking detector
   silently returns nothing.

## Regenerating things

```bash
python3 tools/mktokens.py lab/native-core/rl_tokens.h     # XOR-obfuscated detection strings
python3 tools/mkflag.py app05 'RASPLAB{…}' <out.h>        # an evidence-bound flag blob
./tools/build-hidden-dex.sh app10 'RASPLAB{…}' <assets>   # the encrypted DEX payload
```

The hidden DEX is a build product, not a committed blob, `preBuild` depends on
it, so the flag, the DEX and the salt in `native.cpp` cannot drift apart.
