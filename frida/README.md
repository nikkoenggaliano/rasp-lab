# Frida agents

Bypass scripts for the lab, plus the ones that exist to show a bypass *failing*
for an instructive reason.

## Build and run

Sources are ES modules in `agent/`. They must be bundled, because **frida 17
removed the Java bridge from the JS runtime** — a script using the global
`Java` works under the `frida` CLI (frida-tools injects the bridge) and dies
with `ReferenceError: 'Java' is not defined` under the Python bindings.

```bash
npm install                                  # frida-compile + frida-java-bridge
../tools/build-agents.sh                     # agent/*.js -> scripts/*.js
../tools/frida-run.sh <pkg> <seconds> scripts/03-javaguard.js
```

`tools/frida-run.sh` spawn-gates by default (the agent is loaded before the
app's first instruction) and falls back to attach. Pass `--attach` through
`tools/frida-spawn.py` to force attach mode and see what the difference does to
apps 06, 09 and 11.

## The scripts

| script | target | result |
|---|---|---|
| `00-recon.js` | any | modules, unbacked exec ranges, threads, JNI exports, readable `/proc` |
| `01-talsec-java.js` | app 01 | **bypassed** — `0 HIT`, flag unlocked |
| `02-talsec-guard.js` | app 02 | partial — SDK silenced, `guard.consistency` fires anyway |
| `03-javaguard.js` | app 03 | **bypassed** — `0 HIT / 15 PASS`, flag unlocked |
| `04-portprobe.js` | app 04 | proves `Interceptor.attach(connect)` fires **zero** times |
| `05-mapscan.js` | app 05 | forges the UI; flag stays locked (display ≠ gate) |
| `06-threadscan.js` | app 06 | **bypassed** — renames threads via `/proc/.../comm` |
| `07-svcguard.js` | app 07 | the classic libc hook — and the three probes it trips |
| `08-integrity.js` | app 08 | unhook-around-the-check |
| `09-antidbg.js` | app 09 | kills the ptrace guard, and gets caught doing it |
| `10-dexcrypt.js` | app 10 | dumps the in-memory DEX; finds entry points via `ArtMethod+0x10` |
| `12-tripwire.js` | app 12 | signal handlers survive 5 of 7 kill vectors; counts the `svc` sites for the other 2 |
| `13-deadman.js` | app 13 | **bypassed** — silences the honest beat, forges its own |
| `14-slowburn.js` | app 14 | **bypassed** — repairs the poisoned `.text` and callback slot on a timer |
| `15-devguard.js` | app 15 | three staged lies about USB debugging; shows each one being caught |
| `90-flag-oracle.js` | any | derives the flag **without running a single detector** |

## `lib/rasplab.js`

Shared helpers, and three of them exist specifically because of Frida 17
behaviour that costs people hours:

- **`procTasks()`** reads `/proc/self/task` through `opendir`/`readdir`, *not*
  `Process.enumerateThreads()`. Frida **cloaks its own threads** from its own
  enumeration APIs — measured on app 06, `enumerateThreads()` reports 32 and
  procfs reports 36, and the four it hides are `gmain`, `gdbus`, `gum-js-loop`,
  `pool-frida`. A disguise script built on `enumerateThreads()` renames nothing.
- **`mapsRanges()`** parses `/proc/self/maps` for the same reason —
  `Process.enumerateRanges()` filters out the agent's own memfd image.
- **`whenClass(names, cb)`** polls until the named classes are loadable. With
  `-f`/spawn the script is injected before the app's classes exist, so a bare
  `Java.use()` throws at load time and the whole bypass silently does nothing.

Also `renameThread(tid, name)` — a thread's `comm` is writable by its own
process, which is the cheapest high-value technique in the lab.

## Against the reaction apps

Apps 12-14 respond rather than report, so the scripts look different:

- **`12-tripwire.js`** installs `sigaction` handlers. SIGTRAP, SIGSEGV,
  SIGABRT, SIGBUS and SIGILL are catchable, so five of the seven vectors become
  survivable. `exit_group` and `SIGKILL` are raw `svc` inside the app's own
  `.text` — no libc in the path, and SIGKILL is uncatchable by anyone.
- **`13-deadman.js`** does not touch the response at all, because
  `kill(main, SIGKILL)` from another process has nothing to hook. It replaces
  the app's own `beat` export with a no-op and writes forged heartbeats using
  the 16-byte secret compiled into `libdeadman.so`. 132 forged beats, app
  survives with frida attached.
- **`14-slowburn.js`** ignores the arming and polls for the damage every
  200ms: re-`mprotect` any range of the module that lost `r-x`, and restore the
  callback slot whenever it holds `0xa5a5a5a5a5a5a5a5`.
