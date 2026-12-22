# App 18 — EarlyJNI

**Package** `id.nikko.rasplab.earlyjni` · **Layer** native, before the bridge
· **Source** [`lab/app18-earlyjni/`](../lab/app18-earlyjni/)

Every other app in this lab can be reached with `Java.use()`. This one cannot,
and the reason is **time**, not difficulty.

frida's Java bridge is not something that exists when a script loads, it is
something that arrives. Everything this module decides, it decides inside
`JNI_OnLoad`, which runs when `System.loadLibrary` runs, which happens inside
`Application.attachBaseContext`. A hook aimed at the check arms cleanly, logs
nothing, and the agent concludes the detector cannot be hooked.

## Measured, not claimed

The app exposes `Native.since()`, ms since its library loaded, so the agent can
time its own arrival instead of guessing.

```
[*] script loaded at t+0, Java.perform usable 30 ms later
[*] the app says its library loaded 913 ms ago, and the verdict was taken 1 ms after that
[!] so the deciding check finished roughly 912 ms before this line could run.
```

## No Java_* symbol

Everything is bound with `RegisterNatives` from `JNI_OnLoad`:

```
$ llvm-nm --dynamic --defined-only libearlyjni.so
0000000000000f70 T JNI_OnLoad
Java_ exports: 0
```

`Module.findExportByName("Java_id_nikko_rasplab_earlyjni_Native_scan")` returns
`null`. [App 09](09-antidbg.md)'s ArtMethod+0x10 is the way in.

## The variadic trap, measured

The check calls `CallStaticObjectMethod`, the **variadic** spelling. ART routes
it into `InvokeStaticMethodWithVarArgs` and never forwards to `...V`. Hook both
JNIEnv slots (114 variadic, 115 `...V`) and count:

```
variadic calls seen: 2   ...V calls seen: 9
```

Neither is zero, which is the honest version of the trap. `...V` is **busy**,
ART uses it constantly for its own reflection, so the hook looks alive and your
log fills up with somebody else's calls while the one you want never lands.

## Bypass

[`frida/agent/18-earlyjni.js`](../frida/agent/18-earlyjni.js)

You are not late, you spawned first. The check reads `/proc/self/maps` through
**libc** (apps 03 and 04 are the hardened spelling), so the filter goes in at
script load and the check walks into it 900 ms later.

```
[*] filtering: open, openat, __open_2
[+] filter armed at t=0, the check that will read maps has not been loaded yet
...
PASS early.verdict  java.vm.version=2.1.0 | anon-exec at load: 0
FLAG app18 :: RASPLAB{app18_the_check_ran_before_you_could_speak_java}
```

`__open_2` is load-bearing. With `_FORTIFY_SOURCE` on, bionic routes a
two-argument `open()` through it, so filtering `open` and `openat` alone arms
cleanly, reports success and changes nothing. The check kept counting nine anon
exec mappings while the filter insisted it was installed.

Rewriting the report instead does not help, and the way it fails is instructive:
the wire format carries a **numeric** verdict field, so the obvious
`.replace(/DETECTED/g, 'CLEAN')` matches nothing and silently does nothing. The
agent rewrites field 2 of each record and zeroes the trailer instead.
