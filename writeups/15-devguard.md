# App 15 — DevGuard

**Package** `id.nikko.rasplab.devguard` · **Layer** java + libc + raw property area
· **Source** [`lab/app15-devguard/`](../lab/app15-devguard/)

"Is USB debugging on?" asked three ways, so the answers can be compared. Built
to answer a specific question: *where does anti-developer-options / anti-ADB
detection actually live — Java or native?*

The short answer: **the real value is Java-only. Native can only see its
consequences.** That gap is the whole app.

## Why native cannot read it

Developer options and USB debugging are not system properties. They are rows in
`Settings.Global`, served by a ContentProvider in `system_server` and persisted
to `/data/system/users/0/settings_global.xml`. Measured from inside an
`untrusted_app` on Android 15:

```
settings get global adb_enabled                     -> 1
getprop adb_enabled                                 -> ""      (not a property)
openat("/data/system/users/0/settings_global.xml")  -> EPERM   (0600 system:system)
```

So `__system_property_get()` will never see it, and the file is unreadable.

### And the read does not touch the file *or* binder

Instrumenting the app's own `openat` and `ioctl` while it calls
`Settings.Global.getInt`:

```
openat dipanggil : 0
settings_global.xml dibuka? TIDAK
BINDER_WRITE_READ: 0 kali
50x baca lagi    : openat=0  binder=0
```

Timed: **1178 ns per read** over 200 reads. A binder round trip is ~50 µs, so
this is not IPC — the framework caches the values in an `android.util.ArrayMap`
on the app's **own heap**. The value a RASP "reads" is already sitting in
memory the attacker controls.

That is worth sitting with. Before you hook a single method, the answer is a
field in your own process.

## The three layers

| | how | what it can see | what it costs to lie |
|---|---|---|---|
| **L1** | `Settings.Global.getInt` | the real `adb_enabled` | one `Java.use()` |
| **L2** | `__system_property_get`, resolved from `.dynamic` | `init.svc.adbd`, `sys.usb.config` | `Interceptor` — and app08-style prologue diffing sees it |
| **L3** | `mmap /dev/__properties__/<context>` and parse it by hand | same values | nothing to hook at all |

L2 and L3 cannot see `adb_enabled`. They see its **consequences**: adbd is
running, and the USB function list contains `adb`. That is what makes the
comparison work — you cannot lie at L1 and leave the proxies untouched without
the layers disagreeing.

### What SELinux allows an app to read

Measured per-property, from inside the app:

```
init.svc.adbd           -> "running"   ✅   init_service_status_prop
sys.usb.config          -> "adb"       ✅   usb_control_prop
persist.sys.usb.config  -> "adb"       ✅   system_prop
ro.debuggable           -> len=0       ❌   userdebug_or_eng_prop
ro.secure               -> len=0       ❌
service.adb.tcp.port    -> len=0       ❌   adbd_config_prop
```

`ro.debuggable` and `ro.secure` are the two most-copied checks in anti-debug
code and **an app cannot read either of them**. They come back empty — not 0.
Code that treats "empty" as "safe" is reporting a clean device on every phone.

### L3 in detail

Listing the property directory is denied, but opening a context file whose
properties the app may read is not:

```
openat("/dev/__properties__")                                 -> EPERM
openat("/dev/__properties__/u:object_r:usb_control_prop:s0")  -> OK, fd=157
```

So the app maps it and walks bionic's layout itself —
`struct prop_info { atomic_uint32 serial; char value[92]; char name[]; }` — by
finding the name and stepping back 92 bytes. Every syscall on that path is a
raw `svc`. There is no libc function in it, so `Interceptor` has nowhere to
attach.

One bug worth copying the fix for: the first version mapped a fixed 256 KB over
a 128 KB file. Harmless until the needle is absent, at which point the scan
walks past the last whole page and the process takes SIGBUS. Map `st_size`.

## Measured — the bypass, in three stages

[`frida/agent/15-devguard.js`](../frida/agent/15-devguard.js), `STAGE = 1..3`.
USB adb stayed connected throughout.

**Stage 1 — lie at L1 only.** Worse than doing nothing:

```
PASS  dev.java.settings  adb_enabled=0 development_settings_enabled=0
HIT   dev.prop.libc      init.svc.adbd=[running] sys.usb.config=[adb]
HIT   dev.diverge        <- Settings says adb is OFF but adbd is running
```

**Stage 2 — lie at L1 and both L2 entry points.** The app deliberately asks the
same question through `__system_property_get` *and* through
`__system_property_find` + `__system_property_read_callback`, so hooking only
the obvious one is itself a signal. Hooking both still is not enough:

```
PASS  dev.java.settings  adb_enabled=0
PASS  dev.prop.libc      init.svc.adbd=[stopped] sys.usb.config=[mtp]
HIT   dev.prop.raw       sys.usb.config=[adb]     <- L3 read the property area itself
HIT   dev.diverge        L1=0 L2=0 L2b=0 L3=1
```

**Stage 3 — also patch the token the app searches for.** All three layers now
agree, and the app catches it three other ways:

```
PASS  dev.java.settings / dev.prop.libc / dev.prop.raw / dev.diverge   (consistent)

HIT   dev.prop.integrity  checked=3 patched=3 trampoline-shaped=3
HIT   int.self.seg        compared=34976B differing=16
HIT   dbg.guard           guard was killed, the tracer slot is FREE
INFO  dev.java.cost       148091 ns/read   (was 1178 ns — 125x, the hook's own overhead)
INFO  dbg.timing          ratio=2.6x

FLAG  LOCKED · gate=0xa0      (bit 5 = property API hooked, bit 7 = .rodata patched)
```

Three independent tells, none of which needed a signature for frida.

### A note on the ptrace guard

App 15 arms the self-trace guard from [app 09](09-antidbg.md) on first scan.
With it in place, `frida attach` does not fail cleanly — **it kills the
process**. Killing the guard first is what makes the attach survivable, and
`dbg.guard` reports exactly that afterwards. So the attack sequence is forced
into the open: kill the guard, then attach, then lie — and step one is already
logged.

## The finding that was not planned

Detection tokens in this lab are stored XOR'd (`tools/mktokens.py`) so that
`strings libdevguard.so | grep adb` comes back empty. Checking the shipped
binary:

```
plaintext "adb"      -> present at offset 0x708
plaintext "running"  -> present at offset 0x768
their XOR'd forms    -> absent entirely

"sys.usb.config"     -> not present as plaintext
"init.svc.adbd"      -> not present as plaintext
```

**clang at `-Os` constant-folded `rl_deobf()` for the short tokens.** The long
ones survived; the short ones were evaluated at compile time and stored as
plaintext. The obfuscation failed silently, and nothing in the build would have
told you.

This is the same class of surprise as the fragmented flag ciphertext in
[§9 of the guide](00-guide-for-agent-to-bypass-mobile-rasp.md): the optimiser
reshapes your constants, sometimes in your favour and sometimes not. Check the
binary. Do not trust that an obfuscator survived the compiler.

## What actually works

Everything above happens inside the process. The approaches that genuinely
clear all three layers are outside it:

1. **Change the property for real** — `setprop sys.usb.config mtp` as root. L2
   and L3 then report clean honestly. It costs you the USB adb connection.
2. **adb over TCP, then unplug** — `sys.usb.config` goes clean, but
   `init.svc.adbd` is still `running`, so L2 still fires. Half a solution.
3. **Patch `libdevguard.so` in the APK, resign, reinstall** — `int.self.seg`
   diffs memory against the file on disk, and the file changed too, so the diff
   is zero. This is the one that passes.
4. **A kernel module** that forges the property area. None of the three layers
   can see below the syscall.

## What it teaches

For the defender: you cannot move this check to native. What you *can* do is
ask through more than one path and compare, because the attacker has to lie
consistently in Java, in libc, and in a memory region they cannot intercept.
Also: stop checking `ro.debuggable` and `ro.secure` — an app cannot read them.

For the attacker: a partial lie is louder than silence. Work out how many paths
the app uses before you hook the first one.
