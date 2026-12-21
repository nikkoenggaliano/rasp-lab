# App 01 — freeRASP

**Package** `id.nikko.rasplab.talsecfree` · **Layer** vendor SDK, push callbacks
· **Source** [`lab/app01-talsec-free/`](../lab/app01-talsec-free/)

Talsec freeRASP Community **16.0.1**, integrated exactly the way the vendor
documents it, with all seventeen callbacks wired to the screen. This is the
control group for "what does a free, production RASP SDK actually catch".

## What it ships

```
com.aheaditec.talsec.security:TalsecSecurity-Community:16.0.1
repo: https://nexus3-public.monetplus.cz/repository/ahead-talsec-free-rasp
```

Five native libraries per ABI — `libsecurity.so`, `libclib.so`, `libtmlib.so`,
`libpolarssl.so`, `libpbkdf2_native.so` — plus a Java API of three classes.
Only two of the five get mapped on this device:

```
libsecurity.so@0x7334692000 (1060KiB)   libclib.so@0x73304f8000 (5016KiB)
```

minSdk is 23. Transitively it pulls `androidx.biometric`,
`androidx.lifecycle:lifecycle-extensions`, `localbroadcastmanager`,
`play-services-base` and `com.github.fingerprintjs:fingerprint-android`, so
you need jitpack in your repositories as well as Talsec's own nexus.

## The integration

```kotlin
val config = TalsecConfig.Builder(
        "id.nikko.rasplab.talsecfree",
        arrayOf("DDDs7AWLUs9AxsnrxJE5LTVUFzkztLEmVbh1HyU60k0="),  // base64(SHA-256(cert))
    )
    .watcherMail("rasplab@example.com")
    .prod(false)          // dev mode: no telemetry leaves the device
    .build()

Talsec.start(this, config)      // Application.onCreate
```

`prod(false)` matters for a lab. In production mode the SDK reports device
posture to Talsec's backend; in a research setting you do not want a
researcher's handset in somebody else's telemetry. `watcherMail` is where
threat digests are sent — a placeholder here for the same reason.

The signing-certificate hash is `base64(SHA-256(DER cert))`, which you get with:

```bash
keytool -exportcert -keystore lab/keystore/rasplab.jks -storepass rasplab -alias rasplab \
  | openssl dgst -sha256 -binary | openssl base64
```

## The shape of the API, and why it is the weak point

freeRASP is a **push** API. There is no `isRooted()` to call. Its native
detectors run on their own schedule and report through a LocalBroadcast:

```
libsecurity.so  →  LocalBroadcast  →  ThreatListener.onReceive  →  your callback
                   └──────────── ordinary Java from here on ────────────┘
```

The detection can be perfect and still never reach a decision. Everything
after the broadcast is a `BroadcastReceiver` and an interface implementation,
both of them replaceable objects in a VM the attacker controls.

### The seventeen callbacks

`ThreatListener.ThreatDetected` — `onRootDetected`, `onDebuggerDetected`,
`onEmulatorDetected`, `onTamperDetected`,
`onUntrustedInstallationSourceDetected`, `onHookDetected`,
`onDeviceBindingDetected`, `onObfuscationIssuesDetected`, `onMalwareDetected`,
`onScreenshotDetected`, `onScreenRecordingDetected`, `onMultiInstanceDetected`

`ThreatListener.DeviceState` — `onUnlockedDeviceDetected`,
`onHardwareBackedKeystoreNotAvailableDetected`, `onDeveloperModeDetected`,
`onADBEnabledDetected`, `onSystemVPNDetected`

## Measured

With frida 17.15.0 spawned into the process and no bypass script:

```
=== app01 freeRASP | 1 HIT 16 PASS 0 ERR 1 INFO
HIT  talsec.hook   onHookDetected :: FIRED
```

One callback out of seventeen. Two things stand out.

**`onRootDetected` never fires.** The device is rooted with KernelSU: su lives
in the kernel, there is no `/system/bin/su` for a userspace check to stat, and
no Magisk daemon to find. RootBeer's ten sub-checks in app 03 come back clean
too. On kernel-level su, root detection as a category is largely finished —
which is why this lab spends its effort on hook detection instead.

**The verdict is late.** `onHookDetected` arrives roughly **three seconds**
after `Talsec.start()`. On the three scans before that, the app genuinely
believes the device is clean, and the flag unlocks:

```
FLAG app01 :: RASPLAB{app01_java_gate_passed}
```

That window is not a bug in the lab, it is the API's shape. If you integrate
freeRASP, do not treat "no callback has fired yet" as "the device is clean" —
gate on an explicit timeout, or on a verdict you poll for, not on silence.

## Bypass

`frida/agent/01-talsec-java.js`. Three independent cuts; any one is enough.

```js
// A — nothing is ever dispatched (preferred)
Java.use('com.aheaditec.talsec_security.security.api.ThreatListener')
    .onReceive.implementation = function (ctx, intent) { /* swallow */ };

// B — dispatch happens, the app ignores it
['onRootDetected','onHookDetected', …].forEach(n =>
    MainActivity[n].overloads.forEach(o => { o.implementation = function () {}; }));

// C — the SDK never starts
Java.use('…api.Talsec').start.implementation = function () {};
```

Prefer **A**. The SDK keeps running and keeps looking healthy, so anything
downstream that checks "is freeRASP alive" — which app 02 does — still sees a
live SDK with mapped libraries and a registered listener. **C** is loud:
`Talsec.start called=false` is visible in the app's own UI.

Measured result:

```
[+] cut A: ThreatListener.onReceive is a sink
[+] cut B: 17 app callbacks neutered
[+] swallowed a freeRASP broadcast: TALSEC_INFO
=== app01 freeRASP | 0 HIT 17 PASS
```

## What it teaches

A native detector behind a managed delivery path is a native detector you do
not have. The fix is not a better detector; it is to stop the verdict from
being a Java object — see [app 02](02-freerasp-guard.md).
