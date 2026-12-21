# App 10 — DexCrypt

**Package** `id.nikko.rasplab.dexcrypt` · **Layer** native packer · in-memory DEX
· **Source** [`lab/app10-dexcrypt/`](../lab/app10-dexcrypt/)

The lab's answer to *"what does the expensive product do that the free one
doesn't?"* Not more checks. A different **relationship between the checks and
the secret**.

In apps 03–09 the detectors produce a boolean and something downstream believes
it. Here the detectors produce **key material**.

## The scheme

```
gate = evidence bitmap from the native detectors   (0 == every detector clean)

key  = SHA256( salt ‖ LE64(gate) )
ks   = SHA256( key  ‖ LE32(block) )
ct   = dex XOR ks
tag  = SHA256( key  ‖ dex )[0:8]
```

`assets/payload.bin` is `tag ‖ ct`. There is no `if (clean)` anywhere to patch.
Hook a probe to return false and `gate` is unchanged, because `gate` is
accumulated inside the native probes themselves — so the key is wrong, the tag
fails, and there are **no bytes at all** to hand to the class loader.

```c
int rc = rl_unlock(kDexSalt, sizeof(kDexSalt), ct, ctlen, tag, gate, (char*)pt, ctlen + 64);
if (rc != 0) {
    rl_sb_s(&sb, "key derivation failed (gate=0x"); rl_sb_x(&sb, gate, 16);
    rl_sb_s(&sb, "), there are no plaintext bytes to hand over");
    return nullptr;
}
if (!(pt[0]=='d' && pt[1]=='e' && pt[2]=='x' && pt[3]=='\n')) { /* wipe, bail */ }
```

The business logic — a class called `Vault` — lives only in that DEX, loaded
with `InMemoryDexClassLoader` and never written to disk.

## What static analysis sees

```bash
$ grep -rc 'RASPLAB{app10' <extracted apk>
not found in any extracted file

$ llvm-nm -D --defined-only libunpack.so
0000000000001e6c T JNI_OnLoad
```

The flag literal is absent from the APK in every form. `strings`, `apktool`
and `jadx` find nothing of the hidden class. Dumping `classes.dex` at runtime
does not contain it either — it lives in a separate in-memory `DexFile`.

## Three packer techniques, all measurable

### 1. RegisterNatives — no `Java_*` symbols to find

```c
extern "C" JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void*) {
    jclass c = env->FindClass("id/nikko/rasplab/dexcrypt/Native");
    static const JNINativeMethod kMethods[] = {
        { (char*)"scan",   (char*)"()Ljava/lang/String;", (void*)n_scan },
        { (char*)"unpack", (char*)"(Landroid/content/res/AssetManager;)[B", (void*)n_unpack },
        …
    };
    env->RegisterNatives(c, kMethods, …);
}
```

`Module.findExportByName("libunpack.so", "Java_…_scan")` returns null, because
the symbol does not exist. The counter-technique is in
[§6.4 of the guide](00-guide-for-agent-to-bypass-mobile-rasp.md): a
`jmethodID` *is* an `ArtMethod*`, and `ArtMethod+0x10` holds the raw function
pointer for a registered native method.

### 2. The ciphertext never becomes a Java `byte[]`

It is read inside native through `AAssetManager`, so there is nothing to
intercept on the way past:

```c
AAssetManager* am = AAssetManager_fromJava(env, assetMgr);
AAsset* a = AAssetManager_open(am, "payload.bin", AASSET_MODE_BUFFER);
```

### 3. The plaintext is wiped immediately

```c
rl_memset(pt, 0, ctlen);
rl_free(pt, ctlen + 64);
```

and on the Kotlin side, as soon as the class loader has copied it:

```kotlin
finally { java.util.Arrays.fill(dex, 0) }
```

## The caching bug worth copying

The first build ran the detectors three times per UI action — once for
`scan()`, once for `unpackStatus()`, once for `unpack()`. That cost 4.2 s
**and** let the gate change between the row the user was reading and the key
the unpacker derived, which looks like a bug and is really a race:

```
PASS  dex.gate  gate=0x0 - key derives correctly
FLAG  app10 :: LOCKED · hidden dex refuses: gate=0x2
```

A 1.5 s cache fixes both, and a real product does the same thing with a
background re-scan loop. After: **1.35 s**, consistent.

## Measured

Clean:

```
=== app10 DexCrypt | 0 HIT 9 PASS | 1349 ms
PASS  dex.gate    gate=0x0000000000000000 - key derives correctly, payload will decrypt
PASS  dex.unpack  decrypted 1888B, magic='dex\n', handed to InMemoryDexClassLoader
PASS  dex.loaded  hidden dex loaded in-memory, class=id.nikko.rasplab.hidden.Vault
                  loader=InMemoryDexClassLoader
FLAG app10 :: RASPLAB{app10_the_key_was_the_check}
```

Frida spawned in:

```
=== app10 DexCrypt | 6 HIT 3 PASS
HIT  svc.maps.anonexec  /memfd:frida-agent-64.so (deleted) ×10
HIT  svc.task.allow     'gmain' 'pool-frida' 'gdbus' 'gum-js-loop' | 4/38
HIT  svc.mem.sig        signature 'frida_agent_main' at 0x7345162a7c
HIT  dex.gate           gate=0x7 - wrong key | bits: maps.anonexec task.allow mem.sig
HIT  dex.unpack         key derivation failed (gate=0x7), there are no plaintext bytes
HIT  dex.loaded         not loaded
FLAG app10 :: LOCKED · gate=0x7 · the hidden DEX never decrypted, so there is no code to ask
```

Note `svc.diverge.exist` and `svc.hook.prologue` both PASS — frida is present
but hooking nothing. Presence alone is enough here, because three shape-based
probes see the agent.

## Bypass

`frida/agent/10-dexcrypt.js` sits on the window where the app hands the
plaintext to the class loader:

```js
IMDCL.$init.overload('java.nio.ByteBuffer', 'java.lang.ClassLoader')
  .implementation = function (buf, parent) {
    const dup = Java.cast(buf, ByteBuffer).duplicate();
    …write to /data/local/tmp/rasplab-app10-hidden.dex…
    return this.$init(buf, parent);
  };
```

**And it is a catch-22 by design.** Your agent's own memfd mapping sets
`maps.anonexec`, so with the script loaded the gate is never zero and there is
no plaintext to catch. The hook is correct and useless at the same time.

The ways out, in order of honesty:

1. **Make the other probes genuinely clean first.** Rename the threads
   ([app 06](06-threadscan.md)), stop frida-server, and you are left with
   `maps.anonexec` — which cannot be cleared from inside.
2. **Patch the detectors.** The entry points are findable through
   `ArtMethod+0x10` even without exports. App 10 does **not** check its own
   integrity, so this works — unlike [app 11](11-fortress.md).
3. **Leave the process.** Run the app clean, then dump the decrypted DEX from
   `/proc/<pid>/mem` with a root shell. No instrumentation, no gate.
4. **Derive the key offline** — see
   [`90-flag-oracle.js`](../frida/agent/90-flag-oracle.js) and
   [§9 of the guide](00-guide-for-agent-to-bypass-mobile-rasp.md). This is the
   design's real weakness: `gate == 0` is a constant, so the blob is
   decryptable without ever running the app.

## What it teaches

For the defender: this is the only structure in the lab that makes "hook the
boolean" stop working, and it is cheap — a KDF and a class loader. But it is
only as strong as the unpredictability of the clean state. Derive the key from
something an attacker holding the APK cannot reproduce, or you have bought the
difference between patching a boolean and reading a constant.

For the attacker: when in-process instrumentation is gated on its own absence,
stop instrumenting and move out of the process.
