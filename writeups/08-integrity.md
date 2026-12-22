# App 08 — Integrity

**Package** `id.nikko.rasplab.integrity` · **Layer** native · code integrity
· **Source** [`lab/app08-integrity/`](../lab/app08-integrity/)

"Is the code running the code I shipped?" Integrity detection is strictly
stronger than signature detection: it has no database to go stale, and it fires
on a tool nobody has ever seen. It is also the only thing standing between
[app 07](07-svcguard.md)'s `svc` module and an attacker who simply patches the
`svc` instructions out.

## Prologue diffing

Walk a module's `.dynsym`; for every `STT_FUNC` with a real address and a size
over 8 bytes, compare the first 16 bytes in memory against the same bytes in
the ELF on disk, read through raw `svc`:

```c
for (uint64_t i = 0; i < nsyms && out->funcs_checked < max_syms; i++) {
    if ((syms[i].st_info & 0xf) != 2) continue;          /* STT_FUNC */
    if (!syms[i].st_value || syms[i].st_size < 8) continue;
    /* vaddr -> file offset via PT_LOAD with PF_X */
    if (rl_self_read(bias + v, mem, 16) != 16) continue;
    if (rl_memcmp(file + foff, mem, 16) == 0) continue;
    out->funcs_patched++;
    if (rl_looks_like_trampoline((const uint32_t*)mem)) out->funcs_trampoline++;
}
```

**Why 16 bytes:** every AArch64 inline-hook backend — Frida Interceptor,
Dobby, ShadowHook, xHook — has to overwrite between 4 and 16 bytes at the entry
to plant its branch.

**Why exported functions only:** that is where hooks go, and it keeps the scan
to milliseconds instead of hashing megabytes. 1379 libc exports plus 1440
libart exports cost ~26 ms total.

## Measured

Frida spawned in, no bypass script:

```
=== app08 Integrity | 1 HIT 4 PASS 0 ERR 1 INFO | 25 ms
PASS  int.self.seg      own .text: compared=24464B differing=0
PASS  int.self.text     own library: exports checked=2 patched=0
PASS  int.self.got      got slots=5 unbacked=0
HIT   int.libc.text     exports checked=1379 patched=7 trampoline-shaped=5
                        | first=exit@0x76926e57a0 shape=1
PASS  int.libart.text   exports checked=1440 patched=0
```

Frida's own agent patches **seven** libc exports before any user script runs —
`exit` among them, shape 1 (`LDR x16,#8 ; BR x16`). You are detected by merely
being present, without hooking anything yourself.

## The probe that needed rewriting

`int.self.text` reports `exports checked=2`. That is not a bug, it is the
limit of the technique applied to your own library: `-fvisibility=hidden`
means `libintegrity.so` exports exactly two JNI functions, so an attacker who
hooks an internal static function is invisible to a prologue scan.

For your own code the right check is the whole executable segment:

```c
for (int i = 0; i < eh->e_phnum; i++) {
    if (ph[i].p_type != RL_PT_LOAD || !(ph[i].p_flags & RL_PF_X)) continue;
    /* compare PF_X segment in memory against the same bytes in the file */
}
```

PIC code has no text relocations, so on a clean process this diffs to exactly
zero:

```
PASS  int.self.seg  compared=24464B differing=0
                    (PIC text has no relocations; a clean process diffs to zero)
```

Use prologue scanning for libc and libart, where there are thousands of entry
points. Use whole-segment diffing for your own module, where there are two.

## GOT integrity

Every slot in the app's own global offset table must resolve into mapped,
**file-backed** code. A GOT entry aiming into anonymous memory is a PLT hook —
what xHook, Substrate and `LD_PRELOAD` shims leave behind.

```
PASS  int.self.got  got slots=5 unbacked=0
```

Frida's Interceptor does inline hooking rather than PLT rewriting, so this
probe stays quiet against frida and catches a different tool class.

## Bypass

`frida/agent/08-integrity.js` implements **unhook-around-the-check**: attach to
the JNI scan entry point, remove your own hooks on the way in, re-apply them on
the way out.

```js
Interceptor.attach(scanAddr, {
  onEnter() { listener.detach(); Interceptor.flush(); },
  onLeave() { installNoisyHook(); Interceptor.flush(); },
});
```

The app sees pristine libc prologues; you keep your hooks the rest of the time.
`Interceptor.flush()` is required — frida batches patches, and without the
flush the revert has not landed when the check runs.

**What it does not solve:** your `Interceptor.attach` on `scanAddr` is itself a
patched prologue, inside the module doing the checking. Against
[app 11](11-fortress.md), `int.self.seg` diffs that whole segment byte for
byte and sees it. To beat that you have to hook something that is not part of
the module doing the check — a call site in the caller, or Stalker.

Other routes:

- **Do not hook exports.** The probe only looks at `STT_FUNC` symbols in
  `.dynsym`. Hook an internal static function and there is nothing in the
  window.
- **Lie about the disk** — a dead end by design. The on-disk bytes are read
  with raw `svc`, and so is the module path from `/proc/self/maps`.

## What it teaches

For the defender: integrity checks cost almost nothing (26 ms for ~2800
functions) and detect tool classes you have never heard of. Scan libc and
libart by prologue; scan yourself by segment.

For the attacker: assume any native RASP worth the name diffs prologues. Plan
to either not hook exports at all, or to be invisible during the window when
the check runs.
