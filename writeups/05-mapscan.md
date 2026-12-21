# App 05 — MapScan

**Package** `id.nikko.rasplab.mapscan` · **Layer** native · address space
· **Source** [`lab/app05-mapscan/`](../lab/app05-mapscan/)

The first app in the lab that a string-patched frida build does not walk
straight past. MapScan does not look for frida — it looks for the shape of an
injected library, and then for strings frida cannot rename without breaking
itself.

Five probes. Under frida, **all five fire**.

## 1. Tokens in maps pathnames (the weak one)

```
HIT  svc.maps.token  token 'frida' in /memfd:frida-agent-64.so (deleted)
```

Included first precisely because it is the one renaming defeats. Everything
below survives it.

## 2. Mapping shape — the load-bearing probe

A legitimately loaded `.so` is file-backed. ART's JIT caches are `MAP_SHARED`
memfds. The frida agent is injected as a **private, anonymous or memfd mapping,
marked executable**:

```
HIT  svc.maps.anonexec
     734782a000-7348ef6000 r-xp /memfd:frida-agent-64.so (deleted)
     7348ef6000-7348ef7000 r-xp /memfd:frida-agent-64.so (deleted)
     7348ef7000-7348efa000 r-xp /memfd:frida-agent-64.so (deleted)
     count=10 bytes=24047616 (clean baseline=0)
```

Measured baseline on a clean Pixel 6a app process: **zero**. Not "low" —
zero. Exclusions needed to get there: `memfd:jit*` (ART), and the kernel's own
`[vdso]`, `[vectors]`, `[sigpage]`, which are executable in every process.

There is no script that removes this from inside the process, because it *is*
the process.

## 3. ELF headers in anonymous memory

A library that exists nowhere on disk still has to look like a library:

```
HIT  svc.maps.anonelf  ET_DYN ELF at 0x734782a000
                       in /memfd:frida-agent-64.so (deleted) perms=r-xp
```

Note the scope: file-backed mappings are skipped **except** memfd and
`(deleted)` ones, because that is exactly how `frida-inject` lands its agent.
Getting this wrong — skipping everything whose path starts with `/` — made
this probe report clean for the first few builds of the lab while the agent
sat in plain sight at `/memfd:frida-agent-64.so`.

## 4. In-memory signature scan

`frida:rpc` is the message envelope every frida client and agent agree on.
Rename it and the tool stops working; firda explicitly leaves it alone. Along
with `frida_agent_main`, `LIBFRIDA`, `GumScript` and `FridaScriptEngine`, it is
the highest-value needle on the device.

```
HIT  svc.mem.sig  signature 'frida_agent_main' at 0x734782ca7c in unbacked memory
```

Three implementation details that matter:

**Reads go through `process_vm_readv`, not dereference.** An unreadable page
returns `EFAULT` instead of killing the process, so the scanner can walk guard
pages and `PROT_NONE` holes safely. It is also a syscall, so an `Interceptor`
on `memcpy`/`read` never sees it.

**The needles are never materialised.** A scanner that decodes `"frida:rpc"`
onto its own stack and then scans its own address space **finds its own
needle**. The first build of this app did exactly that and reported a hit at
`0x6d653fa170` on a clean device. The fix is to compare against the obfuscated
form one byte at a time:

```c
static inline const char* rl_memmem_obf(const char* hay, size_t hn,
                                        const uint8_t* tok, size_t tn) {
    const unsigned char first = tok[0] ^ RL_OBF_KEY;
    …  hay[i + k] != (tok[k] ^ (RL_OBF_KEY + k))  …
}
```

The plaintext never exists in the address space, which also means an analyst
dumping the process mid-scan finds no detection strings.

**Scan order is two-pass.** memfd and `(deleted)` images first (small, highest
value), then everything else anonymous within a 320 MB budget. Without that
ordering the ~200 MB ART heap eats the budget before the scanner reaches the
agent — which is what happened on the first attempt, producing a clean verdict
with the agent 12 regions away. Elapsed with the ordering: **~550 ms**.

## 5. Executable memfd / deleted-file mappings

```
HIT  svc.maps.memfd  /memfd:frida-agent-64.so (deleted) [r-xp] ×7, count=7
```

## Measured

```
=== app05 MapScan | 5 HIT 0 PASS | 545 ms
```

All five. This is the app that makes the point that you cannot hide inside a
process you had to enter.

## Bypass

`frida/agent/05-mapscan.js` demonstrates the **display/gate distinction**
rather than pretending there is a scripting answer.

It replaces the JNI scan function with one that returns a hand-crafted
all-clean report in the native core's wire format:

```js
Interceptor.replace(scan, new NativeCallback(function (envPtr, klass) {
  return Java.vm.getEnv().newStringUtf(fakeReport());
}, 'pointer', ['pointer', 'pointer']));
```

The UI goes green. The flag stays locked — `Java_…_flag` runs the real
detectors and derives the key from the real evidence bitmap; it never calls the
function that was replaced.

The script also prints the gap between what you can see and what the detector
sees:

```
[*] Frida's own Process.enumerateRanges() reports 0 of those 13
    - the rest are cloaked from the API that would show you yourself.
```

Real routes: patch `libmapscan.so` so the probes stop setting their bits (app
05 has no self-integrity check; [app 08](08-integrity.md) and
[app 11](11-fortress.md) do), or derive the key offline with
[`90-flag-oracle.js`](../frida/agent/90-flag-oracle.js).

## What it teaches

Signature detection rots; **shape** detection does not. The agent has to be
mapped executable and it has to carry its own runtime, and neither of those is
negotiable for the attacker. Spend defensive effort there, not on string lists.
