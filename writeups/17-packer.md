# App 17 — Packer

**Package** `id.nikko.rasplab.packer` · **Layer** packed native + own classloader
· **Source** [`lab/app17-packer/`](../lab/app17-packer/)

[App 07](07-svcguard.md) compares memory against disk and reads a difference as
evidence. [App 05](05-mapscan.md) counts private anonymous executable mappings
and reads a non-zero count as evidence. Against a packed target both of those
readings arrive **upside down**, and this app is the smallest thing that makes
that concrete.

## Three properties, all deliberate

**The module's body is ciphertext on disk.** Twelve bytes in `.rodata`,
decrypted at load into a private anonymous `r-x` page.

```c
// plaintext (never present in the file):  mov x8,#172 ; svc #0 ; ret
static const uint8_t kBody[12] = { 0xd2,0x4e,0xdc,0x8f,0x5f,0x5f,
                                   0x60,0xb5,0xa2,0x60,0x3b,0xb3 };
static volatile uint8_t kKey = 0x5A;
```

`kKey` is `volatile` because the **first build of this module shipped the
plaintext**. At `-Os` clang folded the whole XOR at compile time and stored
`88 15 80 d2 01 00 00 d4` in `.rodata` at file offset `0x680`, so the module was
packed in name only. Verified with `llvm-objdump` (`ldr d0, [x8, #0x680]`) and
`xxd`. After the fix the plaintext is not in the file anywhere, and the
ciphertext is split as an 8-byte chunk at `0x650` plus a widened 4-byte tail at
`0x668`, because clang vectorises the blob.

**The payload is a dex outside the APK.** Unsealed every launch into
`files/payload_lib/<16-HEX>.dex`, loaded through a `DexClassLoader` the app
builds itself. `optimizedDirectory` must be `null` on Android 8+, the file must
be read-only or ART refuses it (`Writable dex file ... is not allowed`), and the
0400 file must be unlinked before the next launch can rewrite it.

**Decryption is NOT coupled to the verdict.** The payload key derives from a
constant, never from the gate. That is the row [App 10](10-dexcrypt.md) does not
cover, and it is the row a shipping product actually had.

## Measured

Clean device, then the same app with `17-packer.js` inside.

```
INFO pack.base       body at 0x7c552f5000, libpacker.so maps 0x7998b6d000-0x7998b7a000
                     | module-range test says NOT OURS, and it is wrong
INFO pack.diskdiff   compared 12B, differing 12 | file 0xd24edc8f vs running 0x881580d2
HIT  pack.anonexec   foreign=14 bytes=360448 | subtracted jit=0 self=1
HIT  pack.dupmap     segments=4 clusters=2 loader@0x7998b6d000 second@0x7c537e8000
INFO pack.loader     app's own loader -> ClassNotFoundException
                     | the loader this app created -> RESOLVES
INFO pack.coupling   gate=0x3 | payload key derives from a CONSTANT
FLAG app17 :: RASPLAB{app17_the_payload_was_on_disk_all_along}  [gate=0x3]
```

Two detectors firing and the flag still comes out. That is the point.

## pack.dupmap, which was not planned

It fell out of fixing `rl_module_range`. With frida in the process the **same
library appears a second time**, mapped `r--p` at offset 0 from the same inode,
far from where the loader put it:

```
7998b66000-7998b6a000 r-xp 00000000 fe:34 66931  .../lib/arm64/libpacker.so
7998b6d000-7998b6e000 r--p 00003000 fe:34 66931  .../lib/arm64/libpacker.so
7998b71000-7998b72000 rw-p 00003000 fe:34 66931  .../lib/arm64/libpacker.so
7c53597000-7c5359c000 r--p 00000000 fe:34 66931  .../lib/arm64/libpacker.so   <-- frida
```

Two clusters of one inode is a free presence check, no string to match and
nothing to keep updated. It also breaks any naive `min(start)..max(end)` module
helper, which is how it was found. `rl_module_range` now keeps the first
contiguous run only.

Note the timing: `pack.dupmap` is **clean on the first scan and HIT on the
second**, because the second mapping only appears once the agent does its work.

## Bypass

[`frida/agent/17-packer.js`](../frida/agent/17-packer.js)

`Java.use()` on the hidden class throws `ClassNotFoundException` on a class
that is demonstrably loaded. One line fixes it:

```js
const F = Java.ClassFactory.get(packerLoader);
const Vault = F.use('id.nikko.rasplab.hidden.Vault');
```

`pack.anonexec` cannot be satisfied from inside the process, same as App 05.
