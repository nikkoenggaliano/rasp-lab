# App 19 — Chain

**Package** `id.nikko.rasplab.chain` · **Layer** native, reaction
· **Source** [`lab/app19-chain/`](../lab/app19-chain/)

[App 12](12-tripwire.md) through [App 14](14-slowburn.md) each ship one kill
spelling, which is how a lab should be built. A product does not pick one. This
app is five **in series**, and the series is the whole lesson.

A driver thread walks the stages one at a time. Stage *n+1* only runs because
stage *n* failed to kill the process, which means the driver is still alive to
run it. So while stage 1 works you cannot see stage 2 at all, and the moment you
close stage 1 the app dies anyway a second later, for a reason that looks
identical from outside.

```
1  alarm(1) with SIGALRM at SIG_DFL   the kernel sends it, nothing calls kill
2  libc raise(SIGTERM)                the classic, an Interceptor works
3  tgkill(SIGTERM) by raw svc         same signal, no libc frame
4  libc _exit(0)                      not a signal, your sigaction work is moot
5  exit_group(0) by raw svc           nothing to hook, patch the instruction
```

Armed behind a button. A lab app that kills you for opening it teaches nothing.

## Measured

```
10:17:32.185  stage 1 firing: alarm(1) + SIGALRM at SIG_DFL
10:17:33.587  survived stage 1, moving on
10:17:33.588  stage 2 firing: libc raise(SIGTERM)
10:17:34.989  survived stage 2, moving on
10:17:34.989  stage 3 firing: tgkill(SIGTERM) by raw svc
10:17:36.390  survived stage 3, moving on
10:17:36.390  stage 4 firing: libc _exit(0)
10:17:37.802  survived stage 4, moving on
10:17:37.803  stage 5 firing: exit_group(0) by raw svc
10:17:39.203  survived stage 5, moving on
10:17:39.203  all five fired and the process is still here
```

On a clean device you see the first line and nothing else. The flag only comes
out if the process is alive after all five have fired, so a clean device cannot
win this one.

## The compiler deleted stage 5

The first build shipped a **four** stage chain. clang knows `_exit` is
`noreturn`, proved everything after it dead and removed `svc_exit_group` from
the binary. The disassembly had no `exit_group` anywhere:

```
$ llvm-objdump -d libchain.so | grep -oE 'mov	w8, #0x[0-9a-f]+' | sort -u
mov	w8, #0x23   35  unlinkat      mov	w8, #0x83  131  tgkill
mov	w8, #0x38   56  openat        mov	w8, #0xac  172  getpid
...                                (no 0x5e = 94 exit_group)
```

Routing the call through `static void (* volatile g_exit)(int) = _exit;` put it
back. Worth remembering when a product's last-resort path is missing from the
library you are reading: it may never have been compiled rather than hidden.

## Bypass

[`frida/agent/19-chain.js`](../frida/agent/19-chain.js)

Five different kinds of move, and the script's comments carry the discovery
order rather than only the answer.

```js
Interceptor.replace(alarm, ...)                 // 1
Interceptor.replace(raise, ...)                 // 2
signal(SIGTERM, SIG_IGN)                        // 3  catch the signal, not the call
Interceptor.replace(_exit, ...)                 // 4  dedupe: _Exit == _exit in bionic
Memory.patchCode(thunk, 4, p => p.writeByteArray([0xc0,0x03,0x5f,0xd6]))  // 5  ret
```

Two gotchas worth the lines. `_Exit` and `_exit` resolve to the **same address**
in bionic, so replacing both by name throws `already replaced this function` and
takes the rest of the script with it. And `Memory.scanSync(m.base, m.size, ...)`
walks into the gap the loader leaves between segments and throws an access
violation, so scan `m.enumerateRanges('r-x')` instead.

The pattern is `mov W8, #94`, not `mov X8`:

```
3908: 52800bc8   mov  w8, #0x5e     <- c8 0b 80 52 little-endian
390c: aa1f03e1   mov  x1, xzr        (x2..x5 follow)
3920: d4000001   svc  #0
3924: d65f03c0   ret
```
