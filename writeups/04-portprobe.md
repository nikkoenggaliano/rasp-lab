# App 04 — PortProbe

**Package** `id.nikko.rasplab.portprobe` · **Layer** native · sockets
· **Source** [`lab/app04-portprobe/`](../lab/app04-portprobe/)

One question, asked six ways: *can we find the frida control channel on the
network layer?* The six answers are five generations of the same idea plus one
that Android has quietly broken, and watching which survive is the fastest way
to understand why "check port 27042" is not a strategy.

## Generation 1 — is 27042 open

```c
int fd = rl_tcp_connect_local(27042, 150);
```

One line to write, one line to defeat: `frida-server -l 127.0.0.1:1337`. It
also has no specificity at all — any service could own that port.

```
HIT  svc.port.default  open=[27042] - but ANY service could own this port
```

## Generation 2 — the D-Bus handshake, and how it rotted

Every anti-frida article published before 2025 recommends this:

```c
send(fd, "\0AUTH\r\n", 7);      /* frida-server answers "REJECTED ..." */
```

It has not worked since frida 17. Measured against frida-server 17.15.0, five
different SASL openers all time out:

```
nul+AUTH               -> ERR timed out
nul only               -> ERR timed out
nul+AUTH ANONYMOUS     -> ERR timed out
AUTH no nul            -> ERR timed out
nul+AUTH EXTERNAL      -> ERR timed out
```

The app keeps this probe, non-gating, labelled, so the failure is visible:

```
PASS  svc.port.dbus  no SASL responder on 27042-27045
                     (expected: frida 17 dropped raw D-Bus)
```

A detection that silently stopped working is worse than no detection, because
it still shows green on the dashboard.

## Generation 3 — the protocol fingerprint that replaced it

frida-server 17 speaks **HTTP** on its control port, and upgrades `/ws` to a
WebSocket:

```
GET /ws HTTP/1.1                 ->  HTTP/1.1 101 Switching Protocols
Upgrade: websocket                   Date: …
Connection: Upgrade                  Upgrade: websocket
Sec-WebSocket-Key: AAAA…             Connection: Upgrade
Sec-WebSocket-Version: 13            Sec-WebSocket-Accept: ICX+Yqv66kxgM0FcWaLWlFLwTAI=

GET / HTTP/1.1                   ->  HTTP/1.1 404 Not Found
                                     Date: …
                                     Content-Length: 0
```

Two signals, in order of strength:

- **101 on `/ws` with a `Sec-WebSocket-Accept` header** — conclusive. It
  identifies frida-server *by protocol*, so renaming the binary, renaming every
  string inside it, and moving the port all fail to help.
- **a bare 404 with `Content-Length: 0` and no `Server:` header** — narrow
  enough to be worth reporting on its own.

```
HIT  svc.port.fp  port 27042: 101 Switching Protocols on /ws (frida-server confirmed)
```

## The one Android broke

On Android 10+ an untrusted_app **cannot open `/proc/net/tcp` at all**. This is
worth stating precisely, because the usual phrasing ("it is per-UID filtered")
describes Android 9 and is no longer true — SELinux denies the open outright.
Measured from inside an app on Android 15:

```
openat("/proc/net/tcp")  -> EPERM          (the same call from uid shell works)
openat("/proc/net/unix") -> EPERM
```

So the probe reports nothing, and it would report nothing even if frida-server
were listening on the default port:

```
PASS  svc.net.listen  visible listeners=0 in-range=[]
                      - /proc/net/tcp is EPERM for an untrusted_app on Android 10+,
                        so this probe can never see anything
```

The same applies to `/proc/net/unix`, so the abstract-socket technique (looking
for `linjector`, `re.frida`) needs a privileged helper:

```
INFO  svc.net.unix  /proc/net/unix not readable by an app uid on this Android build
```

Both probes are kept because both appear in shipping RASP products, where they
quietly do nothing.

## Generation 4 — the expensive one

Since `/proc/net/tcp` is useless to an app, the only way to find
`frida-server -l 127.0.0.1:1337` is to knock on every door:

```c
for (uint32_t port = 1024; port <= 65535; port++) {
    int fd = rl_tcp_connect_local((uint16_t)port, 60);
    if (fd < 0) continue;              /* ECONNREFUSED is immediate on loopback */
    rl_close(fd);
    if (rl_frida_http_probe(port, reply, sizeof reply) == 2) { /* confirmed */ }
}
```

A refused loopback connect costs ~10 µs, so 64512 ports is about a second on a
background thread, and every port that *accepts* then gets the protocol
fingerprint — so the false-positive rate is zero. The app does not report "a
port is open", it reports "something on this port answered `/ws` with 101".

Measured, with frida moved off the default port:

```
HIT  svc.port.sweep  swept 64512 ports, open=1 | port 1337:
                     101 Switching Protocols on /ws (frida-server confirmed)
```

Elapsed: **13 ms**, because the scan starts at 1024 and 1337 is 313 ports in.
On the default port it is similarly quick. A full sweep with nothing listening
is ~2 s.

## Everything here is a raw syscall

```c
static inline int rl_socket(int d, int t, int p) { return (int)rl_sys3(RL_NR_socket, d, t, p); }
static inline int rl_connect(int fd, const void* sa, unsigned len) { return (int)rl_sys3(RL_NR_connect, fd, sa, len); }
```

which is the point of `frida/agent/04-portprobe.js`: it installs the reflexive
`Interceptor.attach(connect)` hook, counts how often it fires, and prints the
zero.

```
[*] libc connect() was called 0 times by this app.
[-] Zero. The detector never goes through libc - it issues svc #0 itself.
[*]   -> 9 svc #0 instructions in libportprobe.so
```

Verify it yourself on any target:

```js
const m = Process.getModuleByName('libportprobe.so');
Memory.scanSync(m.base, m.size, 'd4 00 00 01').length   // svc #0 opcodes
```

## Bypass

Nothing from inside the process. The working answers are all host-side:

1. **`frida-gadget` instead of `frida-server`** — no listening socket exists,
   so there is nothing to find. This defeats all six probes.
2. **bind to a unix socket** — `frida-server -l unix:/data/local/tmp/f.sock`
   leaves nothing on TCP; `/proc/net/unix` is unreadable to the app anyway.
3. moving the port defeats generations 1–3 and **not** generation 4.

## What it teaches

Port checks are the cheapest detection and the first to rot. The durable part
is not the port number, it is the **protocol fingerprint** — and the only
robust answer to a protocol fingerprint is not to speak the protocol.
