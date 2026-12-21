# App 13 — Deadman

**Package** `id.nikko.rasplab.deadman` · **Layer** native · out-of-process response
· **Source** [`lab/app13-deadman/`](../lab/app13-deadman/)

Every response in [app 12](12-tripwire.md) runs inside the process under
attack, so every one of them is reachable given time. This app does not
respond at all. It **proves it is clean**, continuously, to an executioner
that lives somewhere the agent is not.

## The contract

```
:reaper                                  :main
  posts nonce N  ──────────────────────▶  reads N
                                          answer = SHA256(secret ‖ N ‖ LE64(gate))
  verifies  ◀────────────────────────────  writes answer
  …and only ever accepts the answer for gate == 0
```

Four different failures look identical to the reaper, and all four end the
same way:

| what happened | how it looks |
|---|---|
| a detector fired | nonce fresh, **mac wrong** → `gate != 0` |
| the process was frozen to inspect it | no fresh beat |
| the beating thread was suspended | no fresh beat |
| someone hooked `beat` to lie | mac wrong, unless they also have the secret |

After four missed ticks (~2.8 s):

```c
rl_sys2(RL_NR_kill, targetPid, 9 /*SIGKILL*/);
```

**SIGKILL from another pid cannot be caught, blocked or ignored.** There is no
handler to install, no libc entry point to hook, and no instruction in `:main`
to patch. This is categorically different from everything in app 12.

## It is mutual

Killing the executioner first does not buy a free run: `:main` probes the
reaper's liveness and leaves if it is gone.

```c
long rc = rl_sys2(RL_NR_kill, reaperPid, 0);   /* signal 0 = existence probe */
```

`kill(pid, 0)` sends nothing — it asks the kernel "does this process exist and
may I signal it". That detail is load-bearing: **hidepid stops an app uid from
reading `/proc/<other>/cmdline`, even for its own sibling process**, so the
obvious procfs check reports the reaper dead while it is happily running. The
first version of this app used procfs and killed itself about eight seconds
after launch, every launch.

## Two calibration bugs worth copying

Both were false positives that executed a healthy app, which is the failure
mode that gets a kill switch disabled in production.

**1. The nonce race.** The reaper rotated its nonce every tick and only
accepted the current one. The two processes are not synchronised, so `:main`
was legitimately still answering the previous challenge when a tick landed.
Fix: accept the current **or** the previous nonce. One tick of slack, not two.

**2. The heartbeat was too expensive.** The first version ran the full detector
suite on every beat — including the 1.4 s memory-signature sweep — against a
0.7 s tick. It could not answer in time and the reaper killed it every few
seconds. Fix is the one a real product uses: two cadences.

```c
// CHEAP (~1ms) every beat:  maps shape, thread allowlist, own .text
// FULL  (~1.4s) on the UI cadence: + signature sweep, port fingerprint, divergence
g_latched_gate |= rep->gate;      // slow findings poison every later beat
```

Latching matters — without it a slow detector's finding would evaporate before
the next heartbeat.

## Measured

Clean device, 16 s:

```
alive after 16s: [20483]
reaper :: beat ok (gate=0 proven) misses=0 | nonce=0x4a1e51927dcdf513
PASS  dm.beat  beating · 44 answers sent · last proved gate=0x0000000000000000
```

Press **STOP the heartbeat**:

```
pid before: 20605        pid after: []
REACTION vector=kill(main, SIGKILL) from :reaper trigger=heartbeat-lost
```

Start frida-server and launch the app — no script, no attach, just the daemon
listening on 27042:

```
reaper :: BAD BEAT misses=4/4 (nonce fresh, mac wrong -> gate != 0) -> SIGKILL SENT
REACTION vector=kill(main, SIGKILL) from :reaper trigger=gate!=0 target_pid=21736
ActivityManager: Process id.nikko.rasplab.deadman (pid 21736) has died
```

The app never gets as far as showing a report. Note the reaper can tell the two
cases apart — `gate != 0` versus `heartbeat-lost` — which is more operational
signal than most products collect.

## Bypass

`frida/agent/13-deadman.js`, and it is the interesting one.

You cannot hook the response. You can, however, **forge the proof** — because
the secret is a 16-byte constant compiled into a library you are holding:

```c
static const uint8_t kBeatSecret[16] = { 0x9f,0x2c,0x41,0xd8, … };
```

The script finds it in `.rodata`, reads `dm.nonce`, computes
`SHA256(secret ‖ nonce ‖ LE64(0))` itself, and writes `dm.beat` on a faster
timer than the app. From then on the reaper is satisfied no matter what the
real gate says, and you can instrument freely.

That is the lesson, and it generalises well beyond this lab: **a shared secret
shipped in the binary is not a secret**. The architecture is sound — an
out-of-process executioner really is unhookable — and the key management
undoes it. A real implementation derives the heartbeat key per launch and
passes it over a socketpair the attacker cannot read, or better, anchors it in
the TEE.

## What it teaches

For the defender: move the response out of the process under attack. It is the
single biggest structural upgrade available, and it costs one `<service
android:process=":x">`. Then do not undermine it with a static secret.

For the attacker: when the response is unhookable, stop attacking the response
and attack the thing it trusts.
