# App 20 — Oracle

**Package** `id.nikko.rasplab.oracle` · **Layer** telemetry
· **Source** [`lab/app20-oracle/`](../lab/app20-oracle/)

Every RASP product worth money has telemetry, because a vendor that cannot say
**why** an install was blocked cannot support it. That telemetry is written by
the product, into the app's own data directory, in a format the vendor designed
to be read.

Which means the thing you spent two days trying to reverse has been writing its
answers down the whole time, one labelled line per launch. No hook, no agent,
no bridge. The only cost is noticing.

## Three properties, copied from the real shape

**Labelled.** Not a hash, not an opaque code. `KEY$%^VALUE` joined by `|*|`,
because a support engineer has to read it aloud on a phone call.

**First failure only.** The product stops at the first check that trips, so one
launch teaches you exactly one thing, and the **order** of the checks falls out
of repeated launches for free.

**Timed from its own init**, not from process start. That number says where in
its own startup the check sits, which is worth more than the verdict.

## Measured, three launches

```
$ ./tools/frida-run.sh id.nikko.rasplab.oracle 13 frida/scripts/20-oracle.js   # 1
$ adb shell su -c cat .../files/.reports/latest.txt
  VERDICT BLOCKED · CHECKS_RUN 1 · FIRST_FAILED_CHECK MEMORY_ANON_EXEC · MS_FROM_OUR_INIT 3

$ ... # 2
  [*] closing everything named so far: MEMORY_ANON_EXEC
  VERDICT BLOCKED · CHECKS_RUN 3 · FIRST_FAILED_CHECK THREAD_NAME_KNOWN · MS_FROM_OUR_INIT 2

$ ... # 3
  [*] closing everything named so far: MEMORY_ANON_EXEC, THREAD_NAME_KNOWN
  VERDICT ALLOWED · CHECKS_RUN 3
```

Launch two tells you the middle check (`DEBUGGER_ATTACHED`) passed, so the order
is now known without reading a single instruction.

`THREAD_NAME_KNOWN` is deliberately **last** in the list. An agent that renames
its threads and nothing else never learns the check exists, because the one in
front of it trips first every time and the report only ever names that one.

## Bypass

[`frida/agent/20-oracle.js`](../frida/agent/20-oracle.js)

The first half hooks **nothing**. It reads `files/.reports/latest.txt`. frida 17
has no `Dir`, and a product keeps a rolling copy at a fixed name anyway because
support asks for "the last one".

The second half closes only what the file named, on purpose. Closing everything
you can think of at once gets you to ALLOWED faster and teaches you nothing
about the ordering, and the ordering is what you are buying with these launches.

The trap, which is real: **the fixes do not persist.** The process starts clean
every launch, so closing only the newest name lets the previous one trip again
and the report names the same check twice in a row. It reads exactly like your
work came undone. It did, you just did not write it down. The agent keeps a
`.seen` list and carries every earlier name forward.

## Reading it yourself

```bash
# release build, so run-as is refused and root is the route
adb shell "su -c 'cat /data/data/id.nikko.rasplab.oracle/files/.reports/latest.txt'"
```

On a debuggable build `run-as` works and no root is needed at all.
