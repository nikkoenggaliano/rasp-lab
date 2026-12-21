#!/usr/bin/env python3
"""frida-spawn.py [--attach] <pkg> <seconds> [bundled-script.js ...]

Run a lab app with frida inside it and print the agent output plus the app's
own headless detector report.

Default is SPAWN gating: the agent is loaded before the app's first instruction
runs, which is the only way to hook anything that happens in .init_array or
Application.onCreate. `--attach` launches normally and attaches afterwards, so
you can see the difference the two make to app 06, 09 and 11.

Two environment notes that cost real time to find:

  1. Since frida 17 the JS runtime no longer bundles the Java bridge. A script
     that touches the global `Java` must be built with frida-compile
     (tools/build-agents.sh), or it dies with
     "ReferenceError: 'Java' is not defined" under the Python bindings.

  2. If the device has booted but nobody has unlocked it yet, credential
     encrypted storage is still sealed. `am start` then answers
     "Activity class ... does not exist" and frida answers "unable to find a
     front-door activity" - for EVERY third-party app. It looks exactly like
     anti-tamper interference and is just Direct Boot. Unlock the phone.
"""
import frida, subprocess, sys, time

argv = sys.argv[1:]
attach_mode = False
if argv and argv[0] == "--attach":
    attach_mode = True
    argv = argv[1:]

pkg, wait, scripts = argv[0], float(argv[1]), argv[2:]
ACTIVITY = pkg + "/.MainActivity"


def sh(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout


def pid_of(name, tries=50):
    for _ in range(tries):
        out = sh("adb", "shell", "pidof", name).strip()
        if out:
            return int(out.split()[0])
        time.sleep(0.1)
    return None


sh("adb", "logcat", "-c")
sh("adb", "shell", "am", "force-stop", pkg)

dev = frida.get_usb_device(timeout=10)
if attach_mode:
    sh("adb", "shell", "am", "start", "-n", ACTIVITY)
    pid = pid_of(pkg)
    if pid is None:
        print("could not find the app process - is the phone unlocked?")
        sys.exit(1)
    session = dev.attach(pid)
    mode = "ATTACH (app already running)"
else:
    try:
        pid = dev.spawn([pkg])
    except frida.InvalidArgumentError as e:
        print("spawn failed (%s). Is the phone unlocked? Falling back to attach." % e)
        sh("adb", "shell", "am", "start", "-n", ACTIVITY)
        pid = pid_of(pkg)
        if pid is None:
            sys.exit(1)
        session = dev.attach(pid)
        mode = "ATTACH (spawn unavailable)"
    else:
        session = dev.attach(pid)
        mode = "SPAWN (agent loaded before the first instruction)"

print("---------------- %s, pid %d ----------------" % (mode, pid))
loaded = []
for path in scripts:
    s = session.create_script(open(path).read())
    s.on("message", lambda m, d: print("  " + str(
        m.get("payload") if m["type"] in ("send", "log")
        else "[error] " + str(m.get("description") or m))))
    s.set_log_handler(lambda level, text: print("  " + text))
    s.load()
    loaded.append(s)

if not attach_mode and mode.startswith("SPAWN"):
    dev.resume(pid)

time.sleep(2.0)
# make the app run its detectors again now that the agent is in place
sh("adb", "shell", "am", "start", "-n", ACTIVITY, "--ez", "autoflag", "true")
time.sleep(wait)

print("---------------- app report ------------------")
for line in sh("adb", "logcat", "-d", "-s", "RASPLAB").splitlines():
    if "RASPLAB" in line and "beginning of" not in line:
        print(line.split("RASPLAB", 1)[1].lstrip(": "))

for s in loaded:
    try: s.unload()
    except Exception: pass
try: session.detach()
except Exception: pass
