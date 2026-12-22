#!/usr/bin/env python3
"""Spawn a lab app with frida already inside (the hard case for a detector)
and dump its headless report."""
import frida, subprocess, sys, time

pkg = sys.argv[1]
script_src = sys.argv[2] if len(sys.argv) > 2 else None
wait = float(sys.argv[3]) if len(sys.argv) > 3 else 9.0

subprocess.run(["adb", "logcat", "-c"], capture_output=True)
subprocess.run(["adb", "shell", "am", "force-stop", pkg], capture_output=True)

dev = frida.get_usb_device(timeout=10)
pid = dev.spawn([pkg])
session = dev.attach(pid)
if script_src:
    with open(script_src) as f:
        s = session.create_script(f.read())
    s.on("message", lambda m, d: print("  [script]", m.get("payload", m)))
    s.load()
dev.resume(pid)
time.sleep(wait)

out = subprocess.run(["adb", "logcat", "-d", "-s", "RASPLAB"], capture_output=True, text=True).stdout
for line in out.splitlines():
    if "RASPLAB" in line and "beginning of" not in line:
        print(line.split("RASPLAB", 1)[1].lstrip(": "))
try:
    session.detach()
except Exception:
    pass
