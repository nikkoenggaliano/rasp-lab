/*
 * 04-portprobe.js - APP 04 (PortProbe).
 *
 * The instructive part of this one is what does NOT work.
 *
 * The reflex is Interceptor.attach(Module.getExportByName(null, 'connect'))
 * and return -1 for port 27042. Try it: the app does not care. Every socket
 * call in app 04 is
 *
 *     mov x8, #198 ; svc #0        // socket
 *     mov x8, #203 ; svc #0        // connect
 *
 * inside libportprobe.so. libc's connect() is never called, so hooking it
 * hooks nothing. This script proves that by installing the hook, counting how
 * often it fires, and showing you the zero.
 *
 * What actually works, in increasing order of effort:
 *   1. kill frida-server and use frida-gadget (no listening socket exists)
 *   2. bind frida-server to a unix socket only:  frida-server -l unix:/data/local/tmp/f.sock
 *   3. patch the probe inside libportprobe.so   (see 08-integrity.js technique)
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

let libcConnectHits = 0;

// Frida 17: use findGlobalExportByName, not findExportByName(null, ...)
const connect = Module.findGlobalExportByName('connect');
if (connect) {
  Interceptor.attach(connect, {
    onEnter(args) {
      libcConnectHits++;
      const sa = args[1];
      const family = sa.readU16();
      if (family === 2) {  // AF_INET
        const port = ((sa.add(2).readU8() << 8) | sa.add(3).readU8());
        if (port >= 27000 && port <= 27100) {
          L.ok('libc connect() to ' + port + ' -> forcing ECONNREFUSED');
          this.block = true;
        }
      }
    },
    onLeave(retval) { if (this.block) retval.replace(-1); },
  });
  L.ok('hooked libc connect() at ' + connect);
}

setTimeout(function () {
  L.log('libc connect() was called ' + libcConnectHits + ' times by this app.');

  /* This used to be gated on libcConnectHits === 0, which never happens - the
   * app does reach libc a couple of times through unrelated code - so the one
   * piece of evidence worth printing never printed. Always print it, and let
   * the ratio make the point instead of the absolute. */
  L.log('Confirm it yourself:');
  L.log("  const m = Process.getModuleByName('libportprobe.so');");
  /* svc #0 is 0xD4000001, and aarch64 is little-endian, so the bytes in
   * memory read 01 00 00 d4. Scanning for 'd4 00 00 01' finds nothing and
   * the check then reports the opposite of the truth. */
  L.log("  Memory.scanSync(m.base, m.size, '01 00 00 d4').length  // svc #0 opcodes");
  const m = Process.findModuleByName('libportprobe.so');
  if (m) {
    /* Scanning [base, base+size) walks straight into a gap the module maps but
     * does not make readable, and frida answers with an access violation that
     * kills the callback. Enumerate the executable ranges and scan those. */
    let svc = 0;
    m.enumerateRanges('r-x').forEach(function (r) {
      try { svc += Memory.scanSync(r.base, r.size, '01 00 00 d4').length; } catch (e) {}
    });
    L.bad('  -> ' + svc + ' svc #0 instructions in libportprobe.so, against ' +
          libcConnectHits + ' libc connect() calls. The sweep is not going through libc.');
  }
  L.log('Host-side fixes that DO work:');
  L.log('  adb shell su -c "pkill frida-server"      # then use the gadget');
  L.log('  frida-server -l unix:/data/local/tmp/f.sock  # no TCP listener at all');
}, 4000);
