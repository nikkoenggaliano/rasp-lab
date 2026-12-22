/*
 * 08-integrity.js - APP 08 (Integrity). Hook, get caught, then hook better.
 *
 * Integrity walks the dynamic symbol table of libc/libart/its own library and
 * diffs the first 16 bytes of every exported function against the same bytes
 * in the ELF on disk. Interceptor.attach writes a trampoline into exactly that
 * window, so ANY hook on an exported libc function lights it up - and the
 * probe even classifies the patch shape for you.
 *
 * Three ways past it, cheapest first:
 *
 *   1. DON'T HOOK EXPORTS. The probe only looks at STT_FUNC symbols in
 *      .dynsym. Hook an internal static function, or a call site, or use
 *      Stalker, and there is nothing in the window to find. This is the
 *      honest answer and the one real RASP forces on you.
 *
 *   2. HOOK, THEN LIE ABOUT THE DISK. The probe reads the on-disk bytes with
 *      raw svc, so you cannot intercept the read. But it reads the path out of
 *      /proc/self/maps... also via svc. Dead end, by design.
 *
 *   3. HOOK, THEN UNHOOK AROUND THE CHECK. Attach to the JNI scan entry point,
 *      revert your own hooks on the way in, re-apply them on the way out. The
 *      app sees pristine prologues; you keep your hooks the rest of the time.
 *      Implemented below.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const MODULE = 'libintegrity.so';
const SCAN = 'Java_id_nikko_rasplab_integrity_Native_scan';
const FLAG = 'Java_id_nikko_rasplab_integrity_Native_flag';

/* A hook that WILL be caught, so there is something to hide. */
let openatListener = null;
function installNoisyHook() {
  const openat = Module.findGlobalExportByName('openat');
  openatListener = Interceptor.attach(openat, { onEnter() {} });
  L.ok('installed a trampoline on libc openat - app 08 will see it');
}

function withHooksRemoved(fn) {
  if (openatListener) { openatListener.detach(); Interceptor.flush(); }
  try { return fn(); } finally {
    if (openatListener) { installNoisyHook(); Interceptor.flush(); }
  }
}

setTimeout(function () {
  installNoisyHook();
  Interceptor.flush();

  const m = Process.findModuleByName(MODULE);
  if (!m) { L.bad(MODULE + ' not loaded'); return; }

  [SCAN, FLAG].forEach(function (name) {
    const addr = m.findExportByName(name);
    if (!addr) { L.bad('no export ' + name); return; }
    Interceptor.attach(addr, {
      onEnter() {
        if (openatListener) { openatListener.detach(); openatListener = null; Interceptor.flush(); }
        L.ok(name + ': hooks removed for the duration of the check');
      },
      onLeave() {
        installNoisyHook();
        Interceptor.flush();
        L.ok(name + ': hooks restored');
      },
    });
  });
  L.ok('unhook-around-the-check armed on scan() and flag()');
  L.log('Note what this does NOT solve: Interceptor.attach on the scan entry');
  L.log('point is itself a patched prologue, in libintegrity.so, which');
  L.log('int.self.text and int.self.seg are watching. Against app 11 you need');
  L.log('to hook something that is not an export of the module doing the check.');
}, 1500);
