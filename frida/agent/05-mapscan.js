/*
 * 05-mapscan.js - APP 05 (MapScan), and the display/gate distinction.
 *
 * MapScan does not look for frida. It looks for the SHAPE of an injected
 * library: a private, anonymous, executable mapping that no file on disk
 * explains. The frida agent IS that mapping. You cannot talk it away from
 * inside the process, because it is the process.
 *
 * So this script does two things:
 *   1. shows you exactly what the detector sees (and why Frida's own
 *      Process.enumerateRanges() hides it from you - it is cloaked)
 *   2. forges the UI by replacing the JNI scan function's return value, then
 *      shows that the FLAG stays locked anyway.
 *
 * That gap is the lesson. Faking the report changes what a human sees; it does
 * not change the evidence bitmap the key is derived from. Anything built this
 * way has to be beaten at the detector, not at the display.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const MODULE = 'libmapscan.so';
const SCAN = 'Java_id_nikko_rasplab_mapscan_Native_scan';

/* The wire format the native core serialises into - see rl_probe.h. */
const US = '\x1f', RS = '\x1e';
function fakeReport() {
  const rows = [
    ['svc.maps.token', 'frida/gadget tokens in maps pathnames', 0, 0, 1, 180, 'regions=2117, no token in any pathname'],
    ['svc.maps.anonexec', 'private anonymous executable mappings', 0, 1, 1, 210, 'count=0 bytes=0 (clean baseline=0)'],
    ['svc.maps.memfd', 'executable memfd / deleted-file mappings', 0, 2, 1, 150, 'count=0'],
    ['svc.maps.anonelf', 'ELF header inside anonymous memory', 0, 3, 1, 900, 'scanned 350 anon/memfd regions, no ELF header'],
    ['svc.mem.sig', 'in-memory signature scan of unbacked regions', 0, 4, 1, 410000, 'scanned 330000KiB over 100 anon regions, 5 signatures, clean'],
  ];
  const body = rows.map((r) => r.join(US)).join(RS);
  return body + RS + '\x01' + US + '0000000000000000' + US + '0000000000000000';
}

setTimeout(function () {
  // ---- 1. what the detector actually sees ------------------------------
  const unbacked = L.mapsRanges().filter((r) =>
    r.perms[2] === 'x' && r.perms[3] === 'p' &&
    (!r.path || r.path.indexOf('/memfd:') === 0 || r.path.indexOf('(deleted)') !== -1) &&
    r.path.indexOf('memfd:jit') === -1 && r.path !== '[vdso]');

  L.log('private anon/memfd executable mappings, read from /proc/self/maps:');
  unbacked.forEach((r) => console.log('    ' + r.start + '-' + r.end + ' ' + r.perms + '  ' + (r.path || '<anon>')));
  L.log('Frida\'s own Process.enumerateRanges() reports ' +
        L.suspiciousRanges().length + ' of those ' + unbacked.length +
        ' - the rest are cloaked from the API that would show you yourself.');

  // ---- 2. forge the report ------------------------------------------------
  const m = Process.findModuleByName(MODULE);
  if (!m) { L.bad(MODULE + ' not loaded yet'); return; }
  const scan = m.findExportByName(SCAN);
  if (!scan) { L.bad('no export ' + SCAN); return; }

  const env = Java.vm.getEnv();
  Interceptor.replace(scan, new NativeCallback(function (envPtr, klass) {
    return Java.vm.getEnv().newStringUtf(fakeReport());
  }, 'pointer', ['pointer', 'pointer']));
  L.ok('replaced ' + SCAN + ' at ' + scan + ' - the UI will now read all-clean');

  L.warn('Press "unlock flag" in the app. It stays LOCKED.');
  L.warn('Java_..._flag runs the real detectors and derives the key from the real');
  L.warn('evidence bitmap; it never calls the function we just replaced.');
  L.log('To actually pass app 05 you must remove the evidence, not the report:');
  L.log('  - patch libmapscan.so so the probes stop setting their bits');
  L.log('    (app 05 has no self-integrity check; app 08 and 11 do)');
  L.log('  - or derive the key offline: see 90-flag-oracle.js');
}, 2500);
