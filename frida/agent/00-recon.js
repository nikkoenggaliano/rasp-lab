/*
 * 00-recon.js - the first thing to run against any unknown RASP.
 *
 * Answers, in order: what native code is loaded, which of it is NOT backed by
 * a file (i.e. is me), what threads exist, what the app exports across JNI,
 * and which of the usual anti-frida files the app can see.
 *
 *   frida -U -f <pkg> -l lib/rasplab.js -l 00-recon.js
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';
setTimeout(function () {
  L.log('=== modules that are not system libraries ===');
  Process.enumerateModules()
    .filter((m) => m.path.indexOf('/apex/') !== 0 && m.path.indexOf('/system/') !== 0)
    .forEach((m) => console.log('    ' + m.base + ' ' + ('' + m.size).padStart(9) + '  ' + m.path));

  L.log('=== executable ranges with no file behind them (this is where I live) ===');
  L.suspiciousRanges().forEach((r) =>
    console.log('    ' + r.base + ' ' + ('' + r.size).padStart(9) + '  ' +
                (r.file ? r.file.path : '<anon>')));

  L.log('=== threads as the kernel sees them ===');
  L.procTasks().forEach((t) => console.log('    ' + t.tid.padStart(7) + '  ' + t.comm));

  L.log('=== exports of every non-system module (JNI entry points) ===');
  Process.enumerateModules()
    .filter((m) => m.path.indexOf('/data/app/') === 0)
    .forEach((m) => {
      const ex = m.enumerateExports();
      console.log('    ' + m.name + ': ' + ex.length + ' exports');
      ex.slice(0, 24).forEach((e) => console.log('        ' + e.address + ' ' + e.name));
      if (ex.length === 0)
        L.warn('      no exports at all -> methods are bound with RegisterNatives, ' +
               'read ArtMethod+0x10 to find them');
    });

  L.log('=== can the app see the usual artefacts? ===');
  ['/data/local/tmp/frida-server', '/data/local/tmp/re.frida.server',
   '/proc/self/maps', '/proc/net/tcp', '/proc/net/unix', '/proc/self/fd'].forEach((p) => {
    let v;
    try { v = File.readAllBytes(p).byteLength + ' bytes'; } catch (e) { v = 'DENIED'; }
    console.log('    ' + p.padEnd(34) + ' ' + v);
  });

  Java.perform(function () {
    L.log('=== loaded classes that look like the app\'s own ===');
    Java.enumerateLoadedClassesSync()
      .filter((c) => c.indexOf('id.nikko.rasplab') === 0)
      .slice(0, 40)
      .forEach((c) => console.log('    ' + c));
  });
}, 1200);
