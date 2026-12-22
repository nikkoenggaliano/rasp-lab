/*
 * 91-prologue.js - what a hook physically does to the first 16 bytes.
 */
import L from './lib/rasplab.js';

function dump(p, n) {
  let out = [];
  for (let i = 0; i < n; i++) out.push(('0' + p.add(i).readU8().toString(16)).slice(-2));
  return out.join(' ');
}

setTimeout(function () {
  const openat = Module.findGlobalExportByName('openat');
  L.log('libc openat at ' + openat);
  L.log('before Interceptor.attach  ' + dump(openat, 16));

  Interceptor.attach(openat, { onEnter() {} });
  /* Interceptor batches its patches and commits them at the end of the tick,
   * so reading the bytes right here still shows you the clean prologue. */
  Interceptor.flush();

  L.bad('after  Interceptor.attach  ' + dump(openat, 16));
  L.warn('that is the trampoline. An integrity probe diffs these 16 bytes');
  L.warn('against the same offset in the on-disk ELF and the delta is the hook.');
}, 2000);
