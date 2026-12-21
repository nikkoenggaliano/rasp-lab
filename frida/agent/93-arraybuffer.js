/*
 * 93-arraybuffer.js - the silent failure that cost me a debugging session.
 *
 * In frida 17 File.readAllBytes() returns an ArrayBuffer. An ArrayBuffer has
 * .byteLength, NOT .length, so `.length` evaluates to undefined and the probe
 * prints "undefined bytes" for a file it read perfectly well. It looks exactly
 * like a denied read, and nothing throws.
 */
import L from './lib/rasplab.js';

const PATHS = ['/data/local/tmp/frida-server', '/proc/self/maps',
               '/proc/net/tcp', '/proc/self/fd'];

setTimeout(function () {
  L.log('path'.padEnd(32) + '.length (the bug)'.padEnd(20) + '.byteLength (right)');
  PATHS.forEach(function (p) {
    let bad, good;
    try {
      const buf = File.readAllBytes(p);
      bad  = buf.length + ' bytes';
      good = buf.byteLength + ' bytes';
    } catch (e) { bad = good = 'DENIED'; }
    L.log(p.padEnd(32) + String(bad).padEnd(20) + good);
  });
  L.warn('every readable file read "undefined bytes" and nothing threw.');
}, 1500);
