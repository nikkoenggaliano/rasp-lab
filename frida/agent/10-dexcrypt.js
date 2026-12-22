/*
 * 10-dexcrypt.js - APP 10 (DexCrypt). Stealing the plaintext instead of the key.
 *
 * DexCrypt never asks "am I being instrumented?" in a way you can answer
 * falsely. It derives the decryption key FROM the evidence bitmap. Hook the
 * boolean and the key comes out wrong; there is no plaintext to intercept.
 *
 * But there is a window. The app itself has to decrypt the DEX to run it, and
 * it hands the plaintext to InMemoryDexClassLoader. If you can be in the
 * process at a moment when the gate is genuinely zero, you can take the bytes
 * on the way past. This script sits on that window.
 *
 * The catch, and it is the whole point of app 10: your presence is part of the
 * gate. The agent's own memfd mapping sets svc.maps.anonexec. So this script
 * works only in combination with whatever makes the OTHER probes clean - and
 * on this lab build, that means it will show you the locked path.
 *
 * Also demonstrated: finding the native entry points of a library that binds
 * its JNI with RegisterNatives and therefore exports nothing.
 */
import Java from 'frida-java-bridge';
import L from './lib/rasplab.js';

const OUT = '/data/local/tmp/rasplab-app10-hidden.dex';

L.whenClass(['dalvik.system.InMemoryDexClassLoader'], function () {
  const IMDCL = Java.use('dalvik.system.InMemoryDexClassLoader');
  const ByteBuffer = Java.use('java.nio.ByteBuffer');

  IMDCL.$init.overload('java.nio.ByteBuffer', 'java.lang.ClassLoader')
    .implementation = function (buf, parent) {
      try {
        const dup = Java.cast(buf, ByteBuffer).duplicate();
        const n = dup.remaining();
        const bytes = Java.array('byte', new Array(n).fill(0));
        dup.get(bytes);
        const FOS = Java.use('java.io.FileOutputStream');
        const f = FOS.$new(OUT);
        f.write(bytes);
        f.close();
        L.ok('dumped ' + n + ' bytes of plaintext DEX to ' + OUT);
        L.log('  adb pull ' + OUT + ' && jadx-gui ' + OUT.split('/').pop());
      } catch (e) {
        L.bad('could not dump the buffer: ' + e);
      }
      return this.$init(buf, parent);
    };
  L.ok('watching InMemoryDexClassLoader for plaintext');
});

setTimeout(function () {
  // ---- finding entry points in a library with no Java_* exports ----------
  const m = Process.findModuleByName('libunpack.so');
  if (!m) { L.bad('libunpack.so not loaded'); return; }
  const exports = m.enumerateExports();
  L.log('libunpack.so exports ' + exports.length + ' symbol(s): ' +
        exports.map((e) => e.name).join(', '));
  L.warn('No Java_* symbols: the JNI methods are bound with RegisterNatives.');

  Java.perform(function () {
    const Native = Java.use('id.nikko.rasplab.dexcrypt.Native');
    ['scan', 'flag', 'gate', 'unpack'].forEach(function (name) {
      try {
        const mid = Native[name].overloads[0].handle;      // jmethodID == ArtMethod*
        const fn = ptr(mid.toString()).add(0x10).readPointer();  // ArtMethod.data_
        const mod = Process.findModuleByAddress(fn);
        L.ok(('Native.' + name).padEnd(16) + ' ArtMethod=' + mid +
             ' native=' + fn + ' in ' + (mod ? mod.name : '???'));
      } catch (e) {
        L.bad(name + ': ' + e);
      }
    });
    L.log('Those are the functions to patch if you want the gate to come out zero.');
    L.log('They are not exported, so Module.findExportByName would never find them.');
  });
}, 3000);
